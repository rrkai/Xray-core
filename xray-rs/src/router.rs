use crate::config::{RoutingConfig, RoutingRuleJson};
use crate::geo::{self, GeoDomain};
use crate::net::{Address, Network};
use crate::pb;
use ipnet::IpNet;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub enum DomainRule {
    Substr(String),
    Regex(Regex),
    Domain(String),
    Full(String),
    Geo {
        entries: Arc<Vec<GeoDomain>>,
        attrs: Vec<String>,
    },
    Never,
}

impl DomainRule {
    pub fn matches(&self, host: &str) -> bool {
        let lowered;
        let host = if host.bytes().any(|b| b.is_ascii_uppercase()) {
            lowered = host.to_ascii_lowercase();
            lowered.as_str()
        } else {
            host
        };
        let host = host.trim_end_matches('.');
        match self {
            DomainRule::Substr(s) => host.contains(s.as_str()),
            DomainRule::Regex(r) => r.is_match(&host),
            DomainRule::Domain(d) => {
                host == d
                    || (host.len() > d.len()
                        && host.as_bytes()[host.len() - d.len() - 1] == b'.'
                        && host.ends_with(d.as_str()))
            }
            DomainRule::Full(f) => host == f,
            DomainRule::Geo { entries, attrs } => entries.iter().any(|e| {
                (attrs.is_empty()
                    || attrs
                        .iter()
                        .all(|req| e.attrs.iter().any(|a| a.eq_ignore_ascii_case(req))))
                    && e.kind.matches_lower(&host)
            }),
            DomainRule::Never => false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct IpRule {
    pub nets: Arc<Vec<IpNet>>,
    pub negate: bool,
    pub never: bool,
}

impl IpRule {
    pub fn matches(&self, ip: IpAddr) -> bool {
        if self.never {
            return false;
        }
        self.nets.iter().any(|net| net.contains(&ip)) ^ self.negate
    }
}

#[derive(Debug)]
pub struct WebhookConfig {
    pub url: String,
    pub deduplication: u32,
    pub headers: HashMap<String, String>,
    seen: Mutex<HashMap<String, Instant>>,
}

impl WebhookConfig {
    fn new(url: String, deduplication: u32, headers: HashMap<String, String>) -> Self {
        Self {
            url,
            deduplication,
            headers,
            seen: Mutex::new(HashMap::new()),
        }
    }

    fn should_skip(&self, email: Option<&str>) -> bool {
        if self.deduplication == 0 {
            return false;
        }
        let Some(email) = email.filter(|e| !e.is_empty()) else {
            return false;
        };
        let ttl = Duration::from_secs(self.deduplication as u64);
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap();
        if seen.len() > 4096 {
            seen.retain(|_, t| now.duration_since(*t) < ttl);
        }
        if let Some(last) = seen.get(email) {
            if now.duration_since(*last) < ttl {
                return true;
            }
        }
        seen.insert(email.to_string(), now);
        false
    }

    fn fire(self: &Arc<Self>, ctx: &RouteContext, outbound_tag: &str) {
        if self.should_skip(ctx.user.as_deref()) {
            return;
        }
        let mut event = serde_json::Map::new();
        event.insert(
            "email".to_string(),
            ctx.user
                .as_ref()
                .filter(|e| !e.is_empty())
                .map(|e| serde_json::json!(e))
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "level".to_string(),
            ctx.level
                .map(|l| serde_json::json!(l))
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "protocol".to_string(),
            serde_json::json!(ctx.protocol.clone().unwrap_or_default()),
        );
        event.insert(
            "network".to_string(),
            serde_json::json!(match ctx.network {
                Some(Network::Tcp) => "tcp",
                Some(Network::Udp) => "udp",
                None => "unknown",
            }),
        );
        event.insert(
            "source".to_string(),
            ctx.source_ips
                .first()
                .map(|ip| {
                    serde_json::json!(format!("{}:{}", format_ip(*ip), ctx.source_port))
                })
                .unwrap_or(serde_json::Value::Null),
        );
        let destination = ctx
            .target_domain
            .as_ref()
            .filter(|d| !d.is_empty())
            .map(|d| format!("{d}:{}", ctx.target_port))
            .or_else(|| {
                ctx.target_ips
                    .first()
                    .map(|ip| format!("{}:{}", format_ip(*ip), ctx.target_port))
            });
        event.insert(
            "destination".to_string(),
            destination
                .map(|d| serde_json::json!(d))
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "originalTarget".to_string(),
            ctx.original_target
                .clone()
                .map(|v| serde_json::json!(v))
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "routeTarget".to_string(),
            ctx.route_target
                .clone()
                .map(|v| serde_json::json!(v))
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "inboundTag".to_string(),
            serde_json::json!(ctx.inbound_tag.clone()),
        );
        event.insert(
            "inboundName".to_string(),
            ctx.inbound_name
                .clone()
                .map(|v| serde_json::json!(v))
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "inboundLocal".to_string(),
            ctx.local_ips
                .first()
                .map(|ip| {
                    serde_json::json!(format!("{}:{}", format_ip(*ip), ctx.local_port))
                })
                .unwrap_or(serde_json::Value::Null),
        );
        event.insert(
            "outboundTag".to_string(),
            serde_json::json!(outbound_tag.to_string()),
        );
        event.insert(
            "ts".to_string(),
            serde_json::json!(chrono::Utc::now().timestamp()),
        );
        let body = serde_json::Value::Object(event).to_string();
        let wh = self.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = post_webhook(&wh.url, &wh.headers, body).await;
            });
        } else {
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                if let Ok(rt) = rt {
                    rt.block_on(async move {
                        let _ = post_webhook(&wh.url, &wh.headers, body).await;
                    });
                }
            });
        }
    }
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

async fn post_webhook(
    url: &str,
    headers: &HashMap<String, String>,
    body: String,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "webhook url missing scheme".to_string())?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        other => return Err(format!("unsupported webhook scheme {other}")),
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(rest_v6) = authority.strip_prefix('[') {
        if let Some((h, tail)) = rest_v6.split_once(']') {
            let p = tail
                .strip_prefix(':')
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(if https { 443 } else { 80 });
            (h.to_string(), p)
        } else {
            return Err("invalid webhook ipv6 host".to_string());
        }
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (authority.to_string(), if https { 443 } else { 80 }),
        }
    } else {
        (
            authority.to_string(),
            if https { 443 } else { 80 },
        )
    };
    let timeout = Duration::from_secs(5);
    let connect = tokio::time::timeout(timeout, async {
        let addr = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("webhook resolve failed: {e}"))?
            .next()
            .ok_or_else(|| "webhook resolve returned no address".to_string())?;
        tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| format!("webhook connect failed: {e}"))
    })
    .await
    .map_err(|_| "webhook connect timeout".to_string())??;
    let mut stream: crate::proxy::BoxedStream = Box::new(connect);
    if https {
        crate::transport::ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| format!("invalid webhook host {host}: {e}"))?;
        stream = crate::reality::connect_tls_switchable(stream, server_name, Arc::new(cfg))
            .await?;
    }
    let mut req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        path,
        authority,
        body.len()
    );
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-type")
            || k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(&body);
    tokio::time::timeout(timeout, async {
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("webhook write failed: {e}"))?;
        let mut resp = [0u8; 512];
        let _ = stream.read(&mut resp).await;
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "webhook request timeout".to_string())??;
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct CompiledRule {
    pub rule_tag: String,
    pub outbound_tag: Option<String>,
    pub balancer_tag: Option<String>,
    pub inbound_tags: Vec<String>,
    pub domains: Vec<DomainRule>,
    pub ips: Vec<IpRule>,
    pub ports: Vec<(u16, u16)>,
    pub source_ips: Vec<IpRule>,
    pub source_ports: Vec<(u16, u16)>,
    pub local_ips: Vec<IpRule>,
    pub local_ports: Vec<(u16, u16)>,
    pub vless_routes: Vec<(u16, u16)>,
    pub processes: Vec<String>,
    pub webhook: Option<Arc<WebhookConfig>>,
    pub networks: Vec<Network>,
    pub users: Vec<String>,
    pub protocols: Vec<String>,
    pub attrs: Vec<(String, Regex)>,
}

impl CompiledRule {
    pub fn is_empty_matcher(&self) -> bool {
        self.inbound_tags.is_empty()
            && self.domains.is_empty()
            && self.ips.is_empty()
            && self.ports.is_empty()
            && self.source_ips.is_empty()
            && self.source_ports.is_empty()
            && self.local_ips.is_empty()
            && self.local_ports.is_empty()
            && self.vless_routes.is_empty()
            && self.processes.is_empty()
            && self.networks.is_empty()
            && self.users.is_empty()
            && self.protocols.is_empty()
            && self.attrs.is_empty()
    }

    fn port_in(list: &[(u16, u16)], port: u16) -> bool {
        list.iter().any(|(a, b)| port >= *a && port <= *b)
    }

    pub fn matches(&self, ctx: &RouteContext) -> bool {
        if !self.inbound_tags.is_empty() && !self.inbound_tags.iter().any(|t| t == &ctx.inbound_tag) {
            return false;
        }
        if !self.domains.is_empty() {
            let Some(domain) = &ctx.target_domain else {
                return false;
            };
            if !self.domains.iter().any(|d| d.matches(domain)) {
                return false;
            }
        }
        if !self.ips.is_empty() {
            let ips: Vec<IpAddr> = ctx
                .target_ips
                .iter()
                .copied()
                .chain(ctx.resolved_target_ips.iter().copied())
                .collect();
            if ips.is_empty() {
                return false;
            }
            if !self.ips.iter().any(|r| ips.iter().any(|ip| r.matches(*ip))) {
                return false;
            }
        }
        if !self.ports.is_empty() && !Self::port_in(&self.ports, ctx.target_port) {
            return false;
        }
        if !self.source_ips.is_empty() {
            if ctx.source_ips.is_empty()
                || !self
                    .source_ips
                    .iter()
                    .any(|r| ctx.source_ips.iter().any(|ip| r.matches(*ip)))
            {
                return false;
            }
        }
        if !self.source_ports.is_empty() && !Self::port_in(&self.source_ports, ctx.source_port) {
            return false;
        }
        if !self.local_ips.is_empty() {
            if ctx.local_ips.is_empty()
                || !self
                    .local_ips
                    .iter()
                    .any(|r| ctx.local_ips.iter().any(|ip| r.matches(*ip)))
            {
                return false;
            }
        }
        if !self.local_ports.is_empty() && !Self::port_in(&self.local_ports, ctx.local_port) {
            return false;
        }
        if !self.vless_routes.is_empty()
            && !Self::port_in(&self.vless_routes, ctx.vless_route)
        {
            return false;
        }
        if !self.processes.is_empty() && !process_matches(&self.processes, ctx) {
            return false;
        }
        if !self.networks.is_empty() {
            match ctx.network {
                Some(n) if self.networks.contains(&n) => {}
                _ => return false,
            }
        }
        if !self.users.is_empty() {
            match &ctx.user {
                Some(u) if self.users.iter().any(|x| x == u) => {}
                _ => return false,
            }
        }
        if !self.protocols.is_empty() {
            match &ctx.protocol {
                Some(p) => {
                    if !self
                        .protocols
                        .iter()
                        .any(|x| !x.is_empty() && p.starts_with(x.as_str()))
                    {
                        return false;
                    }
                }
                None => return false,
            }
        }
        if !self.attrs.is_empty() {
            let lowered: HashMap<String, String> = ctx
                .attrs
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.clone()))
                .collect();
            for (k, re) in &self.attrs {
                match lowered.get(k) {
                    Some(v) if re.is_match(v) => {}
                    _ => return false,
                }
            }
        }
        true
    }
}

#[derive(Clone, Debug, Default)]
pub struct RouteContext {
    pub inbound_tag: String,
    pub network: Option<Network>,
    pub source_ips: Vec<IpAddr>,
    pub target_ips: Vec<IpAddr>,
    pub resolved_target_ips: Vec<IpAddr>,
    pub local_ips: Vec<IpAddr>,
    pub source_port: u16,
    pub target_port: u16,
    pub local_port: u16,
    pub vless_route: u16,
    pub target_domain: Option<String>,
    pub protocol: Option<String>,
    pub user: Option<String>,
    pub attrs: HashMap<String, String>,
    pub inbound_name: Option<String>,
    pub level: Option<u32>,
    pub original_target: Option<String>,
    pub route_target: Option<String>,
}

impl Default for Network {
    fn default() -> Self {
        // Network does not implement Default globally; this local helper stays unused.
        Network::Tcp
    }
}

#[derive(Clone, Debug)]
pub struct RouteDecision {
    pub outbound_tag: String,
    pub rule_tag: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainStrategy {
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalancerStrategy {
    Random,
    RoundRobin,
    LeastPing,
    LeastLoad,
}

#[derive(Clone, Debug, Default)]
pub struct StrategyWeight {
    pub regexp: bool,
    pub match_str: String,
    pub value: f32,
}

#[derive(Clone, Debug, Default)]
pub struct LeastLoadConfig {
    pub costs: Vec<StrategyWeight>,
    pub baselines: Vec<Duration>,
    pub expected: i32,
    pub max_rtt: Duration,
    pub tolerance: f64,
}

#[derive(Clone, Debug)]
pub struct BalancerDef {
    pub selectors: Vec<String>,
    pub strategy: BalancerStrategy,
    pub fallback_tag: String,
    pub least_load: LeastLoadConfig,
    pub rr_index: Arc<AtomicUsize>,
}

struct RouterState {
    rules: Vec<CompiledRule>,
    balancers: HashMap<String, BalancerDef>,
    balancer_overrides: HashMap<String, String>,
    outbound_tags: Vec<String>,
}

pub struct Router {
    state: RwLock<RouterState>,
    default_outbound: RwLock<Option<String>>,
    domain_strategy: RwLock<DomainStrategy>,
    resolver: RwLock<Option<Arc<crate::dns::DnsResolver>>>,
    observatory: RwLock<Option<Arc<crate::observatory::Observatory>>>,
}

impl Router {
    pub fn new(
        config: &RoutingConfig,
        default_outbound: Option<String>,
        outbound_tags: Vec<String>,
    ) -> Result<Self, String> {
        let domain_strategy = parse_domain_strategy(config.domain_strategy.as_deref());
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            rules.push(compile_json_rule(rule)?);
        }
        let mut balancers = HashMap::new();
        for b in &config.balancers {
            if let Some((tag, def)) = parse_balancer_json(b)? {
                balancers.insert(tag, def);
            }
        }
        let balancer_overrides = balancers
            .keys()
            .map(|tag| (tag.clone(), String::new()))
            .collect();
        Ok(Self {
            state: RwLock::new(RouterState {
                rules,
                balancers,
                balancer_overrides,
                outbound_tags,
            }),
            default_outbound: RwLock::new(default_outbound),
            domain_strategy: RwLock::new(domain_strategy),
            resolver: RwLock::new(None),
            observatory: RwLock::new(None),
        })
    }

    pub fn set_default_outbound(&self, tag: Option<String>) {
        *self.default_outbound.write().unwrap() = tag;
    }

    pub fn set_resolver(&self, resolver: Arc<crate::dns::DnsResolver>) {
        *self.resolver.write().unwrap() = Some(resolver);
    }

    pub fn set_observatory(&self, observatory: Arc<crate::observatory::Observatory>) {
        *self.observatory.write().unwrap() = Some(observatory);
    }

    pub fn default_outbound(&self) -> Option<String> {
        self.default_outbound.read().unwrap().clone()
    }

    pub fn rules(&self) -> Vec<CompiledRule> {
        self.state.read().unwrap().rules.clone()
    }

    pub fn reload_rules(&self, config: &RoutingConfig) -> Result<(), String> {
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in &config.rules {
            rules.push(compile_json_rule(rule)?);
        }
        self.state.write().unwrap().rules = rules;
        Ok(())
    }

    fn pick_balancer(&self, state: &RouterState, balancer: &str) -> Result<String, String> {
        let def = state
            .balancers
            .get(balancer)
            .ok_or_else(|| format!("balancer {balancer} not found"))?;
        if let Some(target) = state.balancer_overrides.get(balancer) {
            if !target.is_empty() {
                return Ok(target.clone());
            }
        }
        let candidates = select_balancer_tags(state, balancer)?;
        let obs = self.observatory.read().unwrap().clone();
        let picked = pick_balancer_outbound(def, &candidates, obs.as_deref());
        match picked {
            Some(tag) if !tag.is_empty() => Ok(tag),
            _ => {
                if !def.fallback_tag.is_empty() {
                    Ok(def.fallback_tag.clone())
                } else {
                    Err(format!("balancing strategy returns empty tag for {balancer}"))
                }
            }
        }
    }

    fn match_rules(
        &self,
        state: &RouterState,
        ctx: &RouteContext,
        original_ctx: &RouteContext,
    ) -> Result<Option<RouteDecision>, String> {
        for rule in &state.rules {
            if rule.matches(ctx) {
                let outbound_tag = if let Some(tag) = &rule.outbound_tag {
                    tag.clone()
                } else if let Some(balancer) = &rule.balancer_tag {
                    self.pick_balancer(state, balancer)?
                } else {
                    continue;
                };
                let decision = RouteDecision {
                    outbound_tag,
                    rule_tag: rule.rule_tag.clone(),
                };
                if let Some(webhook) = &rule.webhook {
                    webhook.fire(original_ctx, &decision.outbound_tag);
                }
                return Ok(Some(decision));
            }
        }
        Ok(None)
    }

    fn default_decision(&self) -> Result<RouteDecision, String> {
        let default = self.default_outbound.read().unwrap().clone();
        match default {
            Some(tag) => Ok(RouteDecision {
                outbound_tag: tag,
                rule_tag: String::new(),
            }),
            None => Err("no outbound found".to_string()),
        }
    }

    pub fn pick_route(&self, ctx: &RouteContext) -> Result<RouteDecision, String> {
        let state = self.state.read().unwrap();
        if let Some(decision) = self.match_rules(&state, ctx, ctx)? {
            return Ok(decision);
        }
        drop(state);
        self.default_decision()
    }

    pub async fn pick_route_async(&self, ctx: &RouteContext) -> Result<RouteDecision, String> {
        let strategy = *self.domain_strategy.read().unwrap();
        let has_domain = ctx
            .target_domain
            .as_deref()
            .map(|d| !d.is_empty())
            .unwrap_or(false);
        let mut resolved: Option<RouteContext> = None;
        if has_domain
            && strategy == DomainStrategy::IpOnDemand
            && ctx.target_ips.is_empty()
            && ctx.resolved_target_ips.is_empty()
        {
            let needs_ip = {
                let state = self.state.read().unwrap();
                state.rules.iter().any(|r| !r.ips.is_empty())
            };
            if needs_ip {
                let mut effective = ctx.clone();
                let resolver = self.resolver.read().unwrap().clone();
                resolve_route_domain(&mut effective, resolver.as_deref()).await;
                resolved = Some(effective);
            }
        }
        let first = {
            let state = self.state.read().unwrap();
            let effective = resolved.as_ref().unwrap_or(ctx);
            self.match_rules(&state, effective, ctx)?
        };
        if let Some(decision) = first {
            return Ok(decision);
        }
        if has_domain
            && strategy == DomainStrategy::IpIfNonMatch
            && ctx.target_ips.is_empty()
            && ctx.resolved_target_ips.is_empty()
        {
            let mut effective = match resolved {
                Some(effective) => effective,
                None => ctx.clone(),
            };
            let resolver = self.resolver.read().unwrap().clone();
            resolve_route_domain(&mut effective, resolver.as_deref()).await;
            if !effective.resolved_target_ips.is_empty() {
                let second = {
                    let state = self.state.read().unwrap();
                    self.match_rules(&state, &effective, ctx)?
                };
                if let Some(decision) = second {
                    return Ok(decision);
                }
            }
        }
        self.default_decision()
    }

    pub fn get_balancer_override(&self, tag: &str) -> Result<String, String> {
        let state = self.state.read().unwrap();
        if let Some(target) = state.balancer_overrides.get(tag) {
            Ok(target.clone())
        } else {
            Err("app/router: cannot find tag".to_string())
        }
    }

    pub fn get_balancer_principle_target(&self, tag: &str) -> Result<Vec<String>, String> {
        let state = self.state.read().unwrap();
        let Some(def) = state.balancers.get(tag) else {
            return Err("app/router: cannot find tag".to_string());
        };
        let candidates = select_balancer_tags(&state, tag)?;
        let obs = self.observatory.read().unwrap().clone();
        match def.strategy {
            BalancerStrategy::LeastPing => {
                let obs = obs.as_deref().ok_or_else(|| "observer is nil".to_string())?;
                Ok(least_ping_pick(def, &candidates, obs)
                    .into_iter()
                    .collect())
            }
            BalancerStrategy::LeastLoad => {
                let obs = obs.as_deref().ok_or_else(|| "observer is nil".to_string())?;
                Ok(least_load_qualified(def, &candidates, obs)
                    .into_iter()
                    .map(|n| n.tag)
                    .collect())
            }
            _ => Ok(candidates),
        }
    }

    pub fn set_outbound_tags(&self, tags: Vec<String>) {
        self.state.write().unwrap().outbound_tags = tags;
    }

    pub fn set_balancer_override(&self, tag: &str, target: &str) -> Result<(), String> {
        let mut state = self.state.write().unwrap();
        match state.balancer_overrides.get_mut(tag) {
            Some(slot) => {
                *slot = target.to_string();
                Ok(())
            }
            None => Err("app/router: cannot find tag".to_string()),
        }
    }

    pub fn add_rules(&self, new_rules: Vec<CompiledRule>, append: bool) {
        let mut state = self.state.write().unwrap();
        if append {
            state.rules.extend(new_rules);
        } else {
            state.rules = new_rules;
        }
    }

    pub fn remove_rule(&self, rule_tag: &str) -> Result<(), String> {
        if rule_tag.is_empty() {
            return Err("empty tag name!".to_string());
        }
        let mut state = self.state.write().unwrap();
        state.rules.retain(|r| r.rule_tag != rule_tag);
        Ok(())
    }

    pub fn compile_proto_config(
        &self,
        config: &pb::xray::app::router::Config,
    ) -> Result<Vec<CompiledRule>, String> {
        config.rule.iter().map(compile_proto_rule).collect()
    }

    pub fn apply_proto_config(
        &self,
        config: &pb::xray::app::router::Config,
        append: bool,
    ) -> Result<(), String> {
        let new_rules = self.compile_proto_config(config)?;
        let mut state = self.state.write().unwrap();
        let mut balancers = if append {
            state.balancers.clone()
        } else {
            HashMap::new()
        };
        for b in &config.balancing_rule {
            if append && balancers.contains_key(&b.tag) {
                return Err("duplicate balancer tag".to_string());
            }
            let def = parse_balancer_proto(b)?;
            balancers.insert(b.tag.clone(), def);
        }
        let mut exist_tags: HashSet<String> = if append {
            state
                .rules
                .iter()
                .map(|r| r.rule_tag.clone())
                .filter(|t| !t.is_empty())
                .collect()
        } else {
            HashSet::new()
        };
        for rule in &new_rules {
            if !rule.rule_tag.is_empty() && !exist_tags.insert(rule.rule_tag.clone()) {
                return Err(format!("duplicate ruleTag {}", rule.rule_tag));
            }
            if let Some(bt) = &rule.balancer_tag {
                if !bt.is_empty() && !balancers.contains_key(bt) {
                    return Err(format!("balancer {bt} not found"));
                }
            }
        }
        if append {
            state.rules.extend(new_rules);
        } else {
            state.rules = new_rules;
        }
        let balancer_tags: Vec<String> = balancers.keys().cloned().collect();
        state.balancers = balancers;
        state
            .balancer_overrides
            .retain(|tag, _| balancer_tags.iter().any(|x| x == tag));
        for tag in balancer_tags {
            state
                .balancer_overrides
                .entry(tag)
                .or_insert_with(String::new);
        }
        Ok(())
    }
}

fn select_balancer_tags(state: &RouterState, balancer: &str) -> Result<Vec<String>, String> {
    let def = state
        .balancers
        .get(balancer)
        .ok_or_else(|| "app/router: cannot find tag".to_string())?;
    let mut tags: Vec<String> = state
        .outbound_tags
        .iter()
        .filter(|tag| def.selectors.iter().any(|sel| !sel.is_empty() && tag.starts_with(sel)))
        .cloned()
        .collect();
    tags.sort();
    tags.dedup();
    Ok(tags)
}

fn parse_balancer_json(value: &serde_json::Value) -> Result<Option<(String, BalancerDef)>, String> {
    let Some(tag) = value.get("tag").and_then(|v| v.as_str()) else {
        return Ok(None);
    };
    if tag.is_empty() {
        return Err("empty balancer tag".to_string());
    }
    let selectors: Vec<String> = value
        .get("selector")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(|x| x.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if selectors.is_empty() {
        return Err("empty selector list".to_string());
    }
    let strategy_obj = value.get("strategy");
    let strategy_name = strategy_obj
        .and_then(|s| s.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("random")
        .to_ascii_lowercase();
    let strategy = match strategy_name.as_str() {
        "" | "random" => BalancerStrategy::Random,
        "roundrobin" => BalancerStrategy::RoundRobin,
        "leastping" => BalancerStrategy::LeastPing,
        "leastload" => BalancerStrategy::LeastLoad,
        other => return Err(format!("unknown balancing strategy: {other}")),
    };
    let settings = strategy_obj.and_then(|s| s.get("settings"));
    let least_load = if strategy == BalancerStrategy::LeastLoad {
        parse_least_load_json(settings)?
    } else {
        LeastLoadConfig::default()
    };
    let fallback_tag = value
        .get("fallbackTag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    Ok(Some((
        tag.to_string(),
        BalancerDef {
            selectors,
            strategy,
            fallback_tag,
            least_load,
            rr_index: Arc::new(AtomicUsize::new(0)),
        },
    )))
}

fn parse_least_load_json(settings: Option<&serde_json::Value>) -> Result<LeastLoadConfig, String> {
    let mut cfg = LeastLoadConfig::default();
    let Some(settings) = settings else {
        return Ok(cfg);
    };
    if let Some(costs) = settings.get("costs").and_then(|v| v.as_array()) {
        for c in costs {
            if let Some(obj) = c.as_object() {
                cfg.costs.push(StrategyWeight {
                    regexp: obj.get("regexp").and_then(|v| v.as_bool()).unwrap_or(false),
                    match_str: obj
                        .get("match")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    value: obj.get("value").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32,
                });
            }
        }
    }
    if let Some(baselines) = settings.get("baselines").and_then(|v| v.as_array()) {
        for b in baselines {
            let d = crate::observatory::parse_duration(Some(b), 0);
            if !d.is_zero() {
                cfg.baselines.push(d);
            }
        }
    }
    cfg.expected = settings
        .get("expected")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as i32;
    cfg.max_rtt = crate::observatory::parse_duration(settings.get("maxRTT"), 0);
    cfg.tolerance = settings
        .get("tolerance")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0)
        .clamp(0.0, 1.0);
    Ok(cfg)
}

fn parse_balancer_proto(
    b: &pb::xray::app::router::BalancingRule,
) -> Result<BalancerDef, String> {
    if b.tag.is_empty() {
        return Err("empty balancer tag".to_string());
    }
    if b.outbound_selector.is_empty() {
        return Err("empty selector list".to_string());
    }
    let name = b.strategy.to_ascii_lowercase();
    let strategy = match name.as_str() {
        "" | "random" => BalancerStrategy::Random,
        "roundrobin" => BalancerStrategy::RoundRobin,
        "leastping" => BalancerStrategy::LeastPing,
        "leastload" => BalancerStrategy::LeastLoad,
        other => return Err(format!("unknown balancing strategy: {other}")),
    };
    let mut least_load = LeastLoadConfig::default();
    if strategy == BalancerStrategy::LeastLoad {
        if let Some(settings) = &b.strategy_settings {
            use prost::Message;
            match pb::xray::app::router::StrategyLeastLoadConfig::decode(settings.value.as_slice()) {
                Ok(cfg) => {
                    for w in cfg.costs {
                        least_load.costs.push(StrategyWeight {
                            regexp: w.regexp,
                            match_str: w.r#match,
                            value: w.value,
                        });
                    }
                    for ns in cfg.baselines {
                        if ns > 0 {
                            least_load.baselines.push(Duration::from_nanos(ns as u64));
                        }
                    }
                    least_load.expected = cfg.expected.max(0);
                    if cfg.max_rtt > 0 {
                        least_load.max_rtt = Duration::from_nanos(cfg.max_rtt as u64);
                    }
                    least_load.tolerance = (cfg.tolerance as f64).clamp(0.0, 1.0);
                }
                Err(e) => return Err(format!("invalid leastLoad strategy settings: {e}")),
            }
        }
    }
    Ok(BalancerDef {
        selectors: b.outbound_selector.clone(),
        strategy,
        fallback_tag: b.fallback_tag.clone(),
        least_load,
        rr_index: Arc::new(AtomicUsize::new(0)),
    })
}

fn alive_candidates(
    candidates: &[String],
    obs: Option<&crate::observatory::Observatory>,
) -> Vec<String> {
    let Some(obs) = obs else {
        return candidates.to_vec();
    };
    let statuses = obs.snapshot();
    candidates
        .iter()
        .filter(|tag| match statuses.get(*tag) {
            Some(st) => st.alive,
            None => true,
        })
        .cloned()
        .collect()
}

fn least_ping_pick(
    def: &BalancerDef,
    candidates: &[String],
    obs: &crate::observatory::Observatory,
) -> Option<String> {
    let statuses = obs.snapshot();
    let mut best: Option<(i64, String)> = None;
    for tag in candidates {
        let Some(st) = statuses.get(tag) else { continue };
        if st.alive {
            if best.as_ref().map(|(d, _)| st.delay_ms < *d).unwrap_or(true) {
                best = Some((st.delay_ms, tag.clone()));
            }
        }
    }
    let _ = def;
    best.map(|(_, tag)| tag)
}

#[derive(Clone, Debug)]
struct LoadNode {
    tag: String,
    count_all: i32,
    count_fail: i32,
    avg_ms: f64,
    dev_cost_ms: f64,
}

fn weight_for_tag(def: &BalancerDef, tag: &str) -> f64 {
    static NUMBER: std::sync::OnceLock<Regex> = std::sync::OnceLock::new();
    let number = NUMBER.get_or_init(|| Regex::new(r"\d+(\.\d+)?").unwrap());
    for w in &def.least_load.costs {
        let matched = if w.regexp {
            Regex::new(&w.match_str)
                .ok()
                .and_then(|r| r.find(tag).map(|m| m.as_str().to_string()))
                .unwrap_or_default()
        } else if tag.contains(&w.match_str) {
            w.match_str.clone()
        } else {
            String::new()
        };
        if matched.is_empty() {
            continue;
        }
        if w.value > 0.0 {
            return w.value as f64;
        }
        if let Some(m) = number.find(&matched) {
            if let Ok(v) = m.as_str().parse::<f64>() {
                return v;
            }
        }
        return 1.0;
    }
    1.0
}

fn least_load_qualified(
    def: &BalancerDef,
    candidates: &[String],
    obs: &crate::observatory::Observatory,
) -> Vec<LoadNode> {
    let cfg = &def.least_load;
    let statuses = obs.snapshot();
    let mut nodes = Vec::new();
    for st in statuses.values() {
        if !st.alive {
            continue;
        }
        if !cfg.max_rtt.is_zero() && st.delay_ms as f64 >= cfg.max_rtt.as_secs_f64() * 1000.0 {
            continue;
        }
        if !candidates.iter().any(|c| c == &st.tag) {
            continue;
        }
        if let Some(h) = &st.health {
            if h.all > 0 && cfg.tolerance > 0.0 && (h.fail as f64 / h.all as f64) > cfg.tolerance {
                continue;
            }
        }
        let weight = weight_for_tag(def, &st.tag);
        let scale = |v: f64| v * weight.sqrt();
        let (avg, _dev, cost, all, fail) = if let Some(h) = &st.health {
            (
                h.average_ms,
                h.deviation_ms,
                scale(h.deviation_ms),
                h.all as i32,
                h.fail as i32,
            )
        } else {
            let v = st.delay_ms as f64;
            (v, v, scale(v), 1, 0)
        };
        nodes.push(LoadNode {
            tag: st.tag.clone(),
            count_all: all,
            count_fail: fail,
            avg_ms: avg,
            dev_cost_ms: cost,
        });
    }
    nodes.sort_by(|a, b| {
        a.dev_cost_ms
            .partial_cmp(&b.dev_cost_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.avg_ms.partial_cmp(&b.avg_ms).unwrap_or(std::cmp::Ordering::Equal))
            .then_with(|| a.count_fail.cmp(&b.count_fail))
            .then_with(|| b.count_all.cmp(&a.count_all))
            .then_with(|| a.tag.cmp(&b.tag))
    });
    nodes
}

fn pick_balancer_outbound(
    def: &BalancerDef,
    candidates: &[String],
    obs: Option<&crate::observatory::Observatory>,
) -> Option<String> {
    let mut alive = alive_candidates(candidates, obs);
    if alive.is_empty() && obs.is_none() {
        alive = candidates.to_vec();
    }
    match def.strategy {
        BalancerStrategy::Random => {
            if alive.is_empty() {
                None
            } else {
                let idx = rand::Rng::gen_range(&mut rand::thread_rng(), 0..alive.len());
                Some(alive.swap_remove(idx))
            }
        }
        BalancerStrategy::RoundRobin => {
            if alive.is_empty() {
                None
            } else {
                let idx = def.rr_index.fetch_add(1, Ordering::Relaxed) % alive.len();
                Some(alive[idx].clone())
            }
        }
        BalancerStrategy::LeastPing => {
            let obs = obs?;
            least_ping_pick(def, candidates, obs)
        }
        BalancerStrategy::LeastLoad => {
            let obs = obs?;
            let nodes = least_load_qualified(def, candidates, obs);
            if nodes.is_empty() {
                return None;
            }
            let cfg = &def.least_load;
            let mut selected_len = if cfg.expected > nodes.len() as i32 {
                nodes.len()
            } else {
                let mut expected = cfg.expected;
                if expected <= 0 {
                    expected = 1;
                }
                if cfg.baselines.is_empty() {
                    expected.min(nodes.len() as i32) as usize
                } else {
                    let mut count = 0usize;
                    for baseline in &cfg.baselines {
                        let baseline_ms = baseline.as_secs_f64() * 1000.0;
                        let mut i = count;
                        while i < nodes.len() {
                            if nodes[i].dev_cost_ms >= baseline_ms {
                                break;
                            }
                            count = i + 1;
                            i += 1;
                        }
                        if count >= expected as usize {
                            break;
                        }
                    }
                    if cfg.expected > 0 && count < expected as usize {
                        count = expected as usize;
                    }
                    count.min(nodes.len())
                }
            };
            if selected_len == 0 {
                return None;
            }
            if selected_len > nodes.len() {
                selected_len = nodes.len();
            }
            let idx = rand::Rng::gen_range(&mut rand::thread_rng(), 0..selected_len);
            Some(nodes[idx].tag.clone())
        }
    }
}

async fn resolve_route_domain(
    ctx: &mut RouteContext,
    resolver: Option<&crate::dns::DnsResolver>,
) {
    let Some(domain) = ctx
        .target_domain
        .as_deref()
        .filter(|d| !d.is_empty())
        .map(|d| d.to_string())
    else {
        return;
    };
    let port = if ctx.target_port > 0 { ctx.target_port } else { 80 };
    let ips = if let Some(resolver) = resolver {
        match resolver.resolve(&domain, port, None).await {
            Ok(ips) => ips,
            Err(e) => {
                crate::log_debug!("routing resolve {} failed: {}", domain, e);
                Vec::new()
            }
        }
    } else {
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((domain.clone(), port)),
        )
        .await
        {
            Ok(Ok(addrs)) => {
                let mut ips: Vec<IpAddr> = Vec::new();
                for addr in addrs {
                    if !ips.contains(&addr.ip()) {
                        ips.push(addr.ip());
                    }
                }
                ips
            }
            Ok(Err(e)) => {
                crate::log_debug!("routing resolve {} failed: {}", domain, e);
                Vec::new()
            }
            Err(_) => {
                crate::log_debug!("routing resolve {} timed out", domain);
                Vec::new()
            }
        }
    };
    if !ips.is_empty() {
        crate::log_debug!("routing resolved {} to {:?}", domain, ips);
        ctx.resolved_target_ips = ips;
    }
}

pub fn parse_domain_strategy(s: Option<&str>) -> DomainStrategy {
    match s.map(|x| x.to_ascii_lowercase()).as_deref() {
        Some("ipifnonmatch") => DomainStrategy::IpIfNonMatch,
        Some("ipondemand") => DomainStrategy::IpOnDemand,
        _ => DomainStrategy::AsIs,
    }
}

pub fn parse_domain_rule(rule: &str) -> DomainRule {
    let rule = rule.trim();
    if let Some(rest) = rule.strip_prefix("full:") {
        return DomainRule::Full(rest.to_ascii_lowercase());
    }
    if let Some(rest) = rule.strip_prefix("domain:") {
        return DomainRule::Domain(rest.to_ascii_lowercase());
    }
    if let Some(rest) = rule.strip_prefix("keyword:") {
        return DomainRule::Substr(rest.to_ascii_lowercase());
    }
    if let Some(rest) = rule.strip_prefix("regexp:") {
        return match Regex::new(rest) {
            Ok(r) => DomainRule::Regex(r),
            Err(e) => {
                crate::log_warning!("invalid domain regexp {}: {}", rest, e);
                DomainRule::Never
            }
        };
    }
    if let Some(rest) = rule.strip_prefix("regex:") {
        return match Regex::new(rest) {
            Ok(r) => DomainRule::Regex(r),
            Err(e) => {
                crate::log_warning!("invalid domain regex {}: {}", rest, e);
                DomainRule::Never
            }
        };
    }
    if let Some(rest) = rule.strip_prefix("dotless:") {
        let pattern = if rest.is_empty() {
            "^[^.]*$".to_string()
        } else if !rest.contains('.') {
            format!("^[^.]*{}[^.]*$", regex::escape(rest))
        } else {
            return DomainRule::Never;
        };
        return match Regex::new(&pattern) {
            Ok(r) => DomainRule::Regex(r),
            Err(_) => DomainRule::Never,
        };
    }
    if rule.starts_with("geosite:") || rule.starts_with("ext:") || rule.starts_with("ext-domain:") || rule.starts_with("ext-site:") {
        return parse_geosite_rule(rule);
    }
    DomainRule::Substr(rule.to_ascii_lowercase())
}

fn parse_geosite_rule(rule: &str) -> DomainRule {
    let spec = if let Some(rest) = rule.strip_prefix("geosite:") {
        format!("geosite.dat:{rest}")
    } else {
        let mut out = rule.to_string();
        for prefix in ["ext-domain:", "ext-site:", "ext:"] {
            if let Some(rest) = rule.strip_prefix(prefix) {
                out = rest.to_string();
                break;
            }
        }
        out
    };
    let Some((file, code_attrs)) = spec.split_once(':') else {
        crate::log_warning!("invalid geosite rule '{}', ignored", rule);
        return DomainRule::Never;
    };
    if file.is_empty()
        || code_attrs.is_empty()
        || code_attrs.ends_with('@')
        || code_attrs.contains("@@")
    {
        crate::log_warning!("invalid geosite rule '{}', ignored", rule);
        return DomainRule::Never;
    }
    let (code, attrs) = match code_attrs.split_once('@') {
        Some((c, a)) => (c, a.to_ascii_lowercase()),
        None => (code_attrs, String::new()),
    };
    if code.is_empty() {
        crate::log_warning!("invalid geosite rule '{}', ignored", rule);
        return DomainRule::Never;
    }
    match geo::load_geosite(file, code, &attrs) {
        Ok(entries) => DomainRule::Geo { entries, attrs: Vec::new() },
        Err(e) => {
            crate::log_warning!("failed to load geosite rule '{}': {}", rule, e);
            DomainRule::Never
        }
    }
}

fn cut_reverse_prefix(s: &str) -> (&str, bool) {
    let mut rest = s;
    let mut reverse = false;
    while let Some(r) = rest.strip_prefix('!') {
        rest = r;
        reverse = !reverse;
    }
    (rest, reverse)
}

pub fn parse_ip_rule(rule: &str) -> IpRule {
    let trimmed = rule.trim();
    let (rest, mut negate) = cut_reverse_prefix(trimmed);
    let rewritten = if let Some(code) = rest.strip_prefix("geoip:") {
        format!("ext:geoip.dat:{code}")
    } else {
        rest.to_string()
    };
    let mut ext_spec: Option<&str> = None;
    for prefix in ["ext:", "ext-ip:"] {
        if let Some(spec) = rewritten.strip_prefix(prefix) {
            ext_spec = Some(spec);
            break;
        }
    }
    if let Some(spec) = ext_spec {
        let Some((file, code_raw)) = spec.split_once(':') else {
            crate::log_warning!("invalid geoip rule '{}', ignored", rule);
            return IpRule {
                nets: Arc::new(Vec::new()),
                negate,
                never: true,
            };
        };
        if file.is_empty() {
            crate::log_warning!("invalid geoip rule '{}', ignored", rule);
            return IpRule {
                nets: Arc::new(Vec::new()),
                negate,
                never: true,
            };
        }
        let (code, code_reverse) = cut_reverse_prefix(code_raw);
        negate ^= code_reverse;
        if code.is_empty() {
            crate::log_warning!("invalid geoip rule '{}', ignored", rule);
            return IpRule {
                nets: Arc::new(Vec::new()),
                negate,
                never: true,
            };
        }
        return match geo::load_geoip(file, code) {
            Ok(nets) => IpRule {
                nets,
                negate,
                never: false,
            },
            Err(e) => {
                crate::log_warning!("failed to load geoip rule '{}': {}", rule, e);
                IpRule {
                    nets: Arc::new(Vec::new()),
                    negate,
                    never: true,
                }
            }
        };
    }
    let net = if rest.contains('/') {
        match rest.parse::<IpNet>() {
            Ok(n) => Some(n),
            Err(_) => {
                crate::log_warning!("invalid ip rule '{}', ignored", rule);
                None
            }
        }
    } else {
        match rest.parse::<IpAddr>() {
            Ok(ip) => Some(IpNet::from(ip)),
            Err(_) => {
                crate::log_warning!("invalid ip rule '{}', ignored", rule);
                None
            }
        }
    };
    match net {
        Some(n) => IpRule {
            nets: Arc::new(vec![n]),
            negate,
            never: false,
        },
        None => IpRule {
            nets: Arc::new(Vec::new()),
            negate,
            never: true,
        },
    }
}

fn parse_ports(list: &[String]) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for s in list {
        crate::config::parse_port_string(s, &mut out)
            .map_err(|e| format!("invalid port '{s}': {e}"))?;
    }
    Ok(out)
}

fn compile_json_rule(rule: &RoutingRuleJson) -> Result<CompiledRule, String> {
    if rule.outbound_tag.as_deref().unwrap_or("").is_empty()
        && rule.balancer_tag.as_deref().unwrap_or("").is_empty()
    {
        return Err("neither outboundTag nor balancerTag is specified in routing rule".to_string());
    }
    let mut compiled = CompiledRule {
        rule_tag: rule.rule_tag.clone().unwrap_or_default(),
        outbound_tag: rule.outbound_tag.clone().filter(|s| !s.is_empty()),
        balancer_tag: rule.balancer_tag.clone().filter(|s| !s.is_empty()),
        ..Default::default()
    };
    if let Some(domains) = rule.domain.as_ref().or(rule.domains.as_ref()) {
        compiled.domains = domains.iter().map(|d| parse_domain_rule(d)).collect();
    }
    if let Some(ips) = &rule.ip {
        compiled.ips = ips.iter().map(|i| parse_ip_rule(i)).collect();
    }
    if let Some(p) = &rule.port {
        compiled.ports = parse_ports(p)?;
    }
    if let Some(s) = rule.source_ip.as_ref().or(rule.source.as_ref()) {
        compiled.source_ips = s.iter().map(|i| parse_ip_rule(i)).collect();
    }
    if let Some(p) = &rule.source_port {
        compiled.source_ports = parse_ports(p)?;
    }
    if let Some(ips) = &rule.local_ip {
        compiled.local_ips = ips.iter().map(|i| parse_ip_rule(i)).collect();
    }
    if let Some(p) = &rule.local_port {
        compiled.local_ports = parse_ports(p)?;
    }
    if let Some(routes) = &rule.vless_route {
        compiled.vless_routes = parse_ports(routes)?;
    }
    if let Some(processes) = &rule.process {
        compiled.processes = processes
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }
    if let Some(wh) = &rule.webhook {
        let url = wh.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if !url.is_empty() {
            let deduplication = wh
                .get("deduplication")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let headers = wh
                .get("headers")
                .and_then(|v| v.as_object())
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| {
                            v.as_str().map(|s| (k.clone(), s.to_string()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            compiled.webhook = Some(Arc::new(WebhookConfig::new(
                url.to_string(),
                deduplication,
                headers,
            )));
        }
    }
    if let Some(networks) = &rule.network {
        for n in networks {
            for part in n.split(',').map(|x| x.trim().to_ascii_lowercase()) {
                match part.as_str() {
                    "tcp" => compiled.networks.push(Network::Tcp),
                    "udp" => compiled.networks.push(Network::Udp),
                    "" => {}
                    other => return Err(format!("unknown network: {other}")),
                }
            }
        }
    }
    if let Some(users) = &rule.user {
        compiled.users = users.clone();
    }
    if let Some(tags) = &rule.inbound_tag {
        compiled.inbound_tags = tags.clone();
    }
    if let Some(protocols) = &rule.protocol {
        compiled.protocols = protocols.clone();
    }
    if let Some(attrs) = &rule.attrs {
        compiled.attrs = compile_attrs(attrs);
    }
    if compiled
        .ips
        .iter()
        .chain(&compiled.source_ips)
        .chain(&compiled.local_ips)
        .any(|r| r.never)
    {
        return Err("invalid or unresolvable ip/geoip rule in routing rule".to_string());
    }
    if compiled
        .domains
        .iter()
        .any(|d| matches!(d, DomainRule::Never))
    {
        return Err("invalid or unresolvable domain/geosite rule in routing rule".to_string());
    }
    Ok(compiled)
}

pub(crate) fn compile_attrs(attrs: &HashMap<String, String>) -> Vec<(String, Regex)> {
    attrs
        .iter()
        .map(|(k, v)| {
            let re = Regex::new(v)
                .unwrap_or_else(|_| Regex::new(&regex::escape(v)).expect("escaped regex"));
            (k.to_ascii_lowercase(), re)
        })
        .collect()
}

pub(crate) fn compile_proto_ip(rules: &[pb::xray::common::geodata::IpRule]) -> Vec<IpRule> {
    let mut out = Vec::new();
    for r in rules {
        use pb::xray::common::geodata::ip_rule::Value;
        match &r.value {
            Some(Value::Custom(c)) => {
                let mut net = None;
                if let Some(cidr) = &c.cidr {
                    let addr = if cidr.ip.len() == 4 {
                        let mut b = [0u8; 4];
                        b.copy_from_slice(&cidr.ip);
                        Some(IpAddr::from(b))
                    } else if cidr.ip.len() == 16 {
                        let mut b = [0u8; 16];
                        b.copy_from_slice(&cidr.ip);
                        Some(IpAddr::from(b))
                    } else {
                        None
                    };
                    if let Some(addr) = addr {
                        let max_prefix: u32 = if addr.is_ipv4() { 32 } else { 128 };
                        if u32::from(cidr.prefix) > max_prefix {
                            net = None;
                        } else {
                            net = IpNet::new(addr, cidr.prefix as u8).ok();
                        }
                    }
                }
                out.push(IpRule {
                    never: net.is_none(),
                    nets: Arc::new(net.into_iter().collect()),
                    negate: c.reverse_match,
                });
            }
            Some(Value::Geoip(g)) => {
                let file = if g.file.is_empty() { "geoip.dat" } else { g.file.as_str() };
                match geo::load_geoip(file, &g.code) {
                    Ok(nets) => out.push(IpRule {
                        nets,
                        negate: g.reverse_match,
                        never: false,
                    }),
                    Err(e) => {
                        crate::log_warning!("failed to load geoip rule {}:{}: {}", g.file, g.code, e);
                        out.push(IpRule {
                            nets: Arc::new(Vec::new()),
                            negate: g.reverse_match,
                            never: true,
                        });
                    }
                }
            }
            None => {}
        }
    }
    out
}

pub(crate) fn compile_proto_domains(rules: &[pb::xray::common::geodata::DomainRule]) -> Vec<DomainRule> {
    let mut out = Vec::new();
    for r in rules {
        use pb::xray::common::geodata::domain_rule::Value;
        match &r.value {
            Some(Value::Custom(d)) => {
                let rule = match d.r#type {
                    0 => DomainRule::Substr(d.value.to_ascii_lowercase()),
                    1 => match Regex::new(&d.value) {
                        Ok(re) => DomainRule::Regex(re),
                        Err(_) => DomainRule::Never,
                    },
                    2 => DomainRule::Domain(d.value.to_ascii_lowercase()),
                    3 => DomainRule::Full(d.value.to_ascii_lowercase()),
                    _ => DomainRule::Never,
                };
                out.push(rule);
            }
            Some(Value::Geosite(g)) => {
                let file = if g.file.is_empty() { "geosite.dat" } else { g.file.as_str() };
                let attrs = g.attrs.to_ascii_lowercase();
                match geo::load_geosite(file, &g.code, &attrs) {
                    Ok(entries) => out.push(DomainRule::Geo { entries, attrs: Vec::new() }),
                    Err(e) => {
                        crate::log_warning!("failed to load geosite rule {}:{}: {}", g.file, g.code, e);
                        out.push(DomainRule::Never);
                    }
                }
            }
            None => {}
        }
    }
    out
}

pub fn ports_from_proto(list: &Option<pb::xray::common::net::PortList>) -> Vec<(u16, u16)> {
    match list {
        Some(pl) => pl
            .range
            .iter()
            .filter_map(|r| {
                if r.from <= 65535 && r.to <= 65535 {
                    Some((r.from as u16, r.to as u16))
                } else {
                    None
                }
            })
            .collect(),
        None => Vec::new(),
    }
}

fn check_proto_ports(
    label: &str,
    list: &Option<pb::xray::common::net::PortList>,
) -> Result<(), String> {
    if let Some(pl) = list {
        for r in &pl.range {
            if r.from > 65535 || r.to > 65535 || r.from > r.to {
                return Err(format!("invalid {label} range {}-{}", r.from, r.to));
            }
        }
    }
    Ok(())
}

pub fn compile_proto_rule(
    rule: &pb::xray::app::router::RoutingRule,
) -> Result<CompiledRule, String> {
    check_proto_ports("port", &rule.port_list)?;
    check_proto_ports("source_port", &rule.source_port_list)?;
    check_proto_ports("local_port", &rule.local_port_list)?;
    check_proto_ports("vless_route", &rule.vless_route_list)?;
    let mut compiled = CompiledRule {
        rule_tag: rule.rule_tag.clone(),
        ..Default::default()
    };
    if let Some(target) = &rule.target_tag {
        use pb::xray::app::router::routing_rule::TargetTag;
        match target {
            TargetTag::Tag(t) => compiled.outbound_tag = Some(t.clone()),
            TargetTag::BalancingTag(b) => compiled.balancer_tag = Some(b.clone()),
        }
    }
    compiled.domains = compile_proto_domains(&rule.domain);
    compiled.ips = compile_proto_ip(&rule.ip);
    compiled.ports = ports_from_proto(&rule.port_list);
    compiled.source_ips = compile_proto_ip(&rule.source_ip);
    compiled.source_ports = ports_from_proto(&rule.source_port_list);
    compiled.local_ips = compile_proto_ip(&rule.local_ip);
    compiled.local_ports = ports_from_proto(&rule.local_port_list);
    compiled.vless_routes = ports_from_proto(&rule.vless_route_list);
    compiled.processes = rule
        .process
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(wh) = &rule.webhook {
        if !wh.url.is_empty() {
            compiled.webhook = Some(Arc::new(WebhookConfig::new(
                wh.url.clone(),
                wh.deduplication,
                wh.headers.clone(),
            )));
        }
    }
    for n in &rule.networks {
        match *n {
            2 => compiled.networks.push(Network::Tcp),
            3 => compiled.networks.push(Network::Udp),
            _ => {}
        }
    }
    compiled.users = rule.user_email.clone();
    compiled.inbound_tags = rule.inbound_tag.clone();
    compiled.protocols = rule.protocol.clone();
    compiled.attrs = compile_attrs(&rule.attributes);
    if compiled
        .ips
        .iter()
        .chain(&compiled.source_ips)
        .chain(&compiled.local_ips)
        .any(|r| r.never)
    {
        return Err("invalid or unresolvable ip/geoip rule in routing rule".to_string());
    }
    if compiled
        .domains
        .iter()
        .any(|d| matches!(d, DomainRule::Never))
    {
        return Err("invalid or unresolvable domain/geosite rule in routing rule".to_string());
    }
    if compiled.outbound_tag.as_deref().unwrap_or("").is_empty()
        && compiled.balancer_tag.as_deref().unwrap_or("").is_empty()
    {
        return Err("neither outboundTag nor balancerTag is specified in routing rule".to_string());
    }
    Ok(compiled)
}

pub fn context_from_proto(ctx: &pb::xray::app::router::command::RoutingContext) -> RouteContext {
    let bytes_to_ips = |list: &[Vec<u8>]| -> Vec<IpAddr> {
        list.iter()
            .filter_map(|b| {
                if b.len() == 4 {
                    let mut a = [0u8; 4];
                    a.copy_from_slice(b);
                    Some(IpAddr::from(a))
                } else if b.len() == 16 {
                    let mut a = [0u8; 16];
                    a.copy_from_slice(b);
                    Some(IpAddr::from(a))
                } else {
                    None
                }
            })
            .collect()
    };
    RouteContext {
        inbound_tag: ctx.inbound_tag.clone(),
        network: match ctx.network {
            2 => Some(Network::Tcp),
            3 => Some(Network::Udp),
            _ => None,
        },
        source_ips: bytes_to_ips(&ctx.source_i_ps),
        target_ips: bytes_to_ips(&ctx.target_i_ps),
        resolved_target_ips: Vec::new(),
        local_ips: bytes_to_ips(&ctx.local_i_ps),
        source_port: ctx.source_port as u16,
        target_port: ctx.target_port as u16,
        local_port: ctx.local_port as u16,
        vless_route: ctx.vless_route as u16,
        target_domain: if ctx.target_domain.is_empty() {
            None
        } else {
            Some(ctx.target_domain.clone())
        },
        protocol: if ctx.protocol.is_empty() {
            None
        } else {
            Some(ctx.protocol.clone())
        },
        user: if ctx.user.is_empty() {
            None
        } else {
            Some(ctx.user.clone())
        },
        attrs: ctx.attributes.clone(),
        inbound_name: None,
        level: None,
        original_target: None,
        route_target: None,
    }
}

pub fn context_to_proto(ctx: &RouteContext, outbound_tag: &str) -> pb::xray::app::router::command::RoutingContext {
    let ip_bytes = |ip: &IpAddr| match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    pb::xray::app::router::command::RoutingContext {
        inbound_tag: ctx.inbound_tag.clone(),
        network: ctx
            .network
            .map(|n| match n {
                Network::Tcp => 2,
                Network::Udp => 3,
            })
            .unwrap_or(0),
        source_i_ps: ctx.source_ips.iter().map(ip_bytes).collect(),
        target_i_ps: ctx.target_ips.iter().map(ip_bytes).collect(),
        source_port: ctx.source_port as u32,
        target_port: ctx.target_port as u32,
        target_domain: ctx.target_domain.clone().unwrap_or_default(),
        protocol: ctx.protocol.clone().unwrap_or_default(),
        user: ctx.user.clone().unwrap_or_default(),
        attributes: ctx.attrs.clone(),
        outbound_group_tags: Vec::new(),
        outbound_tag: outbound_tag.to_string(),
        local_i_ps: ctx.local_ips.iter().map(ip_bytes).collect(),
        local_port: ctx.local_port as u32,
        vless_route: ctx.vless_route as u32,
    }
}

pub fn domain_of_address(addr: &Address) -> Option<String> {
    addr.domain().map(|s| s.to_string())
}

#[cfg(target_os = "linux")]
fn process_matches(rules: &[String], ctx: &RouteContext) -> bool {
    let Some(network) = ctx.network else {
        return false;
    };
    if ctx.source_ips.is_empty() {
        return false;
    }
    let src_ip = ctx.source_ips[0];
    let Some((pid, name, abs_path)) =
        find_process(network, src_ip, ctx.source_port)
    else {
        return false;
    };
    let mut match_self = false;
    let self_exe = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    for raw in rules {
        let mut rule = raw.trim().to_string();
        if rule.is_empty() {
            continue;
        }
        if rule == "self/" {
            match_self = true;
            continue;
        }
        if rule == "xray/" {
            if let Some(path) = self_exe.clone() {
                rule = path;
            } else {
                continue;
            }
        }
        let rule = rule.replace('\\', "/");
        if rule.ends_with('/') {
            if abs_path.starts_with(&rule) {
                return true;
            }
        } else if rule.contains('/') {
            if abs_path == rule {
                return true;
            }
        } else {
            let expected = rule.strip_suffix(".exe").unwrap_or(&rule);
            if name == expected {
                return true;
            }
        }
    }
    if match_self && pid == std::process::id() as i32 {
        return true;
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn process_matches(_rules: &[String], _ctx: &RouteContext) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn find_process(network: Network, src_ip: IpAddr, src_port: u16) -> Option<(i32, String, String)> {
    let file = match (network, src_ip) {
        (Network::Tcp, IpAddr::V4(_)) => "/proc/net/tcp",
        (Network::Tcp, IpAddr::V6(_)) => "/proc/net/tcp6",
        (Network::Udp, IpAddr::V4(_)) => "/proc/net/udp",
        (Network::Udp, IpAddr::V6(_)) => "/proc/net/udp6",
    };
    let text = std::fs::read_to_string(file).ok()?;
    let mut inode = None;
    for line in text.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            continue;
        }
        let Some((addr, port)) = parse_proc_addr(fields[1], src_ip.is_ipv6()) else {
            continue;
        };
        if addr == src_ip && port == src_port {
            inode = Some(fields[9].to_string());
            break;
        }
    }
    let inode = inode?;
    let target = format!("socket:[{inode}]");
    let proc_dir = std::fs::read_dir("/proc").ok()?;
    for entry in proc_dir.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Ok(pid) = name.parse::<i32>() else {
            continue;
        };
        let fd_dir = match std::fs::read_dir(entry.path().join("fd")) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let mut found = false;
        for fd in fd_dir.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                if link.to_string_lossy() == target {
                    found = true;
                    break;
                }
            }
        }
        if !found {
            continue;
        }
        let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        if exe.is_empty() {
            continue;
        }
        let proc_name = exe.rsplit('/').next().unwrap_or("").to_string();
        return Some((pid, proc_name, exe));
    }
    None
}

#[cfg(target_os = "linux")]
fn parse_proc_addr(s: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = s.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !ipv6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let v = u32::from_str_radix(addr_hex, 16).ok()?;
        let b = v.to_le_bytes();
        return Some((IpAddr::V4(std::net::Ipv4Addr::from(b)), port));
    }
    if addr_hex.len() != 32 {
        return None;
    }
    let mut raw = [0u8; 16];
    for i in 0..4 {
        let word = u32::from_str_radix(&addr_hex[i * 8..i * 8 + 8], 16).ok()?;
        raw[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    Some((IpAddr::V6(std::net::Ipv6Addr::from(raw)), port))
}
