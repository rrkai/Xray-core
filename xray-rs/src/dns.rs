use crate::router::{parse_domain_rule, parse_ip_rule, DomainRule, IpRule};
use bytes::Bytes;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DNS_TIMEOUT: Duration = Duration::from_secs(4);
const DEFAULT_TTL: u32 = 60;

#[derive(Clone, Debug)]
struct FakePoolConfig {
    net: ipnet::IpNet,
    size: u64,
}

#[derive(Default)]
struct FakeState {
    next: u64,
    domain_to_ip: HashMap<String, IpAddr>,
    ip_to_domain: HashMap<IpAddr, String>,
}

struct FakePool {
    net: ipnet::IpNet,
    size: u64,
    state: Mutex<FakeState>,
}

impl FakePool {
    fn fits(&self, ip: IpAddr) -> bool {
        self.net.contains(&ip)
    }

    fn alloc_locked(&self, state: &mut FakeState, domain: &str) -> Option<IpAddr> {
        let max = self.size.min(65535).max(1);
        // Skip the network address and broadcast where possible.
        let usable = if max > 2 { max - 2 } else { max };
        for _ in 0..usable.max(1) {
            let off = 1 + (state.next % usable.max(1));
            state.next = state.next.wrapping_add(1);
            let ip = match self.net {
                ipnet::IpNet::V4(n) => {
                    let bits = n.prefix_len();
                    let host_mask = if bits >= 32 { 0u32 } else { u32::MAX >> bits };
                    let raw = ((u32::from(n.network())) & !host_mask) | ((off as u32) & host_mask);
                    IpAddr::V4(Ipv4Addr::from(raw))
                }
                ipnet::IpNet::V6(n) => {
                    let bits = n.prefix_len();
                    let host_mask = if bits >= 128 { 0u128 } else { u128::MAX >> bits };
                    let raw = ((u128::from(n.network())) & !host_mask) | ((off as u128) & host_mask);
                    IpAddr::V6(Ipv6Addr::from(raw))
                }
            };
            if let Some(old) = state.ip_to_domain.remove(&ip) {
                state.domain_to_ip.remove(&old);
            }
            state.domain_to_ip.insert(domain.to_string(), ip);
            state.ip_to_domain.insert(ip, domain.to_string());
            return Some(ip);
        }
        None
    }

    fn get(&self, domain: &str) -> Option<IpAddr> {
        let mut state = self.state.lock().unwrap();
        if let Some(ip) = state.domain_to_ip.get(domain) {
            return Some(*ip);
        }
        self.alloc_locked(&mut state, domain)
    }

    fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !self.fits(ip) {
            return None;
        }
        let state = self.state.lock().unwrap();
        state.ip_to_domain.get(&ip).cloned()
    }
}

pub struct FakeDns {
    pools: Vec<FakePool>,
}

impl FakeDns {
    pub fn from_config(value: &serde_json::Value) -> Result<Option<Arc<Self>>, String> {
        if value.is_null() {
            return Ok(None);
        }
        let items: Vec<&serde_json::Value> = if let Some(arr) = value.as_array() {
            arr.iter().collect()
        } else if value.is_object() {
            vec![value]
        } else {
            return Err("fakedns config must be an object or array".to_string());
        };
        let mut pools = Vec::new();
        for item in items {
            let Some(obj) = item.as_object() else {
                return Err("fakedns pool must be an object".to_string());
            };
            if let Some(s) = obj.get("ipPool").and_then(|v| v.as_str()) {
                let net: ipnet::IpNet = s
                    .parse()
                    .map_err(|e| format!("invalid fakedns ipPool '{s}': {e}"))?;
                let size = obj
                    .get("poolSize")
                    .or_else(|| obj.get("lruSize"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(65535);
                let host_bits = match net {
                    ipnet::IpNet::V4(n) => 32u32.saturating_sub(n.prefix_len() as u32),
                    ipnet::IpNet::V6(n) => 128u32.saturating_sub(n.prefix_len() as u32),
                };
                let capacity = if host_bits >= 20 { u64::MAX } else { (1u64 << host_bits).saturating_sub(2) };
                if capacity > 0 && size > capacity {
                    return Err(format!(
                        "FakeDNS pool size {size} is larger than its range ({capacity})"
                    ));
                }
                pools.push(FakePool {
                    net,
                    size: size.min(capacity.max(1)),
                    state: Mutex::new(FakeState::default()),
                });
            }
        }
        if pools.is_empty() {
            return Ok(None);
        }
        Ok(Some(Arc::new(Self { pools })))
    }

    pub fn fake_ip(&self, domain: &str, want_v4: bool, want_v6: bool) -> Vec<IpAddr> {
        let domain = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut out = Vec::new();
        for pool in &self.pools {
            let is_v6 = matches!(pool.net, ipnet::IpNet::V6(_));
            if (is_v6 && !want_v6) || (!is_v6 && !want_v4) {
                continue;
            }
            if let Some(ip) = pool.get(&domain) {
                out.push(ip);
            }
        }
        out
    }

    pub fn domain_for_ip(&self, ip: IpAddr) -> Option<String> {
        for pool in &self.pools {
            if let Some(d) = pool.lookup(ip) {
                return Some(d);
            }
        }
        None
    }
}

#[derive(Clone, Debug)]
enum DnsServerKind {
    System,
    Fake,
    Udp { host: String, port: u16 },
    Tcp { host: String, port: u16 },
    Tls { host: String, port: u16 },
    Https { url: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DnsQueryError {
    EmptyResponse,
    RCode(u8),
    Other,
}

impl DnsQueryError {
    pub(crate) fn rcode(&self) -> u8 {
        match self {
            DnsQueryError::EmptyResponse => 0,
            DnsQueryError::RCode(code) => *code,
            DnsQueryError::Other => 2,
        }
    }

    fn log_reason(&self) -> &'static str {
        match self {
            DnsQueryError::EmptyResponse => "empty result",
            DnsQueryError::RCode(3) => "NXDOMAIN",
            DnsQueryError::RCode(_) => "rcode error",
            DnsQueryError::Other => "error",
        }
    }

    fn public_message(&self, domain: &str) -> String {
        match self {
            DnsQueryError::EmptyResponse => {
                format!("failed to resolve {domain}: empty response")
            }
            DnsQueryError::RCode(code) => format!("failed to resolve {domain}: DNS rcode {code}"),
            DnsQueryError::Other => format!("failed to resolve {domain}: no address"),
        }
    }
}

fn merge_dns_errors(errs: &[DnsQueryError]) -> DnsQueryError {
    if errs.is_empty() {
        return DnsQueryError::EmptyResponse;
    }
    let mut result: Option<DnsQueryError> = None;
    for err in errs {
        match err {
            DnsQueryError::Other | DnsQueryError::RCode(0) => {
                return DnsQueryError::RCode(2);
            }
            DnsQueryError::EmptyResponse | DnsQueryError::RCode(_) => {
                if let Some(prev) = &result {
                    if prev != err {
                        return DnsQueryError::RCode(2);
                    }
                }
                result = Some(err.clone());
            }
        }
    }
    result.unwrap_or(DnsQueryError::RCode(2))
}

#[derive(Clone, Debug)]
struct DnsServer {
    kind: DnsServerKind,
    domains: Vec<DomainRule>,
    expect_ips: Vec<IpRule>,
    act_prior: bool,
    unexpected_ips: Vec<IpRule>,
    act_unprior: bool,
    skip_fallback: bool,
    query_strategy: Option<String>,
    final_query: bool,
    timeout_ms: u64,
    disable_cache: Option<bool>,
    serve_stale: Option<bool>,
    serve_expired_ttl: Option<u32>,
    client_ip: Option<IpAddr>,
    tag: String,
}


#[derive(Clone, Debug)]
struct HostEntry {
    rule: DomainRule,
    value: HostValue,
}

#[derive(Clone, Debug)]
enum HostValue {
    Ips(Vec<IpAddr>),
    Domain(String),
}

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires: Instant,
    stale_until: Instant,
    stale_unlimited: bool,
}

impl std::fmt::Debug for DnsResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsResolver")
            .field("servers", &self.servers.len())
            .field("hosts", &self.hosts.len())
            .field("query_strategy", &self.query_strategy)
            .finish()
    }
}

pub struct DnsResolver {
    servers: Vec<DnsServer>,
    hosts: Vec<HostEntry>,
    query_strategy: String,
    disable_cache: bool,
    serve_stale: bool,
    serve_expired_ttl: u32,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    enable_parallel_query: bool,
    use_system_hosts: bool,
    client_ip: Option<IpAddr>,
    fake: Option<Arc<FakeDns>>,
    cache: Arc<RwLock<HashMap<String, CacheEntry>>>,
}

impl DnsServer {
    fn display_name(&self) -> String {
        if !self.tag.is_empty() {
            return self.tag.clone();
        }
        match &self.kind {
            DnsServerKind::System => "localhost".to_string(),
            DnsServerKind::Fake => "fakedns".to_string(),
            DnsServerKind::Udp { host, port } => format!("udp://{host}:{port}"),
            DnsServerKind::Tcp { host, port } => format!("tcp://{host}:{port}"),
            DnsServerKind::Tls { host, port } => format!("tls://{host}:{port}"),
            DnsServerKind::Https { url } => url.clone(),
        }
    }

    fn policy_key(&self) -> String {
        format!(
            "client={:?}|skip={}|qs={}|tag={}|domains={:?}|expected={:?}|prior={}|unexpected={:?}|unprior={}",
            self.client_ip,
            self.skip_fallback,
            self.query_strategy
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase(),
            self.tag.trim().to_ascii_lowercase(),
            self.domains,
            self.expect_ips,
            self.act_prior,
            self.unexpected_ips,
            self.act_unprior,
        )
    }
}

impl DnsResolver {
    pub fn system() -> Arc<Self> {
        Arc::new(Self {
            servers: Vec::new(),
            hosts: Vec::new(),
            query_strategy: "AsIs".to_string(),
            disable_cache: true,
            serve_stale: false,
            serve_expired_ttl: 0,
            disable_fallback: false,
            disable_fallback_if_match: false,
            enable_parallel_query: false,
            use_system_hosts: false,
            client_ip: None,
            fake: None,
            cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    pub fn from_config(dns: &serde_json::Value, fakedns: &serde_json::Value) -> Result<Arc<Self>, String> {
        let fake = FakeDns::from_config(fakedns)?;
        if dns.is_null() {
            return Ok(Arc::new(Self {
                servers: Vec::new(),
                hosts: Vec::new(),
                query_strategy: "AsIs".to_string(),
                disable_cache: true,
                serve_stale: false,
                serve_expired_ttl: 0,
                disable_fallback: false,
                disable_fallback_if_match: false,
                enable_parallel_query: false,
                use_system_hosts: false,
                client_ip: None,
                fake,
                cache: Arc::new(RwLock::new(HashMap::new())),
            }));
        }
        let Some(obj) = dns.as_object() else {
            return Err("dns config must be an object".to_string());
        };
        let query_strategy = obj
            .get("queryStrategy")
            .and_then(|v| v.as_str())
            .unwrap_or("UseIP")
            .to_string();
        let disable_cache = obj
            .get("disableCache")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let serve_stale = obj
            .get("serveStale")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let serve_expired_ttl = obj
            .get("serveExpiredTTL")
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;
        let disable_fallback = obj
            .get("disableFallback")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let disable_fallback_if_match = obj
            .get("disableFallbackIfMatch")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let enable_parallel_query = obj
            .get("enableParallelQuery")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let use_system_hosts = obj
            .get("useSystemHosts")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let client_ip = obj
            .get("clientIp")
            .or_else(|| obj.get("clientIP"))
            .and_then(|v| v.as_str())
            .and_then(|s| s.trim().parse::<IpAddr>().ok());
        let mut servers = Vec::new();
        if let Some(list) = obj.get("servers").and_then(|v| v.as_array()) {
            for item in list {
                if let Some(s) = item.as_str() {
                    if let Some(server) = parse_server_str(s, None)? {
                        servers.push(server);
                    }
                } else if let Some(so) = item.as_object() {
                    let addr = so
                        .get("address")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if addr.is_empty() {
                        continue;
                    }
                    let port = so.get("port").and_then(|v| v.as_u64()).map(|p| p as u16);
                    let Some(mut server) = parse_server_str(addr, port)? else {
                        continue;
                    };
                    if let Some(d) = so.get("domains") {
                        for s in crate::config::parse_string_list(d)? {
                            server.domains.push(parse_domain_rule(&s));
                        }
                    }
                    let expected_list = match so.get("expectedIPs") {
                        Some(e) => crate::config::parse_string_list(e)?,
                        None => Vec::new(),
                    };
                    let expected_list = if expected_list.is_empty() {
                        match so.get("expectIPs") {
                            Some(e) => crate::config::parse_string_list(e)?,
                            None => expected_list,
                        }
                    } else {
                        expected_list
                    };
                    for s in expected_list {
                        if s.trim() == "*" {
                            server.act_prior = true;
                        } else {
                            server.expect_ips.push(parse_ip_rule(&s));
                        }
                    }
                    if let Some(e) = so.get("unexpectedIPs") {
                        for s in crate::config::parse_string_list(e)? {
                            if s.trim() == "*" {
                                server.act_unprior = true;
                            } else {
                                server.unexpected_ips.push(parse_ip_rule(&s));
                            }
                        }
                    }
                    if let Some(b) = so.get("skipFallback").and_then(|v| v.as_bool()) {
                        server.skip_fallback = b;
                    }
                    if let Some(s) = so.get("queryStrategy").and_then(|v| v.as_str()) {
                        if !s.is_empty() {
                            server.query_strategy = Some(s.to_string());
                        }
                    }
                    server.final_query = so
                        .get("finalQuery")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    server.timeout_ms = so.get("timeoutMs").and_then(|v| v.as_u64()).unwrap_or(0);
                    server.disable_cache = so.get("disableCache").and_then(|v| v.as_bool());
                    server.serve_stale = so.get("serveStale").and_then(|v| v.as_bool());
                    server.serve_expired_ttl = so
                        .get("serveExpiredTTL")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32);
                    server.client_ip = so
                        .get("clientIp")
                        .or_else(|| so.get("clientIP"))
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.trim().parse::<IpAddr>().ok());
                    if let Some(t) = so.get("tag").and_then(|v| v.as_str()) {
                        server.tag = t.to_string();
                    }
                    servers.push(server);
                }
            }
        }
        let mut hosts = Vec::new();
        if let Some(host_map) = obj.get("hosts").and_then(|v| v.as_object()) {
            for (pattern, value) in host_map {
                let rule = parse_host_domain_rule(pattern);
                let values: Vec<String> = match value {
                    serde_json::Value::String(s) => vec![s.clone()],
                    serde_json::Value::Array(arr) => arr
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                let mut ips = Vec::new();
                let mut proxy_domain = None;
                for s in values {
                    if proxy_domain.is_some() {
                        break;
                    }
                    if let Ok(ip) = s.parse::<IpAddr>() {
                        ips.push(ip);
                    } else if !s.trim().is_empty() {
                        proxy_domain = Some(s);
                    }
                }
                let hv = if let Some(d) = proxy_domain {
                    HostValue::Domain(d)
                } else if !ips.is_empty() {
                    HostValue::Ips(ips)
                } else {
                    continue;
                };
                hosts.push(HostEntry { rule, value: hv });
            }
        }
        if use_system_hosts {
            if let Ok(text) = std::fs::read_to_string("/etc/hosts") {
                hosts.extend(parse_system_hosts(&text));
            }
        }
        Ok(Arc::new(Self {
            servers,
            hosts,
            query_strategy,
            disable_cache,
            serve_stale,
            serve_expired_ttl,
            disable_fallback,
            disable_fallback_if_match,
            enable_parallel_query,
            use_system_hosts,
            client_ip,
            fake,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }))
    }

    pub fn fake_dns(&self) -> Option<&Arc<FakeDns>> {
        self.fake.as_ref()
    }

    pub fn query_strategy(&self) -> &str {
        &self.query_strategy
    }

    pub async fn resolve(
        &self,
        domain: &str,
        port: u16,
        strategy: Option<&str>,
    ) -> Result<Vec<IpAddr>, String> {
        self.resolve_inner(domain, port, strategy, false)
            .await
            .map_err(|e| e.public_message(domain))
    }

    pub async fn resolve_one(
        &self,
        domain: &str,
        port: u16,
        strategy: Option<&str>,
    ) -> Result<IpAddr, String> {
        let ips = self.resolve(domain, port, strategy).await?;
        ips.into_iter()
            .next()
            .ok_or_else(|| format!("failed to resolve {domain}: no address"))
    }

    pub async fn resolve_for_dns(
        &self,
        domain: &str,
        port: u16,
        strategy: Option<&str>,
    ) -> Result<Vec<IpAddr>, DnsQueryError> {
        self.resolve_inner(domain, port, strategy, true).await
    }

    async fn resolve_inner(
        &self,
        domain: &str,
        port: u16,
        strategy: Option<&str>,
        allow_fake: bool,
    ) -> Result<Vec<IpAddr>, DnsQueryError> {
        let mut domain = domain.trim_end_matches('.').to_ascii_lowercase();
        if domain.is_empty() {
            return Ok(Vec::new());
        }
        if let Ok(ip) = domain.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        let strategy = strategy.filter(|s| !s.is_empty()).unwrap_or(&self.query_strategy);
        let (want_v4, want_v6) = strategy_families(strategy);

        if let Some(host_value) = self.lookup_hosts(&domain).await {
            match host_value {
                HostValue::Ips(host_ips) => {
                    let filtered: Vec<IpAddr> = host_ips
                        .into_iter()
                        .filter(|ip| (ip.is_ipv4() && want_v4) || (ip.is_ipv6() && want_v6))
                        .collect();
                    if filtered.is_empty() {
                        return Err(DnsQueryError::EmptyResponse);
                    }
                    let mut result = filtered;
                    result.sort();
                    result.dedup();
                    return Ok(order_ips(result, want_v4, want_v6));
                }
                HostValue::Domain(replacement) => {
                    crate::log_info!("DNS: domain replaced: {} -> {}", domain, replacement);
                    domain = replacement.trim_end_matches('.').to_ascii_lowercase();
                }
            }
        }

        let mut ordered: Vec<usize> = Vec::new();
        let mut used = vec![false; self.servers.len()];
        let mut has_match = false;
        let mut stop_after_match = false;
        for (idx, server) in self.servers.iter().enumerate() {
            if !server.domains.is_empty() && server.domains.iter().any(|r| r.matches(&domain)) {
                if !used[idx] {
                    used[idx] = true;
                    ordered.push(idx);
                }
                has_match = true;
                if server.final_query {
                    stop_after_match = true;
                    break;
                }
            }
        }
        if !stop_after_match
            && !(self.disable_fallback || (self.disable_fallback_if_match && has_match))
        {
            for (idx, server) in self.servers.iter().enumerate() {
                if used[idx] || server.skip_fallback {
                    continue;
                }
                used[idx] = true;
                ordered.push(idx);
                if server.final_query {
                    break;
                }
            }
        }
        if ordered.is_empty() && !self.servers.is_empty() {
            crate::log_warning!(
                "DNS: domain {} has no matched server and fallback is disabled, using first DNS server",
                domain
            );
            ordered.push(0);
        }
        let candidates: Vec<usize> = ordered
            .into_iter()
            .filter(|&i| allow_fake || !matches!(self.servers[i].kind, DnsServerKind::Fake))
            .collect();

        if candidates.is_empty() {
            if self.servers.is_empty() {
                if let Ok(addrs) = tokio::net::lookup_host((domain.as_str(), port.max(1))).await {
                    let mut result: Vec<IpAddr> = addrs
                        .map(|a| a.ip())
                        .filter(|ip| (ip.is_ipv4() && want_v4) || (ip.is_ipv6() && want_v6))
                        .collect();
                    if !result.is_empty() {
                        result.sort();
                        result.dedup();
                        return Ok(order_ips(result, want_v4, want_v6));
                    }
                }
            }
            return Err(DnsQueryError::EmptyResponse);
        }

        let mut result: Vec<IpAddr> = Vec::new();
        let mut ttl = DEFAULT_TTL;
        if self.enable_parallel_query {
            use futures_util::StreamExt;
            let policy_keys: Vec<String> = candidates
                .iter()
                .map(|&i| self.servers[i].policy_key())
                .collect();
            let mut groups: Vec<(usize, usize)> = Vec::new();
            let mut group_of = vec![0usize; candidates.len()];
            let mut start_i = 0usize;
            for i in 1..candidates.len() {
                if policy_keys[i] != policy_keys[i - 1] {
                    for g in &mut group_of[start_i..i] {
                        *g = groups.len();
                    }
                    groups.push((start_i, i - 1));
                    start_i = i;
                }
            }
            for g in &mut group_of[start_i..] {
                *g = groups.len();
            }
            groups.push((start_i, candidates.len() - 1));
            let mut pending: Vec<usize> = groups.iter().map(|(a, b)| b - a + 1).collect();
            let mut results: Vec<Option<Result<(Vec<IpAddr>, u32), DnsQueryError>>> =
                vec![None; candidates.len()];
            let mut futs = futures_util::stream::FuturesUnordered::new();
            for (pos, &idx) in candidates.iter().enumerate() {
                let d = domain.clone();
                let server = &self.servers[idx];
                futs.push(async move {
                    let r = self
                        .query_with_filters(idx, server, &d, port, want_v4, want_v6)
                        .await;
                    (pos, r)
                });
            }
            let mut next_group = 0usize;
            while let Some((pos, res)) = futs.next().await {
                results[pos] = Some(res);
                let gi = group_of[pos];
                if pending[gi] > 0 {
                    pending[gi] -= 1;
                }
                while next_group < groups.len() {
                    let (gs, ge) = groups[next_group];
                    if let Some((best_ips, best_ttl)) = results[gs..=ge]
                        .iter()
                        .filter_map(|r| r.as_ref())
                        .filter_map(|r| r.as_ref().ok())
                        .find(|(ips, _)| !ips.is_empty())
                    {
                        result = best_ips.clone();
                        ttl = *best_ttl;
                        break;
                    }
                    if pending[next_group] > 0 {
                        break;
                    }
                    next_group += 1;
                }
                if !result.is_empty() {
                    break;
                }
            }
            if result.is_empty() {
                let errs: Vec<DnsQueryError> = results
                    .into_iter()
                    .flatten()
                    .map(|r| match r {
                        Ok(_) => DnsQueryError::EmptyResponse,
                        Err(e) => e,
                    })
                    .collect();
                return Err(merge_dns_errors(&errs));
            }
        } else {
            let mut errs = Vec::new();
            for &idx in &candidates {
                let server = &self.servers[idx];
                match self
                    .query_with_filters(idx, server, &domain, port, want_v4, want_v6)
                    .await
                {
                    Ok((ips, sttl)) if !ips.is_empty() => {
                        result = ips;
                        ttl = sttl;
                        break;
                    }
                    Ok(_) => errs.push(DnsQueryError::EmptyResponse),
                    Err(e) => errs.push(e),
                }
            }
            if result.is_empty() {
                return Err(merge_dns_errors(&errs));
            }
        }
        if result.is_empty() {
            return Err(merge_dns_errors(&[]));
        }
        result.sort();
        result.dedup();
        let _ = ttl;
        Ok(order_ips(result, want_v4, want_v6))
    }

    async fn query_with_filters(
        &self,
        server_idx: usize,
        server: &DnsServer,
        domain: &str,
        port: u16,
        want_v4: bool,
        want_v6: bool,
    ) -> Result<(Vec<IpAddr>, u32), DnsQueryError> {
        let (sv4, sv6) = match server.query_strategy.as_deref() {
            Some(s) => strategy_families(s),
            None => (want_v4, want_v6),
        };
        let timeout = if server.timeout_ms > 0 {
            Duration::from_millis(server.timeout_ms)
        } else {
            DNS_TIMEOUT
        };
        let client_ip = server.client_ip.or(self.client_ip);
        let effective_disable_cache = server.disable_cache.unwrap_or(self.disable_cache);
        let effective_serve_stale = server.serve_stale.unwrap_or(self.serve_stale);
        let effective_serve_expired =
            server.serve_expired_ttl.unwrap_or(self.serve_expired_ttl);
        let server_name = server.display_name();
        let cache_enabled = !effective_disable_cache
            && !matches!(server.kind, DnsServerKind::Fake | DnsServerKind::System);
        let cache_key = format!(
            "{}|{}|{}|{}",
            server_idx, domain, sv4 as u8, sv6 as u8
        );
        let started = Instant::now();
        if cache_enabled {
            let hit = self.cache.read().unwrap().get(&cache_key).cloned();
            if let Some(entry) = hit {
                let now = Instant::now();
                if entry.expires > now {
                    let remain_ms = (entry.expires - now).as_millis() as u64;
                    let remain = ((remain_ms + 999) / 1000).max(1) as u32;
                    let filtered = filter_server_ips(
                        entry.ips,
                        &server.expect_ips,
                        server.act_prior,
                        &server.unexpected_ips,
                        server.act_unprior,
                    );
                    crate::logging::dns_log_record(
                        &server_name,
                        "cache HIT:",
                        domain,
                        &filtered,
                        Some(Duration::ZERO),
                        if filtered.is_empty() { Some("empty result") } else { None },
                    );
                    return if filtered.is_empty() {
                        Err(DnsQueryError::EmptyResponse)
                    } else {
                        Ok((filtered, remain))
                    };
                }
                if effective_serve_stale
                    && (entry.stale_unlimited || entry.stale_until > now)
                {
                    let filtered = filter_server_ips(
                        entry.ips,
                        &server.expect_ips,
                        server.act_prior,
                        &server.unexpected_ips,
                        server.act_unprior,
                    );
                    crate::logging::dns_log_record(
                        &server_name,
                        "cache OPTIMISTE:",
                        domain,
                        &filtered,
                        Some(Duration::ZERO),
                        if filtered.is_empty() { Some("empty result") } else { None },
                    );
                    let cached_ips = filtered;
                    spawn_cache_refresh(
                        self.cache.clone(),
                        cache_key.clone(),
                        server.clone(),
                        domain.to_string(),
                        port,
                        sv4,
                        sv6,
                        client_ip,
                        timeout,
                        effective_serve_stale,
                        effective_serve_expired,
                    );
                    return if cached_ips.is_empty() {
                        Err(DnsQueryError::EmptyResponse)
                    } else {
                        Ok((cached_ips, 1))
                    };
                }
            }
        }

        let res = tokio::time::timeout(
            timeout,
            query_server_once(server, self.fake.as_ref(), domain, port, sv4, sv6, client_ip, timeout),
        )
        .await;
        match res {
            Ok(Ok((raw, sttl))) => {
                if cache_enabled && !raw.is_empty() {
                    store_cache_entry(
                        &self.cache,
                        cache_key,
                        raw.clone(),
                        sttl,
                        effective_serve_stale,
                        effective_serve_expired,
                    );
                }
                let filtered = filter_server_ips(
                    raw,
                    &server.expect_ips,
                    server.act_prior,
                    &server.unexpected_ips,
                    server.act_unprior,
                );
                let err = if filtered.is_empty() {
                    Some("empty result")
                } else {
                    None
                };
                crate::logging::dns_log_record(
                    &server_name,
                    "got answer:",
                    domain,
                    &filtered,
                    Some(started.elapsed()),
                    err,
                );
                if filtered.is_empty() {
                    Err(DnsQueryError::EmptyResponse)
                } else {
                    Ok((filtered, sttl))
                }
            }
            Ok(Err(e)) => {
                crate::logging::dns_log_record(
                    &server_name,
                    "got answer:",
                    domain,
                    &[],
                    Some(started.elapsed()),
                    Some(e.log_reason()),
                );
                Err(e)
            }
            Err(_) => {
                crate::logging::dns_log_record(
                    &server_name,
                    "got answer:",
                    domain,
                    &[],
                    Some(started.elapsed()),
                    Some("timeout"),
                );
                Err(DnsQueryError::Other)
            }
        }
    }

    async fn lookup_hosts(&self, domain: &str) -> Option<HostValue> {
        for entry in &self.hosts {
            if entry.rule.matches(domain) {
                return Some(entry.value.clone());
            }
        }
        None
    }
    pub async fn handle_dns_query(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        let q = parse_query(query)?;
        let response = match q.qtype {
            1 | 28 => {
                let strategy = if q.qtype == 1 {
                    "ForceIPv4"
                } else {
                    "ForceIPv6"
                };
                match self.resolve_for_dns(&q.name, 53, Some(strategy)).await {
                    Ok(ips) => build_response(&q, &ips, 0, DEFAULT_TTL),
                    Err(e) => build_response(&q, &[], e.rcode(), DEFAULT_TTL),
                }
            }
            _ => build_response(&q, &[], 0, DEFAULT_TTL),
        };
        Ok(response)
    }

    pub async fn forward_raw(&self, query: &[u8]) -> Result<Vec<u8>, String> {
        for server in &self.servers {
            match &server.kind {
                DnsServerKind::Udp { host, port } => {
                    if let Ok(sa) = resolve_server_addr(host, *port).await {
                        if let Ok(resp) = udp_exchange(sa, query, DNS_TIMEOUT).await {
                            return Ok(resp);
                        }
                    }
                }
                DnsServerKind::Tcp { host, port } => {
                    if let Ok(sa) = resolve_server_addr(host, *port).await {
                        if let Ok(resp) = tcp_exchange(sa, query, DNS_TIMEOUT).await {
                            return Ok(resp);
                        }
                    }
                }
                _ => {}
            }
        }
        Err("no upstream DNS server available".to_string())
    }
}

async fn query_server_once(
    server: &DnsServer,
    fake: Option<&Arc<FakeDns>>,
    domain: &str,
    port: u16,
    want_v4: bool,
    want_v6: bool,
    client_ip: Option<IpAddr>,
    timeout: Duration,
) -> Result<(Vec<IpAddr>, u32), DnsQueryError> {
    match &server.kind {
        DnsServerKind::Fake => {
            if let Some(fake) = fake {
                let ips = fake.fake_ip(domain, want_v4, want_v6);
                return if ips.is_empty() {
                    Err(DnsQueryError::EmptyResponse)
                } else {
                    Ok((ips, DEFAULT_TTL))
                };
            }
            Err(DnsQueryError::EmptyResponse)
        }
        DnsServerKind::System => {
            let mut ips = Vec::new();
            match tokio::net::lookup_host((domain, port.max(1))).await {
                Ok(addrs) => {
                    for addr in addrs {
                        let ip = addr.ip();
                        if (ip.is_ipv4() && want_v4) || (ip.is_ipv6() && want_v6) {
                            ips.push(ip);
                        }
                    }
                }
                Err(_) => return Err(DnsQueryError::Other),
            }
            if ips.is_empty() {
                Err(DnsQueryError::EmptyResponse)
            } else {
                Ok((ips, DEFAULT_TTL))
            }
        }
        kind => {
            let mut ips = Vec::new();
            let mut ttl = u32::MAX;
            let mut errs = Vec::new();
            let fut4 = async {
                if want_v4 { Some(query_kind(kind, domain, 1, client_ip, timeout).await) } else { None }
            };
            let fut6 = async {
                if want_v6 { Some(query_kind(kind, domain, 28, client_ip, timeout).await) } else { None }
            };
            let (r4, r6) = tokio::join!(fut4, fut6);
            for r in [r4, r6].into_iter().flatten() {
                match r {
                    Ok((v, t)) => {
                        ips.extend(v);
                        ttl = ttl.min(t);
                    }
                    Err(e) => errs.push(e),
                }
            }
            if ips.is_empty() {
                return Err(merge_dns_errors(&errs));
            }
            Ok((ips, ttl.min(3600)))
        }
    }
}

fn store_cache_entry(
    cache: &Arc<RwLock<HashMap<String, CacheEntry>>>,
    key: String,
    raw: Vec<IpAddr>,
    ttl: u32,
    serve_stale: bool,
    serve_expired_ttl: u32,
) {
    let expires = Instant::now() + Duration::from_secs(ttl.max(1) as u64);
    let (stale_unlimited, stale_until) = if serve_stale {
        if serve_expired_ttl == 0 {
            (true, expires)
        } else {
            (
                false,
                expires + Duration::from_secs(serve_expired_ttl as u64),
            )
        }
    } else {
        (false, expires)
    };
    let mut map = cache.write().unwrap();
    let now = Instant::now();
    if map.len() >= 4096 && !map.contains_key(&key) {
        map.retain(|_, e| {
            e.expires > now || (e.stale_unlimited || e.stale_until > now)
        });
    }
    map.insert(
        key,
        CacheEntry {
            ips: raw,
            expires,
            stale_until,
            stale_unlimited,
        },
    );
}

#[allow(clippy::too_many_arguments)]
fn spawn_cache_refresh(
    cache: Arc<RwLock<HashMap<String, CacheEntry>>>,
    key: String,
    server: DnsServer,
    domain: String,
    port: u16,
    want_v4: bool,
    want_v6: bool,
    client_ip: Option<IpAddr>,
    timeout: Duration,
    serve_stale: bool,
    serve_expired_ttl: u32,
) {
    tokio::spawn(async move {
        let started = Instant::now();
        let server_name = server.display_name();
        let res = tokio::time::timeout(
            timeout,
            query_server_once(
                &server, None, &domain, port, want_v4, want_v6, client_ip, timeout,
            ),
        )
        .await;
        if let Ok(Ok((raw, sttl))) = res {
            if !raw.is_empty() {
                let filtered = filter_server_ips(
                    raw.clone(),
                    &server.expect_ips,
                    server.act_prior,
                    &server.unexpected_ips,
                    server.act_unprior,
                );
                store_cache_entry(
                    &cache,
                    key,
                    raw,
                    sttl,
                    serve_stale,
                    serve_expired_ttl,
                );
                crate::logging::dns_log_record(
                    &server_name,
                    "got answer:",
                    &domain,
                    &filtered,
                    Some(started.elapsed()),
                    if filtered.is_empty() {
                        Some("empty result")
                    } else {
                        None
                    },
                );
            }
        }
    });
}

fn parse_system_hosts(text: &str) -> Vec<HostEntry> {
    let mut hosts = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip_str) = parts.next() else { continue };
        let Ok(ip) = ip_str.parse::<IpAddr>() else { continue };
        for host in parts {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty() {
                continue;
            }
            hosts.push(HostEntry {
                rule: DomainRule::Full(host),
                value: HostValue::Ips(vec![ip]),
            });
        }
    }
    hosts
}

fn parse_host_domain_rule(rule: &str) -> DomainRule {
    let trimmed = rule.trim();
    for prefix in [
        "full:",
        "domain:",
        "keyword:",
        "regexp:",
        "regex:",
        "dotless:",
        "geosite:",
        "ext:",
        "ext-domain:",
        "ext-site:",
    ] {
        if trimmed.starts_with(prefix) {
            return parse_domain_rule(trimmed);
        }
    }
    DomainRule::Full(trimmed.trim_end_matches('.').to_ascii_lowercase())
}

fn strategy_families(strategy: &str) -> (bool, bool) {
    let norm: String = strategy
        .chars()
        .filter(|c| !matches!(c, '_' | '-' | ' '))
        .flat_map(|c| c.to_lowercase())
        .collect();
    match norm.as_str() {
        "useip4" | "useipv4" | "forceip4" | "forceipv4" => (true, false),
        "useip6" | "useipv6" | "forceip6" | "forceipv6" => (false, true),
        _ => (true, true),
    }
}

fn filter_server_ips(
    ips: Vec<IpAddr>,
    expect: &[IpRule],
    act_prior: bool,
    unexpected: &[IpRule],
    act_unprior: bool,
) -> Vec<IpAddr> {
    let mut out = ips;
    if !expect.is_empty() {
        let matched: Vec<IpAddr> = out
            .iter()
            .copied()
            .filter(|ip| expect.iter().any(|rule| rule.matches(*ip)))
            .collect();
        if act_prior {
            if !matched.is_empty() {
                out = matched;
            }
        } else {
            out = matched;
        }
    }
    if !unexpected.is_empty() {
        let unmatched: Vec<IpAddr> = out
            .iter()
            .copied()
            .filter(|ip| !unexpected.iter().any(|rule| rule.matches(*ip)))
            .collect();
        if act_unprior {
            if !unmatched.is_empty() {
                out = unmatched;
            }
        } else {
            out = unmatched;
        }
    }
    out
}

fn order_ips(mut ips: Vec<IpAddr>, want_v4: bool, want_v6: bool) -> Vec<IpAddr> {
    let prefer_v6 = want_v6 && !want_v4;
    ips.sort_by_key(|ip| if prefer_v6 { !ip.is_ipv6() } else { ip.is_ipv6() });
    ips
}

fn parse_server_str(s: &str, port_override: Option<u16>) -> Result<Option<DnsServer>, String> {
    let raw = s.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let lower = raw.to_ascii_lowercase();
    let base = DnsServer {
        kind: DnsServerKind::System,
        domains: Vec::new(),
        expect_ips: Vec::new(),
        act_prior: false,
        unexpected_ips: Vec::new(),
        act_unprior: false,
        skip_fallback: false,
        query_strategy: None,
        final_query: false,
        timeout_ms: 0,
        disable_cache: None,
        serve_stale: None,
        serve_expired_ttl: None,
        client_ip: None,
        tag: String::new(),
    };
    if lower == "localhost" || lower == "system" {
        return Ok(Some(base));
    }
    if lower == "fakedns" {
        return Ok(Some(DnsServer {
            kind: DnsServerKind::Fake,
            ..base
        }));
    }
    if let Some(url) = raw.strip_prefix("https://") {
        return Ok(Some(DnsServer {
            kind: DnsServerKind::Https {
                url: format!("https://{url}"),
            },
            ..base
        }));
    }
    let (kind_tag, rest) = if let Some(r) = raw.strip_prefix("tcp://") {
        ("tcp", r)
    } else if let Some(r) = raw.strip_prefix("udp://") {
        ("udp", r)
    } else if let Some(r) = raw.strip_prefix("tls://") {
        ("tls", r)
    } else {
        ("udp", raw)
    };
    let (host, port) = parse_host_port(rest, 53)?;
    let port = port_override.or(port).unwrap_or(53);
    let kind = match kind_tag {
        "tcp" => DnsServerKind::Tcp { host, port },
        "tls" => DnsServerKind::Tls { host, port },
        _ => DnsServerKind::Udp { host, port },
    };
    Ok(Some(DnsServer { kind, ..base }))
}

fn parse_host_port(s: &str, default_port: u16) -> Result<(String, Option<u16>), String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(format!("invalid IPv6 address '{s}'"));
        };
        let host = rest[..end].to_string();
        let tail = &rest[end + 1..];
        if let Some(p) = tail.strip_prefix(':') {
            let port = p.parse::<u16>().map_err(|_| format!("invalid port '{p}'"))?;
            return Ok((host, Some(port)));
        }
        return Ok((host, Some(default_port)));
    }
    if s.matches(':').count() == 1 {
        if let Some((h, p)) = s.rsplit_once(':') {
            if !p.is_empty() {
                if let Ok(port) = p.parse::<u16>() {
                    return Ok((h.to_string(), Some(port)));
                }
            }
        }
    }
    Ok((s.to_string(), None))
}

async fn resolve_server_addr(host: &str, port: u16) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("resolve DNS server {host}: {e}"))?;
    addrs
        .next()
        .ok_or_else(|| format!("no address for DNS server {host}"))
}

async fn query_kind(
    kind: &DnsServerKind,
    domain: &str,
    qtype: u16,
    client_ip: Option<IpAddr>,
    timeout: Duration,
) -> Result<(Vec<IpAddr>, u32), DnsQueryError> {
    match kind {
        DnsServerKind::Udp { host, port } => {
            let sa = resolve_server_addr(host, *port)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            let q = build_query(domain, qtype, rand_u16(), client_ip);
            let mut resp = udp_exchange(sa, &q, timeout)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            if resp.len() >= 4 && (resp[2] & 0x02) != 0 {
                resp = tcp_exchange(sa, &q, timeout)
                    .await
                    .map_err(|_| DnsQueryError::Other)?;
            }
            parse_response(&resp, &q, qtype)
        }
        DnsServerKind::Tcp { host, port } => {
            let sa = resolve_server_addr(host, *port)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            let q = build_query(domain, qtype, rand_u16(), client_ip);
            let resp = tcp_exchange(sa, &q, timeout)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            parse_response(&resp, &q, qtype)
        }
        DnsServerKind::Tls { host, port } => {
            let sa = resolve_server_addr(host, *port)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            let q = build_query(domain, qtype, rand_u16(), client_ip);
            let resp = dot_exchange(sa, host, *port, &q, timeout)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            parse_response(&resp, &q, qtype)
        }
        DnsServerKind::Https { url } => {
            let q = build_query(domain, qtype, rand_u16(), client_ip);
            let resp = doh_exchange(url, &q, timeout)
                .await
                .map_err(|_| DnsQueryError::Other)?;
            parse_response(&resp, &q, qtype)
        }
        _ => Err(DnsQueryError::Other),
    }
}

fn rand_u16() -> u16 {
    use rand::RngCore;
    (rand::thread_rng().next_u32() & 0xffff) as u16
}

fn encode_qname(name: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        if label.len() > 63 {
            return Err("DNS label too long".to_string());
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

fn build_query(domain: &str, qtype: u16, id: u16, client_ip: Option<IpAddr>) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&(if client_ip.is_some() { 1u16 } else { 0u16 }).to_be_bytes());
    if let Ok(qn) = encode_qname(domain) {
        out.extend_from_slice(&qn);
    } else {
        out.push(0);
    }
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    if let Some(ip) = client_ip {
        let (family, prefix, addr_bytes): (u16, u8, Vec<u8>) = match ip {
            IpAddr::V4(v4) => (1, 24, v4.octets()[..3].to_vec()),
            IpAddr::V6(v6) => (2, 96, v6.octets()[..12].to_vec()),
        };
        let opt_len = 4 + 4 + addr_bytes.len() as u16;
        out.push(0);
        out.extend_from_slice(&41u16.to_be_bytes());
        out.extend_from_slice(&1350u16.to_be_bytes());
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&opt_len.to_be_bytes());
        out.extend_from_slice(&8u16.to_be_bytes());
        out.extend_from_slice(&(4 + addr_bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(&family.to_be_bytes());
        out.push(prefix);
        out.push(0);
        out.extend_from_slice(&addr_bytes);
    }
    out
}

#[derive(Clone, Debug)]
pub struct ParsedQuery {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
    pub raw_question: Vec<u8>,
}

fn skip_name(data: &[u8], mut pos: usize) -> Result<(String, usize), String> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_pos = pos;
    let mut hops = 0usize;
    loop {
        if pos >= data.len() {
            return Err("truncated DNS name".to_string());
        }
        let len = data[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if len & 0xc0 == 0xc0 {
            if pos + 1 >= data.len() {
                return Err("truncated DNS pointer".to_string());
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            let ptr = (((len as usize) & 0x3f) << 8) | data[pos + 1] as usize;
            hops += 1;
            if hops > 32 || ptr >= data.len() {
                return Err("invalid DNS pointer".to_string());
            }
            pos = ptr;
            continue;
        }
        let len = len as usize;
        if len > 63 || pos + 1 + len > data.len() {
            return Err("invalid DNS label".to_string());
        }
        labels.push(String::from_utf8_lossy(&data[pos + 1..pos + 1 + len]).to_string());
        pos += 1 + len;
        if !jumped {
            end_pos = pos;
        }
    }
    Ok((labels.join(".").to_ascii_lowercase(), end_pos))
}

pub fn parse_query(data: &[u8]) -> Result<ParsedQuery, String> {
    if data.len() < 12 {
        return Err("DNS query too short".to_string());
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let qd = u16::from_be_bytes([data[4], data[5]]);
    if qd == 0 {
        return Err("DNS query has no question".to_string());
    }
    let (name, qend) = skip_name(data, 12)?;
    if qend + 4 > data.len() {
        return Err("truncated DNS question".to_string());
    }
    let qtype = u16::from_be_bytes([data[qend], data[qend + 1]]);
    let qclass = u16::from_be_bytes([data[qend + 2], data[qend + 3]]);
    Ok(ParsedQuery {
        id,
        name,
        qtype,
        qclass,
        question_end: qend + 4,
        raw_question: data[12..qend + 4].to_vec(),
    })
}

fn parse_response(data: &[u8], query: &[u8], qtype: u16) -> Result<(Vec<IpAddr>, u32), DnsQueryError> {
    if data.len() < 12 {
        return Err(DnsQueryError::Other);
    }
    if data[2] & 0x80 == 0 {
        return Err(DnsQueryError::Other);
    }
    if query.len() >= 2 && data[0..2] != query[0..2] {
        return Err(DnsQueryError::Other);
    }
    let rcode = data[3] & 0x0f;
    if rcode != 0 {
        return Err(DnsQueryError::RCode(rcode));
    }
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    let an = u16::from_be_bytes([data[6], data[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        let (_, p) = skip_name(data, pos).map_err(|_| DnsQueryError::Other)?;
        pos = p + 4;
        if pos > data.len() {
            return Err(DnsQueryError::Other);
        }
    }
    let mut ips = Vec::new();
    let mut min_ttl = u32::MAX;
    for _ in 0..an {
        let (_, p) = skip_name(data, pos).map_err(|_| DnsQueryError::Other)?;
        pos = p;
        if pos + 10 > data.len() {
            return Err(DnsQueryError::Other);
        }
        let rtype = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ttl = u32::from_be_bytes([data[pos + 4], data[pos + 5], data[pos + 6], data[pos + 7]]);
        let rdlen = u16::from_be_bytes([data[pos + 8], data[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > data.len() {
            return Err(DnsQueryError::Other);
        }
        if rtype == qtype {
            if rtype == 1 && rdlen == 4 {
                let ip = Ipv4Addr::new(data[pos], data[pos + 1], data[pos + 2], data[pos + 3]);
                ips.push(IpAddr::V4(ip));
                min_ttl = min_ttl.min(ttl);
            } else if rtype == 28 && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&data[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(b)));
                min_ttl = min_ttl.min(ttl);
            }
        }
        pos += rdlen;
    }
    if ips.is_empty() {
        return Err(DnsQueryError::EmptyResponse);
    }
    Ok((ips, if min_ttl == u32::MAX { DEFAULT_TTL } else { min_ttl }))
}

pub fn build_response(q: &ParsedQuery, ips: &[IpAddr], rcode: u8, ttl: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + ips.len() * 28);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.extend_from_slice(&(0x8180u16 | (rcode as u16 & 0x0f)).to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    let answers: Vec<&IpAddr> = ips
        .iter()
        .filter(|ip| (q.qtype == 1 && ip.is_ipv4()) || (q.qtype == 28 && ip.is_ipv6()))
        .collect();
    let answer_size = |ip: &IpAddr| -> usize {
        14 + match ip {
            IpAddr::V4(_) => 4,
            IpAddr::V6(_) => 16,
        }
    };
    let mut fit = 0usize;
    let mut used = 12 + q.raw_question.len();
    for ip in &answers {
        let sz = answer_size(ip);
        if used + sz > 65535 {
            break;
        }
        used += sz;
        fit += 1;
    }
    let answers = &answers[..fit];
    out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&q.raw_question);
    for ip in answers {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&q.qtype.to_be_bytes());
        out.extend_from_slice(&q.qclass.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

async fn udp_exchange(server: SocketAddr, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let bind = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("failed to bind DNS UDP socket: {e}"))?;
    sock.connect(server)
        .await
        .map_err(|e| format!("failed to connect DNS UDP {server}: {e}"))?;
    sock.send(query)
        .await
        .map_err(|e| format!("failed to send DNS query: {e}"))?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(timeout, sock.recv(&mut buf))
        .await
        .map_err(|_| format!("DNS UDP timeout to {server}"))?
        .map_err(|e| format!("DNS UDP recv failed: {e}"))?;
    buf.truncate(n);
    Ok(buf)
}

async fn tcp_exchange(server: SocketAddr, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(server))
        .await
        .map_err(|_| format!("DNS TCP timeout to {server}"))?
        .map_err(|e| format!("DNS TCP connect failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    let mut msg = Vec::with_capacity(2 + query.len());
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    stream
        .write_all(&msg)
        .await
        .map_err(|e| format!("DNS TCP write failed: {e}"))?;
    let mut lenb = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut lenb))
        .await
        .map_err(|_| "DNS TCP timeout".to_string())?
        .map_err(|e| format!("DNS TCP read failed: {e}"))?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut resp = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| "DNS TCP timeout".to_string())?
        .map_err(|e| format!("DNS TCP read failed: {e}"))?;
    Ok(resp)
}

async fn tls_connect(
    host: &str,
    server_addr: SocketAddr,
    alpn: Vec<Vec<u8>>,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>, String> {
    crate::transport::ensure_crypto_provider();
    let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(server_addr))
        .await
        .map_err(|_| format!("DNS TLS timeout to {host}"))?
        .map_err(|e| format!("DNS TLS connect failed: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| format!("invalid DNS TLS server name {host}: {e}"))?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("DNS TLS handshake failed: {e}"))
}

async fn dot_exchange(server: SocketAddr, host: &str, port: u16, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let name = if host.is_empty() { "localhost" } else { host };
    let mut stream = tls_connect(name, server, vec![b"dot".to_vec()], timeout).await?;
    let mut msg = Vec::with_capacity(2 + query.len());
    msg.extend_from_slice(&(query.len() as u16).to_be_bytes());
    msg.extend_from_slice(query);
    stream
        .write_all(&msg)
        .await
        .map_err(|e| format!("DoT write failed: {e}"))?;
    let mut lenb = [0u8; 2];
    tokio::time::timeout(timeout, stream.read_exact(&mut lenb))
        .await
        .map_err(|_| format!("DoT timeout on port {port}"))?
        .map_err(|e| format!("DoT read failed: {e}"))?;
    let len = u16::from_be_bytes(lenb) as usize;
    let mut resp = vec![0u8; len];
    tokio::time::timeout(timeout, stream.read_exact(&mut resp))
        .await
        .map_err(|_| "DoT timeout".to_string())?
        .map_err(|e| format!("DoT read failed: {e}"))?;
    Ok(resp)
}

async fn doh_exchange(url: &str, query: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("invalid DoH URL {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/dns-query"),
    };
    let (host, port) = parse_host_port(authority, 443)?;
    let port = port.unwrap_or(443);
    let server_addr = resolve_server_addr(&host, port).await?;
    let tls = tls_connect(&host, server_addr, vec![b"h2".to_vec()], timeout).await?;
    let (mut send, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| format!("DoH h2 handshake failed: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = format!("https://{}{}", authority, path);
    let req = http::Request::builder()
        .method("POST")
        .uri(&uri)
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(())
        .map_err(|e| format!("DoH request build failed: {e}"))?;
    let (resp, mut body_tx) = send
        .send_request(req, false)
        .map_err(|e| format!("DoH send request failed: {e}"))?;
    body_tx
        .send_data(Bytes::copy_from_slice(query), true)
        .map_err(|e| format!("DoH send body failed: {e}"))?;
    let resp = tokio::time::timeout(timeout, resp)
        .await
        .map_err(|_| "DoH response timeout".to_string())?
        .map_err(|e| format!("DoH response failed: {e}"))?;
    if resp.status() != http::StatusCode::OK {
        return Err(format!("DoH status {}", resp.status()));
    }
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("DoH body failed: {e}"))?;
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

pub async fn forward_to(
    network: &str,
    address: &str,
    port: u16,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let host = if address.trim().is_empty() { "127.0.0.1" } else { address.trim() };
    let sa = resolve_server_addr(host, port).await?;
    if network.eq_ignore_ascii_case("tcp") {
        tcp_exchange(sa, query, DNS_TIMEOUT).await
    } else {
        udp_exchange(sa, query, DNS_TIMEOUT).await
    }
}

/// Returns true if the parsed DNS server list references the fake DNS engine or
/// query strategy is explicitly configured. Kept for config validation helpers.
pub fn dns_config_uses_fake(dns: &serde_json::Value) -> bool {
    let mut seen = HashSet::new();
    if let Some(arr) = dns.get("servers").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                seen.insert(s.to_ascii_lowercase());
            } else if let Some(s) = item.get("address").and_then(|v| v.as_str()) {
                seen.insert(s.to_ascii_lowercase());
            }
        }
    }
    seen.contains("fakedns")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(items: &[&str]) -> Vec<IpRule> {
        items.iter().map(|s| parse_ip_rule(s)).collect()
    }

    #[test]
    fn ip_filters_expected_and_unexpected() {
        let ips = || {
            vec![
                "10.0.0.1".parse().unwrap(),
                "10.0.0.2".parse().unwrap(),
                "10.0.0.3".parse().unwrap(),
            ]
        };
        let expect = rules(&["10.0.0.2/32"]);
        assert_eq!(
            filter_server_ips(ips(), &expect, false, &[], false),
            vec!["10.0.0.2".parse::<IpAddr>().unwrap()]
        );
        // "*" in expectedIPs prioritizes matches but keeps original set when none match.
        assert_eq!(
            filter_server_ips(ips(), &expect, true, &[], false),
            vec!["10.0.0.2".parse::<IpAddr>().unwrap()]
        );
        let no_match = rules(&["192.0.2.1/32"]);
        assert_eq!(filter_server_ips(ips(), &no_match, true, &[], false).len(), 3);

        let unexpected = rules(&["10.0.0.2/32"]);
        assert_eq!(
            filter_server_ips(ips(), &[], false, &unexpected, false),
            vec![
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "10.0.0.3".parse::<IpAddr>().unwrap()
            ]
        );
        // "*" in unexpectedIPs de-prioritizes matches, but keeps them if all match.
        assert_eq!(
            filter_server_ips(ips(), &[], false, &unexpected, true),
            vec![
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "10.0.0.3".parse::<IpAddr>().unwrap()
            ]
        );
        let all_unexpected = rules(&["10.0.0.0/24"]);
        assert_eq!(filter_server_ips(ips(), &[], false, &all_unexpected, true).len(), 3);
    }

    #[test]
    fn ecs_option_encoding_ipv4_and_ipv6() {
        let q4 = build_query("example.com", 1, 0x1234, Some("1.2.3.4".parse().unwrap()));
        let ecs4 = [0u8, 8, 0, 7, 0, 1, 24, 0, 1, 2, 3];
        assert!(q4.windows(ecs4.len()).any(|w| w == ecs4));
        let q6 = build_query(
            "example.com",
            1,
            0x1234,
            Some("2001:db8::".parse().unwrap()),
        );
        let ecs6_prefix = [0u8, 8, 0, 16, 0, 2, 96, 0, 0x20, 0x01, 0x0d, 0xb8];
        assert!(q6.windows(ecs6_prefix.len()).any(|w| w == ecs6_prefix));
    }

    #[test]
    fn host_rules_default_to_full_match() {
        let rule = parse_host_domain_rule("Example.COM.");
        assert!(rule.matches("example.com"));
        assert!(!rule.matches("sub.example.com"));
        assert!(!rule.matches("notexample.com"));
        let prefixed = parse_host_domain_rule("domain:example.com");
        assert!(prefixed.matches("sub.example.com"));
    }

    #[test]
    fn system_hosts_parser_handles_comments_and_dots() {
        let parsed = parse_system_hosts(
            "# comment\n127.0.0.1 localhost LocalHost.localdomain # inline\n::1 loop6.\nbad line\n",
        );
        assert_eq!(parsed.len(), 3);
        assert!(parsed.iter().any(|h| h.rule.matches("localhost")));
        assert!(!parsed.iter().any(|h| h.rule.matches("other.localhost")));
        assert!(parsed.iter().any(|h| h.rule.matches("loop6")));
        assert!(parsed.iter().any(|h| h.rule.matches("localhost.localdomain")));
    }

    #[test]
    fn query_strategy_aliases() {
        assert_eq!(strategy_families("UseIPv4"), (true, false));
        assert_eq!(strategy_families("use-ipv6"), (false, true));
        assert_eq!(strategy_families("USE_IP"), (true, true));
        assert_eq!(strategy_families("forceIPv4v6"), (true, true));
    }

    #[test]
    fn query_error_merge_and_rcode_classification() {
        use DnsQueryError::{EmptyResponse, Other, RCode};
        assert_eq!(merge_dns_errors(&[]), EmptyResponse);
        assert_eq!(merge_dns_errors(&[EmptyResponse, EmptyResponse]), EmptyResponse);
        assert_eq!(merge_dns_errors(&[RCode(3), RCode(3)]), RCode(3));
        assert_eq!(merge_dns_errors(&[RCode(3), RCode(2)]), RCode(2));
        assert_eq!(merge_dns_errors(&[RCode(3), EmptyResponse]), RCode(2));
        assert_eq!(merge_dns_errors(&[RCode(0)]), RCode(2));
        assert_eq!(merge_dns_errors(&[Other]), RCode(2));

        let q = parse_query(&build_query("example.com", 1, 0x1234, None)).unwrap();
        let nx = build_response(&q, &[], 3, 60);
        assert_eq!(parse_response(&nx, &[], 1), Err(RCode(3)));
        let empty = build_response(&q, &[], 0, 60);
        assert_eq!(parse_response(&empty, &[], 1), Err(EmptyResponse));
    }
}
