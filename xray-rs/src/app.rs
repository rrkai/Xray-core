use crate::config::{InboundConfig, OutboundConfig, XrayConfig};
use crate::inbound::{parse_inbound_json, start_inbound, InboundSpec};
use crate::net::Network;
use crate::outbound;
use crate::crypto::SsCipherKind;
use crate::proxy::{
    BoxedStream, HttpClientConfig, OutboundProtocol, OutboundSpec, SocksClientConfig, StreamSpec,
};
use crate::relay_buffer::RelayBuffer;
use crate::net::Address;
use crate::router::{RouteContext, RouteDecision, Router};
use crate::sniff::{self, Probe};
use crate::stats::StatsManager;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

fn network_dest_string(network: &str, dest: &crate::net::Destination) -> String {
    let host = match &dest.address {
        Address::Ip(std::net::IpAddr::V4(v4)) => v4.to_string(),
        Address::Ip(std::net::IpAddr::V6(v6)) => format!("[{v6}]"),
        Address::Domain(d) => d.clone(),
    };
    format!("{network}:{host}:{}", dest.port)
}

tokio::task_local! {
    pub(crate) static ACTIVE_CONN_ID: u64;
}

struct ActiveConnEntry {
    inbound_tag: String,
    user: Option<String>,
    cancel: Arc<crate::proxy::ConnectionCancel>,
}

struct ActiveConnRegistry {
    next_id: AtomicU64,
    entries: Mutex<HashMap<u64, ActiveConnEntry>>,
}

impl ActiveConnRegistry {
    fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }
}

pub(crate) struct ActiveConnGuard {
    app: Arc<App>,
    id: u64,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        let mut entries = self.app.connections.entries.lock().unwrap();
        entries.remove(&self.id);
    }
}

async fn sniff_tcp_client(
    cfg: &sniff::SniffingConfig,
    fake_domain: Option<String>,
    prelude: &mut Vec<u8>,
    client: &mut BoxedStream,
) -> Result<Option<sniff::SniffResult>, String> {
    if !cfg.enabled {
        return Ok(None);
    }
    let mut sniff_res = fake_domain.map(|domain| sniff::SniffResult {
        protocol: "fakedns".to_string(),
        domain,
        attrs: HashMap::new(),
    });
    if sniff_res.is_some() || cfg.metadata_only {
        return Ok(sniff_res);
    }
    let mut sniff_buf = prelude.clone();
    if !sniff_buf.is_empty() {
        match sniff::sniff_payload(&sniff_buf) {
            Probe::Found(r) => return Ok(Some(r)),
            Probe::NoClue => return Ok(None),
            Probe::NeedMore => {}
        }
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                prelude.extend_from_slice(&tmp[..n]);
                sniff_buf.extend_from_slice(&tmp[..n]);
                match sniff::sniff_payload(&sniff_buf) {
                    Probe::Found(r) => {
                        sniff_res = Some(r);
                        break;
                    }
                    Probe::NeedMore => {
                        if sniff_buf.len() >= 32767 {
                            break;
                        }
                    }
                    Probe::NoClue => break,
                }
            }
            Ok(Err(e)) => {
                return Err(format!("failed reading sniffed payload: {e}"));
            }
            Err(_) => break,
        }
    }
    Ok(sniff_res)
}

pub struct InboundEntry {
    pub spec: Arc<InboundSpec>,
    pub handles: Vec<JoinHandle<()>>,
    pub raw: Option<crate::pb::xray::core::InboundHandlerConfig>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemStatsPolicy {
    pub inbound_uplink: bool,
    pub inbound_downlink: bool,
    pub outbound_uplink: bool,
    pub outbound_downlink: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct UserStatsPolicy {
    pub user_uplink: bool,
    pub user_downlink: bool,
    pub user_online: bool,
    pub handshake: std::time::Duration,
    pub conn_idle: std::time::Duration,
    pub uplink_only: std::time::Duration,
    pub downlink_only: std::time::Duration,
    pub buffer_size_kb: Option<i32>,
}

impl Default for UserStatsPolicy {
    fn default() -> Self {
        Self {
            user_uplink: false,
            user_downlink: false,
            user_online: false,
            handshake: std::time::Duration::from_secs(60),
            conn_idle: std::time::Duration::from_secs(300),
            uplink_only: std::time::Duration::from_secs(1),
            downlink_only: std::time::Duration::from_secs(1),
            buffer_size_kb: None,
        }
    }
}

impl UserStatsPolicy {
    fn apply_json(&mut self, value: &serde_json::Value) {
        let sec = |name: &str| {
            value
                .get(name)
                .and_then(|v| v.as_u64())
                .map(std::time::Duration::from_secs)
        };
        if let Some(v) = sec("handshake") {
            self.handshake = v;
        }
        if let Some(v) = sec("connIdle") {
            self.conn_idle = v;
        }
        if let Some(v) = sec("uplinkOnly") {
            self.uplink_only = v;
        }
        if let Some(v) = sec("downlinkOnly") {
            self.downlink_only = v;
        }
        if let Some(v) = value.get("bufferSize").and_then(|v| v.as_i64()) {
            self.buffer_size_kb = Some(v.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct PolicyManager {
    pub system: SystemStatsPolicy,
    levels: HashMap<u32, UserStatsPolicy>,
}

impl PolicyManager {
    pub fn from_config(policy: &serde_json::Value) -> Self {
        let sys = policy.get("system");
        let flag = |name: &str| {
            sys.and_then(|v| v.get(name))
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        let system = SystemStatsPolicy {
            inbound_uplink: flag("statsInboundUplink"),
            inbound_downlink: flag("statsInboundDownlink"),
            outbound_uplink: flag("statsOutboundUplink"),
            outbound_downlink: flag("statsOutboundDownlink"),
        };
        let mut levels = HashMap::new();
        if let Some(level_map) = policy.get("levels").and_then(|v| v.as_object()) {
            for (key, value) in level_map {
                let Ok(level) = key.parse::<u32>() else {
                    continue;
                };
                let lflag = |name: &str| {
                    value
                        .get(name)
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                };
                let mut pol = UserStatsPolicy {
                    user_uplink: lflag("statsUserUplink"),
                    user_downlink: lflag("statsUserDownlink"),
                    user_online: lflag("statsUserOnline"),
                    ..UserStatsPolicy::default()
                };
                pol.apply_json(value);
                levels.insert(level, pol);
            }
        }
        Self { system, levels }
    }

    pub fn user_policy(&self, level: u32) -> UserStatsPolicy {
        self.levels.get(&level).copied().unwrap_or_default()
    }

    pub fn register_inbound(&self, stats: &StatsManager, tag: &str) {
        if tag.is_empty() {
            return;
        }
        if self.system.inbound_uplink {
            stats.counter(&format!("inbound>>>{tag}>>>traffic>>>uplink"));
        }
        if self.system.inbound_downlink {
            stats.counter(&format!("inbound>>>{tag}>>>traffic>>>downlink"));
        }
    }

    pub fn register_outbound(&self, stats: &StatsManager, tag: &str) {
        if tag.is_empty() {
            return;
        }
        if self.system.outbound_uplink {
            stats.counter(&format!("outbound>>>{tag}>>>traffic>>>uplink"));
        }
        if self.system.outbound_downlink {
            stats.counter(&format!("outbound>>>{tag}>>>traffic>>>downlink"));
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct TrafficCounters {
    in_up: Option<Arc<AtomicI64>>,
    in_down: Option<Arc<AtomicI64>>,
    out_up: Option<Arc<AtomicI64>>,
    out_down: Option<Arc<AtomicI64>>,
    user_up: Option<Arc<AtomicI64>>,
    user_down: Option<Arc<AtomicI64>>,
}

impl TrafficCounters {
    pub(crate) fn new(
        app: &App,
        inbound_tag: &str,
        outbound_tag: Option<&str>,
        user: Option<&str>,
        level: u32,
    ) -> Self {
        let policy = &app.policy;
        let user_policy = policy.user_policy(level);
        let email = user.filter(|u| !u.is_empty());
        let mut counters = Self::default();
        if policy.system.inbound_uplink && !inbound_tag.is_empty() {
            counters.in_up = Some(
                app.stats
                    .counter(&format!("inbound>>>{inbound_tag}>>>traffic>>>uplink")),
            );
        }
        if policy.system.inbound_downlink && !inbound_tag.is_empty() {
            counters.in_down = Some(
                app.stats
                    .counter(&format!("inbound>>>{inbound_tag}>>>traffic>>>downlink")),
            );
        }
        if let Some(tag) = outbound_tag.filter(|t| !t.is_empty()) {
            if policy.system.outbound_uplink {
                counters.out_up = Some(
                    app.stats
                        .counter(&format!("outbound>>>{tag}>>>traffic>>>uplink")),
                );
            }
            if policy.system.outbound_downlink {
                counters.out_down = Some(
                    app.stats
                        .counter(&format!("outbound>>>{tag}>>>traffic>>>downlink")),
                );
            }
        }
        if let Some(email) = email {
            if user_policy.user_uplink {
                counters.user_up = Some(
                    app.stats
                        .counter(&format!("user>>>{email}>>>traffic>>>uplink")),
                );
            }
            if user_policy.user_downlink {
                counters.user_down = Some(
                    app.stats
                        .counter(&format!("user>>>{email}>>>traffic>>>downlink")),
                );
            }
        }
        counters
    }

    pub(crate) fn add_up(&self, n: i64) {
        if n == 0 {
            return;
        }
        for c in [&self.in_up, &self.out_up, &self.user_up].into_iter().flatten() {
            c.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_down(&self, n: i64) {
        if n == 0 {
            return;
        }
        for c in [&self.in_down, &self.out_down, &self.user_down]
            .into_iter()
            .flatten()
        {
            c.fetch_add(n, Ordering::Relaxed);
        }
    }
}

pub struct App {
    pub config: XrayConfig,
    pub dns: Arc<crate::dns::DnsResolver>,
    pub policy: PolicyManager,
    pub stats: Arc<StatsManager>,
    pub router: Arc<Router>,
    pub observatory: Arc<crate::observatory::Observatory>,
    pub inbounds: RwLock<HashMap<String, InboundEntry>>,
    pub outbounds: RwLock<HashMap<String, Arc<OutboundSpec>>>,
    pub outbound_order: RwLock<Vec<String>>,
    pub raw_outbounds: RwLock<HashMap<String, crate::pb::xray::core::OutboundHandlerConfig>>,
    pub reverse_portals: RwLock<HashMap<String, Arc<crate::reverse::ReversePortal>>>,
    pub reverse_bridge_handles: RwLock<HashMap<String, JoinHandle<()>>>,
    pub start_time: Instant,
    pub routing_stats_tx: tokio::sync::broadcast::Sender<(RouteContext, String)>,
    pub(crate) connections: ActiveConnRegistry,
}

impl App {
    pub(crate) fn register_connection(
        self: &Arc<Self>,
        inbound_tag: &str,
    ) -> (u64, Arc<crate::proxy::ConnectionCancel>, ActiveConnGuard) {
        let id = self.connections.next_id.fetch_add(1, Ordering::Relaxed);
        let cancel = crate::proxy::ConnectionCancel::new();
        let mut entries = self.connections.entries.lock().unwrap();
        entries.insert(
            id,
            ActiveConnEntry {
                inbound_tag: inbound_tag.to_string(),
                user: None,
                cancel: cancel.clone(),
            },
        );
        let guard = ActiveConnGuard {
            app: self.clone(),
            id,
        };
        (id, cancel, guard)
    }

    pub(crate) fn connection_cancel(&self, id: u64) -> Option<Arc<crate::proxy::ConnectionCancel>> {
        self.connections
            .entries
            .lock()
            .unwrap()
            .get(&id)
            .map(|e| e.cancel.clone())
    }

    pub(crate) fn set_connection_user(&self, id: u64, user: Option<&str>) {
        let Some(user) = user.filter(|u| !u.is_empty()) else {
            return;
        };
        let mut entries = self.connections.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(&id) {
            entry.user = Some(user.to_string());
        }
    }

    pub(crate) fn close_inbound_connections(&self, tag: &str) {
        let cancels: Vec<_> = {
            let entries = self.connections.entries.lock().unwrap();
            entries
                .values()
                .filter(|e| e.inbound_tag == tag)
                .map(|e| e.cancel.clone())
                .collect()
        };
        for cancel in cancels {
            cancel.cancel();
        }
    }

    pub(crate) fn close_user_connections(&self, tag: &str, email: &str) {
        let cancels: Vec<_> = {
            let entries = self.connections.entries.lock().unwrap();
            entries
                .values()
                .filter(|e| e.inbound_tag == tag && e.user.as_deref() == Some(email))
                .map(|e| e.cancel.clone())
                .collect()
        };
        for cancel in cancels {
            cancel.cancel();
        }
    }

    pub async fn pick_route(&self, ctx: &RouteContext) -> Result<RouteDecision, String> {
        let decision = self.router.pick_route_async(ctx).await?;
        if self.routing_stats_tx.receiver_count() > 0 {
            let _ = self
                .routing_stats_tx
                .send((ctx.clone(), decision.outbound_tag.clone()));
        }
        Ok(decision)
    }

    pub async fn build(
        config: XrayConfig,
        extra_inbounds: Vec<InboundSpec>,
        extra_outbounds: Vec<OutboundSpec>,
    ) -> Result<Arc<Self>, String> {
        let mut outbounds: Vec<OutboundSpec> = Vec::new();
        let mut seen_tags = std::collections::HashSet::new();
        for cfg in &config.outbounds {
            let ob = parse_outbound_json(cfg)?;
            if !ob.tag.is_empty() && !seen_tags.insert(ob.tag.clone()) {
                return Err(format!("duplicate outbound tag {}", ob.tag));
            }
            outbounds.push(ob);
        }
        for ob in extra_outbounds {
            if !ob.tag.is_empty() && !seen_tags.insert(ob.tag.clone()) {
                return Err(format!("duplicate outbound tag {}", ob.tag));
            }
            outbounds.push(ob);
        }
        let config_outbound_len = config.outbounds.len();
        let mut outbound_order: Vec<String> = outbounds.iter().map(|o| o.tag.clone()).collect();
        let default_outbound = outbound_order.first().cloned();
        let router = Router::new(&config.routing, default_outbound, outbound_order.clone())?;
        let dns = crate::dns::DnsResolver::from_config(&config.dns, &config.fakedns)?;
        router.set_resolver(dns.clone());
        let observatory = crate::observatory::Observatory::from_config(
            &config.observatory,
            &config.burst_observatory,
        );
        router.set_observatory(observatory.clone());

        let mut outbound_map = HashMap::new();
        let mut raw_outbounds = HashMap::new();
        for (idx, cfg_ob) in config.outbounds.iter().enumerate() {
            if let Some(ob) = outbounds.get(idx) {
                if let Ok(raw) = crate::config_proto::outbound_handler_from_config(cfg_ob) {
                    raw_outbounds.insert(ob.tag.clone(), raw);
                } else {
                    crate::log_warning!(
                        "failed to encode outbound {} proto config for API listing",
                        ob.tag
                    );
                }
            }
        }
        let _ = config_outbound_len;
        for mut ob in outbounds {
            ob.resolver = Some(dns.clone());
            if !raw_outbounds.contains_key(&ob.tag) {
                if let Ok(raw) = crate::config_proto::outbound_spec_to_handler(&ob) {
                    raw_outbounds.insert(ob.tag.clone(), raw);
                } else {
                    crate::log_warning!(
                        "failed to encode outbound {} proto config for API listing",
                        ob.tag
                    );
                }
            }
            outbound_map.insert(ob.tag.clone(), Arc::new(ob));
        }

        let mut inbound_specs: Vec<InboundSpec> = Vec::new();
        let mut raw_inbounds: HashMap<String, crate::pb::xray::core::InboundHandlerConfig> =
            HashMap::new();
        for cfg in &config.inbounds {
            let spec = parse_inbound_json(cfg)?;
            if let Ok(raw) = crate::config_proto::inbound_handler_from_config(cfg) {
                raw_inbounds.insert(spec.tag.clone(), raw);
            }
            inbound_specs.push(spec);
        }
        inbound_specs.extend(extra_inbounds);

        let mut inbound_seen = std::collections::HashSet::new();
        for spec in &inbound_specs {
            if spec.tag.is_empty() {
                return Err("inbound tag cannot be empty".to_string());
            }
            if !inbound_seen.insert(spec.tag.clone()) {
                return Err(format!("duplicate inbound tag {}", spec.tag));
            }
            if spec.ports.is_empty() && spec.listen_unix.is_none() {
                return Err(format!("inbound {} has no port", spec.tag));
            }
        }
        // Keep declarations order deterministic.
        outbound_order.retain(|t| !t.is_empty());
        let policy = PolicyManager::from_config(&config.policy);

        let app = Arc::new(Self {
            config,
            dns,
            policy,
            stats: Arc::new(StatsManager::new()),
            router: Arc::new(router),
            observatory: observatory.clone(),
            inbounds: RwLock::new(HashMap::new()),
            outbounds: RwLock::new(outbound_map),
            outbound_order: RwLock::new(outbound_order),
            raw_outbounds: RwLock::new(raw_outbounds),
            reverse_portals: RwLock::new(HashMap::new()),
            reverse_bridge_handles: RwLock::new(HashMap::new()),
            start_time: Instant::now(),
            routing_stats_tx: tokio::sync::broadcast::channel(64).0,
            connections: ActiveConnRegistry::new(),
        });
        for tag in app.outbound_order.read().unwrap().clone() {
            app.policy.register_outbound(&app.stats, &tag);
        }
        for spec in &inbound_specs {
            app.policy.register_inbound(&app.stats, &spec.tag);
        }

        for spec in inbound_specs {
            let raw = raw_inbounds.remove(&spec.tag).or_else(|| {
                crate::config_proto::inbound_spec_to_handler(&spec)
                    .map_err(|_| ())
                    .ok()
            });
            if raw.is_none() {
                crate::log_warning!(
                    "failed to encode inbound {} proto config for API listing",
                    spec.tag
                );
            }
            let handles = start_inbound(&app, Arc::new(spec.clone())).await?;
            app.inbounds.write().unwrap().insert(
                spec.tag.clone(),
                InboundEntry {
                    spec: Arc::new(spec),
                    handles,
                    raw,
                },
            );
        }
        app.start_reverse_bridges();
        crate::observatory::start(app.clone(), observatory);
        Ok(app)
    }

    pub async fn add_runtime_inbound(
        self: &Arc<Self>,
        spec: InboundSpec,
        raw: Option<crate::pb::xray::core::InboundHandlerConfig>,
    ) -> Result<(), String> {
        if spec.tag.is_empty() {
            return Err("inbound tag cannot be empty".to_string());
        }
        {
            let inbounds = self.inbounds.read().unwrap();
            if inbounds.contains_key(&spec.tag) {
                return Err(format!("inbound tag {} already exists", spec.tag));
            }
        }
        self.policy.register_inbound(&self.stats, &spec.tag);
        let raw = raw.or_else(|| crate::config_proto::inbound_spec_to_handler(&spec).ok());
        let handles = start_inbound(self, Arc::new(spec.clone())).await?;
        let mut inbounds = self.inbounds.write().unwrap();
        if inbounds.contains_key(&spec.tag) {
            for h in handles {
                h.abort();
            }
            return Err(format!("inbound tag {} already exists", spec.tag));
        }
        inbounds.insert(
            spec.tag.clone(),
            InboundEntry {
                spec: Arc::new(spec),
                handles,
                raw,
            },
        );
        Ok(())
    }

    pub fn remove_inbound(&self, tag: &str) -> Result<(), String> {
        let entry = self
            .inbounds
            .write()
            .unwrap()
            .remove(tag)
            .ok_or_else(|| format!("inbound {tag} not found"))?;
        self.close_inbound_connections(tag);
        for h in entry.handles {
            h.abort();
        }
        self.stats
            .remove_counters_with_prefix(&format!("inbound>>>{tag}>>>"));
        Ok(())
    }

    pub fn add_runtime_outbound(
        self: &Arc<Self>,
        spec: OutboundSpec,
        raw: Option<crate::pb::xray::core::OutboundHandlerConfig>,
    ) -> Result<(), String> {
        if spec.tag.is_empty() {
            return Err("outbound tag cannot be empty".to_string());
        }
        {
            let outbounds = self.outbounds.read().unwrap();
            if outbounds.contains_key(&spec.tag) {
                return Err(format!("outbound tag {} already exists", spec.tag));
            }
        }
        let tag = spec.tag.clone();
        let mut spec = spec;
        spec.resolver = Some(self.dns.clone());
        let raw = raw.or_else(|| crate::config_proto::outbound_spec_to_handler(&spec).ok());
        self.outbounds.write().unwrap().insert(tag.clone(), Arc::new(spec));
        if let Some(raw) = raw {
            self.raw_outbounds.write().unwrap().insert(tag.clone(), raw);
        }
        self.policy.register_outbound(&self.stats, &tag);
        let tags = {
            let mut order = self.outbound_order.write().unwrap();
            order.push(tag.clone());
            order.clone()
        };
        self.router.set_outbound_tags(tags);
        if self.router.default_outbound().is_none() {
            self.router.set_default_outbound(Some(tag.clone()));
        }
        self.start_reverse_bridge_for_tag(&tag);
        Ok(())
    }

    pub fn remove_outbound(&self, tag: &str) -> Result<(), String> {
        let removed = self.outbounds.write().unwrap().remove(tag);
        if removed.is_none() {
            return Err(format!("outbound {tag} not found"));
        }
        if let Some(h) = self.reverse_bridge_handles.write().unwrap().remove(tag) {
            h.abort();
        }
        self.raw_outbounds.write().unwrap().remove(tag);
        self.stats
            .remove_counters_with_prefix(&format!("outbound>>>{tag}>>>"));
        let tags = {
            let mut order = self.outbound_order.write().unwrap();
            order.retain(|t| t != tag);
            order.clone()
        };
        self.router.set_outbound_tags(tags);
        if self.router.default_outbound().as_deref() == Some(tag) {
            self.router.set_default_outbound(None);
        }
        Ok(())
    }

    pub fn get_outbound(&self, tag: &str) -> Option<Arc<OutboundSpec>> {
        self.outbounds.read().unwrap().get(tag).cloned()
    }

    pub fn outbound_tags(&self) -> Vec<String> {
        self.outbound_order.read().unwrap().clone()
    }

    pub fn get_reverse_portal(&self, tag: &str) -> Option<Arc<crate::reverse::ReversePortal>> {
        self.reverse_portals.read().unwrap().get(tag).cloned()
    }

    pub fn get_or_create_reverse_portal(
        self: &Arc<Self>,
        tag: &str,
    ) -> Result<Arc<crate::reverse::ReversePortal>, String> {
        if tag.is_empty() {
            return Err("reverse portal tag is empty".to_string());
        }
        if let Some(portal) = self.get_reverse_portal(tag) {
            return Ok(portal);
        }
        if self.outbounds.read().unwrap().contains_key(tag) {
            return Err(format!(
                "reverse: outbound {tag} already exists and is not a reverse portal"
            ));
        }
        let mut portals = self.reverse_portals.write().unwrap();
        if let Some(portal) = portals.get(tag) {
            return Ok(portal.clone());
        }
        let portal = crate::reverse::ReversePortal::new(tag.to_string());
        portals.insert(tag.to_string(), portal.clone());
        Ok(portal)
    }

    pub async fn handle_reverse_inbound(
        self: &Arc<Self>,
        tag: &str,
        stream: BoxedStream,
    ) -> Result<(), String> {
        let portal = self.get_or_create_reverse_portal(tag)?;
        let worker = crate::reverse::PortalMuxWorker::spawn(stream);
        portal.add_worker(worker.clone());
        worker.start_control();
        worker.wait_closed().await;
        portal.remove_worker(&worker);
        Ok(())
    }

    pub(crate) fn start_reverse_bridges(self: &Arc<Self>) {
        let specs: Vec<Arc<OutboundSpec>> =
            self.outbounds.read().unwrap().values().cloned().collect();
        for spec in specs {
            if let OutboundProtocol::Vless(cfg) = &spec.protocol {
                if cfg.reverse.is_some() {
                    self.start_reverse_bridge_for_spec(spec.clone());
                }
            }
        }
    }

    fn start_reverse_bridge_for_tag(self: &Arc<Self>, tag: &str) {
        let Some(spec) = self.get_outbound(tag) else {
            return;
        };
        if let OutboundProtocol::Vless(cfg) = &spec.protocol {
            if cfg.reverse.is_some() {
                self.start_reverse_bridge_for_spec(spec);
            }
        }
    }

    fn start_reverse_bridge_for_spec(self: &Arc<Self>, spec: Arc<OutboundSpec>) {
        let OutboundProtocol::Vless(cfg) = &spec.protocol else {
            return;
        };
        let Some(reverse) = cfg.reverse.clone() else {
            return;
        };
        let tag = spec.tag.clone();
        let mut handles = self.reverse_bridge_handles.write().unwrap();
        if handles.contains_key(&tag) {
            return;
        }
        let handle = crate::reverse::spawn_bridge(self.clone(), reverse.tag.clone(), cfg.clone(), spec.clone());
        handles.insert(tag, handle);
    }

    pub fn user_level(&self, inbound_tag: &str, email: &str) -> u32 {
        let inbounds = self.inbounds.read().unwrap();
        let Some(entry) = inbounds.get(inbound_tag) else {
            return 0;
        };
        match &entry.spec.protocol {
            crate::inbound::InboundProtocol::Vless(v) => v
                .users
                .find(|u| u.email == email)
                .map(|u| u.level)
                .unwrap_or(0),
            crate::inbound::InboundProtocol::Trojan(t) => t
                .users
                .find(|u| u.email == email)
                .map(|u| u.level)
                .unwrap_or(0),
            crate::inbound::InboundProtocol::Shadowsocks(s) => s
                .users
                .find(|u| u.email == email)
                .map(|u| u.level)
                .unwrap_or(0),
            crate::inbound::InboundProtocol::Vmess(v) => v
                .users
                .find(|u| u.email == email)
                .map(|u| u.level)
                .unwrap_or(0),
            crate::inbound::InboundProtocol::Socks(s) => s.user_level,
            crate::inbound::InboundProtocol::Http(h) => h.user_level,
            crate::inbound::InboundProtocol::Dokodemo(d) => d.user_level,
        }
    }

    pub(crate) fn sniffing_for(&self, inbound_tag: &str) -> crate::sniff::SniffingConfig {
        self.inbounds
            .read()
            .unwrap()
            .get(inbound_tag)
            .map(|e| e.spec.sniffing.clone())
            .unwrap_or_default()
    }

    pub async fn handle_tcp(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_protocol: &str,
        user: Option<String>,
        src: SocketAddr,
        local: SocketAddr,
        vless_route: u16,
        target: crate::net::Destination,
        client: BoxedStream,
        prelude: Vec<u8>,
    ) {
        let src_ip = src.ip();
        let route_level = user
            .as_deref()
            .map(|email| self.user_level(inbound_tag, email))
            .or_else(|| {
                let inbounds = self.inbounds.read().unwrap();
                match inbounds.get(inbound_tag).map(|e| &e.spec.protocol) {
                    Some(crate::inbound::InboundProtocol::Socks(s)) => Some(s.user_level),
                    Some(crate::inbound::InboundProtocol::Http(h)) => Some(h.user_level),
                    Some(crate::inbound::InboundProtocol::Dokodemo(d)) => Some(d.user_level),
                    _ => None,
                }
            });
        let level = route_level.unwrap_or(0);
        let online_policy = self.policy.user_policy(level);
        let _online_guard = user
            .as_ref()
            .filter(|email| !email.is_empty() && online_policy.user_online)
            .map(|email| {
                let map = self.stats.online_map(&format!("user>>>{email}>>>online"));
                crate::stats::OnlineIpGuard::new(map, src_ip.to_string())
            });
        let existing_id = ACTIVE_CONN_ID.try_with(|id| *id).ok();
        let (conn_id, local_guard, cancel) = match existing_id {
            Some(id) => (id, None, self.connection_cancel(id)),
            None => {
                let (id, cancel, guard) = self.register_connection(inbound_tag);
                (id, Some(guard), Some(cancel))
            }
        };
        if let Some(email) = user.as_deref() {
            self.set_connection_user(conn_id, Some(email));
        }
        let result = if let Some(cancel) = cancel {
            let relay = self.relay_tcp(
                inbound_tag,
                inbound_protocol,
                user.as_deref(),
                route_level,
                src,
                local,
                vless_route,
                target,
                client,
                prelude,
            );
            tokio::select! {
                r = relay => r,
                _ = cancel.cancelled() => Err("connection closed".to_string()),
            }
        } else {
            self.relay_tcp(
                inbound_tag,
                inbound_protocol,
                user.as_deref(),
                route_level,
                src,
                local,
                vless_route,
                target,
                client,
                prelude,
            )
            .await
        };
        drop(local_guard);
        if let Err(err) = result {
            crate::log_debug!("inbound {} connection from {} ended: {}", inbound_tag, src, err);
        }
    }

    async fn relay_tcp(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_protocol: &str,
        user: Option<&str>,
        route_level: Option<u32>,
        src: SocketAddr,
        local: SocketAddr,
        vless_route: u16,
        mut target: crate::net::Destination,
        mut client: BoxedStream,
        mut prelude: Vec<u8>,
    ) -> Result<(), String> {
        let original_target = Some(network_dest_string("tcp", &target));
        let mut route_target = None;
        let sniff_cfg = self.sniffing_for(inbound_tag);
        let fake_domain = if sniff_cfg.enabled {
            match &target.address {
                Address::Ip(ip) => self
                    .dns
                    .fake_dns()
                    .and_then(|f| f.domain_for_ip(*ip)),
                Address::Domain(_) => None,
            }
        } else {
            None
        };
        let sniff_res = sniff_tcp_client(
            &sniff_cfg,
            fake_domain,
            &mut prelude,
            &mut client,
        )
        .await?;

        let target_ips = match &target.address {
            Address::Ip(ip) => vec![*ip],
            Address::Domain(_) => Vec::new(),
        };
        let mut domain = target.address.domain().map(|s| s.to_string());
        let mut protocol = Some(inbound_protocol.to_string());
        let mut attrs: HashMap<String, String> = HashMap::new();
        if let Some(res) = &sniff_res {
            protocol = Some(res.protocol.clone());
            attrs.extend(res.attrs.clone());
            if sniff_cfg.should_override(&res.protocol, &res.domain, &target) {
                domain = Some(res.domain.clone());
                crate::log_debug!(
                    "sniffed {} domain {} on inbound {}",
                    res.protocol,
                    res.domain,
                    inbound_tag
                );
                if sniff_cfg.route_only {
                    if res.protocol != "fakedns" && res.protocol != "fakedns+others" {
                        let sniffed = crate::net::Destination::new(
                            Address::Domain(res.domain.clone()),
                            target.port,
                        );
                        route_target = Some(network_dest_string("tcp", &sniffed));
                    }
                } else {
                    target.address = Address::Domain(res.domain.clone());
                }
            }
        }
        let mut ctx = RouteContext {
            inbound_tag: inbound_tag.to_string(),
            network: Some(Network::Tcp),
            source_ips: vec![src.ip()],
            target_ips,
            resolved_target_ips: Vec::new(),
            local_ips: vec![local.ip()],
            source_port: src.port(),
            target_port: target.port,
            local_port: local.port(),
            vless_route,
            target_domain: domain,
            protocol,
            user: user.map(|s| s.to_string()),
            attrs,
            inbound_name: Some(inbound_protocol.to_string()),
            level: route_level,
            original_target,
            route_target,
        };
        let mut decision = self.pick_route(&ctx).await?;
        let level = route_level.unwrap_or(0);
        let mut loopback_depth = 0u8;
        let log_accepted = |target: &crate::net::Destination,
                            inbound_tag: &str,
                            outbound_tag: &str| {
            let email = user
                .filter(|u| !u.is_empty())
                .map(|u| format!(" email: {u}"))
                .unwrap_or_default();
            crate::logging::access_log(&format!(
                "from {} accepted tcp:{} [{} >> {}]{}",
                src, target, inbound_tag, outbound_tag, email
            ));
        };
        let (mut server, counters) = loop {
            if crate::metrics::is_routed_tag(self, &decision.outbound_tag) {
                crate::metrics::serve_routed_stream(self.clone(), client, prelude).await;
                return Ok(());
            }
            if let Some(portal) = self.get_reverse_portal(&decision.outbound_tag) {
                let counters = TrafficCounters::new(
                    self,
                    inbound_tag,
                    Some(&decision.outbound_tag),
                    user,
                    level,
                );
                log_accepted(&target, &ctx.inbound_tag, &decision.outbound_tag);
                let server = portal.open_tcp(&target, src, local)?;
                break (server, counters);
            }
            let outbound = self
                .get_outbound(&decision.outbound_tag)
                .ok_or_else(|| format!("outbound {} not found", decision.outbound_tag))?;
            if let OutboundProtocol::Loopback(lb) = &outbound.protocol {
                if loopback_depth >= 8 {
                    return Err("loopback/dialerProxy chain is too deep".to_string());
                }
                loopback_depth += 1;
                ctx.inbound_tag = lb.inbound_tag.clone();
                ctx.network = Some(Network::Tcp);
                ctx.target_ips = match &target.address {
                    Address::Ip(ip) => vec![*ip],
                    Address::Domain(_) => Vec::new(),
                };
                ctx.resolved_target_ips.clear();
                ctx.target_port = target.port;
                ctx.target_domain = target.address.domain().map(|s| s.to_string());
                ctx.original_target = Some(network_dest_string("tcp", &target));
                ctx.route_target = None;
                if lb.sniffing.enabled {
                    let fake_domain = match &target.address {
                        Address::Ip(ip) => self
                            .dns
                            .fake_dns()
                            .and_then(|f| f.domain_for_ip(*ip)),
                        Address::Domain(_) => None,
                    };
                    if let Some(res) = sniff_tcp_client(
                        &lb.sniffing,
                        fake_domain,
                        &mut prelude,
                        &mut client,
                    )
                    .await?
                    {
                        ctx.protocol = Some(res.protocol.clone());
                        ctx.attrs.extend(res.attrs.clone());
                        if lb.sniffing.should_override(&res.protocol, &res.domain, &target) {
                            ctx.target_domain = Some(res.domain.clone());
                            crate::log_debug!(
                                "sniffed {} domain {} on loopback outbound {}",
                                res.protocol,
                                res.domain,
                                outbound.tag
                            );
                            if lb.sniffing.route_only {
                                if res.protocol != "fakedns" && res.protocol != "fakedns+others" {
                                    let sniffed = crate::net::Destination::new(
                                        Address::Domain(res.domain.clone()),
                                        target.port,
                                    );
                                    ctx.route_target =
                                        Some(network_dest_string("tcp", &sniffed));
                                }
                            } else {
                                target.address = Address::Domain(res.domain.clone());
                            }
                        }
                    }
                }
                decision = self.pick_route(&ctx).await?;
                continue;
            }
            let counters =
                TrafficCounters::new(self, inbound_tag, Some(&outbound.tag), user, level);
            log_accepted(&target, &ctx.inbound_tag, &outbound.tag);
            let level_policy = self.policy.user_policy(level);
            let dial_timeout = if level_policy.handshake.is_zero() {
                std::time::Duration::from_secs(60)
            } else {
                level_policy.handshake
            };
            let server = tokio::time::timeout(
                dial_timeout,
                outbound::dial_with_ctx(
                    &outbound,
                    &target,
                    Some(inbound_protocol),
                    Some(self),
                    Some(&ctx),
                ),
            )
            .await
            .map_err(|_| "handshake timeout".to_string())??;
            break (server, counters);
        };
        if !prelude.is_empty() {
            server.write_all(&prelude).await.map_err(|e| e.to_string())?;
            counters.add_up(prelude.len() as i64);
        }

        let level_policy = self.policy.user_policy(level);
        relay_tcp_streams(&mut client, &mut server, &counters, &level_policy).await?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
const SPLICE_CHUNK: usize = 64 * 1024;

#[cfg(target_os = "linux")]
struct SpliceDirection {
    pipe_r: std::os::fd::OwnedFd,
    pipe_w: std::os::fd::OwnedFd,
    bytes: usize,
}

#[cfg(target_os = "linux")]
fn plain_tcp(stream: &BoxedStream) -> Option<&tokio::net::TcpStream> {
    crate::proxy::unwrap_tcp_stream(stream)
}

#[cfg(target_os = "linux")]
fn splice_read_source(stream: &BoxedStream) -> Option<&tokio::net::TcpStream> {
    if let Some(tcp) = crate::proxy::unwrap_tcp_stream(stream) {
        return Some(tcp);
    }
    let any = stream.as_any();
    if let Some(vision) = any.downcast_ref::<crate::proto::vision::VisionStream>() {
        return vision.raw_tcp_stream_read();
    }
    if let Some(cancelable) = any.downcast_ref::<crate::proxy::CancelableStream>() {
        return splice_read_source(cancelable.inner());
    }
    None
}

#[cfg(target_os = "linux")]
fn splice_write_sink(stream: &BoxedStream) -> Option<&tokio::net::TcpStream> {
    if let Some(tcp) = crate::proxy::unwrap_tcp_stream(stream) {
        return Some(tcp);
    }
    let any = stream.as_any();
    if let Some(vision) = any.downcast_ref::<crate::proto::vision::VisionStream>() {
        return vision.raw_tcp_stream_write();
    }
    if let Some(cancelable) = any.downcast_ref::<crate::proxy::CancelableStream>() {
        return splice_write_sink(cancelable.inner());
    }
    None
}

async fn relay_tcp_streams(
    client: &mut BoxedStream,
    server: &mut BoxedStream,
    counters: &TrafficCounters,
    policy: &UserStatsPolicy,
) -> Result<(), String> {
    relay_plain(client, server, counters, policy).await
}

async fn relay_plain(
    client: &mut BoxedStream,
    server: &mut BoxedStream,
    counters: &TrafficCounters,
    policy: &UserStatsPolicy,
) -> Result<(), String> {
    use std::future::Future;
    use std::task::Poll;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    let conn_idle = policy.conn_idle;
    let timer_coalesce = std::cmp::min(std::time::Duration::from_secs(1), conn_idle / 4);
    let mut timeout_mode: u8 = 0;
    let now = tokio::time::Instant::now();
    let mut timeout_deadline = now + conn_idle;
    let mut last_timer_reset = now;
    let sleep = tokio::time::sleep_until(timeout_deadline);
    tokio::pin!(sleep);
    let mut c2s = RelayBuffer::for_policy(policy.buffer_size_kb);
    let mut c2s_off = 0usize;
    let mut c2s_len = 0usize;
    let mut s2c = RelayBuffer::for_policy(policy.buffer_size_kb);
    let mut s2c_off = 0usize;
    let mut s2c_len = 0usize;
    let mut c_eof = false;
    let mut s_eof = false;
    let mut c_shut = false;
    let mut s_shut = false;
    #[cfg(target_os = "linux")]
    let mut up_splice: Option<SpliceDirection> = None;
    #[cfg(target_os = "linux")]
    let mut down_splice: Option<SpliceDirection> = None;
    let mut up_flush_dirty = false;
    let mut down_flush_dirty = false;

    futures_util::future::poll_fn(|cx| -> Poll<Result<(), String>> {
        let mut budget = 32usize;
        loop {
            if budget == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            budget -= 1;
            let mut progressed = false;

            let mut up_spliced = false;
            #[cfg(target_os = "linux")]
            {
                if up_splice.is_none()
                    && c2s_off == c2s_len
                    && !c_eof
                    && splice_read_source(&*client).is_some()
                    && plain_tcp(&*server).is_some()
                {
                    match make_nonblocking_pipe() {
                        Ok((pipe_r, pipe_w)) => {
                            up_splice = Some(SpliceDirection {
                                pipe_r,
                                pipe_w,
                                bytes: 0,
                            });
                            c2s.reset();
                            progressed = true;
                        }
                        Err(e) => return Poll::Ready(Err(e.to_string())),
                    }
                }
                if let Some(dir) = up_splice.as_mut() {
                    use std::os::fd::AsRawFd;
                    up_spliced = true;
                    while dir.bytes > 0 {
                        let sample = {
                            let tcp = match plain_tcp(&*server) {
                                Some(tcp) => tcp,
                                None => {
                                    return Poll::Ready(Err(
                                        "splice target socket unavailable".to_string()
                                    ))
                                }
                            };
                            poll_splice_pipe_to_tcp(
                                tcp,
                                dir.pipe_r.as_raw_fd(),
                                dir.bytes,
                                cx,
                            )
                        };
                        match sample {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err("splice wrote zero bytes".to_string()))
                            }
                            Poll::Ready(Ok(n)) => {
                                dir.bytes -= n;
                                counters.add_up(n as i64);
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(e.to_string()))
                            }
                            Poll::Pending => break,
                        }
                    }
                    if !c_eof && dir.bytes == 0 {
                        let sample = {
                            let tcp = match splice_read_source(&*client) {
                                Some(tcp) => tcp,
                                None => {
                                    return Poll::Ready(Err(
                                        "splice source socket unavailable".to_string()
                                    ))
                                }
                            };
                            poll_splice_tcp_to_pipe(
                                tcp,
                                dir.pipe_w.as_raw_fd(),
                                SPLICE_CHUNK - dir.bytes,
                                cx,
                            )
                        };
                        match sample {
                            Poll::Ready(Ok(0)) => {
                                c_eof = true;
                                progressed = true;
                            }
                            Poll::Ready(Ok(n)) => {
                                dir.bytes += n;
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(e.to_string()))
                            }
                            Poll::Pending => {}
                        }
                    }
                }
            }
            if !up_spliced {
                while c2s_off < c2s_len {
                    match Pin::new(&mut *server).poll_write(cx, &c2s[c2s_off..c2s_len]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err("relay write returned zero".to_string()))
                        }
                        Poll::Ready(Ok(n)) => {
                            c2s_off += n;
                            counters.add_up(n as i64);
                            progressed = true;
                            up_flush_dirty = true;
                            if c2s_off == c2s_len {
                                c2s_off = 0;
                                c2s_len = 0;
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e.to_string())),
                        Poll::Pending => break,
                    }
                }
                if c2s_off == c2s_len && !c_eof {
                    let mut flush_ready = true;
                    if up_flush_dirty {
                        match Pin::new(&mut *server).poll_flush(cx) {
                            Poll::Ready(Ok(())) => up_flush_dirty = false,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.to_string())),
                            Poll::Pending => flush_ready = false,
                        }
                    }
                    if flush_ready {
                        c2s.adjust();
                        c2s.prepare();
                        let read_res: Poll<std::io::Result<usize>> = {
                            let mut rb = ReadBuf::new(c2s.as_mut_slice());
                            match Pin::new(&mut *client).poll_read(cx, &mut rb) {
                                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                                Poll::Pending => Poll::Pending,
                            }
                        };
                        match read_res {
                            Poll::Ready(Ok(n)) => {
                                if n == 0 {
                                    c_eof = true;
                                } else {
                                    c2s_len = n;
                                    c2s_off = 0;
                                    c2s.record_read(n);
                                }
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.to_string())),
                            Poll::Pending => {}
                        }
                    }
                }
            }

            let mut down_spliced = false;
            #[cfg(target_os = "linux")]
            {
                if down_splice.is_none()
                    && s2c_off == s2c_len
                    && !s_eof
                    && plain_tcp(&*server).is_some()
                    && splice_write_sink(&*client).is_some()
                {
                    match make_nonblocking_pipe() {
                        Ok((pipe_r, pipe_w)) => {
                            down_splice = Some(SpliceDirection {
                                pipe_r,
                                pipe_w,
                                bytes: 0,
                            });
                            s2c.reset();
                            progressed = true;
                        }
                        Err(e) => return Poll::Ready(Err(e.to_string())),
                    }
                }
                if let Some(dir) = down_splice.as_mut() {
                    use std::os::fd::AsRawFd;
                    down_spliced = true;
                    while dir.bytes > 0 {
                        let sample = {
                            let tcp = match splice_write_sink(&*client) {
                                Some(tcp) => tcp,
                                None => {
                                    return Poll::Ready(Err(
                                        "splice client socket unavailable".to_string()
                                    ))
                                }
                            };
                            poll_splice_pipe_to_tcp(
                                tcp,
                                dir.pipe_r.as_raw_fd(),
                                dir.bytes,
                                cx,
                            )
                        };
                        match sample {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err("splice wrote zero bytes".to_string()))
                            }
                            Poll::Ready(Ok(n)) => {
                                dir.bytes -= n;
                                counters.add_down(n as i64);
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(e.to_string()))
                            }
                            Poll::Pending => break,
                        }
                    }
                    if !s_eof && dir.bytes == 0 {
                        let sample = {
                            let tcp = match plain_tcp(&*server) {
                                Some(tcp) => tcp,
                                None => {
                                    return Poll::Ready(Err(
                                        "splice source socket unavailable".to_string()
                                    ))
                                }
                            };
                            poll_splice_tcp_to_pipe(
                                tcp,
                                dir.pipe_w.as_raw_fd(),
                                SPLICE_CHUNK - dir.bytes,
                                cx,
                            )
                        };
                        match sample {
                            Poll::Ready(Ok(0)) => {
                                s_eof = true;
                                progressed = true;
                            }
                            Poll::Ready(Ok(n)) => {
                                dir.bytes += n;
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => {
                                return Poll::Ready(Err(e.to_string()))
                            }
                            Poll::Pending => {}
                        }
                    }
                }
            }
            if !down_spliced {
                while s2c_off < s2c_len {
                    match Pin::new(&mut *client).poll_write(cx, &s2c[s2c_off..s2c_len]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err("relay write returned zero".to_string()))
                        }
                        Poll::Ready(Ok(n)) => {
                            s2c_off += n;
                            counters.add_down(n as i64);
                            progressed = true;
                            down_flush_dirty = true;
                            if s2c_off == s2c_len {
                                s2c_off = 0;
                                s2c_len = 0;
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e.to_string())),
                        Poll::Pending => break,
                    }
                }
                if s2c_off == s2c_len && !s_eof {
                    let mut flush_ready = true;
                    if down_flush_dirty {
                        match Pin::new(&mut *client).poll_flush(cx) {
                            Poll::Ready(Ok(())) => down_flush_dirty = false,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.to_string())),
                            Poll::Pending => flush_ready = false,
                        }
                    }
                    if flush_ready {
                        s2c.adjust();
                        s2c.prepare();
                        let read_res: Poll<std::io::Result<usize>> = {
                            let mut rb = ReadBuf::new(s2c.as_mut_slice());
                            match Pin::new(&mut *server).poll_read(cx, &mut rb) {
                                Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                                Poll::Pending => Poll::Pending,
                            }
                        };
                        match read_res {
                            Poll::Ready(Ok(n)) => {
                                if n == 0 {
                                    s_eof = true;
                                } else {
                                    s2c_len = n;
                                    s2c_off = 0;
                                    s2c.record_read(n);
                                }
                                progressed = true;
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.to_string())),
                            Poll::Pending => {}
                        }
                    }
                }
            }

            #[cfg(target_os = "linux")]
            let up_pipe_empty = up_splice.as_ref().map_or(true, |d| d.bytes == 0);
            #[cfg(not(target_os = "linux"))]
            let up_pipe_empty = true;
            #[cfg(target_os = "linux")]
            let down_pipe_empty = down_splice.as_ref().map_or(true, |d| d.bytes == 0);
            #[cfg(not(target_os = "linux"))]
            let down_pipe_empty = true;
            let up_cleared = c2s_off == c2s_len && up_pipe_empty;
            let down_cleared = s2c_off == s2c_len && down_pipe_empty;

            if c_eof && up_cleared && !s_shut {
                match Pin::new(&mut *server).poll_shutdown(cx) {
                    Poll::Ready(_) => {
                        s_shut = true;
                        progressed = true;
                    }
                    Poll::Pending => {}
                }
            }
            if s_eof && down_cleared && !c_shut {
                match Pin::new(&mut *client).poll_shutdown(cx) {
                    Poll::Ready(_) => {
                        c_shut = true;
                        progressed = true;
                    }
                    Poll::Pending => {}
                }
            }
            if c_eof && s_eof && up_cleared && down_cleared && s_shut && c_shut {
                return Poll::Ready(Ok(()));
            }

            let mode = if c_eof && !s_eof {
                2u8
            } else if s_eof && !c_eof {
                1u8
            } else {
                0u8
            };
            if progressed {
                let now = tokio::time::Instant::now();
                let reset_timer = mode != timeout_mode
                    || mode != 0
                    || now.duration_since(last_timer_reset) >= timer_coalesce;
                if reset_timer {
                    timeout_mode = mode;
                    let dur = match mode {
                        0 => policy.conn_idle,
                        1 => policy.uplink_only,
                        2 => policy.downlink_only,
                        _ => policy.conn_idle,
                    };
                    timeout_deadline = now + dur;
                    sleep.as_mut().reset(timeout_deadline);
                    last_timer_reset = now;
                }
            } else if mode != timeout_mode {
                let now = tokio::time::Instant::now();
                timeout_mode = mode;
                let dur = match mode {
                    0 => policy.conn_idle,
                    1 => policy.uplink_only,
                    2 => policy.downlink_only,
                    _ => policy.conn_idle,
                };
                timeout_deadline = now + dur;
                sleep.as_mut().reset(timeout_deadline);
                last_timer_reset = now;
            }
            if !progressed {
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err("connection timeout".to_string()));
                }
                return Poll::Pending;
            }
        }
    })
    .await
}

#[cfg(target_os = "linux")]
fn make_nonblocking_pipe() -> std::io::Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

#[cfg(target_os = "linux")]
fn raw_splice(fd_in: std::os::fd::RawFd, fd_out: std::os::fd::RawFd, len: usize) -> std::io::Result<usize> {
    const FLAGS: libc::c_uint = libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK;
    let n = unsafe {
        libc::splice(
            fd_in,
            std::ptr::null_mut(),
            fd_out,
            std::ptr::null_mut(),
            len,
            FLAGS,
        )
    };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(n as usize)
    }
}

#[cfg(target_os = "linux")]
fn poll_splice_tcp_to_pipe(
    tcp: &tokio::net::TcpStream,
    pipe_w: std::os::fd::RawFd,
    len: usize,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<std::io::Result<usize>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    let src = tcp.as_raw_fd();
    loop {
        match tcp.try_io(Interest::READABLE, || raw_splice(src, pipe_w, len)) {
            Ok(n) => return std::task::Poll::Ready(Ok(n)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                match tcp.poll_read_ready(cx) {
                    std::task::Poll::Ready(Ok(())) => continue,
                    std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
            Err(e) => return std::task::Poll::Ready(Err(e)),
        }
    }
}

#[cfg(target_os = "linux")]
fn poll_splice_pipe_to_tcp(
    tcp: &tokio::net::TcpStream,
    pipe_r: std::os::fd::RawFd,
    len: usize,
    cx: &mut std::task::Context<'_>,
) -> std::task::Poll<std::io::Result<usize>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;
    let dst = tcp.as_raw_fd();
    loop {
        match tcp.try_io(Interest::WRITABLE, || raw_splice(pipe_r, dst, len)) {
            Ok(n) => return std::task::Poll::Ready(Ok(n)),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                match tcp.poll_write_ready(cx) {
                    std::task::Poll::Ready(Ok(())) => continue,
                    std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
            Err(e) => return std::task::Poll::Ready(Err(e)),
        }
    }
}

fn addr_from_json(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) if !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}


#[derive(Clone, Copy, Debug)]
pub enum UdpStreamFraming {
    VlessLength,
    TrojanAddr,
}

pub(crate) async fn read_trojan_udp_frame<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
) -> std::io::Result<Option<(crate::net::Destination, Vec<u8>)>> {
    let (addr, port) = match crate::proto::trojan::read_addr_from(stream).await {
        Ok(v) => v,
        Err(e) if e.contains("trojan eof before address") => return Ok(None),
        Err(e) => return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e)),
    };
    let mut lb = [0u8; 2];
    stream.read_exact(&mut lb).await?;
    let len = u16::from_be_bytes(lb) as usize;
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid trojan udp packet terminator",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok(Some((crate::net::Destination::new(addr, port), payload)))
}

struct StreamPacketReader {
    inner: tokio::io::ReadHalf<BoxedStream>,
    framing: UdpStreamFraming,
}

impl StreamPacketReader {
    async fn read_next(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.framing {
            UdpStreamFraming::VlessLength => {
                let mut lb = [0u8; 2];
                match self.inner.read(&mut lb[..1]).await {
                    Ok(0) => return Ok(None),
                    Ok(_) => {}
                    Err(e) => return Err(e),
                }
                self.inner.read_exact(&mut lb[1..]).await?;
                let len = u16::from_be_bytes(lb) as usize;
                if len == 0 {
                    return Ok(Some(Vec::new()));
                }
                let mut payload = vec![0u8; len];
                self.inner.read_exact(&mut payload).await?;
                Ok(Some(payload))
            }
            UdpStreamFraming::TrojanAddr => {
                match read_trojan_udp_frame(&mut self.inner).await? {
                    Some((_d, payload)) => Ok(Some(payload)),
                    None => Ok(None),
                }
            }
        }
    }
}

impl PacketReader for StreamPacketReader {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>> {
        Box::pin(self.read_next())
    }
}

struct StreamPacketWriter {
    inner: tokio::io::WriteHalf<BoxedStream>,
    framing: UdpStreamFraming,
    target: crate::net::Destination,
}

impl StreamPacketWriter {
    async fn write_next(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut frame = Vec::with_capacity(40 + data.len());
        match self.framing {
            UdpStreamFraming::VlessLength => {
                if data.len() > u16::MAX as usize {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "udp packet too large",
                    ));
                }
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(data);
            }
            UdpStreamFraming::TrojanAddr => {
                if data.len() > u16::MAX as usize {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "udp packet too large",
                    ));
                }
                crate::proto::trojan::write_addr(&mut frame, &self.target.address, self.target.port);
                frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                frame.extend_from_slice(b"\r\n");
                frame.extend_from_slice(data);
            }
        }
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }
}

impl PacketWriter for StreamPacketWriter {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
        Box::pin(self.write_next(data))
    }
}

pub trait PacketReader: Send {
    fn read_packet<'a>(
        &'a mut self,
    ) -> Pin<Box<dyn Future<Output = std::io::Result<Option<Vec<u8>>>> + Send + 'a>>;
}

pub trait PacketWriter: Send {
    fn write_packet<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>>;
}

impl App {
    pub async fn handle_udp_stream(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_protocol: &str,
        user: Option<String>,
        src: SocketAddr,
        local: SocketAddr,
        vless_route: u16,
        mut target: crate::net::Destination,
        framing: UdpStreamFraming,
        client: BoxedStream,
    ) -> Result<(), String> {
        let existing_id = ACTIVE_CONN_ID.try_with(|id| *id).ok();
        let (conn_id, _local_guard, _cancel) = match existing_id {
            Some(id) => (id, None, self.connection_cancel(id)),
            None => {
                let (id, cancel, guard) = self.register_connection(inbound_tag);
                (id, Some(guard), Some(cancel))
            }
        };
        if let Some(email) = &user {
            self.set_connection_user(conn_id, Some(email));
        }
        let stream_level = user
            .as_deref()
            .map(|e| self.user_level(inbound_tag, e))
            .unwrap_or(0);
        let online_policy = self.policy.user_policy(stream_level);
        let _online_guard = user
            .as_deref()
            .filter(|email| !email.is_empty() && online_policy.user_online)
            .map(|email| {
                let map = self.stats.online_map(&format!("user>>>{email}>>>online"));
                crate::stats::OnlineIpGuard::new(map, src.ip().to_string())
            });
        let mut fake_protocol = None;
        if self.sniffing_for(inbound_tag).enabled {
            if let Address::Ip(ip) = target.address {
                if let Some(d) = self.dns.fake_dns().and_then(|f| f.domain_for_ip(ip)) {
                    target.address = Address::Domain(d);
                    fake_protocol = Some("fakedns".to_string());
                }
            }
        }
        let target_ips = match &target.address {
            Address::Ip(ip) => vec![*ip],
            Address::Domain(_) => Vec::new(),
        };
        let domain = target.address.domain().map(|s| s.to_string());
        let route_level = user
            .as_deref()
            .map(|email| self.user_level(inbound_tag, email))
            .or_else(|| {
                let inbounds = self.inbounds.read().unwrap();
                match inbounds.get(inbound_tag).map(|e| &e.spec.protocol) {
                    Some(crate::inbound::InboundProtocol::Socks(s)) => Some(s.user_level),
                    Some(crate::inbound::InboundProtocol::Http(h)) => Some(h.user_level),
                    Some(crate::inbound::InboundProtocol::Dokodemo(d)) => Some(d.user_level),
                    _ => None,
                }
            });
        let ctx = RouteContext {
            inbound_tag: inbound_tag.to_string(),
            network: Some(Network::Udp),
            source_ips: vec![src.ip()],
            target_ips,
            resolved_target_ips: Vec::new(),
            local_ips: vec![local.ip()],
            source_port: src.port(),
            target_port: target.port,
            local_port: local.port(),
            vless_route,
            target_domain: domain,
            protocol: fake_protocol.or_else(|| Some(inbound_protocol.to_string())),
            user: user.clone(),
            attrs: HashMap::new(),
            inbound_name: Some(inbound_protocol.to_string()),
            level: route_level,
            original_target: Some(network_dest_string("udp", &target)),
            route_target: None,
        };
        let decision = self.pick_route(&ctx).await?;
        if let Some(portal) = self.get_reverse_portal(&decision.outbound_tag) {
            let level = route_level.unwrap_or(0);
            let counters = TrafficCounters::new(
                self,
                inbound_tag,
                Some(&decision.outbound_tag),
                user.as_deref(),
                level,
            );
            let (mut up_reader, mut up_writer) = portal.open_udp(&target, src, local)?;
            let (cr, cw) = tokio::io::split(client);
            let mut down_client = StreamPacketWriter {
                inner: cw,
                framing,
                target: target.clone(),
            };
            let mut up_client = StreamPacketReader { inner: cr, framing };
            let up_counters = counters.clone();
            let down_counters = counters.clone();
            let res: Result<(), String> = tokio::select! {
                r = async {
                    loop {
                        match up_client.read_packet().await {
                            Ok(Some(payload)) => {
                                if payload.is_empty() {
                                    continue;
                                }
                                up_writer
                                    .write_packet(&payload)
                                    .await
                                    .map_err(|e| format!("udp upstream write failed: {e}"))?;
                                up_counters.add_up(payload.len() as i64);
                            }
                            Ok(None) => break,
                            Err(e) => return Err(format!("udp read failed: {e}")),
                        }
                    }
                    Ok::<(), String>(())
                } => r,
                r = async {
                    loop {
                        match up_reader.read_packet().await {
                            Ok(Some(payload)) => {
                                if payload.is_empty() {
                                    continue;
                                }
                                down_client
                                    .write_packet(&payload)
                                    .await
                                    .map_err(|e| format!("udp downstream write failed: {e}"))?;
                                down_counters.add_down(payload.len() as i64);
                            }
                            Ok(None) => break,
                            Err(e) => return Err(format!("udp upstream read failed: {e}")),
                        }
                    }
                    Ok::<(), String>(())
                } => r,
            };
            return res;
        }
        let outbound = self
            .get_outbound(&decision.outbound_tag)
            .ok_or_else(|| format!("outbound {} not found", decision.outbound_tag))?;

        let level = route_level.unwrap_or(0);
        let counters = TrafficCounters::new(self, inbound_tag, Some(&outbound.tag), user.as_deref(), level);

        match &outbound.protocol {
            OutboundProtocol::Blackhole => Ok(()),
            OutboundProtocol::Freedom(cfg) => {
                let domain_strategy = &cfg.domain_strategy;
                let effective = outbound::effective_udp_target(&outbound, &target)?;
                let redirect_active = cfg.redirect.as_deref().map_or(false, |r| !r.is_empty());
                let bind_addr = if matches!(effective.address, Address::Ip(std::net::IpAddr::V6(_))) {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let sock = tokio::net::UdpSocket::bind(bind_addr)
                    .await
                    .map_err(|e| format!("failed to bind udp socket: {e}"))?;
                let (mut cr, mut cw) = tokio::io::split(client);
                let sock_ref = &sock;
                let up_counters = counters.clone();
                let down_counters = counters.clone();
                let res: Result<(), String> = match framing {
                    UdpStreamFraming::VlessLength => {
                        let checked = match outbound::evaluate_freedom(
                            cfg,
                            &target,
                            Some(inbound_protocol),
                            "udp",
                            Some(self.dns.as_ref())
                        )
                        .await?
                        {
                            outbound::FreedomVerdict::Allow(d) => d,
                            outbound::FreedomVerdict::Block(_) => return Ok(()),
                        };
                        let remote = outbound::resolve_udp_target_with(&checked, domain_strategy, Some(self.dns.as_ref())).await?;
                        sock.connect(remote)
                            .await
                            .map_err(|e| format!("failed to connect udp socket: {e}"))?;
                        tokio::select! {
                            r = async {
                                loop {
                                    let mut lb = [0u8; 2];
                                    if cr.read_exact(&mut lb).await.is_err() {
                                        break;
                                    }
                                    let len = u16::from_be_bytes(lb) as usize;
                                    let mut payload = vec![0u8; len];
                                    if cr.read_exact(&mut payload).await.is_err() {
                                        break;
                                    }
                                    if len == 0 {
                                        continue;
                                    }
                                    sock_ref.send(&payload).await.map_err(|e| format!("udp send failed: {e}"))?;
                                    up_counters.add_up(len as i64);
                                }
                                Ok::<(), String>(())
                            } => r,
                            r = async {
                                let mut buf = vec![0u8; 65535];
                                loop {
                                    let n = sock_ref.recv(&mut buf).await.map_err(|e| format!("udp recv failed: {e}"))?;
                                    if n == 0 { continue; }
                                    let mut frame = Vec::with_capacity(2 + n);
                                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                                    frame.extend_from_slice(&buf[..n]);
                                    cw.write_all(&frame).await.map_err(|e| e.to_string())?;
                                    down_counters.add_down(n as i64);
                                }
                            } => r,
                        }
                    }
                    UdpStreamFraming::TrojanAddr => {
                        tokio::select! {
                            r = async {
                                loop {
                                    let (addr, port, payload_vec) = match read_trojan_udp_frame(&mut cr).await {
                                        Ok(Some((d, p))) => (d.address, d.port, p),
                                        Ok(None) => break,
                                        Err(e) => return Err(format!("trojan udp read failed: {e}")),
                                    };
                                    let len = payload_vec.len();
                                    let payload = payload_vec.as_slice();
                                    let dest = if redirect_active {
                                        effective.clone()
                                    } else {
                                        crate::net::Destination::new(addr, port)
                                    };
                                    let checked = match outbound::evaluate_freedom(
                                        cfg,
                                        &dest,
                                        Some(inbound_protocol),
                                        "udp",
                            Some(self.dns.as_ref())
                                    )
                                    .await?
                                    {
                                        outbound::FreedomVerdict::Allow(d) => d,
                                        outbound::FreedomVerdict::Block(_) => continue,
                                    };
                                    let remote = outbound::resolve_udp_target_with(&checked, domain_strategy, Some(self.dns.as_ref())).await?;
                                    if len > 0 {
                                        sock_ref.send_to(&payload, remote).await.map_err(|e| format!("udp send failed: {e}"))?;
                                        up_counters.add_up(len as i64);
                                    }
                                }
                                Ok::<(), String>(())
                            } => r,
                            r = async {
                                let mut buf = vec![0u8; 65535];
                                loop {
                                    let (n, from) = sock_ref.recv_from(&mut buf).await.map_err(|e| format!("udp recv failed: {e}"))?;
                                    if n == 0 { continue; }
                                    if n > 65535 { continue; }
                                    let mut frame = Vec::with_capacity(32 + n);
                                    crate::proto::trojan::write_addr(
                                        &mut frame,
                                        &Address::Ip(from.ip()),
                                        from.port(),
                                    );
                                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                                    frame.extend_from_slice(b"\r\n");
                                    frame.extend_from_slice(&buf[..n]);
                                    cw.write_all(&frame).await.map_err(|e| e.to_string())?;
                                    down_counters.add_down(n as i64);
                                }
                            } => r,
                        }
                    }
                };
                res
            }
            _ => {
                if matches!(framing, UdpStreamFraming::TrojanAddr) {
                    return self
                        .handle_trojan_udp_outbound(
                            inbound_tag,
                            inbound_protocol,
                            user.as_deref(),
                            route_level.unwrap_or(0),
                            src,
                            local,
                            vless_route,
                            client,
                        )
                        .await;
                }
                let (mut up_reader, mut up_writer) =
                    outbound::dial_udp_with_context(&outbound, &target, Some(inbound_protocol), Some(self), Some(&ctx)).await?;
                let (cr, cw) = tokio::io::split(client);
                let mut down_client = StreamPacketWriter {
                    inner: cw,
                    framing,
                    target: target.clone(),
                };
                let mut up_client = StreamPacketReader {
                    inner: cr,
                    framing,
                };
                let up_counters = counters.clone();
                let down_counters = counters.clone();
                tokio::select! {
                    r = async {
                        loop {
                            match up_client.read_packet().await {
                                Ok(Some(payload)) => {
                                    if payload.is_empty() {
                                        continue;
                                    }
                                    up_writer
                                        .write_packet(&payload)
                                        .await
                                        .map_err(|e| format!("udp upstream write failed: {e}"))?;
                                    up_counters.add_up(payload.len() as i64);
                                }
                                Ok(None) => break,
                                Err(e) => return Err(format!("udp read failed: {e}")),
                            }
                        }
                        Ok::<(), String>(())
                    } => r,
                    r = async {
                        loop {
                            match up_reader.read_packet().await {
                                Ok(Some(payload)) => {
                                    if payload.is_empty() {
                                        continue;
                                    }
                                    down_client
                                        .write_packet(&payload)
                                        .await
                                        .map_err(|e| format!("udp downstream write failed: {e}"))?;
                                    down_counters.add_down(payload.len() as i64);
                                }
                                Ok(None) => break,
                                Err(e) => return Err(format!("udp upstream read failed: {e}")),
                            }
                        }
                        Ok::<(), String>(())
                    } => r,
                }
            }
        }
    }
}


impl App {
    #[allow(clippy::too_many_arguments)]
    async fn handle_trojan_udp_outbound(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_protocol: &str,
        user: Option<&str>,
        level: u32,
        src: SocketAddr,
        local: SocketAddr,
        vless_route: u16,
        client: BoxedStream,
    ) -> Result<(), String> {
        let (cr, cw) = tokio::io::split(client);
        let mut cr = cr;
        let cw = Arc::new(tokio::sync::Mutex::new(cw));
        let mut sessions: HashMap<
            (String, u16),
            tokio::sync::mpsc::Sender<Vec<u8>>,
        > = HashMap::new();
        loop {
            let (dest, payload) = match tokio::time::timeout(
                std::time::Duration::from_secs(600),
                read_trojan_udp_frame(&mut cr),
            )
            .await
            {
                Ok(Ok(Some(v))) => v,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => return Err(format!("trojan udp read failed: {e}")),
                Err(_) => return Err("trojan udp session idle timeout".to_string()),
            };
            if payload.is_empty() {
                continue;
            }
            sessions.retain(|_, tx| !tx.is_closed());
            let key = (dest.address.to_string(), dest.port);
            if let Some(tx) = sessions.get(&key) {
                let _ = tx.try_send(payload);
                continue;
            }
            if sessions.len() >= 512 {
                continue;
            }
            let ctx = RouteContext {
                inbound_tag: inbound_tag.to_string(),
                network: Some(Network::Udp),
                source_ips: vec![src.ip()],
                target_ips: match &dest.address {
                    Address::Ip(ip) => vec![*ip],
                    Address::Domain(_) => Vec::new(),
                },
                resolved_target_ips: Vec::new(),
                local_ips: vec![local.ip()],
                source_port: src.port(),
                target_port: dest.port,
                local_port: local.port(),
                vless_route,
                target_domain: dest.address.domain().map(|s| s.to_string()),
                protocol: Some(inbound_protocol.to_string()),
                user: user.map(|s| s.to_string()),
                attrs: HashMap::new(),
                inbound_name: Some(inbound_protocol.to_string()),
                level: Some(level),
                original_target: Some(network_dest_string("udp", &dest)),
                route_target: None,
            };
            let decision = match self.pick_route(&ctx).await {
                Ok(d) => d,
                Err(_) => continue,
            };
            let Some(ob) = self.get_outbound(&decision.outbound_tag) else { continue; };
            if matches!(ob.protocol, OutboundProtocol::Blackhole) {
                continue;
            }
            if let Some(portal) = self.get_reverse_portal(&decision.outbound_tag) {
                let opened = portal.open_udp(&dest, src, local);
                let Ok((mut up_reader, mut up_writer)) = opened else { continue; };
                if up_writer.write_packet(&payload).await.is_err() {
                    continue;
                }
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
                sessions.insert(key, tx);
                let cw2 = cw.clone();
                let dest2 = dest.clone();
                tokio::spawn(async move {
                    let idle_dur = std::time::Duration::from_secs(120);
                    let idle = tokio::time::sleep(idle_dur);
                    tokio::pin!(idle);
                    loop {
                        tokio::select! {
                            _ = &mut idle => break,
                            m = rx.recv() => match m {
                                Some(p) => {
                                    idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                                    if up_writer.write_packet(&p).await.is_err() { break; }
                                }
                                None => break,
                            },
                            r = up_reader.read_packet() => match r {
                                Ok(Some(p)) if !p.is_empty() => {
                                    idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                                    let mut frame = Vec::with_capacity(32 + p.len());
                                    crate::proto::trojan::write_addr(&mut frame, &dest2.address, dest2.port);
                                    frame.extend_from_slice(&(p.len() as u16).to_be_bytes());
                                    frame.extend_from_slice(b"\r\n");
                                    frame.extend_from_slice(&p);
                                    let mut w = cw2.lock().await;
                                    if w.write_all(&frame).await.is_err() { break; }
                                    drop(w);
                                }
                                _ => break,
                            }
                        }
                    }
                });
                continue;
            }
            let dial_fut = outbound::dial_udp_with_context(
                &ob,
                &dest,
                Some(inbound_protocol),
                Some(self),
                Some(&ctx),
            );
            let (mut up_reader, mut up_writer) = match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                dial_fut,
            )
            .await
            {
                Ok(Ok(v)) => v,
                _ => continue,
            };
            let counters = TrafficCounters::new(
                self,
                inbound_tag,
                Some(&ob.tag),
                user,
                level,
            );
            if tokio::time::timeout(
                std::time::Duration::from_secs(10),
                up_writer.write_packet(&payload),
            )
            .await
            .is_err()
            {
                continue;
            }
            counters.add_up(payload.len() as i64);
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
            sessions.insert(key, tx);
            let cw2 = cw.clone();
            let dest2 = dest.clone();
            tokio::spawn(async move {
                let idle_dur = std::time::Duration::from_secs(120);
                let idle = tokio::time::sleep(idle_dur);
                tokio::pin!(idle);
                loop {
                    tokio::select! {
                        _ = &mut idle => break,
                        m = rx.recv() => match m {
                            Some(p) => {
                                idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                                if tokio::time::timeout(std::time::Duration::from_secs(10), up_writer.write_packet(&p)).await.is_err() {
                                    break;
                                }
                                counters.add_up(p.len() as i64);
                            }
                            None => break,
                        },
                        r = up_reader.read_packet() => match r {
                            Ok(Some(p)) if !p.is_empty() => {
                                idle.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                                let mut frame = Vec::with_capacity(32 + p.len());
                                crate::proto::trojan::write_addr(&mut frame, &dest2.address, dest2.port);
                                frame.extend_from_slice(&(p.len() as u16).to_be_bytes());
                                frame.extend_from_slice(b"\r\n");
                                frame.extend_from_slice(&p);
                                let mut w = cw2.lock().await;
                                if tokio::time::timeout(std::time::Duration::from_secs(15), w.write_all(&frame)).await.is_err() {
                                    break;
                                }
                                drop(w);
                                counters.add_down(p.len() as i64);
                            }
                            _ => break,
                        }
                    }
                }
            });
        }
        Ok(())
    }

    pub async fn handle_udp_packets(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_protocol: &str,
        user: Option<String>,
        src: SocketAddr,
        local: SocketAddr,
        vless_route: u16,
        mut target: crate::net::Destination,
        reader: &mut dyn PacketReader,
        writer: &mut dyn PacketWriter,
    ) -> Result<(), String> {
        let existing_id = ACTIVE_CONN_ID.try_with(|id| *id).ok();
        let (conn_id, _local_guard, cancel) = match existing_id {
            Some(id) => (id, None, self.connection_cancel(id)),
            None => {
                let (id, cancel, guard) = self.register_connection(inbound_tag);
                (id, Some(guard), Some(cancel))
            }
        };
        if let Some(email) = user.as_deref() {
            self.set_connection_user(conn_id, Some(email));
        }
        let pkt_online_level = user
            .as_deref()
            .map(|e| self.user_level(inbound_tag, e))
            .unwrap_or(0);
        let pkt_policy = self.policy.user_policy(pkt_online_level);
        let _online_guard = user
            .as_deref()
            .filter(|email| !email.is_empty() && pkt_policy.user_online)
            .map(|email| {
                let map = self.stats.online_map(&format!("user>>>{email}>>>online"));
                crate::stats::OnlineIpGuard::new(map, src.ip().to_string())
            });
        let mut fake_protocol = None;
        if self.sniffing_for(inbound_tag).enabled {
            if let Address::Ip(ip) = target.address {
                if let Some(d) = self.dns.fake_dns().and_then(|f| f.domain_for_ip(ip)) {
                    target.address = Address::Domain(d);
                    fake_protocol = Some("fakedns".to_string());
                }
            }
        }
        let target_ips = match &target.address {
            Address::Ip(ip) => vec![*ip],
            Address::Domain(_) => Vec::new(),
        };
        let domain = target.address.domain().map(|s| s.to_string());
        let route_level = user
            .as_deref()
            .map(|email| self.user_level(inbound_tag, email))
            .or_else(|| {
                let inbounds = self.inbounds.read().unwrap();
                match inbounds.get(inbound_tag).map(|e| &e.spec.protocol) {
                    Some(crate::inbound::InboundProtocol::Socks(s)) => Some(s.user_level),
                    Some(crate::inbound::InboundProtocol::Http(h)) => Some(h.user_level),
                    Some(crate::inbound::InboundProtocol::Dokodemo(d)) => Some(d.user_level),
                    _ => None,
                }
            });
        let ctx = RouteContext {
            inbound_tag: inbound_tag.to_string(),
            network: Some(Network::Udp),
            source_ips: vec![src.ip()],
            target_ips,
            resolved_target_ips: Vec::new(),
            local_ips: vec![local.ip()],
            source_port: src.port(),
            target_port: target.port,
            local_port: local.port(),
            vless_route,
            target_domain: domain,
            protocol: fake_protocol.or_else(|| Some(inbound_protocol.to_string())),
            user: user.clone(),
            attrs: HashMap::new(),
            inbound_name: Some(inbound_protocol.to_string()),
            level: route_level,
            original_target: Some(network_dest_string("udp", &target)),
            route_target: None,
        };
        let decision = self.pick_route(&ctx).await?;
        if let Some(portal) = self.get_reverse_portal(&decision.outbound_tag) {
            let level = route_level.unwrap_or(0);
            let counters = TrafficCounters::new(
                self,
                inbound_tag,
                Some(&decision.outbound_tag),
                user.as_deref(),
                level,
            );
            let (mut up_reader, mut up_writer) = portal.open_udp(&target, src, local)?;
            let up_counters = counters.clone();
            let down_counters = counters.clone();
            let last_active = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(now_unix_ms()));
            let idle_ms = self
                .policy
                .user_policy(level)
                .conn_idle
                .max(std::time::Duration::from_secs(5))
                .as_millis() as u64;
            let res: Result<(), String> = tokio::select! {
                r = async {
                    loop {
                        match reader.read_packet().await {
                            Ok(Some(payload)) => {
                                last_active.store(now_unix_ms(), std::sync::atomic::Ordering::Relaxed);
                                if payload.is_empty() {
                                    continue;
                                }
                                up_writer
                                    .write_packet(&payload)
                                    .await
                                    .map_err(|e| format!("udp upstream write failed: {e}"))?;
                                up_counters.add_up(payload.len() as i64);
                            }
                            Ok(None) => break,
                            Err(e) => return Err(format!("udp read failed: {e}")),
                        }
                    }
                    Ok::<(), String>(())
                } => r,
                r = async {
                    loop {
                        match up_reader.read_packet().await {
                            Ok(Some(payload)) => {
                                last_active.store(now_unix_ms(), std::sync::atomic::Ordering::Relaxed);
                                if payload.is_empty() {
                                    continue;
                                }
                                writer
                                    .write_packet(&payload)
                                    .await
                                    .map_err(|e| format!("udp write failed: {e}"))?;
                                down_counters.add_down(payload.len() as i64);
                            }
                            Ok(None) => break,
                            Err(e) => return Err(format!("udp upstream read failed: {e}")),
                        }
                    }
                    Ok::<(), String>(())
                } => r,
                _ = async {
                    match cancel.as_ref() {
                        Some(c) => c.cancelled().await,
                        None => std::future::pending::<()>().await,
                    }
                } => Ok(()),
                _ = async {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        let elapsed = now_unix_ms().saturating_sub(last_active.load(std::sync::atomic::Ordering::Relaxed));
                        if elapsed >= idle_ms {
                            break;
                        }
                    }
                } => Ok(()),
            };
            return res;
        }
        let outbound = self
            .get_outbound(&decision.outbound_tag)
            .ok_or_else(|| format!("outbound {} not found", decision.outbound_tag))?;

        let level = route_level.unwrap_or(0);
        let counters = TrafficCounters::new(self, inbound_tag, Some(&outbound.tag), user.as_deref(), level);

        if matches!(outbound.protocol, OutboundProtocol::Blackhole) {
            return Ok(());
        }
        let (mut up_reader, mut up_writer) = outbound::dial_udp_with_context(
            &outbound,
            &target,
            Some(inbound_protocol),
            Some(self),
            Some(&ctx),
        )
        .await?;
        let up_counters = counters.clone();
        let down_counters = counters.clone();
        let last_active = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(now_unix_ms()));
        let idle_ms = self
            .policy
            .user_policy(level)
            .conn_idle
            .max(std::time::Duration::from_secs(5))
            .as_millis() as u64;
        tokio::select! {
            r = async {
                loop {
                    match reader.read_packet().await {
                        Ok(Some(payload)) => {
                            last_active.store(now_unix_ms(), std::sync::atomic::Ordering::Relaxed);
                            if payload.is_empty() {
                                continue;
                            }
                            up_writer
                                .write_packet(&payload)
                                .await
                                .map_err(|e| format!("udp upstream write failed: {e}"))?;
                            up_counters.add_up(payload.len() as i64);
                        }
                        Ok(None) => break,
                        Err(e) => return Err(format!("udp read failed: {e}")),
                    }
                }
                Ok::<(), String>(())
            } => r,
            r = async {
                loop {
                    match up_reader.read_packet().await {
                        Ok(Some(payload)) => {
                            last_active.store(now_unix_ms(), std::sync::atomic::Ordering::Relaxed);
                            if payload.is_empty() {
                                continue;
                            }
                            writer
                                .write_packet(&payload)
                                .await
                                .map_err(|e| format!("udp write failed: {e}"))?;
                            down_counters.add_down(payload.len() as i64);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            return Err(format!("udp upstream read failed: {e}"));
                        }
                    }
                }
                Ok::<(), String>(())
            } => r,
            _ = async {
                match cancel.as_ref() {
                    Some(c) => c.cancelled().await,
                    None => std::future::pending::<()>().await,
                }
            } => Ok(()),
            _ = async {
                loop {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    let elapsed = now_unix_ms().saturating_sub(last_active.load(std::sync::atomic::Ordering::Relaxed));
                    if elapsed >= idle_ms {
                        break;
                    }
                }
            } => Ok(()),
        }
    }
}


fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub(crate) fn parse_mux_port_addr_at(
    meta: &[u8],
    start: usize,
) -> Result<(crate::net::Address, u16, usize), String> {
    let mut i = start;
    if i + 2 > meta.len() {
        return Err("truncated mux address port".to_string());
    }
    let port = u16::from_be_bytes([meta[i], meta[i + 1]]);
    i += 2;
    if i >= meta.len() {
        return Err("truncated mux address type".to_string());
    }
    let atyp = meta[i];
    i += 1;
    let addr = match atyp {
        1 => {
            if i + 4 > meta.len() {
                return Err("truncated mux ipv4 address".to_string());
            }
            let mut b = [0u8; 4];
            b.copy_from_slice(&meta[i..i + 4]);
            i += 4;
            crate::net::Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::from(b)))
        }
        2 => {
            if i >= meta.len() {
                return Err("truncated mux domain length".to_string());
            }
            let len = meta[i] as usize;
            i += 1;
            if i + len > meta.len() {
                return Err("truncated mux domain".to_string());
            }
            let addr = crate::net::Address::Domain(
                String::from_utf8_lossy(&meta[i..i + len]).to_string(),
            );
            i += len;
            addr
        }
        3 => {
            if i + 16 > meta.len() {
                return Err("truncated mux ipv6 address".to_string());
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&meta[i..i + 16]);
            i += 16;
            crate::net::Address::Ip(std::net::IpAddr::V6(std::net::Ipv6Addr::from(b)))
        }
        other => return Err(format!("invalid mux address type {other}")),
    };
    Ok((addr, port, i))
}

fn parse_mux_port_addr(meta: &[u8], start: usize) -> Result<(crate::net::Address, u16), String> {
    parse_mux_port_addr_at(meta, start).map(|(a, p, _)| (a, p))
}

fn build_mux_udp_response(session_id: u16, from: &SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(2u8); // SessionStatusKeep
    meta.push(1u8); // OptionData
    meta.push(2u8); // TargetNetworkUDP
    crate::proto::vless::write_uuid_addr(&mut meta, &crate::net::Address::Ip(from.ip()), from.port());
    let mut frame = Vec::with_capacity(2 + meta.len() + 2 + payload.len());
    frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    frame.extend_from_slice(&meta);
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub(crate) fn build_mux_udp_response_dest(
    session_id: u16,
    dest: &crate::net::Destination,
    payload: &[u8],
) -> Option<Vec<u8>> {
    if payload.len() > 8192 {
        return None;
    }
    let mut meta = Vec::with_capacity(32);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(2u8);
    meta.push(1u8);
    meta.push(2u8);
    crate::proto::vless::write_uuid_addr(&mut meta, &dest.address, dest.port);
    let n = payload.len();
    let mut frame = Vec::with_capacity(2 + meta.len() + 2 + n);
    frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    frame.extend_from_slice(&meta);
    frame.extend_from_slice(&(n as u16).to_be_bytes());
    frame.extend_from_slice(&payload[..n]);
    Some(frame)
}

pub(crate) fn build_mux_tcp_frame(session_id: u16, status: u8, option: u8, payload: Option<&[u8]>) -> Vec<u8> {
    let mut meta = Vec::with_capacity(4);
    meta.extend_from_slice(&session_id.to_be_bytes());
    meta.push(status);
    meta.push(option);
    let data = payload.unwrap_or(&[]);
    let mut frame = Vec::with_capacity(2 + meta.len() + if option & 0x01 != 0 { 2 + data.len() } else { 0 });
    frame.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    frame.extend_from_slice(&meta);
    if option & 0x01 != 0 {
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
    }
    frame
}

pub(crate) struct MuxFrame {
    pub(crate) session_id: u16,
    pub(crate) status: u8,
    pub(crate) option: u8,
    pub(crate) network: u8,
    pub(crate) target: Option<crate::net::Destination>,
    pub(crate) source: Option<crate::net::Destination>,
    pub(crate) local: Option<crate::net::Destination>,
    pub(crate) payload: Vec<u8>,
}

pub(crate) async fn read_mux_frame<R: tokio::io::AsyncRead + Unpin>(cr: &mut R) -> Option<Result<MuxFrame, String>> {
    read_mux_frame_opts(cr, false).await
}

pub(crate) async fn read_mux_frame_opts<R: tokio::io::AsyncRead + Unpin>(
    cr: &mut R,
    read_source_local: bool,
) -> Option<Result<MuxFrame, String>> {
    let mut lb = [0u8; 2];
    if cr.read_exact(&mut lb).await.is_err() {
        return None;
    }
    Some(async {
        let meta_len = u16::from_be_bytes(lb) as usize;
        if meta_len > 512 || meta_len < 4 {
            return Err(format!("invalid mux metadata length {meta_len}"));
        }
        let mut meta = vec![0u8; meta_len];
        cr.read_exact(&mut meta)
            .await
            .map_err(|e| format!("failed to read mux metadata: {e}"))?;
        let session_id = u16::from_be_bytes([meta[0], meta[1]]);
        let status = meta[2];
        let option = meta[3];
        let mut meta_target: Option<crate::net::Destination> = None;
        let mut meta_source: Option<crate::net::Destination> = None;
        let mut meta_local: Option<crate::net::Destination> = None;
        let mut meta_network: u8 = 0;
        let mut cursor = 4usize;
        if status == 1 && meta.len() > 4 {
            meta_network = meta[4];
            let (addr, port, next) = parse_mux_port_addr_at(&meta, 5)?;
            meta_target = Some(crate::net::Destination::new(addr, port));
            cursor = next;
        } else if status == 2 && meta.len() > 4 && meta[4] == 2 {
            meta_network = 2;
            let (addr, port, next) = parse_mux_port_addr_at(&meta, 5)?;
            meta_target = Some(crate::net::Destination::new(addr, port));
            cursor = next;
        }
        if read_source_local && status == 1 && meta_target.is_some() && cursor < meta.len() {
            let net = meta[cursor];
            if net == 1 || net == 2 {
                if let Ok((addr, port, next)) = parse_mux_port_addr_at(&meta, cursor + 1) {
                    meta_source = Some(crate::net::Destination::new(addr, port));
                    cursor = next;
                    if cursor < meta.len() {
                        let lnet = meta[cursor];
                        if lnet == 1 || lnet == 2 {
                            if let Ok((addr, port, next)) =
                                parse_mux_port_addr_at(&meta, cursor + 1)
                            {
                                meta_local =
                                    Some(crate::net::Destination::new(addr, port));
                                let _ = next;
                            }
                        }
                    }
                }
            }
        }
        let mut payload = Vec::new();
        if option & 0x01 != 0 {
            let mut plb = [0u8; 2];
            cr.read_exact(&mut plb)
                .await
                .map_err(|e| format!("failed to read mux payload length: {e}"))?;
            let plen = u16::from_be_bytes(plb) as usize;
            payload.resize(plen, 0);
            if plen > 0 {
                cr.read_exact(&mut payload)
                    .await
                    .map_err(|e| format!("failed to read mux payload: {e}"))?;
            }
        }
        Ok(MuxFrame {
            session_id,
            status,
            option,
            network: meta_network,
            target: meta_target,
            source: meta_source,
            local: meta_local,
            payload,
        })
    }.await)
}

#[derive(Clone)]
struct MuxSessionStats {
    counters: TrafficCounters,
}

enum MuxSessionKind {
    Udp {
        sock: Option<Arc<tokio::net::UdpSocket>>,
        resolved: SocketAddr,
        outbound: Arc<crate::proxy::OutboundSpec>,
    },
    UdpProxy {
        tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    },
    Tcp {
        tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    },
}

struct MuxSession {
    generation: u64,
    target: crate::net::Destination,
    stats: MuxSessionStats,
    kind: MuxSessionKind,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

enum MuxCtrl {
    Ended { session_id: u16, generation: u64 },
}

impl App {
    pub async fn handle_xudp_mux(
        self: &Arc<Self>,
        inbound_tag: &str,
        inbound_protocol: &str,
        user: Option<String>,
        src: SocketAddr,
        local: SocketAddr,
        vless_route: u16,
        client: BoxedStream,
            vision_udp_only: bool,
    ) -> Result<(), String> {
        let level_opt = user
            .as_deref()
            .map(|email| self.user_level(inbound_tag, email));
        let level = level_opt.unwrap_or(0);
        let existing_id = ACTIVE_CONN_ID.try_with(|id| *id).ok();
        let (mux_conn_id, _mux_guard, _mux_cancel) = match existing_id {
            Some(id) => (id, None, self.connection_cancel(id)),
            None => {
                let (id, cancel, guard) = self.register_connection(inbound_tag);
                (id, Some(guard), Some(cancel))
            }
        };
        if let Some(email) = user.as_deref() {
            self.set_connection_user(mux_conn_id, Some(email));
        }
        let mux_online_policy = self.policy.user_policy(level);
        let _mux_online_guard = user
            .as_deref()
            .filter(|email| !email.is_empty() && mux_online_policy.user_online)
            .map(|email| {
                let map = self.stats.online_map(&format!("user>>>{email}>>>online"));
                crate::stats::OnlineIpGuard::new(map, src.ip().to_string())
            });
        let _base_counters =
            TrafficCounters::new(self, inbound_tag, None, user.as_deref(), level);
        let (mut cr, mut cw) = tokio::io::split(client);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let writer_task = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if cw.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = cw.shutdown().await;
        });

        let (frame_tx, mut frame_rx) = tokio::sync::mpsc::unbounded_channel::<Result<MuxFrame, String>>();
        let frame_task = tokio::spawn(async move {
            loop {
                match read_mux_frame(&mut cr).await {
                    Some(item) => {
                        if frame_tx.send(item).is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
        });
        let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::unbounded_channel::<MuxCtrl>();

        let mut sessions: HashMap<u16, MuxSession> = HashMap::new();
        let mut generation: u64 = 0;
        let result: Result<(), String> = async {
            loop {
                tokio::select! {
                    item = frame_rx.recv() => {
                        let Some(item) = item else { break; };
                        let frame = item?;
                        let session_id = frame.session_id;
                        let status = frame.status;
                        let _option = frame.option;
                        match status {
                            3 => {
                                if let Some(sess) = sessions.remove(&session_id) {
                                    for h in sess.handles { h.abort(); }
                                }
                                continue;
                            }
                            4 => continue,
                            1 | 2 => {}
                            other => return Err(format!("unknown mux session status {other}")),
                        }
                        if status == 1 {
                            let Some(target) = frame.target.clone() else {
                                return Err("mux frame without target for new session".to_string());
                            };
                            if let Some(old) = sessions.remove(&session_id) {
                                for h in old.handles { h.abort(); }
                            }
                            generation += 1;
                            let gen = generation;
                            let network = frame.network;
                            let target_ips = match &target.address {
                                Address::Ip(ip) => vec![*ip],
                                Address::Domain(_) => Vec::new(),
                            };
                            let ctx = RouteContext {
                                inbound_tag: inbound_tag.to_string(),
                                network: Some(if network == 2 { Network::Udp } else { Network::Tcp }),
                                source_ips: vec![src.ip()],
                                target_ips,
                                resolved_target_ips: Vec::new(),
                                local_ips: vec![local.ip()],
                                source_port: src.port(),
                                target_port: target.port,
                                local_port: local.port(),
                                vless_route,
                                target_domain: target.address.domain().map(|s| s.to_string()),
                                protocol: Some(inbound_protocol.to_string()),
                                user: user.clone(),
                                attrs: HashMap::new(),
                                inbound_name: Some(inbound_protocol.to_string()),
                                level: level_opt,
                                original_target: Some(network_dest_string(
                                    if network == 2 { "udp" } else { "tcp" },
                                    &target,
                                )),
                                route_target: None,
                            };
                            let decision = self.pick_route(&ctx).await?;
                            let reverse_portal = self.get_reverse_portal(&decision.outbound_tag);
                            let outbound = if reverse_portal.is_some() {
                                None
                            } else {
                                Some(
                                    self.get_outbound(&decision.outbound_tag)
                                        .ok_or_else(|| format!("outbound {} not found", decision.outbound_tag))?,
                                )
                            };
                            let counters = TrafficCounters::new(
                                self,
                                inbound_tag,
                                Some(&decision.outbound_tag),
                                user.as_deref(),
                                level,
                            );
                            let out_stats = MuxSessionStats { counters };
                            if network == 2 {
                                if let Some(portal) = reverse_portal.clone() {
                                    let (mut up_reader, mut up_writer) =
                                        portal.open_udp(&target, src, local)?;
                                    let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                                    let ctrl_w = ctrl_tx.clone();
                                    let writer = tokio::spawn(async move {
                                        while let Some(data) = prx.recv().await {
                                            if up_writer.write_packet(&data).await.is_err() {
                                                let _ = ctrl_w.send(MuxCtrl::Ended { session_id, generation: gen });
                                                break;
                                            }
                                        }
                                        let _ = ctrl_w.send(MuxCtrl::Ended { session_id, generation: gen });
                                    });
                                    let tx_r = tx.clone();
                                    let ctrl_r = ctrl_tx.clone();
                                    let down_counters = out_stats.counters.clone();
                                    let target_r = target.clone();
                                    let reader_task = tokio::spawn(async move {
                                        loop {
                                            match up_reader.read_packet().await {
                                                Ok(Some(payload)) => {
                                                    if payload.is_empty() {
                                                        continue;
                                                    }
                                                    let Some(frame) = build_mux_udp_response_dest(session_id, &target_r, &payload) else { continue; };
                                                    if tx_r.send(frame).is_err() {
                                                        break;
                                                    }
                                                    down_counters.add_down(payload.len() as i64);
                                                }
                                                Ok(None) => break,
                                                Err(_) => break,
                                            }
                                        }
                                        let _ = ctrl_r.send(MuxCtrl::Ended { session_id, generation: gen });
                                    });
                                    sessions.insert(session_id, MuxSession {
                                        generation: gen,
                                        target: target.clone(),
                                        stats: out_stats,
                                        kind: MuxSessionKind::UdpProxy { tx: Some(ptx) },
                                        handles: vec![writer, reader_task],
                                    });
                                } else {
                                let outbound = outbound.as_ref().unwrap();
                                match &outbound.protocol {
                                    OutboundProtocol::Blackhole => {
                                        sessions.insert(session_id, MuxSession {
                                            generation: gen,
                                            target: target.clone(),
                                            stats: out_stats,
                                            kind: MuxSessionKind::Udp {
                                                sock: None,
                                                resolved: "0.0.0.0:0".parse().unwrap(),
                                                outbound: outbound.clone(),
                                            },
                                            handles: Vec::new(),
                                        });
                                    }
                                    OutboundProtocol::Freedom(cfg) => {
                                        let verdict = outbound::evaluate_freedom(
                                            cfg,
                                            &target,
                                            Some(inbound_protocol),
                                            "udp",
                            Some(self.dns.as_ref())
                                        )
                                        .await?;
                                        let effective = match verdict {
                                            outbound::FreedomVerdict::Allow(d) => Some(d),
                                            outbound::FreedomVerdict::Block(_) => None,
                                        };
                                        if let Some(effective) = effective {
                                            let resolved = outbound::resolve_udp_target_with(&effective, &cfg.domain_strategy, Some(self.dns.as_ref())).await?;
                                            let bind_addr = if resolved.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                                            let sock = Arc::new(tokio::net::UdpSocket::bind(bind_addr).await.map_err(|e| format!("failed to bind mux udp socket: {e}"))?);
                                            let tx2 = tx.clone();
                                            let ctrl = ctrl_tx.clone();
                                            let down_counters = out_stats.counters.clone();
                                            let sock2 = sock.clone();
                                            let handle = tokio::spawn(async move {
                                                let mut buf = vec![0u8; 65535];
                                                loop {
                                                    let Ok((n, from)) = sock2.recv_from(&mut buf).await else { break; };
                                                    if n == 0 { continue; }
                                                    let frame = build_mux_udp_response(session_id, &from, &buf[..n]);
                                                    if tx2.send(frame).is_err() { break; }
                                                    down_counters.add_down(n as i64);
                                                }
                                                let _ = ctrl.send(MuxCtrl::Ended { session_id, generation: gen });
                                            });
                                            sessions.insert(session_id, MuxSession {
                                                generation: gen,
                                                target: target.clone(),
                                                stats: out_stats,
                                                kind: MuxSessionKind::Udp {
                                                    sock: Some(sock),
                                                    resolved,
                                                    outbound: outbound.clone(),
                                                },
                                                handles: vec![handle],
                                            });
                                        } else {
                                            sessions.insert(session_id, MuxSession {
                                                generation: gen,
                                                target: target.clone(),
                                                stats: out_stats,
                                                kind: MuxSessionKind::Udp {
                                                    sock: None,
                                                    resolved: "0.0.0.0:0".parse().unwrap(),
                                                    outbound: outbound.clone(),
                                                },
                                                handles: Vec::new(),
                                            });
                                        }
                                    }
                                    _ => {
                                        let (mut up_reader, mut up_writer) =
                                            outbound::dial_udp_with_context(&outbound, &target, Some(inbound_protocol), Some(self), Some(&ctx)).await?;
                                        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                                        let ctrl_w = ctrl_tx.clone();
                                        let writer = tokio::spawn(async move {
                                            while let Some(data) = prx.recv().await {
                                                if up_writer.write_packet(&data).await.is_err() {
                                                    let _ = ctrl_w.send(MuxCtrl::Ended { session_id, generation: gen });
                                                    break;
                                                }
                                            }
                                            let _ = ctrl_w.send(MuxCtrl::Ended { session_id, generation: gen });
                                        });
                                        let tx_r = tx.clone();
                                        let ctrl_r = ctrl_tx.clone();
                                        let down_counters = out_stats.counters.clone();
                                        let target_r = target.clone();
                                        let reader_task = tokio::spawn(async move {
                                            loop {
                                                match up_reader.read_packet().await {
                                                    Ok(Some(payload)) => {
                                                        if payload.is_empty() {
                                                            continue;
                                                        }
                                                        let Some(frame) = build_mux_udp_response_dest(session_id, &target_r, &payload) else { continue; };
                                                        if tx_r.send(frame).is_err() {
                                                            break;
                                                        }
                                                        down_counters.add_down(payload.len() as i64);
                                                    }
                                                    Ok(None) => break,
                                                    Err(_) => break,
                                                }
                                            }
                                            let _ = ctrl_r.send(MuxCtrl::Ended { session_id, generation: gen });
                                        });
                                        sessions.insert(session_id, MuxSession {
                                            generation: gen,
                                            target: target.clone(),
                                            stats: out_stats,
                                            kind: MuxSessionKind::UdpProxy { tx: Some(ptx) },
                                            handles: vec![writer, reader_task],
                                        });
                                    }
                                }
                                }
                            } else if network == 1 {
                                if vision_udp_only {
                                    let _ = tx.send(build_mux_tcp_frame(session_id, 3, 2, None));
                                    continue;
                                }
                                let dial_result = if let Some(portal) = reverse_portal.clone() {
                                    portal.open_tcp(&target, src, local)
                                } else {
                                    let outbound = outbound.as_ref().unwrap();
                                    outbound::dial_with_ctx(outbound, &target, Some(inbound_protocol), Some(self), Some(&ctx)).await
                                };
                                match dial_result {
                                    Ok(server) => {
                                        let (mut sr, mut sw) = tokio::io::split(server);
                                        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                                        let tx_w = tx.clone();
                                        let ctrl_w = ctrl_tx.clone();
                                        let up_counters = out_stats.counters.clone();
                                        let writer = tokio::spawn(async move {
                                            let mut failed = false;
                                            while let Some(data) = prx.recv().await {
                                                if sw.write_all(&data).await.is_err() {
                                                    failed = true;
                                                    break;
                                                }
                                                up_counters.add_up(data.len() as i64);
                                            }
                                            if failed {
                                                let _ = tx_w.send(build_mux_tcp_frame(session_id, 3, 2, None));
                                            }
                                            let _ = ctrl_w.send(MuxCtrl::Ended { session_id, generation: gen });
                                        });
                                        let tx_r = tx.clone();
                                        let ctrl_r = ctrl_tx.clone();
                                        let down_counters = out_stats.counters.clone();
                                        let reader = tokio::spawn(async move {
                                            let mut buf = vec![0u8; 8192];
                                            let mut error = false;
                                            loop {
                                                match sr.read(&mut buf).await {
                                                    Ok(0) => break,
                                                    Ok(n) => {
                                                        let frame = build_mux_tcp_frame(session_id, 2, 1, Some(&buf[..n]));
                                                        if tx_r.send(frame).is_err() {
                                                            error = true;
                                                            break;
                                                        }
                                                        down_counters.add_down(n as i64);
                                                    }
                                                    Err(_) => {
                                                        error = true;
                                                        break;
                                                    }
                                                }
                                            }
                                            let _ = tx_r.send(build_mux_tcp_frame(session_id, 3, if error { 2 } else { 0 }, None));
                                            let _ = ctrl_r.send(MuxCtrl::Ended { session_id, generation: gen });
                                        });
                                        sessions.insert(session_id, MuxSession {
                                            generation: gen,
                                            target: target.clone(),
                                            stats: out_stats,
                                            kind: MuxSessionKind::Tcp { tx: Some(ptx) },
                                            handles: vec![writer, reader],
                                        });
                                    }
                                    Err(_) => {
                                        let _ = tx.send(build_mux_tcp_frame(session_id, 3, 2, None));
                                    }
                                }
                            } else {
                                return Err(format!("unknown mux target network {network}"));
                            }
                        }
                        // Keep (or initial payload of a New) frame.
                        if status == 2 {
                            if let Some(target) = frame.target.clone() {
                                let update = match sessions.get(&session_id) {
                                    Some(MuxSession { kind: MuxSessionKind::Udp { sock: Some(_), outbound, .. }, .. }) => {
                                        match &outbound.protocol {
                                            OutboundProtocol::Freedom(cfg) => Some((outbound.clone(), cfg.domain_strategy.clone())),
                                            _ => None,
                                        }
                                    }
                                    _ => None,
                                };
                                if let Some((outbound, domain_strategy)) = update {
                                    if let OutboundProtocol::Freedom(cfg) = &outbound.protocol {
                                        if let outbound::FreedomVerdict::Allow(effective) = outbound::evaluate_freedom(
                                            cfg,
                                            &target,
                                            Some(inbound_protocol),
                                            "udp",
                            Some(self.dns.as_ref())
                                        )
                                        .await?
                                        {
                                            let resolved = outbound::resolve_udp_target_with(&effective, &domain_strategy, Some(self.dns.as_ref())).await?;
                                            if let Some(sess) = sessions.get_mut(&session_id) {
                                                sess.target = target;
                                                if let MuxSessionKind::Udp { resolved: r, .. } = &mut sess.kind {
                                                    *r = resolved;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let payload = frame.payload;
                        match sessions.get(&session_id) {
                            Some(sess) => match &sess.kind {
                                MuxSessionKind::Udp { sock: Some(sock), resolved, .. } => {
                                    if !payload.is_empty() {
                                        if let Err(e) = sock.send_to(&payload, *resolved).await {
                                            return Err(format!("mux udp send failed: {e}"));
                                        }
                                        sess.stats.counters.add_up(payload.len() as i64);
                                    }
                                }
                                MuxSessionKind::Udp { sock: None, .. } => {}
                                MuxSessionKind::UdpProxy { tx: Some(ptx) } => {
                                    if !payload.is_empty() {
                                        if ptx.send(payload.clone()).is_ok() {
                                            sess.stats.counters.add_up(payload.len() as i64);
                                        }
                                    }
                                }
                                MuxSessionKind::UdpProxy { tx: None } => {}
                                MuxSessionKind::Tcp { tx: Some(ptx) } => {
                                    if !payload.is_empty() {
                                        let _ = ptx.send(payload);
                                    }
                                }
                                MuxSessionKind::Tcp { tx: None } => {}
                            },
                            None => {}
                        }
                    }
                    evt = ctrl_rx.recv() => {
                        let Some(MuxCtrl::Ended { session_id, generation: g }) = evt else { continue; };
                        if let Some(sess) = sessions.get(&session_id) {
                            if sess.generation == g {
                                if let Some(sess) = sessions.remove(&session_id) {
                                    for h in sess.handles { h.abort(); }
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        }.await;
        for (_, sess) in sessions {
            for h in sess.handles { h.abort(); }
        }
        frame_task.abort();
        drop(tx);
        writer_task.abort();
        result
    }
}

impl MuxSessionKind {
    fn _unused(&self) {}
}

fn parse_freedom_delay(v: &serde_json::Value) -> Option<(u64, u64)> {
    match v {
        serde_json::Value::String(s) => {
            let s = s.trim();
            if let Some((a, b)) = s.split_once('-') {
                let min = a.trim().parse::<u64>().ok()?;
                let max = b.trim().parse::<u64>().ok()?;
                Some((min, max))
            } else {
                let n = s.parse::<u64>().ok()?;
                Some((n, n))
            }
        }
        serde_json::Value::Number(n) => {
            let x = n.as_u64()?;
            Some((x, x))
        }
        _ => None,
    }
}

fn parse_freedom_networks(v: &serde_json::Value) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in crate::config::parse_string_list(v)? {
        for part in item.split(',') {
            let p = part.trim().to_ascii_lowercase();
            if p == "tcp" || p == "udp" {
                out.push(p);
            } else if !p.is_empty() {
                return Err(format!("invalid freedom final rule network '{p}'"));
            }
        }
    }
    Ok(out)
}

fn parse_freedom_ips(v: &serde_json::Value) -> Result<Vec<ipnet::IpNet>, String> {
    let mut out = Vec::new();
    for item in crate::config::parse_string_list(v)? {
        let s = item.trim();
        if s.eq_ignore_ascii_case("geoip:private") {
            out.extend(crate::outbound::private_ip_nets().iter().copied());
        } else if let Some(code) = s.strip_prefix("geoip:") {
            let nets = crate::geo::load_geoip("", code)?;
            out.extend(nets.iter().copied());
        } else if let Ok(net) = s.parse::<ipnet::IpNet>() {
            out.push(net);
        } else if let Ok(ip) = s.parse::<std::net::IpAddr>() {
            let net = match ip {
                std::net::IpAddr::V4(v4) => ipnet::IpNet::V4(
                    ipnet::Ipv4Net::new(v4, 32).map_err(|e| e.to_string())?,
                ),
                std::net::IpAddr::V6(v6) => ipnet::IpNet::V6(
                    ipnet::Ipv6Net::new(v6, 128).map_err(|e| e.to_string())?,
                ),
            };
            out.push(net);
        } else {
            return Err(format!("invalid freedom final rule ip '{s}'"));
        }
    }
    Ok(out)
}

fn parse_freedom_final_rules(v: &serde_json::Value) -> Result<Vec<crate::proxy::FreedomFinalRule>, String> {
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| "freedom finalRules must be an array".to_string())?;
    let mut rules = Vec::with_capacity(arr.len());
    for item in arr {
        let action_s = item
            .get("action")
            .and_then(|x| x.as_str())
            .ok_or_else(|| "freedom final rule missing action".to_string())?
            .to_ascii_lowercase();
        let action = match action_s.as_str() {
            "allow" => crate::proxy::FreedomRuleAction::Allow,
            "block" => crate::proxy::FreedomRuleAction::Block,
            other => return Err(format!("invalid freedom final rule action '{other}'")),
        };
        let networks = match item.get("network") {
            Some(x) if !x.is_null() => Some(parse_freedom_networks(x)?),
            _ => None,
        };
        let ports = match item.get("port") {
            Some(x) if !x.is_null() => Some(crate::config::parse_port_value(x)?),
            _ => None,
        };
        let ips = match item.get("ip") {
            Some(x) if !x.is_null() => Some(parse_freedom_ips(x)?),
            _ => None,
        };
        let (block_delay_min, block_delay_max) = item
            .get("blockDelay")
            .and_then(parse_freedom_delay)
            .unwrap_or((30, 90));
        rules.push(crate::proxy::FreedomFinalRule {
            action,
            networks,
            ports,
            ips,
            block_delay_min,
            block_delay_max,
        });
    }
    Ok(rules)
}

fn parse_freedom_config(
    settings: &serde_json::Value,
    target_strategy: Option<&str>,
) -> Result<crate::proxy::FreedomConfig, String> {
    let domain_strategy = settings
        .get("domainStrategy")
        .and_then(|v| v.as_str())
        .or(target_strategy)
        .unwrap_or("AsIs")
        .to_string();
    let redirect = match settings.get("redirect") {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    let final_rules = match settings.get("finalRules") {
        Some(v) => parse_freedom_final_rules(v)?,
        None => Vec::new(),
    };
    Ok(crate::proxy::FreedomConfig {
        domain_strategy,
        redirect,
        final_rules,
    })
}

fn parse_dns_outbound_config(settings: &serde_json::Value) -> Result<crate::proxy::DnsOutboundConfig, String> {
    let obj = settings.as_object();
    let get_str = |key: &str| obj.and_then(|o| o.get(key)).and_then(|v| v.as_str());
    let rewrite_network = get_str("rewriteNetwork")
        .or_else(|| get_str("network"))
        .unwrap_or("udp")
        .to_ascii_lowercase();
    let rewrite_address = get_str("rewriteAddress")
        .or_else(|| get_str("address"))
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let rewrite_port = obj
        .and_then(|o| o.get("rewritePort").or_else(|| o.get("port")))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    let mut rules = Vec::new();
    if let Some(arr) = obj.and_then(|o| o.get("rules")).and_then(|v| v.as_array()) {
        for item in arr {
            let action = item
                .get("action")
                .and_then(|v| v.as_str())
                .unwrap_or("hijack")
                .to_ascii_lowercase();
            if !matches!(action.as_str(), "direct" | "drop" | "return" | "hijack") {
                return Err(format!("unknown DNS outbound rule action: {action}"));
            }
            let qtypes = match item.get("qType") {
                Some(v) if !v.is_null() => {
                    let ranges = crate::config::parse_port_value(v)?;
                    let mut list = Vec::new();
                    for (a, b) in ranges {
                        for q in a..=b {
                            list.push(q);
                        }
                    }
                    Some(list)
                }
                _ => None,
            };
            let mut domains = Vec::new();
            if let Some(d) = item.get("domain") {
                for s in crate::config::parse_string_list(d)? {
                    domains.push(crate::router::parse_domain_rule(&s));
                }
            }
            let rcode = item.get("rCode").and_then(|v| v.as_u64()).unwrap_or(0) as u8;
            rules.push(crate::proxy::DnsOutboundRule {
                action,
                qtypes,
                domains,
                rcode,
            });
        }
    } else if obj.and_then(|o| o.get("nonIPQuery")).is_some()
        || obj.and_then(|o| o.get("blockTypes")).is_some()
    {
        let mode = get_str("nonIPQuery").unwrap_or("reject").to_ascii_lowercase();
        let drop_other = mode == "drop";
        let direct_other = mode == "skip";
        if let Some(bt) = obj.and_then(|o| o.get("blockTypes")).and_then(|v| v.as_array()) {
            let mut qt = Vec::new();
            for item in bt {
                if let Some(q) = item.as_u64() {
                    qt.push(q as u16);
                }
            }
            if !qt.is_empty() {
                rules.push(crate::proxy::DnsOutboundRule {
                    action: if drop_other { "drop".to_string() } else { "return".to_string() },
                    qtypes: Some(qt),
                    domains: Vec::new(),
                    rcode: 5,
                });
            }
        }
        rules.push(crate::proxy::DnsOutboundRule {
            action: "hijack".to_string(),
            qtypes: Some(vec![1, 28]),
            domains: Vec::new(),
            rcode: 0,
        });
        rules.push(crate::proxy::DnsOutboundRule {
            action: if drop_other {
                "drop".to_string()
            } else if direct_other {
                "direct".to_string()
            } else {
                "return".to_string()
            },
            qtypes: None,
            domains: Vec::new(),
            rcode: 5,
        });
    }
    Ok(crate::proxy::DnsOutboundConfig {
        rewrite_network,
        rewrite_address,
        rewrite_port,
        rules,
    })
}

pub fn parse_outbound_json(cfg: &OutboundConfig) -> Result<OutboundSpec, String> {
    let stream = parse_stream_json(&cfg.stream_settings)?;
    let proxy_tag = cfg
        .proxy_settings
        .get("tag")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());
    let sock_dialer = stream
        .sockopt
        .as_ref()
        .and_then(|s| s.dialer_proxy.clone());
    if proxy_tag.is_some() && sock_dialer.is_some() {
        return Err(format!(
            "outbound {}: proxySettings.tag is conflicted with sockopt.dialerProxy",
            cfg.tag
        ));
    }
    let dialer_proxy = proxy_tag.or(sock_dialer);
    let mux = if cfg.mux_settings.is_object() {
        let o = cfg.mux_settings.as_object().unwrap();
        let enabled = o.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
        let concurrency = o.get("concurrency").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let xudp_concurrency = o.get("xudpConcurrency").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
        let xu = o
            .get("xudpProxyUDP443")
            .and_then(|v| v.as_str())
            .unwrap_or("reject")
            .to_string();
        match xu.as_str() {
            "reject" | "allow" | "skip" => {}
            other => return Err(format!("unknown xudpProxyUDP443: {other}")),
        }
        let concurrency = if enabled && concurrency == 0 { 8 } else { concurrency };
        Some(crate::proxy::MuxConfig {
            enabled,
            concurrency,
            xudp_concurrency,
            xudp_proxy_udp443: xu,
        })
    } else {
        None
    };
    let settings = &cfg.settings;
    let protocol = match cfg.protocol.to_ascii_lowercase().as_str() {
        "freedom" | "direct" => OutboundProtocol::Freedom(parse_freedom_config(
            settings,
            cfg.target_strategy.as_deref(),
        )?),
        "blackhole" | "block" => OutboundProtocol::Blackhole,
        "socks" => {
            let (server, user, pass) = parse_client_server(settings, "SOCKS")?;
            OutboundProtocol::Socks(SocksClientConfig {
                server,
                username: user,
                password: pass,
            })
        }
        "http" => {
            let (server, user, pass) = parse_client_server(settings, "HTTP")?;
            OutboundProtocol::Http(HttpClientConfig {
                server,
                username: user,
                password: pass,
            })
        }
        "vless" => {
            let (address, port, id, flow, email, level, encryption, testpre, testseed, reverse) =
                parse_vless_client(settings)?;
            let enc = crate::proto::vless_encryption::parse_client_encryption(&encryption)?;
            OutboundProtocol::Vless(crate::proto::vless::VlessClientConfig {
                server: crate::net::Destination::new(crate::net::Address::parse(&address), port),
                uuid: id,
                flow,
                email,
                level,
                encryption,
                enc,
                testpre,
                testseed,
                reverse,
            })
        }
        "trojan" => {
            let (address, port, password, email, level) = parse_trojan_client(settings)?;
            OutboundProtocol::Trojan(crate::proto::trojan::TrojanClientConfig {
                server: crate::net::Destination::new(crate::net::Address::parse(&address), port),
                password,
                email,
                level,
            })
        }
        "shadowsocks" | "ss" => {
            let (address, port, method, password, email, level) = parse_ss_client(settings)?;
            OutboundProtocol::Shadowsocks(
                crate::proto::shadowsocks::ShadowsocksClientConfig {
                    server: crate::net::Destination::new(
                        crate::net::Address::parse(&address),
                        port,
                    ),
                    method,
                    password,
                    email,
                    level,
                },
            )
        }
        "vmess" => {
            let (address, port, id, security, experiments, email, level) =
                parse_vmess_client(settings)?;
            OutboundProtocol::Vmess(crate::proto::vmess::VmessClientConfig {
                server: crate::net::Destination::new(crate::net::Address::parse(&address), port),
                uuid: id,
                security,
                experiments,
                email,
                level,
            })
        }
        "dns" => OutboundProtocol::Dns(parse_dns_outbound_config(settings)?),
        "loopback" => {
            let inbound_tag = settings
                .get("inboundTag")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let sniffing = crate::sniff::SniffingConfig::parse_json(
                settings.get("sniffing").unwrap_or(&serde_json::Value::Null),
            )?;
            OutboundProtocol::Loopback(crate::proxy::LoopbackConfig {
                inbound_tag,
                sniffing,
            })
        }
        other => {
            return Err(format!(
                "unsupported outbound protocol '{other}' in this phase (supported: freedom, blackhole, socks, http, vless, trojan, shadowsocks, vmess, dns, loopback)"
            ))
        }
    };
    Ok(OutboundSpec {
        tag: cfg.tag.clone(),
        protocol,
        stream,
        send_through: cfg.send_through.clone(),
        target_strategy: cfg.target_strategy.clone(),
        dialer_proxy,
        mux,
        resolver: None,
    })
}

fn parse_client_server(
    settings: &serde_json::Value,
    kind: &str,
) -> Result<(crate::net::Destination, String, String), String> {
    let mut address = addr_from_json(settings.get("address").unwrap_or(&serde_json::Value::Null));
    let mut port = settings
        .get("port")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u16;
    let mut user = settings
        .get("user")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut pass = settings
        .get("pass")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(servers) = settings.get("servers").and_then(|v| v.as_array()) {
        if servers.len() != 1 {
            return Err(format!("{kind} settings: \"servers\" should have one and only one member"));
        }
        let s = &servers[0];
        if let Some(a) = s.get("address").and_then(|v| v.as_str()) {
            if !a.is_empty() {
                address = Some(a.to_string());
            }
        }
        if let Some(p) = s.get("port").and_then(|v| v.as_u64()) {
            if p > 0 {
                port = p as u16;
            }
        }
        if let Some(users) = s.get("users").and_then(|v| v.as_array()) {
            if let Some(u) = users.first() {
                if let Some(x) = u.get("user").and_then(|v| v.as_str()) {
                    user = x.to_string();
                }
                if let Some(x) = u.get("pass").and_then(|v| v.as_str()) {
                    pass = x.to_string();
                }
            }
        }
    }
    let address = address.ok_or_else(|| format!("{kind} outbound settings missing address"))?;
    if port == 0 {
        return Err(format!("{kind} outbound settings missing port"));
    }
    Ok((
        crate::net::Destination::new(crate::net::Address::parse(&address), port),
        user,
        pass,
    ))
}


pub(crate) fn parse_vless_testseed(v: Option<&serde_json::Value>) -> Result<Vec<u32>, String> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let arr = v
        .as_array()
        .ok_or_else(|| "VLESS testseed must be an array".to_string())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let n = item
            .as_u64()
            .ok_or_else(|| "VLESS testseed entries must be non-negative integers".to_string())?;
        out.push(n as u32);
    }
    Ok(out)
}

fn parse_vless_reverse(
    v: Option<&serde_json::Value>,
    simplified: bool,
) -> Result<Option<crate::users::VlessReverseConfig>, String> {
    let Some(v) = v else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    if !simplified {
        return Err(
            "VLESS users: please use simplified outbound's config style to use \"reverse\""
                .to_string(),
        );
    }
    let tag = v
        .get("tag")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    if tag.is_empty() {
        return Err("VLESS reverse: \"tag\" can't be empty".to_string());
    }
    let sniffing = match v.get("sniffing") {
        Some(s) if !s.is_null() => Some(
            crate::sniff::SniffingConfig::parse_json(s)
                .map_err(|e| format!("VLESS reverse: invalid \"sniffing\" config: {e}"))?,
        ),
        _ => None,
    };
    Ok(Some(crate::users::VlessReverseConfig { tag, sniffing }))
}

fn parse_vless_client(
    settings: &serde_json::Value,
) -> Result<(String, u16, String, String, String, u32, String, u32, Vec<u32>, Option<crate::users::VlessReverseConfig>), String> {
    let simplified = settings.get("vnext").and_then(|v| v.as_array()).is_none();
    let (rec, user) = match settings.get("vnext").and_then(|v| v.as_array()) {
        Some(vnext) => {
            if vnext.len() != 1 {
                return Err(
                    "VLESS settings: \"vnext\" should have one and only one member".to_string(),
                );
            }
            let rec = &vnext[0];
            let users = rec
                .get("users")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "VLESS vnext: missing users".to_string())?;
            if users.len() != 1 {
                return Err(
                    "VLESS vnext: \"users\" should have one and only one member".to_string(),
                );
            }
            (rec.clone(), users[0].clone())
        }
        None => (settings.clone(), settings.clone()),
    };
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "VLESS vnext: \"address\" is not set".to_string())?
        .to_string();
    let port = rec.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    if port == 0 {
        return Err("VLESS outbound invalid port".to_string());
    }
    let id_raw = user
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "VLESS user missing id".to_string())?;
    let id = crate::proto::vless::normalize_uuid(id_raw)?;
    let flow = user
        .get("flow")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    match flow.as_str() {
        "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443" => {}
        other => return Err(format!("VLESS users: \"flow\" doesn't support \"{other}\" in this version")),
    }
    let encryption = user
        .get("encryption")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let _ = crate::proto::vless_encryption::parse_client_encryption(&encryption)?;
    let email = user
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let level = user.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let testpre = user.get("testpre").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let testseed = parse_vless_testseed(user.get("testseed"))?;
    let reverse = parse_vless_reverse(user.get("reverse"), simplified)?;
    Ok((
        address, port, id, flow, email, level, encryption, testpre, testseed, reverse,
    ))
}

fn parse_trojan_client(
    settings: &serde_json::Value,
) -> Result<(String, u16, String, String, u32), String> {
    let rec = match settings.get("servers").and_then(|v| v.as_array()) {
        Some(servers) => {
            if servers.len() != 1 {
                return Err(
                    "Trojan settings: \"servers\" should have one and only one member".to_string(),
                );
            }
            &servers[0]
        }
        None => settings,
    };
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Trojan server address is not set.".to_string())?
        .to_string();
    let port = rec.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    if port == 0 {
        return Err("Invalid Trojan port.".to_string());
    }
    let password = rec
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if password.is_empty() {
        return Err("Trojan password is not specified.".to_string());
    }
    if let Some(flow) = rec.get("flow").and_then(|v| v.as_str()) {
        if !flow.is_empty() {
            return Err("Flow for Trojan has been removed".to_string());
        }
    }
    let email = rec
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let level = rec.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    Ok((address, port, password, email, level))
}

fn parse_ss_client(
    settings: &serde_json::Value,
) -> Result<(String, u16, String, String, String, u32), String> {
    let rec = match settings.get("servers").and_then(|v| v.as_array()) {
        Some(servers) => {
            if servers.len() != 1 {
                return Err(
                    "Shadowsocks settings: \"servers\" should have one and only one member"
                        .to_string(),
                );
            }
            &servers[0]
        }
        None => settings,
    };
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Shadowsocks server address is not set.".to_string())?
        .to_string();
    let port = rec.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    if port == 0 {
        return Err("Invalid Shadowsocks port.".to_string());
    }
    let method = rec
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if SsCipherKind::from_str(&method).is_none()
        && crate::proto::ss2022::Ss2022Method::from_str(&method).is_none()
    {
        return Err(format!("unsupported shadowsocks cipher method: {method}"));
    }
    let password = rec
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if password.is_empty() {
        return Err("Shadowsocks password is not specified.".to_string());
    }
    let email = rec
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let level = rec.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    Ok((address, port, method, password, email, level))
}


fn parse_vmess_client(
    settings: &serde_json::Value,
) -> Result<(String, u16, String, String, String, String, u32), String> {
    let (rec, user) = match settings.get("vnext").and_then(|v| v.as_array()) {
        Some(vnext) => {
            if vnext.len() != 1 {
                return Err(
                    "VMess settings: \"vnext\" should have one and only one member".to_string(),
                );
            }
            let rec = &vnext[0];
            let users = rec
                .get("users")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "VMess vnext: missing users".to_string())?;
            if users.len() != 1 {
                return Err(
                    "VMess vnext: \"users\" should have one and only one member".to_string(),
                );
            }
            (rec.clone(), users[0].clone())
        }
        None => (settings.clone(), settings.clone()),
    };
    let address = rec
        .get("address")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "VMess vnext: \"address\" is not set".to_string())?
        .to_string();
    let port = rec.get("port").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
    if port == 0 {
        return Err("VMess outbound invalid port".to_string());
    }
    let id_raw = user
        .get("id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "VMess user missing id".to_string())?;
    let id = crate::proto::vless::normalize_uuid(id_raw)?;
    let security = user
        .get("security")
        .and_then(|v| v.as_str())
        .unwrap_or("auto")
        .to_string();
    crate::proto::vmess::resolve_security(&security)?;
    let experiments = user
        .get("experiments")
        .or_else(|| user.get("testsEnabled"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let email = user
        .get("email")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let level = user.get("level").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    Ok((address, port, id, security, experiments, email, level))
}

pub fn parse_stream_json(stream: &serde_json::Value) -> Result<StreamSpec, String> {
    let spec = StreamSpec::from_json(stream)?;
    spec.validate_supported()?;
    Ok(spec)
}

pub fn validate_config(config: &XrayConfig) -> Result<(), String> {
    // Build everything without starting listeners.
    let mut outbounds = Vec::new();
    for ob in &config.outbounds {
        outbounds.push(parse_outbound_json(ob)?);
    }
    for ib in &config.inbounds {
        crate::inbound::parse_inbound_json(ib)?;
    }
    let _ = Router::new(
        &config.routing,
        outbounds.first().map(|o| o.tag.clone()),
        outbounds.iter().map(|o| o.tag.clone()).collect(),
    )?;
    if config.api.is_enabled() {
        let _ = config.api.listen.parse::<SocketAddr>().map_err(|e| {
            format!("invalid api.listen '{}': {}", config.api.listen, e)
        })?;
    }
    let _ = crate::dns::DnsResolver::from_config(&config.dns, &config.fakedns)?;
    let _ = crate::metrics::parse_metrics_config(&config.metrics)?;
    crate::geodata::validate_config(&config.geodata)?;
    if let Some(mask) = config.log.mask_address.as_deref() {
        crate::logging::parse_mask_address(mask)?;
    }
    Ok(())
}

pub fn runtime_inbound_from_json(cfg: &InboundConfig) -> Result<InboundSpec, String> {
    crate::inbound::parse_inbound_json(cfg)
}

pub fn parse_ip_or_any(s: &str) -> Result<IpAddr, String> {
    crate::net::parse_listen_ip(s)
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[test]
    fn policy_level_timeouts_and_buffer_parse() {
        let cfg = serde_json::json!({
            "system": {"statsOutboundUplink": true},
            "levels": {
                "1": {
                    "handshake": 7,
                    "connIdle": 11,
                    "uplinkOnly": 2,
                    "downlinkOnly": 3,
                    "bufferSize": 64,
                    "statsUserUplink": true
                }
            }
        });
        let pm = PolicyManager::from_config(&cfg);
        assert!(pm.system.outbound_uplink);
        let p1 = pm.user_policy(1);
        assert_eq!(p1.handshake, std::time::Duration::from_secs(7));
        assert_eq!(p1.conn_idle, std::time::Duration::from_secs(11));
        assert_eq!(p1.uplink_only, std::time::Duration::from_secs(2));
        assert_eq!(p1.downlink_only, std::time::Duration::from_secs(3));
        assert_eq!(p1.buffer_size_kb, Some(64));
        assert!(p1.user_uplink);
        let p2 = pm.user_policy(2);
        assert_eq!(p2.handshake, std::time::Duration::from_secs(60));
        assert_eq!(p2.conn_idle, std::time::Duration::from_secs(300));
        assert_eq!(p2.uplink_only, std::time::Duration::from_secs(1));
        assert_eq!(p2.downlink_only, std::time::Duration::from_secs(1));
        assert_eq!(p2.buffer_size_kb, None);
    }
}
