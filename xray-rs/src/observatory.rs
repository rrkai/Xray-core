use crate::app::App;
use crate::net::{Destination, Address};
use serde_json::Value;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug, Default)]
pub struct HealthPingStats {
    pub all: u32,
    pub fail: u32,
    pub average_ms: f64,
    pub deviation_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

#[derive(Clone, Debug, Default)]
pub struct OutboundStatus {
    pub tag: String,
    pub alive: bool,
    pub delay_ms: i64,
    pub last_error: String,
    pub last_try_time: i64,
    pub last_seen_time: i64,
    pub health: Option<HealthPingStats>,
}

pub struct Observatory {
    statuses: RwLock<HashMap<String, OutboundStatus>>,
}

impl std::fmt::Debug for Observatory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Observatory")
            .field("count", &self.statuses.read().map(|m| m.len()).unwrap_or(0))
            .finish()
    }
}

struct ObsConfig {
    selectors: Vec<String>,
    probe_url: String,
    interval: Duration,
    concurrency: bool,
}

struct BurstConfig {
    selectors: Vec<String>,
    destination: String,
    interval: Duration,
    sampling: usize,
    timeout: Duration,
    method: String,
}

pub fn parse_duration(value: Option<&Value>, default_secs: u64) -> Duration {
    let Some(v) = value else {
        return Duration::from_secs(default_secs);
    };
    if let Some(n) = v.as_u64() {
        // Xray JSON duration values are nanoseconds (Go time.Duration).
        if n > 0 {
            return Duration::from_nanos(n);
        }
    }
    if let Some(f) = v.as_f64() {
        if f > 0.0 {
            return Duration::from_nanos(f as u64);
        }
    }
    if let Some(s) = v.as_str() {
        if let Some(d) = parse_duration_str(s) {
            return d;
        }
    }
    Duration::from_secs(default_secs)
}

fn parse_duration_str(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;
    let mut num = String::new();
    let mut unit = String::new();
    let mut any = false;
    let flush = |num: &mut String, unit: &mut String, total: &mut Duration| -> bool {
        if num.is_empty() || unit.is_empty() {
            return false;
        }
        let Ok(v) = num.parse::<f64>() else { return false; };
        if !v.is_finite() || v < 0.0 {
            return false;
        }
        let d = match unit.as_str() {
            "ns" => Duration::from_nanos(v as u64),
            "us" | "µs" => Duration::from_nanos((v * 1_000.0) as u64),
            "ms" => Duration::from_nanos((v * 1_000_000.0) as u64),
            "s" => Duration::from_nanos((v * 1_000_000_000.0) as u64),
            "m" => Duration::from_nanos((v * 60_000_000_000.0) as u64),
            "h" => Duration::from_nanos((v * 3_600_000_000_000.0) as u64),
            _ => return false,
        };
        *total += d;
        num.clear();
        unit.clear();
        true
    };
    for ch in s.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            if !unit.is_empty() && !flush(&mut num, &mut unit, &mut total) {
                return None;
            }
            num.push(ch);
        } else if ch.is_alphabetic() || ch == 'µ' {
            unit.push(ch);
        } else if ch.is_whitespace() {
            continue;
        } else {
            return None;
        }
    }
    if !num.is_empty() || !unit.is_empty() {
        if !flush(&mut num, &mut unit, &mut total) {
            return None;
        }
        any = true;
    }
    if any { Some(total) } else { None }
}

fn selector_matches(selectors: &[String], tag: &str) -> bool {
    selectors.iter().any(|s| !s.is_empty() && tag.starts_with(s))
}

fn parse_observatory_config(value: &Value) -> Option<ObsConfig> {
    let obj = value.as_object()?;
    let selectors: Vec<String> = obj
        .get("subjectSelector")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if selectors.is_empty() {
        return None;
    }
    let probe_url = obj
        .get("probeURL")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("https://www.google.com/generate_204")
        .to_string();
    let mut interval = parse_duration(obj.get("probeInterval"), 10);
    if interval.is_zero() {
        interval = Duration::from_secs(10);
    }
    let concurrency = obj
        .get("enableConcurrency")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    Some(ObsConfig {
        selectors,
        probe_url,
        interval,
        concurrency,
    })
}

fn parse_burst_config(value: &Value) -> Option<BurstConfig> {
    let obj = value.as_object()?;
    let selectors: Vec<String> = obj
        .get("subjectSelector")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();
    if selectors.is_empty() {
        return None;
    }
    let ping = obj.get("pingConfig")?;
    let destination = ping
        .get("destination")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("https://connectivitycheck.gstatic.com/generate_204")
        .trim()
        .to_string();
    let mut interval = parse_duration(ping.get("interval"), 60);
    if interval.is_zero() {
        interval = Duration::from_secs(60);
    } else if interval < Duration::from_secs(10) {
        interval = Duration::from_secs(10);
    }
    let sampling = ping
        .get("sampling")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let sampling = if sampling == 0 { 10 } else { sampling };
    let mut timeout = parse_duration(ping.get("timeout"), 5);
    if timeout.is_zero() {
        timeout = Duration::from_secs(5);
    }
    let method = ping
        .get("httpMethod")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "HEAD".to_string());
    Some(BurstConfig {
        selectors,
        destination,
        interval,
        sampling,
        timeout,
        method,
    })
}

struct ProbeTarget {
    destination: Destination,
    host: String,
    tls: bool,
    path: String,
}

fn parse_probe_url(url: &str) -> Result<ProbeTarget, String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported probe url scheme: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], format!("/{}", &rest[idx..])),
            None => (rest, "/".to_string()),
        },
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    if authority.is_empty() {
        return Err("probe url has empty host".to_string());
    }
    let default_port = if tls { 443 } else { 80 };
    let destination = Destination::parse_host_port(authority, default_port)?;
    let host = destination
        .address
        .domain()
        .map(|d| d.to_string())
        .unwrap_or_else(|| authority.to_string());
    let host = host.trim_matches(['[', ']']).to_string();
    Ok(ProbeTarget {
        destination,
        host,
        tls,
        path,
    })
}

async fn probe_url(
    app: &Arc<App>,
    tag: &str,
    url: &str,
    method: &str,
) -> Result<u64, String> {
    let target = parse_probe_url(url)?;
    let outbound = app
        .get_outbound(tag)
        .ok_or_else(|| format!("outbound {tag} not found"))?;
    let started = Instant::now();
    let stream = crate::outbound::dial(&outbound, &target.destination, Some("http"), Some(app)).await?;
    let mut stream: crate::proxy::BoxedStream = if target.tls {
        crate::transport::ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let mut cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("invalid probe server name: {e}"))?;
        let tls = connector
            .connect(name, stream)
            .await
            .map_err(|e| format!("probe tls handshake failed: {e}"))?;
        Box::new(tls)
    } else {
        stream
    };
    let host_header = if target.destination.port == if target.tls { 443 } else { 80 } {
        target.host.clone()
    } else if matches!(target.destination.address, Address::Ip(std::net::IpAddr::V6(_))) {
        format!("[{}]:{}", target.host, target.destination.port)
    } else {
        format!("{}:{}", target.host, target.destination.port)
    };
    let req = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        target.path, host_header
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("probe write failed: {e}"))?;
    let mut buf = [0u8; 1024];
    let mut got = Vec::with_capacity(1024);
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("probe read failed: {e}"))?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
        if got.windows(4).any(|w| w == b"\r\n\r\n") || got.len() >= 4096 {
            break;
        }
    }
    if got.is_empty() {
        return Err("probe got empty response".to_string());
    }
    if !got.starts_with(b"HTTP/") {
        return Err("probe response is not HTTP".to_string());
    }
    let delay = started.elapsed().as_millis().max(1) as u64;
    Ok(delay)
}

impl Observatory {
    pub fn from_config(_observatory: &Value, _burst: &Value) -> Arc<Self> {
        Arc::new(Self {
            statuses: RwLock::new(HashMap::new()),
        })
    }

    pub fn snapshot(&self) -> HashMap<String, OutboundStatus> {
        self.statuses.read().unwrap().clone()
    }

    pub fn get(&self, tag: &str) -> Option<OutboundStatus> {
        self.statuses.read().unwrap().get(tag).cloned()
    }

    pub fn set(&self, status: OutboundStatus) {
        self.statuses
            .write()
            .unwrap()
            .insert(status.tag.clone(), status);
    }

    fn prune(&self, keep: &[String]) {
        self.statuses
            .write()
            .unwrap()
            .retain(|tag, _| keep.iter().any(|t| t == tag));
    }

    fn remove(&self, tag: &str) {
        self.statuses.write().unwrap().remove(tag);
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn start(app: Arc<App>, obs: Arc<Observatory>) {
    if let Some(cfg) = parse_observatory_config(&app.config.observatory) {
        tokio::spawn(run_standard(app.clone(), obs.clone(), cfg));
    }
    if let Some(cfg) = parse_burst_config(&app.config.burst_observatory) {
        tokio::spawn(run_burst(app, obs, cfg));
    }
}

async fn run_standard(app: Arc<App>, obs: Arc<Observatory>, cfg: ObsConfig) {
    loop {
        let tags: Vec<String> = app
            .outbound_tags()
            .into_iter()
            .filter(|t| selector_matches(&cfg.selectors, t))
            .collect();
        for tag in obs.snapshot().keys() {
            if !tags.iter().any(|t| t == tag) {
                obs.remove(tag);
            }
        }
        if cfg.concurrency {
            let mut handles = Vec::new();
            for tag in &tags {
                let app2 = app.clone();
                let obs2 = obs.clone();
                let url = cfg.probe_url.clone();
                let tag2 = tag.clone();
                handles.push(tokio::spawn(async move {
                    let res = tokio::time::timeout(Duration::from_secs(5), probe_url(&app2, &tag2, &url, "GET")).await;
                    let now = now_unix();
                    let status = match res {
                        Ok(Ok(delay)) => OutboundStatus {
                            tag: tag2.clone(),
                            alive: true,
                            delay_ms: delay as i64,
                            last_error: String::new(),
                            last_try_time: now,
                            last_seen_time: now,
                            health: None,
                        },
                        Ok(Err(e)) => OutboundStatus {
                            tag: tag2.clone(),
                            alive: false,
                            delay_ms: 99999999,
                            last_error: e,
                            last_try_time: now,
                            last_seen_time: 0,
                            health: None,
                        },
                        Err(_) => OutboundStatus {
                            tag: tag2.clone(),
                            alive: false,
                            delay_ms: 99999999,
                            last_error: "probe timeout".to_string(),
                            last_try_time: now,
                            last_seen_time: 0,
                            health: None,
                        },
                    };
                    obs2.set(status);
                }));
            }
            for h in handles {
                let _ = h.await;
            }
            tokio::time::sleep(cfg.interval).await;
        } else {
            let mut sorted = tags;
            sorted.sort();
            for tag in sorted {
                let res = tokio::time::timeout(Duration::from_secs(5), probe_url(&app, &tag, &cfg.probe_url, "GET")).await;
                let now = now_unix();
                let status = match res {
                    Ok(Ok(delay)) => OutboundStatus {
                        tag: tag.clone(),
                        alive: true,
                        delay_ms: delay as i64,
                        last_error: String::new(),
                        last_try_time: now,
                        last_seen_time: now,
                        health: None,
                    },
                    Ok(Err(e)) => OutboundStatus {
                        tag: tag.clone(),
                        alive: false,
                        delay_ms: 99999999,
                        last_error: e,
                        last_try_time: now,
                        last_seen_time: 0,
                        health: None,
                    },
                    Err(_) => OutboundStatus {
                        tag: tag.clone(),
                        alive: false,
                        delay_ms: 99999999,
                        last_error: "probe timeout".to_string(),
                        last_try_time: now,
                        last_seen_time: 0,
                        health: None,
                    },
                };
                obs.set(status);
                tokio::time::sleep(cfg.interval).await;
            }
        }
    }
}

struct BurstState {
    windows: HashMap<String, VecDeque<Option<f64>>>,
}

impl BurstState {
    fn put(&mut self, tag: &str, sample: Option<f64>, cap: usize) {
        let w = self.windows.entry(tag.to_string()).or_default();
        while w.len() >= cap {
            w.pop_front();
        }
        w.push_back(sample);
    }

    fn compute(&self, tag: &str) -> HealthPingStats {
        let Some(w) = self.windows.get(tag) else {
            return HealthPingStats::default();
        };
        let mut stats = HealthPingStats::default();
        let mut values = Vec::new();
        for s in w.iter() {
            match s {
                Some(v) => values.push(*v),
                None => stats.fail += 1,
            }
        }
        stats.all = (values.len() + stats.fail as usize) as u32;
        let cnt = values.len();
        if cnt == 0 {
            return stats;
        }
        let sum: f64 = values.iter().sum();
        let avg = sum / cnt as f64;
        stats.average_ms = avg;
        stats.min_ms = values.iter().cloned().fold(f64::INFINITY, f64::min);
        stats.max_ms = values.iter().cloned().fold(0.0, f64::max);
        let dev = if cnt < 2 {
            avg / 2.0
        } else {
            let var: f64 = values.iter().map(|v| (v - avg).powi(2)).sum::<f64>() / cnt as f64;
            var.sqrt()
        };
        stats.deviation_ms = dev;
        stats
    }
}

async fn run_burst(app: Arc<App>, obs: Arc<Observatory>, cfg: BurstConfig) {
    let mut state = BurstState {
        windows: HashMap::new(),
    };
    let mut first_round = true;
    loop {
        let tags: Vec<String> = app
            .outbound_tags()
            .into_iter()
            .filter(|t| selector_matches(&cfg.selectors, t))
            .collect();
        state.windows.retain(|tag, _| tags.iter().any(|t| t == tag));
        obs.prune(&tags);
        if tags.is_empty() {
            tokio::time::sleep(cfg.interval).await;
            continue;
        }
        let rounds = if first_round { 1 } else { cfg.sampling };
        if first_round {
            first_round = false;
        }
        for _ in 0..rounds {
            let mut handles = Vec::new();
            for tag in &tags {
                let app2 = app.clone();
                let tag2 = tag.clone();
                let url = cfg.destination.clone();
                let method = cfg.method.clone();
                let timeout = cfg.timeout;
                handles.push(tokio::spawn(async move {
                    let res = tokio::time::timeout(timeout, probe_url(&app2, &tag2, &url, &method)).await;
                    let sample = match res {
                        Ok(Ok(ms)) => Some(ms as f64),
                        _ => None,
                    };
                    (tag2, sample)
                }));
            }
            for h in handles {
                if let Ok((tag, sample)) = h.await {
                    state.put(&tag, sample, cfg.sampling);
                    let stats = state.compute(&tag);
                    let now = now_unix();
                    let alive = stats.all > stats.fail;
                    let delay = if alive { stats.average_ms.round() as i64 } else { 99999999 };
                    obs.set(OutboundStatus {
                        tag: tag.clone(),
                        alive,
                        delay_ms: delay,
                        last_error: if alive { String::new() } else { "health check failed".to_string() },
                        last_try_time: now,
                        last_seen_time: if alive { now } else { 0 },
                        health: Some(stats),
                    });
                }
            }
            tokio::time::sleep(cfg.interval).await;
        }
    }
}
