use crate::app::App;
use crate::net::Destination;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

const MAX_DOWNLOAD_SIZE: usize = 256 * 1024 * 1024;
const MAX_REDIRECTS: usize = 20;

#[derive(Clone, Debug)]
struct AssetSpec {
    url: String,
    file: String,
}

#[derive(Clone, Debug)]
struct GeodataConfig {
    cron: String,
    outbound: String,
    assets: Vec<AssetSpec>,
}

fn parse_geodata_config(value: &Value) -> Result<Option<GeodataConfig>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let Some(obj) = value.as_object() else {
        return Err("geodata config must be an object".to_string());
    };
    if obj.is_empty() {
        return Ok(None);
    }
    let cron = match obj.get("cron") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                return Err("invalid geodata cron: empty spec string".to_string());
            }
            s.clone()
        }
        Some(_) => return Err("geodata cron must be a string".to_string()),
    };
    let outbound = obj
        .get("outbound")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let mut assets = Vec::new();
    if let Some(arr) = obj.get("assets").and_then(|v| v.as_array()) {
        for item in arr {
            let ao = item
                .as_object()
                .ok_or_else(|| "geodata asset must be an object".to_string())?;
            let url = ao
                .get("url")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let file = ao
                .get("file")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let url = migrate_geodata_url(&url);
            validate_https_url(&url)?;
            validate_asset_file(&file)?;
            assets.push(AssetSpec { url, file });
        }
    }
    if !cron.is_empty() {
        let schedule = parse_cron(&cron)?;
        if schedule
            .every
            .is_some_and(|d| d < Duration::from_secs(60))
        {
            return Err("geodata cron interval must be at least 1 minute".to_string());
        }
    }
    Ok(Some(GeodataConfig {
        cron,
        outbound,
        assets,
    }))
}

fn migrate_geodata_url(url: &str) -> String {
    let lower = url.to_ascii_lowercase();
    if lower.ends_with(".dat")
        && (lower.starts_with("https://github.com/xtls/xray-rules-dat/")
            || lower.starts_with("https://raw.githubusercontent.com/xtls/xray-rules-dat/"))
    {
        return format!("{url}.gz");
    }
    url.to_string()
}

fn validate_https_url(url: &str) -> Result<(), String> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(format!("invalid geodata asset url (scheme must be https): {url}"));
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return Err(format!("invalid geodata asset url: {url}"));
    }
    Ok(())
}

fn validate_asset_file(file: &str) -> Result<(), String> {
    let trimmed = file.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Err("invalid geodata asset file: empty".to_string());
    }
    if !trimmed.to_ascii_lowercase().ends_with(".dat") {
        return Err(format!("invalid geodata asset file (extension must be .dat): {file}"));
    }
    let path = std::path::Path::new(trimmed);
    use std::path::Component;
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            _ => {
                return Err(format!(
                    "invalid geodata asset file (must stay in asset directory): {file}"
                ))
            }
        }
    }
    let resolved = crate::geo::resolve_asset(trimmed)
        .ok_or_else(|| format!("invalid geodata asset file: {file}"))?;
    let meta = std::fs::metadata(&resolved)
        .map_err(|e| format!("invalid geodata asset file: {file}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("invalid geodata asset file (not a regular file): {file}"));
    }
    Ok(())
}

pub fn validate_config(value: &Value) -> Result<(), String> {
    let _ = parse_geodata_config(value)?;
    Ok(())
}

#[derive(Clone, Debug)]
struct CronSchedule {
    minutes: [bool; 60],
    hours: [bool; 24],
    doms: [bool; 32],
    months: [bool; 13],
    dows: [bool; 7],
    dom_star: bool,
    dow_star: bool,
    every: Option<Duration>,
}

fn parse_cron_field(
    field: &str,
    min: u32,
    max: u32,
    names: Option<&[(&str, u32)]>,
    modulo: Option<u32>,
) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    let parse_val = |s: &str| -> Result<u32, String> {
        let lower = s.trim().to_ascii_lowercase();
        if let Ok(v) = lower.parse::<u32>() {
            return Ok(v);
        }
        if let Some(names) = names {
            for (n, v) in names {
                if lower == *n {
                    return Ok(*v);
                }
            }
        }
        Err(format!("invalid cron value '{s}'"))
    };
    for part in field.split(',') {
        let part = part.trim();
        if part.is_empty() {
            return Err("empty cron field".to_string());
        }
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => {
                let st: u32 = s.parse().map_err(|_| format!("invalid cron step '{s}'"))?;
                if st == 0 {
                    return Err("cron step must be > 0".to_string());
                }
                (b.trim(), st)
            }
            None => (part, 1),
        };
        let (start, end) = if base == "*" || base == "?" {
            (min, max)
        } else if let Some((a, b)) = base.split_once('-') {
            (parse_val(a)?, parse_val(b)?)
        } else {
            let v = parse_val(base)?;
            if part.contains('/') {
                (v, max)
            } else {
                (v, v)
            }
        };
        if start < min || end > max || start > end {
            return Err(format!("cron value out of range in '{field}'"));
        }
        let mut cur = start;
        while cur <= end {
            let v = match modulo {
                Some(m) => cur % m,
                None => cur,
            };
            out.push(v);
            cur += step;
        }
    }
    Ok(out)
}

const MONTH_NAMES: &[(&str, u32)] = &[
    ("jan", 1), ("feb", 2), ("mar", 3), ("apr", 4), ("may", 5), ("jun", 6),
    ("jul", 7), ("aug", 8), ("sep", 9), ("oct", 10), ("nov", 11), ("dec", 12),
];
const DOW_NAMES: &[(&str, u32)] = &[
    ("sun", 0), ("mon", 1), ("tue", 2), ("wed", 3), ("thu", 4), ("fri", 5), ("sat", 6),
];

fn parse_go_duration_secs(input: &str) -> Result<Duration, String> {
    let s = input.trim();
    if s.is_empty() {
        return Err("invalid geodata cron: @every requires a duration".to_string());
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ns: u128 = 0;
    let mut any = false;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if num_start == i {
            return Err(format!("invalid geodata cron: @every invalid duration {s}"));
        }
        let num = &s[num_start..i];
        let unit_ns: u128 = if s[i..].starts_with("ns") {
            i += 2;
            1
        } else if s[i..].starts_with("us") {
            i += 2;
            1_000
        } else if s[i..].starts_with("µs") || s[i..].starts_with("μs") {
            i += "µs".len();
            1_000
        } else if s[i..].starts_with("ms") {
            i += 2;
            1_000_000
        } else if s[i..].starts_with('s') {
            i += 1;
            1_000_000_000
        } else if s[i..].starts_with('m') {
            i += 1;
            60 * 1_000_000_000
        } else if s[i..].starts_with('h') {
            i += 1;
            3600 * 1_000_000_000
        } else {
            return Err(format!("invalid geodata cron: @every invalid duration {s}"));
        };
        let (int_part, frac_part) = match num.split_once('.') {
            Some((a, b)) => (a, b),
            None => (num, ""),
        };
        if int_part.is_empty() && frac_part.is_empty() {
            return Err(format!("invalid geodata cron: @every invalid duration {s}"));
        }
        let int_val: u128 = if int_part.is_empty() {
            0
        } else {
            int_part
                .parse()
                .map_err(|_| format!("invalid geodata cron: @every invalid duration {s}"))?
        };
        let frac_val: u128 = if frac_part.is_empty() {
            0
        } else {
            frac_part
                .parse()
                .map_err(|_| format!("invalid geodata cron: @every invalid duration {s}"))?
        };
        let scale = 10u128.pow(frac_part.len() as u32);
        total_ns = total_ns
            .saturating_add(int_val.saturating_mul(unit_ns))
            .saturating_add(frac_val.saturating_mul(unit_ns) / scale.max(1));
        any = true;
    }
    if !any {
        return Err(format!("invalid geodata cron: @every invalid duration {s}"));
    }
    let secs = (total_ns / 1_000_000_000) as u64;
    Ok(Duration::from_secs(secs.max(1)))
}

fn parse_cron(spec: &str) -> Result<CronSchedule, String> {
    let spec = spec.trim();
    if spec.len() >= 6
        && spec
            .get(..6)
            .map(|p| p.eq_ignore_ascii_case("@every"))
            .unwrap_or(false)
        && (spec.len() == 6 || spec.as_bytes()[6].is_ascii_whitespace())
    {
        let rest = spec[6..].trim();
        let every = parse_go_duration_secs(rest)?;
        return Ok(CronSchedule {
            minutes: [false; 60],
            hours: [false; 24],
            doms: [false; 32],
            months: [false; 13],
            dows: [false; 7],
            dom_star: false,
            dow_star: false,
            every: Some(every),
        });
    }
    let expanded = match spec.to_ascii_lowercase().as_str() {
        "@yearly" | "@annually" => "0 0 1 1 *",
        "@monthly" => "0 0 1 * *",
        "@weekly" => "0 0 * * 0",
        "@daily" | "@midnight" => "0 0 * * *",
        "@hourly" => "0 * * * *",
        _ => spec,
    };
    let fields: Vec<&str> = expanded.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!("invalid geodata cron: expected 5 fields, got {}", fields.len()));
    }
    let mut minutes = [false; 60];
    for v in parse_cron_field(fields[0], 0, 59, None, None)? {
        minutes[v as usize] = true;
    }
    let mut hours = [false; 24];
    for v in parse_cron_field(fields[1], 0, 23, None, None)? {
        hours[v as usize] = true;
    }
    let mut doms = [false; 32];
    for v in parse_cron_field(fields[2], 1, 31, None, None)? {
        doms[v as usize] = true;
    }
    let mut months = [false; 13];
    for v in parse_cron_field(fields[3], 1, 12, Some(MONTH_NAMES), None)? {
        months[v as usize] = true;
    }
    let dow_vals = parse_cron_field(fields[4], 0, 7, Some(DOW_NAMES), Some(7))?;
    let mut dows = [false; 7];
    for v in dow_vals {
        dows[v as usize] = true;
    }
    Ok(CronSchedule {
        minutes,
        hours,
        doms,
        months,
        dows,
        dom_star: fields[2].starts_with('*') || fields[2] == "?",
        dow_star: fields[4].starts_with('*') || fields[4] == "?",
        every: None,
    })
}

impl CronSchedule {
    fn day_matches(&self, year: i32, month: u32, day: u32) -> bool {
        use chrono::Datelike;
        let dom_match = self.doms.get(day as usize).copied().unwrap_or(false);
        // chrono weekday: Mon=0..Sun=6; cron: Sun=0..Sat=6
        let date = chrono::NaiveDate::from_ymd_opt(year, month, day);
        let dow_match = date
            .map(|d| {
                let wd = d.weekday().num_days_from_sunday() as usize;
                self.dows[wd]
            })
            .unwrap_or(false);
        if self.dom_star && self.dow_star {
            true
        } else if self.dom_star {
            dow_match
        } else if self.dow_star {
            dom_match
        } else {
            dom_match || dow_match
        }
    }

    fn next_after(&self, base: chrono::DateTime<chrono::Local>) -> Option<chrono::DateTime<chrono::Local>> {
        use chrono::{Datelike, Duration as CDuration, TimeZone, Timelike};
        if let Some(every) = self.every {
            let cd = CDuration::from_std(every).ok()?;
            return Some(base + cd);
        }
        let mut t = (base + CDuration::minutes(1))
            .with_second(0)?
            .with_nanosecond(0)?;
        for _ in 0..(366 * 24 * 8) {
            if !self.months[t.month() as usize] {
                let (y, m) = if t.month() == 12 {
                    (t.year() + 1, 1)
                } else {
                    (t.year(), t.month() + 1)
                };
                t = chrono::Local
                    .with_ymd_and_hms(y, m, 1, 0, 0, 0)
                    .single()?;
                continue;
            }
            if !self.day_matches(t.year(), t.month(), t.day()) {
                t = (t + CDuration::days(1))
                    .with_hour(0)?
                    .with_minute(0)?
                    .with_second(0)?
                    .with_nanosecond(0)?;
                continue;
            }
            if !self.hours[t.hour() as usize] {
                t = (t + CDuration::hours(1))
                    .with_minute(0)?
                    .with_second(0)?
                    .with_nanosecond(0)?;
                continue;
            }
            if !self.minutes[t.minute() as usize] {
                t += CDuration::minutes(1);
                continue;
            }
            return Some(t);
        }
        None
    }
}

struct DownloadStage {
    target: PathBuf,
    temp: PathBuf,
    backup: PathBuf,
    had_original: bool,
    swapped: bool,
}

fn parse_https_url(url: &str) -> Result<(String, String, String), String> {
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(format!("geodata url must be https: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid geodata url: {url}"));
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let Some(end) = stripped.find(']') else {
            return Err(format!("invalid geodata url: {url}"));
        };
        let host = &stripped[..end];
        let rest = &stripped[end + 1..];
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| format!("invalid geodata url port: {url}"))?
        } else {
            443
        };
        (host.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| format!("invalid geodata url port: {url}"))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 443)
    };
    if host.is_empty() {
        return Err(format!("invalid geodata url: {url}"));
    }
    let path = if path.is_empty() { "/".to_string() } else { path };
    Ok((host, port.to_string(), path))
}

async fn fetch_https_once(
    app: &Arc<App>,
    outbound_tag: &str,
    url: &str,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let (host, port_str, path) = parse_https_url(url)?;
    let port: u16 = port_str.parse().unwrap_or(443);
    let authority = if port == 443 {
        if host.contains(':') {
            format!("[{}]", host)
        } else {
            host.clone()
        }
    } else if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };
    let dest = if host.parse::<std::net::IpAddr>().is_ok() {
        Destination::new(crate::net::Address::Ip(host.parse().unwrap()), port)
    } else {
        Destination::new(crate::net::Address::Domain(host.clone()), port)
    };
    let outbound = if !outbound_tag.is_empty() {
        app.get_outbound(outbound_tag)
            .ok_or_else(|| format!("geodata outbound '{}' not found", outbound_tag))?
    } else {
        let tag = app
            .router
            .default_outbound()
            .or_else(|| app.outbound_tags().first().cloned())
            .ok_or_else(|| "no outbound available for geodata download".to_string())?;
        app.get_outbound(&tag)
            .ok_or_else(|| format!("geodata outbound '{}' not found", tag))?
    };
    let stream = tokio::time::timeout(
        Duration::from_secs(30),
        crate::outbound::dial(&outbound, &dest, Some("tcp"), Some(app)),
    )
    .await
    .map_err(|_| "geodata download dial timeout".to_string())?
    .map_err(|e| format!("geodata download dial failed: {e}"))?;
    crate::transport::ensure_crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(path) = std::env::var("SSL_CERT_FILE") {
        if !path.is_empty() {
            if let Ok(pem) = std::fs::read(&path) {
                let mut rd = &pem[..];
                for cert in rustls_pemfile::certs(&mut rd).flatten() {
                    let _ = roots.add(cert);
                }
            }
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("geodata tls config failed: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from(host.clone())
        .map_err(|e| format!("geodata invalid server name {host}: {e}"))?;
    let mut tls = connector
        .connect(name, stream)
        .await
        .map_err(|e| format!("geodata tls handshake failed: {e}"))?;
    if tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice()) {
        return fetch_https_h2(tls, &authority, &path).await;
    }
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        path, authority
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("geodata request failed: {e}"))?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(60), tls.read(&mut buf))
            .await
            .map_err(|_| "geodata download timeout".to_string())?
            .map_err(|e| format!("geodata download read failed: {e}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > MAX_DOWNLOAD_SIZE + 65536 {
            return Err("geodata download exceeds 256 MiB".to_string());
        }
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&raw[..pos]);
            if let Some(len) = headers
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().ok()))
                .flatten()
            {
                if raw.len() >= pos + 4 + len {
                    break;
                }
            }
        }
    }
    let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("geodata response missing headers".to_string());
    };
    let headers = String::from_utf8_lossy(&raw[..pos]).to_string();
    let body_raw = &raw[pos + 4..];
    let mut lines = headers.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut location = None;
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "location" {
                location = Some(v.to_string());
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k == "content-length" {
                content_length = v.parse().ok();
                if content_length.is_some_and(|n| n > MAX_DOWNLOAD_SIZE) {
                    return Err("geodata download exceeds 256 MiB".to_string());
                }
            }
        }
    }
    if !(200..300).contains(&status) {
        return Ok((status, location, Vec::new()));
    }
    let body = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        if body_raw.len() < len {
            return Err("geodata truncated response".to_string());
        }
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };
    if body.len() > MAX_DOWNLOAD_SIZE {
        return Err("geodata download exceeds 256 MiB".to_string());
    }
    if body.is_empty() {
        return Err("empty response body".to_string());
    }
    Ok((status, location, body))
}

async fn fetch_https_h2(
    tls: tokio_rustls::client::TlsStream<crate::proxy::BoxedStream>,
    authority: &str,
    path: &str,
) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let (mut send_req, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| format!("geodata http2 handshake failed: {e}"))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    let result = async {
        let uri = http::Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|e| format!("geodata http2 invalid uri: {e}"))?;
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .header(
                "user-agent",
                "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            )
            .header("accept", "*/*")
            .body(())
            .map_err(|e| format!("geodata http2 request build failed: {e}"))?;
        let (response_future, _send_body) = send_req
            .send_request(request, true)
            .map_err(|e| format!("geodata http2 request failed: {e}"))?;
        let response = tokio::time::timeout(Duration::from_secs(60), response_future)
            .await
            .map_err(|_| "geodata download timeout".to_string())?
            .map_err(|e| format!("geodata http2 response failed: {e}"))?;
        let (parts, mut body) = response.into_parts();
        let status = parts.status.as_u16();
        let location = parts
            .headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string());
        if !(200..300).contains(&status) {
            return Ok((status, location, Vec::new()));
        }
        let mut out = Vec::new();
        loop {
            let chunk = tokio::time::timeout(Duration::from_secs(60), body.data())
                .await
                .map_err(|_| "geodata download timeout".to_string())?;
            let Some(chunk) = chunk else {
                break;
            };
            let chunk =
                chunk.map_err(|e| format!("geodata http2 body read failed: {e}"))?;
            out.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
            if out.len() > MAX_DOWNLOAD_SIZE {
                return Err("geodata download exceeds 256 MiB".to_string());
            }
        }
        if out.is_empty() {
            return Err("empty response body".to_string());
        }
        Ok((status, location, out))
    }
    .await;
    conn_task.abort();
    result
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("invalid chunked body".to_string());
        };
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let size_str = size_str.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| "invalid chunk size".to_string())?;
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err("truncated chunk".to_string());
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn resolve_redirect(base_url: &str, location: &str) -> Result<String, String> {
    if location.starts_with("https://") {
        validate_https_url(location)?;
        return Ok(location.to_string());
    }
    if location.starts_with("http://") {
        return Err(format!("redirected to non-https URL: {location}"));
    }
    let Some(rest) = base_url.strip_prefix("https://") else {
        return Err("invalid base url".to_string());
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    let url = if location.starts_with('/') {
        format!("https://{}{}", authority, location)
    } else {
        format!("https://{}/{}", authority, location.trim_start_matches("./"))
    };
    validate_https_url(&url)?;
    Ok(url)
}

async fn fetch_https(app: &Arc<App>, outbound_tag: &str, url: &str) -> Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..MAX_REDIRECTS {
        let (status, location, body) = fetch_https_once(app, outbound_tag, &current).await?;
        if (200..300).contains(&status) {
            return Ok(body);
        }
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(loc) = location else {
                return Err(format!("geodata redirect missing location (status {status})"));
            };
            current = resolve_redirect(&current, &loc)?;
            continue;
        }
        return Err(format!("geodata unexpected status code: {status}"));
    }
    Err("geodata stopped after 20 redirects".to_string())
}

async fn stage_asset(app: &Arc<App>, outbound: &str, asset: &AssetSpec) -> Result<DownloadStage, String> {
    crate::log_info!("downloading geodata asset from {} to {}", asset.url, asset.file);
    let bytes = fetch_https(app, outbound, &asset.url).await?;
    let bytes = if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        crate::gzip::gunzip_limited(&bytes, MAX_DOWNLOAD_SIZE)?
    } else {
        bytes
    };
    crate::geo::validate_asset_bytes(&asset.file, &bytes)?;
    let target = crate::geo::resolve_asset(&asset.file)
        .ok_or_else(|| format!("invalid geodata asset file: {}", asset.file))?;
    let parent = target.parent().unwrap_or_else(|| std::path::Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create geodata dir {}: {e}", parent.display()))?;
    let unique = format!(
        ".{}.{}.{}.tmp",
        target.file_name().and_then(|s| s.to_str()).unwrap_or("asset"),
        std::process::id(),
        rand::random::<u32>()
    );
    let temp = parent.join(unique);
    std::fs::write(&temp, &bytes)
        .map_err(|e| format!("failed to write geodata temp {}: {e}", temp.display()))?;
    let backup = {
        let name = format!(
            ".{}.{}.{}.bak",
            target.file_name().and_then(|s| s.to_str()).unwrap_or("asset"),
            std::process::id(),
            rand::random::<u32>()
        );
        parent.join(name)
    };
    Ok(DownloadStage {
        target,
        temp,
        backup,
        had_original: false,
        swapped: false,
    })
}

fn swap_stage(stage: &mut DownloadStage) -> Result<(), String> {
    match std::fs::rename(&stage.target, &stage.backup) {
        Ok(_) => stage.had_original = true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let _ = std::fs::remove_file(&stage.backup);
        }
        Err(e) => return Err(format!("failed to backup {}: {e}", stage.target.display())),
    }
    if let Err(e) = std::fs::rename(&stage.temp, &stage.target) {
        if stage.had_original {
            let _ = std::fs::rename(&stage.backup, &stage.target);
        }
        return Err(format!("failed to replace {}: {e}", stage.target.display()));
    }
    stage.swapped = true;
    Ok(())
}

fn rollback_stage(stage: &mut DownloadStage) {
    if !stage.swapped {
        let _ = std::fs::remove_file(&stage.temp);
        return;
    }
    let _ = std::fs::remove_file(&stage.target);
    if stage.had_original {
        let _ = std::fs::rename(&stage.backup, &stage.target);
    } else {
        let _ = std::fs::remove_file(&stage.backup);
    }
    stage.swapped = false;
}

fn commit_stage(stage: &DownloadStage) {
    let _ = std::fs::remove_file(&stage.backup);
    let _ = std::fs::remove_file(&stage.temp);
}

async fn execute_reload(app: &Arc<App>, cfg: &GeodataConfig) -> Result<(), String> {
    if cfg.assets.is_empty() {
        crate::geo::clear_caches();
        app.router.reload_rules(&app.config.routing)?;
        return Ok(());
    }
    let mut stages = Vec::new();
    for asset in &cfg.assets {
        match stage_asset(app, &cfg.outbound, asset).await {
            Ok(s) => stages.push(s),
            Err(e) => {
                for s in &stages {
                    let _ = std::fs::remove_file(&s.temp);
                }
                return Err(e);
            }
        }
    }
    for i in 0..stages.len() {
        if let Err(e) = swap_stage(&mut stages[i]) {
            for s in stages.iter_mut() {
                rollback_stage(s);
            }
            return Err(e);
        }
    }
    crate::geo::clear_caches();
    if let Err(e) = app.router.reload_rules(&app.config.routing) {
        crate::log_error!("failed to reload geodata after downloading assets, rolling back: {}", e);
        for s in stages.iter_mut().rev() {
            rollback_stage(s);
        }
        crate::geo::clear_caches();
        let _ = app.router.reload_rules(&app.config.routing);
        return Err(e);
    }
    for s in &stages {
        commit_stage(s);
    }
    Ok(())
}

pub async fn reload_now(app: &Arc<App>) -> Result<(), String> {
    let Some(cfg) = parse_geodata_config(&app.config.geodata)? else {
        return Ok(());
    };
    execute_reload(app, &cfg).await
}

pub async fn start(app: Arc<App>) -> Result<Option<JoinHandle<()>>, String> {
    let Some(cfg) = parse_geodata_config(&app.config.geodata)? else {
        return Ok(None);
    };
    if cfg.cron.is_empty() {
        return Ok(None);
    }
    let schedule = parse_cron(&cfg.cron)?;
    crate::log_info!("scheduled geodata reload with cron: {}", cfg.cron);
    let handle = tokio::spawn(async move {
        loop {
            let now = chrono::Local::now();
            let Some(next) = schedule.next_after(now) else {
                crate::log_warning!("geodata cron has no next run time");
                break;
            };
            let wait = (next - chrono::Local::now())
                .to_std()
                .unwrap_or_else(|_| Duration::from_secs(0));
            tokio::time::sleep(wait).await;
            if let Err(e) = execute_reload(&app, &cfg).await {
                crate::log_error!("scheduled geodata reload failed: {}", e);
            }
        }
    });
    Ok(Some(handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_parsing_and_next_times() {
        use chrono::TimeZone;
        let base = chrono::Local
            .with_ymd_and_hms(2026, 1, 1, 0, 0, 0)
            .single()
            .unwrap();
        let every5 = parse_cron("*/5 * * * *").unwrap();
        assert_eq!(
            every5.next_after(base).unwrap(),
            chrono::Local
                .with_ymd_and_hms(2026, 1, 1, 0, 5, 0)
                .single()
                .unwrap()
        );
        let daily = parse_cron("0 4 * * *").unwrap();
        assert_eq!(
            daily.next_after(base).unwrap(),
            chrono::Local
                .with_ymd_and_hms(2026, 1, 1, 4, 0, 0)
                .single()
                .unwrap()
        );
        let every = parse_cron("@every 1s").unwrap();
        assert_eq!(
            every.next_after(base).unwrap(),
            chrono::Local
                .with_ymd_and_hms(2026, 1, 1, 0, 0, 1)
                .single()
                .unwrap()
        );
        assert!(parse_cron("@every 0s").unwrap().next_after(base).unwrap() > base);
        assert!(parse_cron("@every nope").is_err());
        let yearly = parse_cron("@yearly").unwrap();
        assert_eq!(
            yearly.next_after(base).unwrap(),
            chrono::Local
                .with_ymd_and_hms(2027, 1, 1, 0, 0, 0)
                .single()
                .unwrap()
        );
        assert!(parse_cron("0 4 * *").is_err());
        assert!(parse_cron("61 * * * *").is_err());
        assert!(parse_cron("*/0 * * * *").is_err());
        assert!(parse_cron("0 0 * * MON-FRI").is_ok());
    }

    #[test]
    fn geodata_url_migration_and_limits() {
        assert_eq!(
            migrate_geodata_url("https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip.dat"),
            "https://github.com/XTLS/Xray-rules-dat/releases/latest/download/geoip.dat.gz"
        );
        assert_eq!(
            migrate_geodata_url("https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geoip.dat"),
            "https://raw.githubusercontent.com/XTLS/Xray-rules-dat/release/geoip.dat.gz"
        );
        assert_eq!(
            migrate_geodata_url("https://example.com/geoip.dat"),
            "https://example.com/geoip.dat"
        );
        assert!(parse_geodata_config(&serde_json::json!({
            "cron": "@every 59s",
            "assets": []
        }))
        .is_err());
        assert!(parse_geodata_config(&serde_json::json!({
            "cron": "@every 1m",
            "assets": []
        }))
        .is_ok());
        assert!(parse_geodata_config(&serde_json::json!({
            "cron": "@daily",
            "assets": [{"url": "https://example.com/asset.dat", "file": "asset.lua"}]
        }))
        .is_err());
    }

    #[test]
    fn geodata_config_validation() {
        assert!(parse_geodata_config(&serde_json::json!(null)).unwrap().is_none());
        assert!(parse_geodata_config(&serde_json::json!({
            "cron": "0 4 * * *",
            "assets": [{"url": "http://example.com/geoip.dat", "file": "geoip.dat"}]
        }))
        .is_err());
        assert!(parse_geodata_config(&serde_json::json!({
            "cron": "bad cron",
            "assets": []
        }))
        .is_err());
        assert!(parse_geodata_config(&serde_json::json!({
            "cron": "",
            "assets": []
        }))
        .is_err());
        assert!(validate_asset_file("/etc/hosts").is_err());
        assert!(validate_asset_file("../geoip.dat").is_err());
        assert!(validate_asset_file("definitely-missing-asset.dat").is_err());
    }

    #[test]
    fn chunked_and_redirect_helpers() {
        assert_eq!(
            decode_chunked(b"4\r\nabcd\r\n3;ext=1\r\nxyz\r\n0\r\n\r\n").unwrap(),
            b"abcdxyz"
        );
        assert!(decode_chunked(b"5\r\nabc\r\n").is_err());
        assert_eq!(
            resolve_redirect("https://a.example/x/y", "/next").unwrap(),
            "https://a.example/next"
        );
        assert_eq!(
            resolve_redirect("https://a.example/x/y", "https://b.example/z").unwrap(),
            "https://b.example/z"
        );
        assert!(resolve_redirect("https://a.example/x", "http://b.example/z").is_err());
    }

    #[test]
    fn swap_and_rollback_asset_files() {
        let dir = std::env::temp_dir().join(format!(
            "xray-rs-geodata-unit-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("geoip.dat");
        let temp = dir.join(".geoip.tmp");
        let backup = dir.join(".geoip.bak");
        std::fs::write(&target, b"old").unwrap();
        std::fs::write(&temp, b"new").unwrap();
        let mut stage = DownloadStage {
            target: target.clone(),
            temp: temp.clone(),
            backup: backup.clone(),
            had_original: false,
            swapped: false,
        };
        swap_stage(&mut stage).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"new");
        assert!(backup.exists());
        rollback_stage(&mut stage);
        assert_eq!(std::fs::read(&target).unwrap(), b"old");
        assert!(!backup.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
