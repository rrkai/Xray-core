use crate::api::payload::SniffingConfigMsg;
use crate::config::parse_string_list;
use serde_json::Value;
use crate::net::{Address, Destination};
use crate::router::{compile_proto_domains, compile_proto_ip, parse_domain_rule, parse_ip_rule};
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct SniffingConfig {
    pub enabled: bool,
    pub dest_override: Vec<String>,
    pub domains_excluded: Vec<crate::router::DomainRule>,
    pub ips_excluded: Vec<crate::router::IpRule>,
    pub metadata_only: bool,
    pub route_only: bool,
}

fn normalize_override(protocol: &str) -> Option<&'static str> {
    match protocol.to_ascii_lowercase().as_str() {
        "http" => Some("http"),
        "tls" | "https" | "ssl" => Some("tls"),
        "quic" => Some("quic"),
        "fakedns" | "fakedns+others" => Some("fakedns"),
        _ => None,
    }
}

impl SniffingConfig {
    pub fn parse_json(v: &Value) -> Result<Self, String> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v
            .as_object()
            .ok_or_else(|| "sniffing config must be an object".to_string())?;
        let enabled = obj
            .get("enabled")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let mut dest_override = Vec::new();
        if let Some(d) = obj.get("destOverride") {
            for item in parse_string_list(d)? {
                match normalize_override(&item) {
                    Some(p) => dest_override.push(p.to_string()),
                    None => return Err(format!("unknown protocol: {item}")),
                }
            }
        }
        let mut domains_excluded = Vec::new();
        if let Some(d) = obj.get("domainsExcluded") {
            for item in parse_string_list(d)? {
                domains_excluded.push(parse_domain_rule(&item));
            }
        }
        let mut ips_excluded = Vec::new();
        if let Some(d) = obj.get("ipsExcluded") {
            for item in parse_string_list(d)? {
                ips_excluded.push(parse_ip_rule(&item));
            }
        }
        Ok(Self {
            enabled,
            dest_override,
            domains_excluded,
            ips_excluded,
            metadata_only: obj
                .get("metadataOnly")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            route_only: obj
                .get("routeOnly")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
        })
    }

    pub fn from_proto(msg: &SniffingConfigMsg) -> Self {
        let mut dest_override = Vec::new();
        for p in &msg.destination_override {
            if let Some(n) = normalize_override(p) {
                dest_override.push(n.to_string());
            }
        }
        Self {
            enabled: msg.enabled,
            dest_override,
            domains_excluded: compile_proto_domains(&msg.domains_excluded),
            ips_excluded: compile_proto_ip(&msg.ips_excluded),
            metadata_only: msg.metadata_only,
            route_only: msg.route_only,
        }
    }

    pub fn should_override(&self, protocol: &str, domain: &str, target: &Destination) -> bool {
        if domain.is_empty() {
            return false;
        }
        if self
            .domains_excluded
            .iter()
            .any(|r| r.matches(domain))
        {
            return false;
        }
        if let Address::Ip(ip) = target.address {
            if self.ips_excluded.iter().any(|r| r.matches(ip)) {
                return false;
            }
        }
        self.dest_override.iter().any(|p| {
            protocol.starts_with(p.as_str()) || p.starts_with(protocol)
        })
    }
}

#[derive(Clone, Debug)]
pub struct SniffResult {
    pub protocol: String,
    pub domain: String,
    pub attrs: HashMap<String, String>,
}

pub enum Probe {
    Found(SniffResult),
    NeedMore,
    NoClue,
}

fn http_method_probe(buf: &[u8]) -> Result<(), Probe> {
    const METHODS: [&str; 7] = ["get", "post", "head", "put", "delete", "options", "connect"];
    let len = buf.len().min(8);
    let prefix = String::from_utf8_lossy(&buf[..len]).to_ascii_lowercase();
    let bytes = prefix.as_bytes();
    let mut possible = false;
    for m in METHODS {
        if bytes.len() >= m.len() && &bytes[..m.len()] == m.as_bytes() {
            return Ok(());
        }
        if bytes.len() < m.len() && m.as_bytes().starts_with(bytes) {
            possible = true;
        }
    }
    if possible {
        Err(Probe::NeedMore)
    } else {
        Err(Probe::NoClue)
    }
}

fn parse_host_value(raw: &str) -> String {
    let mut host = raw.trim().to_ascii_lowercase();
    if let Some(rest) = host.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            host = rest[..end].to_string();
        }
        return host;
    }
    if host.matches(':').count() == 1 {
        if let Some((h, port)) = host.rsplit_once(':') {
            if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
                host = h.to_string();
            }
        }
    }
    host
}

fn sniff_http(buf: &[u8]) -> Probe {
    if let Err(p) = http_method_probe(buf) {
        return p;
    }
    let mut attrs = HashMap::new();
    let mut host: Option<String> = None;
    let lines: Vec<&[u8]> = buf.split(|b| *b == b'\n').collect();
    let first = String::from_utf8_lossy(lines[0]);
    let parts: Vec<&str> = first.split(' ').collect();
    if parts.len() == 3 {
        attrs.insert(":method".to_string(), parts[0].to_string());
        attrs.insert(":path".to_string(), parts[1].to_string());
    }
    let mut saw_end = false;
    for line in lines.iter().skip(1) {
        let mut line = *line;
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            saw_end = true;
            break;
        }
        let s = String::from_utf8_lossy(line);
        let Some((k, v)) = s.split_once(':') else {
            continue;
        };
        let key = k.to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "host" {
            let parsed = parse_host_value(&val);
            if !parsed.is_empty() {
                host = Some(parsed);
            }
        }
        attrs.insert(key, val);
    }
    if let Some(domain) = host {
        return Probe::Found(SniffResult {
            protocol: "http1".to_string(),
            domain,
            attrs,
        });
    }
    // If the header block is complete (or the first line ended) and there is no Host,
    // this is not sniffable as HTTP with a domain.
    if saw_end || buf.contains(&b'\r') || buf.contains(&b'\n') {
        if !buf.contains(&b'\n') {
            return Probe::NeedMore;
        }
        Probe::NoClue
    } else {
        Probe::NeedMore
    }
}

fn valid_tls_version(major: u8, minor: u8) -> bool {
    major == 3 && (1..=4).contains(&minor)
}

fn decode_client_hello(data: &[u8]) -> Probe {
    if data.len() < 42 {
        return Probe::NeedMore;
    }
    let sid_len = data[38] as usize;
    if sid_len > 32 || data.len() < 39 + sid_len {
        return Probe::NeedMore;
    }
    let mut p = 39 + sid_len;
    if data.len() < p + 2 {
        return Probe::NeedMore;
    }
    let cs_len = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    if cs_len % 2 == 1 || data.len() < p + cs_len {
        return Probe::NoClue;
    }
    p += cs_len;
    if data.len() < p + 1 {
        return Probe::NeedMore;
    }
    let comp_len = data[p] as usize;
    p += 1;
    if data.len() < p + comp_len {
        return Probe::NeedMore;
    }
    p += comp_len;
    if data.len() < p + 2 {
        return Probe::NoClue;
    }
    let ext_total = u16::from_be_bytes([data[p], data[p + 1]]) as usize;
    p += 2;
    if ext_total != data.len() - p {
        return Probe::NoClue;
    }
    let end = data.len();
    while p < end {
        if end - p < 4 {
            return Probe::NoClue;
        }
        let ext_type = u16::from_be_bytes([data[p], data[p + 1]]);
        let ext_len = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
        p += 4;
        if end - p < ext_len {
            return Probe::NoClue;
        }
        if ext_type == 0 {
            let d = &data[p..p + ext_len];
            if d.len() < 2 {
                return Probe::NoClue;
            }
            let names_len = u16::from_be_bytes([d[0], d[1]]) as usize;
            if names_len != d.len() - 2 {
                return Probe::NoClue;
            }
            let mut i = 2;
            while i < d.len() {
                if d.len() - i < 3 {
                    return Probe::NoClue;
                }
                let name_type = d[i];
                let name_len = u16::from_be_bytes([d[i + 1], d[i + 2]]) as usize;
                i += 3;
                if d.len() - i < name_len {
                    return Probe::NoClue;
                }
                if name_type == 0 {
                    let name = &d[i..i + name_len];
                    if name.iter().any(|b| *b <= b' ') {
                        return Probe::NeedMore;
                    }
                    if name.last() == Some(&b'.') || name.is_empty() {
                        return Probe::NoClue;
                    }
                    return Probe::Found(SniffResult {
                        protocol: "tls".to_string(),
                        domain: String::from_utf8_lossy(name).to_ascii_lowercase(),
                        attrs: HashMap::new(),
                    });
                }
                i += name_len;
            }
        }
        p += ext_len;
    }
    Probe::NoClue
}

fn sniff_tls(buf: &[u8]) -> Probe {
    if buf.is_empty() {
        return Probe::NoClue;
    }
    if buf[0] != 0x16 {
        return Probe::NoClue;
    }
    if buf.len() < 5 {
        return Probe::NeedMore;
    }
    if !valid_tls_version(buf[1], buf[2]) {
        return Probe::NoClue;
    }
    if buf.len() < 11 {
        return Probe::NeedMore;
    }
    if buf[5] != 0x01 {
        return Probe::NoClue;
    }
    if !valid_tls_version(buf[9], buf[10]) {
        return Probe::NoClue;
    }
    let header_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if header_len > 16384 {
        return Probe::NoClue;
    }
    if 5 + header_len > buf.len() {
        return Probe::NeedMore;
    }
    decode_client_hello(&buf[5..5 + header_len])
}

pub fn sniff_payload(buf: &[u8]) -> Probe {
    let http = sniff_http(buf);
    if matches!(http, Probe::Found(_)) {
        return http;
    }
    let tls = sniff_tls(buf);
    match (http, tls) {
        (_, Probe::Found(r)) => Probe::Found(r),
        (Probe::NeedMore, Probe::NeedMore) => Probe::NeedMore,
        (Probe::NeedMore, Probe::NoClue) => Probe::NeedMore,
        (Probe::NoClue, Probe::NeedMore) => Probe::NeedMore,
        _ => Probe::NoClue,
    }
}
