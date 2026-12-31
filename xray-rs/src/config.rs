use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Deserialize)]
pub struct XrayConfig {
    #[serde(default, deserialize_with = "deserialize_log_config")]
    pub log: LogConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    #[serde(default)]
    pub policy: Value,
    #[serde(default)]
    pub stats: Value,
    #[serde(default)]
    pub dns: Value,
    #[serde(default)]
    pub transport: Value,
    #[serde(default)]
    pub fakedns: Value,
    #[serde(default)]
    pub observatory: Value,
    #[serde(default, rename = "burstObservatory")]
    pub burst_observatory: Value,
    #[serde(default)]
    pub metrics: Value,
    #[serde(default)]
    pub geodata: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogConfig {
    #[serde(default)]
    pub access: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub loglevel: Option<String>,
    #[serde(default)]
    pub dns_log: bool,
    #[serde(default)]
    pub mask_address: Option<String>,
    #[serde(skip)]
    pub present: bool,
}

fn deserialize_log_config<'de, D>(deserializer: D) -> Result<LogConfig, D::Error>
where
    D: Deserializer<'de>,
{
    let mut cfg = <LogConfig as Deserialize>::deserialize(deserializer)?;
    cfg.present = true;
    Ok(cfg)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ApiConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub services: Vec<String>,
}

impl ApiConfig {
    pub fn is_enabled(&self) -> bool {
        !self.listen.is_empty() && !self.services.is_empty()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct InboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub listen: Option<Value>,
    #[serde(default, deserialize_with = "de_port_spec_opt")]
    pub port: Option<Vec<(u16, u16)>>,
    #[serde(default)]
    pub settings: Value,
    #[serde(default, rename = "streamSettings")]
    pub stream_settings: Value,
    #[serde(default)]
    pub sniffing: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OutboundConfig {
    #[serde(default)]
    pub tag: String,
    #[serde(default)]
    pub protocol: String,
    #[serde(default)]
    pub settings: Value,
    #[serde(default, rename = "streamSettings")]
    pub stream_settings: Value,
    #[serde(default, rename = "proxySettings")]
    pub proxy_settings: Value,
    #[serde(default, rename = "sendThrough")]
    pub send_through: Option<String>,
    #[serde(default, rename = "targetStrategy")]
    pub target_strategy: Option<String>,
    #[serde(default, rename = "muxSettings")]
    pub mux_settings: Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RoutingConfig {
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: Option<String>,
    #[serde(default)]
    pub rules: Vec<RoutingRuleJson>,
    #[serde(default)]
    pub balancers: Vec<Value>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RoutingRuleJson {
    #[serde(default, rename = "type")]
    pub rule_type: Option<String>,
    #[serde(default, rename = "ruleTag")]
    pub rule_tag: Option<String>,
    #[serde(default, rename = "outboundTag")]
    pub outbound_tag: Option<String>,
    #[serde(default, rename = "balancerTag")]
    pub balancer_tag: Option<String>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub domain: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub domains: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub ip: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub port: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub network: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub source: Option<Vec<String>>,
    #[serde(default, rename = "sourceIP", deserialize_with = "de_string_list_opt")]
    pub source_ip: Option<Vec<String>>,
    #[serde(default, rename = "sourcePort", deserialize_with = "de_string_list_opt")]
    pub source_port: Option<Vec<String>>,
    #[serde(default, rename = "localIP", deserialize_with = "de_string_list_opt")]
    pub local_ip: Option<Vec<String>>,
    #[serde(default, rename = "localPort", deserialize_with = "de_string_list_opt")]
    pub local_port: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub process: Option<Vec<String>>,
    #[serde(default)]
    pub webhook: Option<Value>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub user: Option<Vec<String>>,
    #[serde(default, rename = "inboundTag", deserialize_with = "de_string_list_opt")]
    pub inbound_tag: Option<Vec<String>>,
    #[serde(default, deserialize_with = "de_string_list_opt")]
    pub protocol: Option<Vec<String>>,
    #[serde(default)]
    pub attrs: Option<HashMap<String, String>>,
    #[serde(default, rename = "vlessRoute", deserialize_with = "de_string_list_opt")]
    pub vless_route: Option<Vec<String>>,
}

pub fn de_port_spec_opt<'de, D>(deserializer: D) -> Result<Option<Vec<(u16, u16)>>, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(deserializer)?;
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_port_value(&v).map(Some).map_err(serde::de::Error::custom),
    }
}

pub fn parse_port_value(v: &Value) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    match v {
        Value::Number(n) => {
            let p = n.as_u64().ok_or_else(|| format!("invalid port: {n}"))?;
            if p > 65535 {
                return Err(format!("invalid port: {p}"));
            }
            out.push((p as u16, p as u16));
        }
        Value::String(s) => parse_port_string(s, &mut out)?,
        Value::Array(arr) => {
            for item in arr {
                out.extend(parse_port_value(item)?);
            }
        }
        _ => return Err(format!("invalid port value: {v}")),
    }
    Ok(out)
}

pub fn parse_port_string(s: &str, out: &mut Vec<(u16, u16)>) -> Result<(), String> {
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let a: u16 = a.trim().parse().map_err(|_| format!("invalid port range: {part}"))?;
            let b: u16 = b.trim().parse().map_err(|_| format!("invalid port range: {part}"))?;
            if a > b {
                return Err(format!("invalid port range: {part}"));
            }
            out.push((a, b));
        } else {
            let p: u16 = part.parse().map_err(|_| format!("invalid port: {part}"))?;
            out.push((p, p));
        }
    }
    Ok(())
}

fn de_string_list_opt<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Option::<Value>::deserialize(deserializer)?;
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_string_list(&v).map(Some).map_err(serde::de::Error::custom),
    }
}

pub fn parse_string_list(v: &Value) -> Result<Vec<String>, String> {
    match v {
        Value::String(s) => Ok(vec![s.clone()]),
        Value::Number(n) => Ok(vec![n.to_string()]),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                match item {
                    Value::String(s) => out.push(s.clone()),
                    Value::Number(n) => out.push(n.to_string()),
                    _ => return Err(format!("invalid list item: {item}")),
                }
            }
            Ok(out)
        }
        _ => Err(format!("invalid string list: {v}")),
    }
}

impl InboundConfig {
    pub fn listen_ip_string(&self) -> Option<String> {
        match &self.listen {
            Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
            _ => None,
        }
    }

    pub fn ports(&self) -> Vec<u16> {
        self.port
            .as_ref()
            .map(|ranges| ranges.iter().flat_map(|(a, b)| *a..=*b).collect())
            .unwrap_or_default()
    }
}

impl OutboundConfig {
    pub fn send_through_value(&self) -> Option<String> {
        self.send_through.clone()
    }
}
