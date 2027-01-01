use crate::net::Address;
use crate::proxy::BoxedStream;
use futures_util::{SinkExt, StreamExt};
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::future::Future;
use std::io::Cursor;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

#[derive(Clone, Debug, Default)]
pub struct TlsCertificate {
    pub cert_file: Option<String>,
    pub cert_str: Option<String>,
    pub key_file: Option<String>,
    pub key_str: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TlsSettings {
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub certificates: Vec<TlsCertificate>,
    pub allow_insecure: bool,
    pub pinned_peer_cert_sha256: Vec<Vec<u8>>,
    pub fingerprint: String,
    pub disable_system_root: bool,
    pub enable_session_resumption: bool,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: String,
    pub curve_preferences: Vec<String>,
    pub master_key_log: String,
    pub verify_peer_cert_by_name: Vec<String>,
    pub reject_unknown_sni: bool,
    pub ech_config_list: String,
}

#[derive(Clone, Debug, Default)]
pub struct WsSettings {
    pub host: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct HttpUpgradeSettings {
    pub host: String,
    pub path: String,
    pub headers: HashMap<String, String>,
}

#[derive(Clone, Debug, Default)]
pub struct GrpcSettings {
    pub service_name: String,
    pub multi_mode: bool,
    pub authority: String,
}

#[derive(Clone, Debug, Default)]
pub struct KcpSettings {
    pub mtu: u32,
    pub tti: u32,
    pub uplink_capacity: u32,
    pub downlink_capacity: u32,
    pub cwnd_multiplier: u32,
    pub max_sending_window: u32,
}

impl KcpSettings {
    pub fn to_config(&self) -> crate::kcp::KcpConfig {
        let d = crate::kcp::KcpConfig::default();
        crate::kcp::KcpConfig {
            mtu: if self.mtu == 0 { d.mtu } else { self.mtu },
            tti: if self.tti == 0 { d.tti } else { self.tti },
            uplink_capacity: if self.uplink_capacity == 0 {
                d.uplink_capacity
            } else {
                self.uplink_capacity
            },
            downlink_capacity: if self.downlink_capacity == 0 {
                d.downlink_capacity
            } else {
                self.downlink_capacity
            },
            cwnd_multiplier: if self.cwnd_multiplier == 0 {
                d.cwnd_multiplier
            } else {
                self.cwnd_multiplier
            },
            max_sending_window: if self.max_sending_window == 0 {
                d.max_sending_window
            } else {
                self.max_sending_window
            },
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct XmuxRange {
    pub from: i32,
    pub to: i32,
}

impl XmuxRange {
    pub fn is_zero(&self) -> bool {
        self.from == 0 && self.to == 0
    }
    pub fn pick(&self) -> i32 {
        let (mut a, mut b) = (self.from, self.to);
        if a > b {
            std::mem::swap(&mut a, &mut b);
        }
        if a == b {
            return a;
        }
        a + (rand::random::<u32>() % ((b - a + 1) as u32)) as i32
    }
}

#[derive(Clone, Debug, Default)]
pub struct XmuxSettings {
    pub max_concurrency: XmuxRange,
    pub max_connections: XmuxRange,
    pub c_max_reuse_times: XmuxRange,
    pub h_max_request_times: XmuxRange,
    pub h_max_reusable_secs: XmuxRange,
    pub h_keep_alive_period: i64,
}

impl XmuxSettings {
    pub fn is_zero(&self) -> bool {
        self.max_concurrency.is_zero()
            && self.max_connections.is_zero()
            && self.c_max_reuse_times.is_zero()
            && self.h_max_request_times.is_zero()
            && self.h_max_reusable_secs.is_zero()
            && self.h_keep_alive_period == 0
    }
    pub fn apply_go_defaults(&mut self) {
        if self.is_zero() {
            self.max_connections = XmuxRange { from: 3, to: 3 };
            self.h_max_request_times = XmuxRange { from: 600, to: 900 };
            self.h_max_reusable_secs = XmuxRange { from: 1800, to: 3000 };
        }
    }
}

#[derive(Clone, Debug)]
pub struct XhttpDownloadSettings {
    pub address: Option<String>,
    pub port: Option<u16>,
    pub stream: Box<StreamSpec>,
}

#[derive(Clone, Debug)]
pub struct XhttpSettings {
    pub host: String,
    pub path: String,
    pub mode: String,
    pub headers: HashMap<String, String>,
    pub x_padding_bytes: (i32, i32),
    pub x_padding_obfs_mode: bool,
    pub x_padding_key: String,
    pub x_padding_header: String,
    pub x_padding_placement: String,
    pub x_padding_method: String,
    pub uplink_http_method: String,
    pub session_id_placement: String,
    pub session_id_key: String,
    pub seq_placement: String,
    pub seq_key: String,
    pub uplink_data_placement: String,
    pub uplink_data_key: String,
    pub uplink_chunk_size: (i32, i32),
    pub no_grpc_header: bool,
    pub no_sse_header: bool,
    pub sc_max_each_post_bytes: (i32, i32),
    pub sc_min_posts_interval_ms: (i32, i32),
    pub sc_max_buffered_posts: i64,
    pub sc_stream_up_server_secs: (i32, i32),
    pub server_max_header_bytes: i32,
    pub session_id_table: String,
    pub session_id_length: (i32, i32),
    pub xmux: XmuxSettings,
    pub download_settings: Option<Box<XhttpDownloadSettings>>,
}

impl Default for XhttpSettings {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: String::new(),
            mode: String::new(),
            headers: HashMap::new(),
            x_padding_bytes: (100, 1000),
            x_padding_obfs_mode: false,
            x_padding_key: "x_padding".to_string(),
            x_padding_header: "X-Padding".to_string(),
            x_padding_placement: "queryInHeader".to_string(),
            x_padding_method: "repeat-x".to_string(),
            uplink_http_method: "POST".to_string(),
            session_id_placement: "path".to_string(),
            session_id_key: String::new(),
            seq_placement: "path".to_string(),
            seq_key: String::new(),
            uplink_data_placement: "auto".to_string(),
            uplink_data_key: String::new(),
            uplink_chunk_size: (0, 0),
            no_grpc_header: false,
            no_sse_header: false,
            sc_max_each_post_bytes: (1_000_000, 1_000_000),
            sc_min_posts_interval_ms: (30, 30),
            sc_max_buffered_posts: 30,
            sc_stream_up_server_secs: (20, 80),
            server_max_header_bytes: 8192,
            session_id_table: String::new(),
            session_id_length: (0, 0),
            xmux: XmuxSettings::default(),
            download_settings: None,
        }
    }
}

impl XhttpSettings {
    pub fn normalized_path(&self) -> String {
        let raw = self.path.split('?').next().unwrap_or("");
        let mut p = if !raw.starts_with('/') {
            format!("/{raw}")
        } else {
            raw.to_string()
        };
        if !p.ends_with('/') {
            p.push('/');
        }
        p
    }

    pub fn normalized_query(&self) -> String {
        self.path
            .split_once('?')
            .map(|(_, q)| q.to_string())
            .unwrap_or_default()
    }

    pub fn effective_mode(&self) -> &str {
        if self.mode.is_empty() {
            "auto"
        } else {
            self.mode.as_str()
        }
    }

    pub fn session_placement(&self) -> &str {
        if self.session_id_placement.is_empty() {
            "path"
        } else {
            self.session_id_placement.as_str()
        }
    }

    pub fn session_key(&self) -> String {
        if !self.session_id_key.is_empty() {
            return self.session_id_key.clone();
        }
        match self.session_placement() {
            "header" => "X-Session".to_string(),
            "cookie" | "query" => "x_session".to_string(),
            _ => String::new(),
        }
    }

    pub fn seq_placement(&self) -> &str {
        if self.seq_placement.is_empty() {
            "path"
        } else {
            self.seq_placement.as_str()
        }
    }

    pub fn seq_key(&self) -> String {
        if !self.seq_key.is_empty() {
            return self.seq_key.clone();
        }
        match self.seq_placement() {
            "header" => "X-Seq".to_string(),
            "cookie" | "query" => "x_seq".to_string(),
            _ => String::new(),
        }
    }

    pub fn data_placement(&self) -> &str {
        if self.uplink_data_placement.is_empty() {
            "auto"
        } else {
            self.uplink_data_placement.as_str()
        }
    }

    pub fn data_key(&self) -> String {
        if !self.uplink_data_key.is_empty() {
            return self.uplink_data_key.clone();
        }
        match self.data_placement() {
            "cookie" => "x_data".to_string(),
            "auto" | "header" => "X-Data".to_string(),
            _ => String::new(),
        }
    }

    pub fn padding_range(&self) -> (usize, usize) {
        let (mut a, mut b) = (self.x_padding_bytes.0, self.x_padding_bytes.1);
        if a <= 0 || b <= 0 {
            return (100, 1000);
        }
        if a > b {
            std::mem::swap(&mut a, &mut b);
        }
        (a as usize, b as usize)
    }

    pub fn max_post_bytes(&self) -> usize {
        let mut to = self.sc_max_each_post_bytes.1;
        if to <= 0 {
            to = 1_000_000;
        }
        to as usize
    }

    pub fn max_buffered_posts(&self) -> usize {
        if self.sc_max_buffered_posts <= 0 {
            30
        } else {
            self.sc_max_buffered_posts as usize
        }
    }

    pub fn max_header_bytes(&self) -> usize {
        if self.server_max_header_bytes <= 0 {
            8192
        } else {
            self.server_max_header_bytes as usize
        }
    }

    pub fn uplink_method(&self) -> String {
        if self.uplink_http_method.is_empty() {
            "POST".to_string()
        } else {
            self.uplink_http_method.to_ascii_uppercase()
        }
    }

    pub fn padding_key(&self) -> String {
        if self.x_padding_key.is_empty() {
            "x_padding".to_string()
        } else {
            self.x_padding_key.clone()
        }
    }

    pub fn padding_header(&self) -> String {
        if self.x_padding_header.is_empty() {
            "X-Padding".to_string()
        } else {
            self.x_padding_header.clone()
        }
    }

    pub fn padding_placement(&self) -> String {
        if self.x_padding_placement.is_empty() {
            "queryInHeader".to_string()
        } else {
            self.x_padding_placement.clone()
        }
    }

    pub fn finalize(&mut self) {
        if self.mode.is_empty() {
            self.mode = "auto".to_string();
        }
        if self.x_padding_key.is_empty() {
            self.x_padding_key = "x_padding".to_string();
        }
        if self.x_padding_header.is_empty() {
            self.x_padding_header = "X-Padding".to_string();
        }
        if self.x_padding_placement.is_empty() {
            self.x_padding_placement = "queryInHeader".to_string();
        }
        if self.x_padding_method.is_empty() {
            self.x_padding_method = "repeat-x".to_string();
        }
        if self.uplink_http_method.is_empty() {
            self.uplink_http_method = "POST".to_string();
        }
        if self.session_id_placement.is_empty() {
            self.session_id_placement = "path".to_string();
        }
        if self.seq_placement.is_empty() {
            self.seq_placement = "path".to_string();
        }
        if self.uplink_data_placement.is_empty() {
            self.uplink_data_placement = "auto".to_string();
        }
        if self.uplink_data_key.is_empty() && self.uplink_data_placement != "body" {
            self.uplink_data_key = match self.uplink_data_placement.as_str() {
                "cookie" => "x_data".to_string(),
                _ => "X-Data".to_string(),
            };
        }
        if self.session_id_key.is_empty() {
            self.session_id_key = match self.session_id_placement.as_str() {
                "header" => "X-Session".to_string(),
                "cookie" | "query" => "x_session".to_string(),
                _ => String::new(),
            };
        }
        if self.seq_key.is_empty() {
            self.seq_key = match self.seq_placement.as_str() {
                "header" => "X-Seq".to_string(),
                "cookie" | "query" => "x_seq".to_string(),
                _ => String::new(),
            };
        }
        if self.x_padding_bytes.0 <= 0
            || self.x_padding_bytes.1 <= 0
            || self.x_padding_bytes.0 == 0 && self.x_padding_bytes.1 == 0
        {
            self.x_padding_bytes = (100, 1000);
        }
        if self.x_padding_bytes.0 > self.x_padding_bytes.1 {
            std::mem::swap(&mut self.x_padding_bytes.0, &mut self.x_padding_bytes.1);
        }
        if self.sc_max_each_post_bytes.1 <= 0 {
            self.sc_max_each_post_bytes = (1_000_000, 1_000_000);
        }
        if self.sc_min_posts_interval_ms.1 <= 0 {
            self.sc_min_posts_interval_ms = (30, 30);
        }
        if self.sc_stream_up_server_secs.1 <= 0 {
            self.sc_stream_up_server_secs = (20, 80);
        }
        if self.sc_max_buffered_posts <= 0 {
            self.sc_max_buffered_posts = 30;
        }
        if self.server_max_header_bytes <= 0 {
            self.server_max_header_bytes = 8192;
        }
        self.xmux.apply_go_defaults();
    }
}

fn parse_i32_range_json(v: &serde_json::Value) -> Result<(i32, i32), String> {
    match v {
        serde_json::Value::Number(n) => {
            let x = n.as_i64().ok_or_else(|| "invalid range number".to_string())? as i32;
            Ok((x, x))
        }
        serde_json::Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                return Ok((0, 0));
            }
            if let Some((a, b)) = t.split_once('-') {
                let from = a
                    .trim()
                    .parse::<i32>()
                    .map_err(|_| format!("invalid range '{s}'"))?;
                let to = b
                    .trim()
                    .parse::<i32>()
                    .map_err(|_| format!("invalid range '{s}'"))?;
                if from <= to {
                    Ok((from, to))
                } else {
                    Ok((to, from))
                }
            } else {
                let x = t
                    .parse::<i32>()
                    .map_err(|_| format!("invalid range '{s}'"))?;
                Ok((x, x))
            }
        }
        _ => Ok((0, 0)),
    }
}

fn xhttp_range_from_json(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<Option<(i32, i32)>, String> {
    match obj.get(key) {
        Some(v) if !v.is_null() => Ok(Some(parse_i32_range_json(v)?)),
        _ => Ok(None),
    }
}

fn parse_xhttp_fields(
    obj: &serde_json::Map<String, serde_json::Value>,
    xs: &mut XhttpSettings,
    depth: u8,
) -> Result<(), String> {
    if let Some(s) = obj.get("host").and_then(|v| v.as_str()) {
        xs.host = s.to_string();
    }
    if let Some(s) = obj.get("path").and_then(|v| v.as_str()) {
        xs.path = s.to_string();
    }
    if let Some(s) = obj.get("mode").and_then(|v| v.as_str()) {
        xs.mode = s.to_string();
    }
    if let Some(h) = obj.get("headers").and_then(|v| v.as_object()) {
        xs.headers.clear();
        for (k, v) in h {
            if let Some(s) = v.as_str() {
                xs.headers.insert(k.clone(), s.to_string());
            }
        }
    }
    if let Some(r) = xhttp_range_from_json(obj, "xPaddingBytes")? {
        xs.x_padding_bytes = r;
    }
    if let Some(b) = obj.get("xPaddingObfsMode").and_then(|v| v.as_bool()) {
        xs.x_padding_obfs_mode = b;
    }
    if let Some(s) = obj.get("xPaddingKey").and_then(|v| v.as_str()) {
        xs.x_padding_key = s.to_string();
    }
    if let Some(s) = obj.get("xPaddingHeader").and_then(|v| v.as_str()) {
        xs.x_padding_header = s.to_string();
    }
    if let Some(s) = obj.get("xPaddingPlacement").and_then(|v| v.as_str()) {
        xs.x_padding_placement = s.to_string();
    }
    if let Some(s) = obj.get("xPaddingMethod").and_then(|v| v.as_str()) {
        xs.x_padding_method = s.to_string();
    }
    if let Some(s) = obj.get("uplinkHTTPMethod").and_then(|v| v.as_str()) {
        xs.uplink_http_method = s.to_string();
    }
    if let Some(s) = obj.get("sessionIDPlacement").and_then(|v| v.as_str()) {
        xs.session_id_placement = s.to_string();
    }
    if let Some(s) = obj.get("sessionIDKey").and_then(|v| v.as_str()) {
        xs.session_id_key = s.to_string();
    }
    if let Some(s) = obj.get("seqPlacement").and_then(|v| v.as_str()) {
        xs.seq_placement = s.to_string();
    }
    if let Some(s) = obj.get("seqKey").and_then(|v| v.as_str()) {
        xs.seq_key = s.to_string();
    }
    if let Some(s) = obj.get("uplinkDataPlacement").and_then(|v| v.as_str()) {
        xs.uplink_data_placement = s.to_string();
    }
    if let Some(s) = obj.get("uplinkDataKey").and_then(|v| v.as_str()) {
        xs.uplink_data_key = s.to_string();
    }
    if let Some(r) = xhttp_range_from_json(obj, "uplinkChunkSize")? {
        xs.uplink_chunk_size = r;
    }
    if let Some(b) = obj.get("noGRPCHeader").and_then(|v| v.as_bool()) {
        xs.no_grpc_header = b;
    }
    if let Some(b) = obj.get("noSSEHeader").and_then(|v| v.as_bool()) {
        xs.no_sse_header = b;
    }
    if let Some(r) = xhttp_range_from_json(obj, "scMaxEachPostBytes")? {
        xs.sc_max_each_post_bytes = r;
    }
    if let Some(r) = xhttp_range_from_json(obj, "scMinPostsIntervalMs")? {
        xs.sc_min_posts_interval_ms = r;
    }
    if let Some(n) = obj.get("scMaxBufferedPosts").and_then(|v| v.as_i64()) {
        xs.sc_max_buffered_posts = n;
    }
    if let Some(r) = xhttp_range_from_json(obj, "scStreamUpServerSecs")? {
        xs.sc_stream_up_server_secs = r;
    }
    if let Some(n) = obj.get("serverMaxHeaderBytes").and_then(|v| v.as_i64()) {
        xs.server_max_header_bytes = n as i32;
    }
    if let Some(s) = obj.get("sessionIDTable").and_then(|v| v.as_str()) {
        xs.session_id_table = s.to_string();
    }
    if let Some(r) = xhttp_range_from_json(obj, "sessionIDLength")? {
        xs.session_id_length = r;
    }
    if let Some(xm) = obj.get("xmux").and_then(|v| v.as_object()) {
        let mut x = XmuxSettings::default();
        if let Some(r) = xhttp_range_from_json(xm, "maxConcurrency")? {
            x.max_concurrency = XmuxRange { from: r.0, to: r.1 };
        }
        if let Some(r) = xhttp_range_from_json(xm, "maxConnections")? {
            x.max_connections = XmuxRange { from: r.0, to: r.1 };
        }
        if let Some(r) = xhttp_range_from_json(xm, "cMaxReuseTimes")? {
            x.c_max_reuse_times = XmuxRange { from: r.0, to: r.1 };
        }
        if let Some(r) = xhttp_range_from_json(xm, "hMaxRequestTimes")? {
            x.h_max_request_times = XmuxRange { from: r.0, to: r.1 };
        }
        if let Some(r) = xhttp_range_from_json(xm, "hMaxReusableSecs")? {
            x.h_max_reusable_secs = XmuxRange { from: r.0, to: r.1 };
        }
        if let Some(v) = xm.get("hKeepAlivePeriod").and_then(|v| v.as_i64()) {
            x.h_keep_alive_period = v;
        }
        xs.xmux = x;
    }
    if let Some(ds) = obj.get("downloadSettings").and_then(|v| v.as_object()) {
        if depth >= 4 {
            return Err("xhttp downloadSettings nested too deeply".to_string());
        }
        let ds_json = serde_json::Value::Object(ds.clone());
        let nested = StreamSpec::from_json_depth(&ds_json, depth + 1)?;
        let address = match ds.get("address") {
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
            Some(serde_json::Value::Object(o)) => o
                .get("address")
                .or_else(|| o.get("domain"))
                .or_else(|| o.get("ip"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string()),
            _ => None,
        };
        let port = match ds.get("port") {
            Some(serde_json::Value::Number(n)) => n.as_u64().map(|p| p as u16),
            Some(serde_json::Value::String(s)) => s.trim().parse::<u16>().ok(),
            _ => None,
        };
        xs.download_settings = Some(Box::new(XhttpDownloadSettings {
            address,
            port,
            stream: Box::new(nested),
        }));
    }
    Ok(())
}

#[derive(Clone, Debug, Default)]
pub struct SockoptSettings {
    pub mark: Option<i32>,
    pub tcp_fast_open: i32,
    pub tproxy: String,
    pub accept_proxy_protocol: bool,
    pub domain_strategy: Option<String>,
    pub dialer_proxy: Option<String>,
    pub tcp_keepalive_interval: Option<i32>,
    pub tcp_keepalive_idle: Option<i32>,
    pub tcp_congestion: Option<String>,
    pub tcp_window_clamp: Option<i32>,
    pub tcp_max_seg: Option<i32>,
    pub tcp_user_timeout: Option<i32>,
    pub v6only: bool,
    pub interface: Option<String>,
    pub tcp_mptcp: bool,
    pub trusted_x_forwarded_for: Vec<String>,
    pub custom_sockopt: Vec<CustomSockopt>,
}

#[derive(Clone, Debug, Default)]
pub struct CustomSockopt {
    pub system: String,
    pub network: String,
    pub level: String,
    pub opt: String,
    pub value: String,
    pub kind: String,
}

fn parse_sockopt_json(obj: &serde_json::Map<String, serde_json::Value>) -> SockoptSettings {
    let mut so = SockoptSettings::default();
    if let Some(v) = obj.get("mark").and_then(|v| v.as_i64()) {
        so.mark = Some(v as i32);
    }
    if let Some(v) = obj.get("tcpFastOpen") {
        so.tcp_fast_open = match v {
            serde_json::Value::Bool(true) => 256,
            serde_json::Value::Bool(false) => -1,
            serde_json::Value::Number(n) => n
                .as_f64()
                .map(|f| f.clamp(i32::MIN as f64, i32::MAX as f64) as i32)
                .unwrap_or(0),
            _ => 0,
        };
    }
    if let Some(v) = obj.get("tproxy").and_then(|v| v.as_str()) {
        so.tproxy = v.to_ascii_lowercase();
    }
    if let Some(v) = obj.get("acceptProxyProtocol").and_then(|v| v.as_bool()) {
        so.accept_proxy_protocol = v;
    }
    if let Some(v) = obj.get("domainStrategy").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            so.domain_strategy = Some(v.to_string());
        }
    }
    if let Some(v) = obj.get("dialerProxy").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            so.dialer_proxy = Some(v.to_string());
        }
    }
    if let Some(v) = obj.get("tcpKeepAliveInterval").and_then(|v| v.as_i64()) {
        so.tcp_keepalive_interval = Some(v.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
    }
    if let Some(v) = obj.get("tcpKeepAliveIdle").and_then(|v| v.as_i64()) {
        so.tcp_keepalive_idle = Some(v.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
    }
    if let Some(v) = obj.get("tcpCongestion").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            so.tcp_congestion = Some(v.to_string());
        }
    }
    if let Some(v) = obj.get("tcpWindowClamp").and_then(|v| v.as_i64()) {
        so.tcp_window_clamp = Some(v as i32);
    }
    if let Some(v) = obj.get("tcpMaxSeg").and_then(|v| v.as_i64()) {
        so.tcp_max_seg = Some(v as i32);
    }
    if let Some(v) = obj.get("tcpUserTimeout").and_then(|v| v.as_i64()) {
        so.tcp_user_timeout = Some(v.clamp(i32::MIN as i64, i32::MAX as i64) as i32);
    }
    if let Some(v) = obj.get("v6only").and_then(|v| v.as_bool()) {
        so.v6only = v;
    }
    if let Some(v) = obj.get("interface").and_then(|v| v.as_str()) {
        if !v.is_empty() {
            so.interface = Some(v.to_string());
        }
    }
    if let Some(v) = obj.get("tcpMptcp").and_then(|v| v.as_bool()) {
        so.tcp_mptcp = v;
    }
    if let Some(v) = obj.get("trustedXForwardedFor") {
        if let Ok(list) = crate::config::parse_string_list(v) {
            so.trusted_x_forwarded_for = list;
        }
    }
    if let Some(arr) = obj.get("customSockopt").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(io) = item.as_object() else { continue };
            let field = |name: &str| -> String {
                match io.get(name) {
                    Some(serde_json::Value::String(s)) => s.clone(),
                    Some(serde_json::Value::Number(n)) => n.to_string(),
                    _ => String::new(),
                }
            };
            so.custom_sockopt.push(CustomSockopt {
                system: field("system"),
                network: field("network"),
                level: field("level"),
                opt: field("opt"),
                value: field("value"),
                kind: field("type"),
            });
        }
    }
    so
}

#[derive(Clone, Debug, Default)]
pub struct StreamSpec {
    pub network: String,
    pub security: String,
    pub tls: Option<TlsSettings>,
    pub reality: Option<crate::reality::RealitySettings>,
    pub ws: Option<WsSettings>,
    pub http_upgrade: Option<HttpUpgradeSettings>,
    pub grpc: Option<GrpcSettings>,
    pub xhttp: Option<XhttpSettings>,
    pub kcp: Option<KcpSettings>,
    pub sockopt: Option<SockoptSettings>,
    pub finalmask: Option<crate::finalmask::FinalMaskSpec>,
}

impl StreamSpec {
    pub fn tcp() -> Self {
        Self {
            network: "tcp".to_string(),
            security: "none".to_string(),
            ..Default::default()
        }
    }

    pub fn validate_supported(&self) -> Result<(), String> {
        let network = self.network.to_ascii_lowercase();
        match network.as_str() {
            "" | "tcp" | "raw" | "websocket" | "ws" | "httpupgrade" | "splithttp" | "xhttp" => {}
            "grpc" => {}
            "mkcp" => {}
            other => return Err(format!("unsupported transport network '{other}'")),
        }
        let security = self.security.to_ascii_lowercase();
        match security.as_str() {
            "" | "none" | "tls" | "reality" => {}
            other => return Err(format!("unsupported transport security '{other}'")),
        }
        Ok(())
    }

    pub fn from_json(stream: &serde_json::Value) -> Result<Self, String> {
        Self::from_json_depth(stream, 0)
    }

    fn from_json_depth(stream: &serde_json::Value, depth: u8) -> Result<Self, String> {
        let mut spec = StreamSpec::tcp();
        let Some(obj) = stream.as_object() else {
            return Ok(spec);
        };
        if let Some(net) = obj.get("network").and_then(|v| v.as_str()) {
            spec.network = normalize_network(net);
        }
        if let Some(sec) = obj.get("security").and_then(|v| v.as_str()) {
            if !sec.is_empty() {
                spec.security = sec.to_ascii_lowercase();
            }
        }
        if let Some(so) = obj.get("sockopt").and_then(|v| v.as_object()) {
            let parsed = parse_sockopt_json(so);
            if parsed.mark.is_some()
                || parsed.tcp_fast_open != 0
                || !parsed.tproxy.is_empty()
                || parsed.accept_proxy_protocol
                || parsed.domain_strategy.is_some()
                || parsed.dialer_proxy.is_some()
                || parsed.tcp_keepalive_interval.is_some()
                || parsed.tcp_keepalive_idle.is_some()
                || parsed.tcp_congestion.is_some()
                || parsed.tcp_window_clamp.is_some()
                || parsed.tcp_max_seg.is_some()
                || parsed.tcp_user_timeout.is_some()
                || parsed.v6only
                || parsed.interface.is_some()
                || parsed.tcp_mptcp
                || !parsed.trusted_x_forwarded_for.is_empty()
                || !parsed.custom_sockopt.is_empty()
            {
                spec.sockopt = Some(parsed);
            }
        }
        if let Some(t) = obj.get("tcpSettings").and_then(|v| v.as_object()) {
            if t.get("acceptProxyProtocol").and_then(|v| v.as_bool()).unwrap_or(false) {
                spec.sockopt.get_or_insert_with(SockoptSettings::default).accept_proxy_protocol = true;
            }
        }
        if let Some(fm) = obj.get("finalmask") {
            spec.finalmask = crate::finalmask::FinalMaskSpec::from_json(Some(fm))?;
        }
        if let Some(k) = obj.get("kcpSettings").and_then(|v| v.as_object()) {
            if k.contains_key("seed") || k.contains_key("header") {
                return Err(
                    "mkcp header & seed is no longer supported; use finalmask instead"
                        .to_string(),
                );
            }
            let mut ks = KcpSettings::default();
            if let Some(v) = k.get("mtu").and_then(|v| v.as_u64()) {
                ks.mtu = v as u32;
            }
            if let Some(v) = k.get("tti").and_then(|v| v.as_u64()) {
                ks.tti = v as u32;
            }
            if let Some(v) = k.get("uplinkCapacity").and_then(|v| v.as_u64()) {
                ks.uplink_capacity = v as u32;
            }
            if let Some(v) = k.get("downlinkCapacity").and_then(|v| v.as_u64()) {
                ks.downlink_capacity = v as u32;
            }
            if let Some(v) = k.get("cwndMultiplier").and_then(|v| v.as_u64()) {
                ks.cwnd_multiplier = v as u32;
            }
            if let Some(v) = k.get("maxSendingWindow").and_then(|v| v.as_u64()) {
                ks.max_sending_window = v as u32;
            }
            ks.to_config().validate()?;
            spec.kcp = Some(ks);
        }
        if spec.security == "tls" {
            let mut tls = TlsSettings::default();
            if let Some(t) = obj.get("tlsSettings").and_then(|v| v.as_object()) {
                if let Some(s) = t.get("serverName").and_then(|v| v.as_str()) {
                    if !s.is_empty() {
                        tls.server_name = Some(s.to_string());
                    }
                }
                if let Some(allow) = t.get("allowInsecure").and_then(|v| v.as_bool()) {
                    tls.allow_insecure = allow;
                }
                if let Some(fp) = t.get("fingerprint").and_then(|v| v.as_str()) {
                    let fp = normalize_fingerprint(fp);
                    if !fp.is_empty() && fp != "unsafe" && !is_known_fingerprint(&fp) {
                        return Err(format!("unknown \"fingerprint\": {fp}"));
                    }
                    tls.fingerprint = fp;
                }
                if let Some(a) = t.get("alpn") {
                    tls.alpn = crate::config::parse_string_list(a)?;
                }
                if let Some(b) = t.get("disableSystemRoot").and_then(|v| v.as_bool()) {
                    tls.disable_system_root = b;
                }
                if let Some(b) = t.get("enableSessionResumption").and_then(|v| v.as_bool()) {
                    tls.enable_session_resumption = b;
                }
                if let Some(v) = t.get("minVersion").and_then(|v| v.as_str()) {
                    tls.min_version = v.to_string();
                }
                if let Some(v) = t.get("maxVersion").and_then(|v| v.as_str()) {
                    tls.max_version = v.to_string();
                }
                if let Some(v) = t.get("cipherSuites").and_then(|v| v.as_str()) {
                    tls.cipher_suites = v.to_string();
                }
                if let Some(v) = t.get("curvePreferences") {
                    tls.curve_preferences = crate::config::parse_string_list(v)?;
                }
                if let Some(v) = t.get("masterKeyLog").and_then(|v| v.as_str()) {
                    tls.master_key_log = v.to_string();
                }
                if let Some(v) = t.get("verifyPeerCertByName").and_then(|v| v.as_str()) {
                    tls.verify_peer_cert_by_name = v
                        .split(',')
                        .map(|x| x.trim().to_string())
                        .filter(|x| !x.is_empty())
                        .collect();
                }
                if let Some(b) = t.get("rejectUnknownSni").and_then(|v| v.as_bool()) {
                    tls.reject_unknown_sni = b;
                }
                if let Some(v) = t.get("echConfigList").and_then(|v| v.as_str()) {
                    tls.ech_config_list = v.to_string();
                }
                if let Some(certs) = t.get("certificates").and_then(|v| v.as_array()) {
                    for c in certs {
                        if let Some(co) = c.as_object() {
                            let cert_file = co
                                .get("certificateFile")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string());
                            let key_file = co
                                .get("keyFile")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .map(|s| s.to_string());
                            let cert_str = co.get("certificate").and_then(|v| {
                                crate::config::parse_string_list(v).ok().map(|l| l.join("\n"))
                            });
                            let key_str = co.get("key").and_then(|v| {
                                crate::config::parse_string_list(v).ok().map(|l| l.join("\n"))
                            });
                            tls.certificates.push(TlsCertificate {
                                cert_file,
                                cert_str,
                                key_file,
                                key_str,
                            });
                        }
                    }
                }
                if let Some(pins) = t.get("pinnedPeerCertSha256").and_then(|v| v.as_str()) {
                    for pin in pins.split(',') {
                        let cleaned: String = pin.trim().replace(':', "");
                        if cleaned.is_empty() {
                            continue;
                        }
                        if let Ok(bytes) = crate::util::hex_decode(&cleaned) {
                            if bytes.len() == 32 {
                                tls.pinned_peer_cert_sha256.push(bytes);
                            }
                        }
                    }
                }
            }
            spec.tls = Some(tls);
        } else if spec.security == "reality" {
            spec.reality = Some(crate::reality::RealitySettings::from_json(
                obj.get("realitySettings"),
            )?);
        }
        if let Some(ws) = obj.get("wsSettings").and_then(|v| v.as_object()) {
            let mut w = WsSettings::default();
            if let Some(s) = ws.get("path").and_then(|v| v.as_str()) {
                let (path, _ed) = split_ed_query(s);
                w.path = path;
            }
            if let Some(s) = ws.get("host").and_then(|v| v.as_str()) {
                w.host = s.to_string();
            }
            if let Some(h) = ws.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in h {
                    if let Some(s) = v.as_str() {
                        if k.eq_ignore_ascii_case("host") && w.host.is_empty() {
                            w.host = s.to_string();
                        } else {
                            w.headers.insert(k.clone(), s.to_string());
                        }
                    }
                }
            }
            if w.path.is_empty() {
                w.path = "/".to_string();
            }
            if ws.get("acceptProxyProtocol").and_then(|v| v.as_bool()).unwrap_or(false) {
                spec.sockopt.get_or_insert_with(SockoptSettings::default).accept_proxy_protocol = true;
            }
            spec.ws = Some(w);
        }
        if let Some(hu) = obj.get("httpupgradeSettings").and_then(|v| v.as_object()) {
            let mut h = HttpUpgradeSettings::default();
            if let Some(s) = hu.get("path").and_then(|v| v.as_str()) {
                let (path, _ed) = split_ed_query(s);
                h.path = path;
            }
            if let Some(s) = hu.get("host").and_then(|v| v.as_str()) {
                h.host = s.to_string();
            }
            if let Some(hd) = hu.get("headers").and_then(|v| v.as_object()) {
                for (k, v) in hd {
                    if let Some(s) = v.as_str() {
                        h.headers.insert(k.clone(), s.to_string());
                    }
                }
            }
            if h.path.is_empty() {
                h.path = "/".to_string();
            }
            if hu.get("acceptProxyProtocol").and_then(|v| v.as_bool()).unwrap_or(false) {
                spec.sockopt.get_or_insert_with(SockoptSettings::default).accept_proxy_protocol = true;
            }
            spec.http_upgrade = Some(h);
        }
        if let Some(g) = obj.get("grpcSettings").and_then(|v| v.as_object()) {
            let mut gr = GrpcSettings::default();
            if let Some(s) = g.get("serviceName").and_then(|v| v.as_str()) {
                gr.service_name = s.to_string();
            }
            if let Some(b) = g.get("multiMode").and_then(|v| v.as_bool()) {
                gr.multi_mode = b;
            }
            if let Some(s) = g.get("authority").and_then(|v| v.as_str()) {
                gr.authority = s.to_string();
            }
            spec.grpc = Some(gr);
        }
        if let Some(x) = obj
            .get("xhttpSettings")
            .or_else(|| obj.get("splithttpSettings"))
            .and_then(|v| v.as_object())
        {
            let mut xs = XhttpSettings::default();
            if let Some(extra) = x.get("extra").and_then(|v| v.as_object()) {
                parse_xhttp_fields(extra, &mut xs, depth)?;
            }
            parse_xhttp_fields(x, &mut xs, depth)?;
            xs.finalize();
            if xs.download_settings.is_some() && xs.effective_mode() == "stream-one" {
                return Err("Can not use \"downloadSettings\" in \"stream-one\" mode.".to_string());
            }
            if xs.xmux.max_connections.to > 0 && xs.xmux.max_concurrency.to > 0 {
                return Err("maxConnections cannot be specified together with maxConcurrency".to_string());
            }
            spec.xhttp = Some(xs);
        }
        Ok(spec)
    }

    pub fn from_proto(
        sc: &crate::api::payload::StreamConfigMsg,
    ) -> Result<Self, String> {
        use crate::api::payload::{
            GrpcConfigMsg, HttpUpgradeConfigMsg, TlsCertMsg, TlsConfigMsg, WsConfigMsg,
            XhttpConfigMsg,
        };
        use prost::Message;
        let mut spec = StreamSpec::tcp();
        if !sc.protocol_name.is_empty() {
            spec.network = normalize_network(&sc.protocol_name);
        }
        if sc.security_type.contains("reality") {
            spec.security = "reality".to_string();
            let tm = sc
                .security_settings
                .iter()
                .find(|t| t.r#type.contains("reality"))
                .or_else(|| sc.security_settings.first())
                .ok_or_else(|| "reality security settings missing".to_string())?;
            let cfg = crate::api::payload::RealityConfigMsg::decode(tm.value.as_slice())
                .map_err(|e| format!("failed to decode reality config: {e}"))?;
            let json = reality_proto_to_json(&cfg);
            spec.reality = Some(crate::reality::RealitySettings::from_json(Some(&json))?);
        } else if sc.security_type.contains("tls") {
            spec.security = "tls".to_string();
            let cfg_type = if sc.security_type.starts_with("xray.") {
                sc.security_type.clone()
            } else {
                "xray.transport.internet.tls.Config".to_string()
            };
            let tm = sc
                .security_settings
                .iter()
                .find(|t| t.r#type == cfg_type)
                .or_else(|| sc.security_settings.first())
                .ok_or_else(|| "tls security settings missing".to_string())?;
            let decoded = TlsConfigMsg::decode(tm.value.as_slice())
                .map_err(|e| format!("failed to decode tls config: {e}"))?;
            let mut tls = TlsSettings::default();
            if !decoded.server_name.is_empty() {
                tls.server_name = Some(decoded.server_name);
            }
            tls.alpn = decoded.next_protocol;
            tls.pinned_peer_cert_sha256 = decoded.pinned_peer_cert_sha256;
            let fp = normalize_fingerprint(&decoded.fingerprint);
            if !fp.is_empty() && fp != "unsafe" && !is_known_fingerprint(&fp) {
                return Err(format!("unknown \"fingerprint\": {fp}"));
            }
            tls.fingerprint = fp;
            for c in decoded.certificate {
                tls.certificates.push(convert_cert(c));
            }
            spec.tls = Some(tls);
        }
        for tc in &sc.transport_settings {
            let pname = normalize_network(&tc.protocol_name);
            let Some(settings) = &tc.settings else {
                continue;
            };
            match pname.as_str() {
                "websocket" => {
                    let ws = WsConfigMsg::decode(settings.value.as_slice())
                        .map_err(|e| format!("failed to decode websocket config: {e}"))?;
                    spec.ws = Some(WsSettings {
                        host: ws.host,
                        path: if ws.path.is_empty() { "/".to_string() } else { ws.path },
                        headers: ws.header,
                    });
                    spec.network = "websocket".to_string();
                }
                "httpupgrade" => {
                    let hu = HttpUpgradeConfigMsg::decode(settings.value.as_slice())
                        .map_err(|e| format!("failed to decode httpupgrade config: {e}"))?;
                    spec.http_upgrade = Some(HttpUpgradeSettings {
                        host: hu.host,
                        path: if hu.path.is_empty() { "/".to_string() } else { hu.path },
                        headers: hu.header,
                    });
                    spec.network = "httpupgrade".to_string();
                }
                "splithttp" => {
                    let x = XhttpConfigMsg::decode(settings.value.as_slice())
                        .map_err(|e| format!("failed to decode xhttp config: {e}"))?;
                    let mut xs = XhttpSettings::default();
                    xs.host = x.host;
                    xs.path = x.path;
                    xs.mode = x.mode;
                    xs.headers = x.headers;
                    if let Some(r) = &x.x_padding_bytes {
                        xs.x_padding_bytes = (r.from, r.to);
                    }
                    xs.x_padding_obfs_mode = x.x_padding_obfs_mode;
                    if !x.x_padding_key.is_empty() {
                        xs.x_padding_key = x.x_padding_key;
                    }
                    if !x.x_padding_header.is_empty() {
                        xs.x_padding_header = x.x_padding_header;
                    }
                    if !x.x_padding_placement.is_empty() {
                        xs.x_padding_placement = x.x_padding_placement;
                    }
                    if !x.x_padding_method.is_empty() {
                        xs.x_padding_method = x.x_padding_method;
                    }
                    if !x.uplink_http_method.is_empty() {
                        xs.uplink_http_method = x.uplink_http_method;
                    }
                    if !x.session_id_placement.is_empty() {
                        xs.session_id_placement = x.session_id_placement;
                    }
                    if !x.session_id_key.is_empty() {
                        xs.session_id_key = x.session_id_key;
                    }
                    if !x.seq_placement.is_empty() {
                        xs.seq_placement = x.seq_placement;
                    }
                    if !x.seq_key.is_empty() {
                        xs.seq_key = x.seq_key;
                    }
                    if !x.uplink_data_placement.is_empty() {
                        xs.uplink_data_placement = x.uplink_data_placement;
                    }
                    if !x.uplink_data_key.is_empty() {
                        xs.uplink_data_key = x.uplink_data_key;
                    }
                    if let Some(r) = &x.uplink_chunk_size {
                        xs.uplink_chunk_size = (r.from, r.to);
                    }
                    xs.no_grpc_header = x.no_grpc_header;
                    xs.no_sse_header = x.no_sse_header;
                    if let Some(r) = &x.sc_max_each_post_bytes {
                        xs.sc_max_each_post_bytes = (r.from, r.to);
                    }
                    if let Some(r) = &x.sc_min_posts_interval_ms {
                        xs.sc_min_posts_interval_ms = (r.from, r.to);
                    }
                    if x.sc_max_buffered_posts > 0 {
                        xs.sc_max_buffered_posts = x.sc_max_buffered_posts;
                    }
                    if let Some(r) = &x.sc_stream_up_server_secs {
                        xs.sc_stream_up_server_secs = (r.from, r.to);
                    }
                    if x.server_max_header_bytes > 0 {
                        xs.server_max_header_bytes = x.server_max_header_bytes;
                    }
                    if !x.session_id_table.is_empty() {
                        xs.session_id_table = x.session_id_table;
                    }
                    if let Some(r) = &x.session_id_length {
                        xs.session_id_length = (r.from, r.to);
                    }
                    xs.finalize();
                    spec.xhttp = Some(xs);
                    spec.network = "splithttp".to_string();
                }
                "grpc" => {
                    let g = GrpcConfigMsg::decode(settings.value.as_slice())
                        .map_err(|e| format!("failed to decode grpc config: {e}"))?;
                    spec.grpc = Some(GrpcSettings {
                        service_name: g.service_name,
                        multi_mode: g.multi_mode,
                        authority: g.authority,
                    });
                    spec.network = "grpc".to_string();
                }
                "mkcp" => {
                    let k = crate::api::payload::KcpConfigMsg::decode(
                        settings.value.as_slice(),
                    )
                    .map_err(|e| format!("failed to decode kcp config: {e}"))?;
                    spec.kcp = Some(KcpSettings {
                        mtu: k.mtu,
                        tti: k.tti,
                        uplink_capacity: k.uplink_capacity,
                        downlink_capacity: k.downlink_capacity,
                        cwnd_multiplier: k.cwnd_multiplier,
                        max_sending_window: k.max_sending_window,
                    });
                    spec.kcp.as_ref().unwrap().to_config().validate()?;
                    spec.network = "mkcp".to_string();
                }
                "tcp" | "raw" | "" => {}
                other => return Err(format!("unsupported transport protocol in proto: {other}")),
            }
        }
        spec.sockopt = sc.socket_settings.as_ref().map(|s| s.to_sockopt());
        let _ = TlsCertMsg::default();
        spec.validate_supported()?;
        Ok(spec)
    }
}

fn convert_cert(c: crate::api::payload::TlsCertMsg) -> TlsCertificate {
    let cert_str = if c.certificate.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&c.certificate).to_string())
    };
    let key_str = if c.key.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&c.key).to_string())
    };
    TlsCertificate {
        cert_file: if c.certificate_path.is_empty() {
            None
        } else {
            Some(c.certificate_path)
        },
        cert_str,
        key_file: if c.key_path.is_empty() {
            None
        } else {
            Some(c.key_path)
        },
        key_str,
    }
}

fn normalize_network(net: &str) -> String {
    match net.to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => "tcp".to_string(),
        "ws" | "websocket" => "websocket".to_string(),
        "httpupgrade" => "httpupgrade".to_string(),
        "xhttp" | "splithttp" => "splithttp".to_string(),
        "grpc" => "grpc".to_string(),
        "kcp" | "mkcp" => "mkcp".to_string(),
        other => other.to_string(),
    }
}

fn reality_version_string(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn reality_limit_json(limit: &crate::api::payload::LimitFallbackMsg) -> serde_json::Value {
    serde_json::json!({
        "afterBytes": limit.after_bytes,
        "bytesPerSec": limit.bytes_per_sec,
        "burstBytesPerSec": limit.burst_bytes_per_sec,
    })
}

fn reality_proto_to_json(cfg: &crate::api::payload::RealityConfigMsg) -> serde_json::Value {
    use base64::Engine as _;
    use serde_json::{Map, Value};
    let b64 = |data: &[u8]| {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
    };
    let mut obj = Map::new();
    obj.insert("show".to_string(), Value::Bool(cfg.show));
    if !cfg.dest.is_empty() {
        obj.insert("dest".to_string(), Value::String(cfg.dest.clone()));
    }
    if !cfg.r#type.is_empty() {
        obj.insert("type".to_string(), Value::String(cfg.r#type.clone()));
    }
    if cfg.xver != 0 {
        obj.insert("xver".to_string(), Value::from(cfg.xver));
    }
    if !cfg.server_names.is_empty() {
        obj.insert(
            "serverNames".to_string(),
            Value::Array(cfg.server_names.iter().cloned().map(Value::String).collect()),
        );
    }
    if !cfg.private_key.is_empty() {
        obj.insert("privateKey".to_string(), Value::String(b64(&cfg.private_key)));
    }
    if !cfg.min_client_ver.is_empty() {
        obj.insert(
            "minClientVer".to_string(),
            Value::String(reality_version_string(&cfg.min_client_ver)),
        );
    }
    if !cfg.max_client_ver.is_empty() {
        obj.insert(
            "maxClientVer".to_string(),
            Value::String(reality_version_string(&cfg.max_client_ver)),
        );
    }
    if cfg.max_time_diff != 0 {
        obj.insert(
            "maxTimeDiff".to_string(),
            Value::from(cfg.max_time_diff),
        );
    }
    if !cfg.short_ids.is_empty() {
        obj.insert(
            "shortIds".to_string(),
            Value::Array(
                cfg.short_ids
                    .iter()
                    .map(|s| Value::String(crate::util::hex_encode(s)))
                    .collect(),
            ),
        );
    }
    if !cfg.mldsa65_seed.is_empty() {
        obj.insert(
            "mldsa65Seed".to_string(),
            Value::String(b64(&cfg.mldsa65_seed)),
        );
    }
    if let Some(limit) = &cfg.limit_fallback_upload {
        obj.insert(
            "limitFallbackUpload".to_string(),
            reality_limit_json(limit),
        );
    }
    if let Some(limit) = &cfg.limit_fallback_download {
        obj.insert(
            "limitFallbackDownload".to_string(),
            reality_limit_json(limit),
        );
    }
    if !cfg.fingerprint.is_empty() {
        obj.insert(
            "fingerprint".to_string(),
            Value::String(cfg.fingerprint.clone()),
        );
    }
    if !cfg.server_name.is_empty() {
        obj.insert(
            "serverName".to_string(),
            Value::String(cfg.server_name.clone()),
        );
    }
    if !cfg.public_key.is_empty() {
        obj.insert("publicKey".to_string(), Value::String(b64(&cfg.public_key)));
    }
    if !cfg.short_id.is_empty() {
        obj.insert(
            "shortId".to_string(),
            Value::String(crate::util::hex_encode(&cfg.short_id)),
        );
    }
    if !cfg.mldsa65_verify.is_empty() {
        obj.insert(
            "mldsa65Verify".to_string(),
            Value::String(b64(&cfg.mldsa65_verify)),
        );
    }
    if !cfg.spider_x.is_empty() {
        obj.insert(
            "spiderX".to_string(),
            Value::String(cfg.spider_x.clone()),
        );
    }
    let _ = cfg.spider_y.len();
    let _ = cfg.master_key_log.len();
    Value::Object(obj)
}

fn split_ed_query(path: &str) -> (String, Option<u32>) {
    if let Some((base, query)) = path.split_once('?') {
        let mut kept: Vec<&str> = Vec::new();
        let mut ed = None;
        for part in query.split('&') {
            if let Some(v) = part.strip_prefix("ed=") {
                ed = v.parse::<u32>().ok();
            } else if !part.is_empty() {
                kept.push(part);
            }
        }
        if kept.is_empty() {
            (base.to_string(), ed)
        } else {
            (format!("{}?{}", base, kept.join("&")), ed)
        }
    } else {
        (path.to_string(), None)
    }
}

pub fn ensure_crypto_provider() {
    let mut provider = rustls::crypto::ring::default_provider();
    if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
    {
        provider.kx_groups.insert(0, crate::pq_kx::X25519MLKEM768);
    }
    let _ = provider.install_default();
}

#[derive(Debug)]
struct NoCertVerifier(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub struct TlsPingResult {
    pub version: String,
    pub cipher: String,
    pub alpn: Option<String>,
    pub kx_group: Option<String>,
    pub certs: Vec<Vec<u8>>,
}

pub async fn tls_ping_handshake(
    ip: std::net::IpAddr,
    port: u16,
    domain: &str,
    use_sni: bool,
) -> Result<TlsPingResult, String> {
    ensure_crypto_provider();
    let mut cfg = if use_sni {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(NoCertVerifier(provider));
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tcp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::net::TcpStream::connect((ip, port)),
    )
    .await
    .map_err(|_| "dial tcp timed out".to_string())?
    .map_err(|e| format!("Failed to dial tcp: {e}"))?;
    let name_str = if use_sni {
        domain.to_string()
    } else {
        ip.to_string()
    };
    let server_name = ServerName::try_from(name_str)
        .map_err(|e| format!("invalid server name: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let stream = tokio::time::timeout(std::time::Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "tls handshake timeout".to_string())?
        .map_err(|e| format!("{e}"))?;
    let conn = stream.get_ref().1;
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3".to_string(),
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2".to_string(),
        Some(v) => format!("{:?}", v),
        None => "unknown".to_string(),
    };
    let cipher = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_default();
    let alpn = conn
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());
    let kx_group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()));
    let certs = conn
        .peer_certificates()
        .map(|list| list.iter().map(|c| c.as_ref().to_vec()).collect())
        .unwrap_or_default();
    Ok(TlsPingResult {
        version,
        cipher,
        alpn,
        kx_group,
        certs,
    })
}

fn parse_tls_version(v: &str) -> Result<u8, String> {
    let s = v.trim().to_ascii_lowercase();
    let s = s.strip_prefix("tls").unwrap_or(&s).trim();
    match s {
        "1.0" | "10" | "v10" => Ok(10),
        "1.1" | "11" | "v11" => Ok(11),
        "1.2" | "12" | "v12" => Ok(12),
        "1.3" | "13" | "v13" => Ok(13),
        "" => Ok(0),
        other => Err(format!("invalid TLS version '{other}'")),
    }
}

fn tls_protocol_versions(
    min_str: &str,
    max_str: &str,
) -> Result<Vec<&'static rustls::SupportedProtocolVersion>, String> {
    let min_raw = parse_tls_version(min_str)?;
    let max_raw = parse_tls_version(max_str)?;
    let min = if min_raw == 0 { 12 } else { min_raw };
    let max = if max_raw == 0 { 13 } else { max_raw };
    if min > max {
        return Err("minVersion cannot be greater than maxVersion".to_string());
    }
    let mut versions = Vec::new();
    if max >= 13 && min <= 13 {
        versions.push(&rustls::version::TLS13);
    }
    if min <= 12 && max >= 12 {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() {
        return Err(format!(
            "unsupported TLS version range {min_str}..{max_str} (only TLS 1.2 and 1.3 are supported)"
        ));
    }
    Ok(versions)
}

fn parse_cipher_suite(name: &str) -> Option<rustls::CipherSuite> {
    let n = name
        .trim()
        .to_ascii_uppercase()
        .replace('-', "_");
    Some(match n.as_str() {
        "TLS_AES_128_GCM_SHA256" | "TLS13_AES_128_GCM_SHA256" => {
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256
        }
        "TLS_AES_256_GCM_SHA384" | "TLS13_AES_256_GCM_SHA384" => {
            rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
        }
        "TLS_CHACHA20_POLY1305_SHA256" | "TLS13_CHACHA20_POLY1305_SHA256" => {
            rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
}

fn parse_named_group(name: &str) -> Option<rustls::NamedGroup> {
    let n = name
        .trim()
        .to_ascii_uppercase()
        .replace(['-', '_'], "");
    Some(match n.as_str() {
        "X25519" => rustls::NamedGroup::X25519,
        "P256" | "SECP256R1" | "PRIME256V1" => rustls::NamedGroup::secp256r1,
        "P384" | "SECP384R1" => rustls::NamedGroup::secp384r1,
        "P521" | "SECP521R1" => rustls::NamedGroup::secp521r1,
        "X25519MLKEM768" => rustls::NamedGroup::X25519MLKEM768,
        "SECP256R1MLKEM768" => rustls::NamedGroup::secp256r1MLKEM768,
        "SECP384R1MLKEM1024" => rustls::NamedGroup::secp384r1MLKEM1024,
        "X448" => rustls::NamedGroup::X448,
        _ => return None,
    })
}

fn apply_explicit_tls_provider(
    provider: &mut rustls::crypto::CryptoProvider,
    tls: &TlsSettings,
) -> Result<(), String> {
    if !tls.cipher_suites.trim().is_empty() {
        let mut wanted = Vec::new();
        for part in tls
            .cipher_suites
            .split(|c| c == ':' || c == ',' || c == ' ')
            .map(|x| x.trim())
            .filter(|x| !x.is_empty())
        {
            let suite = parse_cipher_suite(part)
                .ok_or_else(|| format!("unknown TLS cipher suite '{part}'"))?;
            wanted.push(suite);
        }
        let available = std::mem::take(&mut provider.cipher_suites);
        let mut selected = Vec::new();
        for suite in wanted {
            if let Some(pos) = available.iter().position(|cs| cs.suite() == suite) {
                let cs = available[pos];
                if !selected.iter().any(|x: &rustls::SupportedCipherSuite| x.suite() == suite) {
                    selected.push(cs);
                }
            } else {
                return Err(format!("TLS cipher suite {:?} is not supported", suite));
            }
        }
        provider.cipher_suites = selected;
    }
    if !tls.curve_preferences.is_empty() {
        let mut wanted = Vec::new();
        for part in &tls.curve_preferences {
            let group = parse_named_group(part)
                .ok_or_else(|| format!("unknown TLS curve preference '{part}'"))?;
            if !wanted.iter().any(|g: &rustls::NamedGroup| *g == group) {
                wanted.push(group);
            }
        }
        let available = std::mem::take(&mut provider.kx_groups);
        let mut selected = Vec::new();
        for group in wanted {
            if let Some(pos) = available.iter().position(|g| g.name() == group) {
                selected.push(available[pos]);
            } else {
                return Err(format!("TLS curve {:?} is not supported", group));
            }
        }
        provider.kx_groups = selected;
    }
    Ok(())
}

#[derive(Debug)]
struct MasterKeyLog {
    file: std::sync::Mutex<std::fs::File>,
}

impl MasterKeyLog {
    fn open(path: &str) -> Result<Self, String> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| format!("failed to open masterKeyLog {path}: {e}"))?;
        Ok(Self {
            file: std::sync::Mutex::new(file),
        })
    }
}

impl rustls::KeyLog for MasterKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        use std::io::Write;
        if let Ok(mut f) = self.file.lock() {
            let line = format!(
                "{} {} {}\n",
                label,
                crate::util::hex_encode(client_random),
                crate::util::hex_encode(secret)
            );
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

pub fn load_tls_server_config(tls: &TlsSettings) -> Result<rustls::ServerConfig, String> {
    ensure_crypto_provider();
    let mut certs: Vec<rustls::pki_types::CertificateDer<'static>> = Vec::new();
    let mut key: Option<rustls::pki_types::PrivateKeyDer<'static>> = None;
    for c in &tls.certificates {
        let cert_pem: Vec<u8> = if let Some(f) = &c.cert_file {
            std::fs::read(f).map_err(|e| format!("failed to read certificate file {f}: {e}"))?
        } else if let Some(s) = &c.cert_str {
            s.clone().into_bytes()
        } else {
            continue;
        };
        let mut rd = Cursor::new(cert_pem);
        for item in rustls_pemfile::certs(&mut rd) {
            match item {
                Ok(cert) => certs.push(cert),
                Err(e) => return Err(format!("failed to parse certificate: {e}")),
            }
        }
        let key_pem: Vec<u8> = if let Some(f) = &c.key_file {
            std::fs::read(f).map_err(|e| format!("failed to read key file {f}: {e}"))?
        } else if let Some(s) = &c.key_str {
            s.clone().into_bytes()
        } else {
            continue;
        };
        let mut rk = Cursor::new(key_pem);
        match rustls_pemfile::private_key(&mut rk) {
            Ok(Some(k)) => {
                let detected = rustls::pki_types::PrivateKeyDer::try_from(k.secret_der().to_vec());
                key = Some(detected.unwrap_or(k));
            }
            Ok(None) => return Err("no private key found in key file".to_string()),
            Err(e) => return Err(format!("failed to parse private key: {e}")),
        }
        if !certs.is_empty() && key.is_some() {
            break;
        }
    }
    if certs.is_empty() {
        return Err("tls inbound has no certificate configured".to_string());
    }
    let key = key.ok_or_else(|| "tls inbound has no private key configured".to_string())?;
    let mut provider = rustls::crypto::ring::default_provider();
    if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
    {
        provider.kx_groups.insert(0, crate::pq_kx::X25519MLKEM768);
    }
    apply_explicit_tls_provider(&mut provider, tls)?;
    let versions = tls_protocol_versions(&tls.min_version, &tls.max_version)?;
    let provider = Arc::new(provider);
    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| format!("failed to build tls server config: {e}"))?;
    let mut cfg = builder
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("failed to build tls server config: {e}"))?;
    if !tls.alpn.is_empty() {
        cfg.alpn_protocols = tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    if !tls.master_key_log.trim().is_empty() {
        cfg.key_log = Arc::new(MasterKeyLog::open(tls.master_key_log.trim())?);
    }
    Ok(cfg)
}

#[derive(Debug)]
struct XrayCertVerifier {
    inner: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    pins: Vec<[u8; 32]>,
    verify_names: Vec<ServerName<'static>>,
}

impl XrayCertVerifier {
    fn verify_names_chain(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use rustls::client::danger::ServerCertVerifier as _;
        let Some(inner) = &self.inner else {
            return Err(rustls::Error::General(
                "no trusted root certificates configured".to_string(),
            ));
        };
        let mut last_err = None;
        for name in &self.verify_names {
            match inner.verify_server_cert(
                end_entity,
                intermediates,
                name,
                ocsp_response,
                now,
            ) {
                Ok(ok) => return Ok(ok),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or(rustls::Error::General(
            "certificate name verification failed".to_string(),
        )))
    }
}

impl rustls::client::danger::ServerCertVerifier for XrayCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::{Digest, Sha256};
        if !self.pins.is_empty() {
            let matched = std::iter::once(end_entity)
                .chain(intermediates.iter())
                .any(|cert| {
                    let hash = Sha256::digest(cert.as_ref());
                    self.pins.iter().any(|p| p.as_slice() == hash.as_slice())
                });
            if !matched {
                return Err(rustls::Error::General(
                    "peer certificate SHA-256 pin mismatch".to_string(),
                ));
            }
            if !self.verify_names.is_empty() {
                return self.verify_names_chain(end_entity, intermediates, ocsp_response, now);
            }
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        let Some(inner) = &self.inner else {
            return Err(rustls::Error::General(
                "no trusted root certificates configured".to_string(),
            ));
        };
        if self.verify_names.is_empty() {
            return inner.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            );
        }
        self.verify_names_chain(end_entity, intermediates, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if let Some(inner) = &self.inner {
            return inner.verify_tls12_signature(message, cert, dss);
        }
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if let Some(inner) = &self.inner {
            return inner.verify_tls13_signature(message, cert, dss);
        }
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        if let Some(inner) = &self.inner {
            inner.supported_verify_schemes()
        } else {
            self.provider
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
}

pub(crate) fn normalize_fingerprint(fp: &str) -> String {
    fp.trim().to_ascii_lowercase()
}

pub(crate) fn is_known_fingerprint(fp: &str) -> bool {
    matches!(
        fp,
        "chrome"
            | "firefox"
            | "safari"
            | "ios"
            | "android"
            | "edge"
            | "360"
            | "qq"
            | "random"
            | "randomized"
            | "randomizednoalpn"
            | "unsafe"
            | "hellogolang"
            | "hellorandomized"
            | "hellorandomizedalpn"
            | "hellorandomizednoalpn"
            | "hellofirefox_120"
            | "hellofirefox_148"
            | "hellofirefox_auto"
            | "hellofirefox_55"
            | "hellofirefox_56"
            | "hellofirefox_63"
            | "hellofirefox_65"
            | "hellofirefox_99"
            | "hellofirefox_102"
            | "hellofirefox_105"
            | "hellochrome_120"
            | "hellochrome_131"
            | "hellochrome_133"
            | "hellochrome_155"
            | "hellochrome_auto"
            | "hellochrome_58"
            | "hellochrome_62"
            | "hellochrome_70"
            | "hellochrome_72"
            | "hellochrome_83"
            | "hellochrome_87"
            | "hellochrome_96"
            | "hellochrome_100"
            | "hellochrome_102"
            | "hellochrome_106_shuffle"
            | "hellochrome_100_psk"
            | "hellochrome_112_psk_shuf"
            | "hellochrome_114_padding_psk_shuf"
            | "hellochrome_115_pq"
            | "hellochrome_115_pq_psk"
            | "hellochrome_120_pq"
            | "helloios_13"
            | "helloios_14"
            | "helloios_auto"
            | "helloios_11_1"
            | "helloios_12_1"
            | "helloandroid_11_okhttp"
            | "helloedge_106"
            | "helloedge_85"
            | "helloedge_auto"
            | "hellosafari_26_3"
            | "hellosafari_16_0"
            | "hellosafari_auto"
            | "hello360_11_0"
            | "hello360_auto"
            | "hello360_7_5"
            | "helloqq_11_1"
            | "helloqq_auto"
    )
}

pub(crate) fn apply_cipher_profile(
    provider: &mut rustls::crypto::CryptoProvider,
    fp: &str,
) {
    use rustls::CipherSuite;
    let order: &[CipherSuite] = match fp {
        "firefox" | "hellofirefox_120" | "hellofirefox_148"
        | "hellofirefox_auto" | "hellofirefox_55" | "hellofirefox_56"
        | "hellofirefox_63" | "hellofirefox_65" | "hellofirefox_99"
        | "hellofirefox_102" | "hellofirefox_105" => &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
        ],
        "android" | "helloandroid_11_okhttp" => &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
        ],
        "safari" | "hellosafari_auto" | "hellosafari_26_3" => &[
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ],
        _ => &[
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
    };
    let mut suites = std::mem::take(&mut provider.cipher_suites);
    let mut ordered = Vec::with_capacity(suites.len());
    for want in order {
        if let Some(pos) = suites.iter().position(|cs| cs.suite() == *want) {
            ordered.push(suites.remove(pos));
        }
    }
    ordered.append(&mut suites);
    provider.cipher_suites = ordered;
}

pub(crate) fn browser_profile_for_fingerprint(
    fp: &str,
) -> Option<rustls::client::BrowserClientHello> {
    use rustls::client::BrowserClientHello;
    match fp {
        "chrome" | "hellochrome_auto" | "hellochrome_155" => Some(BrowserClientHello::Chrome155),
        "hellochrome_133" => Some(BrowserClientHello::Chrome133),
        "hellochrome_131" => Some(BrowserClientHello::Chrome131),
        "safari" | "hellosafari_auto" | "hellosafari_26_3" => {
            Some(BrowserClientHello::Safari26_3)
        }
        "hellosafari_16_0" => Some(BrowserClientHello::Safari16_0),
        "ios" | "helloios_auto" | "helloios_14" => Some(BrowserClientHello::Ios14),
        "helloios_13" => Some(BrowserClientHello::Ios13),
        "helloios_12_1" => Some(BrowserClientHello::Ios12_1),
        "helloios_11_1" => Some(BrowserClientHello::Ios11_1),
        // Edge is Chromium-based, so the Chrome hello is faithful. Firefox has no
        // dedicated rustls template; fall back to Chrome rather than silently
        // sending a detectable rustls-default hello (also covers "random").
        "edge" | "firefox" => Some(BrowserClientHello::Chrome155),
        _ if fp.starts_with("helloedge_") || fp.starts_with("hellofirefox_") => {
            Some(BrowserClientHello::Chrome155)
        }
        _ => None,
    }
}

#[derive(Debug)]
pub(crate) struct BrotliCertDecompressor;

pub(crate) const BROTLI_CERT_DECOMPRESSOR: BrotliCertDecompressor = BrotliCertDecompressor;

#[cfg(unix)]
mod brotli_dynamic {
    use std::sync::OnceLock;

    type BrotliDecoderDecompressFn =
        unsafe extern "C" fn(usize, *const u8, *mut usize, *mut u8) -> i32;

    pub(super) fn decompress(input: &[u8], output: &mut [u8]) -> bool {
        static FUNC: OnceLock<Option<usize>> = OnceLock::new();
        let addr = *FUNC.get_or_init(|| unsafe {
            for name in [
                b"libbrotlidec.so.1\0".as_slice(),
                b"libbrotlidec.so\0".as_slice(),
                b"libbrotlidec.dylib\0".as_slice(),
            ] {
                let lib = libc::dlopen(
                    name.as_ptr() as *const libc::c_char,
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                if lib.is_null() {
                    continue;
                }
                let sym = libc::dlsym(
                    lib,
                    b"BrotliDecoderDecompress\0".as_ptr() as *const libc::c_char,
                );
                if !sym.is_null() {
                    return Some(sym as usize);
                }
            }
            None
        });
        let Some(addr) = addr else {
            return false;
        };
        let func: BrotliDecoderDecompressFn = unsafe { std::mem::transmute(addr) };
        let mut decoded_len = output.len();
        let rc = unsafe {
            func(
                input.len(),
                input.as_ptr(),
                &mut decoded_len,
                output.as_mut_ptr(),
            )
        };
        rc == 1 && decoded_len == output.len()
    }
}

#[cfg(not(unix))]
mod brotli_dynamic {
    pub(super) fn decompress(_input: &[u8], _output: &mut [u8]) -> bool {
        false
    }
}

impl rustls::compress::CertDecompressor for BrotliCertDecompressor {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), rustls::compress::DecompressionFailed> {
        if brotli_dynamic::decompress(input, output) {
            Ok(())
        } else {
            Err(rustls::compress::DecompressionFailed)
        }
    }

    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Brotli
    }
}

#[derive(Debug)]
pub(crate) struct ZlibCertDecompressor;

pub(crate) const ZLIB_CERT_DECOMPRESSOR: ZlibCertDecompressor = ZlibCertDecompressor;

#[cfg(unix)]
mod zlib_dynamic {
    use std::sync::OnceLock;

    type UncompressFn =
        unsafe extern "C" fn(*mut u8, *mut usize, *const u8, usize) -> i32;

    pub(super) fn decompress(input: &[u8], output: &mut [u8]) -> bool {
        static FUNC: OnceLock<Option<usize>> = OnceLock::new();
        let addr = *FUNC.get_or_init(|| unsafe {
            for name in [
                b"libz.so.1\0".as_slice(),
                b"libz.so\0".as_slice(),
                b"libz.dylib\0".as_slice(),
            ] {
                let lib = libc::dlopen(
                    name.as_ptr() as *const libc::c_char,
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                );
                if lib.is_null() {
                    continue;
                }
                let sym = libc::dlsym(lib, b"uncompress\0".as_ptr() as *const libc::c_char);
                if !sym.is_null() {
                    return Some(sym as usize);
                }
            }
            None
        });
        let Some(addr) = addr else {
            return false;
        };
        let func: UncompressFn = unsafe { std::mem::transmute(addr) };
        let mut decoded_len = output.len();
        let rc = unsafe {
            func(
                output.as_mut_ptr(),
                &mut decoded_len,
                input.as_ptr(),
                input.len(),
            )
        };
        rc == 0 && decoded_len == output.len()
    }
}

#[cfg(not(unix))]
mod zlib_dynamic {
    pub(super) fn decompress(_input: &[u8], _output: &mut [u8]) -> bool {
        false
    }
}

impl rustls::compress::CertDecompressor for ZlibCertDecompressor {
    fn decompress(
        &self,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<(), rustls::compress::DecompressionFailed> {
        if zlib_dynamic::decompress(input, output) {
            Ok(())
        } else {
            Err(rustls::compress::DecompressionFailed)
        }
    }

    fn algorithm(&self) -> rustls::CertificateCompressionAlgorithm {
        rustls::CertificateCompressionAlgorithm::Zlib
    }
}

pub(crate) fn apply_kx_profile(
    provider: &mut rustls::crypto::CryptoProvider,
    fp: &str,
) {
    use rustls::NamedGroup;
    let legacy_safari_ios = matches!(
        fp,
        "hellosafari_16_0"
            | "ios"
            | "helloios_auto"
            | "helloios_14"
            | "helloios_13"
            | "helloios_12_1"
            | "helloios_11_1"
    );
    let add = |p: &mut rustls::crypto::CryptoProvider, g: &'static dyn rustls::crypto::SupportedKxGroup| {
        if !p.kx_groups.iter().any(|x| x.name() == g.name()) {
            p.kx_groups.push(g);
        }
    };
    if !legacy_safari_ios {
        add(provider, crate::pq_kx::X25519MLKEM768);
    }
    add(provider, crate::pq_kx::X25519);
    let order: &[NamedGroup] = match fp {
        "firefox" | "hellofirefox_120" | "hellofirefox_148"
        | "hellofirefox_auto" | "hellofirefox_55" | "hellofirefox_56"
        | "hellofirefox_63" | "hellofirefox_65" | "hellofirefox_99"
        | "hellofirefox_102" | "hellofirefox_105" => &[
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
        "safari" | "hellosafari_auto" | "hellosafari_26_3" => &[
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
        "hellosafari_16_0" | "ios" | "helloios_auto" | "helloios_14"
        | "helloios_13" | "helloios_12_1" | "helloios_11_1"
        | "android" | "helloandroid_11_okhttp" => &[
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
        _ => &[
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ],
    };
    let groups = std::mem::take(&mut provider.kx_groups);
    let mut ordered = Vec::with_capacity(groups.len());
    for want in order {
        if let Some(pos) = groups.iter().position(|g| g.name() == *want) {
            ordered.push(groups[pos]);
        }
    }
    for g in groups {
        if !ordered.iter().any(|x| x.name() == g.name()) {
            ordered.push(g);
        }
    }
    if legacy_safari_ios {
        ordered.retain(|g| g.name() != NamedGroup::X25519MLKEM768);
    }
    provider.kx_groups = ordered;
}

fn build_client_root_store(tls: &TlsSettings) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    if !tls.disable_system_root {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    for c in &tls.certificates {
        let pem: Vec<u8> = if let Some(f) = &c.cert_file {
            std::fs::read(f).map_err(|e| format!("failed to read certificate file {f}: {e}"))?
        } else if let Some(s) = &c.cert_str {
            s.clone().into_bytes()
        } else {
            continue;
        };
        let mut rd = Cursor::new(pem);
        let mut added = false;
        for item in rustls_pemfile::certs(&mut rd) {
            let der = item.map_err(|e| format!("failed to parse client certificate PEM: {e}"))?;
            roots
                .add(der)
                .map_err(|e| format!("failed to add client root certificate: {e}"))?;
            added = true;
        }
        if !added {
            return Err("tls client certificate entry has no valid certificate PEM".to_string());
        }
    }
    Ok(roots)
}

fn build_tls_client_config(tls: &TlsSettings) -> Result<rustls::ClientConfig, String> {
    ensure_crypto_provider();
    if !tls.ech_config_list.trim().is_empty() {
        return Err("TLS ECH is not supported by the current ring crypto provider".to_string());
    }
    let fp = if tls.fingerprint == "random" || tls.fingerprint == "randomized" || tls.fingerprint == "randomizednoalpn" {
        let modern = ["chrome", "firefox", "safari", "edge"];
        let idx = rand::random::<usize>() % modern.len();
        modern[idx]
    } else {
        tls.fingerprint.as_str()
    };
    let mut provider = rustls::crypto::ring::default_provider();
    if !provider
        .kx_groups
        .iter()
        .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
    {
        provider.kx_groups.insert(0, crate::pq_kx::X25519MLKEM768);
    }
    if !fp.is_empty() && fp != "unsafe" && fp != "hellogolang" {
        apply_cipher_profile(&mut provider, fp);
        apply_kx_profile(&mut provider, fp);
    }
    apply_explicit_tls_provider(&mut provider, tls)?;
    let mut versions = tls_protocol_versions(&tls.min_version, &tls.max_version)?;
    let browser_profile = browser_profile_for_fingerprint(fp);
    if browser_profile.is_some_and(|p| p.is_legacy_tls12()) {
        if parse_tls_version(&tls.min_version)? > 12 {
            return Err(format!("fingerprint {fp} only supports TLS 1.2"));
        }
        versions = vec![&rustls::version::TLS12];
    }
    let pins: Vec<[u8; 32]> = tls
        .pinned_peer_cert_sha256
        .iter()
        .filter_map(|p| <[u8; 32]>::try_from(p.as_slice()).ok())
        .collect();
    let mut verify_names: Vec<ServerName<'static>> = Vec::new();
    for name in &tls.verify_peer_cert_by_name {
        verify_names.push(
            ServerName::try_from(name.clone())
                .map_err(|e| format!("invalid verifyPeerCertByName '{name}': {e}"))?,
        );
    }
    let provider = Arc::new(provider);
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&versions)
        .map_err(|e| format!("failed to build tls client config: {e}"))?;
    let roots = build_client_root_store(tls)?;
    let cfg = if tls.allow_insecure && pins.is_empty() && verify_names.is_empty() {
        crate::log_warning!("tls allowInsecure is enabled; server certificate verification is disabled");
        let verifier = Arc::new(NoCertVerifier(provider.clone()));
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if !pins.is_empty() || !verify_names.is_empty() {
        let inner = if roots.is_empty() {
            None
        } else {
            Some(
                rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider.clone(),
                )
                .build()
                .map_err(|e| format!("failed to build verifier: {e}"))?,
            )
        };
        if inner.is_none() && pins.is_empty() {
            return Err(
                "TLS verification has no trusted roots and no pinned certificate".to_string(),
            );
        }
        let verifier = Arc::new(XrayCertVerifier {
            inner,
            provider: provider.clone(),
            pins,
            verify_names,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    let mut cfg = cfg;
    if !tls.alpn.is_empty() {
        cfg.alpn_protocols = tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    if let Some(profile) = browser_profile {
        cfg.browser_client_hello = Some(profile);
        if cfg.alpn_protocols.is_empty() {
            cfg.alpn_protocols = profile
                .default_alpn()
                .iter()
                .map(|p| p.to_vec())
                .collect();
        }
        if profile.uses_brotli_cert_compression()
            && !cfg
                .cert_decompressors
                .iter()
                .any(|d| d.algorithm() == rustls::CertificateCompressionAlgorithm::Brotli)
        {
            cfg.cert_decompressors.push(&BROTLI_CERT_DECOMPRESSOR);
        }
        if profile.uses_zlib_cert_compression()
            && !cfg
                .cert_decompressors
                .iter()
                .any(|d| d.algorithm() == rustls::CertificateCompressionAlgorithm::Zlib)
        {
            cfg.cert_decompressors.push(&ZLIB_CERT_DECOMPRESSOR);
        }
    }
    if !tls.enable_session_resumption {
        cfg.resumption = rustls::client::Resumption::disabled();
    }
    if !tls.master_key_log.trim().is_empty() {
        cfg.key_log = Arc::new(MasterKeyLog::open(tls.master_key_log.trim())?);
    }
    Ok(cfg)
}

#[derive(Clone)]
pub struct TlsInfo {
    pub server_name: Option<String>,
    pub alpn: Option<String>,
    pub peer_override: Option<std::net::SocketAddr>,
}

pub fn trusted_xff_peer<F, G>(
    header_get: F,
    header_has: G,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> std::net::SocketAddr
where
    F: Fn(&str) -> Option<String>,
    G: Fn(&str) -> bool,
{
    let value = match header_get("X-Forwarded-For") {
        Some(v) if !v.is_empty() => v,
        _ => return remote,
    };
    if trusted.is_empty() {
        crate::log_warning!(
            "received \"X-Forwarded-For\" from {} but \"sockopt.trustedXForwardedFor\" is not configured; ignoring it and using the real remote address",
            remote
        );
        return remote;
    }
    for t in trusted {
        if header_has(t) {
            let first = value.split(',').next().unwrap_or("").trim();
            if let Ok(ip) = first.parse::<std::net::IpAddr>() {
                return std::net::SocketAddr::new(ip, 0);
            }
            return remote;
        }
    }
    crate::log_error!(
        "ignored potentially forged \"X-Forwarded-For\" from {}: {}",
        remote,
        value
    );
    remote
}

fn merge_peer_override(
    info: Option<TlsInfo>,
    peer_override: Option<std::net::SocketAddr>,
) -> Option<TlsInfo> {
    match (info, peer_override) {
        (Some(mut i), Some(p)) => {
            if i.peer_override.is_none() {
                i.peer_override = Some(p);
            }
            Some(i)
        }
        (None, Some(p)) => Some(TlsInfo {
            server_name: None,
            alpn: None,
            peer_override: Some(p),
        }),
        (i, None) => i,
    }
}

#[derive(Clone)]
pub enum PreparedInbound {
    Plain,
    Tls {
        server_config: Arc<rustls::ServerConfig>,
        inner: Box<PreparedInbound>,
    },
    Reality {
        config: Arc<crate::reality::RealityServerConfig>,
        inner: Box<PreparedInbound>,
    },
    Ws {
        settings: WsSettings,
        trusted_xff: Vec<String>,
        inner: Box<PreparedInbound>,
    },
    HttpUpgrade {
        settings: HttpUpgradeSettings,
        trusted_xff: Vec<String>,
        inner: Box<PreparedInbound>,
    },
    FinalMask {
        mask: crate::finalmask::FinalMaskSpec,
        inner: Box<PreparedInbound>,
    },
    ProxyProtocol {
        inner: Box<PreparedInbound>,
    },
}

impl PreparedInbound {
    pub fn contains_reality(&self) -> bool {
        match self {
            PreparedInbound::Plain => false,
            PreparedInbound::Reality { .. } => true,
            PreparedInbound::Tls { inner, .. }
            | PreparedInbound::Ws { inner, .. }
            | PreparedInbound::HttpUpgrade { inner, .. }
            | PreparedInbound::FinalMask { inner, .. }
            | PreparedInbound::ProxyProtocol { inner, .. } => inner.contains_reality(),
        }
    }
}

pub fn prepare_inbound(stream: &StreamSpec) -> Result<PreparedInbound, String> {
    stream.validate_supported()?;
    let mut prepared = PreparedInbound::Plain;
    let trusted_xff = stream
        .sockopt
        .as_ref()
        .map(|s| s.trusted_x_forwarded_for.clone())
        .unwrap_or_default();
    if let Some(ws) = &stream.ws {
        if stream.network == "websocket" {
            prepared = PreparedInbound::Ws {
                settings: ws.clone(),
                trusted_xff: trusted_xff.clone(),
                inner: Box::new(prepared),
            };
        }
    }
    if let Some(hu) = &stream.http_upgrade {
        if stream.network == "httpupgrade" {
            prepared = PreparedInbound::HttpUpgrade {
                settings: hu.clone(),
                trusted_xff: trusted_xff.clone(),
                inner: Box::new(prepared),
            };
        }
    }
    if stream.security == "reality" {
        let reality = stream
            .reality
            .as_ref()
            .ok_or_else(|| "reality security lacks realitySettings".to_string())?;
        let server_cfg = crate::reality::RealityServerConfig::new(reality)?;
        prepared = PreparedInbound::Reality {
            config: Arc::new(server_cfg),
            inner: Box::new(prepared),
        };
    }
    if stream.security == "tls" {
        let tls = stream
            .tls
            .as_ref()
            .ok_or_else(|| "tls security lacks tlsSettings".to_string())?;
        let server_cfg = if stream.network == "grpc" {
            let mut t = tls.clone();
            if !t.alpn.iter().any(|a| a.eq_ignore_ascii_case("h2")) {
                t.alpn = vec!["h2".to_string()];
            }
            load_tls_server_config(&t)?
        } else if stream.network == "splithttp" {
            let mut t = tls.clone();
            if t.alpn.is_empty() {
                t.alpn = vec!["h2".to_string(), "http/1.1".to_string()];
            }
            load_tls_server_config(&t)?
        } else {
            load_tls_server_config(tls)?
        };
        prepared = PreparedInbound::Tls {
            server_config: Arc::new(server_cfg),
            inner: Box::new(prepared),
        };
    }
    if let Some(fm) = &stream.finalmask {
        if !fm.tcp.is_empty() {
            prepared = PreparedInbound::FinalMask {
                mask: fm.clone(),
                inner: Box::new(prepared),
            };
        }
    }
    if stream
        .sockopt
        .as_ref()
        .map(|s| s.accept_proxy_protocol)
        .unwrap_or(false)
    {
        prepared = PreparedInbound::ProxyProtocol {
            inner: Box::new(prepared),
        };
    }
    Ok(prepared)
}

pub async fn accept_inbound(
    prepared: &PreparedInbound,
    stream: BoxedStream,
    peer: std::net::SocketAddr,
    local_addr: std::net::SocketAddr,
) -> Result<(BoxedStream, Option<TlsInfo>), String> {
    match prepared {
        PreparedInbound::Plain => Ok((stream, None)),
        PreparedInbound::Tls { server_config, inner } => {
            let (inner_stream, info) =
                crate::reality::accept_tls_server(server_config.clone(), stream).await?;
            let (s, inner_info) =
                Box::pin(accept_inbound(inner, inner_stream, peer, local_addr)).await?;
            let info = merge_peer_override(
                Some(TlsInfo {
                    server_name: info.server_name,
                    alpn: info.alpn,
                    peer_override: None,
                }),
                inner_info.and_then(|i| i.peer_override),
            );
            Ok((s, info))
        }
        PreparedInbound::Reality { config, inner } => {
            let (tls_stream, info) =
                crate::reality::accept_reality(config, stream, peer, local_addr).await?;
            let (s, inner_info) =
                Box::pin(accept_inbound(inner, tls_stream, peer, local_addr)).await?;
            let info = merge_peer_override(
                Some(TlsInfo {
                    server_name: info.server_name,
                    alpn: info.alpn,
                    peer_override: None,
                }),
                inner_info.and_then(|i| i.peer_override),
            );
            Ok((s, info))
        }
        PreparedInbound::Ws { settings, trusted_xff, inner } => {
            let path = settings.path.clone();
            let host = settings.host.clone();
            let trusted = trusted_xff.clone();
            let xff_peer: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>> =
                Arc::new(std::sync::Mutex::new(None));
            let xff_peer2 = xff_peer.clone();
            let ws = tokio_tungstenite::accept_hdr_async(
                stream,
                move |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                      mut resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    let req_path = req.uri().path();
                    if !path.is_empty() && path != "/" && req_path != path {
                        return Err(tokio_tungstenite::tungstenite::handshake::server::ErrorResponse::new(Some(
                            format!("bad path: {req_path}"),
                        )));
                    }
                    if !host.is_empty() {
                        let req_host = req
                            .headers()
                            .get("host")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let base = req_host.split(':').next().unwrap_or("");
                        if !base.eq_ignore_ascii_case(&host) {
                            return Err(tokio_tungstenite::tungstenite::handshake::server::ErrorResponse::new(Some(
                                format!("bad host: {req_host}"),
                            )));
                        }
                    }
                    let effective = trusted_xff_peer(
                        |name| {
                            req.headers()
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| s.to_string())
                        },
                        |name| req.headers().contains_key(name),
                        &trusted,
                        peer,
                    );
                    *xff_peer2.lock().unwrap() = Some(effective);
                    let _ = &mut resp;
                    Ok(resp)
                },
            )
            .await
            .map_err(|e| format!("websocket handshake failed: {e}"))?;
            let ws_stream: BoxedStream = bridge_websocket(ws);
            let (s, info) = Box::pin(accept_inbound(inner, ws_stream, peer, local_addr)).await?;
            let ws_peer = xff_peer.lock().unwrap().unwrap_or(peer);
            let peer_override = if ws_peer != peer { Some(ws_peer) } else { None };
            Ok((s, merge_peer_override(info, peer_override)))
        }
        PreparedInbound::ProxyProtocol { inner } => {
            let mut stream = stream;
            let proxy_peer = consume_proxy_protocol(&mut stream).await?;
            let (s, info) = Box::pin(accept_inbound(inner, stream, peer, local_addr)).await?;
            Ok((s, merge_peer_override(info, proxy_peer)))
        }
        PreparedInbound::FinalMask { mask, inner } => {
            let masked = crate::finalmask::wrap_tcp_server(stream, mask)?;
            let (s, info) = Box::pin(accept_inbound(inner, masked, peer, local_addr)).await?;
            Ok((s, info))
        }
        PreparedInbound::HttpUpgrade { settings, trusted_xff, inner } => {
            let mut stream = stream;
            let head = tokio::time::timeout(
                std::time::Duration::from_secs(4),
                read_http_head(&mut stream, 12288),
            )
            .await
            .map_err(|_| "httpupgrade handshake timeout".to_string())??;
            let head_str = String::from_utf8_lossy(&head);
            let mut lines = head_str.split("\r\n");
            let req_line = lines.next().unwrap_or("");
            let mut parts = req_line.split_whitespace();
            let _method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("");
            let req_path = target.split('?').next().unwrap_or("");
            let expected_path = normalize_http_path(&settings.path);
            if req_path != expected_path {
                return Err(format!("httpupgrade bad path: {req_path}"));
            }
            let mut connection = String::new();
            let mut upgrade = String::new();
            let mut req_host = String::new();
            let mut ws_key = String::new();
            let mut header_pairs: Vec<(String, String)> = Vec::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().to_string();
                    header_pairs.push((key.clone(), val.clone()));
                    match key.as_str() {
                        "connection" => connection = val.to_ascii_lowercase(),
                        "upgrade" => upgrade = val.to_ascii_lowercase(),
                        "host" => req_host = val,
                        "sec-websocket-key" => ws_key = val,
                        _ => {}
                    }
                }
            }
            if !http_header_has_token(&connection, "upgrade")
                || !http_header_has_token(&upgrade, "websocket")
            {
                return Err("httpupgrade: unrecognized request headers".to_string());
            }
            if !settings.host.is_empty() {
                let base = req_host.split(':').next().unwrap_or("");
                if !base.eq_ignore_ascii_case(&settings.host) {
                    return Err(format!("httpupgrade bad host: {req_host}"));
                }
            }
            let effective = trusted_xff_peer(
                |name| {
                    header_pairs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.clone())
                },
                |name| header_pairs.iter().any(|(k, _)| k.eq_ignore_ascii_case(name)),
                trusted_xff,
                peer,
            );
            let mut response = String::from(
                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
            );
            if !ws_key.is_empty() {
                response.push_str(&format!(
                    "Sec-WebSocket-Accept: {}\r\n",
                    httpupgrade_accept_key(&ws_key)
                ));
            }
            response.push_str("\r\n");
            stream
                .write_all(response.as_bytes())
                .await
                .map_err(|e| format!("httpupgrade response failed: {e}"))?;
            let (s, info) = Box::pin(accept_inbound(inner, stream, peer, local_addr)).await?;
            let peer_override = if effective != peer { Some(effective) } else { None };
            Ok((s, merge_peer_override(info, peer_override)))
        }
    }
}

async fn consume_proxy_protocol(stream: &mut BoxedStream) -> Result<Option<std::net::SocketAddr>, String> {
    let mut first = [0u8; 1];
    stream
        .read_exact(&mut first)
        .await
        .map_err(|e| format!("failed to read PROXY protocol header: {e}"))?;
    if first[0] == b'P' {
        let mut buf = Vec::with_capacity(108);
        buf.push(first[0]);
        let mut b = [0u8; 1];
        loop {
            stream
                .read_exact(&mut b)
                .await
                .map_err(|e| format!("failed to read PROXY v1 header: {e}"))?;
            buf.push(b[0]);
            if buf.len() >= 2 && &buf[buf.len() - 2..] == b"\r\n" {
                break;
            }
            if buf.len() > 107 {
                return Err("PROXY protocol v1 header too long".to_string());
            }
        }
        let line = std::str::from_utf8(&buf[..buf.len() - 2])
            .map_err(|_| "invalid PROXY protocol v1 encoding".to_string())?;
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.first().copied() != Some("PROXY") || parts.len() < 2 {
            return Err("invalid PROXY protocol v1 signature".to_string());
        }
        match parts[1] {
            "UNKNOWN" => Ok(None),
            proto @ ("TCP4" | "TCP6") => {
                if parts.len() != 6 {
                    return Err("malformed PROXY protocol v1 address fields".to_string());
                }
                let src_ip: std::net::IpAddr = parts[2]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 source IP".to_string())?;
                let dst_ip: std::net::IpAddr = parts[3]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 destination IP".to_string())?;
                let src_port: u16 = parts[4]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 source port".to_string())?;
                let _dst_port: u16 = parts[5]
                    .parse()
                    .map_err(|_| "invalid PROXY v1 destination port".to_string())?;
                if proto == "TCP4" && (!src_ip.is_ipv4() || !dst_ip.is_ipv4()) {
                    return Err("PROXY TCP4 header carries non-IPv4 address".to_string());
                }
                if proto == "TCP6" && (!src_ip.is_ipv6() || !dst_ip.is_ipv6()) {
                    return Err("PROXY TCP6 header carries non-IPv6 address".to_string());
                }
                Ok(Some(std::net::SocketAddr::new(src_ip, src_port)))
            }
            other => Err(format!("unsupported PROXY protocol v1 command {other}")),
        }
    } else if first[0] == b'\r' {
        let mut rest = [0u8; 15];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|e| format!("failed to read PROXY v2 header: {e}"))?;
        let sig = b"\r\n\r\n\0\r\nQUIT\n";
        if first[0] != sig[0] || &rest[..11] != &sig[1..] {
            return Err("invalid PROXY protocol v2 signature".to_string());
        }
        let ver_cmd = rest[11];
        if ver_cmd >> 4 != 2 {
            return Err(format!("unsupported PROXY protocol version {}", ver_cmd >> 4));
        }
        let cmd = ver_cmd & 0x0f;
        if cmd > 1 {
            return Err(format!("unsupported PROXY protocol v2 command {cmd}"));
        }
        let len = u16::from_be_bytes([rest[13], rest[14]]) as usize;
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream
                .read_exact(&mut payload)
                .await
                .map_err(|e| format!("failed to read PROXY v2 payload: {e}"))?;
        }
        if cmd == 0 {
            return Ok(None);
        }
        let fam = rest[12] >> 4;
        if fam == 0x1 {
            if len < 12 {
                return Err("short PROXY v2 IPv4 address block".to_string());
            }
            let ip = std::net::Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            let port = u16::from_be_bytes([payload[8], payload[9]]);
            return Ok(Some(std::net::SocketAddr::new(
                std::net::IpAddr::V4(ip),
                port,
            )));
        }
        if fam == 0x2 {
            if len < 36 {
                return Err("short PROXY v2 IPv6 address block".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&payload[..16]);
            let ip = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([payload[32], payload[33]]);
            return Ok(Some(std::net::SocketAddr::new(
                std::net::IpAddr::V6(ip),
                port,
            )));
        }
        Ok(None)
    } else {
        Err("invalid PROXY protocol version".to_string())
    }
}

async fn read_http_head(stream: &mut BoxedStream, max_len: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(512);
    let mut b = [0u8; 1];
    loop {
        stream
            .read_exact(&mut b)
            .await
            .map_err(|e| format!("failed to read http head: {e}"))?;
        buf.push(b[0]);
        if buf.len() >= 4 && &buf[buf.len() - 4..] == b"\r\n\r\n" {
            return Ok(buf);
        }
        if buf.len() > max_len {
            return Err("http head too large".to_string());
        }
    }
}

fn normalize_http_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

fn httpupgrade_accept_key(key: &str) -> String {
    use base64::Engine as _;
    use sha1::{Digest, Sha1};
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

fn http_header_has_token(header: &str, token: &str) -> bool {
    header.split(',').any(|t| t.trim().eq_ignore_ascii_case(token))
}

pub(crate) async fn apply_tls_client(
    stream_spec: &StreamSpec,
    stream: BoxedStream,
    dest: &Address,
) -> Result<BoxedStream, String> {
    let mut tls = stream_spec
        .tls
        .as_ref()
        .cloned()
        .unwrap_or_default();
    if stream_spec.network == "grpc" && !tls.alpn.iter().any(|a| a.eq_ignore_ascii_case("h2")) {
        tls.alpn = vec!["h2".to_string()];
    }
    if stream_spec.network == "httpupgrade" && tls.alpn.is_empty() {
        tls.alpn = vec!["http/1.1".to_string()];
    }
    let server_name_str = tls
        .server_name
        .clone()
        .or_else(|| match dest {
            Address::Domain(d) => Some(d.clone()),
            Address::Ip(ip) => Some(ip.to_string()),
        })
        .unwrap_or_else(|| "localhost".to_string());
    let server_name = ServerName::try_from(server_name_str.clone())
        .map_err(|e| format!("invalid TLS server name {server_name_str}: {e}"))?;
    let cfg = build_tls_client_config(&tls)?;
    tokio::time::timeout(
        std::time::Duration::from_secs(15),
        crate::reality::connect_tls_switchable(stream, server_name, Arc::new(cfg)),
    )
    .await
    .map_err(|_| "tls client handshake timeout".to_string())?
}

pub async fn connect_outbound(
    stream_spec: &StreamSpec,
    base: BoxedStream,
    dest: &Address,
) -> Result<BoxedStream, String> {
    stream_spec.validate_supported()?;
    let mut stream = base;
    if let Some(fm) = &stream_spec.finalmask {
        stream = crate::finalmask::wrap_tcp_client(stream, fm)?;
    }
    if stream_spec.security == "tls" {
        stream = apply_tls_client(stream_spec, stream, dest).await?;
    } else if stream_spec.security == "reality" {
        let reality = stream_spec
            .reality
            .as_ref()
            .ok_or_else(|| "reality security lacks realitySettings".to_string())?;
        stream = crate::reality::connect_reality(reality, stream, dest).await?;
    }
    match stream_spec.network.as_str() {
        "websocket" => {
            let ws = stream_spec.ws.clone().unwrap_or_default();
            let host = if !ws.host.is_empty() {
                ws.host.clone()
            } else {
                match dest {
                    Address::Domain(d) => d.clone(),
                    Address::Ip(ip) => ip.to_string(),
                }
            };
            let path_owned = if ws.path.is_empty() {
                "/".to_string()
            } else if ws.path.starts_with('/') {
                ws.path.clone()
            } else {
                format!("/{}", ws.path)
            };
            let uri = format!("ws://{}{}", host, path_owned);
            let mut req = tokio_tungstenite::tungstenite::http::Request::builder()
                .method("GET")
                .uri(uri)
                .header("Host", host.clone())
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Version", "13")
                .header(
                    "Sec-WebSocket-Key",
                    tokio_tungstenite::tungstenite::handshake::client::generate_key(),
                )
                .header("User-Agent", "Mozilla/5.0");
            for (k, v) in &ws.headers {
                if !k.eq_ignore_ascii_case("host")
                    && !k.eq_ignore_ascii_case("connection")
                    && !k.eq_ignore_ascii_case("upgrade")
                    && !k.eq_ignore_ascii_case("sec-websocket-key")
                    && !k.eq_ignore_ascii_case("sec-websocket-version")
                {
                    req = req.header(k.as_str(), v.as_str());
                }
            }
            let req = req
                .body(())
                .map_err(|e| format!("failed to build websocket request: {e}"))?;
            let (ws_stream, _resp) = tokio::time::timeout(
                std::time::Duration::from_secs(15),
                tokio_tungstenite::client_async(req, stream),
            )
            .await
            .map_err(|_| "websocket handshake timeout".to_string())?
            .map_err(|e| format!("websocket connect failed: {e}"))?;
            Ok(bridge_websocket(ws_stream))
        }
        "httpupgrade" => {
            let hu = stream_spec.http_upgrade.clone().unwrap_or_default();
            let host = if !hu.host.is_empty() {
                hu.host.clone()
            } else {
                match dest {
                    Address::Domain(d) => d.clone(),
                    Address::Ip(ip) => ip.to_string(),
                }
            };
            let path = normalize_http_path(&hu.path);
            let has_header = |name: &str| {
                hu.headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case(name))
            };
            let mut req = format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n",
                path, host
            );
            if !has_header("user-agent") {
                req.push_str("User-Agent: Mozilla/5.0\r\n");
            }
            if !has_header("sec-websocket-key") {
                req.push_str(&format!(
                    "Sec-WebSocket-Key: {}\r\n",
                    tokio_tungstenite::tungstenite::handshake::client::generate_key()
                ));
            }
            if !has_header("sec-websocket-version") {
                req.push_str("Sec-WebSocket-Version: 13\r\n");
            }
            for (k, v) in &hu.headers {
                if k.eq_ignore_ascii_case("host")
                    || k.eq_ignore_ascii_case("connection")
                    || k.eq_ignore_ascii_case("upgrade")
                {
                    continue;
                }
                req.push_str(&format!("{}: {}\r\n", k, v));
            }
            req.push_str("\r\n");
            if let Err(e) = stream.write_all(req.as_bytes()).await {
                let _ = stream.shutdown().await;
                return Err(format!("httpupgrade request failed: {e}"));
            }
            let head = match tokio::time::timeout(
                std::time::Duration::from_secs(15),
                read_http_head(&mut stream, 65536),
            )
            .await
            {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => {
                    let _ = stream.shutdown().await;
                    return Err(e);
                }
                Err(_) => {
                    let _ = stream.shutdown().await;
                    return Err("httpupgrade response timeout".to_string());
                }
            };

            let head_str = String::from_utf8_lossy(&head);
            let mut lines = head_str.lines();
            let status_line = lines.next().unwrap_or("");
            let status_ok = status_line.contains(" 101 ");
            let mut resp_connection = String::new();
            let mut resp_upgrade = String::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case("connection") {
                        resp_connection = v.trim().to_ascii_lowercase();
                    } else if k.trim().eq_ignore_ascii_case("upgrade") {
                        resp_upgrade = v.trim().to_ascii_lowercase();
                    }
                }
            }
            if !status_ok
                || !http_header_has_token(&resp_connection, "upgrade")
                || !http_header_has_token(&resp_upgrade, "websocket")
            {
                let _ = stream.shutdown().await;
                return Err(format!("httpupgrade bad response: {status_line}"));
            }
            Ok(stream)
        }
        "grpc" => {
            let cfg = stream_spec.grpc.clone().unwrap_or_default();
            let is_tls = stream_spec.security == "tls" || stream_spec.security == "reality";
            connect_grpc_client(stream, &cfg, is_tls, dest).await
        }
        _ => Ok(stream),
    }
}

fn grpc_path_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn grpc_names(cfg: &GrpcSettings) -> (String, String, String) {
    let name = &cfg.service_name;
    if !name.starts_with('/') {
        return (
            grpc_path_escape(name),
            "Tun".to_string(),
            "TunMulti".to_string(),
        );
    }
    let raw_last = name.rfind('/').map(|i| i as isize).unwrap_or(-1);
    let adj_last = if raw_last < 1 { 1usize } else { raw_last as usize };
    let raw_service = if adj_last >= 1 && adj_last <= name.len() && name.is_char_boundary(adj_last) {
        &name[1..adj_last]
    } else {
        ""
    };
    let service = raw_service
        .split('/')
        .map(grpc_path_escape)
        .collect::<Vec<_>>()
        .join("/");
    let ending_index = (raw_last + 1).max(0) as usize;
    let ending = if ending_index <= name.len() { &name[ending_index..] } else { "" };
    let parts: Vec<&str> = ending.split('|').collect();
    let tun = grpc_path_escape(parts.first().copied().unwrap_or(""));
    let tun_multi = if parts.len() == 1 {
        tun.clone()
    } else {
        grpc_path_escape(parts.get(1).copied().unwrap_or(""))
    };
    (service, tun, tun_multi)
}

fn grpc_extract_hunk(msg: &[u8]) -> Result<Vec<u8>, String> {
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < msg.len() {
        let (key, ni) = read_varint_slice(msg, i)?;
        i = ni;
        let field = key >> 3;
        let wire = key & 7;
        match wire {
            2 => {
                let (len, ni) = read_varint_slice(msg, i)?;
                i = ni;
                let len = len as usize;
                if len > msg.len() - i {
                    return Err("truncated hunk field".to_string());
                }
                if field == 1 {
                    out.extend_from_slice(&msg[i..i + len]);
                }
                i += len;
            }
            0 => {
                let (_, ni) = read_varint_slice(msg, i)?;
                i = ni;
            }
            1 => i += 8,
            5 => i += 4,
            _ => return Err("unsupported protobuf wire type".to_string()),
        }
        if i > msg.len() {
            return Err("truncated protobuf message".to_string());
        }
    }
    Ok(out)
}

fn read_varint_slice(data: &[u8], mut i: usize) -> Result<(u64, usize), String> {
    let mut v = 0u64;
    let mut shift = 0u32;
    loop {
        if i >= data.len() {
            return Err("truncated varint".to_string());
        }
        let b = data[i];
        i += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Ok((v, i));
        }
        shift += 7;
        if shift > 63 {
            return Err("varint overflow".to_string());
        }
    }
}

fn push_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push(((v & 0x7f) as u8) | 0x80);
        v >>= 7;
    }
}

enum GrpcRecvState {
    Pending(std::pin::Pin<Box<h2::client::ResponseFuture>>),
    Ready(h2::RecvStream),
}

struct GrpcHunkStream {
    recv: Option<GrpcRecvState>,
    send: Option<h2::SendStream<bytes::Bytes>>,
    _multi: bool,
    frame_buf: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof_read: bool,
    send_closed: bool,
    is_server: bool,
    pending_frame: Vec<u8>,
    pending_pos: usize,
}

impl GrpcHunkStream {
    fn new(recv: h2::RecvStream, send: h2::SendStream<bytes::Bytes>, multi: bool) -> Self {
        Self {
            recv: Some(GrpcRecvState::Ready(recv)),
            send: Some(send),
            _multi: multi,
            frame_buf: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            eof_read: false,
            send_closed: false,
            is_server: true,
            pending_frame: Vec::new(),
            pending_pos: 0,
        }
    }

    fn new_client(
        fut: h2::client::ResponseFuture,
        send: h2::SendStream<bytes::Bytes>,
        multi: bool,
    ) -> Self {
        Self {
            recv: Some(GrpcRecvState::Pending(Box::pin(fut))),
            send: Some(send),
            _multi: multi,
            frame_buf: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            eof_read: false,
            send_closed: false,
            is_server: false,
            pending_frame: Vec::new(),
            pending_pos: 0,
        }
    }

    fn flush_pending(&mut self, cx: &mut std::task::Context<'_>) -> std::io::Result<bool> {
        loop {
            if self.pending_pos >= self.pending_frame.len() {
                self.pending_frame.clear();
                self.pending_pos = 0;
                return Ok(true);
            }
            let remaining = &self.pending_frame[self.pending_pos..];
            let send = self.send.as_mut().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "grpc send stream missing")
            })?;
            send.reserve_capacity(remaining.len().min(16384));
            let cap = send.capacity();
            if cap == 0 {
                return match send.poll_capacity(cx) {
                    std::task::Poll::Pending => Ok(false),
                    std::task::Poll::Ready(Some(Ok(_))) => continue,
                    std::task::Poll::Ready(None) => Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "grpc send stream closed",
                    )),
                    std::task::Poll::Ready(Some(Err(e))) => {
                        Err(std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string()))
                    }
                };
            }
            let n = cap.min(remaining.len()).min(16384);
            let chunk = bytes::Bytes::copy_from_slice(&remaining[..n]);
            send.send_data(chunk, false).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, e.to_string())
            })?;
            self.pending_pos += n;
        }
    }
}

impl AsyncRead for GrpcHunkStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = std::cmp::min(out.remaining(), this.read_buf.len() - this.read_pos);
                if n == 0 {
                    return std::task::Poll::Ready(Ok(()));
                }
                out.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos >= this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return std::task::Poll::Ready(Ok(()));
            }
            while this.frame_buf.len() >= 5 {
                let compressed = match this.frame_buf[0] {
                    0 => false,
                    1 => true,
                    other => {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("invalid grpc compression flag {other}"),
                        )))
                    }
                };
                let len = u32::from_be_bytes([
                    this.frame_buf[1],
                    this.frame_buf[2],
                    this.frame_buf[3],
                    this.frame_buf[4],
                ]) as usize;
                if len > 16 * 1024 * 1024 {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "grpc message too large",
                    )));
                }
                if this.frame_buf.len() < 5 + len {
                    break;
                }
                let raw_msg: Vec<u8> = this.frame_buf[5..5 + len].to_vec();
                this.frame_buf.drain(..5 + len);
                let msg = if compressed {
                    match crate::gzip::gunzip_limited(&raw_msg, 64 * 1024 * 1024) {
                        Ok(m) => m,
                        Err(e) => {
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("failed to decompress grpc message: {e}"),
                            )))
                        }
                    }
                } else {
                    raw_msg
                };
                match grpc_extract_hunk(&msg) {
                    Ok(data) => this.read_buf.extend_from_slice(&data),
                    Err(e) => {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            e,
                        )))
                    }
                }
            }
            if this.read_pos < this.read_buf.len() {
                continue;
            }
            if this.eof_read {
                return std::task::Poll::Ready(Ok(()));
            }
            let mut resolved: Option<GrpcRecvState> = None;
            let data_poll = match this.recv.as_mut() {
                Some(GrpcRecvState::Pending(fut)) => {
                    match fut.as_mut().poll(cx) {
                        std::task::Poll::Pending => return std::task::Poll::Pending,
                        std::task::Poll::Ready(Err(e)) => {
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::BrokenPipe,
                                format!("grpc response error: {e}"),
                            )))
                        }
                        std::task::Poll::Ready(Ok(resp)) => {
                            if resp.status() != http::StatusCode::OK {
                                return std::task::Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::Other,
                                    format!("grpc server returned status {}", resp.status()),
                                )));
                            }
                            resolved = Some(GrpcRecvState::Ready(resp.into_body()));
                            None
                        }
                    }
                }
                Some(GrpcRecvState::Ready(recv)) => Some(recv.poll_data(cx)),
                None => {
                    this.eof_read = true;
                    continue;
                }
            };
            if let Some(state) = resolved {
                this.recv = Some(state);
                continue;
            }
            match data_poll {
                Some(std::task::Poll::Pending) | None => return std::task::Poll::Pending,
                Some(std::task::Poll::Ready(Some(Ok(chunk)))) => {
                    if let Some(GrpcRecvState::Ready(recv)) = this.recv.as_mut() {
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    this.frame_buf.extend_from_slice(&chunk);
                    continue;
                }
                Some(std::task::Poll::Ready(Some(Err(e)))) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        e.to_string(),
                    )))
                }
                Some(std::task::Poll::Ready(None)) => {
                    if !this.frame_buf.is_empty() {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "grpc stream closed with incomplete message frame",
                        )));
                    }
                    this.eof_read = true;
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for GrpcHunkStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.send_closed {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "grpc send stream closed",
            )));
        }
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }
        if let Err(e) = this.flush_pending(cx) {
            return std::task::Poll::Ready(Err(e));
        }
        if !this.pending_frame.is_empty() {
            return std::task::Poll::Pending;
        }
        let take = buf.len().min(65536);
        let mut proto = Vec::with_capacity(take + 10);
        proto.push(0x0a);
        push_varint(&mut proto, take as u64);
        proto.extend_from_slice(&buf[..take]);
        this.pending_frame.clear();
        this.pending_frame.reserve(5 + proto.len());
        this.pending_frame.push(0);
        this.pending_frame
            .extend_from_slice(&(proto.len() as u32).to_be_bytes());
        this.pending_frame.extend_from_slice(&proto);
        this.pending_pos = 0;
        match this.flush_pending(cx) {
            Ok(_) => std::task::Poll::Ready(Ok(take)),
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Ok(true) => std::task::Poll::Ready(Ok(())),
            Ok(false) => std::task::Poll::Pending,
            Err(e) => std::task::Poll::Ready(Err(e)),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match this.flush_pending(cx) {
            Ok(true) => {}
            Ok(false) => return std::task::Poll::Pending,
            Err(e) => return std::task::Poll::Ready(Err(e)),
        }
        if !this.send_closed {
            this.send_closed = true;
            if let Some(send) = this.send.as_mut() {
                if this.is_server {
                    let mut trailers = http::HeaderMap::new();
                    trailers.insert(
                        http::HeaderName::from_static("grpc-status"),
                        http::HeaderValue::from_static("0"),
                    );
                    let _ = send.send_trailers(trailers);
                } else {
                    let _ = send.send_data(bytes::Bytes::new(), true);
                }
            }
        }
        std::task::Poll::Ready(Ok(()))
    }
}

pub async fn serve_grpc_inbound(
    app: Arc<crate::app::App>,
    spec: Arc<crate::inbound::InboundSpec>,
    io_stream: BoxedStream,
    peer: std::net::SocketAddr,
    local_addr: std::net::SocketAddr,
) -> Result<(), String> {
    let cfg = spec.stream.grpc.clone().unwrap_or_default();
    let (service, tun, tun_multi) = grpc_names(&cfg);
    let path_tun = format!("/{}/{}", service, tun);
    let path_multi = format!("/{}/{}", service, tun_multi);
    let mut conn = h2::server::handshake(io_stream)
        .await
        .map_err(|e| format!("h2 server handshake failed: {e}"))?;
    while let Some(req_res) = conn.accept().await {
        let (request, mut respond) = match req_res {
            Ok(v) => v,
            Err(e) => return Err(format!("h2 accept failed: {e}")),
        };
        let req_peer = {
            let trusted: &[String] = spec
                .stream
                .sockopt
                .as_ref()
                .map(|s| s.trusted_x_forwarded_for.as_slice())
                .unwrap_or(&[]);
            let headers = request.headers();
            if headers.contains_key("x-forwarded-for") {
                trusted_xff_peer(
                    |name| {
                        headers
                            .get(name)
                            .and_then(|v| v.to_str().ok())
                            .map(|s| s.to_string())
                    },
                    |name| headers.contains_key(name),
                    trusted,
                    peer,
                )
            } else {
                peer
            }
        };
        let path = request.uri().path().to_string();
        let is_multi = if path == path_tun {
            false
        } else if path == path_multi {
            true
        } else {
            let resp = http::Response::builder()
                .status(404)
                .body(())
                .map_err(|e| e.to_string())?;
            let _ = respond.send_response(resp, true);
            continue;
        };
        let recv = request.into_body();
        let resp = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .map_err(|e| e.to_string())?;
        let send = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(e) => {
                crate::log_debug!("grpc send_response failed: {}", e);
                continue;
            }
        };
        let hunk = GrpcHunkStream::new(recv, send, is_multi);
        let app2 = app.clone();
        let spec2 = spec.clone();
        tokio::spawn(async move {
            let stream: BoxedStream = Box::new(hunk);
            if let Err(e) = crate::inbound::dispatch_inbound(app2, spec2, stream, req_peer, local_addr, None, None).await {
                crate::log_debug!("grpc stream from {} ended: {}", req_peer, e);
            }
        });
    }
    Ok(())
}

async fn connect_grpc_client(
    stream: BoxedStream,
    cfg: &GrpcSettings,
    is_tls: bool,
    dest: &Address,
) -> Result<BoxedStream, String> {
    let (service, tun, tun_multi) = grpc_names(cfg);
    let method = if cfg.multi_mode { tun_multi } else { tun };
    let host = if !cfg.authority.is_empty() {
        cfg.authority.clone()
    } else {
        match dest {
            Address::Domain(d) => d.clone(),
            Address::Ip(ip) => ip.to_string(),
        }
    };
    let authority = if host.contains(':') && !host.starts_with('[') && host.matches(':').count() > 1 {
        format!("[{}]", host)
    } else {
        host
    };
    let scheme = if is_tls { "https" } else { "http" };
    let uri = format!("{}://{}/{}/{}", scheme, authority, service, method);
    let (mut send_req, connection) = tokio::time::timeout(
        std::time::Duration::from_secs(15),
        h2::client::handshake(stream),
    )
    .await
    .map_err(|_| "h2 client handshake timeout".to_string())?
    .map_err(|e| format!("h2 client handshake failed: {e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = http::Request::builder()
        .method("POST")
        .uri(&uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.60.0")
        .body(())
        .map_err(|e| format!("failed to build grpc request: {e}"))?;
    let (resp_fut, send) = send_req
        .send_request(request, false)
        .map_err(|e| format!("failed to start grpc stream: {e}"))?;
    Ok(Box::new(GrpcHunkStream::new_client(
        resp_fut,
        send,
        cfg.multi_mode,
    )))
}

enum WsCmd {
    Data(Vec<u8>),
    Close,
}

struct ChannelStream {
    tx: tokio::sync::mpsc::UnboundedSender<WsCmd>,
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    closed: bool,
}

impl AsyncRead for ChannelStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.read_pos < this.read_buf.len() {
            let n = std::cmp::min(out.remaining(), this.read_buf.len() - this.read_pos);
            out.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
            this.read_pos += n;
            if this.read_pos >= this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        if this.closed {
            return std::task::Poll::Ready(Ok(()));
        }
        match this.rx.poll_recv(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Some(data)) => {
                let n = std::cmp::min(out.remaining(), data.len());
                out.put_slice(&data[..n]);
                if n < data.len() {
                    this.read_buf = data;
                    this.read_pos = n;
                }
                std::task::Poll::Ready(Ok(()))
            }
            std::task::Poll::Ready(None) => {
                this.closed = true;
                std::task::Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for ChannelStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match this.tx.send(WsCmd::Data(buf.to_vec())) {
            Ok(()) => std::task::Poll::Ready(Ok(buf.len())),
            Err(e) => std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                e.to_string(),
            ))),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let _ = this.tx.send(WsCmd::Close);
        std::task::Poll::Ready(Ok(()))
    }
}

pub fn bridge_websocket(ws: WebSocketStream<BoxedStream>) -> BoxedStream {
    let (mut sink, mut stream) = ws.split();
    let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<WsCmd>();
    let (data_tx, data_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
    tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                WsCmd::Data(data) => {
                    if sink.send(Message::Binary(data)).await.is_err() {
                        break;
                    }
                }
                WsCmd::Close => {
                    let _ = sink.send(Message::Close(None)).await;
                    break;
                }
            }
        }
    });
    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            match item {
                Ok(Message::Binary(b)) => {
                    if b.is_empty() {
                        continue;
                    }
                    if data_tx.send(b.to_vec()).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Text(t)) => {
                    if t.is_empty() {
                        continue;
                    }
                    let bytes = t.as_bytes().to_vec();
                    if data_tx.send(bytes).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Ping(p)) => {
                    let _ = p;
                }
                Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => {}
                Ok(Message::Close(_)) | Err(_) => break,
            }
        }
    });
    Box::new(ChannelStream {
        tx: cmd_tx,
        rx: data_rx,
        read_buf: Vec::new(),
        read_pos: 0,
        closed: false,
    })
}

#[cfg(test)]
mod client_root_store_tests {
    use super::*;

    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBizCCATGgAwIBAgIUJbpULohx4l1ovztWQ2/A1cXG5hkwCgYIKoZIzj0EAwIw\nGzEZMBcGA1UEAwwQeHJzLXVuaXQtdGVzdC1jYTAeFw0yNzAxMDExMDIxMjdaFw0z\nNjEyMjkxMDIxMjdaMBsxGTAXBgNVBAMMEHhycy11bml0LXRlc3QtY2EwWTATBgcq\nhkjOPQIBBggqhkjOPQMBBwNCAAQ88osPGuZCtYxGb42WyE4OYCU8mtChSf0+PQvY\nwzg3SZYzyVVq5TzFTJAu2x+BjwJdcHXuYS0UEgjeJrvoXOyuo1MwUTAdBgNVHQ4E\nFgQUumxcBJbg20qXIOoI0purpwBinIkwHwYDVR0jBBgwFoAUumxcBJbg20qXIOoI\n0purpwBinIkwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEA3+ma\nl9DxjdnDkOWPenEArPRWy9LfM+rrFh9hD6BDkVUCID9cr2Z04YheE8/FyiLJjY+c\nhu84arfHmskDx8AjOagf\n-----END CERTIFICATE-----\n";

    #[test]
    fn custom_root_file_is_added_without_system_roots() {
        let path = std::env::temp_dir().join(format!(
            "xrs_client_ca_{}.pem",
            std::process::id()
        ));
        std::fs::write(&path, TEST_CA_PEM).unwrap();
        let tls = TlsSettings {
            disable_system_root: true,
            certificates: vec![TlsCertificate {
                cert_file: Some(path.to_string_lossy().to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        let store = build_client_root_store(&tls).unwrap();
        assert_eq!(store.len(), 1);
        assert!(build_tls_client_config(&tls).is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn custom_root_inline_string_appends_to_system_roots() {
        let two_certs = format!("{TEST_CA_PEM}{TEST_CA_PEM}");
        let tls = TlsSettings {
            disable_system_root: false,
            certificates: vec![TlsCertificate {
                cert_str: Some(two_certs),
                ..Default::default()
            }],
            ..Default::default()
        };
        let store = build_client_root_store(&tls).unwrap();
        assert_eq!(store.len(), webpki_roots::TLS_SERVER_ROOTS.len() + 2);
    }

    #[test]
    fn invalid_custom_root_is_rejected() {
        let tls = TlsSettings {
            disable_system_root: true,
            certificates: vec![TlsCertificate {
                cert_str: Some("not a pem certificate".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(build_client_root_store(&tls).is_err());
        assert!(build_tls_client_config(&tls).is_err());
    }

    #[test]
    fn disable_system_root_without_custom_roots_yields_empty_store() {
        let tls = TlsSettings {
            disable_system_root: true,
            ..Default::default()
        };
        assert!(build_client_root_store(&tls).unwrap().is_empty());
    }
}

#[cfg(test)]
mod browser_client_hello_tests {
    use super::*;
    use rustls::pki_types::ServerName;

    fn is_grease(v: u16) -> bool {
        (v >> 8) == (v & 0xff) && (v & 0x0f) == 0x0a
    }

    fn capture_hello(tls: &TlsSettings, server: &str) -> Vec<u8> {
        let cfg = build_tls_client_config(tls).expect("build tls config");
        let conn = rustls::ClientConnection::new(
            Arc::new(cfg),
            ServerName::try_from(server.to_string()).unwrap(),
        )
        .expect("client connection");
        let mut conn = conn;
        let mut out = Vec::new();
        conn.write_tls(&mut out).expect("write client hello");
        out
    }

    struct ParsedHello {
        legacy_version: u16,
        cipher_suites: Vec<u16>,
        extensions: Vec<(u16, Vec<u8>)>,
    }

    fn parse_hello(record: &[u8]) -> ParsedHello {
        assert!(record.len() > 5, "short client hello");
        assert_eq!(record[0], 0x16, "not a handshake record");
        assert_eq!(&record[1..3], &[0x03, 0x01], "record legacy version");
        let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
        assert_eq!(record.len(), 5 + rec_len, "record length mismatch");
        let hs = &record[5..];
        assert_eq!(hs[0], 0x01, "not a ClientHello");
        let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
        let ch = &hs[4..4 + hs_len];
        let mut off = 0usize;
        let legacy_version = u16::from_be_bytes([ch[off], ch[off + 1]]);
        off += 2;
        off += 32;
        let sid_len = ch[off] as usize;
        off += 1 + sid_len;
        let cs_len = u16::from_be_bytes([ch[off], ch[off + 1]]) as usize;
        off += 2;
        let mut cipher_suites = Vec::new();
        for i in (0..cs_len).step_by(2) {
            cipher_suites.push(u16::from_be_bytes([ch[off + i], ch[off + i + 1]]));
        }
        off += cs_len;
        let comp_len = ch[off] as usize;
        assert_eq!(&ch[off..off + 1 + comp_len], &[0x01, 0x00]);
        off += 1 + comp_len;
        let ext_len = u16::from_be_bytes([ch[off], ch[off + 1]]) as usize;
        off += 2;
        let end = off + ext_len;
        assert_eq!(end, ch.len(), "extension block length");
        let mut extensions = Vec::new();
        while off < end {
            let typ = u16::from_be_bytes([ch[off], ch[off + 1]]);
            let len = u16::from_be_bytes([ch[off + 2], ch[off + 3]]) as usize;
            off += 4;
            extensions.push((typ, ch[off..off + len].to_vec()));
            off += len;
        }
        ParsedHello {
            legacy_version,
            cipher_suites,
            extensions,
        }
    }

    fn ext<'a>(h: &'a ParsedHello, typ: u16) -> &'a [u8] {
        &h.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .unwrap_or_else(|| panic!("missing extension {typ:#06x}"))
            .1
    }

    #[test]
    fn chrome_133_client_hello_matches_utls_template() {
        let tls = TlsSettings {
            fingerprint: "hellochrome_133".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let rec = capture_hello(&tls, "example.com");
        let h = parse_hello(&rec);
        assert_eq!(h.legacy_version, 0x0303);

        let expected_ciphers: &[u16] = &[
            0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        assert_eq!(h.cipher_suites.len(), 16);
        assert!(is_grease(h.cipher_suites[0]));
        assert_eq!(&h.cipher_suites[1..], expected_ciphers);

        assert_eq!(h.extensions.len(), 18);
        let (first_type, first_body) = &h.extensions[0];
        let (last_type, last_body) = &h.extensions[17];
        assert!(is_grease(*first_type));
        assert!(first_body.is_empty(), "first GREASE body must be empty");
        assert!(is_grease(*last_type));
        assert_ne!(first_type, last_type);
        assert_eq!(last_body, &[0], "last GREASE body must be [0]");

        let middle_types: Vec<u16> = h.extensions[1..17].iter().map(|(t, _)| *t).collect();
        let mut sorted = middle_types.clone();
        sorted.sort_unstable();
        let mut expected = vec![
            0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x0023,
            0x002b, 0x002d, 0x0033, 0xff01, 0xfe0d, 0x44cd,
        ];
        expected.sort_unstable();
        assert_eq!(sorted, expected);

        assert_eq!(
            ext(&h, 0x0000),
            &[
                0x00, 0x0e, 0x00, 0x00, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c',
                b'o', b'm'
            ]
        );
        assert_eq!(ext(&h, 0x0017), &[] as &[u8]);
        assert_eq!(ext(&h, 0xff01), &[0]);
        assert_eq!(
            ext(&h, 0x000d),
            &[
                0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01,
                0x08, 0x06, 0x06, 0x01
            ]
        );
        assert_eq!(ext(&h, 0x000b), &[1, 0]);
        assert_eq!(ext(&h, 0x0023), &[] as &[u8]);
        assert_eq!(ext(&h, 0x0012), &[] as &[u8]);
        assert_eq!(
            ext(&h, 0x0010),
            &[
                0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.',
                b'1'
            ]
        );
        assert_eq!(ext(&h, 0x0005), &[1, 0, 0, 0, 0]);
        assert_eq!(ext(&h, 0x002d), &[1, 1]);
        assert_eq!(ext(&h, 0x001b), &[2, 0, 2]);
        assert_eq!(ext(&h, 0x44cd), &[0, 3, 2, b'h', b'2']);

        let curves = ext(&h, 0x000a);
        assert_eq!(curves.len(), 12);
        assert_eq!(&curves[0..2], &[0, 10]);
        let curve_grease = u16::from_be_bytes([curves[2], curves[3]]);
        assert!(is_grease(curve_grease));
        assert_eq!(
            &curves[4..],
            &[0x11, 0xec, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]
        );

        let versions = ext(&h, 0x002b);
        assert_eq!(versions[0], 6);
        let version_grease = u16::from_be_bytes([versions[1], versions[2]]);
        assert!(is_grease(version_grease));
        assert_eq!(&versions[3..], &[0x03, 0x04, 0x03, 0x03]);

        let ks = ext(&h, 0x0033);
        let ks_list_len = u16::from_be_bytes([ks[0], ks[1]]) as usize;
        assert_eq!(ks_list_len + 2, ks.len());
        let mut off = 2;
        let mut entries = Vec::new();
        while off < ks.len() {
            let group = u16::from_be_bytes([ks[off], ks[off + 1]]);
            let len = u16::from_be_bytes([ks[off + 2], ks[off + 3]]) as usize;
            entries.push((group, &ks[off + 4..off + 4 + len]));
            off += 4 + len;
        }
        assert_eq!(entries.len(), 3);
        assert!(is_grease(entries[0].0));
        assert_eq!(entries[0].0, curve_grease);
        assert_eq!(entries[0].1, &[0]);
        assert_eq!(entries[1].0, 0x11ec);
        assert_eq!(entries[1].1.len(), 1184 + 32);
        assert_eq!(entries[2].0, 0x001d);
        assert_eq!(entries[2].1.len(), 32);

        let ech = ext(&h, 0xfe0d);
        assert_eq!(ech[0], 0);
        assert_eq!(&ech[1..5], &[0, 1, 0, 1]);
        assert_eq!(u16::from_be_bytes([ech[6], ech[7]]), 32);
        let payload_len = u16::from_be_bytes([ech[8 + 32], ech[8 + 33]]) as usize;
        assert!([144, 176, 208, 240].contains(&payload_len));
        assert_eq!(ech.len(), 42 + payload_len);
    }

    #[test]
    fn chrome_extension_order_and_grease_randomize_per_connection() {
        let tls = TlsSettings {
            fingerprint: "hellochrome_auto".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let mut orders = std::collections::HashSet::new();
        for _ in 0..4 {
            let rec = capture_hello(&tls, "example.com");
            let h = parse_hello(&rec);
            let order: Vec<u16> = h.extensions[1..h.extensions.len() - 1]
                .iter()
                .map(|(t, _)| *t)
                .collect();
            orders.insert(order);
        }
        assert!(orders.len() > 1, "middle extension order must be shuffled");
    }

    #[test]
    fn chrome_155_client_hello_matches_utls_template() {
        let tls = TlsSettings {
            fingerprint: "chrome".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let h = parse_hello(&capture_hello(&tls, "example.com"));
        assert_eq!(h.extensions.len(), 19);
        let middle: Vec<u16> = h.extensions[1..18].iter().map(|(t, _)| *t).collect();
        assert!(middle.contains(&0xca34), "missing trust_anchors extension");
        assert!(middle.contains(&0x44cd), "missing ALPS extension");

        let sigalgs = ext(&h, 0x000d);
        assert_eq!(sigalgs.len(), 26);
        assert_eq!(&sigalgs[0..2], &[0, 24]);
        let sig_grease = u16::from_be_bytes([sigalgs[2], sigalgs[3]]);
        assert!(is_grease(sig_grease));
        assert_eq!(
            &sigalgs[4..],
            &[
                0x09, 0x04, 0x09, 0x05, 0x09, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03,
                0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01
            ]
        );

        let trust = ext(&h, 0xca34);
        let list_len = u16::from_be_bytes([trust[0], trust[1]]) as usize;
        assert_eq!(list_len + 2, trust.len());
        let mut off = 2usize;
        let mut count = 0usize;
        while off < trust.len() {
            let len = trust[off] as usize;
            assert!(len > 0);
            off += 1 + len;
            count += 1;
        }
        assert_eq!(off, trust.len());
        assert_eq!(count, 28);
    }

    #[test]
    fn chrome_h1_only_alpn_omits_alps() {
        let tls = TlsSettings {
            fingerprint: "chrome".to_string(),
            allow_insecure: true,
            alpn: vec!["http/1.1".to_string()],
            ..Default::default()
        };
        let h = parse_hello(&capture_hello(&tls, "example.com"));
        assert_eq!(ext(&h, 0x0010), &[0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']);
        assert!(!h.extensions.iter().any(|(t, _)| *t == 0x44cd));
        assert!(h.extensions.iter().any(|(t, _)| *t == 0xca34));
    }


    fn key_share_entries(body: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let list_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        assert_eq!(list_len + 2, body.len());
        let mut off = 2;
        let mut entries = Vec::new();
        while off < body.len() {
            let group = u16::from_be_bytes([body[off], body[off + 1]]);
            let len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
            entries.push((group, body[off + 4..off + 4 + len].to_vec()));
            off += 4 + len;
        }
        assert_eq!(off, body.len());
        entries
    }

    fn alpn_values(body: &[u8]) -> Vec<Vec<u8>> {
        let total = u16::from_be_bytes([body[0], body[1]]) as usize;
        assert_eq!(total + 2, body.len());
        let mut off = 2;
        let mut out = Vec::new();
        while off < body.len() {
            let len = body[off] as usize;
            off += 1;
            out.push(body[off..off + len].to_vec());
            off += len;
        }
        assert_eq!(off, body.len());
        out
    }

    fn sigalg_list(body: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([body[0], body[1]]) as usize;
        assert_eq!(len + 2, body.len());
        body[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }

    fn curve_list(body: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([body[0], body[1]]) as usize;
        assert_eq!(len + 2, body.len());
        body[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }

    fn assert_common_sni_no_tls13(h: &ParsedHello) {
        assert_eq!(
            ext(h, 0x0000),
            &[
                0x00, 0x0e, 0x00, 0x00, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.',
                b'c', b'o', b'm'
            ]
        );
        assert_eq!(ext(h, 0x0017), &[] as &[u8]);
        assert_eq!(ext(h, 0xff01), &[0]);
        assert_eq!(ext(h, 0x000b), &[1, 0]);
        assert_eq!(ext(h, 0x0012), &[] as &[u8]);
        assert_eq!(ext(h, 0x0005), &[1, 0, 0, 0, 0]);
    }

    fn assert_common_sni_alpn(h: &ParsedHello) {
        assert_common_sni_no_tls13(h);
        assert_eq!(ext(h, 0x002d), &[1, 1]);
    }

    fn assert_h2_alpn(h: &ParsedHello) {
        assert_eq!(
            alpn_values(ext(h, 0x0010)),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn safari_26_3_client_hello_matches_utls_template() {
        let tls = TlsSettings {
            fingerprint: "safari".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let rec = capture_hello(&tls, "example.com");
        let h = parse_hello(&rec);
        assert_eq!(h.legacy_version, 0x0303);

        let expected_ciphers: &[u16] = &[
            0x1302, 0x1303, 0x1301, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
            0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ];
        assert_eq!(h.cipher_suites.len(), 21);
        assert!(is_grease(h.cipher_suites[0]));
        assert_eq!(&h.cipher_suites[1..], expected_ciphers);

        let types: Vec<u16> = h.extensions.iter().map(|(t, _)| *t).collect();
        assert_eq!(types.len(), 15);
        assert!(is_grease(types[0]));
        assert!(is_grease(types[14]));
        assert_ne!(types[0], types[14]);
        assert_eq!(
            &types[1..14],
            &[
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
                0x002d, 0x002b, 0x001b
            ]
        );
        assert!(h.extensions[0].1.is_empty());
        assert_eq!(h.extensions[14].1, vec![0]);
        assert!(!types.contains(&0x0015), "Safari 26.3 does not pad");

        assert_common_sni_alpn(&h);
        assert_h2_alpn(&h);
        assert_eq!(ext(&h, 0x001b), &[2, 0, 1]);

        let curves = curve_list(ext(&h, 0x000a));
        assert_eq!(curves.len(), 6);
        assert!(is_grease(curves[0]));
        assert_eq!(&curves[1..], &[0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]);

        assert_eq!(
            sigalg_list(ext(&h, 0x000d)),
            vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201
            ]
        );

        let entries = key_share_entries(ext(&h, 0x0033));
        assert_eq!(entries.len(), 3);
        assert!(is_grease(entries[0].0));
        assert_eq!(entries[0].1, vec![0]);
        assert_eq!(entries[1].0, 0x11ec);
        assert_eq!(entries[1].1.len(), 1184 + 32);
        assert_eq!(entries[2].0, 0x001d);
        assert_eq!(entries[2].1.len(), 32);

        let versions = ext(&h, 0x002b);
        assert_eq!(versions.len(), 7);
        assert_eq!(versions[0], 6);
        assert!(is_grease(u16::from_be_bytes([versions[1], versions[2]])));
        assert_eq!(&versions[3..], &[0x03, 0x04, 0x03, 0x03]);
    }

    #[test]
    fn safari_16_client_hello_matches_utls_template() {
        let tls = TlsSettings {
            fingerprint: "hellosafari_16_0".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let rec = capture_hello(&tls, "example.com");
        assert_eq!(rec.len(), 517, "Boring padding should bring CH to 512 bytes");
        let h = parse_hello(&rec);
        assert_eq!(h.legacy_version, 0x0303);

        let expected_ciphers: &[u16] = &[
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
            0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ];
        assert_eq!(h.cipher_suites.len(), 21);
        assert!(is_grease(h.cipher_suites[0]));
        assert_eq!(&h.cipher_suites[1..], expected_ciphers);

        let types: Vec<u16> = h.extensions.iter().map(|(t, _)| *t).collect();
        assert_eq!(types.len(), 16);
        assert!(is_grease(types[0]));
        assert!(is_grease(types[14]));
        assert_ne!(types[0], types[14]);
        assert_eq!(
            &types[1..14],
            &[
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
                0x002d, 0x002b, 0x001b
            ]
        );
        assert_eq!(types[15], 0x0015);
        assert!(h.extensions[0].1.is_empty());
        assert_eq!(h.extensions[14].1, vec![0]);
        let pad = ext(&h, 0x0015);
        assert!(!pad.is_empty());
        assert!(pad.iter().all(|b| *b == 0));

        assert_common_sni_alpn(&h);
        assert_h2_alpn(&h);

        let curves = curve_list(ext(&h, 0x000a));
        assert_eq!(curves.len(), 5);
        assert!(is_grease(curves[0]));
        assert_eq!(&curves[1..], &[0x001d, 0x0017, 0x0018, 0x0019]);

        assert_eq!(
            sigalg_list(ext(&h, 0x000d)),
            vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601,
                0x0201
            ]
        );

        let entries = key_share_entries(ext(&h, 0x0033));
        assert_eq!(entries.len(), 2);
        assert!(is_grease(entries[0].0));
        assert_eq!(entries[0].1, vec![0]);
        assert_eq!(entries[1].0, 0x001d);
        assert_eq!(entries[1].1.len(), 32);

        let versions = ext(&h, 0x002b);
        assert_eq!(versions.len(), 11);
        assert_eq!(versions[0], 10);
        assert!(is_grease(u16::from_be_bytes([versions[1], versions[2]])));
        assert_eq!(
            &versions[3..],
            &[0x03, 0x04, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01]
        );
        assert_eq!(ext(&h, 0x001b), &[2, 0, 1]);
    }

    #[test]
    fn ios_14_client_hello_matches_utls_template() {
        let tls = TlsSettings {
            fingerprint: "ios".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let rec = capture_hello(&tls, "example.com");
        assert_eq!(rec.len(), 517, "Boring padding should bring CH to 512 bytes");
        let h = parse_hello(&rec);

        let expected_ciphers: &[u16] = &[
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
            0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d,
            0x003c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ];
        assert_eq!(h.cipher_suites.len(), 27);
        assert!(is_grease(h.cipher_suites[0]));
        assert_eq!(&h.cipher_suites[1..], expected_ciphers);

        let types: Vec<u16> = h.extensions.iter().map(|(t, _)| *t).collect();
        assert_eq!(types.len(), 15);
        assert!(is_grease(types[0]));
        assert!(is_grease(types[13]));
        assert_ne!(types[0], types[13]);
        assert_eq!(
            &types[1..13],
            &[
                0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x0010, 0x0005, 0x000d, 0x0012, 0x0033,
                0x002d, 0x002b
            ]
        );
        assert_eq!(h.extensions[13].1, vec![0]);
        assert_eq!(types[14], 0x0015);
        assert!(!types.contains(&0x001b), "iOS 14 does not offer cert compression");

        assert_common_sni_alpn(&h);
        assert_h2_alpn(&h);

        let curves = curve_list(ext(&h, 0x000a));
        assert_eq!(curves.len(), 5);
        assert!(is_grease(curves[0]));
        assert_eq!(&curves[1..], &[0x001d, 0x0017, 0x0018, 0x0019]);
        assert_eq!(
            sigalg_list(ext(&h, 0x000d)),
            vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601,
                0x0201
            ]
        );
        let entries = key_share_entries(ext(&h, 0x0033));
        assert_eq!(entries.len(), 2);
        assert!(is_grease(entries[0].0));
        assert_eq!(entries[0].1, vec![0]);
        assert_eq!(entries[1].0, 0x001d);
        assert_eq!(entries[1].1.len(), 32);

        let versions = ext(&h, 0x002b);
        assert_eq!(versions.len(), 11);
        assert!(is_grease(u16::from_be_bytes([versions[1], versions[2]])));
        assert_eq!(
            &versions[3..],
            &[0x03, 0x04, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01]
        );
        let pad = ext(&h, 0x0015);
        assert!(!pad.is_empty());
        assert!(pad.iter().all(|b| *b == 0));
    }

    #[test]
    fn ios_13_client_hello_matches_utls_template() {
        let tls = TlsSettings {
            fingerprint: "helloios_13".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let rec = capture_hello(&tls, "example.com");
        assert_eq!(rec.len(), 517, "Boring padding should bring CH to 512 bytes");
        let h = parse_hello(&rec);

        let expected_ciphers: &[u16] = &[
            0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9,
            0xc030, 0xc02f, 0xc028, 0xc027, 0xc014, 0xc013, 0xcca8, 0x009d, 0x009c, 0x003d,
            0x003c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
        ];
        assert_eq!(h.cipher_suites.len(), 26);
        assert_eq!(&h.cipher_suites[..], expected_ciphers);

        let types: Vec<u16> = h.extensions.iter().map(|(t, _)| *t).collect();
        assert_eq!(
            types,
            vec![
                0xff01, 0x0000, 0x0017, 0x000d, 0x0005, 0x0012, 0x0010, 0x000b, 0x0033, 0x002d,
                0x002b, 0x000a, 0x0015
            ]
        );
        assert_common_sni_alpn(&h);
        assert_h2_alpn(&h);

        assert_eq!(
            sigalg_list(ext(&h, 0x000d)),
            vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601,
                0x0201
            ]
        );
        let curves = curve_list(ext(&h, 0x000a));
        assert_eq!(curves, vec![0x001d, 0x0017, 0x0018, 0x0019]);

        let entries = key_share_entries(ext(&h, 0x0033));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].0, 0x001d);
        assert_eq!(entries[0].1.len(), 32);

        let versions = ext(&h, 0x002b);
        assert_eq!(versions.len(), 9);
        assert_eq!(versions[0], 8);
        assert_eq!(&versions[1..], &[0x03, 0x04, 0x03, 0x03, 0x03, 0x02, 0x03, 0x01]);
        let pad = ext(&h, 0x0015);
        assert!(!pad.is_empty());
        assert!(pad.iter().all(|b| *b == 0));
    }

    #[test]
    fn ios_12_1_and_11_1_match_utls_templates() {
        for (fingerprint, with_3des, sigalgs) in [
            (
                "helloios_12_1",
                true,
                vec![
                    0x0403u16, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806,
                    0x0601, 0x0201,
                ],
            ),
            (
                "helloios_11_1",
                false,
                vec![0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201],
            ),
        ] {
            let tls = TlsSettings {
                fingerprint: fingerprint.to_string(),
                allow_insecure: true,
                ..Default::default()
            };
            let h = parse_hello(&capture_hello(&tls, "example.com"));
            let mut expected_ciphers = vec![
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9, 0xc030, 0xc02f, 0xc028,
                0xc027, 0xc014, 0xc013, 0xcca8, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
            ];
            if with_3des {
                expected_ciphers.extend_from_slice(&[0xc008, 0xc012, 0x000a]);
            }
            assert_eq!(&h.cipher_suites, &expected_ciphers, "{fingerprint} ciphers");

            let types: Vec<u16> = h.extensions.iter().map(|(t, _)| *t).collect();
            assert_eq!(
                types,
                vec![
                    0xff01, 0x0000, 0x0017, 0x000d, 0x0005, 0x3374, 0x0012, 0x0010, 0x000b,
                    0x000a
                ],
                "{fingerprint} extension order"
            );
            assert_common_sni_no_tls13(&h);
            assert_eq!(ext(&h, 0x3374), &[] as &[u8], "NPN empty body");
            assert_eq!(
                alpn_values(ext(&h, 0x0010)),
                vec![
                    b"h2".to_vec(),
                    b"h2-16".to_vec(),
                    b"h2-15".to_vec(),
                    b"h2-14".to_vec(),
                    b"spdy/3.1".to_vec(),
                    b"spdy/3".to_vec(),
                    b"http/1.1".to_vec(),
                ],
                "{fingerprint} ALPN"
            );
            assert_eq!(sigalg_list(ext(&h, 0x000d)), sigalgs, "{fingerprint} sigalgs");
            assert_eq!(
                curve_list(ext(&h, 0x000a)),
                vec![0x001d, 0x0017, 0x0018, 0x0019],
                "{fingerprint} curves"
            );
            assert!(!types.contains(&0x0033), "{fingerprint} has no key share");
            assert!(!types.contains(&0x002b), "{fingerprint} has no supported_versions");
            assert!(!types.contains(&0x0015), "{fingerprint} does not pad");
        }
    }

    #[test]
    fn browser_profiles_register_expected_cert_decompressors() {
        let has = |fp: &str, algo: rustls::CertificateCompressionAlgorithm| {
            let tls = TlsSettings {
                fingerprint: fp.to_string(),
                allow_insecure: true,
                ..Default::default()
            };
            let cfg = build_tls_client_config(&tls).expect("tls config");
            cfg.cert_decompressors
                .iter()
                .any(|d| d.algorithm() == algo)
        };
        assert!(has("chrome", rustls::CertificateCompressionAlgorithm::Brotli));
        assert!(has("safari", rustls::CertificateCompressionAlgorithm::Zlib));
        assert!(has("hellosafari_16_0", rustls::CertificateCompressionAlgorithm::Zlib));
        assert!(!has("ios", rustls::CertificateCompressionAlgorithm::Zlib));
        assert!(!has("helloios_12_1", rustls::CertificateCompressionAlgorithm::Zlib));
    }

    #[test]
    fn zlib_cert_decompressor_decodes_certificate() {
        let data = b"hello xray zlib cert compression".repeat(10);
        let compressed: &[u8] = &[
            0x78, 0x9c, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xa8, 0x28, 0x4a, 0xac, 0x54, 0xa8,
            0xca, 0xc9, 0x4c, 0x52, 0x48, 0x4e, 0x2d, 0x2a, 0x51, 0x48, 0xce, 0xcf, 0x2d, 0x28,
            0x4a, 0x2d, 0x2e, 0xce, 0xcc, 0xcf, 0xcb, 0x18, 0x95, 0xc7, 0x2b, 0x0f, 0x00, 0xaa,
            0xb7, 0x7c, 0x1b,
        ];
        #[cfg(unix)]
        {
            let mut out = vec![0u8; data.len()];
            <ZlibCertDecompressor as rustls::compress::CertDecompressor>::decompress(
                &ZLIB_CERT_DECOMPRESSOR,
                compressed,
                &mut out,
            )
            .expect("zlib decompress");
            assert_eq!(out, data);
        }
        let _ = (compressed, data);
    }

    #[test]
    fn httpupgrade_helpers_normalize_path_and_accept_key() {
        assert_eq!(normalize_http_path(""), "/");
        assert_eq!(normalize_http_path("up"), "/up");
        assert_eq!(normalize_http_path("/up"), "/up");
        assert_eq!(
            httpupgrade_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn chrome_131_uses_old_alps_codepoint() {
        let tls = TlsSettings {
            fingerprint: "hellochrome_131".to_string(),
            allow_insecure: true,
            ..Default::default()
        };
        let rec = capture_hello(&tls, "example.com");
        let h = parse_hello(&rec);
        assert_eq!(ext(&h, 0x4469), &[0, 3, 2, b'h', b'2']);
        assert!(!h.extensions.iter().any(|(t, _)| *t == 0x44cd));
    }


}
