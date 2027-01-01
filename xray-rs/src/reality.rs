use crate::net::Address;
use crate::proxy::BoxedStream;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use sha2::{Sha256, Sha512};
use std::collections::{HashMap, HashSet};
use std::io;
use std::io::{BufRead as _, Read as _, Write as _};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const REALITY_VERSION: [u8; 3] = [26, 6, 27];
const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;

const CERT_PREFIX: &[u8] = &[
    0x30, 0x81, 0xaf, 0x30, 0x63, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x00, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x00, 0x30, 0x22, 0x18, 0x0f, 0x30, 0x30, 0x30, 0x31,
    0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x30, 0x30,
    0x30, 0x31, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x00,
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const CERT_MIDDLE: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00];

const MLDSA_CERT_PREFIX_BEFORE_PUB: &[u8] = &[
    0x30, 0x82, 0x0d, 0xb1, 0x30, 0x82, 0x0d, 0x63, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01,
    0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x00, 0x30, 0x22, 0x18, 0x0f, 0x30,
    0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18,
    0x0f, 0x30, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
    0x5a, 0x30, 0x00, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const MLDSA_CERT_EXT_HEADER: &[u8] = &[
    0xa3, 0x82, 0x0c, 0xfc, 0x30, 0x82, 0x0c, 0xf8, 0x30, 0x82, 0x0c, 0xf4, 0x06, 0x01, 0x00,
    0x04, 0x82, 0x0c, 0xed,
];
const MLDSA_CERT_EXT_OFFSET: usize = 126;
const MLDSA_SIG_LEN: usize = 3309;
const CERT_SIG_ALG_HEADER: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00];

#[derive(Clone, Debug, Default)]
pub struct LimitFallback {
    pub after_bytes: u64,
    pub bytes_per_sec: u64,
    pub burst_bytes_per_sec: u64,
}

#[derive(Clone, Debug, Default)]
pub struct RealitySettings {
    pub show: bool,
    pub target: Option<String>,
    pub dest: Option<String>,
    pub kind: String,
    pub xver: u8,
    pub server_names: Vec<String>,
    pub private_key: Option<[u8; 32]>,
    pub min_client_ver: Option<[u8; 3]>,
    pub max_client_ver: Option<[u8; 3]>,
    pub max_time_diff_ms: u64,
    pub short_ids: Vec<[u8; 8]>,
    pub mldsa65_seed: Option<[u8; 32]>,
    pub limit_fallback_upload: LimitFallback,
    pub limit_fallback_download: LimitFallback,
    pub fingerprint: String,
    pub server_name: String,
    pub public_key: Option<[u8; 32]>,
    pub short_id: [u8; 8],
    pub mldsa65_verify: Option<Vec<u8>>,
    pub spider_x: String,
    pub spider_y: [i64; 10],
}

fn json_str<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(|v| v.as_str())
}

fn b64_decode(value: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(value).ok()
}

fn decode_key32(value: &str) -> Option<[u8; 32]> {
    let bytes = b64_decode(value)?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn decode_short_id(value: &str) -> Result<[u8; 8], String> {
    if value.len() > 16 {
        return Err("too long".to_string());
    }
    let bytes = crate::util::hex_decode(value).map_err(|_| "invalid hex".to_string())?;
    let mut out = [0u8; 8];
    out[..bytes.len()].copy_from_slice(&bytes);
    Ok(out)
}

fn parse_version(value: &str, name: &str) -> Result<[u8; 3], String> {
    let mut out = [0u8; 3];
    for (i, part) in value.split('.').enumerate() {
        if i == 3 {
            return Err(format!("invalid \"{name}\": {value}"));
        }
        let n: u64 = part
            .parse()
            .map_err(|_| format!("\"{name}[{i}]\" should be less than 256"))?;
        if n > 255 {
            return Err(format!("\"{name}[{i}]\" should be less than 256"));
        }
        out[i] = n as u8;
    }
    Ok(out)
}

fn parse_limit(v: Option<&serde_json::Value>) -> LimitFallback {
    let mut out = LimitFallback::default();
    if let Some(obj) = v.and_then(|v| v.as_object()) {
        if let Some(n) = obj.get("afterBytes").and_then(|v| v.as_u64()) {
            out.after_bytes = n;
        }
        if let Some(n) = obj.get("bytesPerSec").and_then(|v| v.as_u64()) {
            out.bytes_per_sec = n;
        }
        if let Some(n) = obj.get("burstBytesPerSec").and_then(|v| v.as_u64()) {
            out.burst_bytes_per_sec = n;
        }
    }
    out
}

fn parse_spider_y(spider_x: &str) -> [i64; 10] {
    let mut out = [0i64; 10];
    let Some((_, query)) = spider_x.split_once('?') else {
        return out;
    };
    let mut params: Vec<(&str, &str)> = Vec::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            params.push((k, v));
        }
    }
    let parse = |name: &str, idx: usize, out: &mut [i64; 10]| {
        if let Some((_, v)) = params.iter().find(|(k, _)| *k == name) {
            if !v.is_empty() {
                if let Some((a, b)) = v.split_once('-') {
                    out[idx] = a.parse().unwrap_or(0);
                    out[idx + 1] = b.parse().unwrap_or(0);
                } else {
                    let n = v.parse().unwrap_or(0);
                    out[idx] = n;
                    out[idx + 1] = n;
                }
            }
        }
    };
    parse("p", 0, &mut out);
    parse("c", 2, &mut out);
    parse("t", 4, &mut out);
    parse("i", 6, &mut out);
    parse("r", 8, &mut out);
    out
}

impl RealitySettings {
    pub fn from_json(value: Option<&serde_json::Value>) -> Result<Self, String> {
        let empty = serde_json::Map::new();
        let obj = value.and_then(|v| v.as_object()).unwrap_or(&empty);
        let mut settings = RealitySettings::default();

        settings.show = obj.get("show").and_then(|v| v.as_bool()).unwrap_or(false);
        let type_field = json_str(obj, "type").unwrap_or("").to_string();
        let dest_value = obj
            .get("target")
            .filter(|v| !v.is_null())
            .or_else(|| obj.get("dest").filter(|v| !v.is_null()));
        let has_dest = dest_value.is_some();
        if let Some(v) = dest_value {
            settings.target = Some(json_str(obj, "target").unwrap_or("").to_string());
            let mut s = match v {
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::String(s) => s.clone(),
                _ => String::new(),
            };
            let mut kind = type_field;
            if kind.is_empty() && !s.is_empty() {
                let first = s.as_bytes()[0];
                if first == b'@' || first == b'/' {
                    kind = "unix".to_string();
                } else {
                    if s.parse::<u16>().is_ok() {
                        s = format!("localhost:{s}");
                    }
                    if let Some((host, port)) = s.rsplit_once(':') {
                        if !host.is_empty() && port.parse::<u16>().is_ok() {
                            kind = "tcp".to_string();
                        }
                    }
                }
            }
            if kind.is_empty() {
                return Err("please fill in a valid value for \"target\"".to_string());
            }
            let xver = obj.get("xver").and_then(|v| v.as_u64()).unwrap_or(0);
            if xver > 2 {
                return Err(
                    "invalid PROXY protocol version, \"xver\" only accepts 0, 1, 2".to_string(),
                );
            }
            let names: Vec<String> = obj
                .get("serverNames")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            if names.is_empty() {
                return Err("empty \"serverNames\"".to_string());
            }
            let private_key_str = json_str(obj, "privateKey").unwrap_or("");
            if private_key_str.is_empty() {
                return Err("empty \"privateKey\"".to_string());
            }
            let private_key = decode_key32(private_key_str)
                .ok_or_else(|| format!("invalid \"privateKey\": {private_key_str}"))?;
            let min_client_ver = match json_str(obj, "minClientVer") {
                Some(s) if !s.is_empty() => Some(parse_version(s, "minClientVer")?),
                _ => None,
            };
            let max_client_ver = match json_str(obj, "maxClientVer") {
                Some(s) if !s.is_empty() => Some(parse_version(s, "maxClientVer")?),
                _ => None,
            };
            let short_ids_raw = obj
                .get("shortIds")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if short_ids_raw.is_empty() {
                return Err("empty \"shortIds\"".to_string());
            }
            let mut short_ids = Vec::with_capacity(short_ids_raw.len());
            for (i, v) in short_ids_raw.iter().enumerate() {
                let s = v.as_str().unwrap_or("");
                let sid = decode_short_id(s).map_err(|e| {
                    if e == "too long" {
                        format!("too long \"shortIds[{i}]\": {s}")
                    } else {
                        format!("invalid \"shortIds[{i}]\": {s}")
                    }
                })?;
                short_ids.push(sid);
            }
            let mut mldsa65_seed = None;
            if let Some(seed_str) = json_str(obj, "mldsa65Seed") {
                if !seed_str.is_empty() {
                    if seed_str == private_key_str {
                        return Err(format!(
                            "\"mldsa65Seed\" and \"privateKey\" can not be the same value: {seed_str}"
                        ));
                    }
                    let seed = decode_key32(seed_str)
                        .ok_or_else(|| format!("invalid \"mldsa65Seed\": {seed_str}"))?;
                    mldsa65_seed = Some(seed);
                }
            }
            settings.dest = Some(s);
            settings.kind = kind;
            settings.xver = xver as u8;
            settings.server_names = names;
            settings.private_key = Some(private_key);
            settings.min_client_ver = min_client_ver;
            settings.max_client_ver = max_client_ver;
            settings.max_time_diff_ms = obj.get("maxTimeDiff").and_then(|v| v.as_u64()).unwrap_or(0);
            settings.short_ids = short_ids;
            settings.mldsa65_seed = mldsa65_seed;
            settings.limit_fallback_upload = parse_limit(obj.get("limitFallbackUpload"));
            settings.limit_fallback_download = parse_limit(obj.get("limitFallbackDownload"));
        } else {
            let fp = crate::transport::normalize_fingerprint(json_str(obj, "fingerprint").unwrap_or(""));
            if fp == "unsafe" || fp == "hellogolang" {
                return Err(format!("invalid \"fingerprint\": {fp}"));
            }
            if !fp.is_empty() && !crate::transport::is_known_fingerprint(&fp) {
                return Err(format!("unknown \"fingerprint\": {fp}"));
            }
            let names = obj
                .get("serverNames")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            if names != 0 {
                return Err("non-empty \"serverNames\", please use \"serverName\" instead".to_string());
            }
            let mut public_key_str = json_str(obj, "password")
                .or_else(|| json_str(obj, "publicKey"))
                .unwrap_or("")
                .to_string();
            if let Some(pw) = json_str(obj, "password") {
                if !pw.is_empty() {
                    public_key_str = pw.to_string();
                } else if let Some(pk) = json_str(obj, "publicKey") {
                    public_key_str = pk.to_string();
                }
            }
            if public_key_str.is_empty() {
                return Err("empty \"password\"".to_string());
            }
            let public_key = decode_key32(&public_key_str)
                .ok_or_else(|| format!("invalid \"password\": {public_key_str}"))?;
            let short_ids_len = obj
                .get("shortIds")
                .and_then(|v| v.as_array())
                .map(|a| a.len())
                .unwrap_or(0);
            if short_ids_len != 0 {
                return Err("non-empty \"shortIds\", please use \"shortId\" instead".to_string());
            }
            let short_id_str = json_str(obj, "shortId").unwrap_or("");
            let short_id = decode_short_id(short_id_str).map_err(|e| {
                if e == "too long" {
                    format!("too long \"shortId\": {short_id_str}")
                } else {
                    format!("invalid \"shortId\": {short_id_str}")
                }
            })?;
            let mut mldsa65_verify = None;
            if let Some(vs) = json_str(obj, "mldsa65Verify") {
                if !vs.is_empty() {
                    let bytes = b64_decode(vs)
                        .ok_or_else(|| format!("invalid \"mldsa65Verify\": {vs}"))?;
                    if bytes.len() != 1952 {
                        return Err(format!("invalid \"mldsa65Verify\": {vs}"));
                    }
                    mldsa65_verify = Some(bytes);
                }
            }
            let mut spider_x = json_str(obj, "spiderX").unwrap_or("").to_string();
            if spider_x.is_empty() {
                spider_x = "/".to_string();
            }
            if !spider_x.starts_with('/') {
                return Err(format!("invalid \"spiderX\": {spider_x}"));
            }
            let spider_y = parse_spider_y(&spider_x);
            settings.fingerprint = fp;
            settings.server_name = json_str(obj, "serverName").unwrap_or("").to_string();
            settings.public_key = Some(public_key);
            settings.short_id = short_id;
            settings.mldsa65_verify = mldsa65_verify;
            settings.spider_x = spider_x;
            settings.spider_y = spider_y;
        }
        let _ = has_dest;
        Ok(settings)
    }

    pub fn is_server(&self) -> bool {
        self.target.is_some() || self.dest.is_some()
    }
}

#[derive(Clone, Debug)]
pub struct RealityServerConfig {
    pub settings: RealitySettings,
    server_names: HashSet<String>,
    private_key: [u8; 32],
    min_client_ver: Option<[u8; 3]>,
    max_client_ver: Option<[u8; 3]>,
    max_time_diff_ms: u64,
    short_ids: HashSet<[u8; 8]>,
}

impl RealityServerConfig {
    pub fn new(settings: &RealitySettings) -> Result<Self, String> {
        settings
            .dest
            .clone()
            .ok_or_else(|| "please fill in a valid value for \"target\"".to_string())?;
        let server_names: HashSet<String> = settings.server_names.iter().cloned().collect();
        if server_names.is_empty() {
            return Err("empty \"serverNames\"".to_string());
        }
        let private_key = settings
            .private_key
            .ok_or_else(|| "empty \"privateKey\"".to_string())?;
        let short_ids: HashSet<[u8; 8]> = settings.short_ids.iter().copied().collect();
        if short_ids.is_empty() {
            return Err("empty \"shortIds\"".to_string());
        }
        Ok(Self {
            settings: settings.clone(),
            server_names,
            private_key,
            min_client_ver: settings.min_client_ver,
            max_client_ver: settings.max_client_ver,
            max_time_diff_ms: settings.max_time_diff_ms,
            short_ids,
        })
    }
}

struct TempKey {
    pkcs8: Vec<u8>,
    pubkey: [u8; 32],
}

fn temp_key() -> Result<&'static TempKey, String> {
    static KEY: OnceLock<Result<TempKey, String>> = OnceLock::new();
    KEY.get_or_init(|| {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| "failed to generate REALITY temporary key".to_string())?;
        let pkcs8 = doc.as_ref().to_vec();
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8)
            .map_err(|_| "failed to load REALITY temporary key".to_string())?;
        let pk = pair.public_key().as_ref();
        if pk.len() != 32 {
            return Err("invalid REALITY temporary public key".to_string());
        }
        let mut pubkey = [0u8; 32];
        pubkey.copy_from_slice(pk);
        Ok(TempKey { pkcs8, pubkey })
    })
    .as_ref()
    .map_err(|e| e.clone())
}

fn build_reality_cert(auth_key: &[u8; 32], pubkey: &[u8; 32]) -> Vec<u8> {
    let mut cert = Vec::with_capacity(CERT_PREFIX.len() + 32 + CERT_MIDDLE.len() + 64);
    cert.extend_from_slice(CERT_PREFIX);
    cert.extend_from_slice(pubkey);
    cert.extend_from_slice(CERT_MIDDLE);
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).expect("hmac key");
    mac.update(pubkey);
    cert.extend_from_slice(&mac.finalize().into_bytes());
    cert
}

fn build_reality_mldsa_cert(pubkey: &[u8; 32]) -> Vec<u8> {
    let mut cert = Vec::with_capacity(MLDSA_CERT_EXT_OFFSET + MLDSA_SIG_LEN + CERT_SIG_ALG_HEADER.len() + 64);
    cert.extend_from_slice(MLDSA_CERT_PREFIX_BEFORE_PUB);
    cert.extend_from_slice(pubkey);
    cert.extend_from_slice(MLDSA_CERT_EXT_HEADER);
    debug_assert_eq!(cert.len(), MLDSA_CERT_EXT_OFFSET);
    cert.resize(cert.len() + MLDSA_SIG_LEN, 0);
    cert.extend_from_slice(CERT_SIG_ALG_HEADER);
    cert.resize(cert.len() + 64, 0);
    cert
}

#[derive(Debug)]
struct RealityMldsaCertSigner {
    auth_key: [u8; 32],
    pubkey: [u8; 32],
    seed: [u8; 32],
}

impl rustls::server::RealityCertSigner for RealityMldsaCertSigner {
    fn sign_certificate(
        &self,
        cert: &[u8],
        client_hello: &[u8],
        server_hello: &[u8],
    ) -> Result<Vec<u8>, String> {
        if cert.len() < MLDSA_CERT_EXT_OFFSET + MLDSA_SIG_LEN + 64 {
            return Err("REALITY ML-DSA certificate too short".to_string());
        }
        let mut outer = <Hmac<Sha512> as Mac>::new_from_slice(&self.auth_key)
            .map_err(|_| "invalid REALITY auth key".to_string())?;
        outer.update(&self.pubkey);
        let outer_sig = outer.finalize().into_bytes();

        let mut h = <Hmac<Sha512> as Mac>::new_from_slice(&self.auth_key)
            .map_err(|_| "invalid REALITY auth key".to_string())?;
        h.update(&self.pubkey);
        h.update(client_hello);
        h.update(server_hello);
        let digest = h.finalize().into_bytes();
        let sig = crate::mldsa::sign_message(&self.seed, &digest);
        if sig.len() != MLDSA_SIG_LEN {
            return Err("REALITY ML-DSA signature length mismatch".to_string());
        }
        let mut out = cert.to_vec();
        out[MLDSA_CERT_EXT_OFFSET..MLDSA_CERT_EXT_OFFSET + MLDSA_SIG_LEN].copy_from_slice(&sig);
        let n = out.len();
        out[n - 64..].copy_from_slice(&outer_sig);
        Ok(out)
    }
}

#[derive(Clone, Debug)]
struct ParsedClientHello {
    raw: Vec<u8>,
    random: [u8; 32],
    session_id: Vec<u8>,
    session_id_offset: usize,
    sni: String,
    tls13: bool,
    key_shares: Vec<(u16, Vec<u8>)>,
    alpn: Vec<String>,
}

fn be16(data: &[u8], pos: &mut usize) -> Result<u16, String> {
    if *pos + 2 > data.len() {
        return Err("truncated u16".to_string());
    }
    let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

fn parse_client_hello(raw: &[u8]) -> Result<ParsedClientHello, String> {
    if raw.len() < 4 || raw[0] != 1 {
        return Err("not a client hello".to_string());
    }
    let body = &raw[4..];
    if body.len() < 34 {
        return Err("client hello too short".to_string());
    }
    let mut pos = 2usize;
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[pos..pos + 32]);
    pos += 32;
    let sid_len = body[pos] as usize;
    pos += 1;
    if sid_len > 32 || pos + sid_len > body.len() {
        return Err("invalid session id".to_string());
    }
    let session_id_offset = 4 + pos;
    let session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;
    let cs_len = be16(body, &mut pos)? as usize;
    if pos + cs_len > body.len() {
        return Err("invalid cipher suites".to_string());
    }
    pos += cs_len;
    if pos >= body.len() {
        return Err("missing compression methods".to_string());
    }
    let cm_len = body[pos] as usize;
    pos += 1;
    if pos + cm_len > body.len() {
        return Err("invalid compression methods".to_string());
    }
    pos += cm_len;

    let mut sni = String::new();
    let mut tls13 = false;
    let mut key_shares = Vec::new();
    let mut alpn = Vec::new();
    if pos + 2 <= body.len() {
        let ext_total = be16(body, &mut pos)? as usize;
        if pos + ext_total > body.len() {
            return Err("invalid extensions length".to_string());
        }
        let end = pos + ext_total;
        while pos + 4 <= end {
            let etype = be16(body, &mut pos)?;
            let elen = be16(body, &mut pos)? as usize;
            if pos + elen > end {
                return Err("truncated extension".to_string());
            }
            let ed = &body[pos..pos + elen];
            pos += elen;
            match etype {
                0 => {
                    if ed.len() >= 2 {
                        let mut p = 0usize;
                        let list_len = be16(ed, &mut p)? as usize;
                        let list_end = (p + list_len).min(ed.len());
                        while p + 3 <= list_end {
                            let ntype = ed[p];
                            p += 1;
                            let nlen = be16(ed, &mut p)? as usize;
                            if p + nlen > list_end {
                                break;
                            }
                            if ntype == 0 && sni.is_empty() {
                                sni = String::from_utf8_lossy(&ed[p..p + nlen]).to_string();
                            }
                            p += nlen;
                        }
                    }
                }
                16 => {
                    if ed.len() >= 2 {
                        let mut p = 0usize;
                        let list_len = be16(ed, &mut p)? as usize;
                        let list_end = (p + list_len).min(ed.len());
                        while p < list_end {
                            let nlen = ed[p] as usize;
                            p += 1;
                            if p + nlen > list_end {
                                break;
                            }
                            alpn.push(String::from_utf8_lossy(&ed[p..p + nlen]).to_string());
                            p += nlen;
                        }
                    }
                }
                43 => {
                    if !ed.is_empty() {
                        let mut p = 1usize;
                        let list_end = (1 + ed[0] as usize).min(ed.len());
                        while p + 2 <= list_end {
                            let v = be16(ed, &mut p)?;
                            if v == 0x0304 {
                                tls13 = true;
                            }
                        }
                    }
                }
                51 => {
                    if ed.len() >= 2 {
                        let mut p = 0usize;
                        let list_len = be16(ed, &mut p)? as usize;
                        let list_end = (p + list_len).min(ed.len());
                        while p + 4 <= list_end {
                            let group = be16(ed, &mut p)?;
                            let klen = be16(ed, &mut p)? as usize;
                            if p + klen > list_end {
                                break;
                            }
                            key_shares.push((group, ed[p..p + klen].to_vec()));
                            p += klen;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(ParsedClientHello {
        raw: raw.to_vec(),
        random,
        session_id,
        session_id_offset,
        sni,
        tls13,
        key_shares,
        alpn,
    })
}

struct HelloRead {
    prefixed: Vec<u8>,
    hello: Option<ParsedClientHello>,
    error: Option<String>,
}

async fn read_client_hello(stream: &mut BoxedStream) -> HelloRead {
    let mut prefixed = Vec::new();
    let mut hs = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        if let Err(e) = stream.read_exact(&mut hdr).await {
            return HelloRead {
                prefixed,
                hello: None,
                error: Some(format!("failed to read client hello: {e}")),
            };
        }
        if hdr[0] != 0x16 || hdr[1] != 0x03 {
            prefixed.extend_from_slice(&hdr);
            return HelloRead {
                prefixed,
                hello: None,
                error: Some("not a TLS handshake record".to_string()),
            };
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if len == 0 || len > 20480 {
            prefixed.extend_from_slice(&hdr);
            return HelloRead {
                prefixed,
                hello: None,
                error: Some("invalid TLS record length".to_string()),
            };
        }
        let mut body = vec![0u8; len];
        if let Err(e) = stream.read_exact(&mut body).await {
            return HelloRead {
                prefixed: Vec::new(),
                hello: None,
                error: Some(format!("failed to read client hello body: {e}")),
            };
        }
        prefixed.extend_from_slice(&hdr);
        prefixed.extend_from_slice(&body);
        hs.extend_from_slice(&body);
        if hs.len() >= 4 {
            if hs[0] != 1 {
                return HelloRead {
                    prefixed,
                    hello: None,
                    error: Some("not a client hello".to_string()),
                };
            }
            let msg_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
            if msg_len > 65535 {
                return HelloRead {
                    prefixed,
                    hello: None,
                    error: Some("client hello too large".to_string()),
                };
            }
            if hs.len() >= 4 + msg_len {
                let raw = hs[..4 + msg_len].to_vec();
                match parse_client_hello(&raw) {
                    Ok(hello) => {
                        return HelloRead {
                            prefixed,
                            hello: Some(hello),
                            error: None,
                        }
                    }
                    Err(e) => {
                        return HelloRead {
                            prefixed,
                            hello: None,
                            error: Some(e),
                        }
                    }
                }
            }
        }
    }
}

fn extract_peer_pub(hello: &ParsedClientHello) -> Option<[u8; 32]> {
    for (group, data) in &hello.key_shares {
        if *group == GROUP_X25519 && data.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(data);
            return Some(out);
        }
    }
    for (group, data) in &hello.key_shares {
        if *group == GROUP_X25519_MLKEM768 && data.len() == MLKEM768_EK_LEN + 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&data[MLKEM768_EK_LEN..]);
            return Some(out);
        }
    }
    None
}

fn version_value(v: [u8; 3]) -> u32 {
    ((v[0] as u32) << 16) | ((v[1] as u32) << 8) | v[2] as u32
}

fn authenticate(
    cfg: &RealityServerConfig,
    hello: &ParsedClientHello,
    peer_pub: &[u8; 32],
) -> Option<[u8; 32]> {
    if hello.session_id.len() != 32 || hello.random.len() < 32 {
        return None;
    }
    let sid_off = hello.session_id_offset;
    if sid_off.checked_add(32).map_or(true, |end| end > hello.raw.len()) {
        return None;
    }
    let shared = crate::x25519::shared_secret(&cfg.private_key, peer_pub);
    if shared.iter().all(|&b| b == 0) {
        return None;
    }
    let mut auth_key = [0u8; 32];
    let hk = Hkdf::<Sha256>::new(Some(&hello.random[..20]), &shared);
    hk.expand(b"REALITY", &mut auth_key).ok()?;
    let mut aad = hello.raw.clone();
    for b in &mut aad[sid_off..sid_off + 32] {
        *b = 0;
    }
    let cipher = Aes256Gcm::new_from_slice(&auth_key).ok()?;
    let nonce: [u8; 12] = hello.random[20..32].try_into().ok()?;
    let plain = cipher
        .decrypt(
            &nonce.into(),
            Payload {
                msg: &hello.session_id,
                aad: &aad,
            },
        )
        .ok()?;
    if plain.len() != 16 {
        return None;
    }
    let ver = [plain[0], plain[1], plain[2]];
    if let Some(min) = cfg.min_client_ver {
        if version_value(ver) < version_value(min) {
            return None;
        }
    }
    if let Some(max) = cfg.max_client_ver {
        if version_value(ver) > version_value(max) {
            return None;
        }
    }
    if cfg.max_time_diff_ms != 0 {
        let ts = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]) as i64;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        if (now_ms - ts * 1000).abs() > cfg.max_time_diff_ms as i64 {
            return None;
        }
    }
    let mut sid = [0u8; 8];
    sid.copy_from_slice(&plain[8..16]);
    if !cfg.short_ids.contains(&sid) {
        return None;
    }
    Some(auth_key)
}

fn proxy_header(xver: u8, peer: std::net::SocketAddr, local: std::net::SocketAddr) -> Vec<u8> {
    let mut out = Vec::new();
    match xver {
        1 => match (peer.ip(), local.ip()) {
            (std::net::IpAddr::V4(r), std::net::IpAddr::V4(l)) => out.extend_from_slice(
                format!("PROXY TCP4 {} {} {} {}\r\n", r, l, peer.port(), local.port()).as_bytes(),
            ),
            (std::net::IpAddr::V6(r), std::net::IpAddr::V6(l)) => out.extend_from_slice(
                format!("PROXY TCP6 {} {} {} {}\r\n", r, l, peer.port(), local.port()).as_bytes(),
            ),
            _ => out.extend_from_slice(b"PROXY UNKNOWN\r\n"),
        },
        2 => {
            out.extend_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
            match (peer.ip(), local.ip()) {
                (std::net::IpAddr::V4(r), std::net::IpAddr::V4(l)) => {
                    out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]);
                    out.extend_from_slice(&r.octets());
                    out.extend_from_slice(&l.octets());
                    out.extend_from_slice(&peer.port().to_be_bytes());
                    out.extend_from_slice(&local.port().to_be_bytes());
                }
                (std::net::IpAddr::V6(r), std::net::IpAddr::V6(l)) => {
                    out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                    out.extend_from_slice(&r.octets());
                    out.extend_from_slice(&l.octets());
                    out.extend_from_slice(&peer.port().to_be_bytes());
                    out.extend_from_slice(&local.port().to_be_bytes());
                }
                _ => out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]),
            }
        }
        _ => {}
    }
    out
}

async fn dial_dest(cfg: &RealityServerConfig) -> Result<BoxedStream, String> {
    let dest = cfg
        .settings
        .dest
        .as_deref()
        .ok_or_else(|| "please fill in a valid value for \"target\"".to_string())?;
    if cfg.settings.kind == "unix" {
        #[cfg(unix)]
        {
            let s = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                tokio::net::UnixStream::connect(dest),
            )
            .await
            .map_err(|_| format!("REALITY: dial dest {dest} timeout"))?
            .map_err(|e| format!("REALITY: failed to dial dest {dest}: {e}"))?;
            Ok(Box::new(s))
        }
        #[cfg(not(unix))]
        {
            Err(format!("unix target {dest} is not supported on this platform"))
        }
    } else {
        let s = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::net::TcpStream::connect(dest),
        )
        .await
        .map_err(|_| format!("REALITY: dial dest {dest} timeout"))?
        .map_err(|e| format!("REALITY: failed to dial dest {dest}: {e}"))?;
        let _ = s.set_nodelay(true);
        crate::proxy::tune_tcp_socket(&s);
        Ok(Box::new(s))
    }
}

struct RateLimiter {
    after: i64,
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl RateLimiter {
    fn new(limit: &LimitFallback) -> Option<Self> {
        if limit.bytes_per_sec == 0 {
            return None;
        }
        let rate = limit.bytes_per_sec as f64;
        let burst = limit.burst_bytes_per_sec.max(limit.bytes_per_sec) as f64;
        Some(Self {
            after: limit.after_bytes as i64,
            rate,
            burst,
            tokens: burst,
            last: Instant::now(),
        })
    }

    async fn throttle(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        if self.after > 0 {
            self.after -= n as i64;
            return;
        }
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        let need = n as f64;
        if self.tokens >= need {
            self.tokens -= need;
            return;
        }
        let wait = (need - self.tokens) / self.rate;
        self.tokens = 0.0;
        tokio::time::sleep(Duration::from_secs_f64(wait)).await;
        self.last = Instant::now();
    }
}

async fn copy_with_limit<R, W>(
    reader: &mut R,
    writer: &mut W,
    limiter: &mut Option<RateLimiter>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16384];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            break;
        }
        if let Some(limiter) = limiter.as_mut() {
            limiter.throttle(n).await;
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
    Ok(total)
}

async fn fallback_proxy(
    cfg: &RealityServerConfig,
    mut client: BoxedStream,
    prefix: &[u8],
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
) -> Result<(), String> {
    let mut server = dial_dest(cfg).await?;
    if cfg.settings.xver == 1 || cfg.settings.xver == 2 {
        let hdr = proxy_header(cfg.settings.xver, peer, local);
        server
            .write_all(&hdr)
            .await
            .map_err(|e| format!("REALITY: failed to send PROXY protocol: {e}"))?;
    }
    if !prefix.is_empty() {
        server
            .write_all(prefix)
            .await
            .map_err(|e| format!("REALITY: fallback write failed: {e}"))?;
    }
    let mut upload = RateLimiter::new(&cfg.settings.limit_fallback_upload);
    let mut download = RateLimiter::new(&cfg.settings.limit_fallback_download);
    if upload.is_none() && download.is_none() {
        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        return Ok(());
    }
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut server_read, mut server_write) = tokio::io::split(server);
    let upload_fut = copy_with_limit(&mut client_read, &mut server_write, &mut upload);
    let download_fut = copy_with_limit(&mut server_read, &mut client_write, &mut download);
    let _ = tokio::join!(upload_fut, download_fut);
    Ok(())
}

pub async fn accept_reality(
    cfg: &RealityServerConfig,
    mut stream: BoxedStream,
    peer: std::net::SocketAddr,
    local: std::net::SocketAddr,
) -> Result<(BoxedStream, crate::transport::TlsInfo), String> {
    let outcome = match tokio::time::timeout(
        std::time::Duration::from_secs(15),
        read_client_hello(&mut stream),
    )
    .await
    {
        Ok(o) => o,
        Err(_) => return Err(format!("REALITY: client hello read timeout from {peer}")),
    };
    let mut fail_reason = outcome
        .error
        .clone()
        .unwrap_or_else(|| "authentication failed or validation criteria not met".to_string());
    let mut auth_key: Option<[u8; 32]> = None;
    if let Some(hello) = &outcome.hello {
        if !hello.tls13 {
            fail_reason = "unsupported TLS version".to_string();
        } else if !cfg.server_names.contains(&hello.sni) {
            fail_reason = format!("server name mismatch: {}", hello.sni);
        } else if let Some(peer_pub) = extract_peer_pub(hello) {
            auth_key = authenticate(cfg, hello, &peer_pub);
        }
    }

    if let Some(key) = auth_key {
        let hello = outcome.hello.as_ref().expect("hello present");
        let temp = temp_key()?;
        let mldsa_seed = cfg.settings.mldsa65_seed;
        let cert = if mldsa_seed.is_some() {
            build_reality_mldsa_cert(&temp.pubkey)
        } else {
            build_reality_cert(&key, &temp.pubkey)
        };
        let use_hybrid = hello
            .key_shares
            .iter()
            .any(|(g, d)| *g == GROUP_X25519_MLKEM768 && d.len() == MLKEM768_EK_LEN + 32);
        let provider = reality_server_provider(use_hybrid);
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(temp.pkcs8.clone()));
        let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| format!("failed to build REALITY server config: {e}"))?
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(cert)], key_der)
            .map_err(|e| format!("failed to build REALITY server cert: {e}"))?;
        server_cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        server_cfg.send_tls13_tickets = 0;
        server_cfg.allow_unoffered_ed25519 = true;
        if let Some(seed) = mldsa_seed {
            server_cfg.reality_cert_signer = Some(Arc::new(RealityMldsaCertSigner {
                auth_key: key,
                pubkey: temp.pubkey,
                seed,
            }));
        }
        let mut alpn = Vec::new();
        for p in [b"h2".as_slice(), b"http/1.1".as_slice()] {
            if hello.alpn.iter().any(|a| a.as_bytes() == p) {
                alpn.push(p.to_vec());
            }
        }
        if !alpn.is_empty() {
            server_cfg.alpn_protocols = alpn;
        }
        let sni = hello.sni.clone();
        let prefixed = PrefixedStream {
            prefix: outcome.prefixed,
            pos: 0,
            inner: stream,
        };
        let io = RecordBoundedReader::new(Box::new(prefixed));
        let tls_stream = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            handshake_server_stream(io, Arc::new(server_cfg)),
        )
        .await
        .map_err(|_| "REALITY: server TLS handshake timeout".to_string())??;
        let info = crate::transport::TlsInfo {
            server_name: Some(sni),
            alpn: tls_stream
                .conn
                .alpn_protocol()
                .map(|b| String::from_utf8_lossy(b).to_string()),
            peer_override: None,
        };
        return Ok((Box::new(tls_stream), info));
    }

    if outcome.prefixed.is_empty() {
        return Err(format!(
            "REALITY: processed invalid connection from {peer}: {fail_reason}"
        ));
    }
    if let Err(e) = fallback_proxy(cfg, stream, &outcome.prefixed, peer, local).await {
        return Err(e);
    }
    Err(format!(
        "REALITY: forwarded fallback connection from {peer}: {fail_reason}"
    ))
}

fn reality_server_provider(hybrid: bool) -> Arc<rustls::crypto::CryptoProvider> {
    static X25519_ONLY: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    static HYBRID: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    let cell = if hybrid { &HYBRID } else { &X25519_ONLY };
    cell.get_or_init(|| {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups = if hybrid {
            vec![crate::pq_kx::X25519MLKEM768]
        } else {
            vec![crate::pq_kx::X25519]
        };
        Arc::new(provider)
    })
    .clone()
}

fn reality_client_provider(fingerprint: &str) -> Arc<rustls::crypto::CryptoProvider> {
    static CACHE: OnceLock<Mutex<std::collections::HashMap<String, Arc<rustls::crypto::CryptoProvider>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    if let Some(provider) = cache.lock().unwrap().get(fingerprint) {
        return provider.clone();
    }
    let browser_profile = crate::transport::browser_profile_for_fingerprint(fingerprint);
    let mut provider = rustls::crypto::ring::default_provider();
    if browser_profile.is_some() {
        crate::transport::apply_cipher_profile(&mut provider, fingerprint);
        crate::transport::apply_kx_profile(&mut provider, fingerprint);
        let mut replaced = false;
        let mut groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup> = Vec::new();
        for &group in &provider.kx_groups {
            if group.name() == rustls::NamedGroup::X25519 {
                if !replaced {
                    groups.push(crate::pq_kx::X25519);
                    replaced = true;
                }
            } else {
                groups.push(group);
            }
        }
        if !replaced {
            groups.push(crate::pq_kx::X25519);
        }
        provider.kx_groups = groups;
    } else {
        if !fingerprint.is_empty() && fingerprint != "unsafe" && fingerprint != "hellogolang" {
            crate::transport::apply_cipher_profile(&mut provider, fingerprint);
        }
        provider.kx_groups = vec![crate::pq_kx::X25519];
    }
    let provider = Arc::new(provider);
    cache
        .lock()
        .unwrap()
        .insert(fingerprint.to_string(), provider.clone());
    provider
}

async fn handshake_server_stream(
    io: RecordBoundedReader,
    server_cfg: Arc<rustls::ServerConfig>,
) -> Result<RealityServerStream, String> {
    let conn = rustls::ServerConnection::new(server_cfg)
        .map_err(|e| format!("tls init failed: {e}"))?;
    let mut tls_stream = RealityServerStream {
        io,
        conn,
        eof: false,
        need_flush: false,
        raw_read: false,
        raw_write: false,
        raw_prefix: Vec::new(),
        raw_prefix_pos: 0,
    };
    tls_stream
        .handshake()
        .await
        .map_err(|e| format!("tls handshake failed: {e}"))?;
    Ok(tls_stream)
}

pub(crate) async fn accept_tls_server(
    server_cfg: Arc<rustls::ServerConfig>,
    stream: BoxedStream,
) -> Result<(BoxedStream, crate::transport::TlsInfo), String> {
    let io = RecordBoundedReader::new(stream);
    let tls_stream = handshake_server_stream(io, server_cfg).await?;
    let info = crate::transport::TlsInfo {
        server_name: tls_stream.conn.server_name().map(|s| s.to_string()),
        alpn: tls_stream
            .conn
            .alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).to_string()),
        peer_override: None,
    };
    Ok((Box::new(tls_stream), info))
}

pub(crate) async fn connect_tls_switchable(
    stream: BoxedStream,
    server_name: ServerName<'static>,
    config: Arc<rustls::ClientConfig>,
) -> Result<BoxedStream, String> {
    let suppress_close_notify = config.browser_client_hello.is_some();
    let conn = rustls::ClientConnection::new(config, server_name)
        .map_err(|e| format!("tls connect failed: {e}"))?;
    let io = RecordBoundedReader::new(stream);
    let mut client = RealityClientStream {
        io,
        conn,
        eof: false,
        need_flush: false,
        raw_read: false,
        raw_write: false,
        suppress_close_notify,
        raw_prefix: Vec::new(),
        raw_prefix_pos: 0,
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), client.handshake())
        .await
        .map_err(|_| "tls connect failed: handshake timeout".to_string())?
        .map_err(|e| format!("tls connect failed: {e}"))?;
    Ok(Box::new(client))
}

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: BoxedStream,
}

impl PrefixedStream {
    fn take_remaining_into(&mut self, out: &mut Vec<u8>) {
        if self.pos < self.prefix.len() {
            out.extend_from_slice(&self.prefix[self.pos..]);
        }
        self.prefix.clear();
        self.pos = 0;
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = std::cmp::min(buf.remaining(), self.prefix.len() - self.pos);
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), String> {
    if *pos >= data.len() {
        return Err("DER truncated".to_string());
    }
    let tag = data[*pos];
    *pos += 1;
    if *pos >= data.len() {
        return Err("DER truncated".to_string());
    }
    let lb = data[*pos];
    *pos += 1;
    let len = if lb & 0x80 == 0 {
        lb as usize
    } else {
        let n = (lb & 0x7f) as usize;
        if n == 0 || n > 4 || *pos + n > data.len() {
            return Err("DER invalid length".to_string());
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | data[*pos + i] as usize;
        }
        *pos += n;
        l
    };
    let end = (*pos).checked_add(len).ok_or_else(|| "DER overflow".to_string())?;
    if end > data.len() {
        return Err("DER truncated".to_string());
    }
    let val = &data[*pos..end];
    *pos = end;
    Ok((tag, val))
}

struct ParsedRealityCert {
    pubkey: [u8; 32],
    sig: [u8; 64],
    mldsa_ext: Option<Vec<u8>>,
}

fn parse_reality_cert(der: &[u8]) -> Result<ParsedRealityCert, String> {
    let mut p = 0usize;
    let (tag, outer) = der_tlv(der, &mut p)?;
    if tag != 0x30 || p != der.len() {
        return Err("invalid certificate".to_string());
    }
    let mut q = 0usize;
    let (tbs_tag, tbs) = der_tlv(outer, &mut q)?;
    if tbs_tag != 0x30 {
        return Err("invalid tbs certificate".to_string());
    }
    let (alg_tag, alg) = der_tlv(outer, &mut q)?;
    if alg_tag != 0x30 || alg != [0x06, 0x03, 0x2b, 0x65, 0x70] {
        return Err("certificate is not Ed25519".to_string());
    }
    let (sig_tag, sigbits) = der_tlv(outer, &mut q)?;
    if sig_tag != 0x03 || sigbits.len() != 65 || sigbits[0] != 0 {
        return Err("invalid certificate signature".to_string());
    }
    let mut r = 0usize;
    let (mut ftag, _) = der_tlv(tbs, &mut r)?;
    if ftag == 0xa0 {
        let (t, _) = der_tlv(tbs, &mut r)?;
        if t != 0x02 {
            return Err("invalid certificate version".to_string());
        }
        ftag = 0x02;
    }
    if ftag != 0x02 {
        return Err("invalid certificate serial".to_string());
    }
    for _ in 0..4 {
        let (t, _) = der_tlv(tbs, &mut r)?;
        if t != 0x30 {
            return Err("invalid certificate field".to_string());
        }
    }
    let (spki_tag, spki) = der_tlv(tbs, &mut r)?;
    if spki_tag != 0x30 {
        return Err("missing subjectPublicKeyInfo".to_string());
    }
    let mut s = 0usize;
    let (pk_alg_tag, pk_alg) = der_tlv(spki, &mut s)?;
    if pk_alg_tag != 0x30 || pk_alg != [0x06, 0x03, 0x2b, 0x65, 0x70] {
        return Err("certificate key is not Ed25519".to_string());
    }
    let (pk_tag, pkbits) = der_tlv(spki, &mut s)?;
    if pk_tag != 0x03 || pkbits.len() != 33 || pkbits[0] != 0 {
        return Err("invalid certificate public key".to_string());
    }
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pkbits[1..]);

    let mut mldsa_ext = None;
    while r < tbs.len() {
        let (etag, eval) = der_tlv(tbs, &mut r)?;
        if etag != 0xa3 {
            continue;
        }
        let mut ep = 0usize;
        let (seq_tag, seq) = der_tlv(eval, &mut ep)?;
        if seq_tag != 0x30 {
            return Err("invalid certificate extensions".to_string());
        }
        let mut xp = 0usize;
        while xp < seq.len() {
            let (xtag, xt) = der_tlv(seq, &mut xp)?;
            if xtag != 0x30 {
                continue;
            }
            let mut fp = 0usize;
            let (oid_tag, oid) = der_tlv(xt, &mut fp)?;
            if oid_tag != 0x06 {
                return Err("invalid certificate extension oid".to_string());
            }
            let mut val = None;
            while fp < xt.len() {
                let (vt, vv) = der_tlv(xt, &mut fp)?;
                if vt == 0x04 {
                    val = Some(vv.to_vec());
                    break;
                }
            }
            if mldsa_ext.is_none() || oid == [0x00] {
                if let Some(v) = val {
                    mldsa_ext = Some(v);
                    if oid == [0x00] {
                        break;
                    }
                }
            }
        }
    }

    let mut sig = [0u8; 64];
    sig.copy_from_slice(&sigbits[1..]);
    Ok(ParsedRealityCert {
        pubkey,
        sig,
        mldsa_ext,
    })
}

#[derive(Default, Debug)]
struct RealityTranscript {
    client_hello: Vec<u8>,
    server_hello: Vec<u8>,
}

#[derive(Debug)]
struct RealityClientVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
    auth_key: Arc<Mutex<Option<[u8; 32]>>>,
    transcript: Arc<Mutex<RealityTranscript>>,
    mldsa_verify: Option<Vec<u8>>,
}

impl rustls::client::danger::ServerCertVerifier for RealityClientVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let parsed = parse_reality_cert(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("REALITY: {e}")))?;
        let key = self
            .auth_key
            .lock()
            .unwrap()
            .as_ref()
            .copied()
            .ok_or_else(|| rustls::Error::General("REALITY: auth key not derived".to_string()))?;
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key)
            .map_err(|_| rustls::Error::General("REALITY: invalid auth key".to_string()))?;
        mac.update(&parsed.pubkey);
        mac.verify_slice(&parsed.sig).map_err(|_| {
            rustls::Error::General("REALITY: invalid certificate signature".to_string())
        })?;
        if let Some(verify_pk) = &self.mldsa_verify {
            let ext = parsed.mldsa_ext.ok_or_else(|| {
                rustls::Error::General("REALITY: missing ML-DSA certificate extension".to_string())
            })?;
            let (client_hello, server_hello) = {
                let t = self.transcript.lock().unwrap();
                (t.client_hello.clone(), t.server_hello.clone())
            };
            if client_hello.is_empty() || server_hello.is_empty() {
                return Err(rustls::Error::General(
                    "REALITY: handshake transcript unavailable for ML-DSA".to_string(),
                ));
            }
            let mut h = <Hmac<Sha512> as Mac>::new_from_slice(&key)
                .map_err(|_| rustls::Error::General("REALITY: invalid auth key".to_string()))?;
            h.update(&parsed.pubkey);
            h.update(&client_hello);
            h.update(&server_hello);
            let digest = h.finalize().into_bytes();
            if !crate::mldsa::verify_message(verify_pk, &digest, &ext) {
                return Err(rustls::Error::General(
                    "REALITY: invalid ML-DSA certificate signature".to_string(),
                ));
            }
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct RealityHelloCustomizer {
    public_key: [u8; 32],
    short_id: [u8; 8],
    auth_key: Arc<Mutex<Option<[u8; 32]>>>,
    transcript: Arc<Mutex<RealityTranscript>>,
}

impl rustls::crypto::ClientHelloCustomizer for RealityHelloCustomizer {
    fn customize_session_id(
        &self,
        hello_random: &[u8; 32],
        hello_with_zero_session_id: &[u8],
        key_shares: &[rustls::crypto::ClientHelloKeyShare<'_>],
    ) -> Result<Option<[u8; 32]>, rustls::Error> {
        let mut shared = None;
        for share in key_shares {
            if share.group == rustls::NamedGroup::X25519 {
                if let Some(secret) = share.exchange.custom_ecdh_secret(&self.public_key) {
                    if secret.len() == 32 {
                        shared = Some(secret);
                        break;
                    }
                }
            }
        }
        let shared = shared.ok_or_else(|| {
            rustls::Error::General("REALITY: client key share unavailable".to_string())
        })?;
        let mut auth_key = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(&hello_random[..20]), &shared);
        hk.expand(b"REALITY", &mut auth_key)
            .map_err(|_| rustls::Error::General("REALITY: HKDF expand failed".to_string()))?;
        *self.auth_key.lock().unwrap() = Some(auth_key);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mut plain = [0u8; 16];
        plain[0] = REALITY_VERSION[0];
        plain[1] = REALITY_VERSION[1];
        plain[2] = REALITY_VERSION[2];
        plain[3] = 0;
        plain[4..8].copy_from_slice(&now.to_be_bytes());
        plain[8..16].copy_from_slice(&self.short_id);
        let cipher = Aes256Gcm::new_from_slice(&auth_key)
            .map_err(|_| rustls::Error::General("REALITY: invalid auth key".to_string()))?;
        let nonce: [u8; 12] = hello_random[20..32]
            .try_into()
            .map_err(|_| rustls::Error::General("REALITY: invalid nonce".to_string()))?;
        let ciphertext = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &plain,
                    aad: hello_with_zero_session_id,
                },
            )
            .map_err(|_| rustls::Error::General("REALITY: encrypt failed".to_string()))?;
        let out: [u8; 32] = ciphertext
            .try_into()
            .map_err(|_| rustls::Error::General("REALITY: invalid ciphertext length".to_string()))?;
        Ok(Some(out))
    }

    fn capture_client_hello(&self, raw: &[u8]) {
        self.transcript.lock().unwrap().client_hello = raw.to_vec();
    }

    fn capture_server_hello(&self, raw: &[u8]) {
        self.transcript.lock().unwrap().server_hello = raw.to_vec();
    }
}

pub async fn connect_reality(
    settings: &RealitySettings,
    stream: BoxedStream,
    dest: &Address,
) -> Result<BoxedStream, String> {
    crate::transport::ensure_crypto_provider();
    let public_key = settings
        .public_key
        .ok_or_else(|| "empty \"password\"".to_string())?;
    let server_name_str = if !settings.server_name.is_empty() {
        settings.server_name.clone()
    } else {
        match dest {
            Address::Domain(d) => d.clone(),
            Address::Ip(ip) => ip.to_string(),
        }
    };
    let server_name = ServerName::try_from(server_name_str.clone())
        .map_err(|e| format!("invalid REALITY server name {server_name_str}: {e}"))?;
    let auth_key: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let transcript: Arc<Mutex<RealityTranscript>> = Arc::new(Mutex::new(RealityTranscript::default()));
    let customizer = Arc::new(RealityHelloCustomizer {
        public_key,
        short_id: settings.short_id,
        auth_key: auth_key.clone(),
        transcript: transcript.clone(),
    });
    let browser_profile =
        crate::transport::browser_profile_for_fingerprint(&settings.fingerprint);
    if let Some(p) = browser_profile {
        if p.is_legacy_tls12() {
            return Err(format!(
                "fingerprint {} only supports TLS 1.2 and cannot be used with REALITY",
                settings.fingerprint
            ));
        }
    } else if !matches!(
        settings.fingerprint.as_str(),
        "" | "random" | "randomized" | "hellogolang" | "unsafe"
    ) {
        return Err(format!(
            "unsupported REALITY fingerprint '{}'",
            settings.fingerprint
        ));
    }
    let provider = reality_client_provider(&settings.fingerprint);
    let verifier = Arc::new(RealityClientVerifier {
        provider: provider.clone(),
        auth_key: auth_key.clone(),
        transcript,
        mldsa_verify: settings.mldsa65_verify.clone(),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("failed to build REALITY client config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.enable_sni = true;
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.alpn_protocols = match browser_profile {
        Some(profile) => profile
            .default_alpn()
            .iter()
            .map(|p| p.to_vec())
            .collect(),
        None => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    cfg.custom_client_hello = Some(customizer);
    if let Some(profile) = browser_profile {
        cfg.browser_client_hello = Some(profile);
        if profile.uses_brotli_cert_compression()
            && !cfg
                .cert_decompressors
                .iter()
                .any(|d| d.algorithm() == rustls::CertificateCompressionAlgorithm::Brotli)
        {
            cfg.cert_decompressors
                .push(&crate::transport::BROTLI_CERT_DECOMPRESSOR);
        }
        if profile.uses_zlib_cert_compression()
            && !cfg
                .cert_decompressors
                .iter()
                .any(|d| d.algorithm() == rustls::CertificateCompressionAlgorithm::Zlib)
        {
            cfg.cert_decompressors
                .push(&crate::transport::ZLIB_CERT_DECOMPRESSOR);
        }
    }
    let conn = rustls::ClientConnection::new(Arc::new(cfg), server_name)
        .map_err(|e| format!("REALITY client init failed: {e}"))?;
    let io = RecordBoundedReader::new(stream);
    let mut client = RealityClientStream {
        io,
        conn,
        eof: false,
        need_flush: false,
        raw_read: false,
        raw_write: false,
        suppress_close_notify: browser_profile.is_some(),
        raw_prefix: Vec::new(),
        raw_prefix_pos: 0,
    };
    tokio::time::timeout(std::time::Duration::from_secs(30), client.handshake())
        .await
        .map_err(|_| "REALITY connect failed: handshake timeout".to_string())?
        .map_err(|e| format!("REALITY connect failed: {e}"))?;
    if auth_key.lock().unwrap().is_none() {
        return Err("REALITY: auth key not derived".to_string());
    }
    Ok(Box::new(client))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RecordReadBufferTier {
    pub(crate) initial_bytes: usize,
    pub(crate) max_bytes: usize,
}

impl RecordReadBufferTier {
    pub(crate) fn for_memory_bytes(total_memory: u64) -> Self {
        const MIB: u64 = 1024 * 1024;
        if total_memory <= 1024 * MIB {
            Self {
                initial_bytes: 8 * 1024,
                max_bytes: 32 * 1024,
            }
        } else if total_memory <= 2048 * MIB {
            Self {
                initial_bytes: 16 * 1024,
                max_bytes: 64 * 1024,
            }
        } else {
            Self {
                initial_bytes: 16 * 1024,
                max_bytes: 128 * 1024,
            }
        }
    }

    fn detect() -> Self {
        static TIER: OnceLock<RecordReadBufferTier> = OnceLock::new();
        *TIER.get_or_init(|| Self::for_memory_bytes(detect_total_memory_bytes()))
    }
}

fn read_numeric_limit(path: &str) -> Option<u64> {
    let text = std::fs::read_to_string(path).ok()?;
    let raw = text.trim();
    if raw.is_empty() || raw == "max" {
        return None;
    }
    let value = raw.parse::<u64>().ok()?;
    // cgroup v1 reports an effectively unlimited value (e.g. 9223372036854771712).
    if value == 0 || value >= (1u64 << 60) {
        return None;
    }
    Some(value)
}

fn cgroup_memory_limit() -> Option<u64> {
    let mut best: Option<u64> = None;
    let mut consider = |v: Option<u64>| {
        if let Some(v) = v {
            best = Some(best.map_or(v, |cur| cur.min(v)));
        }
    };
    consider(read_numeric_limit("/sys/fs/cgroup/memory.max"));
    consider(read_numeric_limit(
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ));
    if let Ok(cgroups) = std::fs::read_to_string("/proc/self/cgroup") {
        for line in cgroups.lines() {
            let mut parts = line.splitn(3, ':');
            let _id = parts.next();
            let controllers = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("").trim_start_matches('/');
            if path.is_empty() {
                continue;
            }
            if controllers.is_empty() {
                consider(read_numeric_limit(&format!(
                    "/sys/fs/cgroup/{path}/memory.max"
                )));
            } else if controllers.split(',').any(|c| c == "memory") {
                consider(read_numeric_limit(&format!(
                    "/sys/fs/cgroup/memory/{path}/memory.limit_in_bytes"
                )));
            }
        }
    }
    best
}

fn total_memory_bytes() -> Option<u64> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            if kb > 0 {
                return Some(kb.saturating_mul(1024));
            }
        }
    }
    None
}

pub(crate) fn detect_total_memory_bytes() -> u64 {
    let total = total_memory_bytes();
    let cgroup = cgroup_memory_limit();
    match (total, cgroup) {
        (Some(t), Some(c)) => t.min(c),
        (Some(t), None) => t,
        (None, Some(c)) => c,
        (None, None) => 0,
    }
}

struct RecordBoundedReader {
    inner: BoxedStream,
    buf: Vec<u8>,
    pos: usize,
    filled: usize,
    remaining: usize,
    eof: bool,
    tier: RecordReadBufferTier,
}

impl RecordBoundedReader {
    fn new(inner: BoxedStream) -> Self {
        Self::with_tier(inner, RecordReadBufferTier::detect())
    }

    fn with_tier(inner: BoxedStream, tier: RecordReadBufferTier) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            pos: 0,
            filled: 0,
            remaining: 0,
            eof: false,
            tier,
        }
    }

    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, out)
    }

    fn compact_buffer(&mut self) {
        if self.pos == self.filled {
            self.pos = 0;
            self.filled = 0;
        } else if self.pos > 0 {
            let len = self.filled - self.pos;
            self.buf.copy_within(self.pos..self.filled, 0);
            self.filled = len;
            self.pos = 0;
        }
    }

    fn grow_to(&mut self, target: usize) {
        let target = target.min(self.tier.max_bytes);
        if target > self.buf.len() {
            self.buf.resize(target, 0);
        }
    }

    fn ensure_capacity(&mut self, needed: usize) {
        if self.buf.is_empty() {
            self.grow_to(self.tier.initial_bytes);
        }
        if needed <= self.buf.len() || self.buf.len() >= self.tier.max_bytes {
            return;
        }
        let mut target = self.buf.len();
        while target < needed && target < self.tier.max_bytes {
            target = target.saturating_mul(2);
        }
        self.grow_to(target);
    }

    fn poll_refill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.compact_buffer();
        self.ensure_capacity(self.filled.saturating_add(1));
        if self.filled >= self.buf.len() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "reality tls read buffer full",
            )));
        }
        let (res, n) = {
            let dst = &mut self.buf[self.filled..];
            let mut rb = ReadBuf::new(dst);
            let res = Pin::new(&mut self.inner).poll_read(cx, &mut rb);
            (res, rb.filled().len())
        };
        match res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if n == 0 {
                    self.eof = true;
                }
                self.filled += n;
                if n > 0 && self.filled == self.buf.len()
                    && self.buf.len() < self.tier.max_bytes
                {
                    self.grow_to(self.buf.len().saturating_mul(2));
                }
                Poll::Ready(Ok(n))
            }
        }
    }

    fn take_buffered_input(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.pos < self.filled {
            out.extend_from_slice(&self.buf[self.pos..self.filled]);
        }
        if let Some(prefixed) = self.inner.as_any_mut().downcast_mut::<PrefixedStream>() {
            prefixed.take_remaining_into(&mut out);
        }
        self.pos = 0;
        self.filled = 0;
        self.remaining = 0;
        self.buf = Vec::new();
        out
    }

    fn tcp_stream_ref(&self) -> Option<&tokio::net::TcpStream> {
        fn find(stream: &BoxedStream) -> Option<&tokio::net::TcpStream> {
            let any = stream.as_any();
            if let Some(tcp) = any.downcast_ref::<tokio::net::TcpStream>() {
                return Some(tcp);
            }
            if let Some(prefixed) = any.downcast_ref::<PrefixedStream>() {
                if prefixed.pos < prefixed.prefix.len() {
                    return None;
                }
                return find(&prefixed.inner);
            }
            if let Some(cancelable) = any.downcast_ref::<crate::proxy::CancelableStream>() {
                return find(cancelable.inner());
            }
            None
        }
        find(&self.inner)
    }
}

impl AsyncRead for RecordBoundedReader {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.pos == this.filled {
                this.pos = 0;
                this.filled = 0;
            }
            if this.remaining == 0 {
                while this.filled - this.pos < 5 {
                    if this.eof {
                        return Poll::Ready(Ok(()));
                    }
                    match this.poll_refill(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                        Poll::Ready(Ok(_)) => continue,
                    }
                }
                let p = this.pos;
                let len = u16::from_be_bytes([this.buf[p + 3], this.buf[p + 4]]) as usize;
                this.remaining = 5 + len;
                this.ensure_capacity(this.remaining);
            }
            if this.pos == this.filled {
                if this.eof {
                    return Poll::Ready(Ok(()));
                }
                match this.poll_refill(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                    Poll::Ready(Ok(_)) => continue,
                }
            }
            let avail = this.filled - this.pos;
            let take = std::cmp::min(avail, this.remaining);
            let take = std::cmp::min(take, out.remaining());
            out.put_slice(&this.buf[this.pos..this.pos + take]);
            this.pos += take;
            this.remaining -= take;
            if this.pos == this.filled {
                this.pos = 0;
                this.filled = 0;
            }
            return Poll::Ready(Ok(()));
        }
    }
}

impl AsyncWrite for RecordBoundedReader {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct SyncReadAdapter<'a, 'b> {
    io: &'a mut RecordBoundedReader,
    cx: &'a mut Context<'b>,
}

impl std::io::Read for SyncReadAdapter<'_, '_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut *self.io).poll_read(self.cx, &mut rb) {
            Poll::Ready(Ok(())) => Ok(rb.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

struct SyncWriteAdapter<'a, 'b> {
    io: &'a mut RecordBoundedReader,
    cx: &'a mut Context<'b>,
}

impl std::io::Write for SyncWriteAdapter<'_, '_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match Pin::new(&mut *self.io).poll_write(self.cx, buf) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match Pin::new(&mut *self.io).poll_flush(self.cx) {
            Poll::Ready(result) => result,
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

pub(crate) struct RealityClientStream {
    io: RecordBoundedReader,
    conn: rustls::ClientConnection,
    eof: bool,
    need_flush: bool,
    raw_read: bool,
    raw_write: bool,
    suppress_close_notify: bool,
    raw_prefix: Vec<u8>,
    raw_prefix_pos: usize,
}

impl RealityClientStream {
    async fn handshake(&mut self) -> io::Result<()> {
        futures_util::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut write_blocked = false;
            let mut read_blocked = false;
            let mut progressed = false;
            while self.conn.wants_write() {
                match self.write_io(cx) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                    }
                    Poll::Ready(Ok(_)) => {
                        self.need_flush = true;
                        progressed = true;
                    }
                    Poll::Pending => {
                        write_blocked = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if self.need_flush {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.need_flush = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => write_blocked = true,
                }
            }
            while !self.eof && self.conn.wants_read() && self.conn.is_handshaking() {
                match self.read_io(cx) {
                    Poll::Ready(Ok(0)) => {
                        self.eof = true;
                        progressed = true;
                    }
                    Poll::Ready(Ok(_)) => progressed = true,
                    Poll::Pending => {
                        read_blocked = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if !self.conn.is_handshaking() {
                // TLS 1.2 queues the final CCS/Finished after the peer's
                // Finished is processed; flush it before reporting success.
                while self.conn.wants_write() {
                    match self.write_io(cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                        }
                        Poll::Ready(Ok(_)) => self.need_flush = true,
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }
                if self.need_flush {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake eof",
                )));
            }
            if write_blocked || read_blocked {
                return Poll::Pending;
            }
            if progressed {
                continue;
            }
            return Poll::Pending;
        }
    }

    fn read_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let n = {
            let mut rd = SyncReadAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.read_tls(&mut rd) {
                Ok(n) => n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        };
        if let Err(err) = self.conn.process_new_packets() {
            let _ = self.write_io(cx);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
        }
        Poll::Ready(Ok(n))
    }

    fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut wr = SyncWriteAdapter {
            io: &mut self.io,
            cx,
        };
        match self.conn.write_tls(&mut wr) {
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            r => Poll::Ready(r),
        }
    }

    pub(crate) fn switch_to_raw_read(&mut self) -> bool {
        if self.raw_read {
            return true;
        }
        let mut prefix = Vec::new();
        loop {
            let mut tmp = [0u8; 4096];
            match self.conn.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => prefix.extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let buffered = self.io.take_buffered_input();
        prefix.extend_from_slice(&buffered);
        self.raw_prefix = prefix;
        self.raw_prefix_pos = 0;
        self.raw_read = true;
        true
    }

    pub(crate) fn switch_to_raw_write(&mut self) -> bool {
        self.raw_write = true;
        true
    }

    #[cfg(unix)]
    pub(crate) fn raw_tcp_stream_read(&self) -> Option<&tokio::net::TcpStream> {
        if !self.raw_read || self.raw_prefix_pos < self.raw_prefix.len() {
            return None;
        }
        self.io.tcp_stream_ref()
    }

    #[cfg(unix)]
    pub(crate) fn raw_tcp_stream_write(&self) -> Option<&tokio::net::TcpStream> {
        if !self.raw_write {
            return None;
        }
        self.io.tcp_stream_ref()
    }

    fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.raw_prefix_pos < self.raw_prefix.len() {
            let n = std::cmp::min(
                out.remaining(),
                self.raw_prefix.len() - self.raw_prefix_pos,
            );
            out.put_slice(&self.raw_prefix[self.raw_prefix_pos..self.raw_prefix_pos + n]);
            self.raw_prefix_pos += n;
            if self.raw_prefix_pos >= self.raw_prefix.len() {
                self.raw_prefix.clear();
                self.raw_prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        self.io.poll_read_inner(cx, out)
    }
}

impl AsyncRead for RealityClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.raw_read {
            return this.poll_read_raw(cx, out);
        }
        loop {
            match this.conn.reader().into_first_chunk() {
                Ok(chunk) => {
                    if chunk.is_empty() {
                        if this.eof {
                            return Poll::Ready(Ok(()));
                        }
                        if this.conn.wants_read() {
                            match this.read_io(cx) {
                                Poll::Ready(Ok(0)) => {
                                    this.eof = true;
                                    continue;
                                }
                                Poll::Ready(Ok(_)) => continue,
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    let n = std::cmp::min(out.remaining(), chunk.len());
                    out.put_slice(&chunk[..n]);
                    this.conn.reader().consume(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if this.eof {
                        return Poll::Ready(Ok(()));
                    }
                    if !this.conn.wants_read() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    match this.read_io(cx) {
                        Poll::Ready(Ok(0)) => {
                            this.eof = true;
                            continue;
                        }
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for RealityClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.raw_write {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        let mut pos = 0usize;
        while pos != buf.len() {
            let mut would_block = false;
            match this.conn.writer().write(&buf[pos..]) {
                Ok(n) => pos += n,
                Err(e) => return Poll::Ready(Err(e)),
            }
            while this.conn.wants_write() {
                match this.write_io(cx) {
                    Poll::Ready(Ok(0)) | Poll::Pending => {
                        would_block = true;
                        break;
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if pos == buf.len() {
                break;
            }
            return match (pos, would_block) {
                (0, true) => Poll::Pending,
                (n, true) => Poll::Ready(Ok(n)),
                (_, false) => continue,
            };
        }
        Poll::Ready(Ok(pos))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.raw_write {
            return Pin::new(&mut this.io).poll_flush(cx);
        }
        this.conn.writer().flush()?;
        while this.conn.wants_write() {
            match this.write_io(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.raw_write {
            return Poll::Ready(match std::task::ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                Err(e) => Err(e),
            });
        }
        this.conn.writer().flush()?;
        this.conn.send_close_notify();
        while this.conn.wants_write() {
            match this.write_io(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(match std::task::ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            Err(e) => Err(e),
        })
    }
}

pub(crate) struct RealityServerStream {
    io: RecordBoundedReader,
    conn: rustls::ServerConnection,
    eof: bool,
    need_flush: bool,
    raw_read: bool,
    raw_write: bool,
    raw_prefix: Vec<u8>,
    raw_prefix_pos: usize,
}

impl RealityServerStream {
    async fn handshake(&mut self) -> io::Result<()> {
        futures_util::future::poll_fn(|cx| self.poll_handshake(cx)).await
    }

    fn poll_handshake(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let mut write_blocked = false;
            let mut read_blocked = false;
            let mut progressed = false;
            while self.conn.wants_write() {
                match self.write_io(cx) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                    }
                    Poll::Ready(Ok(_)) => {
                        self.need_flush = true;
                        progressed = true;
                    }
                    Poll::Pending => {
                        write_blocked = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if self.need_flush {
                match Pin::new(&mut self.io).poll_flush(cx) {
                    Poll::Ready(Ok(())) => self.need_flush = false,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => write_blocked = true,
                }
            }
            while !self.eof && self.conn.wants_read() && self.conn.is_handshaking() {
                match self.read_io(cx) {
                    Poll::Ready(Ok(0)) => {
                        self.eof = true;
                        progressed = true;
                    }
                    Poll::Ready(Ok(_)) => progressed = true,
                    Poll::Pending => {
                        read_blocked = true;
                        break;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if !self.conn.is_handshaking() {
                // TLS 1.2 queues the final CCS/Finished after the peer's
                // Finished is processed; flush it before reporting success.
                while self.conn.wants_write() {
                    match self.write_io(cx) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                        }
                        Poll::Ready(Ok(_)) => self.need_flush = true,
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }
                if self.need_flush {
                    match Pin::new(&mut self.io).poll_flush(cx) {
                        Poll::Ready(Ok(())) => self.need_flush = false,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "tls handshake eof",
                )));
            }
            if write_blocked || read_blocked {
                return Poll::Pending;
            }
            if progressed {
                continue;
            }
            return Poll::Pending;
        }
    }

    fn read_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let n = {
            let mut rd = SyncReadAdapter {
                io: &mut self.io,
                cx,
            };
            match self.conn.read_tls(&mut rd) {
                Ok(n) => n,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return Poll::Pending,
                Err(e) => return Poll::Ready(Err(e)),
            }
        };
        if let Err(err) = self.conn.process_new_packets() {
            let _ = self.write_io(cx);
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, err)));
        }
        Poll::Ready(Ok(n))
    }

    fn write_io(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut wr = SyncWriteAdapter {
            io: &mut self.io,
            cx,
        };
        match self.conn.write_tls(&mut wr) {
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            r => Poll::Ready(r),
        }
    }

    pub(crate) fn switch_to_raw_read(&mut self) -> bool {
        if self.raw_read {
            return true;
        }
        let mut prefix = Vec::new();
        loop {
            let mut tmp = [0u8; 4096];
            match self.conn.reader().read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => prefix.extend_from_slice(&tmp[..n]),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        let buffered = self.io.take_buffered_input();
        prefix.extend_from_slice(&buffered);
        self.raw_prefix = prefix;
        self.raw_prefix_pos = 0;
        self.raw_read = true;
        true
    }

    pub(crate) fn switch_to_raw_write(&mut self) -> bool {
        self.raw_write = true;
        true
    }

    #[cfg(unix)]
    pub(crate) fn raw_tcp_stream_read(&self) -> Option<&tokio::net::TcpStream> {
        if !self.raw_read || self.raw_prefix_pos < self.raw_prefix.len() {
            return None;
        }
        self.io.tcp_stream_ref()
    }

    #[cfg(unix)]
    pub(crate) fn raw_tcp_stream_write(&self) -> Option<&tokio::net::TcpStream> {
        if !self.raw_write {
            return None;
        }
        self.io.tcp_stream_ref()
    }

    fn poll_read_raw(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.raw_prefix_pos < self.raw_prefix.len() {
            let n = std::cmp::min(
                out.remaining(),
                self.raw_prefix.len() - self.raw_prefix_pos,
            );
            out.put_slice(&self.raw_prefix[self.raw_prefix_pos..self.raw_prefix_pos + n]);
            self.raw_prefix_pos += n;
            if self.raw_prefix_pos >= self.raw_prefix.len() {
                self.raw_prefix.clear();
                self.raw_prefix_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        self.io.poll_read_inner(cx, out)
    }
}

impl AsyncRead for RealityServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.raw_read {
            return this.poll_read_raw(cx, out);
        }
        loop {
            match this.conn.reader().into_first_chunk() {
                Ok(chunk) => {
                    if chunk.is_empty() {
                        if this.eof {
                            return Poll::Ready(Ok(()));
                        }
                        if this.conn.wants_read() {
                            match this.read_io(cx) {
                                Poll::Ready(Ok(0)) => {
                                    this.eof = true;
                                    continue;
                                }
                                Poll::Ready(Ok(_)) => continue,
                                Poll::Pending => return Poll::Pending,
                                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            }
                        }
                        return Poll::Ready(Ok(()));
                    }
                    let n = std::cmp::min(out.remaining(), chunk.len());
                    out.put_slice(&chunk[..n]);
                    this.conn.reader().consume(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if this.eof {
                        return Poll::Ready(Ok(()));
                    }
                    if !this.conn.wants_read() {
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    match this.read_io(cx) {
                        Poll::Ready(Ok(0)) => {
                            this.eof = true;
                            continue;
                        }
                        Poll::Ready(Ok(_)) => continue,
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    }
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for RealityServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if this.raw_write {
            return Pin::new(&mut this.io).poll_write(cx, buf);
        }
        let mut pos = 0usize;
        while pos != buf.len() {
            let mut would_block = false;
            match this.conn.writer().write(&buf[pos..]) {
                Ok(n) => pos += n,
                Err(e) => return Poll::Ready(Err(e)),
            }
            while this.conn.wants_write() {
                match this.write_io(cx) {
                    Poll::Ready(Ok(0)) | Poll::Pending => {
                        would_block = true;
                        break;
                    }
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                }
            }
            if pos == buf.len() {
                break;
            }
            return match (pos, would_block) {
                (0, true) => Poll::Pending,
                (n, true) => Poll::Ready(Ok(n)),
                (_, false) => continue,
            };
        }
        Poll::Ready(Ok(pos))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.raw_write {
            return Pin::new(&mut this.io).poll_flush(cx);
        }
        this.conn.writer().flush()?;
        while this.conn.wants_write() {
            match this.write_io(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.raw_write {
            return Poll::Ready(match std::task::ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
                Err(e) => Err(e),
            });
        }
        this.conn.send_close_notify();
        while this.conn.wants_write() {
            match this.write_io(cx) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                }
                Poll::Ready(Ok(_)) => {}
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(match std::task::ready!(Pin::new(&mut this.io).poll_shutdown(cx)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            Err(e) => Err(e),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_layout_is_178_bytes() {
        let key = [1u8; 32];
        let pubkey = [2u8; 32];
        let cert = build_reality_cert(&key, &pubkey);
        assert_eq!(cert.len(), 178);
        let parsed = parse_reality_cert(&cert).unwrap();
        let (pk, sig) = (parsed.pubkey, parsed.sig);
        assert_eq!(pk, pubkey);
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&key).unwrap();
        mac.update(&pubkey);
        assert_eq!(sig.as_slice(), mac.finalize().into_bytes().as_slice());
    }

    #[test]
    fn record_buffer_tiers_follow_memory() {
        let mib = 1024u64 * 1024;
        let low = RecordReadBufferTier::for_memory_bytes(512 * mib);
        assert_eq!((low.initial_bytes, low.max_bytes), (8 * 1024, 32 * 1024));
        let one = RecordReadBufferTier::for_memory_bytes(1024 * mib);
        assert_eq!((one.initial_bytes, one.max_bytes), (8 * 1024, 32 * 1024));
        let mid = RecordReadBufferTier::for_memory_bytes(1536 * mib);
        assert_eq!((mid.initial_bytes, mid.max_bytes), (16 * 1024, 64 * 1024));
        let two = RecordReadBufferTier::for_memory_bytes(2048 * mib);
        assert_eq!((two.initial_bytes, two.max_bytes), (16 * 1024, 64 * 1024));
        let high = RecordReadBufferTier::for_memory_bytes(4096 * mib);
        assert_eq!((high.initial_bytes, high.max_bytes), (16 * 1024, 128 * 1024));
    }

    struct TestByteStream {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for TestByteStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let n = std::cmp::min(buf.remaining(), self.data.len() - self.pos);
            if n > 0 {
                buf.put_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for TestByteStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn record_bounded_reader_grows_within_tier_cap() {
        let mut raw = Vec::new();
        for i in 0..3u8 {
            let body = vec![i + 1; 12000];
            raw.extend_from_slice(&[0x17, 0x03, 0x03]);
            raw.extend_from_slice(&(body.len() as u16).to_be_bytes());
            raw.extend_from_slice(&body);
        }
        let tier = RecordReadBufferTier::for_memory_bytes(512 * 1024 * 1024);
        let stream = TestByteStream {
            data: raw.clone(),
            pos: 0,
        };
        let mut reader = RecordBoundedReader::with_tier(Box::new(stream), tier);
        let mut got = Vec::new();
        let mut out = [0u8; 997];
        let mut saw_growth = false;
        loop {
            let n = tokio::io::AsyncReadExt::read(&mut reader, &mut out)
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&out[..n]);
            assert!(reader.buf.len() <= tier.max_bytes);
            if reader.buf.len() > tier.initial_bytes {
                saw_growth = true;
            }
        }
        assert_eq!(got, raw);
        assert!(saw_growth);
    }

    #[test]
    fn decode_short_id_padding() {
        assert_eq!(decode_short_id("abcd").unwrap(), [0xab, 0xcd, 0, 0, 0, 0, 0, 0]);
        assert!(decode_short_id("zz").is_err());
        assert!(decode_short_id("001122334455667788").is_err());
    }
}
