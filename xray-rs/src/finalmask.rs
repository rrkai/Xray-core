use crate::proxy::BoxedStream;
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

#[derive(Clone, Debug, Default)]
pub struct FinalMaskSpec {
    pub tcp: Vec<TcpMask>,
    pub udp: Vec<UdpMask>,
    pub quic_params: Option<Value>,
}

#[derive(Clone, Debug)]
pub enum TcpMask {
    Fragment(FragmentConfig),
}

#[derive(Clone, Debug)]
pub enum UdpMask {
    Noise(NoiseConfig),
    Salamander(SalamanderConfig),
    MkcpLegacy(MkcpLegacyConfig),
}

#[derive(Clone, Debug)]
pub enum MkcpLegacyConfig {
    Original,
    Aes128Gcm { password: String },
    Header(MkcpHeader),
}

#[derive(Clone, Debug)]
pub enum MkcpHeader {
    Dns { header: Vec<u8> },
    Dtls,
    Srtp,
    Utp,
    Wechat,
    Wireguard,
}

#[derive(Clone, Debug)]
pub struct FragmentConfig {
    pub packets_from: i64,
    pub packets_to: i64,
    pub max_split_min: i64,
    pub max_split_max: i64,
    pub lengths_min: Vec<i64>,
    pub lengths_max: Vec<i64>,
    pub delays_min: Vec<i64>,
    pub delays_max: Vec<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct NoiseConfig {
    pub reset_min: i64,
    pub reset_max: i64,
    pub items: Vec<NoiseItem>,
}

#[derive(Clone, Debug, Default)]
pub struct NoiseItem {
    pub rand_min: i64,
    pub rand_max: i64,
    pub rand_range_min: i32,
    pub rand_range_max: i32,
    pub packet: Vec<u8>,
    pub delay_min: i64,
    pub delay_max: i64,
}

#[derive(Clone, Debug, Default)]
pub struct SalamanderConfig {
    pub password: String,
    pub packet_size_min: i32,
    pub packet_size_max: i32,
}

fn parse_i32_range(v: Option<&Value>, default: (i32, i32)) -> Result<(i32, i32), String> {
    let Some(v) = v else {
        return Ok(default);
    };
    if v.is_null() {
        return Ok(default);
    }
    if let Some(n) = v.as_i64() {
        let n = n as i32;
        return Ok((n, n));
    }
    if let Some(s) = v.as_str() {
        let t = s.trim();
        if t.is_empty() {
            return Ok(default);
        }
        if let Some((a, b)) = t.split_once('-') {
            if let (Ok(a), Ok(b)) = (a.trim().parse::<i32>(), b.trim().parse::<i32>()) {
                if a <= b {
                    return Ok((a, b));
                }
                return Ok((b, a));
            }
        }
        if let Ok(n) = t.parse::<i32>() {
            return Ok((n, n));
        }
        return Err(format!("invalid integer range '{s}'"));
    }
    Err("invalid integer range".to_string())
}

fn parse_packets_range(v: Option<&Value>) -> Result<(i64, i64), String> {
    let Some(v) = v else {
        return Ok((0, 0));
    };
    let Some(s) = v.as_str() else {
        return Ok((0, 0));
    };
    let t = s.trim();
    if t.is_empty() {
        return Ok((0, 0));
    }
    if t.eq_ignore_ascii_case("tlshello") {
        return Ok((0, 1));
    }
    let (a, b) = match t.split_once('-') {
        Some((a, b)) => (a.trim(), b.trim()),
        None => (t, t),
    };
    let from = a
        .parse::<i64>()
        .map_err(|_| format!("invalid packets range '{s}'"))?;
    let to = b
        .parse::<i64>()
        .map_err(|_| format!("invalid packets range '{s}'"))?;
    if from == 0 {
        return Err("PacketsFrom can't be 0".to_string());
    }
    if from <= to {
        Ok((from, to))
    } else {
        Ok((to, from))
    }
}

fn parse_byte_slice(v: Option<&Value>, typ: Option<&str>) -> Result<Vec<u8>, String> {
    let Some(v) = v else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    let t = typ.unwrap_or("array").trim().to_ascii_lowercase();
    match t.as_str() {
        "" | "array" => {
            if let Some(a) = v.as_array() {
                let mut out = Vec::with_capacity(a.len());
                for x in a {
                    let n = x
                        .as_u64()
                        .ok_or_else(|| "invalid byte array element".to_string())?;
                    if n > 255 {
                        return Err("byte array element out of range".to_string());
                    }
                    out.push(n as u8);
                }
                Ok(out)
            } else if let Some(s) = v.as_str() {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .map_err(|e| format!("invalid packet bytes: {e}"))
            } else {
                Err("invalid packet byte array".to_string())
            }
        }
        "str" => v
            .as_str()
            .map(|s| s.as_bytes().to_vec())
            .ok_or_else(|| "invalid packet string".to_string()),
        "hex" => {
            let s = v.as_str().ok_or_else(|| "invalid packet hex".to_string())?;
            crate::util::hex_decode(s.trim())
        }
        "base64" => {
            use base64::Engine;
            let s = v
                .as_str()
                .ok_or_else(|| "invalid packet base64".to_string())?;
            base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .map_err(|e| format!("invalid packet base64: {e}"))
        }
        other => Err(format!("unknown packet type '{other}'")),
    }
}

fn parse_fragment(settings: &Value) -> Result<FragmentConfig, String> {
    let obj = settings
        .as_object()
        .ok_or_else(|| "fragment settings must be an object".to_string())?;
    let (packets_from, packets_to) = parse_packets_range(obj.get("packets"))?;
    let mut lengths_min = Vec::new();
    let mut lengths_max = Vec::new();
    if let Some(arr) = obj.get("lengths").and_then(|v| v.as_array()) {
        for x in arr {
            let (a, b) = parse_i32_range(Some(x), (0, 0))?;
            lengths_min.push(a as i64);
            lengths_max.push(b as i64);
        }
    } else {
        let (a, b) = parse_i32_range(obj.get("length"), (0, 0))?;
        lengths_min.push(a as i64);
        lengths_max.push(b as i64);
    }
    if lengths_min.is_empty() || *lengths_min.last().unwrap() <= 0 {
        return Err("last lengths entry min can't be 0".to_string());
    }
    let mut delays_min = Vec::new();
    let mut delays_max = Vec::new();
    if let Some(arr) = obj.get("delays").and_then(|v| v.as_array()) {
        for x in arr {
            let (a, b) = parse_i32_range(Some(x), (0, 0))?;
            delays_min.push(a as i64);
            delays_max.push(b as i64);
        }
    } else {
        let (a, b) = parse_i32_range(obj.get("delay"), (0, 0))?;
        delays_min.push(a as i64);
        delays_max.push(b as i64);
    }
    if delays_min.is_empty() {
        delays_min.push(0);
        delays_max.push(0);
    }
    let (ms_min, ms_max) = parse_i32_range(obj.get("maxSplit"), (0, 0))?;
    Ok(FragmentConfig {
        packets_from,
        packets_to,
        max_split_min: ms_min as i64,
        max_split_max: ms_max as i64,
        lengths_min,
        lengths_max,
        delays_min,
        delays_max,
    })
}

fn parse_noise(settings: &Value) -> Result<NoiseConfig, String> {
    let obj = settings
        .as_object()
        .ok_or_else(|| "noise settings must be an object".to_string())?;
    let (reset_min, reset_max) = parse_i32_range(obj.get("reset"), (0, 0))?;
    let mut noise = NoiseConfig {
        reset_min: reset_min as i64,
        reset_max: reset_max as i64,
        items: Vec::new(),
    };
    if let Some(arr) = obj.get("noise").and_then(|v| v.as_array()) {
        for item in arr {
            let io = item
                .as_object()
                .ok_or_else(|| "noise item must be an object".to_string())?;
            let (rand_min, rand_max) = parse_i32_range(io.get("rand"), (0, 0))?;
            let (rr_min, rr_max) = parse_i32_range(io.get("randRange"), (0, 255))?;
            if rr_min < 0 || rr_max > 255 {
                return Err("invalid randRange".to_string());
            }
            let packet = parse_byte_slice(io.get("packet"), io.get("type").and_then(|v| v.as_str()))?;
            if !packet.is_empty() && rand_max > 0 {
                return Err("len(item.Packet) > 0 && len(item.Rand) > 0".to_string());
            }
            let (delay_min, delay_max) = parse_i32_range(io.get("delay"), (0, 0))?;
            noise.items.push(NoiseItem {
                rand_min: rand_min as i64,
                rand_max: rand_max as i64,
                rand_range_min: rr_min,
                rand_range_max: rr_max,
                packet,
                delay_min: delay_min as i64,
                delay_max: delay_max as i64,
            });
        }
    }
    Ok(noise)
}

fn parse_salamander(settings: &Value) -> Result<SalamanderConfig, String> {
    let obj = settings
        .as_object()
        .ok_or_else(|| "salamander settings must be an object".to_string())?;
    let password = obj
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let (a, b) = parse_i32_range(obj.get("packetSize"), (0, 0))?;
    if b > 0 && (a <= 0 || b > 2048) {
        return Err("gecko: invalid min/max packet size".to_string());
    }
    Ok(SalamanderConfig {
        password,
        packet_size_min: a,
        packet_size_max: b,
    })
}

fn build_mkcp_dns_header(domain: &str) -> Result<Vec<u8>, String> {
    let mut name = Vec::new();
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        name.push(0);
    } else {
        for label in trimmed.split('.') {
            if label.len() >= 64 {
                return Err("bad rdata".to_string());
            }
            if name.len() + 1 + label.len() > 255 {
                return Err("buffer size too small".to_string());
            }
            name.push(label.len() as u8);
            name.extend_from_slice(label.as_bytes());
        }
        name.push(0);
    }
    let mut header = Vec::with_capacity(12 + name.len() + 4);
    header.extend_from_slice(&[0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    header.extend_from_slice(&name);
    header.extend_from_slice(&[0, 1, 0, 1]);
    Ok(header)
}

fn parse_mkcp_legacy(settings: &Value) -> Result<MkcpLegacyConfig, String> {
    let obj = settings
        .as_object()
        .ok_or_else(|| "mkcp-legacy settings must be an object".to_string())?;
    let header = obj
        .get("header")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let value = obj
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if header.is_empty() {
        if value.is_empty() {
            return Ok(MkcpLegacyConfig::Original);
        }
        return Ok(MkcpLegacyConfig::Aes128Gcm { password: value });
    }
    match header.to_ascii_lowercase().as_str() {
        "dns" => {
            let domain = if value.is_empty() {
                "www.baidu.com".to_string()
            } else {
                value
            };
            Ok(MkcpLegacyConfig::Header(MkcpHeader::Dns {
                header: build_mkcp_dns_header(&domain)?,
            }))
        }
        "dtls" => Ok(MkcpLegacyConfig::Header(MkcpHeader::Dtls)),
        "srtp" => Ok(MkcpLegacyConfig::Header(MkcpHeader::Srtp)),
        "utp" => Ok(MkcpLegacyConfig::Header(MkcpHeader::Utp)),
        "wechat" => Ok(MkcpLegacyConfig::Header(MkcpHeader::Wechat)),
        "wireguard" => Ok(MkcpLegacyConfig::Header(MkcpHeader::Wireguard)),
        _ => Err(format!("invalid header {header}")),
    }
}

#[derive(Default)]
struct MkcpMaskMutableState {
    dtls_epoch: u16,
    dtls_length: u16,
    dtls_sequence: u32,
    srtp_header: u16,
    srtp_number: u16,
    wechat_sn: u32,
}

fn mkcp_header_size(header: &MkcpHeader) -> usize {
    match header {
        MkcpHeader::Dns { header } => header.len(),
        MkcpHeader::Dtls | MkcpHeader::Wechat => 13,
        MkcpHeader::Srtp | MkcpHeader::Utp | MkcpHeader::Wireguard => 4,
    }
}

fn mkcp_header_serialize(header: &MkcpHeader, state: &mut MkcpMaskMutableState) -> Vec<u8> {
    match header {
        MkcpHeader::Dns { header } => {
            let mut out = header.clone();
            let tx = rand::random::<u16>().to_be_bytes();
            if out.len() >= 2 {
                out[0] = tx[0];
                out[1] = tx[1];
            }
            out
        }
        MkcpHeader::Dtls => {
            let mut out = vec![0u8; 13];
            out[0] = 23;
            out[1] = 254;
            out[2] = 253;
            out[3] = (state.dtls_epoch >> 8) as u8;
            out[4] = state.dtls_epoch as u8;
            out[7] = (state.dtls_sequence >> 24) as u8;
            out[8] = (state.dtls_sequence >> 16) as u8;
            out[9] = (state.dtls_sequence >> 8) as u8;
            out[10] = state.dtls_sequence as u8;
            state.dtls_sequence = state.dtls_sequence.wrapping_add(1);
            out[11] = (state.dtls_length >> 8) as u8;
            out[12] = state.dtls_length as u8;
            state.dtls_length = state.dtls_length.wrapping_add(17);
            if state.dtls_length > 100 {
                state.dtls_length -= 50;
            }
            out
        }
        MkcpHeader::Srtp => {
            state.srtp_number = state.srtp_number.wrapping_add(1);
            let mut out = vec![0u8; 4];
            out[0..2].copy_from_slice(&state.srtp_header.to_be_bytes());
            out[2..4].copy_from_slice(&state.srtp_number.to_be_bytes());
            out
        }
        MkcpHeader::Utp => vec![0u8; 4],
        MkcpHeader::Wechat => {
            state.wechat_sn = state.wechat_sn.wrapping_add(1);
            let mut out = vec![0u8; 13];
            out[0] = 0xa1;
            out[1] = 0x08;
            out[2..6].copy_from_slice(&state.wechat_sn.to_be_bytes());
            out[6..13].copy_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            out
        }
        MkcpHeader::Wireguard => vec![0x04, 0x00, 0x00, 0x00],
    }
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash = 2166136261u32;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

fn mkcp_simple_seal(plain: &[u8]) -> Vec<u8> {
    let mut dst = vec![0u8; 6 + plain.len()];
    dst[4..6].copy_from_slice(&(plain.len() as u16).to_be_bytes());
    dst[6..].copy_from_slice(plain);
    let hash = fnv1a32(&dst[4..]);
    dst[0..4].copy_from_slice(&hash.to_be_bytes());
    let dst_len = dst.len();
    let xtra = 4 - dst_len % 4;
    if xtra != 4 {
        dst.resize(dst_len + xtra, 0);
    }
    for i in 4..dst.len() {
        dst[i] ^= dst[i - 4];
    }
    if xtra != 4 {
        dst.truncate(dst_len);
    }
    dst
}

fn mkcp_simple_open(cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.len() < 6 {
        return None;
    }
    let mut dst = cipher.to_vec();
    let dst_len = dst.len();
    let xtra = 4 - dst_len % 4;
    if xtra != 4 {
        dst.resize(dst_len + xtra, 0);
    }
    for i in (4..dst.len()).rev() {
        dst[i] ^= dst[i - 4];
    }
    if xtra != 4 {
        dst.truncate(dst_len);
    }
    let expected = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]);
    if expected != fnv1a32(&dst[4..]) {
        return None;
    }
    let length = u16::from_be_bytes([dst[4], dst[5]]) as usize;
    if dst.len() - 6 != length {
        return None;
    }
    Some(dst[6..].to_vec())
}

fn mkcp_aes_key(password: &str) -> [u8; 16] {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(password.as_bytes());
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

fn mkcp_aes_seal(password: &str, plain: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes128Gcm, Nonce};
    let key = mkcp_aes_key(password);
    let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
    let mut nonce_bytes = [0u8; 12];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plain)
        .ok()?;
    let mut out = Vec::with_capacity(12 + encrypted.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&encrypted);
    Some(out)
}

fn mkcp_aes_open(password: &str, data: &[u8]) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes128Gcm, Nonce};
    if data.len() < 12 + 16 {
        return None;
    }
    let key = mkcp_aes_key(password);
    let cipher = Aes128Gcm::new_from_slice(&key).ok()?;
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .ok()
}

impl FinalMaskSpec {
    pub fn from_json(value: Option<&Value>) -> Result<Option<Self>, String> {
        let Some(value) = value else {
            return Ok(None);
        };
        let Some(obj) = value.as_object() else {
            return Ok(None);
        };
        if obj.is_empty() {
            return Ok(None);
        }
        let mut spec = FinalMaskSpec::default();
        if let Some(tcp) = obj.get("tcp").and_then(|v| v.as_array()) {
            for m in tcp {
                let mo = m.as_object().ok_or_else(|| "finalmask tcp entry must be object".to_string())?;
                let ty = mo
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let settings = mo.get("settings").cloned().unwrap_or(Value::Object(Default::default()));
                match ty.as_str() {
                    "fragment" => spec.tcp.push(TcpMask::Fragment(parse_fragment(&settings)?)),
                    "" => return Err("finalmask tcp type is empty".to_string()),
                    other => {
                        return Err(format!(
                            "finalmask tcp type '{other}' is not supported yet"
                        ))
                    }
                }
            }
        }
        if let Some(udp) = obj.get("udp").and_then(|v| v.as_array()) {
            for m in udp {
                let mo = m.as_object().ok_or_else(|| "finalmask udp entry must be object".to_string())?;
                let ty = mo
                    .get("type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let settings = mo.get("settings").cloned().unwrap_or(Value::Object(Default::default()));
                match ty.as_str() {
                    "noise" => spec.udp.push(UdpMask::Noise(parse_noise(&settings)?)),
                    "salamander" => spec.udp.push(UdpMask::Salamander(parse_salamander(&settings)?)),
                    "mkcp-legacy" => spec.udp.push(UdpMask::MkcpLegacy(parse_mkcp_legacy(&settings)?)),
                    "" => return Err("finalmask udp type is empty".to_string()),
                    other => {
                        return Err(format!(
                            "finalmask udp type '{other}' is not supported yet"
                        ))
                    }
                }
            }
        }
        if let Some(qp) = obj.get("quicParams") {
            if qp.as_object().map(|o| !o.is_empty()).unwrap_or(false) {
                spec.quic_params = Some(qp.clone());
            }
        }
        if spec.tcp.is_empty() && spec.udp.is_empty() && spec.quic_params.is_none() {
            return Ok(None);
        }
        Ok(Some(spec))
    }
}

fn rand_i64_range(min: i64, max: i64) -> i64 {
    if max <= min {
        return min;
    }
    use rand::Rng;
    rand::thread_rng().gen_range(min..=max)
}

fn length_for_segment(cfg: &FragmentConfig, idx: usize) -> (i64, i64) {
    let i = if idx >= cfg.lengths_min.len() {
        cfg.lengths_min.len().saturating_sub(1)
    } else {
        idx
    };
    (
        cfg.lengths_min.get(i).copied().unwrap_or(0),
        cfg.lengths_max.get(i).copied().unwrap_or(0),
    )
}

fn delay_for_segment(cfg: &FragmentConfig, idx: usize) -> (i64, i64) {
    let i = if idx >= cfg.delays_min.len() {
        cfg.delays_min.len().saturating_sub(1)
    } else {
        idx
    };
    (
        cfg.delays_min.get(i).copied().unwrap_or(0),
        cfg.delays_max.get(i).copied().unwrap_or(0),
    )
}

async fn fragment_write<W: AsyncWrite + Unpin>(
    w: &mut W,
    cfg: &FragmentConfig,
    count: &mut u64,
    p: &[u8],
) -> std::io::Result<()> {
    *count += 1;
    if cfg.packets_from == 0 && cfg.packets_to == 1 {
        if *count != 1 || p.len() <= 5 || p[0] != 22 {
            return w.write_all(p).await;
        }
        let record_len = 5 + (((p[3] as usize) << 8) | p[4] as usize);
        if p.len() < record_len {
            return w.write_all(p).await;
        }
        let data = &p[5..record_len];
        let merge_hello = cfg.delays_max.len() == 1 && cfg.delays_max[0] == 0;
        let max_split = rand_i64_range(cfg.max_split_min, cfg.max_split_max);
        let mut split_num: i64 = 0;
        let mut from = 0usize;
        let mut merged = Vec::new();
        loop {
            let (lmin, lmax) = length_for_segment(cfg, split_num as usize);
            let mut to = from + rand_i64_range(lmin, lmax).max(0) as usize;
            if to > data.len() || (max_split > 0 && split_num + 1 >= max_split) {
                to = data.len();
            }
            if to <= from {
                to = (from + 1).min(data.len());
            }
            let l = to.saturating_sub(from);
            let mut rec = Vec::with_capacity(5 + l);
            rec.extend_from_slice(&p[..5]);
            rec[3] = (l >> 8) as u8;
            rec[4] = l as u8;
            rec.extend_from_slice(&data[from..to]);
            if merge_hello {
                merged.extend_from_slice(&rec);
            } else {
                w.write_all(&rec).await?;
                let (dmin, dmax) = delay_for_segment(cfg, split_num as usize);
                if dmax > 0 {
                    let ms = rand_i64_range(dmin, dmax);
                    if ms > 0 {
                        tokio::time::sleep(Duration::from_millis(ms as u64)).await;
                    }
                }
            }
            split_num += 1;
            from = to;
            if from >= data.len() {
                if !merged.is_empty() {
                    w.write_all(&merged).await?;
                }
                if p.len() > record_len {
                    w.write_all(&p[record_len..]).await?;
                }
                return Ok(());
            }
        }
    }
    if cfg.packets_from != 0
        && (*count < cfg.packets_from as u64 || *count > cfg.packets_to as u64)
    {
        return w.write_all(p).await;
    }
    let max_split = rand_i64_range(cfg.max_split_min, cfg.max_split_max);
    let mut split_num: i64 = 0;
    let mut from = 0usize;
    while from < p.len() {
        let (lmin, lmax) = length_for_segment(cfg, split_num as usize);
        let mut to = from + rand_i64_range(lmin, lmax).max(0) as usize;
        if to > p.len() || (max_split > 0 && split_num + 1 >= max_split) {
            to = p.len();
        }
        if to <= from {
            to = (from + 1).min(p.len());
        }
        w.write_all(&p[from..to]).await?;
        let (dmin, dmax) = delay_for_segment(cfg, split_num as usize);
        if dmax > 0 {
            let ms = rand_i64_range(dmin, dmax);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms as u64)).await;
            }
        }
        split_num += 1;
        from = to;
    }
    Ok(())
}

enum WriteMsg {
    Data(Vec<u8>),
    Flush(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<()>),
}

struct FragmentStream {
    rd: tokio::io::ReadHalf<BoxedStream>,
    tx: mpsc::UnboundedSender<WriteMsg>,
    pending_flush: Option<oneshot::Receiver<()>>,
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.rd).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.tx.send(WriteMsg::Data(buf.to_vec())).is_err() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "fragment writer task stopped",
            )));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pending_flush.is_none() {
            let (tx, rx) = oneshot::channel();
            if self.tx.send(WriteMsg::Flush(tx)).is_err() {
                return Poll::Ready(Ok(()));
            }
            self.pending_flush = Some(rx);
        }
        let rx = self.pending_flush.as_mut().unwrap();
        match Pin::new(rx).poll(cx) {
            Poll::Ready(_) => {
                self.pending_flush = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pending_flush.is_none() {
            let (tx, rx) = oneshot::channel();
            let _ = self.tx.send(WriteMsg::Shutdown(tx));
            self.pending_flush = Some(rx);
        }
        let rx = self.pending_flush.as_mut().unwrap();
        match Pin::new(rx).poll(cx) {
            Poll::Ready(_) => {
                self.pending_flush = None;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

fn wrap_fragment(stream: BoxedStream, cfg: FragmentConfig) -> BoxedStream {
    let (rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::unbounded_channel::<WriteMsg>();
    tokio::spawn(async move {
        let mut count: u64 = 0;
        while let Some(msg) = rx.recv().await {
            match msg {
                WriteMsg::Data(data) => {
                    if fragment_write(&mut wr, &cfg, &mut count, &data).await.is_err() {
                        break;
                    }
                }
                WriteMsg::Flush(ack) => {
                    let _ = wr.flush().await;
                    let _ = ack.send(());
                }
                WriteMsg::Shutdown(ack) => {
                    let _ = wr.shutdown().await;
                    let _ = ack.send(());
                    break;
                }
            }
        }
    });
    Box::new(FragmentStream {
        rd,
        tx,
        pending_flush: None,
    })
}

pub fn wrap_tcp_client(stream: BoxedStream, spec: &FinalMaskSpec) -> Result<BoxedStream, String> {
    let mut cur = stream;
    for mask in spec.tcp.iter().rev() {
        match mask {
            TcpMask::Fragment(cfg) => cur = wrap_fragment(cur, cfg.clone()),
        }
    }
    Ok(cur)
}

pub fn wrap_tcp_server(stream: BoxedStream, spec: &FinalMaskSpec) -> Result<BoxedStream, String> {
    wrap_tcp_client(stream, spec)
}

pub async fn noise_write_to(
    cfg: &NoiseConfig,
    mut send: impl FnMut(&[u8], Vec<u8>),
    payload: &[u8],
) -> usize {
    let mut total = 0;
    for item in &cfg.items {
        let pkt = if item.rand_max > 0 {
            let len = rand_i64_range(item.rand_min, item.rand_max).max(0) as usize;
            let mut b = vec![0u8; len];
            use rand::Rng;
            let mut rng = rand::thread_rng();
            let (a, c) = if item.rand_range_min <= item.rand_range_max {
                (item.rand_range_min as u8, item.rand_range_max as u8)
            } else {
                (item.rand_range_max as u8, item.rand_range_min as u8)
            };
            for x in &mut b {
                *x = if a == c { a } else { rng.gen_range(a..=c) };
            }
            b
        } else {
            item.packet.clone()
        };
        send(&pkt, pkt.clone());
        total += pkt.len();
        if item.delay_max > 0 {
            let ms = rand_i64_range(item.delay_min, item.delay_max);
            if ms > 0 {
                tokio::time::sleep(Duration::from_millis(ms as u64)).await;
            }
        }
    }
    send(payload, payload.to_vec());
    total + payload.len()
}

// BLAKE2b-256 (unkeyed) used by finalmask salamander.
fn blake2b_256(data: &[u8]) -> [u8; 32] {
    const IV: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    const SIGMA: [[usize; 16]; 12] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ];
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    fn compress(h: &mut [u64; 8], block: &[u8; 128], t: u128, last: bool) {
        let mut m = [0u64; 16];
        for i in 0..16 {
            m[i] = u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= t as u64;
        v[13] ^= (t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for r in 0..12 {
            let s = &SIGMA[r];
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }
    let mut h = IV;
    // outlen=32, keylen=0 -> parameter block word 0x01010020
    h[0] ^= 0x0101_0020;
    if data.is_empty() {
        compress(&mut h, &[0u8; 128], 0, true);
    } else {
        let blocks = if data.len() % 128 == 0 {
            data.len() / 128 - 1
        } else {
            data.len() / 128
        };
        let mut t: u128 = 0;
        for i in 0..blocks {
            let mut b = [0u8; 128];
            b.copy_from_slice(&data[i * 128..(i + 1) * 128]);
            t += 128;
            compress(&mut h, &b, t, false);
        }
        let rem_start = blocks * 128;
        let rem = &data[rem_start..];
        let mut b = [0u8; 128];
        b[..rem.len()].copy_from_slice(rem);
        t += rem.len() as u128;
        compress(&mut h, &b, t, true);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&h[i].to_le_bytes());
    }
    out
}

fn rand_between(from: i64, to: i64) -> i64 {
    if from == to {
        return from;
    }
    let (lo, hi) = if from > to { (to, from) } else { (from, to) };
    if hi <= lo {
        return lo;
    }
    use rand::Rng;
    rand::thread_rng().gen_range(lo..hi)
}

fn salamander_key(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(psk.len() + salt.len());
    input.extend_from_slice(psk);
    input.extend_from_slice(salt);
    blake2b_256(&input)
}

pub fn salamander_obfuscate(psk: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 8 + payload.len()];
    use rand::RngCore;
    rand::thread_rng().fill_bytes(&mut out[..8]);
    let key = salamander_key(psk, &out[..8]);
    for (i, b) in payload.iter().enumerate() {
        out[8 + i] = b ^ key[i % 32];
    }
    out
}

pub fn salamander_deobfuscate(psk: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() <= 8 {
        return None;
    }
    let key = salamander_key(psk, &data[..8]);
    let mut out = vec![0u8; data.len() - 8];
    for (i, b) in data[8..].iter().enumerate() {
        out[i] = b ^ key[i % 32];
    }
    Some(out)
}

const GECKO_FLAG_FRAGMENT: u8 = 0x80;
const GECKO_HEADER_SIZE: usize = 5;
const GECKO_MIN_CHUNKS: usize = 2;
const GECKO_MAX_CHUNKS: usize = 8;
const GECKO_REASSEMBLY_TTL: Duration = Duration::from_secs(8);
const GECKO_MAX_REASSEMBLY: usize = 4096;
const GECKO_MAX_PER_SOURCE: usize = 8;
const GECKO_DEFAULT_MIN_PACKET: usize = 512;
const GECKO_DEFAULT_MAX_PACKET: usize = 1200;

struct GeckoFrameHeader {
    pad_len: u16,
    msg_id: u8,
    chunk_idx: u8,
    total_chunks: u8,
}

struct GeckoReassemblyEntry {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    total: u8,
    deadline: std::time::Instant,
}

struct GeckoState {
    msg_id: u8,
    reassembly: std::collections::HashMap<(std::net::SocketAddr, u8), GeckoReassemblyEntry>,
    per_source: std::collections::HashMap<std::net::SocketAddr, usize>,
    last_gc: std::time::Instant,
}

impl GeckoState {
    fn new() -> Self {
        Self {
            msg_id: 0,
            reassembly: std::collections::HashMap::new(),
            per_source: std::collections::HashMap::new(),
            last_gc: std::time::Instant::now(),
        }
    }

    fn next_msg_id(&mut self) -> u8 {
        self.msg_id = self.msg_id.wrapping_add(1);
        self.msg_id
    }

    fn drop_entry(&mut self, key: (std::net::SocketAddr, u8)) {
        if self.reassembly.remove(&key).is_none() {
            return;
        }
        if let Some(count) = self.per_source.get_mut(&key.0) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&key.0);
            }
        }
    }

    fn evict_oldest(&mut self) {
        let Some(key) = self
            .reassembly
            .iter()
            .min_by_key(|(_, e)| e.deadline)
            .map(|(k, _)| *k)
        else {
            return;
        };
        self.drop_entry(key);
    }

    fn gc_expired(&mut self, now: std::time::Instant) {
        if now.duration_since(self.last_gc) < Duration::from_secs(1) {
            return;
        }
        self.last_gc = now;
        let expired: Vec<_> = self
            .reassembly
            .iter()
            .filter(|(_, e)| now > e.deadline)
            .map(|(k, _)| *k)
            .collect();
        for key in expired {
            self.drop_entry(key);
        }
    }

    fn accept_chunk(
        &mut self,
        addr: std::net::SocketAddr,
        h: &GeckoFrameHeader,
        payload: &[u8],
        now: std::time::Instant,
    ) -> Option<Vec<u8>> {
        let key = (addr, h.msg_id);
        if !self.reassembly.contains_key(&key) {
            if self.per_source.get(&addr).copied().unwrap_or(0) >= GECKO_MAX_PER_SOURCE {
                return None;
            }
            if self.reassembly.len() >= GECKO_MAX_REASSEMBLY {
                self.evict_oldest();
            }
            self.reassembly.insert(
                key,
                GeckoReassemblyEntry {
                    chunks: vec![None; h.total_chunks as usize],
                    received: 0,
                    total: h.total_chunks,
                    deadline: now + GECKO_REASSEMBLY_TTL,
                },
            );
            *self.per_source.entry(addr).or_insert(0) += 1;
        } else if self.reassembly.get(&key).map(|e| e.total) != Some(h.total_chunks) {
            return None;
        }
        let entry = self.reassembly.get_mut(&key)?;
        let idx = h.chunk_idx as usize;
        if idx >= entry.chunks.len() || entry.chunks[idx].is_some() {
            return None;
        }
        entry.chunks[idx] = Some(payload.to_vec());
        entry.received += 1;
        if entry.received < entry.total as usize {
            return None;
        }
        let entry = self.reassembly.remove(&key)?;
        if let Some(count) = self.per_source.get_mut(&addr) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_source.remove(&addr);
            }
        }
        let mut total = 0usize;
        for chunk in &entry.chunks {
            if let Some(c) = chunk {
                total += c.len();
            }
        }
        let mut out = Vec::with_capacity(total);
        for chunk in entry.chunks.into_iter().flatten() {
            out.extend_from_slice(&chunk);
        }
        Some(out)
    }
}

fn gecko_decode_frame(input: &[u8]) -> Option<(GeckoFrameHeader, &[u8])> {
    if input.len() < GECKO_HEADER_SIZE || input[0] & GECKO_FLAG_FRAGMENT == 0 {
        return None;
    }
    let h = GeckoFrameHeader {
        msg_id: input[1],
        chunk_idx: input[2] >> 4,
        total_chunks: input[2] & 0x0f,
        pad_len: u16::from_be_bytes([input[3], input[4]]),
    };
    if (h.total_chunks as usize) < GECKO_MIN_CHUNKS
        || (h.total_chunks as usize) > GECKO_MAX_CHUNKS
    {
        return None;
    }
    if h.chunk_idx >= h.total_chunks {
        return None;
    }
    let start = GECKO_HEADER_SIZE + h.pad_len as usize;
    if start > input.len() {
        return None;
    }
    Some((h, &input[start..]))
}

fn gecko_rand_intn(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    use rand::RngCore;
    let mut b = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut b);
    (u32::from_be_bytes(b) % n as u32) as usize
}

fn gecko_random_pad_len(min_pkt: usize, max_pkt: usize, chunk_len: usize) -> u16 {
    let base = 8 + GECKO_HEADER_SIZE + chunk_len;
    let lo = min_pkt.max(base);
    if lo > max_pkt {
        return 0;
    }
    (lo - base + gecko_rand_intn(max_pkt - lo + 1)) as u16
}

pub struct UdpMaskState {
    masks: Vec<UdpMask>,
    noise_map: std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>,
    gecko: Vec<std::sync::Mutex<GeckoState>>,
    mkcp_mutable: Vec<std::sync::Mutex<MkcpMaskMutableState>>,
}

impl UdpMaskState {
    pub fn new(masks: &[UdpMask]) -> Result<Self, String> {
        let mut gecko = Vec::with_capacity(masks.len());
        let mut mkcp_mutable = Vec::with_capacity(masks.len());
        for mask in masks {
            match mask {
                UdpMask::Salamander(cfg) => {
                    if cfg.password.as_bytes().len() < 4 {
                        return Err("salamander PSK must be at least 4 bytes".to_string());
                    }
                    if cfg.packet_size_max > 0
                        && (cfg.packet_size_min <= 0
                            || cfg.packet_size_min > cfg.packet_size_max
                            || cfg.packet_size_max > 2048)
                    {
                        return Err("gecko: invalid min/max packet size".to_string());
                    }
                }
                UdpMask::Noise(_) => {}
                UdpMask::MkcpLegacy(cfg) => {
                    if let MkcpLegacyConfig::Header(MkcpHeader::Dns { header }) = cfg {
                        if header.len() < 12 {
                            return Err("invalid dns header".to_string());
                        }
                    }
                }
            }
            gecko.push(std::sync::Mutex::new(GeckoState::new()));
            mkcp_mutable.push(std::sync::Mutex::new(MkcpMaskMutableState::default()));
        }
        Ok(Self {
            masks: masks.to_vec(),
            noise_map: std::sync::Mutex::new(std::collections::HashMap::new()),
            gecko,
            mkcp_mutable,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.masks.is_empty()
    }

    pub fn decode_incoming(&self, data: &[u8], peer: std::net::SocketAddr) -> Option<Vec<u8>> {
        let mut cur = data.to_vec();
        for (idx, mask) in self.masks.iter().enumerate().rev() {
            match mask {
                UdpMask::Salamander(cfg) => {
                    let decoded = salamander_deobfuscate(cfg.password.as_bytes(), &cur)?;
                    if cfg.packet_size_max > 0 {
                        if decoded.is_empty() {
                            return None;
                        }
                        if decoded[0] & GECKO_FLAG_FRAGMENT == 0 {
                            cur = decoded;
                        } else {
                            let (h, payload) = gecko_decode_frame(&decoded)?;
                            let now = std::time::Instant::now();
                            let mut st = self.gecko[idx].lock().unwrap();
                            st.gc_expired(now);
                            cur = st.accept_chunk(peer, &h, payload, now)?;
                        }
                    } else {
                        cur = decoded;
                    }
                }
                UdpMask::MkcpLegacy(cfg) => match cfg {
                    MkcpLegacyConfig::Original => {
                        cur = mkcp_simple_open(&cur)?;
                    }
                    MkcpLegacyConfig::Aes128Gcm { password } => {
                        cur = mkcp_aes_open(password, &cur)?;
                    }
                    MkcpLegacyConfig::Header(header) => {
                        let size = mkcp_header_size(header);
                        if cur.len() < size {
                            return None;
                        }
                        cur = cur[size..].to_vec();
                    }
                },
                UdpMask::Noise(_) => {}
            }
        }
        Some(cur)
    }

    pub async fn send_outgoing(
        &self,
        socket: &tokio::net::UdpSocket,
        dest: std::net::SocketAddr,
        connected: bool,
        payload: &[u8],
    ) -> std::io::Result<()> {
        self.send_idx(socket, dest, connected, 0, payload).await
    }

    fn send_idx<'a>(
        &'a self,
        socket: &'a tokio::net::UdpSocket,
        dest: std::net::SocketAddr,
        connected: bool,
        idx: usize,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = std::io::Result<()>> + Send + 'a>> {
        Box::pin(async move {
            if idx >= self.masks.len() {
                if connected {
                    socket.send(payload).await?;
                } else {
                    socket.send_to(payload, dest).await?;
                }
                return Ok(());
            }
            match &self.masks[idx] {
                UdpMask::Salamander(cfg) => {
                    if cfg.packet_size_max > 0 {
                        if payload.is_empty() {
                            return Ok(());
                        }
                        if payload[0] & GECKO_FLAG_FRAGMENT == 0 {
                            let encoded =
                                salamander_obfuscate(cfg.password.as_bytes(), payload);
                            return self
                                .send_idx(socket, dest, connected, idx + 1, &encoded)
                                .await;
                        }
                        let min_pkt = if cfg.packet_size_min == 0 {
                            GECKO_DEFAULT_MIN_PACKET
                        } else {
                            cfg.packet_size_min as usize
                        };
                        let max_pkt = if cfg.packet_size_max == 0 {
                            GECKO_DEFAULT_MAX_PACKET
                        } else {
                            cfg.packet_size_max as usize
                        };
                        let chunks = GECKO_MIN_CHUNKS + gecko_rand_intn(GECKO_MAX_CHUNKS - GECKO_MIN_CHUNKS + 1);
                        let chunk_size = payload.len() / chunks;
                        let msg_id = {
                            let mut st = self.gecko[idx].lock().unwrap();
                            st.next_msg_id()
                        };
                        for i in 0..chunks {
                            let start = i * chunk_size;
                            let end = if i < chunks - 1 {
                                start + chunk_size
                            } else {
                                payload.len()
                            };
                            let chunk = &payload[start..end];
                            let pad_len = gecko_random_pad_len(min_pkt, max_pkt, chunk.len());
                            let pad_len = pad_len as usize;
                            let mut frame =
                                vec![0u8; GECKO_HEADER_SIZE + pad_len + chunk.len()];
                            frame[0] = GECKO_FLAG_FRAGMENT;
                            frame[1] = msg_id;
                            frame[2] = ((i as u8) << 4) | ((chunks as u8) & 0x0f);
                            frame[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
                            if pad_len > 0 {
                                use rand::RngCore;
                                rand::thread_rng()
                                    .fill_bytes(&mut frame[5..5 + pad_len]);
                            }
                            frame[5 + pad_len..].copy_from_slice(chunk);
                            let encoded =
                                salamander_obfuscate(cfg.password.as_bytes(), &frame);
                            self.send_idx(socket, dest, connected, idx + 1, &encoded)
                                .await?;
                        }
                        return Ok(());
                    }
                    let encoded = salamander_obfuscate(cfg.password.as_bytes(), payload);
                    self.send_idx(socket, dest, connected, idx + 1, &encoded).await
                }
                UdpMask::MkcpLegacy(cfg) => match cfg {
                    MkcpLegacyConfig::Original => {
                        let encoded = mkcp_simple_seal(payload);
                        self.send_idx(socket, dest, connected, idx + 1, &encoded).await
                    }
                    MkcpLegacyConfig::Aes128Gcm { password } => {
                        let Some(encoded) = mkcp_aes_seal(password, payload) else {
                            return Ok(());
                        };
                        self.send_idx(socket, dest, connected, idx + 1, &encoded).await
                    }
                    MkcpLegacyConfig::Header(header) => {
                        let header_bytes = {
                            let mut st = self.mkcp_mutable[idx].lock().unwrap();
                            mkcp_header_serialize(header, &mut st)
                        };
                        let mut out =
                            Vec::with_capacity(header_bytes.len() + payload.len());
                        out.extend_from_slice(&header_bytes);
                        out.extend_from_slice(payload);
                        self.send_idx(socket, dest, connected, idx + 1, &out).await
                    }
                },
                UdpMask::Noise(cfg) => {
                    let key = dest.to_string();
                    let now = std::time::Instant::now();
                    let need = {
                        let map = self.noise_map.lock().unwrap();
                        match map.get(&key) {
                            None => true,
                            Some(t) => cfg.reset_max > 0 && now > *t,
                        }
                    };
                    if need {
                        for item in &cfg.items {
                            let pkt = if item.rand_max > 0 {
                                let len = rand_between(item.rand_min, item.rand_max).max(0) as usize;
                                let mut b = vec![0u8; len];
                                use rand::RngCore;
                                rand::thread_rng().fill_bytes(&mut b);
                                let (from, to) = if item.rand_range_min <= item.rand_range_max {
                                    (item.rand_range_min as u8, item.rand_range_max as u8)
                                } else {
                                    (item.rand_range_max as u8, item.rand_range_min as u8)
                                };
                                if (to as i32 - from as i32) != 255 {
                                    let span = (to as i32 - from as i32 + 1) as u8;
                                    for x in &mut b {
                                        *x = from.wrapping_add(*x % span);
                                    }
                                }
                                b
                            } else {
                                item.packet.clone()
                            };
                            self.send_idx(socket, dest, connected, idx + 1, &pkt).await?;
                            let ms = rand_between(item.delay_min, item.delay_max);
                            if ms > 0 {
                                tokio::time::sleep(Duration::from_millis(ms as u64)).await;
                            }
                        }
                    }
                    let reset_secs = rand_between(cfg.reset_min, cfg.reset_max).max(0) as u64;
                    self.noise_map
                        .lock()
                        .unwrap()
                        .insert(key, std::time::Instant::now() + Duration::from_secs(reset_secs));
                    self.send_idx(socket, dest, connected, idx + 1, payload).await
                }
            }
        })
    }
}

#[cfg(test)]
mod blake2_tests {
    #[test]
    fn blake2b_256_empty() {
        let out = super::blake2b_256(b"");
        let hex: String = out.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
    }

    #[test]
    fn blake2b_256_abc() {
        let out = super::blake2b_256(b"abc");
        let hex: String = out.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hex, "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    }
}
