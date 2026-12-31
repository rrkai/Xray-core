use base64::Engine as _;
use chrono::{Datelike, TimeZone, Timelike, Utc};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use std::time::{SystemTime, UNIX_EPOCH};

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes = len.to_be_bytes();
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len() - 1);
        let mut out = Vec::with_capacity(1 + bytes.len() - start);
        out.push(0x80 | (bytes.len() - start) as u8);
        out.extend_from_slice(&bytes[start..]);
        out
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_seq(parts: Vec<Vec<u8>>) -> Vec<u8> {
    let mut content = Vec::new();
    for part in parts {
        content.extend_from_slice(&part);
    }
    der_tlv(0x30, &content)
}

fn der_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push((arcs[0] * 40 + arcs[1]) as u8);
    for &arc in &arcs[2..] {
        let mut tmp = [0u8; 5];
        let mut n = 0usize;
        let mut v = arc;
        loop {
            tmp[n] = (v & 0x7f) as u8;
            n += 1;
            v >>= 7;
            if v == 0 {
                break;
            }
        }
        for i in (0..n).rev() {
            let b = tmp[i];
            body.push(if i == 0 { b } else { b | 0x80 });
        }
    }
    der_tlv(0x06, &body)
}

fn der_uint(bytes: &[u8]) -> Vec<u8> {
    let mut start = 0usize;
    while start + 1 < bytes.len() && bytes[start] == 0 {
        start += 1;
    }
    let body = &bytes[start..];
    let mut content = Vec::with_capacity(body.len() + 1);
    if body[0] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(body);
    der_tlv(0x02, &content)
}

fn der_bool(v: bool) -> Vec<u8> {
    der_tlv(0x01, if v { &[0xff] } else { &[0x00] })
}

fn der_string_value(s: &str) -> Vec<u8> {
    let printable = !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, ' ' | '\'' | '(' | ')' | '+' | ',' | '-' | '.' | '/' | ':' | '=' | '?')
        });
    if printable {
        der_tlv(0x13, s.as_bytes())
    } else {
        der_tlv(0x0c, s.as_bytes())
    }
}

fn der_name(cn: &str, org: &str) -> Vec<u8> {
    let mut rdns = Vec::new();
    if !org.is_empty() {
        let atv = der_seq(vec![
            der_oid(&[2, 5, 4, 10]),
            der_string_value(org),
        ]);
        rdns.push(der_tlv(0x31, &atv));
    }
    if !cn.is_empty() {
        let atv = der_seq(vec![
            der_oid(&[2, 5, 4, 3]),
            der_string_value(cn),
        ]);
        rdns.push(der_tlv(0x31, &atv));
    }
    der_seq(rdns)
}

fn der_time(ts: i64) -> Vec<u8> {
    let dt = Utc
        .timestamp_opt(ts, 0)
        .single()
        .unwrap_or_else(|| Utc.timestamp_opt(0, 0).unwrap());
    if (1950..2050).contains(&dt.year()) {
        let text = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year() % 100,
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x17, text.as_bytes())
    } else {
        let text = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        );
        der_tlv(0x18, text.as_bytes())
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::new();
    out.push_str(&format!("-----BEGIN {label}-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_lines(pem: &str) -> Vec<String> {
    pem.trim()
        .lines()
        .map(|l| l.to_string())
        .collect()
}

pub struct GeneratedCert {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
    pub cert_pem: String,
    pub key_pem: String,
}

fn parse_duration_secs(s: &str) -> Result<i64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("invalid duration".to_string());
    }
    if s == "0" {
        return Ok(0);
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total = 0f64;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len()
            && (bytes[i].is_ascii_digit() || bytes[i] == b'.')
        {
            i += 1;
        }
        if i == start {
            return Err(format!("invalid duration: {s}"));
        }
        let num: f64 = s[start..i]
            .parse()
            .map_err(|_| format!("invalid duration: {s}"))?;
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let mult = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3600.0,
            _ => return Err(format!("unknown unit in duration: {s}")),
        };
        total += num * mult;
    }
    if !total.is_finite() {
        return Err(format!("invalid duration: {s}"));
    }
    Ok(total as i64)
}

pub fn generate_self_signed_cert(
    cn: &str,
    org: &str,
    domains: &[String],
    is_ca: bool,
    expire_secs: i64,
) -> Result<GeneratedCert, String> {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|e| format!("failed to generate self private key: {e}"))?;
    let keypair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .map_err(|e| format!("failed to load generated private key: {e}"))?;
    let pubkey = keypair.public_key().as_ref();
    if pubkey.len() != 65 {
        return Err("unexpected P-256 public key length".to_string());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let not_before = now - 3600;
    let not_after = now.saturating_add(expire_secs);
    let mut serial_bytes = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut serial_bytes);
    serial_bytes[0] &= 0x7f;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 1;
    }
    let sig_alg = der_seq(vec![der_oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let spki = der_seq(vec![
        der_seq(vec![
            der_oid(&[1, 2, 840, 10045, 2, 1]),
            der_oid(&[1, 2, 840, 10045, 3, 1, 7]),
        ]),
        der_tlv(
            0x03,
            &[&[0u8][..], pubkey].concat(),
        ),
    ]);
    let name = der_name(cn, org);
    let validity = der_seq(vec![der_time(not_before), der_time(not_after)]);

    let ext = |oid: &[u32], critical: bool, value: &[u8]| -> Vec<u8> {
        let mut parts = vec![der_oid(oid)];
        if critical {
            parts.push(der_bool(true));
        }
        parts.push(der_tlv(0x04, value));
        der_seq(parts)
    };
    let key_usage_bits: Vec<u8> = if is_ca {
        vec![0x03, 0x02, 0x02, 0xa4]
    } else {
        vec![0x03, 0x02, 0x05, 0xa0]
    };
    let mut extensions = vec![
        ext(&[2, 5, 29, 15], true, &key_usage_bits),
        ext(
            &[2, 5, 29, 37],
            false,
            &der_seq(vec![der_oid(&[1, 3, 6, 1, 5, 5, 7, 3, 1])]),
        ),
        ext(
            &[2, 5, 29, 19],
            true,
            &if is_ca {
                der_seq(vec![der_bool(true)])
            } else {
                der_seq(vec![])
            },
        ),
    ];
    if !domains.is_empty() {
        let mut names = Vec::new();
        for domain in domains {
            names.push(der_tlv(0x82, domain.as_bytes()));
        }
        extensions.push(ext(&[2, 5, 29, 17], false, &der_seq(names)));
    }
    let ext_wrapped = der_tlv(0xa3, &der_seq(extensions));
    let version = der_tlv(0xa0, &der_uint(&[2]));

    let tbs = der_seq(vec![
        version,
        der_uint(&serial_bytes),
        sig_alg.clone(),
        name.clone(),
        validity,
        name,
        spki,
        ext_wrapped,
    ]);
    let sig = keypair
        .sign(&rng, &tbs)
        .map_err(|e| format!("failed to sign certificate: {e}"))?;
    let sig_bits = der_tlv(0x03, &[&[0u8][..], sig.as_ref()].concat());
    let cert_der = der_seq(vec![tbs, sig_alg, sig_bits]);
    let key_der = pkcs8.as_ref().to_vec();
    let cert_pem = pem_encode("CERTIFICATE", &cert_der);
    let key_pem = pem_encode("RSA PRIVATE KEY", &key_der);
    Ok(GeneratedCert {
        cert_der,
        key_der,
        cert_pem,
        key_pem,
    })
}

struct CertArgs {
    domains: Vec<String>,
    common_name: String,
    organization: String,
    is_ca: bool,
    json_output: bool,
    file: String,
    expire: String,
}

fn parse_bool_value(v: &str) -> Option<bool> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "1" | "t" | "yes" | "y" => Some(true),
        "false" | "0" | "f" | "no" | "n" => Some(false),
        _ => None,
    }
}

fn flag_matches(arg: &str, name: &str) -> Option<Option<String>> {
    for prefix in ["--", "-"] {
        let key = format!("{prefix}{name}");
        if arg == key {
            return Some(None);
        }
        if let Some(v) = arg.strip_prefix(&format!("{key}=")) {
            return Some(Some(v.to_string()));
        }
    }
    None
}

fn parse_cert_args(args: &[String]) -> Result<CertArgs, String> {
    let mut out = CertArgs {
        domains: Vec::new(),
        common_name: "Xray Inc".to_string(),
        organization: "Xray Inc".to_string(),
        is_ca: false,
        json_output: true,
        file: String::new(),
        expire: "2160h".to_string(),
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if let Some(v) = flag_matches(a, "domain") {
            let v = match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -domain".to_string())?
                }
            };
            if v.is_empty() {
                return Err("empty value".to_string());
            }
            out.domains.push(v);
        } else if let Some(v) = flag_matches(a, "name") {
            out.common_name = match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -name".to_string())?
                }
            };
        } else if let Some(v) = flag_matches(a, "org") {
            out.organization = match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -org".to_string())?
                }
            };
        } else if let Some(v) = flag_matches(a, "file") {
            out.file = match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -file".to_string())?
                }
            };
        } else if let Some(v) = flag_matches(a, "expire") {
            out.expire = match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -expire".to_string())?
                }
            };
        } else if let Some(v) = flag_matches(a, "ca") {
            out.is_ca = match v {
                Some(v) => parse_bool_value(&v).ok_or_else(|| format!("invalid boolean value: {v}"))?,
                None => true,
            };
        } else if let Some(v) = flag_matches(a, "json") {
            out.json_output = match v {
                Some(v) => parse_bool_value(&v).ok_or_else(|| format!("invalid boolean value: {v}"))?,
                None => true,
            };
        } else if a == "--" {
            i += 1;
            break;
        } else if a.starts_with('-') {
            return Err(format!("flag provided but not defined: {a}"));
        } else {
            return Err(format!("unexpected argument: {a}"));
        }
        i += 1;
    }
    if i < args.len() {
        return Err(format!("unexpected argument: {}", args[i]));
    }
    Ok(out)
}

pub fn run_tls_cert(args: &[String]) -> i32 {
    let parsed = match parse_cert_args(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("failed to generate TLS certificate: {e}");
            return 1;
        }
    };
    let expire_secs = match parse_duration_secs(&parsed.expire) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("failed to generate TLS certificate: {e}");
            return 1;
        }
    };
    let generated = match generate_self_signed_cert(
        &parsed.common_name,
        &parsed.organization,
        &parsed.domains,
        parsed.is_ca,
        expire_secs,
    ) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("failed to generate TLS certificate: {e}");
            return 1;
        }
    };
    if parsed.json_output {
        let obj = serde_json::json!({
            "certificate": pem_lines(&generated.cert_pem),
            "key": pem_lines(&generated.key_pem),
        });
        match serde_json::to_string_pretty(&obj) {
            Ok(text) => {
                println!("{text}");
            }
            Err(e) => {
                eprintln!("failed to marshal certificate: {e}");
                return 1;
            }
        }
    }
    if !parsed.file.is_empty() {
        if let Err(e) = std::fs::write(format!("{}.crt", parsed.file), &generated.cert_pem) {
            eprintln!("failed to save file: {e}");
            return 1;
        }
        if let Err(e) = std::fs::write(format!("{}.key", parsed.file), &generated.key_pem) {
            eprintln!("failed to save file: {e}");
            return 1;
        }
    }
    0
}

fn ech_key_sets(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        if data.len() - off < 2 {
            return Err("invalid length".to_string());
        }
        let key_len = u16::from_be_bytes([data[off], data[off + 1]]) as usize;
        if data.len() - off < key_len + 4 {
            return Err("invalid length".to_string());
        }
        let config_len_off = off + 2 + key_len;
        let config_len =
            u16::from_be_bytes([data[config_len_off], data[config_len_off + 1]]) as usize;
        let total = 2 + key_len + 2 + config_len;
        if data.len() - off < total {
            return Err("invalid length".to_string());
        }
        let config_start = config_len_off + 2;
        out.push(data[config_start..config_start + config_len].to_vec());
        off += total;
    }
    Ok(out)
}

struct EchArgs {
    input: Option<String>,
    server_name: String,
    pem: bool,
}

fn parse_ech_args(args: &[String]) -> Result<EchArgs, String> {
    let mut out = EchArgs {
        input: None,
        server_name: "cloudflare-ech.com".to_string(),
        pem: false,
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if let Some(v) = flag_matches(a, "i") {
            out.input = Some(match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -i".to_string())?
                }
            });
        } else if let Some(v) = flag_matches(a, "serverName") {
            out.server_name = match v {
                Some(v) => v,
                None => {
                    i += 1;
                    args.get(i)
                        .cloned()
                        .ok_or_else(|| "flag needs an argument: -serverName".to_string())?
                }
            };
        } else if let Some(v) = flag_matches(a, "pem") {
            out.pem = match v {
                Some(v) => parse_bool_value(&v).ok_or_else(|| format!("invalid boolean value: {v}"))?,
                None => true,
            };
        } else if a.starts_with('-') {
            return Err(format!("flag provided but not defined: {a}"));
        } else {
            return Err(format!("unexpected argument: {a}"));
        }
        i += 1;
    }
    Ok(out)
}

pub fn run_tls_ech(args: &[String]) -> i32 {
    let parsed = match parse_ech_args(args) {
        Ok(v) => v,
        Err(e) => {
            println!("{e}");
            return 1;
        }
    };
    let (config_buffer, key_buffer) = if let Some(input) = parsed.input.as_deref() {
        let decoded = match base64::engine::general_purpose::STANDARD.decode(input.as_bytes()) {
            Ok(v) => v,
            Err(e) => {
                println!("Failed to decode ECHServerKeys: {e}");
                return 0;
            }
        };
        let configs = match ech_key_sets(&decoded) {
            Ok(v) => v,
            Err(e) => {
                println!("Failed to decode ECHServerKeys: {e}");
                return 0;
            }
        };
        let mut config_buffer = Vec::new();
        for cfg in configs {
            config_buffer.extend_from_slice(&(cfg.len() as u16).to_be_bytes());
            config_buffer.extend_from_slice(&cfg);
        }
        (config_buffer, decoded)
    } else {
        let mut priv_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut priv_key);
        let pub_key = crate::x25519::public_key(&priv_key);
        let name = parsed.server_name.as_bytes();
        let mut content = Vec::new();
        content.push(0u8); // config id
        content.extend_from_slice(&0x0020u16.to_be_bytes()); // X25519-HKDF-SHA256
        content.extend_from_slice(&(pub_key.len() as u16).to_be_bytes());
        content.extend_from_slice(&pub_key);
        let suites: [(u16, u16); 9] = [
            (1, 1),
            (1, 2),
            (1, 3),
            (2, 1),
            (2, 2),
            (2, 3),
            (3, 1),
            (3, 2),
            (3, 3),
        ];
        content.extend_from_slice(&((suites.len() * 4) as u16).to_be_bytes());
        for (kdf, aead) in suites {
            content.extend_from_slice(&kdf.to_be_bytes());
            content.extend_from_slice(&aead.to_be_bytes());
        }
        content.push(0u8); // max name length
        content.push(name.len().min(255) as u8);
        content.extend_from_slice(&name[..name.len().min(255)]);
        content.extend_from_slice(&0u16.to_be_bytes()); // extensions
        let mut config_bytes = Vec::new();
        config_bytes.extend_from_slice(&0xfe0du16.to_be_bytes());
        config_bytes.extend_from_slice(&(content.len() as u16).to_be_bytes());
        config_bytes.extend_from_slice(&content);
        let mut config_buffer = Vec::new();
        config_buffer.extend_from_slice(&(config_bytes.len() as u16).to_be_bytes());
        config_buffer.extend_from_slice(&config_bytes);
        let mut key_buffer = Vec::new();
        key_buffer.extend_from_slice(&(priv_key.len() as u16).to_be_bytes());
        key_buffer.extend_from_slice(&priv_key);
        key_buffer.extend_from_slice(&(config_bytes.len() as u16).to_be_bytes());
        key_buffer.extend_from_slice(&config_bytes);
        (config_buffer, key_buffer)
    };
    if parsed.pem {
        print!(
            "{}{}",
            pem_encode("ECH CONFIGS", &config_buffer),
            pem_encode("ECH KEYS", &key_buffer)
        );
    } else {
        let config_b64 = base64::engine::general_purpose::STANDARD.encode(&config_buffer);
        let key_b64 = base64::engine::general_purpose::STANDARD.encode(&key_buffer);
        print!("ECH config list: \n{config_b64}\nECH server keys: \n{key_b64}\n");
    }
    0
}
