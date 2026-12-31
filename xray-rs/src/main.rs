use std::io::Write as _;
use xray_rs::app::{validate_config, App};
use xray_rs::config::XrayConfig;
use xray_rs::{api, logging, log_info, CUSTOM_VERSION};

fn print_version() {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    println!(
        "{} (Xray, Penetrates Everything.) Custom (rust xray-rs {} {}/{})",
        CUSTOM_VERSION,
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        arch
    );
    println!("A unified platform for anti-censorship.");
}

fn print_help() {
    print_version();
    println!();
    println!("Xray is a platform for building proxies.");
    println!();
    println!("Usage:");
    println!();
    println!("\txray <command> [arguments]");
    println!();
    println!("The commands are:");
    println!();
    println!("\trun          Run Xray with config, the default command");
    println!("\tversion      Show current version of Xray");
    println!("\tapi          Call an API in an Xray process");
    println!("\ttls          TLS tools");
    println!("\tuuid         Generate UUIDv4 or UUIDv5 (VLESS)");
    println!("\tx25519       Generate key pair for X25519 key exchange (REALITY, VLESS Encryption)");
    println!("\twg           Generate key pair for X25519 key exchange (WireGuard)");
    println!("\tmldsa65      Generate key pair for ML-DSA-65 post-quantum signature (REALITY)");
    println!("\tmlkem768     Generate key pair for ML-KEM-768 post-quantum key exchange (VLESS Encryption)");
    println!("\tvlessenc     Generate decryption/encryption json pair (VLESS Encryption)");
    println!("\thelp         Show this help");
}

fn read_config(path: &str) -> Result<XrayConfig, String> {
    let data = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config {}: {}", path, e))?;
    serde_json::from_str::<XrayConfig>(&data)
        .map_err(|e| format!("failed to parse config {}: {}", path, e))
}

async fn run_with_config(path: &str, test_only: bool) -> i32 {
    let config = match read_config(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to start: {e}");
            return 1;
        }
    };
    if test_only {
        if let Err(e) = validate_config(&config) {
            eprintln!("Failed to start: {e}");
            return 1;
        }
        println!("Configuration OK.");
        return 0;
    }

    let level = logging::level_from_str(
        config.log.loglevel.as_deref().unwrap_or("warning"),
    );
    let access_log = match config.log.access.as_deref() {
        Some("none") => None,
        Some(path) => Some(path.to_string()),
        None if config.log.present => Some(String::new()),
        None => None,
    };
    logging::init(
        level,
        access_log,
        config.log.error.clone(),
        config.log.dns_log,
        config.log.mask_address.clone(),
    );

    let app = match App::build(config, Vec::new(), Vec::new()).await {
        Ok(app) => app,
        Err(e) => {
            eprintln!("Failed to start: {e}");
            return 1;
        }
    };
    let api_handle = if app.config.api.is_enabled() {
        match api::start_api(app.clone()).await {
            Ok(h) => Some(h),
            Err(e) => {
                eprintln!("Failed to start: {e}");
                return 1;
            }
        }
    } else {
        None
    };
    let metrics_handle = match xray_rs::metrics::start(app.clone()).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start: {e}");
            return 1;
        }
    };
    let geodata_handle = match xray_rs::geodata::start(app.clone()).await {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to start: {e}");
            return 1;
        }
    };

    log_info!("{} started.", CUSTOM_VERSION);

    wait_for_signal().await;
    log_info!("{} shutting down.", CUSTOM_VERSION);
    if let Some(h) = api_handle {
        h.abort();
    }
    if let Some(h) = metrics_handle {
        h.abort();
    }
    if let Some(h) = geodata_handle {
        h.abort();
    }
    0
}


fn b64_decode(s: &str, std: bool) -> Result<Vec<u8>, String> {
    use base64::Engine;
    if std {
        base64::engine::general_purpose::STANDARD
            .decode(s.as_bytes())
            .map_err(|e| e.to_string())
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s.as_bytes())
            .map_err(|e| e.to_string())
    }
}

fn b64_encode(data: &[u8], std: bool) -> String {
    use base64::Engine;
    if std {
        base64::engine::general_purpose::STANDARD.encode(data)
    } else {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
    }
}

fn curve25519_keygen(std_encoding: bool, input: Option<&str>) -> i32 {
    let mut private: [u8; 32] = if let Some(inp) = input {
        match b64_decode(inp, std_encoding) {
            Ok(v) if v.len() == 32 => {
                let mut a = [0u8; 32];
                a.copy_from_slice(&v);
                a
            }
            _ => {
                println!("Invalid length of X25519 private key.");
                return 0;
            }
        }
    } else {
        let mut a = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut a);
        a
    };
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let public = xray_rs::x25519::public_key(&private);
    let hash = xray_rs::proto::ss2022::blake3_hash_full(&public);
    println!("PrivateKey: {}", b64_encode(&private, std_encoding));
    println!("Password (PublicKey): {}", b64_encode(&public, std_encoding));
    println!("Hash32: {}", b64_encode(&hash, std_encoding));
    0
}

fn split_der_certs(data: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= data.len() {
        if data[pos] != 0x30 {
            break;
        }
        let b1 = data[pos + 1];
        let (len, header) = if b1 & 0x80 == 0 {
            (b1 as usize, 2usize)
        } else {
            let n = (b1 & 0x7f) as usize;
            if n == 0 || n > 4 || pos + 2 + n > data.len() {
                break;
            }
            let mut v = 0usize;
            for i in 0..n {
                v = (v << 8) | (data[pos + 2 + i] as usize);
            }
            (v, 2 + n)
        };
        let total = header + len;
        if pos + total > data.len() {
            break;
        }
        out.push(data[pos..pos + total].to_vec());
        pos += total;
    }
    out
}

fn extract_cert_der_list(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let mut certs = Vec::new();
    if data.windows(5).any(|w| w == b"BEGIN") {
        let begin = b"-----BEGIN CERTIFICATE-----";
        let end = b"-----END CERTIFICATE-----";
        let mut rest = data;
        loop {
            let Some(s) = rest.windows(begin.len()).position(|w| w == begin) else {
                break;
            };
            let after = &rest[s + begin.len()..];
            let Some(e) = after.windows(end.len()).position(|w| w == end) else {
                break;
            };
            let body: String = String::from_utf8_lossy(&after[..e])
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let der = b64_decode(&body, true)
                .map_err(|e| format!("Unable to decode certificate: {e}"))?;
            certs.push(der);
            rest = &after[e + end.len()..];
        }
    } else {
        certs = split_der_certs(data);
        if certs.is_empty() {
            return Err("Unable to parse certificates".to_string());
        }
    }
    if certs.is_empty() {
        return Err("No certificates found".to_string());
    }
    Ok(certs)
}

fn cert_sha256_hex(der: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn split_domain_port(input: &str) -> (String, u16) {
    if let Some(rest) = input.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            if let Some(p) = tail.strip_prefix(':') {
                if let Ok(port) = p.parse::<u16>() {
                    return (host.to_string(), port);
                }
            }
            return (host.to_string(), 443);
        }
    }
    if let Some((host, p)) = input.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (host.to_string(), port);
        }
    }
    (input.to_string(), 443)
}

fn der_tlv<'a>(data: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *data.get(*pos)?;
    let mut p = *pos + 1;
    let b = *data.get(p)?;
    p += 1;
    let len = if b & 0x80 == 0 {
        b as usize
    } else {
        let n = (b & 0x7f) as usize;
        if n == 0 || n > 4 || p + n > data.len() {
            return None;
        }
        let mut v = 0usize;
        for i in 0..n {
            v = (v << 8) | data[p + i] as usize;
        }
        p += n;
        v
    };
    if p + len > data.len() {
        return None;
    }
    *pos = p + len;
    Some((tag, &data[p..p + len]))
}

fn der_oid_to_string(bytes: &[u8]) -> Option<String> {
    let first = *bytes.first()?;
    let mut out = vec![(first / 40).to_string(), (first % 40).to_string()];
    let mut val: u128 = 0;
    for &b in &bytes[1..] {
        val = (val << 7) | (b & 0x7f) as u128;
        if b & 0x80 == 0 {
            out.push(val.to_string());
            val = 0;
        }
    }
    if val != 0 {
        return None;
    }
    Some(out.join("."))
}

fn der_alg_oid(alg: &[u8]) -> Option<String> {
    let mut p = 0usize;
    let (tag, oid) = der_tlv(alg, &mut p)?;
    if tag != 0x06 {
        return None;
    }
    der_oid_to_string(oid)
}

fn sig_alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "MD2-RSA",
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.2.840.113549.1.1.5" => "SHA1-RSA",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        "1.2.840.113549.1.1.10" => "RSAPSS",
        "1.2.840.10040.4.3" => "DSA-SHA1",
        "2.16.840.1.101.3.4.3.2" => "DSA-SHA256",
        "1.2.840.10045.4.1" => "ECDSA-SHA1",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.3.101.112" => "PureEd25519",
        "1.3.101.113" => "Ed25519ph",
        "1.3.101.114" => "Ed25519ctx",
        _ => oid,
    }
    .to_string()
}

fn pubkey_alg_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.10040.4.1" => "DSA",
        "1.2.840.10045.2.1" => "ECDSA",
        "1.3.101.112" => "Ed25519",
        _ => "UnknownPublicKeyAlgorithm",
    }
    .to_string()
}

fn x509_common_name(name: &[u8]) -> String {
    let mut p = 0usize;
    while p < name.len() {
        let Some((_, set)) = der_tlv(name, &mut p) else {
            break;
        };
        let mut sp = 0usize;
        while sp < set.len() {
            let Some((_, atv)) = der_tlv(set, &mut sp) else {
                break;
            };
            let mut ap = 0usize;
            let Some((ot, oid)) = der_tlv(atv, &mut ap) else {
                continue;
            };
            if ot == 0x06 && oid == [0x55, 0x04, 0x03] {
                if let Some((_, val)) = der_tlv(atv, &mut ap) {
                    return String::from_utf8_lossy(val).to_string();
                }
            }
        }
    }
    String::new()
}

struct CertInfo {
    sig_alg: String,
    pub_alg: String,
    common_name: String,
    dns_names: Vec<String>,
}

fn parse_cert_info(der: &[u8]) -> Option<CertInfo> {
    let mut p = 0usize;
    let (tag, cert) = der_tlv(der, &mut p)?;
    if tag != 0x30 {
        return None;
    }
    let mut cp = 0usize;
    let (_tbs_tag, tbs) = der_tlv(cert, &mut cp)?;
    let (_sig_tag, sig_alg) = der_tlv(cert, &mut cp)?;
    let sig_oid = der_alg_oid(sig_alg)?;

    let mut tp = 0usize;
    let (t0, _v0) = der_tlv(tbs, &mut tp)?;
    if t0 == 0xa0 {
        der_tlv(tbs, &mut tp)?;
    }
    let _sig = der_tlv(tbs, &mut tp)?;
    let _issuer = der_tlv(tbs, &mut tp)?;
    let _validity = der_tlv(tbs, &mut tp)?;
    let (_sub_tag, subject) = der_tlv(tbs, &mut tp)?;
    let (_spki_tag, spki) = der_tlv(tbs, &mut tp)?;

    let mut sp = 0usize;
    let (pk_alg_tag, pk_alg) = der_tlv(spki, &mut sp)?;
    if pk_alg_tag != 0x30 {
        return None;
    }
    let pk_oid = der_alg_oid(pk_alg)?;

    let mut dns_names = Vec::new();
    while tp < tbs.len() {
        let Some((tag, section)) = der_tlv(tbs, &mut tp) else {
            break;
        };
        if tag != 0xa3 {
            continue;
        }
        let mut ep = 0usize;
        let Some((_, ext_seq)) = der_tlv(section, &mut ep) else {
            continue;
        };
        let mut xp = 0usize;
        while xp < ext_seq.len() {
            let Some((_, ext)) = der_tlv(ext_seq, &mut xp) else {
                break;
            };
            let mut fp = 0usize;
            let Some((oid_tag, oid)) = der_tlv(ext, &mut fp) else {
                continue;
            };
            if oid_tag != 0x06 {
                continue;
            }
            let Some((mut vtag, mut val)) = der_tlv(ext, &mut fp) else {
                continue;
            };
            if vtag == 0x01 {
                let Some((t2, v2)) = der_tlv(ext, &mut fp) else {
                    continue;
                };
                vtag = t2;
                val = v2;
            }
            if oid == [0x55, 0x1d, 0x11] && vtag == 0x04 {
                let mut gp = 0usize;
                let Some((_, gn_seq)) = der_tlv(val, &mut gp) else {
                    continue;
                };
                let mut np = 0usize;
                while np < gn_seq.len() {
                    let Some((gt, gv)) = der_tlv(gn_seq, &mut np) else {
                        break;
                    };
                    if gt == 0x82 {
                        dns_names.push(String::from_utf8_lossy(gv).to_string());
                    }
                }
            }
        }
    }

    Some(CertInfo {
        sig_alg: sig_alg_name(&sig_oid),
        pub_alg: pubkey_alg_name(&pk_oid),
        common_name: x509_common_name(subject),
        dns_names,
    })
}

enum PrintRow {
    Kv(&'static str, String),
    Owned(String, String),
    Raw(String),
}

fn write_rows<W: std::io::Write>(w: &mut W, rows: &[PrintRow]) -> std::io::Result<()> {
    let max_width = rows
        .iter()
        .filter_map(|r| match r {
            PrintRow::Kv(label, _) => Some(label.len() + 1),
            PrintRow::Owned(label, _) => Some(label.len() + 1),
            PrintRow::Raw(_) => None,
        })
        .max()
        .unwrap_or(0);
    for r in rows {
        match r {
            PrintRow::Kv(label, val) => {
                let head = format!("{label}:");
                let pad = max_width + 2 - head.len();
                writeln!(w, "{}{}{}", head, " ".repeat(pad), val)?;
            }
            PrintRow::Owned(label, val) => {
                let head = format!("{label}:");
                let pad = max_width + 2 - head.len();
                writeln!(w, "{}{}{}", head, " ".repeat(pad), val)?;
            }
            PrintRow::Raw(text) => writeln!(w, "{text}")?,
        }
    }
    Ok(())
}

fn flush_rows(rows: &[PrintRow]) {
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    let _ = write_rows(&mut out, rows);
    let _ = out.flush();
}

fn print_tls_ping_result(r: &xray_rs::transport::TlsPingResult) {
    println!("Handshake succeeded");
    let mut rows: Vec<PrintRow> = Vec::new();
    rows.push(PrintRow::Kv("TLS Version", r.version.clone()));
    match &r.kx_group {
        Some(kx) => {
            let post_quantum = kx.eq_ignore_ascii_case("X25519MLKEM768");
            rows.push(PrintRow::Kv(
                "TLS Post-Quantum key exchange",
                format!("{} ({})", post_quantum, kx),
            ));
        }
        None => rows.push(PrintRow::Raw(
            "TLS Post-Quantum key exchange:  false (RSA Exchange)".to_string(),
        )),
    }
    let total: usize = r.certs.iter().map(|c| c.len()).sum();
    rows.push(PrintRow::Kv(
        "Certificate chain's total length",
        format!("{} (certs count: {})", total, r.certs.len()),
    ));
    let parsed: Vec<Option<CertInfo>> = r.certs.iter().map(|c| parse_cert_info(c)).collect();
    let mut leaf_idx: Option<usize> = None;
    let mut ca_indices: Vec<usize> = Vec::new();
    for (i, info) in parsed.iter().enumerate() {
        let has_dns = info.as_ref().map(|c| !c.dns_names.is_empty()).unwrap_or(false);
        if has_dns {
            leaf_idx = Some(i);
        } else {
            ca_indices.push(i);
        }
    }
    if let Some(idx) = leaf_idx {
        let leaf = &r.certs[idx];
        let info = parsed[idx].as_ref();
        if let Some(ci) = info {
            rows.push(PrintRow::Kv("Cert's signature algorithm", ci.sig_alg.clone()));
            rows.push(PrintRow::Kv("Cert's publicKey algorithm", ci.pub_alg.clone()));
        }
        rows.push(PrintRow::Kv("Cert's leaf SHA256", cert_sha256_hex(leaf)));
        for ci_idx in ca_indices {
            if Some(ci_idx) == leaf_idx {
                continue;
            }
            let ca = &r.certs[ci_idx];
            let cn = parsed[ci_idx]
                .as_ref()
                .map(|c| c.common_name.clone())
                .unwrap_or_default();
            rows.push(PrintRow::Owned(
                format!("Cert's CA <{}> SHA256", cn),
                cert_sha256_hex(ca),
            ));
        }
        let domains = info
            .map(|c| c.dns_names.as_slice())
            .unwrap_or(&[]);
        rows.push(PrintRow::Kv(
            "Cert's allowed domains",
            format!("[{}]", domains.join(" ")),
        ));
    }
    flush_rows(&rows);
}

async fn run_tls_command(args: &[String]) -> i32 {
    match args.first().map(|s| s.as_str()) {
        Some("hash") => {
            let mut cert = "fullchain.pem".to_string();
            let mut i = 1usize;
            while i < args.len() {
                if args[i] == "--cert" || args[i] == "-cert" {
                    i += 1;
                    if i < args.len() {
                        cert = args[i].clone();
                    }
                } else if let Some(v) = args[i].strip_prefix("--cert=") {
                    cert = v.to_string();
                }
                i += 1;
            }
            let data = match std::fs::read(&cert) {
                Ok(v) => v,
                Err(e) => {
                    println!("{e}");
                    return 0;
                }
            };
            let certs = match extract_cert_der_list(&data) {
                Ok(v) => v,
                Err(e) => {
                    println!("{e}");
                    return 0;
                }
            };
            let mut rows: Vec<PrintRow> = Vec::new();
            for (i, der) in certs.iter().enumerate() {
                let hash = cert_sha256_hex(der);
                if i == 0 {
                    rows.push(PrintRow::Kv("Leaf SHA256", hash));
                } else {
                    let cn = parse_cert_info(der)
                        .map(|c| c.common_name)
                        .unwrap_or_default();
                    rows.push(PrintRow::Owned(format!("CA <{cn}> SHA256"), hash));
                }
            }
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            let _ = write_rows(&mut out, &rows);
            let _ = out.flush();
            0
        }
        Some("cert") => xray_rs::tls_cli::run_tls_cert(&args[1..]),
        Some("ech") => xray_rs::tls_cli::run_tls_ech(&args[1..]),
        Some("ping") => {
            let mut ip_opt: Option<String> = None;
            let mut positional: Vec<String> = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                if args[i] == "-ip" || args[i] == "--ip" {
                    i += 1;
                    if i < args.len() {
                        ip_opt = Some(args[i].clone());
                    }
                } else if let Some(v) = args[i].strip_prefix("-ip=") {
                    ip_opt = Some(v.to_string());
                } else if !args[i].starts_with('-') {
                    positional.push(args[i].clone());
                }
                i += 1;
            }
            let Some(domain_with_port) = positional.first() else {
                println!("domain not specified");
                return 0;
            };
            let (domain, port) = split_domain_port(domain_with_port);
            println!("TLS ping:  {domain_with_port}");
            let ip = if let Some(ip_s) = ip_opt {
                match ip_s.parse::<std::net::IpAddr>() {
                    Ok(ip) => ip,
                    Err(_) => {
                        println!("invalid IP: {ip_s}");
                        return 0;
                    }
                }
            } else {
                match tokio::net::lookup_host((domain.as_str(), port)).await {
                    Ok(mut addrs) => match addrs.next() {
                        Some(a) => a.ip(),
                        None => {
                            println!("Failed to resolve IP: no address");
                            return 0;
                        }
                    },
                    Err(e) => {
                        println!("Failed to resolve IP: {e}");
                        return 0;
                    }
                }
            };
            println!("Using IP:  {ip}:{port}");
            println!("-------------------");
            println!("Pinging without SNI");
            match xray_rs::transport::tls_ping_handshake(ip, port, &domain, false).await {
                Ok(r) => print_tls_ping_result(&r),
                Err(e) => println!("Handshake failure:  {e}"),
            }
            println!("-------------------");
            println!("Pinging with SNI");
            match xray_rs::transport::tls_ping_handshake(ip, port, &domain, true).await {
                Ok(r) => print_tls_ping_result(&r),
                Err(e) => println!("Handshake failure:  {e}"),
            }
            println!("-------------------");
            println!("TLS ping finished");
            0
        }
        _ => {
            println!("xray tls provides tools for TLS.\n\nUsage:\n\n\txray tls <command> [arguments]\n\nThe commands are:\n\n\tcert         Generate TLS certificates\n\tech          Generate TLS-ECH certificates\n\tping         Ping the domain with TLS handshake\n\thash         Calculate TLS certificate hash.\n");
            0
        }
    }
}

fn run_extra_command(cmd: &str, args: &[String]) -> i32 {
    let mut input: Option<String> = None;
    let mut std_encoding = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--std-encoding" || a == "-std-encoding" {
            std_encoding = true;
        } else if a == "-i" || a == "--i" {
            i += 1;
            if i < args.len() {
                input = Some(args[i].clone());
            }
        } else if let Some(v) = a.strip_prefix("-i=") {
            input = Some(v.to_string());
        } else if let Some(v) = a.strip_prefix("--input=") {
            input = Some(v.to_string());
        }
        i += 1;
    }
    match cmd {
        "x25519" => curve25519_keygen(std_encoding, input.as_deref()),
        "wg" => curve25519_keygen(true, input.as_deref()),
        "uuid" => {
            if let Some(inp) = input {
                if inp.is_empty() {
                    println!("{}", uuid::Uuid::new_v4());
                } else if inp.len() > 30 {
                    println!("Input must be within 30 bytes.");
                } else {
                    use sha1::{Digest, Sha1};
                    let mut h = Sha1::new();
                    h.update([0u8; 16]);
                    h.update(inp.as_bytes());
                    let dig = h.finalize();
                    let mut b = [0u8; 16];
                    b.copy_from_slice(&dig[..16]);
                    b[6] = (b[6] & 0x0f) | 0x50;
                    b[8] = (b[8] & 0x3f) | 0x80;
                    println!("{}", uuid::Uuid::from_bytes(b).hyphenated());
                }
            } else {
                println!("{}", uuid::Uuid::new_v4());
            }
            0
        }
        "mlkem768" => {
            let seed: [u8; 64] = if let Some(inp) = input {
                match b64_decode(&inp, false) {
                    Ok(v) if v.len() == 64 => {
                        let mut s = [0u8; 64];
                        s.copy_from_slice(&v);
                        s
                    }
                    _ => {
                        println!("Invalid length of ML-KEM-768 seed.");
                        return 0;
                    }
                }
            } else {
                let mut s = [0u8; 64];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut s);
                s
            };
            let dk = match xray_rs::mlkem::DecapsulationKey768::from_seed(&seed) {
                Ok(d) => d,
                Err(e) => {
                    println!("{e}");
                    return 0;
                }
            };
            let client = dk.encapsulation_key().to_bytes();
            let hash = xray_rs::proto::ss2022::blake3_hash_full(&client);
            println!("Seed: {}", b64_encode(&seed, false));
            println!("Client: {}", b64_encode(&client, false));
            println!("Hash32: {}", b64_encode(&hash, false));
            0
        }
        "vlessenc" => {
            let mut xpriv = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut xpriv);
            xpriv[0] &= 248;
            xpriv[31] &= 127;
            xpriv[31] |= 64;
            let xpub = xray_rs::x25519::public_key(&xpriv);
            let xsk = b64_encode(&xpriv, false);
            let xpk = b64_encode(&xpub, false);
            let mut seed = [0u8; 64];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
            let dk = xray_rs::mlkem::DecapsulationKey768::from_seed(&seed).unwrap();
            let mpk = b64_encode(&dk.encapsulation_key().to_bytes(), false);
            let msk = b64_encode(&seed, false);
            println!("Choose one Authentication to use, do not mix them. Ephemeral key exchange is Post-Quantum safe anyway.\n");
            println!("Authentication: X25519, not Post-Quantum");
            println!("\"decryption\": \"mlkem768x25519plus.native.600s.{xsk}\"");
            println!("\"encryption\": \"mlkem768x25519plus.native.0rtt.{xpk}\"\n");
            println!("Authentication: ML-KEM-768, Post-Quantum");
            println!("\"decryption\": \"mlkem768x25519plus.native.600s.{msk}\"");
            println!("\"encryption\": \"mlkem768x25519plus.native.0rtt.{mpk}\"");
            0
        }
        "mldsa65" => {
            let seed: [u8; 32] = if let Some(inp) = input {
                match b64_decode(&inp, false) {
                    Ok(v) if v.len() == 32 => {
                        let mut s = [0u8; 32];
                        s.copy_from_slice(&v);
                        s
                    }
                    _ => {
                        println!("Invalid length of ML-DSA-65 seed.");
                        return 0;
                    }
                }
            } else {
                let mut s = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut s);
                s
            };
            let pk = xray_rs::mldsa::public_key_from_seed(&seed);
            println!("Seed: {}", b64_encode(&seed, false));
            println!("Verify: {}", b64_encode(&pk, false));
            0
        }
        _ => 1,
    }
}

async fn wait_for_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        if let Some(s) = sigterm.as_mut() {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = s.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(unix)]
fn raise_nofile_limit() {
    unsafe {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0
            && limit.rlim_cur < limit.rlim_max
        {
            limit.rlim_cur = limit.rlim_max;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
        }
    }
}

#[cfg(not(unix))]
fn raise_nofile_limit() {}

fn main() {
    raise_nofile_limit();
    let workers = std::env::var("XRAY_RS_WORKER_THREADS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1)
        });
    let event_interval = std::env::var("XRAY_RS_EVENT_INTERVAL")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(31);
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    builder
        .enable_all()
        .worker_threads(workers)
        .event_interval(event_interval)
        .thread_name("xray-rs-worker");
    let runtime = match builder.build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Failed to start runtime: {e}");
            std::process::exit(1);
        }
    };
    runtime.block_on(async_main());
}

async fn async_main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        let code = run_with_config("config.json", false).await;
        std::process::exit(code);
    }
    if args[0] == "tls" {
        let code = run_tls_command(&args[1..]).await;
        std::process::exit(code);
    }
    if args[0] == "api" {
        let code = xray_rs::cli_api::run_api_command(&args[1..]).await;
        std::process::exit(code);
    }
    if args[0] == "convert" {
        let code = xray_rs::cli_convert::run_convert_command(&args[1..]);
        std::process::exit(code);
    }
    if args[0] == "help" && args.get(1).map(|s| s.as_str()) == Some("api") {
        println!("xray api provides tools to manipulate Xray via its API.\n\nUsage:\n\n\txray api <command> [arguments]\n\nThe commands are:\n\n\tstats                  Retrieve statistics\n\tstatsquery            Query statistics\n\tstatssys              Retrieve system statistics\n\tlsi                    List inbounds\n\tlso                    List outbounds\n\trmi                    Remove inbounds\n\trmo                    Remove outbounds\n\tadu                    Add users to inbounds\n\trmu                    Remove users from inbounds\n\tinbounduser            Retrieve inbound user(s)\n\tinboundusercount       Retrieve inbound user count\n\tlsrules                List routing rules\n\trmrules                Remove routing rules by ruleTag\n\tbi                     Retrieve balancer information\n\tbo                     Override balancer\n\tstatsonline            Retrieve online session count\n\tstatsonlineiplist      Retrieve online IP list\n\tstatsgetallonlineusers Retrieve all online users\n");
        std::process::exit(0);
    }
    if args[0] == "help" && args.len() > 1 && args[1] == "tls" {
        let code = run_tls_command(&[]).await;
        std::process::exit(code);
    }
    if matches!(
        args[0].as_str(),
        "uuid" | "x25519" | "wg" | "mldsa65" | "mlkem768" | "vlessenc"
    ) {
        let code = run_extra_command(&args[0], &args[1..]);
        std::process::exit(code);
    }

    let mut config_path = "config.json".to_string();
    let mut test_only = false;
    let mut i = 0;
    let mut command: Option<String> = None;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "run" => {
                command = Some("run".to_string());
            }
            "version" => {
                command = Some("version".to_string());
            }
            "-version" | "--version" | "-v" => {
                print_version();
                return;
            }
            "help" | "-h" | "--help" => {
                command = Some("help".to_string());
            }
            "-test" | "--test" | "test" => {
                test_only = true;
            }
            "-c" | "-config" | "--config" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("missing config path after {}", a);
                    std::process::exit(1);
                }
                config_path = args[i].clone();
            }
            other => {
                if let Some(rest) = other.strip_prefix("-c=") {
                    config_path = rest.to_string();
                } else if let Some(rest) = other.strip_prefix("--config=") {
                    config_path = rest.to_string();
                } else if other.starts_with('-') {
                    eprintln!("unknown flag: {other}");
                    std::process::exit(1);
                } else if command.is_none() {
                    command = Some(other.to_string());
                }
            }
        }
        i += 1;
    }

    match command.as_deref() {
        Some("version") => {
            print_version();
            return;
        }
        Some("help") => {
            print_help();
            return;
        }
        Some("run") | None => {}
        Some("api") => {
            let code = xray_rs::cli_api::run_api_command(&args[1..]).await;
            std::process::exit(code);
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            std::process::exit(1);
        }
    }

    let code = run_with_config(&config_path, test_only).await;
    std::process::exit(code);
}
