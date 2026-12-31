use base64::Engine as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

const XRAY: &str = env!("CARGO_BIN_EXE_xray");

fn temp_dir(name: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "xray-rs-cli-{name}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str]) -> Output {
    Command::new(XRAY).args(args).output().expect("spawn xray")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn decode_pem_block(text: &str, label: &str) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text.find(&begin).unwrap_or_else(|| panic!("missing {begin}")) + begin.len();
    let stop = text[start..].find(&end).unwrap() + start;
    let b64: String = text[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64.as_bytes())
        .unwrap()
}

fn openssl_available() -> bool {
    Command::new("openssl")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn assert_cert_loadable(cert: &Path, key: &Path, ca: bool, extra_check: impl Fn(&str)) {
    if !openssl_available() {
        return;
    }
    let out = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(cert)
        .args(["-noout", "-text"])
        .output()
        .expect("run openssl x509");
    let text = stdout_str(&out);
    assert!(out.status.success(), "openssl x509 failed: {}", stderr_str(&out));
    if ca {
        assert!(text.contains("CA:TRUE"), "expected CA:TRUE in:\n{text}");
    } else {
        assert!(text.contains("CA:FALSE"), "expected CA:FALSE in:\n{text}");
    }
    extra_check(&text);
    let key_text = fs::read_to_string(key).unwrap();
    assert!(key_text.contains("-----BEGIN RSA PRIVATE KEY-----") || key_text.contains("-----BEGIN PRIVATE KEY-----"));
}

#[test]
fn tls_cert_cli_json_file_and_ca() {
    let dir = temp_dir("cert");
    let leaf_base = dir.join("leaf");
    let leaf_arg = leaf_base.to_string_lossy().to_string();
    let out = run(&[
        "tls",
        "cert",
        "-domain",
        "example.com",
        "-domain",
        "www.example.com",
        "-name",
        "Test Leaf",
        "-org",
        "Test Org",
        "-file",
        &leaf_arg,
        "-expire",
        "24h",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    let value: serde_json::Value = serde_json::from_str(&stdout_str(&out)).expect("json output");
    let cert_lines: Vec<String> = value["certificate"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let key_lines: Vec<String> = value["key"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    let cert_text = cert_lines.join("\n");
    let key_text = key_lines.join("\n");
    assert!(cert_text.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(key_text.contains("BEGIN RSA PRIVATE KEY"));
    let cert_der = decode_pem_block(&cert_text, "CERTIFICATE");
    assert!(cert_der.len() > 200);
    let cert_path = leaf_base.with_extension("crt");
    let key_path = leaf_base.with_extension("key");
    let file_cert = fs::read_to_string(&cert_path).unwrap();
    let file_key = fs::read_to_string(&key_path).unwrap();
    assert_eq!(file_cert.trim(), cert_text.trim());
    assert_eq!(file_key.trim(), key_text.trim());
    assert_cert_loadable(&cert_path, &key_path, false, |text| {
        assert!(text.contains("DNS:example.com"), "no example.com SAN:\n{text}");
        assert!(text.contains("DNS:www.example.com"), "no www SAN:\n{text}");
        assert!(text.contains("Test Leaf"), "no CN:\n{text}");
        assert!(text.contains("Test Org"), "no org:\n{text}");
    });

    let ca_base = dir.join("ca");
    let ca_arg = ca_base.to_string_lossy().to_string();
    let out = run(&[
        "tls",
        "cert",
        "-ca",
        "-domain",
        "ca.example.com",
        "-file",
        &ca_arg,
        "-json=false",
    ]);
    assert!(out.status.success(), "stderr: {}", stderr_str(&out));
    assert!(stdout_str(&out).is_empty());
    let ca_path = ca_base.with_extension("crt");
    let ca_key_path = ca_base.with_extension("key");
    assert_cert_loadable(&ca_path, &ca_key_path, true, |text| {
        assert!(text.contains("DNS:ca.example.com"), "no CA SAN:\n{text}");
    });

    let cfg_path = dir.join("config.json");
    let cfg = serde_json::json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "in",
            "listen": "127.0.0.1",
            "port": 18443,
            "protocol": "vless",
            "settings": {"clients": [{"id": "11111111-1111-1111-1111-111111111111", "flow": ""}], "decryption": "none"},
            "streamSettings": {
                "network": "tcp",
                "security": "tls",
                "tlsSettings": {"certificates": [{"certificateFile": cert_path.to_string_lossy(), "keyFile": key_path.to_string_lossy()}]}
            }
        }],
        "outbounds": [{"protocol": "freedom", "tag": "direct"}]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
    let out = run(&["run", "-test", "-c", &cfg_path.to_string_lossy()]);
    assert!(out.status.success(), "run -test failed: {}{}", stdout_str(&out), stderr_str(&out));
    assert!(stdout_str(&out).contains("Configuration OK."));

    let out = run(&["tls", "cert", "-bogus"]);
    assert!(!out.status.success());
    assert!(stderr_str(&out).contains("failed to generate TLS certificate"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tls_ech_cli_roundtrip_and_pem() {
    let out = run(&["tls", "ech", "-serverName", "custom.example.com"]);
    assert!(out.status.success());
    let text = stdout_str(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "ECH config list: ");
    let config_b64 = lines[1].to_string();
    assert_eq!(lines[2], "ECH server keys: ");
    let key_b64 = lines[3].to_string();
    let config_buffer = base64::engine::general_purpose::STANDARD
        .decode(config_b64.as_bytes())
        .unwrap();
    let key_buffer = base64::engine::general_purpose::STANDARD
        .decode(key_b64.as_bytes())
        .unwrap();
    assert_eq!(u16::from_be_bytes([config_buffer[0], config_buffer[1]]) as usize, config_buffer.len() - 2);
    let config_bytes = &config_buffer[2..];
    assert_eq!(u16::from_be_bytes([config_bytes[0], config_bytes[1]]), 0xfe0d);
    assert_eq!(
        u16::from_be_bytes([config_bytes[2], config_bytes[3]]) as usize,
        config_bytes.len() - 4
    );
    let key_len = u16::from_be_bytes([key_buffer[0], key_buffer[1]]) as usize;
    assert_eq!(key_len, 32);
    let cfg_len_off = 2 + key_len;
    let cfg_len = u16::from_be_bytes([key_buffer[cfg_len_off], key_buffer[cfg_len_off + 1]]) as usize;
    assert_eq!(cfg_len, config_bytes.len());
    assert_eq!(&key_buffer[cfg_len_off + 2..], config_bytes);
    assert!(config_bytes.windows("custom.example.com".len()).any(|w| w == b"custom.example.com"));

    let roundtrip = run(&["tls", "ech", "-i", &key_b64]);
    assert!(roundtrip.status.success());
    let rt_text = stdout_str(&roundtrip);
    let rt_lines: Vec<&str> = rt_text.lines().collect();
    assert_eq!(rt_lines[1], config_b64);
    assert_eq!(rt_lines[3], key_b64);

    let pem_out = run(&["tls", "ech", "-pem"]);
    assert!(pem_out.status.success());
    let pem_text = stdout_str(&pem_out);
    let pem_cfg = decode_pem_block(&pem_text, "ECH CONFIGS");
    let pem_key = decode_pem_block(&pem_text, "ECH KEYS");
    let pem_cfg_b64 = base64::engine::general_purpose::STANDARD.encode(&pem_cfg);
    let pem_key_b64 = base64::engine::general_purpose::STANDARD.encode(&pem_key);
    let pem_rt = run(&["tls", "ech", "-i", &pem_key_b64]);
    assert!(pem_rt.status.success());
    let pem_rt_text = stdout_str(&pem_rt);
    let pem_rt_lines: Vec<&str> = pem_rt_text.lines().collect();
    assert_eq!(pem_rt_lines[1], pem_cfg_b64);

    let bad = run(&["tls", "ech", "-i", "AAAA"]);
    assert!(bad.status.success());
    assert!(stdout_str(&bad).contains("Failed to decode ECHServerKeys"));
    assert!(stdout_str(&bad).contains("invalid length"));
}
