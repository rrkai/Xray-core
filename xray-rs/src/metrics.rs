use crate::app::App;
use serde_json::{json, Map, Value};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

pub struct MetricsConfig {
    pub tag: String,
    pub listen: String,
}

pub fn parse_metrics_config(value: &Value) -> Result<Option<MetricsConfig>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let Some(obj) = value.as_object() else {
        if value.as_str() == Some("") {
            return Ok(None);
        }
        return Err("metrics config must be an object".to_string());
    };
    let mut tag = obj
        .get("tag")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let listen = obj
        .get("listen")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if tag.is_empty() && listen.is_empty() {
        return Err("metrics must have a tag or listen address".to_string());
    }
    if tag.is_empty() {
        tag = "Metrics".to_string();
    }
    Ok(Some(MetricsConfig { tag, listen }))
}

fn stats_json(app: &App) -> Value {
    let mut root: Map<String, Value> = Map::new();
    for key in ["inbound", "outbound", "user"] {
        root.insert(key.to_string(), Value::Object(Map::new()));
    }
    for (name, value) in app.stats.all_counters() {
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() < 4 {
            continue;
        }
        let type_name = parts[0];
        let tag_or_user = parts[1];
        let direction = parts[3];
        if !root.contains_key(type_name) {
            root.insert(type_name.to_string(), Value::Object(Map::new()));
        }
        let Some(category) = root.get_mut(type_name).and_then(|v| v.as_object_mut()) else {
            continue;
        };
        let entry = category
            .entry(tag_or_user.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(obj) = entry.as_object_mut() {
            obj.insert(direction.to_string(), json!(value));
        }
    }
    Value::Object(root)
}

fn observatory_json(app: &App) -> Value {
    let configured = !app.config.observatory.is_null() || !app.config.burst_observatory.is_null();
    if !configured {
        return Value::Null;
    }
    let mut out: Map<String, Value> = Map::new();
    for (tag, s) in app.observatory.snapshot() {
        let mut obj = Map::new();
        if s.alive {
            obj.insert("alive".to_string(), json!(true));
        }
        if s.delay_ms != 0 {
            obj.insert("delay".to_string(), json!(s.delay_ms));
        }
        if !s.last_error.is_empty() {
            obj.insert("last_error_reason".to_string(), json!(s.last_error));
        }
        if !s.tag.is_empty() {
            obj.insert("outbound_tag".to_string(), json!(s.tag));
        }
        if s.last_seen_time != 0 {
            obj.insert("last_seen_time".to_string(), json!(s.last_seen_time));
        }
        if s.last_try_time != 0 {
            obj.insert("last_try_time".to_string(), json!(s.last_try_time));
        }
        if let Some(h) = s.health {
            let mut hp = Map::new();
            if h.all != 0 {
                hp.insert("all".to_string(), json!(h.all));
            }
            if h.fail != 0 {
                hp.insert("fail".to_string(), json!(h.fail));
            }
            if h.deviation_ms != 0.0 {
                hp.insert("deviation".to_string(), json!(h.deviation_ms.round() as i64));
            }
            if h.average_ms != 0.0 {
                hp.insert("average".to_string(), json!(h.average_ms.round() as i64));
            }
            if h.max_ms != 0.0 {
                hp.insert("max".to_string(), json!(h.max_ms.round() as i64));
            }
            if h.min_ms != 0.0 {
                hp.insert("min".to_string(), json!(h.min_ms.round() as i64));
            }
            obj.insert("health_ping".to_string(), Value::Object(hp));
        }
        out.insert(tag, Value::Object(obj));
    }
    Value::Object(out)
}

fn debug_vars_json(app: &App) -> Vec<u8> {
    let payload = json!({
        "cmdline": std::env::args().collect::<Vec<String>>(),
        "stats": stats_json(app),
        "observatory": observatory_json(app),
    });
    serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec())
}

pub fn is_routed_tag(app: &App, tag: &str) -> bool {
    match parse_metrics_config(&app.config.metrics) {
        Ok(Some(cfg)) => !tag.is_empty() && cfg.tag == tag,
        _ => false,
    }
}

pub async fn serve_routed_stream(
    app: Arc<App>,
    stream: crate::proxy::BoxedStream,
    prelude: Vec<u8>,
) {
    handle_http_generic(stream, app, prelude).await;
}

async fn handle_http(stream: tokio::net::TcpStream, app: Arc<App>) {
    handle_http_generic(stream, app, Vec::new()).await;
}

async fn handle_http_generic<S>(mut stream: S, app: Arc<App>, prefix: Vec<u8>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 8192];
    let mut filled = prefix.len().min(buf.len());
    buf[..filled].copy_from_slice(&prefix[..filled]);
    loop {
        if filled >= buf.len() {
            break;
        }
        if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        match tokio::time::timeout(
            std::time::Duration::from_secs(10),
            stream.read(&mut buf[filled..]),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                filled += n;
                if buf[..filled].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            _ => break,
        }
    }
    if filled == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..filled]);
    let first = req.lines().next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");
    let (status, content_type, body): (&str, &str, Vec<u8>) = if method != "GET" && method != "HEAD" {
        ("405 Method Not Allowed", "text/plain; charset=utf-8", b"Method Not Allowed\n".to_vec())
    } else if path == "/debug/vars" {
        (
            "200 OK",
            "application/json; charset=utf-8",
            debug_vars_json(&app),
        )
    } else if path == "/debug/pprof/" || path == "/debug/pprof" {
        (
            "200 OK",
            "text/plain; charset=utf-8",
            b"xray-rs runtime profile endpoint\n".to_vec(),
        )
    } else if path.starts_with("/debug/pprof/") {
        (
            "200 OK",
            "text/plain; charset=utf-8",
            Vec::new(),
        )
    } else {
        ("404 page not found", "text/plain; charset=utf-8", b"404 page not found\n".to_vec())
    };
    let head = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    if method != "HEAD" {
        let _ = stream.write_all(&body).await;
    }
    let _ = stream.shutdown().await;
}

pub async fn start(app: Arc<App>) -> Result<Option<JoinHandle<()>>, String> {
    let Some(cfg) = parse_metrics_config(&app.config.metrics)? else {
        return Ok(None);
    };
    if cfg.listen.is_empty() {
        crate::log_info!("Metrics outbound handler registered under tag '{}'", cfg.tag);
        return Ok(None);
    }
    let listener = tokio::net::TcpListener::bind(&cfg.listen)
        .await
        .map_err(|e| format!("failed to listen metrics on {}: {}", cfg.listen, e))?;
    crate::log_info!("Metrics server listening on {}", cfg.listen);
    let handle = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let app = app.clone();
                    tokio::spawn(async move {
                        handle_http(stream, app).await;
                    });
                }
                Err(e) => {
                    crate::log_warning!("metrics accept failed: {}", e);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    });
    Ok(Some(handle))
}
