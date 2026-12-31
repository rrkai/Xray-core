use crate::config::XrayConfig;
use crate::pb;
use base64::Engine;
use prost::Message;
use serde_json::{json, Map, Value};
use std::io::Read;

fn print_json(v: &Value) {
    use serde::Serialize;
    let mut buf = Vec::new();
    let mut ser = serde_json::Serializer::with_formatter(
        &mut buf,
        serde_json::ser::PrettyFormatter::with_indent(b"    "),
    );
    if v.serialize(&mut ser).is_ok() {
        if let Ok(s) = String::from_utf8(buf) {
            println!("{s}");
            return;
        }
    }
    println!("{v}");
}

fn convert_err(msg: &str) -> i32 {
    eprintln!("{msg}");
    1
}

fn load_input(arg: &str) -> Result<Vec<u8>, String> {
    if arg == "stdin:" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        return Ok(buf);
    }
    std::fs::read(arg).map_err(|e| format!("failed to load config: {e}"))
}

fn parse_pb_flags(args: &[String]) -> Result<(Option<String>, bool, bool, Vec<String>), String> {
    let mut outfile: Option<String> = None;
    let mut dump = false;
    let mut inject = false;
    let mut inputs = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            inputs.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            let raw = a.trim_start_matches('-');
            let (key, inline) = match raw.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (raw, None),
            };
            match key {
                "o" | "outpbfile" => {
                    let val = match inline {
                        Some(v) => v,
                        None => {
                            i += 1;
                            args.get(i)
                                .cloned()
                                .ok_or_else(|| format!("flag needs an argument: -{key}"))?
                        }
                    };
                    outfile = Some(val);
                }
                "d" | "debug" => {
                    dump = match inline {
                        Some(v) => matches!(v.as_str(), "true" | "1"),
                        None => true,
                    };
                }
                "t" | "type" => {
                    inject = match inline {
                        Some(v) => matches!(v.as_str(), "true" | "1"),
                        None => true,
                    };
                }
                _ => return Err(format!("flag provided but not defined: -{key}")),
            }
        } else {
            inputs.push(a.clone());
        }
        i += 1;
    }
    Ok((outfile, dump, inject, inputs))
}

fn inbound_proto_json(cfg: &pb::xray::core::InboundHandlerConfig, inject: bool) -> Value {
    let mut m = Map::new();
    if !cfg.tag.is_empty() {
        m.insert("tag".to_string(), json!(cfg.tag));
    }
    if let Some(t) = &cfg.receiver_settings {
        if !t.r#type.is_empty() || !t.value.is_empty() {
            let v = crate::proto_json::typed_to_json(&t.r#type, &t.value, inject)
                .unwrap_or_else(|| {
                    json!({ "type": t.r#type, "value": base64::engine::general_purpose::STANDARD.encode(&t.value) })
                });
            m.insert("receiverSettings".to_string(), v);
        }
    }
    if let Some(t) = &cfg.proxy_settings {
        if !t.r#type.is_empty() || !t.value.is_empty() {
            let v = crate::proto_json::typed_to_json(&t.r#type, &t.value, inject)
                .unwrap_or_else(|| {
                    json!({ "type": t.r#type, "value": base64::engine::general_purpose::STANDARD.encode(&t.value) })
                });
            m.insert("proxySettings".to_string(), v);
        }
    }
    Value::Object(m)
}

fn outbound_proto_json(cfg: &pb::xray::core::OutboundHandlerConfig, inject: bool) -> Value {
    let mut m = Map::new();
    if !cfg.tag.is_empty() {
        m.insert("tag".to_string(), json!(cfg.tag));
    }
    if let Some(t) = &cfg.sender_settings {
        if !t.r#type.is_empty() || !t.value.is_empty() {
            let v = crate::proto_json::typed_to_json(&t.r#type, &t.value, inject)
                .unwrap_or_else(|| {
                    json!({ "type": t.r#type, "value": base64::engine::general_purpose::STANDARD.encode(&t.value) })
                });
            m.insert("senderSettings".to_string(), v);
        }
    }
    if let Some(t) = &cfg.proxy_settings {
        if !t.r#type.is_empty() || !t.value.is_empty() {
            let v = crate::proto_json::typed_to_json(&t.r#type, &t.value, inject)
                .unwrap_or_else(|| {
                    json!({ "type": t.r#type, "value": base64::engine::general_purpose::STANDARD.encode(&t.value) })
                });
            m.insert("proxySettings".to_string(), v);
        }
    }
    if cfg.expire != 0 {
        m.insert("expire".to_string(), json!(cfg.expire));
    }
    if !cfg.comment.is_empty() {
        m.insert("comment".to_string(), json!(cfg.comment));
    }
    Value::Object(m)
}

fn config_to_json(cfg: &pb::xray::core::Config, inject: bool) -> Value {
    let mut m = Map::new();
    if !cfg.inbound.is_empty() {
        m.insert(
            "inbound".to_string(),
            Value::Array(cfg.inbound.iter().map(|c| inbound_proto_json(c, inject)).collect()),
        );
    }
    if !cfg.outbound.is_empty() {
        m.insert(
            "outbound".to_string(),
            Value::Array(cfg.outbound.iter().map(|c| outbound_proto_json(c, inject)).collect()),
        );
    }
    if !cfg.app.is_empty() {
        let apps: Vec<Value> = cfg
            .app
            .iter()
            .map(|t| {
                crate::proto_json::typed_to_json(&t.r#type, &t.value, inject).unwrap_or_else(|| {
                    json!({ "type": t.r#type, "value": base64::engine::general_purpose::STANDARD.encode(&t.value) })
                })
            })
            .collect();
        m.insert("app".to_string(), Value::Array(apps));
    }
    if !cfg.extension.is_empty() {
        let exts: Vec<Value> = cfg
            .extension
            .iter()
            .map(|t| {
                crate::proto_json::typed_to_json(&t.r#type, &t.value, inject).unwrap_or_else(|| {
                    json!({ "type": t.r#type, "value": base64::engine::general_purpose::STANDARD.encode(&t.value) })
                })
            })
            .collect();
        m.insert("extension".to_string(), Value::Array(exts));
    }
    Value::Object(m)
}

fn load_config_arg(arg: &str) -> Result<pb::xray::core::Config, String> {
    let data = load_input(arg)?;
    let is_pb = arg.ends_with(".pb") || arg.ends_with(".protobuf");
    if is_pb {
        return pb::xray::core::Config::decode(data.as_slice())
            .map_err(|e| format!("failed to load config: {e}"));
    }
    let value: Value = serde_json::from_slice(&data)
        .map_err(|e| format!("failed to load config: {e}"))?;
    let has_routing = value.get("routing").is_some();
    let cfg: XrayConfig = serde_json::from_value(value)
        .map_err(|e| format!("failed to load config: {e}"))?;
    let mut out = pb::xray::core::Config::default();
    for ib in &cfg.inbounds {
        out.inbound.push(crate::config_proto::inbound_handler_from_config(ib)?);
    }
    for ob in &cfg.outbounds {
        out.outbound.push(crate::config_proto::outbound_handler_from_config(ob)?);
    }
    out.app.extend(crate::config_proto::app_configs_to_proto(&cfg, has_routing)?);
    Ok(out)
}

fn merge_config(dst: &mut pb::xray::core::Config, src: pb::xray::core::Config) {
    dst.inbound.extend(src.inbound);
    dst.outbound.extend(src.outbound);
    dst.app.extend(src.app);
    dst.extension.extend(src.extension);
}

fn run_convert_pb(args: &[String]) -> i32 {
    let (opt_file, opt_dump, opt_type, inputs) = match parse_pb_flags(args) {
        Ok(v) => v,
        Err(e) => return convert_err(&e),
    };
    if let Some(f) = &opt_file {
        let ext = std::path::Path::new(f)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(ext.is_empty() || ext == "pb" || ext == "protobuf") {
            return convert_err("-outpbfile followed by a possible original config.");
        }
        println!("Output ProtoBuf file is  {f}");
    } else if !opt_dump {
        return convert_err("-outpbfile not specified");
    }
    if inputs.is_empty() {
        return convert_err("invalid config list length: 0");
    }
    let mut merged = pb::xray::core::Config::default();
    for arg in &inputs {
        match load_config_arg(arg) {
            Ok(cfg) => merge_config(&mut merged, cfg),
            Err(e) => return convert_err(&format!("failed to load config: {e}")),
        }
    }
    if opt_dump {
        print_json(&config_to_json(&merged, opt_type));
        return 0;
    }
    if let Some(f) = opt_file {
        let bytes = merged.encode_to_vec();
        if let Err(e) = std::fs::write(&f, bytes) {
            return convert_err(&format!("failed to create proto file: {e}"));
        }
    }
    0
}

fn run_convert_json(args: &[String]) -> i32 {
    let mut inject = false;
    let mut inputs = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            inputs.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            let raw = a.trim_start_matches('-');
            let (key, inline) = match raw.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (raw, None),
            };
            match key {
                "t" | "type" => {
                    inject = match inline {
                        Some(v) => matches!(v.as_str(), "true" | "1"),
                        None => true,
                    };
                }
                _ => return convert_err(&format!("flag provided but not defined: -{key}")),
            }
        } else {
            inputs.push(a.clone());
        }
        i += 1;
    }
    if inputs.is_empty() {
        return convert_err("empty input list");
    }
    let data = match load_input(&inputs[0]) {
        Ok(d) => d,
        Err(e) => return convert_err(&e),
    };
    let val: Value = match serde_json::from_slice(&data) {
        Ok(v) => v,
        Err(e) => return convert_err(&format!("failed to unmarshal config: {e}")),
    };
    let typ = val
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let value_b64 = val
        .get("value")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let bytes = match base64::engine::general_purpose::STANDARD.decode(value_b64.as_bytes()) {
        Ok(b) => b,
        Err(e) => return convert_err(&format!("failed to unmarshal config: {e}")),
    };
    match crate::proto_json::typed_to_json(&typ, &bytes, inject) {
        Some(v) => {
            print_json(&v);
            0
        }
        None => convert_err("marshal TypedMessage to json failed"),
    }
}

pub fn run_convert_command(args: &[String]) -> i32 {
    let Some(sub) = args.first().map(|s| s.as_str()) else {
        println!("xray convert provides tools to convert config.\n\nUsage:\n\n        xray convert <command> [arguments]\n\nThe commands are:\n\n        pb    Convert multiple json configs to protobuf\n        json  Convert typedMessage to json\n");
        return 0;
    };
    let rest = &args[1..];
    match sub {
        "pb" => run_convert_pb(rest),
        "json" => run_convert_json(rest),
        "help" | "-h" | "--help" => {
            println!("xray convert provides tools to convert config.\n\nUsage:\n\n        xray convert <command> [arguments]\n\nThe commands are:\n\n        pb    Convert multiple json configs to protobuf\n        json  Convert typedMessage to json\n");
            0
        }
        other => convert_err(&format!("unknown convert command: {other}")),
    }
}
