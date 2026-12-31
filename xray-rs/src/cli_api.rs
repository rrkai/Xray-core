use crate::config::XrayConfig;
use crate::pb;
use base64::Engine;
use prost::Message as _;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Read;
use std::time::Duration;
use tonic::transport::{Channel, Endpoint};

use pb::xray::app::proxyman::command::handler_service_client::HandlerServiceClient;
use pb::xray::app::proxyman::command::*;
use pb::xray::app::router::command::routing_service_client::RoutingServiceClient;
use pb::xray::app::router::command::*;
use pb::xray::app::stats::command::stats_service_client::StatsServiceClient;
use pb::xray::app::stats::command::*;
use pb::xray::common::serial::TypedMessage;

struct ApiArgs {
    opts: HashMap<String, String>,
    bools: HashMap<String, bool>,
    pos: Vec<String>,
}

fn normalize_key(k: &str) -> String {
    match k {
        "s" | "server" => "server".to_string(),
        "t" | "timeout" => "timeout".to_string(),
        "r" | "remove" => "remove".to_string(),
        "b" | "balancer" => "balancer".to_string(),
        "tag" => "tag".to_string(),
        "email" => "email".to_string(),
        "name" => "name".to_string(),
        "pattern" => "pattern".to_string(),
        "isOnlyTags" | "is-only-tags" => "isOnlyTags".to_string(),
        "append" => "append".to_string(),
        "all" => "all".to_string(),
        "include-traffic" | "includeTraffic" => "include-traffic".to_string(),
        other => other.to_string(),
    }
}

fn parse_args(
    args: &[String],
    value_names: &[&str],
    bool_names: &[&str],
) -> Result<ApiArgs, String> {
    let mut out = ApiArgs {
        opts: HashMap::new(),
        bools: HashMap::new(),
        pos: Vec::new(),
    };
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            out.pos.extend(args[i + 1..].iter().cloned());
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            let raw = a.trim_start_matches('-');
            let (k, inline) = match raw.split_once('=') {
                Some((k, v)) => (k, Some(v.to_string())),
                None => (raw, None),
            };
            let key = normalize_key(k);
            if key == "json" || bool_names.contains(&key.as_str()) {
                let val = match inline {
                    Some(v) => matches!(v.as_str(), "true" | "1" | "yes"),
                    None => true,
                };
                out.bools.insert(key, val);
            } else if value_names.contains(&key.as_str()) || key == "server" || key == "timeout" {
                let val = match inline {
                    Some(v) => v,
                    None => {
                        i += 1;
                        args.get(i)
                            .cloned()
                            .ok_or_else(|| format!("missing value for -{k}"))?
                    }
                };
                out.opts.insert(key, val);
            } else {
                return Err(format!("unknown flag: {a}"));
            }
        } else {
            out.pos.push(a.clone());
        }
        i += 1;
    }
    Ok(out)
}

fn grpc_code_name(code: tonic::Code) -> &'static str {
    match code {
        tonic::Code::Ok => "OK",
        tonic::Code::Cancelled => "Canceled",
        tonic::Code::Unknown => "Unknown",
        tonic::Code::InvalidArgument => "InvalidArgument",
        tonic::Code::DeadlineExceeded => "DeadlineExceeded",
        tonic::Code::NotFound => "NotFound",
        tonic::Code::AlreadyExists => "AlreadyExists",
        tonic::Code::PermissionDenied => "PermissionDenied",
        tonic::Code::ResourceExhausted => "ResourceExhausted",
        tonic::Code::FailedPrecondition => "FailedPrecondition",
        tonic::Code::Aborted => "Aborted",
        tonic::Code::OutOfRange => "OutOfRange",
        tonic::Code::Unimplemented => "Unimplemented",
        tonic::Code::Internal => "Internal",
        tonic::Code::Unavailable => "Unavailable",
        tonic::Code::DataLoss => "DataLoss",
        tonic::Code::Unauthenticated => "Unauthenticated",
    }
}

fn grpc_err(e: tonic::Status) -> String {
    format!(
        "rpc error: code = {} desc = {}",
        grpc_code_name(e.code()),
        e.message()
    )
}

async fn connect(parsed: &ApiArgs) -> Result<Channel, String> {
    let server = parsed
        .opts
        .get("server")
        .cloned()
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let timeout = parsed
        .opts
        .get("timeout")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(3);
    let uri = if server.contains("://") {
        server.clone()
    } else {
        format!("http://{server}")
    };
    Endpoint::from_shared(uri)
        .map_err(|e| format!("invalid server address: {e}"))?
        .connect_timeout(Duration::from_secs(timeout.max(1)))
        .timeout(Duration::from_secs(timeout.max(1)))
        .connect()
        .await
        .map_err(|_| format!("failed to dial {server}"))
}

fn print_json(v: Value) {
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
    println!("{}", v);
}

fn stat_json(s: &Stat) -> Value {
    let mut m = serde_json::Map::new();
    if !s.name.is_empty() {
        m.insert("name".to_string(), json!(s.name));
    }
    if s.value != 0 {
        m.insert("value".to_string(), json!(s.value));
    }
    Value::Object(m)
}

fn typed_msg_json(tm: &Option<TypedMessage>) -> Value {
    match tm {
        Some(t) => crate::proto_json::typed_to_json(&t.r#type, &t.value, true).unwrap_or_else(|| {
            json!({
                "_TypedMessage_": t.r#type,
                "value": base64::engine::general_purpose::STANDARD.encode(&t.value),
            })
        }),
        None => Value::Null,
    }
}

fn insert_some(m: &mut serde_json::Map<String, Value>, key: &str, tm: &Option<TypedMessage>) {
    if let Some(t) = tm {
        if !t.r#type.is_empty() || !t.value.is_empty() {
            m.insert(key.to_string(), typed_msg_json(&Some(t.clone())));
        }
    }
}

fn user_json(u: &pb::xray::common::protocol::User) -> Value {
    let mut m = serde_json::Map::new();
    if u.level != 0 {
        m.insert("level".to_string(), json!(u.level));
    }
    if !u.email.is_empty() {
        m.insert("email".to_string(), json!(u.email));
    }
    insert_some(&mut m, "account", &u.account);
    Value::Object(m)
}

fn inbound_config_json(cfg: &pb::xray::core::InboundHandlerConfig) -> Value {
    let mut m = serde_json::Map::new();
    if !cfg.tag.is_empty() {
        m.insert("tag".to_string(), json!(cfg.tag));
    }
    insert_some(&mut m, "receiverSettings", &cfg.receiver_settings);
    insert_some(&mut m, "proxySettings", &cfg.proxy_settings);
    Value::Object(m)
}

fn outbound_config_json(cfg: &pb::xray::core::OutboundHandlerConfig) -> Value {
    let mut m = serde_json::Map::new();
    if !cfg.tag.is_empty() {
        m.insert("tag".to_string(), json!(cfg.tag));
    }
    if cfg.expire != 0 {
        m.insert("expire".to_string(), json!(cfg.expire));
    }
    if !cfg.comment.is_empty() {
        m.insert("comment".to_string(), json!(cfg.comment));
    }
    insert_some(&mut m, "senderSettings", &cfg.sender_settings);
    insert_some(&mut m, "proxySettings", &cfg.proxy_settings);
    Value::Object(m)
}

fn load_tags(args: &[String], kind: &str) -> Vec<String> {
    let mut tags = Vec::new();
    if args.is_empty() {
        return tags;
    }
    for arg in args {
        let path = arg.strip_prefix("file:").unwrap_or(arg);
        if let Ok(data) = std::fs::read_to_string(path) {
            if let Ok(v) = serde_json::from_str::<Value>(&data) {
                if let Some(arr) = v.get(kind).and_then(|x| x.as_array()) {
                    for item in arr {
                        if let Some(tag) = item.get("tag").and_then(|t| t.as_str()) {
                            tags.push(tag.to_string());
                        }
                    }
                    continue;
                }
                if let Some(tag) = v.get("tag").and_then(|t| t.as_str()) {
                    tags.push(tag.to_string());
                    continue;
                }
            }
        }
        tags.push(arg.clone());
    }
    tags
}

fn load_arg(arg: &str) -> Result<Vec<u8>, String> {
    if arg == "stdin:" {
        let mut buf = Vec::new();
        std::io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        return Ok(buf);
    }
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return Err(format!("http load is not supported in this build: {arg}"));
    }
    std::fs::read(arg).map_err(|e| format!("failed to load {arg}: {e}"))
}

fn parse_config_bytes(data: &[u8], arg: &str) -> Result<XrayConfig, String> {
    serde_json::from_slice::<XrayConfig>(data)
        .map_err(|e| format!("failed to decode {arg}: {e}"))
}

pub async fn run_api_command(args: &[String]) -> i32 {
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        println!("xray api provides tools to manipulate Xray via its API.\n\nUsage:\n\n\txray api <command> [arguments]\n");
        return 0;
    };
    let rest = &args[1..];
    let res: Result<(), String> = match cmd {
        "stats" => {
            let a = match parse_args(rest, &["name"], &["reset"]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = StatsServiceClient::new(ch);
                let name = a.opts.get("name").cloned().unwrap_or_default();
                let reset = *a.bools.get("reset").unwrap_or(&false);
                if name.is_empty() {
                    let resp = client
                        .query_stats(QueryStatsRequest {
                            pattern: String::new(),
                            reset,
                        })
                        .await
                        .map_err(|e| format!("failed to get stats: {}", grpc_err(e)))?
                        .into_inner();
                    let mut out = serde_json::Map::new();
                    if !resp.stat.is_empty() {
                        out.insert(
                            "stat".to_string(),
                            Value::Array(resp.stat.iter().map(stat_json).collect()),
                        );
                    }
                    print_json(Value::Object(out));
                } else {
                    let resp = client
                        .get_stats(GetStatsRequest { name, reset })
                        .await
                        .map_err(|e| format!("failed to get stats: {}", grpc_err(e)))?
                        .into_inner();
                    print_json(json!({"stat": resp.stat.as_ref().map(stat_json)}));
                }
                Ok(())
            }
            .await
        }
        "statsquery" => {
            let a = match parse_args(rest, &["pattern"], &["reset"]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = StatsServiceClient::new(ch);
                let resp = client
                    .query_stats(QueryStatsRequest {
                        pattern: a.opts.get("pattern").cloned().unwrap_or_default(),
                        reset: *a.bools.get("reset").unwrap_or(&false),
                    })
                    .await
                    .map_err(|e| format!("failed to query stats: {}", grpc_err(e)))?
                    .into_inner();
                let mut out = serde_json::Map::new();
                if !resp.stat.is_empty() {
                    out.insert(
                        "stat".to_string(),
                        Value::Array(resp.stat.iter().map(stat_json).collect()),
                    );
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await
        }
        "statssys" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = StatsServiceClient::new(ch);
                let r = client
                    .get_sys_stats(SysStatsRequest {})
                    .await
                    .map_err(|e| format!("failed to get sys stats: {}", grpc_err(e)))?
                    .into_inner();
                let mut out = serde_json::Map::new();
                for (k, v) in [
                    ("NumGoroutine", r.num_goroutine as u64),
                    ("NumGC", r.num_gc as u64),
                    ("Alloc", r.alloc),
                    ("TotalAlloc", r.total_alloc),
                    ("Sys", r.sys),
                    ("Mallocs", r.mallocs),
                    ("Frees", r.frees),
                    ("LiveObjects", r.live_objects),
                    ("PauseTotalNs", r.pause_total_ns),
                    ("Uptime", r.uptime as u64),
                ] {
                    if v != 0 {
                        out.insert(k.to_string(), json!(v));
                    }
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await,
        },
        "lsi" => {
            let a = match parse_args(rest, &["isOnlyTags"], &[]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let only = a
                    .opts
                    .get("isOnlyTags")
                    .map(|v| v == "true" || v == "1")
                    .unwrap_or(false);
                let r = client
                    .list_inbounds(ListInboundsRequest {
                        is_only_tags: only,
                    })
                    .await
                    .map_err(|e| format!("failed to list inbounds: {}", grpc_err(e)))?
                    .into_inner();
                let list: Vec<Value> = r
                    .inbounds
                    .iter()
                    .map(|c| {
                        if only {
                            json!({"tag": c.tag})
                        } else {
                            inbound_config_json(c)
                        }
                    })
                    .collect();
                let mut out = serde_json::Map::new();
                if !list.is_empty() {
                    out.insert("inbounds".to_string(), Value::Array(list));
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await
        }
        "lso" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let r = client
                    .list_outbounds(ListOutboundsRequest {})
                    .await
                    .map_err(|e| format!("failed to list outbounds: {}", grpc_err(e)))?
                    .into_inner();
                let list: Vec<Value> = r.outbounds.iter().map(outbound_config_json).collect();
                let mut out = serde_json::Map::new();
                if !list.is_empty() {
                    out.insert("outbounds".to_string(), Value::Array(list));
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await,
        },
        "rmi" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let tags = load_tags(&a.pos, "inbounds");
                if tags.is_empty() {
                    return Err("no inbound to remove".to_string());
                }
                println!("removing inbounds: [{}]", tags.join(" "));
                for tag in tags {
                    println!("removing: {tag}");
                    client
                        .remove_inbound(RemoveInboundRequest { tag: tag.clone() })
                        .await
                        .map_err(|e| format!("failed to remove inbound: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                Ok(())
            }
            .await,
        },
        "rmo" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let tags = load_tags(&a.pos, "outbounds");
                if tags.is_empty() {
                    return Err("no outbound to remove".to_string());
                }
                for tag in tags {
                    println!("removing: {tag}");
                    client
                        .remove_outbound(RemoveOutboundRequest { tag: tag.clone() })
                        .await
                        .map_err(|e| format!("failed to remove outbound: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                Ok(())
            }
            .await,
        },
        "inbounduser" => {
            let a = match parse_args(rest, &["tag", "email"], &[]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let r = client
                    .get_inbound_users(GetInboundUserRequest {
                        tag: a.opts.get("tag").cloned().unwrap_or_default(),
                        email: a.opts.get("email").cloned().unwrap_or_default(),
                    })
                    .await
                    .map_err(|e| format!("failed to get inbound user: {}", grpc_err(e)))?
                    .into_inner();
                let users: Vec<Value> = r.users.iter().map(user_json).collect();
                let mut out = serde_json::Map::new();
                if !users.is_empty() {
                    out.insert("users".to_string(), Value::Array(users));
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await
        }
        "inboundusercount" => {
            let a = match parse_args(rest, &["tag"], &[]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let r = client
                    .get_inbound_users_count(GetInboundUserRequest {
                        tag: a.opts.get("tag").cloned().unwrap_or_default(),
                        email: String::new(),
                    })
                    .await
                    .map_err(|e| format!("failed to get inbound user count: {}", grpc_err(e)))?
                    .into_inner();
                print_json(json!({"count": r.count}));
                Ok(())
            }
            .await
        }
        "rmu" => {
            let a = match parse_args(rest, &["tag"], &[]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let tag = a.opts.get("tag").cloned().unwrap_or_default();
                if tag.is_empty() {
                    return Err("inbound tag not specified".to_string());
                }
                let mut success = 0usize;
                for email in &a.pos {
                    println!("remove user: {email}");
                    let op = RemoveUserOperation {
                        email: email.clone(),
                    };
                    let tm = TypedMessage {
                        r#type: "xray.app.proxyman.command.RemoveUserOperation".to_string(),
                        value: op.encode_to_vec(),
                    };
                    match client
                        .alter_inbound(AlterInboundRequest {
                            tag: tag.clone(),
                            operation: Some(tm),
                        })
                        .await
                    {
                        Ok(_) => success += 1,
                        Err(e) => println!("{e}"),
                    }
                }
                println!("Removed {success} user(s) in total.");
                Ok(())
            }
            .await
        }
        "lsrules" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = RoutingServiceClient::new(ch);
                let r = client
                    .list_rule(ListRuleRequest {})
                    .await
                    .map_err(|e| format!("failed to list rules: {}", grpc_err(e)))?
                    .into_inner();
                let list: Vec<Value> = r
                    .rules
                    .iter()
                    .map(|x| {
                        let mut m = serde_json::Map::new();
                        if !x.tag.is_empty() {
                            m.insert("tag".to_string(), json!(x.tag));
                        }
                        if !x.rule_tag.is_empty() {
                            m.insert("ruleTag".to_string(), json!(x.rule_tag));
                        }
                        Value::Object(m)
                    })
                    .collect();
                let mut out = serde_json::Map::new();
                if !list.is_empty() {
                    out.insert("rules".to_string(), Value::Array(list));
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await,
        },
        "rmrules" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = RoutingServiceClient::new(ch);
                if a.pos.is_empty() {
                    return Err("no rule tag specified".to_string());
                }
                for tag in &a.pos {
                    client
                        .remove_rule(RemoveRuleRequest {
                            rule_tag: tag.clone(),
                        })
                        .await
                        .map_err(|e| format!("failed to remove rule {tag}: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                Ok(())
            }
            .await,
        },
        "statsonline" => {
            let a = match parse_args(rest, &["email"], &[]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = StatsServiceClient::new(ch);
                let email = a.opts.get("email").cloned().unwrap_or_default();
                let name = format!("user>>>{email}>>>online");
                let r = client
                    .get_stats_online(GetStatsRequest {
                        name,
                        reset: false,
                    })
                    .await
                    .map_err(|e| format!("failed to get stats: {}", grpc_err(e)))?
                    .into_inner();
                print_json(json!({"stat": r.stat.as_ref().map(stat_json)}));
                Ok(())
            }
            .await
        }
        "statsonlineiplist" => {
            let a = match parse_args(rest, &["email"], &["all", "include-traffic", "reset"]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let all = *a.bools.get("all").unwrap_or(&false);
                let email_opt = a.opts.get("email").cloned().unwrap_or_default();
                if all && !email_opt.is_empty() {
                    return Err("-all and -email are mutually exclusive".to_string());
                }
                if !all && email_opt.is_empty() {
                    return Err("either -all or -email must be specified".to_string());
                }
                if all {
                    let mut client = StatsServiceClient::new(ch);
                    let r = client
                        .get_users_stats(GetUsersStatsRequest {
                            include_traffic: *a.bools.get("include-traffic").unwrap_or(&false),
                            reset: *a.bools.get("reset").unwrap_or(&false),
                        })
                        .await
                        .map_err(|e| format!("failed to get stats: {}", grpc_err(e)))?
                        .into_inner();
                    let users: Vec<Value> = r
                        .users
                        .iter()
                        .map(|u| {
                            let mut um = serde_json::Map::new();
                            if !u.email.is_empty() {
                                um.insert("email".to_string(), json!(u.email));
                            }
                            if !u.ips.is_empty() {
                                let ips: Vec<Value> = u
                                    .ips
                                    .iter()
                                    .map(|i| {
                                        let mut im = serde_json::Map::new();
                                        if !i.ip.is_empty() {
                                            im.insert("ip".to_string(), json!(i.ip));
                                        }
                                        if i.last_seen != 0 {
                                            im.insert("last_seen".to_string(), json!(i.last_seen));
                                        }
                                        Value::Object(im)
                                    })
                                    .collect();
                                um.insert("ips".to_string(), Value::Array(ips));
                            }
                            if let Some(t) = &u.traffic {
                                let mut tm = serde_json::Map::new();
                                if t.uplink != 0 {
                                    tm.insert("uplink".to_string(), json!(t.uplink));
                                }
                                if t.downlink != 0 {
                                    tm.insert("downlink".to_string(), json!(t.downlink));
                                }
                                um.insert("traffic".to_string(), Value::Object(tm));
                            }
                            Value::Object(um)
                        })
                        .collect();
                    let mut out = serde_json::Map::new();
                    if !users.is_empty() {
                        out.insert("users".to_string(), Value::Array(users));
                    }
                    print_json(Value::Object(out));
                    Ok(())
                } else {
                    let mut client = StatsServiceClient::new(ch);
                    let r = client
                        .get_stats_online_ip_list(GetStatsRequest {
                            name: format!("user>>>{email_opt}>>>online"),
                            reset: false,
                        })
                        .await
                        .map_err(|e| format!("failed to get stats: {}", grpc_err(e)))?
                        .into_inner();
                    let mut out = serde_json::Map::new();
                    if !r.name.is_empty() {
                        out.insert("name".to_string(), json!(r.name));
                    }
                    if !r.ips.is_empty() {
                        out.insert("ips".to_string(), json!(r.ips));
                    }
                    print_json(Value::Object(out));
                    Ok(())
                }
            }
            .await
        }
        "statsgetallonlineusers" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = StatsServiceClient::new(ch);
                let r = client
                    .get_all_online_users(GetAllOnlineUsersRequest {})
                    .await
                    .map_err(|e| format!("failed to get stats: {}", grpc_err(e)))?
                    .into_inner();
                let mut out = serde_json::Map::new();
                if !r.users.is_empty() {
                    out.insert("users".to_string(), json!(r.users));
                }
                print_json(Value::Object(out));
                Ok(())
            }
            .await,
        },
        "bi" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client = RoutingServiceClient::new(ch);
                let tag = match a.pos.first() {
                    Some(t) => t.clone(),
                    None => {
                        println!("set balancer tag");
                        String::new()
                    }
                };
                let r = client
                    .get_balancer_info(GetBalancerInfoRequest { tag })
                    .await
                    .map_err(|e| format!("failed to get health information: {}", grpc_err(e)))?
                    .into_inner();
                let json_mode = *a.bools.get("json").unwrap_or(&false);
                if json_mode {
                    let mut m = serde_json::Map::new();
                    if let Some(b) = &r.balancer {
                        let mut bm = serde_json::Map::new();
                        if let Some(o) = &b.r#override {
                            let mut om = serde_json::Map::new();
                            if !o.target.is_empty() {
                                om.insert("target".to_string(), json!(o.target));
                            }
                            bm.insert("override".to_string(), Value::Object(om));
                        }
                        if let Some(p) = &b.principle_target {
                            if !p.tag.is_empty() {
                                bm.insert("principleTarget".to_string(), json!({"tag": p.tag}));
                            }
                        }
                        m.insert("balancer".to_string(), Value::Object(bm));
                    }
                    print_json(Value::Object(m));
                } else if let Some(b) = &r.balancer {
                    let mut out = String::new();
                    if let Some(o) = &b.r#override {
                        out.push_str("  - Selecting Override:\n");
                        out.push_str(&format!("    1   {:<14}\n", o.target));
                    }
                    out.push_str("  - Selects:\n");
                    if let Some(p) = &b.principle_target {
                        for (i, t) in p.tag.iter().enumerate() {
                            out.push_str(&format!("    {:<4}{:<14}\n", i + 1, t));
                        }
                    }
                    print!("{out}");
                }
                Ok(())
            }
            .await,
        },
        "bo" => {
            let a = match parse_args(rest, &["balancer"], &["remove"]) {
                Ok(v) => v,
                Err(e) => return api_err(e),
            };
            async {
                let ch = connect(&a).await?;
                let mut client = RoutingServiceClient::new(ch);
                let balancer = a
                    .opts
                    .get("balancer")
                    .cloned()
                    .ok_or_else(|| "balancer tag not specified".to_string())?;
                let remove = *a.bools.get("remove").unwrap_or(&false);
                let target = if remove {
                    String::new()
                } else {
                    match a.pos.first() {
                        Some(t) => t.clone(),
                        None => return Err("balancer target not specified".to_string()),
                    }
                };
                client
                    .override_balancer_target(OverrideBalancerTargetRequest {
                        balancer_tag: balancer,
                        target,
                    })
                    .await
                    .map_err(|e| format!("failed to perform balancer health checks: {}", grpc_err(e)))?;
                Ok(())
            }
            .await
        }
        "restartlogger" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let ch = connect(&a).await?;
                let mut client =
                    pb::xray::app::log::command::logger_service_client::LoggerServiceClient::new(ch);
                client
                    .restart_logger(pb::xray::app::log::command::RestartLoggerRequest {})
                    .await
                    .map_err(|e| format!("failed to restart logger: {}", grpc_err(e)))?;
                print_json(json!({}));
                Ok(())
            }
            .await,
        },
        "adi" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let paths = if a.pos.is_empty() {
                    println!("reading from stdin:");
                    vec!["stdin:".to_string()]
                } else {
                    a.pos.clone()
                };
                let mut handlers = Vec::new();
                for arg in &paths {
                    let data = load_arg(arg)?;
                    let cfg = parse_config_bytes(&data, arg)?;
                    for ib in &cfg.inbounds {
                        handlers.push((
                            ib.tag.clone(),
                            crate::config_proto::inbound_handler_from_config(ib)?,
                        ));
                    }
                }
                if handlers.is_empty() {
                    return Err("no valid inbound found".to_string());
                }
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                for (tag, handler) in handlers {
                    println!("adding: {tag}");
                    client
                        .add_inbound(AddInboundRequest {
                            inbound: Some(handler),
                        })
                        .await
                        .map_err(|e| format!("failed to add inbound: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                Ok(())
            }
            .await,
        },
        "ado" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let paths = if a.pos.is_empty() {
                    println!("Reading from STDIN");
                    vec!["stdin:".to_string()]
                } else {
                    a.pos.clone()
                };
                let mut handlers = Vec::new();
                for arg in &paths {
                    let data = load_arg(arg)?;
                    let cfg = parse_config_bytes(&data, arg)?;
                    for ob in &cfg.outbounds {
                        handlers.push((
                            ob.tag.clone(),
                            crate::config_proto::outbound_handler_from_config(ob)?,
                        ));
                    }
                }
                if handlers.is_empty() {
                    return Err("no valid outbound found".to_string());
                }
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                for (tag, handler) in handlers {
                    println!("adding: {tag}");
                    client
                        .add_outbound(AddOutboundRequest {
                            outbound: Some(handler),
                        })
                        .await
                        .map_err(|e| format!("failed to add outbound: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                Ok(())
            }
            .await,
        },
        "adu" => match parse_args(rest, &[], &[]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let mut specs = Vec::new();
                for arg in &a.pos {
                    let data = load_arg(arg)?;
                    let cfg = parse_config_bytes(&data, arg)?;
                    for ib in &cfg.inbounds {
                        specs.push(ib.clone());
                    }
                }
                let ch = connect(&a).await?;
                let mut client = HandlerServiceClient::new(ch);
                let mut success = 0usize;
                for ib in specs {
                    let tag = ib.tag.clone();
                    if tag.is_empty() {
                        continue;
                    }
                    println!("processing inbound: {tag}");
                    let spec = match crate::inbound::parse_inbound_json(&ib) {
                        Ok(s) => s,
                        Err(e) => {
                            println!("failed to build config: {e}");
                            continue;
                        }
                    };
                    let Some(mgr) = crate::api::payload::inbound_user_manager(&spec) else {
                        println!("unsupported inbound type");
                        continue;
                    };
                    for entry in mgr.all() {
                        let email = entry.email.clone();
                        if email.is_empty() {
                            continue;
                        }
                        println!("add user: {email}");
                        let user = match crate::api::payload::proto_user_from_entry(
                            &spec.protocol_name,
                            &entry,
                        ) {
                            Ok(u) => u,
                            Err(e) => {
                                println!("{e}");
                                continue;
                            }
                        };
                        let op = AddUserOperation { user: Some(user) };
                        let tm = TypedMessage {
                            r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                            value: op.encode_to_vec(),
                        };
                        match client
                            .alter_inbound(AlterInboundRequest {
                                tag: tag.clone(),
                                operation: Some(tm),
                            })
                            .await
                        {
                            Ok(_) => {
                                println!("result: ok");
                                success += 1;
                            }
                            Err(e) => println!("{e}"),
                        }
                    }
                }
                println!("Added {success} user(s) in total.");
                Ok(())
            }
            .await,
        },
        "adrules" => match parse_args(rest, &[], &["append"]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let paths = if a.pos.is_empty() {
                    println!("reading from stdin:");
                    vec!["stdin:".to_string()]
                } else {
                    a.pos.clone()
                };
                let mut routings = Vec::new();
                for arg in &paths {
                    let data = load_arg(arg)?;
                    let val: serde_json::Value = serde_json::from_slice(&data)
                        .map_err(|e| format!("failed to decode {arg}: {e}"))?;
                    if val.get("routing").is_none() {
                        return Err(
                            "failed to add routing rule: config did not have \"routing\" field"
                                .to_string(),
                        );
                    }
                    let cfg: XrayConfig = serde_json::from_value(val)
                        .map_err(|e| format!("failed to decode {arg}: {e}"))?;
                    routings.push(cfg.routing);
                }
                if routings.is_empty() {
                    return Err("no valid rule found in config".to_string());
                }
                let ch = connect(&a).await?;
                let mut client = RoutingServiceClient::new(ch);
                let append = *a.bools.get("append").unwrap_or(&false);
                for routing in routings {
                    let tm = crate::config_proto::routing_config_typed(&routing)?;
                    client
                        .add_rule(AddRuleRequest {
                            config: Some(tm),
                            should_append: append,
                        })
                        .await
                        .map_err(|e| format!("failed to perform AddRule: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                Ok(())
            }
            .await,
        },
        "sib" => match parse_args(rest, &["inbound", "outbound", "ruletag"], &["reset"]) {
            Err(e) => return api_err(e),
            Ok(a) => async {
                let inbound = a.opts.get("inbound").cloned().unwrap_or_default();
                let outbound = a.opts.get("outbound").cloned().unwrap_or_default();
                let ruletag = a
                    .opts
                    .get("ruletag")
                    .cloned()
                    .unwrap_or_else(|| "sourceIpBlock".to_string());
                let reset = *a.bools.get("reset").unwrap_or(&false);
                let sources = if a.pos.is_empty() {
                    println!("reading from stdin:");
                    let mut buf = String::new();
                    let _ = std::io::stdin().read_to_string(&mut buf);
                    buf.lines()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                } else {
                    a.pos.clone()
                };
                let tm = crate::config_proto::make_source_ip_block_rule(
                    &ruletag,
                    &inbound,
                    &outbound,
                    &sources,
                )?;
                let ch = connect(&a).await?;
                let mut client = RoutingServiceClient::new(ch);
                if reset {
                    client
                        .remove_rule(RemoveRuleRequest {
                            rule_tag: ruletag.clone(),
                        })
                        .await
                        .map_err(|e| format!("failed to perform RemoveRule: {}", grpc_err(e)))?;
                    print_json(json!({}));
                }
                client
                    .add_rule(AddRuleRequest {
                        config: Some(tm),
                        should_append: true,
                    })
                    .await
                    .map_err(|e| format!("failed to perform AddRule: {}", grpc_err(e)))?;
                print_json(json!({}));
                Ok(())
            }
            .await,
        },
        other => Err(format!("unknown api command: {other}")),
    };
    match res {
        Ok(()) => 0,
        Err(e) => api_err(e),
    }
}

fn api_err(msg: String) -> i32 {
    eprintln!("{msg}");
    1
}
