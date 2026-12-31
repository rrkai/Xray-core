use prost::Message;
use std::collections::HashMap;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xray_rs::api::payload::{
    ip_or_domain, DokodemoConfigMsg, PortList, PortRange, ReceiverConfig, SocksServerConfigMsg,
    TypedMsg,
};
use xray_rs::app::{validate_config, App};
use xray_rs::config::XrayConfig;
use xray_rs::pb;

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn read_until(s: &mut TcpStream, needle: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).await.unwrap();
        buf.push(b[0]);
        if buf.ends_with(needle) {
            return buf;
        }
    }
}

#[tokio::test]
async fn config_validation_and_routing() {
    let cfg_json = r#"{
      "log": {"loglevel": "warning"},
      "api": {"tag": "api", "listen": "127.0.0.1:62790", "services": ["HandlerService","StatsService","RoutingService"]},
      "inbounds": [
        {"tag": "http-in", "listen": "127.0.0.1", "port": 18090, "protocol": "http", "settings": {}}
      ],
      "outbounds": [
        {"tag": "direct", "protocol": "freedom", "settings": {}},
        {"tag": "block", "protocol": "blackhole", "settings": {}}
      ],
      "routing": {
        "domainStrategy": "AsIs",
        "rules": [
          {"type": "field", "inboundTag": ["dokodemo"], "ip": ["10.0.0.0/8"], "outboundTag": "block"}
        ]
      },
      "stats": {}
    }"#;
    let cfg: XrayConfig = serde_json::from_str(cfg_json).unwrap();
    validate_config(&cfg).unwrap();

    let app = App::build(cfg, Vec::new(), Vec::new()).await.unwrap();
    let ctx_block = xray_rs::router::RouteContext {
        inbound_tag: "dokodemo".to_string(),
        network: Some(xray_rs::net::Network::Tcp),
        source_ips: vec!["127.0.0.1".parse().unwrap()],
        target_ips: vec!["10.1.2.3".parse().unwrap()],
        resolved_target_ips: Vec::new(),
        source_port: 1234,
        target_port: 80,
        target_domain: None,
        protocol: None,
        user: None,
        attrs: HashMap::new(),
        local_ips: Vec::new(),
        local_port: 0,
        vless_route: 0,
        inbound_name: None,
        level: None,
        original_target: None,
        route_target: None,
    };
    let decision = app.router.pick_route(&ctx_block).unwrap();
    assert_eq!(decision.outbound_tag, "block");

    let ctx_default = xray_rs::router::RouteContext {
        inbound_tag: "dokodemo".to_string(),
        target_ips: vec!["1.1.1.1".parse().unwrap()],
        ..ctx_block.clone()
    };
    assert_eq!(app.router.pick_route(&ctx_default).unwrap().outbound_tag, "direct");
}

#[tokio::test]
async fn http_proxy_and_grpc_api_end_to_end() {
    let api_port = free_port();
    let http_port = free_port();
    let dyn_socks_port = free_port();

    // Local echo server used as the proxy target.
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match echo_listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let cfg_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "api": {{"tag": "api", "listen": "127.0.0.1:{api_port}", "services": ["HandlerService","StatsService","RoutingService"]}},
          "inbounds": [
            {{"tag": "http-in", "listen": "127.0.0.1", "port": {http_port}, "protocol": "http", "settings": {{}}}}
          ],
          "outbounds": [
            {{"tag": "direct", "protocol": "freedom", "settings": {{}}}},
            {{"tag": "block", "protocol": "blackhole", "settings": {{}}}}
          ],
          "routing": {{"domainStrategy": "AsIs", "rules": []}},
          "policy": {{"system": {{"statsInboundUplink": true, "statsInboundDownlink": true, "statsOutboundUplink": true, "statsOutboundDownlink": true}}}},
          "stats": {{}}
        }}"#
    );
    let config: XrayConfig = serde_json::from_str(&cfg_json).unwrap();
    let app = App::build(config, Vec::new(), Vec::new()).await.unwrap();
    let api_handle = xray_rs::api::start_api(app.clone()).await.unwrap();

    // HTTP CONNECT through the Rust HTTP inbound.
    let mut proxy = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
    );
    proxy.write_all(req.as_bytes()).await.unwrap();
    let head = read_until(&mut proxy, b"\r\n\r\n").await;
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    proxy.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    proxy.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"hello");

    // gRPC clients generated from Xray's protos (same wire format as the panel).
    let endpoint = format!("http://127.0.0.1:{api_port}");
    let mut stats_client =
        pb::xray::app::stats::command::stats_service_client::StatsServiceClient::connect(
            endpoint.clone(),
        )
        .await
        .unwrap();
    let mut handler_client =
        pb::xray::app::proxyman::command::handler_service_client::HandlerServiceClient::connect(
            endpoint.clone(),
        )
        .await
        .unwrap();
    let mut routing_client =
        pb::xray::app::router::command::routing_service_client::RoutingServiceClient::connect(
            endpoint,
        )
        .await
        .unwrap();

    // AlterOutbound matches Go: built-in AddUserOperation is an inbound operation.
    let alter_err = handler_client
        .alter_outbound(pb::xray::app::proxyman::command::AlterOutboundRequest {
            tag: "direct".to_string(),
            operation: Some(pb::xray::common::serial::TypedMessage {
                r#type: "xray.app.proxyman.command.AddUserOperation".to_string(),
                value: pb::xray::app::proxyman::command::AddUserOperation { user: None }
                    .encode_to_vec(),
            }),
        })
        .await
        .unwrap_err();
    assert_eq!(alter_err.code(), tonic::Code::InvalidArgument);
    assert!(alter_err.message().contains("not an outbound operation"));
    let alter_missing = handler_client
        .alter_outbound(pb::xray::app::proxyman::command::AlterOutboundRequest {
            tag: "direct".to_string(),
            operation: None,
        })
        .await
        .unwrap_err();
    assert_eq!(alter_missing.code(), tonic::Code::InvalidArgument);
    assert!(alter_missing.message().contains("unknown operation"));

    // Stats include traffic from the HTTP proxy connection.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let qs = stats_client
        .query_stats(pb::xray::app::stats::command::QueryStatsRequest {
            pattern: "inbound>>>http-in>>>traffic>>>uplink".to_string(),
            reset: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(qs.stat.len(), 1);
    assert!(qs.stat[0].value >= 5);

    // Runtime AddInbound (socks) via the same proto flow the panel uses.
    let receiver = ReceiverConfig {
        port_list: Some(PortList {
            range: vec![PortRange {
                from: dyn_socks_port as u32,
                to: dyn_socks_port as u32,
            }],
        }),
        listen: Some(xray_rs::api::payload::IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(vec![127, 0, 0, 1])),
        }),
        stream_settings: None,
        receive_original_destination: false,
        sniffing_settings: None,
    };
    let socks_cfg = SocksServerConfigMsg {
        auth_type: 0,
        accounts: HashMap::new(),
        address: None,
        udp_enabled: false,
        user_level: 0,
    };
    let handler = pb::xray::core::InboundHandlerConfig {
        tag: "dyn-socks".to_string(),
        receiver_settings: Some(pb::xray::common::serial::TypedMessage {
            r#type: "xray.app.proxyman.ReceiverConfig".to_string(),
            value: receiver.encode_to_vec(),
        }),
        proxy_settings: Some(pb::xray::common::serial::TypedMessage {
            r#type: "xray.proxy.socks.ServerConfig".to_string(),
            value: socks_cfg.encode_to_vec(),
        }),
    };
    handler_client
        .add_inbound(pb::xray::app::proxyman::command::AddInboundRequest {
            inbound: Some(handler),
        })
        .await
        .unwrap();

    // SOCKS5 handshake through the dynamically added inbound.
    let mut socks = TcpStream::connect(("127.0.0.1", dyn_socks_port))
        .await
        .unwrap();
    socks.write_all(&[5, 1, 0]).await.unwrap();
    let mut greet = [0u8; 2];
    socks.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [5, 0]);
    let mut req = vec![5, 1, 0, 3, 9];
    req.extend_from_slice(b"localhost");
    req.extend_from_slice(&echo_port.to_be_bytes());
    socks.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    socks.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0);
    socks.write_all(b"world").await.unwrap();
    let mut echoed2 = [0u8; 5];
    socks.read_exact(&mut echoed2).await.unwrap();
    assert_eq!(&echoed2, b"world");

    handler_client
        .remove_inbound(pb::xray::app::proxyman::command::RemoveInboundRequest {
            tag: "dyn-socks".to_string(),
        })
        .await
        .unwrap();
    // Removing an inbound must close its active connections.
    let _ = socks.write_all(b"after-remove").await;
    let mut close_buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(3), socks.read(&mut close_buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected active socks connection to close after remove_inbound: {other:?}"),
    }

    // AddRule / TestRoute / RemoveRule.
    let router_cfg = pb::xray::app::router::Config {
        domain_strategy: 0,
        rule: vec![pb::xray::app::router::RoutingRule {
            target_tag: Some(pb::xray::app::router::routing_rule::TargetTag::Tag(
                "block".to_string(),
            )),
            rule_tag: "test-rule".to_string(),
            domain: vec![pb::xray::common::geodata::DomainRule {
                value: Some(pb::xray::common::geodata::domain_rule::Value::Custom(
                    pb::xray::common::geodata::Domain {
                        r#type: 2,
                        value: "added.test".to_string(),
                        attribute: Vec::new(),
                    },
                )),
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    routing_client
        .add_rule(pb::xray::app::router::command::AddRuleRequest {
            config: Some(pb::xray::common::serial::TypedMessage {
                r#type: "xray.app.router.Config".to_string(),
                value: router_cfg.encode_to_vec(),
            }),
            should_append: true,
        })
        .await
        .unwrap();
    let tr = routing_client
        .test_route(pb::xray::app::router::command::TestRouteRequest {
            routing_context: Some(pb::xray::app::router::command::RoutingContext {
                inbound_tag: "http-in".to_string(),
                network: 2,
                target_port: 80,
                target_domain: "added.test".to_string(),
                ..Default::default()
            }),
            field_selectors: Vec::new(),
            publish_result: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(tr.outbound_tag, "block");
    routing_client
        .remove_rule(pb::xray::app::router::command::RemoveRuleRequest {
            rule_tag: "test-rule".to_string(),
        })
        .await
        .unwrap();

    // Dokodemo config proto compiles too (used by runtime validation path).
    let _dokodemo = DokodemoConfigMsg {
        rewrite_address: None,
        rewrite_port: 0,
        port_map: HashMap::new(),
        follow_redirect: false,
        user_level: 0,
        allowed_networks: vec![2],
    };
    let _typed = TypedMsg {
        r#type: String::new(),
        value: Vec::new(),
    };

    api_handle.abort();
}

#[tokio::test]
async fn routing_advanced_fields_webhook_and_process() {
    let webhook_port = free_port();
    let hook_listener = TcpListener::bind(("127.0.0.1", webhook_port))
        .await
        .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = hook_listener.accept().await {
            let head = read_until(&mut s, b"\r\n\r\n").await;
            let text = String::from_utf8_lossy(&head);
            let cl = text
                .lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut body = vec![0u8; cl];
            if cl > 0 && s.read_exact(&mut body).await.is_err() {
                continue;
            }
            let _ = tx.send(String::from_utf8_lossy(&body).to_string());
            let _ = s
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    let cfg_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "inbounds": [
            {{"tag": "hook-in", "listen": "127.0.0.1", "port": {}, "protocol": "http", "settings": {{}}}}
          ],
          "outbounds": [
            {{"tag": "direct", "protocol": "freedom", "settings": {{}}}},
            {{"tag": "block", "protocol": "blackhole", "settings": {{}}}}
          ],
          "routing": {{
            "domainStrategy": "AsIs",
            "rules": [
              {{"ruleTag": "local", "localIP": ["127.0.0.2"], "localPort": "443", "vlessRoute": "1234-1235", "outboundTag": "block"}},
              {{"ruleTag": "proc", "process": ["self/"], "outboundTag": "block"}},
              {{"ruleTag": "hook", "inboundTag": ["hook-in"], "user": ["alice"], "webhook": {{"url": "http://127.0.0.1:{webhook_port}/hook", "deduplication": 60, "headers": {{"X-Test": "ok"}}}}, "outboundTag": "direct"}}
            ]
          }},
          "stats": {{}}
        }}"#,
        free_port()
    );
    let cfg: XrayConfig = serde_json::from_str(&cfg_json).unwrap();
    validate_config(&cfg).unwrap();
    let app = App::build(cfg, Vec::new(), Vec::new()).await.unwrap();

    let base = xray_rs::router::RouteContext {
        inbound_tag: "hook-in".to_string(),
        network: Some(xray_rs::net::Network::Tcp),
        source_ips: vec!["127.0.0.1".parse().unwrap()],
        target_ips: vec!["1.1.1.1".parse().unwrap()],
        resolved_target_ips: Vec::new(),
        local_ips: vec!["127.0.0.2".parse().unwrap()],
        source_port: 5555,
        target_port: 80,
        local_port: 443,
        vless_route: 1235,
        target_domain: None,
        protocol: Some("http".to_string()),
        user: None,
        attrs: HashMap::new(),
        inbound_name: Some("http".to_string()),
        level: Some(3),
        original_target: Some("tcp:1.1.1.1:80".to_string()),
        route_target: Some("tcp:example.com:80".to_string()),
    };
    assert_eq!(
        app.router.pick_route(&base).unwrap().outbound_tag,
        "block"
    );

    #[cfg(target_os = "linux")]
    {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lport = l.local_addr().unwrap().port();
        let accepted = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            s
        });
        let c = TcpStream::connect(("127.0.0.1", lport)).await.unwrap();
        let _server_side = accepted.await.unwrap();
        let src = c.local_addr().unwrap();
        let proc_ctx = xray_rs::router::RouteContext {
            source_ips: vec![src.ip()],
            source_port: src.port(),
            local_ips: Vec::new(),
            local_port: 0,
            vless_route: 0,
            ..base.clone()
        };
        assert_eq!(
            app.router.pick_route(&proc_ctx).unwrap().outbound_tag,
            "block"
        );
    }

    let hook_ctx = xray_rs::router::RouteContext {
        local_ips: Vec::new(),
        local_port: 0,
        vless_route: 0,
        user: Some("alice".to_string()),
        ..base.clone()
    };
    assert_eq!(
        app.router.pick_route(&hook_ctx).unwrap().outbound_tag,
        "direct"
    );
    let body = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["inboundTag"], "hook-in");
    assert_eq!(v["email"], "alice");
    assert_eq!(v["level"], 3);
    assert_eq!(v["outboundTag"], "direct");
    assert_eq!(v["destination"], "1.1.1.1:80");
    assert_eq!(v["source"], "127.0.0.1:5555");
    assert_eq!(v["protocol"], "http");
    assert_eq!(v["network"], "tcp");
    assert_eq!(v["inboundName"], "http");
    assert_eq!(v["originalTarget"], "tcp:1.1.1.1:80");
    assert_eq!(v["routeTarget"], "tcp:example.com:80");
    assert_eq!(v["ts"].as_i64().is_some(), true);
    let obj = v.as_object().unwrap();
    for key in [
        "email",
        "level",
        "protocol",
        "network",
        "source",
        "destination",
        "originalTarget",
        "routeTarget",
        "inboundTag",
        "inboundName",
        "inboundLocal",
        "outboundTag",
        "ts",
    ] {
        assert!(obj.contains_key(key), "missing webhook field {key}");
    }
    assert!(v["inboundLocal"].is_null());

    // Deduplicated for the same email within the configured window.
    assert_eq!(
        app.router.pick_route(&hook_ctx).unwrap().outbound_tag,
        "direct"
    );
    assert!(tokio::time::timeout(Duration::from_millis(250), rx.recv())
        .await
        .is_err());
}

#[tokio::test]
async fn stats_policy_system_flags_gate_counters() {
    let api_port = free_port();
    let http_port = free_port();
    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match echo_listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    let cfg_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "api": {{"tag": "api", "listen": "127.0.0.1:{api_port}", "services": ["StatsService"]}},
          "inbounds": [
            {{"tag": "http-in", "listen": "127.0.0.1", "port": {http_port}, "protocol": "http", "settings": {{}}}}
          ],
          "outbounds": [{{"tag": "direct", "protocol": "freedom", "settings": {{}}}}],
          "policy": {{"system": {{"statsInboundUplink": true}}}},
          "stats": {{}}
        }}"#
    );
    let cfg: XrayConfig = serde_json::from_str(&cfg_json).unwrap();
    let app = App::build(cfg, Vec::new(), Vec::new()).await.unwrap();
    let _api = xray_rs::api::start_api(app.clone()).await.unwrap();

    let mut proxy = TcpStream::connect(("127.0.0.1", http_port)).await.unwrap();
    let req = format!(
        "CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n"
    );
    proxy.write_all(req.as_bytes()).await.unwrap();
    let head = read_until(&mut proxy, b"\r\n\r\n").await;
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"));
    proxy.write_all(b"hello").await.unwrap();
    let mut echoed = [0u8; 5];
    proxy.read_exact(&mut echoed).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    let endpoint = format!("http://127.0.0.1:{api_port}");
    let mut stats_client =
        pb::xray::app::stats::command::stats_service_client::StatsServiceClient::connect(endpoint)
            .await
            .unwrap();
    let q = |pattern: &str| {
        let mut c = stats_client.clone();
        let p = pattern.to_string();
        async move {
            c.query_stats(pb::xray::app::stats::command::QueryStatsRequest {
                pattern: p,
                reset: false,
            })
            .await
            .unwrap()
            .into_inner()
            .stat
            .len()
        }
    };
    assert_eq!(q("inbound>>>http-in>>>traffic>>>uplink").await, 1);
    assert_eq!(q("inbound>>>http-in>>>traffic>>>downlink").await, 0);
    assert_eq!(q("outbound>>>direct>>>traffic>>>uplink").await, 0);
    assert_eq!(q("outbound>>>direct>>>traffic>>>downlink").await, 0);
}


#[tokio::test]
async fn routing_domain_strategy_ip_if_non_match_and_on_demand() {
    for strategy in ["IpIfNonMatch", "IpOnDemand"] {
        let cfg_json = format!(
            r#"{{
              "log": {{"loglevel": "warning"}},
              "inbounds": [
                {{"tag": "http-in", "listen": "127.0.0.1", "port": {}, "protocol": "http", "settings": {{}}}}
              ],
              "outbounds": [
                {{"tag": "direct", "protocol": "freedom", "settings": {{}}}},
                {{"tag": "block", "protocol": "blackhole", "settings": {{}}}}
              ],
              "routing": {{
                "domainStrategy": "{strategy}",
                "rules": [
                  {{"ruleTag": "local-ip", "ip": ["127.0.0.0/8", "::1/128"], "outboundTag": "block"}}
                ]
              }},
              "stats": {{}}
            }}"#,
            free_port()
        );
        let cfg: XrayConfig = serde_json::from_str(&cfg_json).unwrap();
        validate_config(&cfg).unwrap();
        let app = App::build(cfg, Vec::new(), Vec::new()).await.unwrap();
        let ctx = xray_rs::router::RouteContext {
            inbound_tag: "http-in".to_string(),
            network: Some(xray_rs::net::Network::Tcp),
            source_ips: vec!["127.0.0.1".parse().unwrap()],
            target_ips: Vec::new(),
            resolved_target_ips: Vec::new(),
            local_ips: vec!["127.0.0.1".parse().unwrap()],
            source_port: 12345,
            target_port: 80,
            local_port: 8080,
            vless_route: 0,
            target_domain: Some("localhost".to_string()),
            protocol: Some("http".to_string()),
            user: None,
            attrs: HashMap::new(),
            inbound_name: Some("http".to_string()),
            level: None,
            original_target: Some("tcp:localhost:80".to_string()),
            route_target: None,
        };
        assert_eq!(
            app.router.pick_route(&ctx).unwrap().outbound_tag,
            "direct",
            "sync route should not resolve DNS for {strategy}"
        );
        let resolved = app.router.pick_route_async(&ctx).await.unwrap();
        assert_eq!(
            resolved.outbound_tag, "block",
            "async route should resolve DNS for {strategy}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn api_remove_user_closes_active_connection() {
    const UUID: &str = "11111111-1111-1111-1111-111111111111";
    let api_port = free_port();
    let vless_port = free_port();
    let socks_port = free_port();

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match echo_listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let server_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "api": {{"tag": "api", "listen": "127.0.0.1:{api_port}", "services": ["HandlerService"]}},
          "inbounds": [
            {{"tag": "vless-in", "listen": "127.0.0.1", "port": {vless_port}, "protocol": "vless",
              "settings": {{"clients": [{{"id": "{UUID}", "email": "alice@test"}}], "decryption": "none"}}}}
          ],
          "outbounds": [
            {{"tag": "direct", "protocol": "freedom", "settings": {{"finalRules": [{{"action": "allow"}}]}}}}
          ]
        }}"#
    );
    let server_cfg: XrayConfig = serde_json::from_str(&server_json).unwrap();
    let server_app = App::build(server_cfg, Vec::new(), Vec::new()).await.unwrap();
    let _api = xray_rs::api::start_api(server_app.clone()).await.unwrap();

    let client_json = format!(
        r#"{{
          "log": {{"loglevel": "warning"}},
          "inbounds": [
            {{"tag": "socks-in", "listen": "127.0.0.1", "port": {socks_port}, "protocol": "socks",
              "settings": {{"auth": "noauth"}}}}
          ],
          "outbounds": [
            {{"tag": "proxy", "protocol": "vless",
              "settings": {{"address": "127.0.0.1", "port": {vless_port}, "id": "{UUID}", "encryption": "none"}}}}
          ]
        }}"#
    );
    let client_cfg: XrayConfig = serde_json::from_str(&client_json).unwrap();
    let _client_app = App::build(client_cfg, Vec::new(), Vec::new()).await.unwrap();

    let mut s = TcpStream::connect(("127.0.0.1", socks_port)).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await.unwrap();
    assert_eq!(greet, [5, 0]);
    let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
    req.extend_from_slice(&echo_port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[1], 0);
    s.write_all(b"before").await.unwrap();
    let mut echoed = [0u8; 6];
    s.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"before");

    let endpoint = format!("http://127.0.0.1:{api_port}");
    let mut handler_client =
        pb::xray::app::proxyman::command::handler_service_client::HandlerServiceClient::connect(
            endpoint,
        )
        .await
        .unwrap();
    let op = pb::xray::app::proxyman::command::RemoveUserOperation {
        email: "alice@test".to_string(),
    };
    handler_client
        .alter_inbound(pb::xray::app::proxyman::command::AlterInboundRequest {
            tag: "vless-in".to_string(),
            operation: Some(pb::xray::common::serial::TypedMessage {
                r#type: "xray.app.proxyman.command.RemoveUserOperation".to_string(),
                value: op.encode_to_vec(),
            }),
        })
        .await
        .unwrap();

    let mut close_buf = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(3), s.read(&mut close_buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        other => panic!("expected active user connection to close after RemoveUserOperation: {other:?}"),
    }
}

