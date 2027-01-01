use crate::api::payload::*;
use crate::config::{parse_port_string, RoutingConfig, RoutingRuleJson};
use crate::inbound::{InboundProtocol, InboundSpec};
use crate::net::{Address, Destination, Network};
use crate::pb;
use crate::proxy::{OutboundProtocol, OutboundSpec};
use crate::transport::{StreamSpec as Ts, TlsCertificate};
use crate::users::UserManager;
use prost::Message;
use std::collections::HashMap;

fn tm(typ: &str, bytes: Vec<u8>) -> pb::xray::common::serial::TypedMessage {
    pb::xray::common::serial::TypedMessage {
        r#type: typ.to_string(),
        value: bytes,
    }
}

fn ip_or_domain_from_str(s: &str) -> IpOrDomain {
    match s.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(v4.octets().to_vec())),
        },
        Ok(std::net::IpAddr::V6(v6)) => IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(v6.octets().to_vec())),
        },
        Err(_) => IpOrDomain {
            address: Some(ip_or_domain::Address::Domain(s.to_string())),
        },
    }
}

fn address_to_proto(addr: &Address) -> IpOrDomain {
    match addr {
        Address::Ip(std::net::IpAddr::V4(v4)) => IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(v4.octets().to_vec())),
        },
        Address::Ip(std::net::IpAddr::V6(v6)) => IpOrDomain {
            address: Some(ip_or_domain::Address::Ip(v6.octets().to_vec())),
        },
        Address::Domain(d) => IpOrDomain {
            address: Some(ip_or_domain::Address::Domain(d.clone())),
        },
    }
}

fn destination_addr(dest: &Destination) -> IpOrDomain {
    address_to_proto(&dest.address)
}

fn ranges_to_port_list(ranges: &[(u16, u16)]) -> PortList {
    PortList {
        range: ranges
            .iter()
            .map(|(from, to)| PortRange {
                from: *from as u32,
                to: *to as u32,
            })
            .collect(),
    }
}

fn ports_to_port_list(ports: &[u16]) -> Option<PortList> {
    if ports.is_empty() {
        return None;
    }
    let mut sorted: Vec<u16> = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges = Vec::new();
    let mut start = sorted[0];
    let mut prev = start;
    for &p in &sorted[1..] {
        if p == prev + 1 {
            prev = p;
        } else {
            ranges.push((start, prev));
            start = p;
            prev = p;
        }
    }
    ranges.push((start, prev));
    Some(ranges_to_port_list(&ranges))
}

fn normalize_net(net: &str) -> String {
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

fn tls_cert_to_proto(c: &TlsCertificate) -> TlsCertMsg {
    let certificate = c
        .cert_str
        .as_ref()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    let key = c
        .key_str
        .as_ref()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    TlsCertMsg {
        certificate,
        key,
        usage: 0,
        certificate_path: c.cert_file.clone().unwrap_or_default(),
        key_path: c.key_file.clone().unwrap_or_default(),
    }
}

pub fn stream_to_proto(spec: &Ts) -> StreamConfigMsg {
    let network = normalize_net(&spec.network);
    let mut transport_settings = Vec::new();
    match network.as_str() {
        "websocket" => {
            if let Some(w) = &spec.ws {
                let msg = WsConfigMsg {
                    host: w.host.clone(),
                    path: w.path.clone(),
                    header: w.headers.clone(),
                };
                transport_settings.push(TransportConfigMsg {
                    protocol_name: network.clone(),
                    settings: Some(TypedMsg {
                        r#type: "xray.transport.internet.websocket.Config".to_string(),
                        value: msg.encode_to_vec(),
                    }),
                });
            }
        }
        "httpupgrade" => {
            if let Some(h) = &spec.http_upgrade {
                let msg = HttpUpgradeConfigMsg {
                    host: h.host.clone(),
                    path: h.path.clone(),
                    header: h.headers.clone(),
                };
                transport_settings.push(TransportConfigMsg {
                    protocol_name: network.clone(),
                    settings: Some(TypedMsg {
                        r#type: "xray.transport.internet.httpupgrade.Config".to_string(),
                        value: msg.encode_to_vec(),
                    }),
                });
            }
        }
        "grpc" => {
            if let Some(g) = &spec.grpc {
                let msg = GrpcConfigMsg {
                    authority: g.authority.clone(),
                    service_name: g.service_name.clone(),
                    multi_mode: g.multi_mode,
                };
                transport_settings.push(TransportConfigMsg {
                    protocol_name: network.clone(),
                    settings: Some(TypedMsg {
                        r#type: "xray.transport.internet.grpc.encoding.Config".to_string(),
                        value: msg.encode_to_vec(),
                    }),
                });
            }
        }
        "splithttp" => {
            if let Some(x) = &spec.xhttp {
                let rng = |r: (i32, i32)| RangeConfigMsg { from: r.0, to: r.1 };
                let msg = XhttpConfigMsg {
                    host: x.host.clone(),
                    path: x.path.clone(),
                    mode: x.mode.clone(),
                    headers: x.headers.clone(),
                    x_padding_bytes: Some(rng(x.x_padding_bytes)),
                    no_grpc_header: x.no_grpc_header,
                    no_sse_header: x.no_sse_header,
                    sc_max_each_post_bytes: Some(rng(x.sc_max_each_post_bytes)),
                    sc_min_posts_interval_ms: Some(rng(x.sc_min_posts_interval_ms)),
                    sc_max_buffered_posts: x.sc_max_buffered_posts,
                    sc_stream_up_server_secs: Some(rng(x.sc_stream_up_server_secs)),
                    x_padding_obfs_mode: x.x_padding_obfs_mode,
                    x_padding_key: x.x_padding_key.clone(),
                    x_padding_header: x.x_padding_header.clone(),
                    x_padding_placement: x.x_padding_placement.clone(),
                    x_padding_method: x.x_padding_method.clone(),
                    uplink_http_method: x.uplink_http_method.clone(),
                    session_id_placement: x.session_id_placement.clone(),
                    session_id_key: x.session_id_key.clone(),
                    seq_placement: x.seq_placement.clone(),
                    seq_key: x.seq_key.clone(),
                    uplink_data_placement: x.uplink_data_placement.clone(),
                    uplink_data_key: x.uplink_data_key.clone(),
                    uplink_chunk_size: Some(rng(x.uplink_chunk_size)),
                    server_max_header_bytes: x.server_max_header_bytes,
                    session_id_table: x.session_id_table.clone(),
                    session_id_length: Some(rng(x.session_id_length)),
                };
                transport_settings.push(TransportConfigMsg {
                    protocol_name: network.clone(),
                    settings: Some(TypedMsg {
                        r#type: "xray.transport.internet.splithttp.Config".to_string(),
                        value: msg.encode_to_vec(),
                    }),
                });
            }
        }
        "mkcp" => {
            if let Some(k) = &spec.kcp {
                let msg = KcpConfigMsg {
                    mtu: k.mtu,
                    tti: k.tti,
                    uplink_capacity: k.uplink_capacity,
                    downlink_capacity: k.downlink_capacity,
                    cwnd_multiplier: k.cwnd_multiplier,
                    max_sending_window: k.max_sending_window,
                };
                transport_settings.push(TransportConfigMsg {
                    protocol_name: network.clone(),
                    settings: Some(TypedMsg {
                        r#type: "xray.transport.internet.kcp.Config".to_string(),
                        value: msg.encode_to_vec(),
                    }),
                });
            }
        }
        _ => {}
    }

    let sec = spec.security.to_ascii_lowercase();
    let (security_type, security_settings) = if sec == "tls" {
        let tls = spec.tls.clone().unwrap_or_default();
        let msg = TlsConfigMsg {
            certificate: tls.certificates.iter().map(tls_cert_to_proto).collect(),
            server_name: tls.server_name.clone().unwrap_or_default(),
            next_protocol: tls.alpn.clone(),
            fingerprint: tls.fingerprint.clone(),
            verify_peer_cert_by_name: Vec::new(),
            pinned_peer_cert_sha256: tls.pinned_peer_cert_sha256.clone(),
        };
        (
            "xray.transport.internet.tls.Config".to_string(),
            vec![TypedMsg {
                r#type: "xray.transport.internet.tls.Config".to_string(),
                value: msg.encode_to_vec(),
            }],
        )
    } else if sec == "reality" {
        ("reality".to_string(), Vec::new())
    } else {
        (String::new(), Vec::new())
    };

    StreamConfigMsg {
        transport_settings,
        security_type,
        security_settings,
        protocol_name: network,
        address: None,
        port: 0,
        socket_settings: spec.sockopt.as_ref().map(sockopt_to_proto),
    }
}

fn fallback_to_proto(f: &crate::fallback::FallbackConfig) -> FallbackMsg {
    FallbackMsg {
        name: f.name.clone(),
        alpn: f.alpn.clone(),
        path: f.path.clone(),
        r#type: f.kind.clone(),
        dest: f.dest.clone(),
        xver: f.xver,
    }
}

fn users_to_proto(
    protocol: &str,
    manager: &UserManager,
) -> Result<Vec<pb::xray::common::protocol::User>, String> {
    let mut out = Vec::new();
    for entry in manager.all() {
        out.push(crate::api::payload::proto_user_from_entry(protocol, &entry)?);
    }
    Ok(out)
}

pub(crate) fn sniffing_to_proto(sniff: &crate::sniff::SniffingConfig) -> SniffingConfigMsg {
    use crate::pb::xray::common::geodata as geodata;
    use geodata::domain_rule::Value as DValue;
    use geodata::ip_rule::Value as IValue;
    let domains_excluded = sniff
        .domains_excluded
        .iter()
        .filter_map(|r| match r {
            crate::router::DomainRule::Substr(s) => Some(pb::xray::common::geodata::DomainRule {
                value: Some(DValue::Custom(geodata::Domain {
                    r#type: 0,
                    value: s.clone(),
                    attribute: Vec::new(),
                })),
            }),
            crate::router::DomainRule::Regex(re) => Some(pb::xray::common::geodata::DomainRule {
                value: Some(DValue::Custom(geodata::Domain {
                    r#type: 1,
                    value: re.as_str().to_string(),
                    attribute: Vec::new(),
                })),
            }),
            crate::router::DomainRule::Domain(d) => Some(pb::xray::common::geodata::DomainRule {
                value: Some(DValue::Custom(geodata::Domain {
                    r#type: 2,
                    value: d.clone(),
                    attribute: Vec::new(),
                })),
            }),
            crate::router::DomainRule::Full(f) => Some(pb::xray::common::geodata::DomainRule {
                value: Some(DValue::Custom(geodata::Domain {
                    r#type: 3,
                    value: f.clone(),
                    attribute: Vec::new(),
                })),
            }),
            _ => None,
        })
        .collect();
    let mut ips_excluded = Vec::new();
    for rule in &sniff.ips_excluded {
        if rule.never {
            continue;
        }
        for net in rule.nets.iter() {
            let (ip, prefix) = match net {
                ipnet::IpNet::V4(n) => (n.network().octets().to_vec(), n.prefix_len()),
                ipnet::IpNet::V6(n) => (n.network().octets().to_vec(), n.prefix_len()),
            };
            ips_excluded.push(pb::xray::common::geodata::IpRule {
                value: Some(IValue::Custom(geodata::CidrRule {
                    cidr: Some(geodata::Cidr { ip, prefix: prefix as u32 }),
                    reverse_match: rule.negate,
                })),
            });
        }
    }
    SniffingConfigMsg {
        enabled: sniff.enabled,
        destination_override: sniff.dest_override.clone(),
        domains_excluded,
        metadata_only: sniff.metadata_only,
        route_only: sniff.route_only,
        ips_excluded,
    }
}

fn proxy_settings_for_inbound(spec: &InboundSpec) -> Result<pb::xray::common::serial::TypedMessage, String> {
    let make = |typ: &str, bytes: Vec<u8>| tm(typ, bytes);
    match &spec.protocol {
        InboundProtocol::Vless(v) => {
            let msg = VlessInboundConfigMsg {
                users: users_to_proto("vless", &v.users)?,
                fallbacks: v.fallbacks.iter().map(fallback_to_proto).collect(),
                decryption: v.decryption.clone(),
            };
            Ok(make("xray.proxy.vless.inbound.Config", msg.encode_to_vec()))
        }
        InboundProtocol::Trojan(t) => {
            let msg = TrojanServerConfigMsg {
                users: users_to_proto("trojan", &t.users)?,
                fallbacks: t.fallbacks.iter().map(fallback_to_proto).collect(),
            };
            Ok(make("xray.proxy.trojan.ServerConfig", msg.encode_to_vec()))
        }
        InboundProtocol::Vmess(v) => {
            let msg = VmessInboundConfigMsg {
                user: users_to_proto("vmess", &v.users)?,
                default: None,
            };
            Ok(make("xray.proxy.vmess.inbound.Config", msg.encode_to_vec()))
        }
        InboundProtocol::Socks(s) => {
            let auth_type = if s.auth == "password" || (s.auth.is_empty() && !s.accounts.is_empty()) { 1 } else { 0 };
            let msg = SocksServerConfigMsg {
                auth_type,
                accounts: s.accounts.clone(),
                address: None,
                udp_enabled: s.udp_enabled,
                user_level: s.user_level,
            };
            Ok(make("xray.proxy.socks.ServerConfig", msg.encode_to_vec()))
        }
        InboundProtocol::Http(h) => {
            let msg = HttpServerConfigMsg {
                accounts: h.accounts.clone(),
                allow_transparent: h.allow_transparent,
                user_level: h.user_level,
            };
            Ok(make("xray.proxy.http.ServerConfig", msg.encode_to_vec()))
        }
        InboundProtocol::Dokodemo(d) => {
            let rewrite_address = d.rewrite_address.as_ref().map(address_to_proto);
            let msg = DokodemoConfigMsg {
                rewrite_address,
                rewrite_port: d.rewrite_port.unwrap_or(0) as u32,
                port_map: d.port_map.clone(),
                follow_redirect: d.follow_redirect,
                user_level: d.user_level,
                allowed_networks: d
                    .allowed_networks
                    .iter()
                    .map(|n| match n {
                        Network::Tcp => 2,
                        Network::Udp => 3,
                    })
                    .collect(),
            };
            Ok(make("xray.proxy.dokodemo.Config", msg.encode_to_vec()))
        }
        InboundProtocol::Shadowsocks(s) => {
            let network = if s.udp_enabled { vec![2, 3] } else { vec![2] };
            if let Some(relay) = &s.relay {
                let method = match relay.method {
                    crate::proto::ss2022::Ss2022Method::Aes128Gcm => "2022-blake3-aes-128-gcm",
                    crate::proto::ss2022::Ss2022Method::Aes256Gcm => "2022-blake3-aes-256-gcm",
                    crate::proto::ss2022::Ss2022Method::ChaCha20Poly1305 => {
                        "2022-blake3-chacha20-poly1305"
                    }
                };
                let destinations = relay
                    .destinations
                    .iter()
                    .map(|d| Ss2022RelayDestinationMsg {
                        key: base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            &d.key,
                        ),
                        address: Some(destination_addr(&d.server)),
                        port: d.server.port as u32,
                        email: d.email.clone(),
                        level: d.level as i32,
                    })
                    .collect();
                let msg = Ss2022RelayServerConfigMsg {
                    method: method.to_string(),
                    key: base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        &relay.psk,
                    ),
                    destinations,
                    network,
                };
                return Ok(make(
                    "xray.proxy.shadowsocks_2022.RelayServerConfig",
                    msg.encode_to_vec(),
                ));
            }
            let users = users_to_proto("shadowsocks", &s.users)?;
            if let Some(server_psk) = &s.server_psk {
                let method = users
                    .first()
                    .and_then(|_| s.users.all().first().map(|u| u.cipher.clone()))
                    .unwrap_or_default();
                let msg = Ss2022MultiUserServerConfigMsg {
                    method,
                    key: server_psk.clone(),
                    users,
                    network: network
                        .iter()
                        .map(|n| match *n {
                            2 => 2,
                            _ => 3,
                        })
                        .collect(),
                };
                return Ok(make(
                    "xray.proxy.shadowsocks_2022.MultiUserServerConfig",
                    msg.encode_to_vec(),
                ));
            }
            let all_users = s.users.all();
            if let Some(first) = all_users.first() {
                if crate::proto::ss2022::Ss2022Method::from_str(&first.cipher).is_some() {
                    let msg = Ss2022ServerConfigMsg {
                        method: first.cipher.clone(),
                        key: first.password.clone(),
                        email: first.email.clone(),
                        level: first.level as i32,
                        network: network
                            .iter()
                            .map(|n| match *n {
                                2 => 2,
                                _ => 3,
                            })
                            .collect(),
                    };
                    return Ok(make(
                        "xray.proxy.shadowsocks_2022.ServerConfig",
                        msg.encode_to_vec(),
                    ));
                }
            }
            let msg = ShadowsocksServerConfigMsg { users, network };
            Ok(make("xray.proxy.shadowsocks.ServerConfig", msg.encode_to_vec()))
        }
    }
}

pub fn inbound_spec_to_handler(
    spec: &InboundSpec,
) -> Result<pb::xray::core::InboundHandlerConfig, String> {
    inbound_spec_to_handler_with_options(spec, true)
}

pub fn inbound_spec_to_handler_with_options(
    spec: &InboundSpec,
    include_stream: bool,
) -> Result<pb::xray::core::InboundHandlerConfig, String> {
    let listen = if let Some(path) = &spec.listen_unix {
        ip_or_domain_from_str(path)
    } else {
        ip_or_domain_from_str(&spec.listen.to_string())
    };
    let sniff = &spec.sniffing;
    let sniff_is_default = !sniff.enabled
        && sniff.dest_override.is_empty()
        && sniff.domains_excluded.is_empty()
        && sniff.ips_excluded.is_empty()
        && !sniff.metadata_only
        && !sniff.route_only;
    let receiver = ReceiverConfig {
        port_list: ports_to_port_list(&spec.ports),
        listen: Some(listen),
        stream_settings: if include_stream {
            Some(stream_to_proto(&spec.stream))
        } else {
            None
        },
        receive_original_destination: false,
        sniffing_settings: if sniff_is_default {
            None
        } else {
            Some(sniffing_to_proto(&sniff))
        },
    };
    let receiver_msg = tm(
        "xray.app.proxyman.ReceiverConfig",
        receiver.encode_to_vec(),
    );
    let proxy_msg = proxy_settings_for_inbound(spec)?;
    Ok(pb::xray::core::InboundHandlerConfig {
        tag: spec.tag.clone(),
        receiver_settings: Some(receiver_msg),
        proxy_settings: Some(proxy_msg),
    })
}

pub fn inbound_handler_from_config(
    cfg: &crate::config::InboundConfig,
) -> Result<pb::xray::core::InboundHandlerConfig, String> {
    let spec = crate::inbound::parse_inbound_json(cfg)?;
    inbound_spec_to_handler_with_options(&spec, !cfg.stream_settings.is_null())
}

fn endpoint_proto(server: &Destination, user: pb::xray::common::protocol::User) -> ServerEndpointMsg {
    ServerEndpointMsg {
        address: Some(destination_addr(server)),
        port: server.port as u32,
        user: Some(user),
    }
}

fn vmess_security_code(name: &str) -> i32 {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aes128-gcm" => 3,
        "chacha20-poly1305" | "chacha20" => 4,
        "none" => 5,
        "zero" => 6,
        _ => 2,
    }
}

fn proxy_settings_for_outbound(
    spec: &OutboundSpec,
) -> Result<pb::xray::common::serial::TypedMessage, String> {
    let make = |typ: &str, bytes: Vec<u8>| tm(typ, bytes);
    match &spec.protocol {
        OutboundProtocol::Freedom(f) => {
            let code = match f.domain_strategy.to_ascii_lowercase().as_str() {
                "useip" => 1,
                "useipv4" => 2,
                "useipv6" => 3,
                "useipv4v6" => 4,
                "useipv6v4" => 5,
                "forceip" => 6,
                "forceipv4" => 7,
                "forceipv6" => 8,
                "forceipv4v6" => 9,
                "forceipv6v4" => 10,
                _ => 0,
            };
            let mut final_rules = Vec::new();
            for r in &f.final_rules {
                let action = match r.action {
                    crate::proxy::FreedomRuleAction::Allow => 0,
                    crate::proxy::FreedomRuleAction::Block => 1,
                };
                let networks = r
                    .networks
                    .as_ref()
                    .map(|list| {
                        list.iter()
                            .filter_map(|n| match n.to_ascii_lowercase().as_str() {
                                "tcp" => Some(2),
                                "udp" => Some(3),
                                _ => None,
                            })
                            .collect::<Vec<i32>>()
                    })
                    .unwrap_or_default();
                let port_list = r.ports.as_ref().map(|ports| PortList {
                    range: ports
                        .iter()
                        .map(|(from, to)| PortRange {
                            from: *from as u32,
                            to: *to as u32,
                        })
                        .collect(),
                });
                let mut ip = Vec::new();
                if let Some(nets) = &r.ips {
                    for net in nets {
                        let (bytes, prefix) = match net {
                            ipnet::IpNet::V4(n) => (n.network().octets().to_vec(), n.prefix_len()),
                            ipnet::IpNet::V6(n) => (n.network().octets().to_vec(), n.prefix_len()),
                        };
                        ip.push(crate::pb::xray::common::geodata::IpRule {
                            value: Some(
                                crate::pb::xray::common::geodata::ip_rule::Value::Custom(
                                    crate::pb::xray::common::geodata::CidrRule {
                                        cidr: Some(crate::pb::xray::common::geodata::Cidr {
                                            ip: bytes,
                                            prefix: prefix as u32,
                                        }),
                                        reverse_match: false,
                                    },
                                ),
                            ),
                        });
                    }
                }
                let block_delay = if r.block_delay_min == 30 && r.block_delay_max == 90 {
                    None
                } else {
                    Some(FreedomRangeMsg {
                        min: r.block_delay_min,
                        max: r.block_delay_max,
                    })
                };
                final_rules.push(FreedomFinalRuleMsg {
                    action,
                    networks,
                    port_list,
                    ip,
                    block_delay,
                });
            }
            let destination_override = f.redirect.as_deref().and_then(|r| {
                let d = crate::outbound::parse_redirect(r, &Destination::new(Address::Ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)), 0)).ok()?;
                Some(crate::api::payload::DestinationOverrideMsg {
                    server: Some(ServerEndpointMsg {
                        address: Some(ip_or_domain_from_str(&d.address.to_string())),
                        port: d.port as u32,
                        user: None,
                    }),
                })
            });
            let msg = FreedomConfigMsg {
                domain_strategy: code,
                destination_override,
                user_level: 0,
                final_rules,
            };
            Ok(make("xray.proxy.freedom.Config", msg.encode_to_vec()))
        }
        OutboundProtocol::Blackhole => {
            let msg = BlackholeConfigMsg {};
            Ok(make("xray.proxy.blackhole.Config", msg.encode_to_vec()))
        }
        OutboundProtocol::Socks(c) => {
            let user = pb::xray::common::protocol::User {
                level: 0,
                email: String::new(),
                account: Some(tm(
                    "xray.proxy.socks.Account",
                    SocksAccountMsg {
                        username: c.username.clone(),
                        password: c.password.clone(),
                    }
                    .encode_to_vec(),
                )),
            };
            let msg = SocksClientConfigMsg {
                server: Some(endpoint_proto(&c.server, user)),
            };
            Ok(make("xray.proxy.socks.ClientConfig", msg.encode_to_vec()))
        }
        OutboundProtocol::Http(c) => {
            let user = pb::xray::common::protocol::User {
                level: 0,
                email: String::new(),
                account: Some(tm(
                    "xray.proxy.http.Account",
                    SocksAccountMsg {
                        username: c.username.clone(),
                        password: c.password.clone(),
                    }
                    .encode_to_vec(),
                )),
            };
            let msg = HttpClientConfigMsg {
                server: Some(endpoint_proto(&c.server, user)),
            };
            Ok(make("xray.proxy.http.ClientConfig", msg.encode_to_vec()))
        }
        OutboundProtocol::Vless(c) => {
            let account = tm(
                "xray.proxy.vless.Account",
                VlessAccountMsg {
                    id: c.uuid.clone(),
                    flow: c.flow.clone(),
                    encryption: c.encryption.clone(),
                    xor_mode: 0,
                    seconds: 0,
                    padding: String::new(),
                    reverse: c.reverse.as_ref().map(|r| VlessReverseMsg {
                        tag: r.tag.clone(),
                        sniffing: r.sniffing.as_ref().map(sniffing_to_proto),
                    }),
                    testpre: c.testpre,
                    testseed: c.testseed.clone(),
                }
                .encode_to_vec(),
            );
            let user = pb::xray::common::protocol::User {
                level: c.level,
                email: c.email.clone(),
                account: Some(account),
            };
            let msg = VlessOutboundConfigMsg {
                vnext: Some(endpoint_proto(&c.server, user)),
            };
            Ok(make(
                "xray.proxy.vless.outbound.Config",
                msg.encode_to_vec(),
            ))
        }
        OutboundProtocol::Trojan(c) => {
            let account = tm(
                "xray.proxy.trojan.Account",
                TrojanAccountMsg {
                    password: c.password.clone(),
                }
                .encode_to_vec(),
            );
            let user = pb::xray::common::protocol::User {
                level: c.level,
                email: c.email.clone(),
                account: Some(account),
            };
            let msg = TrojanClientConfigMsg {
                server: Some(endpoint_proto(&c.server, user)),
            };
            Ok(make("xray.proxy.trojan.ClientConfig", msg.encode_to_vec()))
        }
        OutboundProtocol::Shadowsocks(c) => {
            if crate::proto::ss2022::Ss2022Method::from_str(&c.method).is_some() {
                let msg = Ss2022ClientConfigMsg {
                    address: Some(destination_addr(&c.server)),
                    port: c.server.port as u32,
                    method: c.method.clone(),
                    key: c.password.clone(),
                };
                return Ok(make(
                    "xray.proxy.shadowsocks_2022.ClientConfig",
                    msg.encode_to_vec(),
                ));
            }
            let code = ss_cipher_code(&c.method)
                .ok_or_else(|| format!("unsupported shadowsocks cipher '{}'", c.method))?;
            let account = tm(
                "xray.proxy.shadowsocks.Account",
                ShadowsocksAccountMsg {
                    password: c.password.clone(),
                    cipher_type: code,
                }
                .encode_to_vec(),
            );
            let user = pb::xray::common::protocol::User {
                level: c.level,
                email: c.email.clone(),
                account: Some(account),
            };
            let msg = ShadowsocksClientConfigMsg {
                server: Some(endpoint_proto(&c.server, user)),
            };
            Ok(make(
                "xray.proxy.shadowsocks.ClientConfig",
                msg.encode_to_vec(),
            ))
        }
        OutboundProtocol::Vmess(c) => {
            let account = tm(
                "xray.proxy.vmess.Account",
                VmessAccountMsg {
                    id: c.uuid.clone(),
                    security_settings: Some(SecurityConfigMsg {
                        r#type: vmess_security_code(&c.security),
                    }),
                    tests_enabled: c.experiments.clone(),
                }
                .encode_to_vec(),
            );
            let user = pb::xray::common::protocol::User {
                level: c.level,
                email: c.email.clone(),
                account: Some(account),
            };
            let msg = VmessOutboundConfigMsg {
                receiver: Some(endpoint_proto(&c.server, user)),
            };
            Ok(make(
                "xray.proxy.vmess.outbound.Config",
                msg.encode_to_vec(),
            ))
        }
        OutboundProtocol::Dns(_) => Err(
            "dns outbound proto conversion is not implemented".to_string(),
        ),
        OutboundProtocol::Loopback(_) => Err(
            "loopback outbound proto conversion is not implemented".to_string(),
        ),
    }
}

fn stream_is_default_tcp(spec: &Ts) -> bool {
    normalize_net(&spec.network) == "tcp"
        && (spec.security.is_empty() || spec.security.eq_ignore_ascii_case("none"))
        && spec.tls.is_none()
        && spec.ws.is_none()
        && spec.http_upgrade.is_none()
        && spec.grpc.is_none()
        && spec.xhttp.is_none()
        && spec.kcp.is_none()
}

fn domain_strategy_code(s: &str) -> i32 {
    match s.to_ascii_lowercase().as_str() {
        "asis" => 0,
        "useip" => 1,
        "useipv4" => 2,
        "useipv6" => 3,
        "useipv4v6" => 4,
        "useipv6v4" => 5,
        "forceip" => 6,
        "forceipv4" => 7,
        "forceipv6" => 8,
        "forceipv4v6" => 9,
        "forceipv6v4" => 10,
        _ => 0,
    }
}

fn sockopt_to_proto(so: &crate::transport::SockoptSettings) -> crate::api::payload::SocketConfigMsg {
    crate::api::payload::SocketConfigMsg {
        mark: so.mark.unwrap_or(0),
        tfo: so.tcp_fast_open,
        tproxy: match so.tproxy.as_str() {
            "tproxy" => 1,
            "redirect" => 2,
            _ => 0,
        },
        accept_proxy_protocol: so.accept_proxy_protocol,
        domain_strategy: so.domain_strategy.as_deref().map(domain_strategy_code).unwrap_or(0),
        dialer_proxy: so.dialer_proxy.clone().unwrap_or_default(),
        tcp_keepalive_interval: so.tcp_keepalive_interval.unwrap_or(0),
        tcp_keepalive_idle: so.tcp_keepalive_idle.unwrap_or(0),
        tcp_congestion: so.tcp_congestion.clone().unwrap_or_default(),
        interface: so.interface.clone().unwrap_or_default(),
        v6only: so.v6only,
        tcp_window_clamp: so.tcp_window_clamp.unwrap_or(0),
        tcp_user_timeout: so.tcp_user_timeout.unwrap_or(0),
        tcp_max_seg: so.tcp_max_seg.unwrap_or(0),
        tcp_mptcp: so.tcp_mptcp,
        trusted_x_forwarded_for: so.trusted_x_forwarded_for.clone(),
    }
}

pub fn outbound_spec_to_handler(
    spec: &OutboundSpec,
) -> Result<pb::xray::core::OutboundHandlerConfig, String> {
    outbound_spec_to_handler_with_options(spec, false)
}

pub fn outbound_spec_to_handler_with_options(
    spec: &OutboundSpec,
    stream_explicit: bool,
) -> Result<pb::xray::core::OutboundHandlerConfig, String> {
    let sender = SenderConfigMsg {
        via: spec.send_through.as_ref().map(|s| ip_or_domain_from_str(s)),
        stream_settings: if stream_explicit || !stream_is_default_tcp(&spec.stream) || spec.stream.sockopt.is_some() {
            Some(stream_to_proto(&spec.stream))
        } else {
            None
        },
        proxy_settings: spec.dialer_proxy.as_ref().map(|tag| crate::api::payload::ProxyConfigMsg {
            tag: tag.clone(),
            transport_layer_proxy: false,
        }),
        multiplex_settings: spec.mux.as_ref().map(|m| crate::api::payload::MultiplexingConfigMsg {
            enabled: m.enabled,
            concurrency: m.concurrency,
            xudp_concurrency: m.xudp_concurrency,
            xudp_proxy_udp443: m.xudp_proxy_udp443.clone(),
        }),
        target_strategy: spec.target_strategy.as_deref().map(domain_strategy_code).unwrap_or(0),
    };
    let sender_msg = tm("xray.app.proxyman.SenderConfig", sender.encode_to_vec());
    let proxy_msg = proxy_settings_for_outbound(spec)?;
    Ok(pb::xray::core::OutboundHandlerConfig {
        tag: spec.tag.clone(),
        sender_settings: Some(sender_msg),
        proxy_settings: Some(proxy_msg),
        expire: 0,
        comment: String::new(),
    })
}

pub fn outbound_handler_from_config(
    cfg: &crate::config::OutboundConfig,
) -> Result<pb::xray::core::OutboundHandlerConfig, String> {
    let spec = crate::app::parse_outbound_json(cfg)?;
    outbound_spec_to_handler_with_options(&spec, !cfg.stream_settings.is_null())
}

fn parse_domain_to_proto(value: &str) -> pb::xray::common::geodata::DomainRule {
    use crate::pb::xray::common::geodata as geodata;
    use geodata::domain_rule::Value as DValue;
    let v = value.trim();
    if let Some(rest) = v.strip_prefix("geosite:") {
        let (file, code_attrs) = match rest.split_once(':') {
            Some((f, c)) => (f.to_string(), c.to_string()),
            None => ("geosite.dat".to_string(), rest.to_string()),
        };
        let (code, attrs) = match code_attrs.split_once('@') {
            Some((c, a)) => (c.to_string(), a.to_string()),
            None => (code_attrs, String::new()),
        };
        return pb::xray::common::geodata::DomainRule {
            value: Some(DValue::Geosite(geodata::GeoSiteRule { file, code, attrs })),
        };
    }
    let lower = v.to_ascii_lowercase();
    let (typ, value) = if lower.starts_with("full:") {
        (3, v[5..].to_string())
    } else if lower.starts_with("domain:") {
        (2, v[7..].to_string())
    } else if lower.starts_with("regexp:") {
        (1, v[7..].to_string())
    } else if lower.starts_with("substr:") {
        (0, v[7..].to_string())
    } else if lower.starts_with("keyword:") {
        (0, v[8..].to_string())
    } else {
        (0, v.to_string())
    };
    pb::xray::common::geodata::DomainRule {
        value: Some(DValue::Custom(geodata::Domain {
            r#type: typ,
            value,
            attribute: Vec::new(),
        })),
    }
}

fn parse_ip_to_proto(value: &str) -> pb::xray::common::geodata::IpRule {
    use crate::pb::xray::common::geodata as geodata;
    use geodata::ip_rule::Value as IValue;
    let v = value.trim();
    let (reverse, rest) = match v.strip_prefix('!') {
        Some(r) => (true, r),
        None => (false, v),
    };
    if let Some(g) = rest.strip_prefix("geoip:") {
        let (file, code) = match g.split_once(':') {
            Some((f, c)) => (f.to_string(), c.to_string()),
            None => ("geoip.dat".to_string(), g.to_string()),
        };
        return pb::xray::common::geodata::IpRule {
            value: Some(IValue::Geoip(geodata::GeoIpRule {
                file,
                code,
                reverse_match: reverse,
            })),
        };
    }
    let net = if rest.contains('/') {
        rest.parse::<ipnet::IpNet>().ok()
    } else {
        rest.parse::<std::net::IpAddr>()
            .ok()
            .map(|ip| match ip {
                std::net::IpAddr::V4(v4) => ipnet::IpNet::V4(
                    ipnet::Ipv4Net::new(v4, 32).expect("v4 /32"),
                ),
                std::net::IpAddr::V6(v6) => ipnet::IpNet::V6(
                    ipnet::Ipv6Net::new(v6, 128).expect("v6 /128"),
                ),
            })
    };
    match net {
        Some(net) => {
            let (ip, prefix) = match net {
                ipnet::IpNet::V4(n) => (n.network().octets().to_vec(), n.prefix_len()),
                ipnet::IpNet::V6(n) => (n.network().octets().to_vec(), n.prefix_len()),
            };
            pb::xray::common::geodata::IpRule {
                value: Some(IValue::Custom(geodata::CidrRule {
                    cidr: Some(geodata::Cidr {
                        ip,
                        prefix: prefix as u32,
                    }),
                    reverse_match: reverse,
                })),
            }
        }
        None => pb::xray::common::geodata::IpRule {
            value: Some(IValue::Custom(geodata::CidrRule {
                cidr: None,
                reverse_match: reverse,
            })),
        },
    }
}

fn parse_ports_to_proto(list: &[String]) -> Option<pb::xray::common::net::PortList> {
    let mut out = Vec::new();
    for s in list {
        let _ = parse_port_string(s, &mut out);
    }
    if out.is_empty() {
        None
    } else {
        Some(pb::xray::common::net::PortList {
            range: out
                .iter()
                .map(|(from, to)| pb::xray::common::net::PortRange {
                    from: *from as u32,
                    to: *to as u32,
                })
                .collect(),
        })
    }
}

fn rule_json_to_proto(
    rule: &RoutingRuleJson,
) -> Result<pb::xray::app::router::RoutingRule, String> {
    use pb::xray::app::router::routing_rule::TargetTag;
    let target_tag = if let Some(tag) = rule.outbound_tag.as_ref().filter(|s| !s.is_empty()) {
        Some(TargetTag::Tag(tag.clone()))
    } else if let Some(tag) = rule.balancer_tag.as_ref().filter(|s| !s.is_empty()) {
        Some(TargetTag::BalancingTag(tag.clone()))
    } else {
        return Err("neither outboundTag nor balancerTag is specified in routing rule".to_string());
    };
    let domains = rule
        .domain
        .as_ref()
        .or(rule.domains.as_ref())
        .map(|list| list.iter().map(|d| parse_domain_to_proto(d)).collect())
        .unwrap_or_default();
    let ips = rule
        .ip
        .as_ref()
        .map(|list| list.iter().map(|i| parse_ip_to_proto(i)).collect())
        .unwrap_or_default();
    let source_ips = rule
        .source_ip
        .as_ref()
        .or(rule.source.as_ref())
        .map(|list| list.iter().map(|i| parse_ip_to_proto(i)).collect())
        .unwrap_or_default();
    let mut networks = Vec::new();
    if let Some(list) = &rule.network {
        for item in list {
            for part in item.split(',').map(|x| x.trim().to_ascii_lowercase()) {
                match part.as_str() {
                    "tcp" => networks.push(2),
                    "udp" => networks.push(3),
                    "" => {}
                    other => return Err(format!("unknown network: {other}")),
                }
            }
        }
    }
    Ok(pb::xray::app::router::RoutingRule {
        target_tag,
        rule_tag: rule.rule_tag.clone().unwrap_or_default(),
        domain: domains,
        ip: ips,
        port_list: rule.port.as_ref().and_then(|p| parse_ports_to_proto(p)),
        networks,
        source_ip: source_ips,
        source_port_list: rule
            .source_port
            .as_ref()
            .and_then(|p| parse_ports_to_proto(p)),
        user_email: rule.user.clone().unwrap_or_default(),
        inbound_tag: rule.inbound_tag.clone().unwrap_or_default(),
        protocol: rule.protocol.clone().unwrap_or_default(),
        attributes: rule.attrs.clone().unwrap_or_default(),
        local_ip: Vec::new(),
        local_port_list: None,
        vless_route_list: None,
        process: Vec::new(),
        webhook: None,
    })
}

pub fn routing_config_to_proto(
    routing: &RoutingConfig,
) -> Result<pb::xray::app::router::Config, String> {
    let mut rules = Vec::new();
    for r in &routing.rules {
        rules.push(rule_json_to_proto(r)?);
    }
    let domain_strategy = match routing.domain_strategy.as_deref().unwrap_or("AsIs") {
        "IpIfNonMatch" => 2,
        "IpOnDemand" => 3,
        _ => 0,
    };
    Ok(pb::xray::app::router::Config {
        domain_strategy,
        rule: rules,
        balancing_rule: Vec::new(),
    })
}

pub fn routing_config_typed(routing: &RoutingConfig) -> Result<pb::xray::common::serial::TypedMessage, String> {
    let cfg = routing_config_to_proto(routing)?;
    Ok(tm("xray.app.router.Config", cfg.encode_to_vec()))
}

pub fn make_source_ip_block_rule(
    rule_tag: &str,
    inbound: &str,
    outbound: &str,
    sources: &[String],
) -> Result<pb::xray::common::serial::TypedMessage, String> {
    let mut source_ip = Vec::new();
    for s in sources {
        source_ip.push(parse_ip_to_proto(s));
    }
    let rule = pb::xray::app::router::RoutingRule {
        target_tag: Some(pb::xray::app::router::routing_rule::TargetTag::Tag(
            outbound.to_string(),
        )),
        rule_tag: rule_tag.to_string(),
        domain: Vec::new(),
        ip: Vec::new(),
        port_list: None,
        networks: Vec::new(),
        source_ip,
        source_port_list: None,
        user_email: Vec::new(),
        inbound_tag: if inbound.is_empty() {
            Vec::new()
        } else {
            vec![inbound.to_string()]
        },
        protocol: Vec::new(),
        attributes: HashMap::new(),
        local_ip: Vec::new(),
        local_port_list: None,
        vless_route_list: None,
        process: Vec::new(),
        webhook: None,
    };
    let cfg = pb::xray::app::router::Config {
        domain_strategy: 0,
        rule: vec![rule],
        balancing_rule: Vec::new(),
    };
    Ok(tm("xray.app.router.Config", cfg.encode_to_vec()))
}


#[derive(Clone, PartialEq, prost::Message)]
struct LogConfigProto {
    #[prost(int32, tag = "1")]
    error_log_type: i32,
    #[prost(int32, tag = "2")]
    error_log_level: i32,
    #[prost(string, tag = "3")]
    error_log_path: String,
    #[prost(int32, tag = "4")]
    access_log_type: i32,
    #[prost(string, tag = "5")]
    access_log_path: String,
    #[prost(bool, tag = "6")]
    enable_dns_log: bool,
    #[prost(string, tag = "7")]
    mask_address: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct CommanderConfigProto {
    #[prost(string, tag = "1")]
    tag: String,
    #[prost(string, tag = "3")]
    listen: String,
    #[prost(message, repeated, tag = "2")]
    service: Vec<pb::xray::common::serial::TypedMessage>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PolicySecondProto {
    #[prost(uint32, tag = "1")]
    value: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PolicyTimeoutProto {
    #[prost(message, optional, tag = "1")]
    handshake: Option<PolicySecondProto>,
    #[prost(message, optional, tag = "2")]
    connection_idle: Option<PolicySecondProto>,
    #[prost(message, optional, tag = "3")]
    uplink_only: Option<PolicySecondProto>,
    #[prost(message, optional, tag = "4")]
    downlink_only: Option<PolicySecondProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PolicyStatsProto {
    #[prost(bool, tag = "1")]
    user_uplink: bool,
    #[prost(bool, tag = "2")]
    user_downlink: bool,
    #[prost(bool, tag = "3")]
    user_online: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PolicyBufferProto {
    #[prost(int32, tag = "1")]
    connection: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PolicyProto {
    #[prost(message, optional, tag = "1")]
    timeout: Option<PolicyTimeoutProto>,
    #[prost(message, optional, tag = "2")]
    stats: Option<PolicyStatsProto>,
    #[prost(message, optional, tag = "3")]
    buffer: Option<PolicyBufferProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SystemPolicyStatsProto {
    #[prost(bool, tag = "1")]
    inbound_uplink: bool,
    #[prost(bool, tag = "2")]
    inbound_downlink: bool,
    #[prost(bool, tag = "3")]
    outbound_uplink: bool,
    #[prost(bool, tag = "4")]
    outbound_downlink: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
struct SystemPolicyProto {
    #[prost(message, optional, tag = "1")]
    stats: Option<SystemPolicyStatsProto>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct PolicyConfigProto {
    #[prost(btree_map = "uint32, message", tag = "1")]
    level: std::collections::BTreeMap<u32, PolicyProto>,
    #[prost(message, optional, tag = "2")]
    system: Option<SystemPolicyProto>,
}

fn json_u32(v: &serde_json::Value, key: &str) -> Option<u32> {
    v.get(key).and_then(|x| x.as_u64()).map(|n| n as u32)
}

fn json_bool(v: &serde_json::Value, key: &str) -> bool {
    v.get(key).and_then(|x| x.as_bool()).unwrap_or(false)
}

fn policy_second(v: Option<&serde_json::Value>, key: &str) -> Option<PolicySecondProto> {
    v.and_then(|obj| json_u32(obj, key)).map(|value| PolicySecondProto { value })
}

fn policy_config_to_proto(policy: &serde_json::Value) -> PolicyConfigProto {
    let mut level = std::collections::BTreeMap::new();
    if let Some(levels) = policy.get("levels").and_then(|v| v.as_object()) {
        for (k, v) in levels {
            let Ok(idx) = k.parse::<u32>() else { continue };
            if v.is_null() {
                continue;
            }
            let timeout = if ["handshake", "connIdle", "uplinkOnly", "downlinkOnly"]
                .iter()
                .any(|f| v.get(*f).is_some())
            {
                Some(PolicyTimeoutProto {
                    handshake: policy_second(Some(v), "handshake"),
                    connection_idle: policy_second(Some(v), "connIdle"),
                    uplink_only: policy_second(Some(v), "uplinkOnly"),
                    downlink_only: policy_second(Some(v), "downlinkOnly"),
                })
            } else {
                None
            };
            let stats = Some(PolicyStatsProto {
                user_uplink: json_bool(v, "statsUserUplink"),
                user_downlink: json_bool(v, "statsUserDownlink"),
                user_online: json_bool(v, "statsUserOnline"),
            });
            let buffer = v.get("bufferSize").and_then(|x| x.as_i64()).map(|n| {
                let bs = if n >= 0 { (n * 1024) as i32 } else { -1 };
                PolicyBufferProto { connection: bs }
            });
            level.insert(
                idx,
                PolicyProto {
                    timeout,
                    stats,
                    buffer,
                },
            );
        }
    }
    let system = policy.get("system").map(|sys| SystemPolicyProto {
        stats: Some(SystemPolicyStatsProto {
            inbound_uplink: json_bool(sys, "statsInboundUplink"),
            inbound_downlink: json_bool(sys, "statsInboundDownlink"),
            outbound_uplink: json_bool(sys, "statsOutboundUplink"),
            outbound_downlink: json_bool(sys, "statsOutboundDownlink"),
        }),
    });
    PolicyConfigProto { level, system }
}

fn command_service_type(name: &str) -> Option<&'static str> {
    match name {
        "HandlerService" => Some("xray.app.proxyman.command.Config"),
        "RoutingService" => Some("xray.app.router.command.Config"),
        "StatsService" => Some("xray.app.stats.command.Config"),
        "LoggerService" => Some("xray.app.log.command.Config"),
        "ReflectionService" => Some("xray.app.commander.ReflectionConfig"),
        "ObservatoryService" => Some("xray.core.app.observatory.command.Config"),
        _ => None,
    }
}

pub fn app_configs_to_proto(
    config: &crate::config::XrayConfig,
    include_routing: bool,
) -> Result<Vec<pb::xray::common::serial::TypedMessage>, String> {
    let mut apps = Vec::new();
    let log = &config.log;
    let level_str = log
        .loglevel
        .clone()
        .unwrap_or_else(|| "warning".to_string())
        .to_ascii_lowercase();
    let error_log_level = match level_str.as_str() {
        "debug" => 4,
        "info" => 3,
        "warning" | "warn" => 2,
        "error" => 1,
        "none" | "silent" => 0,
        _ => 2,
    };
    let error_path = log
        .error
        .clone()
        .filter(|p| !p.is_empty() && p != "none")
        .unwrap_or_default();
    let access_path = log
        .access
        .clone()
        .filter(|p| !p.is_empty() && p != "none")
        .unwrap_or_default();
    let log_msg = LogConfigProto {
        error_log_type: if error_path.is_empty() { 1 } else { 2 },
        error_log_level,
        error_log_path: error_path,
        access_log_type: if access_path.is_empty() { 0 } else { 2 },
        access_log_path: access_path,
        enable_dns_log: log.dns_log,
        mask_address: log.mask_address.clone().unwrap_or_default(),
    };
    apps.push(tm("xray.app.log.Config", log_msg.encode_to_vec()));
    apps.push(tm("xray.app.dispatcher.Config", Vec::new()));
    apps.push(tm("xray.app.proxyman.InboundConfig", Vec::new()));
    apps.push(tm("xray.app.proxyman.OutboundConfig", Vec::new()));
    if config.api.is_enabled() {
        let services = config
            .api
            .services
            .iter()
            .filter_map(|s| {
                command_service_type(s).map(|t| pb::xray::common::serial::TypedMessage {
                    r#type: t.to_string(),
                    value: Vec::new(),
                })
            })
            .collect();
        let commander = CommanderConfigProto {
            tag: config.api.tag.clone(),
            listen: config.api.listen.clone(),
            service: services,
        };
        apps.push(tm("xray.app.commander.Config", commander.encode_to_vec()));
    }
    if !config.stats.is_null() {
        apps.push(tm("xray.app.stats.Config", Vec::new()));
    }
    if include_routing {
        apps.push(routing_config_typed(&config.routing)?);
    }
    if !config.policy.is_null() {
        let policy = policy_config_to_proto(&config.policy);
        apps.push(tm("xray.app.policy.Config", policy.encode_to_vec()));
    }
    Ok(apps)
}
