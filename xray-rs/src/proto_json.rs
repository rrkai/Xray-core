use crate::api::payload::*;
use crate::pb;
use pb::xray::common::serial::TypedMessage;
use base64::Engine;
use prost::Message;
use serde_json::{json, Map, Value};

fn obj() -> Map<String, Value> {
    Map::new()
}

fn put_str(m: &mut Map<String, Value>, k: &str, v: &str) {
    if !v.is_empty() {
        m.insert(k.to_string(), json!(v));
    }
}

fn put_u64(m: &mut Map<String, Value>, k: &str, v: u64) {
    if v != 0 {
        m.insert(k.to_string(), json!(v));
    }
}

fn put_i64(m: &mut Map<String, Value>, k: &str, v: i64) {
    if v != 0 {
        m.insert(k.to_string(), json!(v));
    }
}

fn put_bool(m: &mut Map<String, Value>, k: &str, v: bool) {
    if v {
        m.insert(k.to_string(), json!(v));
    }
}

fn put_msg(m: &mut Map<String, Value>, k: &str, v: Option<Value>) {
    if let Some(v) = v {
        m.insert(k.to_string(), v);
    }
}

fn decode<T: Message + Default>(bytes: &[u8]) -> Option<T> {
    T::decode(bytes).ok()
}

pub fn typed_to_json(typ: &str, bytes: &[u8], with_type: bool) -> Option<Value> {
    let mut v = decode_typed_payload(typ, bytes)?;
    if with_type {
        if let Some(m) = v.as_object_mut() {
            m.insert("_TypedMessage_".to_string(), json!(typ));
        }
    }
    Some(v)
}

fn typed_field_value(tm: &TypedMsg, with_type: bool) -> Option<Value> {
    typed_to_json(&tm.r#type, &tm.value, with_type)
}

fn pb_typed(tm: &pb::xray::common::serial::TypedMessage, with_type: bool) -> Option<Value> {
    typed_to_json(&tm.r#type, &tm.value, with_type)
}

fn ip_or_domain_json(v: &IpOrDomain) -> Option<Value> {
    match &v.address {
        Some(ip_or_domain::Address::Ip(b)) if b.len() == 4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(b);
            Some(json!(std::net::Ipv4Addr::from(a).to_string()))
        }
        Some(ip_or_domain::Address::Ip(b)) if b.len() == 16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(json!(std::net::Ipv6Addr::from(a).to_string()))
        }
        Some(ip_or_domain::Address::Ip(_)) => None,
        Some(ip_or_domain::Address::Domain(d)) => Some(json!(d)),
        None => None,
    }
}

fn ip_or_domain_pb_json(v: &pb::xray::common::net::IpOrDomain) -> Option<Value> {
    use pb::xray::common::net::ip_or_domain::Address as A;
    match &v.address {
        Some(A::Ip(b)) if b.len() == 4 => {
            let mut a = [0u8; 4];
            a.copy_from_slice(b);
            Some(json!(std::net::Ipv4Addr::from(a).to_string()))
        }
        Some(A::Ip(b)) if b.len() == 16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(b);
            Some(json!(std::net::Ipv6Addr::from(a).to_string()))
        }
        Some(A::Domain(d)) => Some(json!(d)),
        _ => None,
    }
}

fn port_list_json(pl: &PortList) -> Value {
    if pl.range.len() == 1 {
        let r = &pl.range[0];
        if r.from == r.to {
            return json!(r.from);
        }
    }
    let parts: Vec<String> = pl
        .range
        .iter()
        .map(|r| {
            if r.from == r.to {
                r.from.to_string()
            } else {
                format!("{}-{}", r.from, r.to)
            }
        })
        .collect();
    json!(parts.join(","))
}

fn port_list_pb_json(pl: &pb::xray::common::net::PortList) -> Value {
    if pl.range.len() == 1 {
        let r = &pl.range[0];
        if r.from == r.to {
            return json!(r.from);
        }
    }
    let parts: Vec<String> = pl
        .range
        .iter()
        .map(|r| {
            if r.from == r.to {
                r.from.to_string()
            } else {
                format!("{}-{}", r.from, r.to)
            }
        })
        .collect();
    json!(parts.join(","))
}

fn range_json(r: &RangeConfigMsg) -> Value {
    let mut m = obj();
    put_i64(&mut m, "from", r.from as i64);
    put_i64(&mut m, "to", r.to as i64);
    Value::Object(m)
}

fn stream_config_json(sc: &StreamConfigMsg) -> Value {
    let mut m = obj();
    put_str(&mut m, "protocolName", &sc.protocol_name);
    if let Some(a) = &sc.address {
        if let Some(v) = ip_or_domain_json(a) {
            m.insert("address".to_string(), v);
        }
    }
    put_u64(&mut m, "port", sc.port as u64);
    if !sc.transport_settings.is_empty() {
        let list: Vec<Value> = sc
            .transport_settings
            .iter()
            .map(|t| {
                let mut tm = obj();
                put_str(&mut tm, "protocolName", &t.protocol_name);
                if let Some(s) = &t.settings {
                    let mut inner = obj();
                    put_str(&mut inner, "type", &s.r#type);
                    if !s.value.is_empty() {
                        inner.insert(
                            "value".to_string(),
                            json!(base64::engine::general_purpose::STANDARD.encode(&s.value)),
                        );
                    }
                    let settings_val = typed_field_value(s, true).unwrap_or(Value::Object(inner));
                    tm.insert("settings".to_string(), settings_val);
                }
                Value::Object(tm)
            })
            .collect();
        m.insert("transportSettings".to_string(), Value::Array(list));
    }
    put_str(&mut m, "securityType", &sc.security_type);
    if !sc.security_settings.is_empty() {
        let list: Vec<Value> = sc
            .security_settings
            .iter()
            .map(|s| {
                typed_field_value(s, true).unwrap_or_else(|| {
                    json!({
                        "_TypedMessage_": s.r#type,
                    })
                })
            })
            .collect();
        m.insert("securitySettings".to_string(), Value::Array(list));
    }
    Value::Object(m)
}

fn domain_custom_json(d: &pb::xray::common::geodata::Domain) -> Value {
    let mut m = obj();
    put_str(
        &mut m,
        "type",
        match d.r#type {
            0 => "Substr",
            1 => "Regex",
            2 => "Domain",
            3 => "Full",
            _ => "Substr",
        },
    );
    put_str(&mut m, "value", &d.value);
    if !d.attribute.is_empty() {
        let attrs: Vec<Value> = d
            .attribute
            .iter()
            .map(|a| {
                let mut am = obj();
                put_str(&mut am, "key", &a.key);
                match &a.typed_value {
                    Some(pb::xray::common::geodata::domain::attribute::TypedValue::BoolValue(b)) => {
                        if *b {
                            am.insert("boolValue".to_string(), json!(true));
                        }
                    }
                    Some(pb::xray::common::geodata::domain::attribute::TypedValue::IntValue(i)) => {
                        if *i != 0 {
                            am.insert("intValue".to_string(), json!(i));
                        }
                    }
                    None => {}
                }
                Value::Object(am)
            })
            .collect();
        m.insert("attribute".to_string(), Value::Array(attrs));
    }
    Value::Object(m)
}

fn domain_rule_wrapper_json(r: &pb::xray::common::geodata::DomainRule) -> Value {
    use pb::xray::common::geodata::domain_rule::Value as V;
    let mut m = obj();
    match &r.value {
        Some(V::Custom(d)) => {
            let mut w = obj();
            w.insert("Custom".to_string(), domain_custom_json(d));
            m.insert("Value".to_string(), Value::Object(w));
        }
        Some(V::Geosite(g)) => {
            let mut gm = obj();
            put_str(&mut gm, "file", &g.file);
            put_str(&mut gm, "code", &g.code);
            put_str(&mut gm, "attrs", &g.attrs);
            let mut w = obj();
            w.insert("Geosite".to_string(), Value::Object(gm));
            m.insert("Value".to_string(), Value::Object(w));
        }
        None => {}
    }
    Value::Object(m)
}

fn ip_rule_wrapper_json(r: &pb::xray::common::geodata::IpRule) -> Value {
    use pb::xray::common::geodata::ip_rule::Value as V;
    let mut m = obj();
    match &r.value {
        Some(V::Custom(c)) => {
            let mut cm = obj();
            if let Some(cidr) = &c.cidr {
                let mut cidr_m = obj();
                if cidr.ip.len() == 4 || cidr.ip.len() == 16 {
                    cidr_m.insert("ip".to_string(), json!(cidr.ip));
                }
                put_u64(&mut cidr_m, "prefix", cidr.prefix as u64);
                cm.insert("cidr".to_string(), Value::Object(cidr_m));
            }
            put_bool(&mut cm, "reverseMatch", c.reverse_match);
            let mut w = obj();
            w.insert("Custom".to_string(), Value::Object(cm));
            m.insert("Value".to_string(), Value::Object(w));
        }
        Some(V::Geoip(g)) => {
            let mut gm = obj();
            put_str(&mut gm, "file", &g.file);
            put_str(&mut gm, "code", &g.code);
            put_bool(&mut gm, "reverseMatch", g.reverse_match);
            let mut w = obj();
            w.insert("Geoip".to_string(), Value::Object(gm));
            m.insert("Value".to_string(), Value::Object(w));
        }
        None => {}
    }
    Value::Object(m)
}

fn sniffing_json(sc: &SniffingConfigMsg) -> Value {
    let mut m = obj();
    put_bool(&mut m, "enabled", sc.enabled);
    if !sc.destination_override.is_empty() {
        m.insert(
            "destinationOverride".to_string(),
            json!(sc.destination_override),
        );
    }
    if !sc.domains_excluded.is_empty() {
        m.insert(
            "domainsExcluded".to_string(),
            Value::Array(sc.domains_excluded.iter().map(domain_rule_wrapper_json).collect()),
        );
    }
    put_bool(&mut m, "metadataOnly", sc.metadata_only);
    put_bool(&mut m, "routeOnly", sc.route_only);
    if !sc.ips_excluded.is_empty() {
        m.insert(
            "ipsExcluded".to_string(),
            Value::Array(sc.ips_excluded.iter().map(ip_rule_wrapper_json).collect()),
        );
    }
    Value::Object(m)
}

fn receiver_json(r: &ReceiverConfig) -> Value {
    let mut m = obj();
    if let Some(pl) = &r.port_list {
        m.insert("portList".to_string(), port_list_json(pl));
    }
    if let Some(l) = &r.listen {
        if let Some(v) = ip_or_domain_json(l) {
            m.insert("listen".to_string(), v);
        }
    }
    if let Some(sc) = &r.stream_settings {
        m.insert("streamSettings".to_string(), stream_config_json(sc));
    }
    put_bool(&mut m, "receiveOriginalDestination", r.receive_original_destination);
    if let Some(s) = &r.sniffing_settings {
        m.insert("sniffingSettings".to_string(), sniffing_json(s));
    }
    Value::Object(m)
}

fn sender_json(s: &SenderConfigMsg) -> Value {
    let mut m = obj();
    if let Some(v) = &s.via {
        if let Some(v) = ip_or_domain_json(v) {
            m.insert("via".to_string(), v);
        }
    }
    if let Some(sc) = &s.stream_settings {
        m.insert("streamSettings".to_string(), stream_config_json(sc));
    }
    if s.target_strategy != 0 {
        m.insert("targetStrategy".to_string(), json!(s.target_strategy));
    }
    Value::Object(m)
}

fn user_json(u: &pb::xray::common::protocol::User) -> Value {
    let mut m = obj();
    put_u64(&mut m, "level", u.level as u64);
    put_str(&mut m, "email", &u.email);
    if let Some(acc) = &u.account {
        if let Some(v) = pb_typed(acc, true) {
            m.insert("account".to_string(), v);
        }
    }
    Value::Object(m)
}

fn users_json(users: &[pb::xray::common::protocol::User]) -> Value {
    Value::Array(users.iter().map(user_json).collect())
}

fn fallback_json(f: &FallbackMsg) -> Value {
    let mut m = obj();
    put_str(&mut m, "name", &f.name);
    put_str(&mut m, "alpn", &f.alpn);
    put_str(&mut m, "path", &f.path);
    put_str(&mut m, "type", &f.r#type);
    put_str(&mut m, "dest", &f.dest);
    put_u64(&mut m, "xver", f.xver);
    Value::Object(m)
}

fn fallbacks_json(list: &[FallbackMsg]) -> Value {
    Value::Array(list.iter().map(fallback_json).collect())
}

fn server_endpoint_json(ep: &ServerEndpointMsg) -> Value {
    let mut m = obj();
    if let Some(a) = &ep.address {
        if let Some(v) = ip_or_domain_json(a) {
            m.insert("address".to_string(), v);
        }
    }
    put_u64(&mut m, "port", ep.port as u64);
    if let Some(u) = &ep.user {
        m.insert("user".to_string(), user_json(u));
    }
    Value::Object(m)
}

fn network_name(n: i32) -> &'static str {
    match n {
        2 => "TCP",
        3 => "UDP",
        4 => "UNIX",
        _ => "Unknown",
    }
}

fn network_json(list: &[i32]) -> Value {
    Value::Array(
        list.iter()
            .map(|n| json!(network_name(*n)))
            .collect(),
    )
}

fn sip_cipher_name(code: i32) -> &'static str {
    match code {
        5 => "AES_128_GCM",
        6 => "AES_256_GCM",
        7 => "CHACHA20_POLY1305",
        8 => "XCHACHA20_POLY1305",
        9 => "NONE",
        _ => "UNKNOWN",
    }
}

fn vmess_security_name(code: i32) -> &'static str {
    match code {
        0 => "UNKNOWN",
        1 => "LEGACY",
        2 => "AUTO",
        3 => "AES_128_GCM",
        4 => "CHACHA20_POLY1305",
        5 => "NONE",
        6 => "ZERO",
        _ => "UNKNOWN",
    }
}

fn decode_typed_payload(typ: &str, bytes: &[u8]) -> Option<Value> {
    match typ {
        "xray.app.proxyman.ReceiverConfig" => {
            let c: ReceiverConfig = decode(bytes)?;
            Some(receiver_json(&c))
        }
        "xray.app.proxyman.SenderConfig" => {
            let c: SenderConfigMsg = decode(bytes)?;
            Some(sender_json(&c))
        }
        "xray.transport.internet.tls.Config" => {
            let c: TlsConfigMsg = decode(bytes)?;
            let mut m = obj();
            if !c.certificate.is_empty() {
                let certs: Vec<Value> = c
                    .certificate
                    .iter()
                    .map(|cert| {
                        let mut cm = obj();
                        if !cert.certificate.is_empty() {
                            cm.insert("certificate".to_string(), json!(cert.certificate));
                        }
                        if !cert.key.is_empty() {
                            cm.insert("key".to_string(), json!(cert.key));
                        }
                        if cert.usage != 0 {
                            let name = match cert.usage {
                                1 => "AUTHORITY_VERIFY",
                                2 => "AUTHORITY_ISSUE",
                                _ => "ENCIPHERMENT",
                            };
                            cm.insert("usage".to_string(), json!(name));
                        }
                        put_str(&mut cm, "certificatePath", &cert.certificate_path);
                        put_str(&mut cm, "keyPath", &cert.key_path);
                        Value::Object(cm)
                    })
                    .collect();
                m.insert("certificate".to_string(), Value::Array(certs));
            }
            put_str(&mut m, "serverName", &c.server_name);
            if !c.next_protocol.is_empty() {
                m.insert("nextProtocol".to_string(), json!(c.next_protocol));
            }
            put_str(&mut m, "fingerprint", &c.fingerprint);
            if !c.verify_peer_cert_by_name.is_empty() {
                m.insert(
                    "verifyPeerCertByName".to_string(),
                    json!(c.verify_peer_cert_by_name),
                );
            }
            if !c.pinned_peer_cert_sha256.is_empty() {
                m.insert(
                    "pinnedPeerCertSha256".to_string(),
                    json!(c.pinned_peer_cert_sha256),
                );
            }
            Some(Value::Object(m))
        }
        "xray.transport.internet.websocket.Config" => {
            let c: WsConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "host", &c.host);
            put_str(&mut m, "path", &c.path);
            if !c.header.is_empty() {
                m.insert("header".to_string(), json!(c.header));
            }
            Some(Value::Object(m))
        }
        "xray.transport.internet.httpupgrade.Config" => {
            let c: HttpUpgradeConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "host", &c.host);
            put_str(&mut m, "path", &c.path);
            if !c.header.is_empty() {
                m.insert("header".to_string(), json!(c.header));
            }
            Some(Value::Object(m))
        }
        "xray.transport.internet.grpc.encoding.Config" => {
            let c: GrpcConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "authority", &c.authority);
            put_str(&mut m, "serviceName", &c.service_name);
            put_bool(&mut m, "multiMode", c.multi_mode);
            Some(Value::Object(m))
        }
        "xray.transport.internet.splithttp.Config" => {
            let c: XhttpConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "host", &c.host);
            put_str(&mut m, "path", &c.path);
            put_str(&mut m, "mode", &c.mode);
            if !c.headers.is_empty() {
                m.insert("headers".to_string(), json!(c.headers));
            }
            if let Some(r) = &c.x_padding_bytes {
                m.insert("xPaddingBytes".to_string(), range_json(r));
            }
            put_bool(&mut m, "noGRPCHeader", c.no_grpc_header);
            put_bool(&mut m, "noSSEHeader", c.no_sse_header);
            if let Some(r) = &c.sc_max_each_post_bytes {
                m.insert("scMaxEachPostBytes".to_string(), range_json(r));
            }
            if let Some(r) = &c.sc_min_posts_interval_ms {
                m.insert("scMinPostsIntervalMs".to_string(), range_json(r));
            }
            put_i64(&mut m, "scMaxBufferedPosts", c.sc_max_buffered_posts);
            if let Some(r) = &c.sc_stream_up_server_secs {
                m.insert("scStreamUpServerSecs".to_string(), range_json(r));
            }
            put_bool(&mut m, "xPaddingObfsMode", c.x_padding_obfs_mode);
            put_str(&mut m, "xPaddingKey", &c.x_padding_key);
            put_str(&mut m, "xPaddingHeader", &c.x_padding_header);
            put_str(&mut m, "xPaddingPlacement", &c.x_padding_placement);
            put_str(&mut m, "xPaddingMethod", &c.x_padding_method);
            put_str(&mut m, "uplinkHTTPMethod", &c.uplink_http_method);
            put_str(&mut m, "sessionIDPlacement", &c.session_id_placement);
            put_str(&mut m, "sessionIDKey", &c.session_id_key);
            put_str(&mut m, "seqPlacement", &c.seq_placement);
            put_str(&mut m, "seqKey", &c.seq_key);
            put_str(&mut m, "uplinkDataPlacement", &c.uplink_data_placement);
            put_str(&mut m, "uplinkDataKey", &c.uplink_data_key);
            if let Some(r) = &c.uplink_chunk_size {
                m.insert("uplinkChunkSize".to_string(), range_json(r));
            }
            put_i64(&mut m, "serverMaxHeaderBytes", c.server_max_header_bytes as i64);
            put_str(&mut m, "sessionIDTable", &c.session_id_table);
            if let Some(r) = &c.session_id_length {
                m.insert("sessionIDLength".to_string(), range_json(r));
            }
            Some(Value::Object(m))
        }
        "xray.transport.internet.kcp.Config" => {
            let c: KcpConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_u64(&mut m, "mtu", c.mtu as u64);
            put_u64(&mut m, "tti", c.tti as u64);
            put_u64(&mut m, "uplinkCapacity", c.uplink_capacity as u64);
            put_u64(&mut m, "downlinkCapacity", c.downlink_capacity as u64);
            put_u64(&mut m, "cwndMultiplier", c.cwnd_multiplier as u64);
            put_u64(&mut m, "maxSendingWindow", c.max_sending_window as u64);
            Some(Value::Object(m))
        }
        "xray.proxy.vless.Account" => {
            let c: VlessAccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "id", &c.id);
            put_str(&mut m, "flow", &c.flow);
            put_str(&mut m, "encryption", &c.encryption);
            Some(Value::Object(m))
        }
        "xray.proxy.vless.inbound.Config" => {
            let c: VlessInboundConfigMsg = decode(bytes)?;
            let mut m = obj();
            if !c.users.is_empty() {
                m.insert("users".to_string(), users_json(&c.users));
            }
            if !c.fallbacks.is_empty() {
                m.insert("fallbacks".to_string(), fallbacks_json(&c.fallbacks));
            }
            put_str(&mut m, "decryption", &c.decryption);
            Some(Value::Object(m))
        }
        "xray.proxy.vless.outbound.Config" => {
            let c: VlessOutboundConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(ep) = &c.vnext {
                m.insert("vnext".to_string(), server_endpoint_json(ep));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.trojan.Account" => {
            let c: TrojanAccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "password", &c.password);
            Some(Value::Object(m))
        }
        "xray.proxy.trojan.ServerConfig" => {
            let c: TrojanServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            if !c.users.is_empty() {
                m.insert("users".to_string(), users_json(&c.users));
            }
            if !c.fallbacks.is_empty() {
                m.insert("fallbacks".to_string(), fallbacks_json(&c.fallbacks));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.trojan.ClientConfig" => {
            let c: TrojanClientConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(ep) = &c.server {
                m.insert("server".to_string(), server_endpoint_json(ep));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks.Account" => {
            let c: ShadowsocksAccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "password", &c.password);
            if c.cipher_type != 0 {
                m.insert("cipherType".to_string(), json!(sip_cipher_name(c.cipher_type)));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks.ServerConfig" => {
            let c: ShadowsocksServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            if !c.users.is_empty() {
                m.insert("users".to_string(), users_json(&c.users));
            }
            if !c.network.is_empty() {
                m.insert("network".to_string(), network_json(&c.network));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks.ClientConfig" => {
            let c: ShadowsocksClientConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(ep) = &c.server {
                m.insert("server".to_string(), server_endpoint_json(ep));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks_2022.Account" => {
            let c: Ss2022AccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "key", &c.key);
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks_2022.ServerConfig" => {
            let c: Ss2022ServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "method", &c.method);
            put_str(&mut m, "key", &c.key);
            put_str(&mut m, "email", &c.email);
            put_i64(&mut m, "level", c.level as i64);
            if !c.network.is_empty() {
                m.insert("network".to_string(), network_json(&c.network));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            let c: Ss2022MultiUserServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "method", &c.method);
            put_str(&mut m, "key", &c.key);
            if !c.users.is_empty() {
                m.insert("users".to_string(), users_json(&c.users));
            }
            if !c.network.is_empty() {
                m.insert("network".to_string(), network_json(&c.network));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
            let c: Ss2022RelayServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "method", &c.method);
            put_str(&mut m, "key", &c.key);
            if !c.destinations.is_empty() {
                let list: Vec<Value> = c
                    .destinations
                    .iter()
                    .map(|d| {
                        let mut dm = obj();
                        put_str(&mut dm, "key", &d.key);
                        if let Some(a) = &d.address {
                            if let Some(v) = ip_or_domain_json(a) {
                                dm.insert("address".to_string(), v);
                            }
                        }
                        put_u64(&mut dm, "port", d.port as u64);
                        put_str(&mut dm, "email", &d.email);
                        put_i64(&mut dm, "level", d.level as i64);
                        Value::Object(dm)
                    })
                    .collect();
                m.insert("destinations".to_string(), Value::Array(list));
            }
            if !c.network.is_empty() {
                m.insert("network".to_string(), network_json(&c.network));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.shadowsocks_2022.ClientConfig" => {
            let c: Ss2022ClientConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(a) = &c.address {
                if let Some(v) = ip_or_domain_json(a) {
                    m.insert("address".to_string(), v);
                }
            }
            put_u64(&mut m, "port", c.port as u64);
            put_str(&mut m, "method", &c.method);
            put_str(&mut m, "key", &c.key);
            Some(Value::Object(m))
        }
        "xray.proxy.vmess.Account" => {
            let c: VmessAccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "id", &c.id);
            if let Some(s) = &c.security_settings {
                let mut sm = obj();
                if s.r#type != 0 {
                    sm.insert(
                        "type".to_string(),
                        json!(vmess_security_name(s.r#type)),
                    );
                }
                m.insert("securitySettings".to_string(), Value::Object(sm));
            }
            put_str(&mut m, "testsEnabled", &c.tests_enabled);
            Some(Value::Object(m))
        }
        "xray.proxy.vmess.inbound.Config" => {
            let c: VmessInboundConfigMsg = decode(bytes)?;
            let mut m = obj();
            if !c.user.is_empty() {
                m.insert("user".to_string(), users_json(&c.user));
            }
            if let Some(d) = &c.default {
                let mut dm = obj();
                put_u64(&mut dm, "level", d.level as u64);
                m.insert("default".to_string(), Value::Object(dm));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.vmess.outbound.Config" => {
            let c: VmessOutboundConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(ep) = &c.receiver {
                m.insert("Receiver".to_string(), server_endpoint_json(ep));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.socks.Account" => {
            let c: SocksAccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "username", &c.username);
            put_str(&mut m, "password", &c.password);
            Some(Value::Object(m))
        }
        "xray.proxy.socks.ServerConfig" => {
            let c: SocksServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            if c.auth_type != 0 {
                m.insert(
                    "authType".to_string(),
                    json!(if c.auth_type == 1 { "PASSWORD" } else { "NO_AUTH" }),
                );
            }
            if !c.accounts.is_empty() {
                m.insert("accounts".to_string(), json!(c.accounts));
            }
            if let Some(a) = &c.address {
                if let Some(v) = ip_or_domain_json(a) {
                    m.insert("address".to_string(), v);
                }
            }
            put_bool(&mut m, "udpEnabled", c.udp_enabled);
            put_u64(&mut m, "userLevel", c.user_level as u64);
            Some(Value::Object(m))
        }
        "xray.proxy.socks.ClientConfig" => {
            let c: SocksClientConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(ep) = &c.server {
                m.insert("server".to_string(), server_endpoint_json(ep));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.http.Account" => {
            let c: SocksAccountMsg = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "username", &c.username);
            put_str(&mut m, "password", &c.password);
            Some(Value::Object(m))
        }
        "xray.proxy.http.ServerConfig" => {
            let c: HttpServerConfigMsg = decode(bytes)?;
            let mut m = obj();
            if !c.accounts.is_empty() {
                m.insert("accounts".to_string(), json!(c.accounts));
            }
            put_bool(&mut m, "allowTransparent", c.allow_transparent);
            put_u64(&mut m, "userLevel", c.user_level as u64);
            Some(Value::Object(m))
        }
        "xray.proxy.http.ClientConfig" => {
            let c: HttpClientConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(ep) = &c.server {
                m.insert("server".to_string(), server_endpoint_json(ep));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.dokodemo.Config" => {
            let c: DokodemoConfigMsg = decode(bytes)?;
            let mut m = obj();
            if let Some(a) = &c.rewrite_address {
                if let Some(v) = ip_or_domain_json(a) {
                    m.insert("rewriteAddress".to_string(), v);
                }
            }
            put_u64(&mut m, "rewritePort", c.rewrite_port as u64);
            if !c.port_map.is_empty() {
                m.insert("portMap".to_string(), json!(c.port_map));
            }
            if !c.allowed_networks.is_empty() {
                m.insert(
                    "allowedNetworks".to_string(),
                    network_json(&c.allowed_networks),
                );
            }
            put_bool(&mut m, "followRedirect", c.follow_redirect);
            put_u64(&mut m, "userLevel", c.user_level as u64);
            Some(Value::Object(m))
        }
        "xray.proxy.freedom.Config" => {
            let c: FreedomConfigMsg = decode(bytes)?;
            let mut m = obj();
            if c.domain_strategy != 0 {
                let name = match c.domain_strategy {
                    1 => "USE_IP",
                    2 => "USE_IP4",
                    3 => "USE_IP6",
                    4 => "USE_IP46",
                    5 => "USE_IP64",
                    6 => "FORCE_IP",
                    7 => "FORCE_IP4",
                    8 => "FORCE_IP6",
                    9 => "FORCE_IP46",
                    10 => "FORCE_IP64",
                    _ => "",
                };
                if !name.is_empty() {
                    m.insert("domainStrategy".to_string(), json!(name));
                }
            }
            put_u64(&mut m, "userLevel", c.user_level as u64);
            if !c.final_rules.is_empty() {
                let rules: Vec<Value> = c
                    .final_rules
                    .iter()
                    .map(|r| {
                        let mut rm = obj();
                        if r.action != 0 {
                            rm.insert(
                                "action".to_string(),
                                json!(if r.action == 1 { "Block" } else { "Allow" }),
                            );
                        }
                        if !r.networks.is_empty() {
                            rm.insert("networks".to_string(), network_json(&r.networks));
                        }
                        if let Some(pl) = &r.port_list {
                            rm.insert("portList".to_string(), port_list_json(pl));
                        }
                        if !r.ip.is_empty() {
                            rm.insert(
                                "ip".to_string(),
                                Value::Array(r.ip.iter().map(ip_rule_wrapper_json).collect()),
                            );
                        }
                        if let Some(d) = &r.block_delay {
                            let mut dm = obj();
                            put_u64(&mut dm, "min", d.min);
                            put_u64(&mut dm, "max", d.max);
                            rm.insert("blockDelay".to_string(), Value::Object(dm));
                        }
                        Value::Object(rm)
                    })
                    .collect();
                m.insert("finalRules".to_string(), Value::Array(rules));
            }
            Some(Value::Object(m))
        }
        "xray.proxy.blackhole.Config" => {
            let _c: BlackholeConfigMsg = decode(bytes)?;
            Some(Value::Object(obj()))
        }
        "xray.app.dispatcher.Config"
        | "xray.app.proxyman.InboundConfig"
        | "xray.app.proxyman.OutboundConfig"
        | "xray.app.stats.Config"
        | "xray.app.proxyman.command.Config"
        | "xray.app.router.command.Config"
        | "xray.app.stats.command.Config"
        | "xray.app.log.command.Config"
        | "xray.app.commander.ReflectionConfig" => Some(Value::Object(obj())),
        "xray.app.log.Config" => {
            let c: LogConfigProto = decode(bytes)?;
            let mut m = obj();
            if c.error_log_type != 0 {
                let name = match c.error_log_type {
                    1 => "Console",
                    2 => "File",
                    3 => "Event",
                    _ => "None",
                };
                m.insert("errorLogType".to_string(), json!(name));
            }
            if c.error_log_level != 0 {
                let name = match c.error_log_level {
                    1 => "Error",
                    2 => "Warning",
                    3 => "Info",
                    4 => "Debug",
                    _ => "Unknown",
                };
                m.insert("errorLogLevel".to_string(), json!(name));
            }
            put_str(&mut m, "errorLogPath", &c.error_log_path);
            if c.access_log_type != 0 {
                let name = match c.access_log_type {
                    1 => "Console",
                    2 => "File",
                    3 => "Event",
                    _ => "None",
                };
                m.insert("accessLogType".to_string(), json!(name));
            }
            put_str(&mut m, "accessLogPath", &c.access_log_path);
            put_bool(&mut m, "enableDnsLog", c.enable_dns_log);
            put_str(&mut m, "maskAddress", &c.mask_address);
            Some(Value::Object(m))
        }
        "xray.app.commander.Config" => {
            let c: CommanderConfigProto = decode(bytes)?;
            let mut m = obj();
            put_str(&mut m, "tag", &c.tag);
            put_str(&mut m, "listen", &c.listen);
            if !c.service.is_empty() {
                let list: Vec<Value> = c
                    .service
                    .iter()
                    .map(|t| {
                        typed_to_json(&t.r#type, &t.value, true)
                            .unwrap_or_else(|| json!({ "_TypedMessage_": t.r#type }))
                    })
                    .collect();
                m.insert("service".to_string(), Value::Array(list));
            }
            Some(Value::Object(m))
        }
        "xray.app.router.Config" => {
            use pb::xray::app::router::Config as Rc;
            let c: Rc = decode(bytes)?;
            Some(router_config_json(&c))
        }
        "xray.app.policy.Config" => {
            let c: PolicyConfigProto = decode(bytes)?;
            Some(policy_config_json(&c))
        }
        _ => None,
    }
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

fn policy_config_json(c: &PolicyConfigProto) -> Value {
    let mut m = obj();
    if !c.level.is_empty() {
        let mut lm = obj();
        for (k, p) in &c.level {
            let mut pm = obj();
            if let Some(t) = &p.timeout {
                let mut tm = obj();
                for (name, sec) in [
                    ("handshake", &t.handshake),
                    ("connectionIdle", &t.connection_idle),
                    ("uplinkOnly", &t.uplink_only),
                    ("downlinkOnly", &t.downlink_only),
                ] {
                    if let Some(sec) = sec {
                        let mut sm = obj();
                        put_u64(&mut sm, "value", sec.value as u64);
                        tm.insert(name.to_string(), Value::Object(sm));
                    }
                }
                if !tm.is_empty() {
                    pm.insert("timeout".to_string(), Value::Object(tm));
                }
            }
            if let Some(s) = &p.stats {
                let mut sm = obj();
                put_bool(&mut sm, "userUplink", s.user_uplink);
                put_bool(&mut sm, "userDownlink", s.user_downlink);
                put_bool(&mut sm, "userOnline", s.user_online);
                pm.insert("stats".to_string(), Value::Object(sm));
            }
            if let Some(b) = &p.buffer {
                let mut bm = obj();
                put_i64(&mut bm, "connection", b.connection as i64);
                pm.insert("buffer".to_string(), Value::Object(bm));
            }
            lm.insert(k.to_string(), Value::Object(pm));
        }
        m.insert("level".to_string(), Value::Object(lm));
    }
    if let Some(sys) = &c.system {
        let mut sm = obj();
        if let Some(st) = &sys.stats {
            let mut stm = obj();
            put_bool(&mut stm, "inboundUplink", st.inbound_uplink);
            put_bool(&mut stm, "inboundDownlink", st.inbound_downlink);
            put_bool(&mut stm, "outboundUplink", st.outbound_uplink);
            put_bool(&mut stm, "outboundDownlink", st.outbound_downlink);
            sm.insert("stats".to_string(), Value::Object(stm));
        }
        m.insert("system".to_string(), Value::Object(sm));
    }
    Value::Object(m)
}

fn router_rule_json(rule: &pb::xray::app::router::RoutingRule) -> Value {
    use pb::xray::app::router::routing_rule::TargetTag;
    let mut m = obj();
    if let Some(t) = &rule.target_tag {
        match t {
            TargetTag::Tag(tag) => {
                m.insert("TargetTag".to_string(), json!({"Tag": tag}));
            }
            TargetTag::BalancingTag(tag) => {
                m.insert("TargetTag".to_string(), json!({"BalancingTag": tag}));
            }
        }
    }
    if !rule.domain.is_empty() {
        m.insert(
            "domain".to_string(),
            Value::Array(rule.domain.iter().map(domain_rule_wrapper_json).collect()),
        );
    }
    if !rule.ip.is_empty() {
        m.insert(
            "ip".to_string(),
            Value::Array(rule.ip.iter().map(ip_rule_wrapper_json).collect()),
        );
    }
    if let Some(pl) = &rule.port_list {
        m.insert("portList".to_string(), port_list_pb_json(pl));
    }
    if !rule.networks.is_empty() {
        m.insert("networks".to_string(), network_json(&rule.networks));
    }
    if !rule.source_ip.is_empty() {
        m.insert(
            "sourceIp".to_string(),
            Value::Array(rule.source_ip.iter().map(ip_rule_wrapper_json).collect()),
        );
    }
    if let Some(pl) = &rule.source_port_list {
        m.insert("sourcePortList".to_string(), port_list_pb_json(pl));
    }
    if !rule.user_email.is_empty() {
        m.insert("userEmail".to_string(), json!(rule.user_email));
    }
    if !rule.inbound_tag.is_empty() {
        m.insert("inboundTag".to_string(), json!(rule.inbound_tag));
    }
    if !rule.protocol.is_empty() {
        m.insert("protocol".to_string(), json!(rule.protocol));
    }
    if !rule.attributes.is_empty() {
        m.insert("attributes".to_string(), json!(rule.attributes));
    }
    if !rule.local_ip.is_empty() {
        m.insert(
            "localIp".to_string(),
            Value::Array(rule.local_ip.iter().map(ip_rule_wrapper_json).collect()),
        );
    }
    if let Some(pl) = &rule.local_port_list {
        m.insert("localPortList".to_string(), port_list_pb_json(pl));
    }
    if let Some(pl) = &rule.vless_route_list {
        m.insert("vlessRouteList".to_string(), port_list_pb_json(pl));
    }
    if !rule.process.is_empty() {
        m.insert("process".to_string(), json!(rule.process));
    }
    if !rule.rule_tag.is_empty() {
        m.insert("ruleTag".to_string(), json!(rule.rule_tag));
    }
    Value::Object(m)
}

fn router_config_json(c: &pb::xray::app::router::Config) -> Value {
    let mut m = obj();
    if c.domain_strategy != 0 {
        let name = match c.domain_strategy {
            2 => "IpIfNonMatch",
            3 => "IpOnDemand",
            _ => "AsIs",
        };
        if c.domain_strategy != 0 {
            m.insert("domainStrategy".to_string(), json!(name));
        }
    }
    if !c.rule.is_empty() {
        m.insert(
            "rule".to_string(),
            Value::Array(c.rule.iter().map(router_rule_json).collect()),
        );
    }
    Value::Object(m)
}
