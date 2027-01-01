use crate::inbound::{DokodemoInbound, HttpInbound, InboundProtocol, InboundSpec, SocksInbound};
use crate::net::{Address, Destination, Network};
use crate::proto::shadowsocks::{ShadowsocksClientConfig, ShadowsocksInbound};
use crate::proto::trojan::{sha224_key_hex, TrojanClientConfig, TrojanInbound};
use crate::proto::vless::{normalize_uuid, VlessClientConfig, VlessInbound};
use crate::proto::vmess::{VmessClientConfig, VmessInbound};
use crate::users::{UserEntry, UserManager};
use std::sync::Arc;
use crate::pb;
use crate::proxy::{
    HttpClientConfig, OutboundProtocol, OutboundSpec, SocksClientConfig, StreamSpec,
};
use prost::Message;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, PartialEq, prost::Message)]
pub struct TypedMsg {
    #[prost(string, tag = "1")]
    pub r#type: String,
    #[prost(bytes = "vec", tag = "2")]
    pub value: Vec<u8>,
}

impl From<&pb::xray::common::serial::TypedMessage> for TypedMsg {
    fn from(t: &pb::xray::common::serial::TypedMessage) -> Self {
        Self {
            r#type: t.r#type.clone(),
            value: t.value.clone(),
        }
    }
}

fn decode<T: Message + Default>(tm: &TypedMsg) -> Result<T, String> {
    T::decode(tm.value.as_slice()).map_err(|e| format!("failed to decode {}: {}", tm.r#type, e))
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct IpOrDomain {
    #[prost(oneof = "ip_or_domain::Address", tags = "1, 2")]
    pub address: Option<ip_or_domain::Address>,
}

pub mod ip_or_domain {
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Address {
        #[prost(bytes, tag = "1")]
        Ip(Vec<u8>),
        #[prost(string, tag = "2")]
        Domain(String),
    }
}

impl IpOrDomain {
    pub fn to_address(&self) -> Result<Address, String> {
        match &self.address {
            Some(ip_or_domain::Address::Ip(b)) if b.len() == 4 => {
                let mut a = [0u8; 4];
                a.copy_from_slice(b);
                Ok(Address::Ip(IpAddr::V4(std::net::Ipv4Addr::from(a))))
            }
            Some(ip_or_domain::Address::Ip(b)) if b.len() == 16 => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Ok(Address::Ip(IpAddr::V6(std::net::Ipv6Addr::from(a))))
            }
            Some(ip_or_domain::Address::Ip(_)) => Err("invalid ip length".to_string()),
            Some(ip_or_domain::Address::Domain(d)) => Ok(Address::Domain(d.clone())),
            None => Err("empty IPOrDomain".to_string()),
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PortRange {
    #[prost(uint32, tag = "1")]
    pub from: u32,
    #[prost(uint32, tag = "2")]
    pub to: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PortList {
    #[prost(message, repeated, tag = "1")]
    pub range: Vec<PortRange>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ReceiverConfig {
    #[prost(message, optional, tag = "1")]
    pub port_list: Option<PortList>,
    #[prost(message, optional, tag = "2")]
    pub listen: Option<IpOrDomain>,
    #[prost(message, optional, tag = "3")]
    pub stream_settings: Option<StreamConfigMsg>,
    #[prost(bool, tag = "4")]
    pub receive_original_destination: bool,
    #[prost(message, optional, tag = "6")]
    pub sniffing_settings: Option<SniffingConfigMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SniffingConfigMsg {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(string, repeated, tag = "2")]
    pub destination_override: Vec<String>,
    #[prost(message, repeated, tag = "3")]
    pub domains_excluded: Vec<crate::pb::xray::common::geodata::DomainRule>,
    #[prost(bool, tag = "4")]
    pub metadata_only: bool,
    #[prost(bool, tag = "5")]
    pub route_only: bool,
    #[prost(message, repeated, tag = "6")]
    pub ips_excluded: Vec<crate::pb::xray::common::geodata::IpRule>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TransportConfigMsg {
    #[prost(message, optional, tag = "2")]
    pub settings: Option<TypedMsg>,
    #[prost(string, tag = "3")]
    pub protocol_name: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct StreamConfigMsg {
    #[prost(message, repeated, tag = "2")]
    pub transport_settings: Vec<TransportConfigMsg>,
    #[prost(string, tag = "3")]
    pub security_type: String,
    #[prost(message, repeated, tag = "4")]
    pub security_settings: Vec<TypedMsg>,
    #[prost(string, tag = "5")]
    pub protocol_name: String,
    #[prost(message, optional, tag = "8")]
    pub address: Option<IpOrDomain>,
    #[prost(uint32, tag = "9")]
    pub port: u32,
    #[prost(message, optional, tag = "6")]
    pub socket_settings: Option<SocketConfigMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SocketConfigMsg {
    #[prost(int32, tag = "1")]
    pub mark: i32,
    #[prost(int32, tag = "2")]
    pub tfo: i32,
    #[prost(int32, tag = "3")]
    pub tproxy: i32,
    #[prost(bool, tag = "7")]
    pub accept_proxy_protocol: bool,
    #[prost(int32, tag = "8")]
    pub domain_strategy: i32,
    #[prost(string, tag = "9")]
    pub dialer_proxy: String,
    #[prost(int32, tag = "10")]
    pub tcp_keepalive_interval: i32,
    #[prost(int32, tag = "11")]
    pub tcp_keepalive_idle: i32,
    #[prost(string, tag = "12")]
    pub tcp_congestion: String,
    #[prost(string, tag = "13")]
    pub interface: String,
    #[prost(bool, tag = "14")]
    pub v6only: bool,
    #[prost(int32, tag = "15")]
    pub tcp_window_clamp: i32,
    #[prost(int32, tag = "16")]
    pub tcp_user_timeout: i32,
    #[prost(int32, tag = "17")]
    pub tcp_max_seg: i32,
    #[prost(bool, tag = "19")]
    pub tcp_mptcp: bool,
    #[prost(string, repeated, tag = "23")]
    pub trusted_x_forwarded_for: Vec<String>,
}

impl SocketConfigMsg {
    pub fn to_sockopt(&self) -> crate::transport::SockoptSettings {
        let mut so = crate::transport::SockoptSettings::default();
        if self.mark != 0 {
            so.mark = Some(self.mark);
        }
        so.tcp_fast_open = self.tfo;
        so.tproxy = match self.tproxy {
            1 => "tproxy".to_string(),
            2 => "redirect".to_string(),
            _ => String::new(),
        };
        so.accept_proxy_protocol = self.accept_proxy_protocol;
        if self.domain_strategy != 0 {
            so.domain_strategy = Some(map_domain_strategy(self.domain_strategy));
        }
        if !self.dialer_proxy.is_empty() {
            so.dialer_proxy = Some(self.dialer_proxy.clone());
        }
        so.tcp_keepalive_interval = if self.tcp_keepalive_interval != 0 {
            Some(self.tcp_keepalive_interval)
        } else {
            None
        };
        so.tcp_keepalive_idle = if self.tcp_keepalive_idle != 0 {
            Some(self.tcp_keepalive_idle)
        } else {
            None
        };
        if !self.tcp_congestion.is_empty() {
            so.tcp_congestion = Some(self.tcp_congestion.clone());
        }
        if !self.interface.is_empty() {
            so.interface = Some(self.interface.clone());
        }
        so.v6only = self.v6only;
        so.tcp_window_clamp = if self.tcp_window_clamp != 0 {
            Some(self.tcp_window_clamp)
        } else {
            None
        };
        so.tcp_user_timeout = if self.tcp_user_timeout != 0 {
            Some(self.tcp_user_timeout)
        } else {
            None
        };
        so.tcp_max_seg = if self.tcp_max_seg != 0 {
            Some(self.tcp_max_seg)
        } else {
            None
        };
        so.tcp_mptcp = self.tcp_mptcp;
        so.trusted_x_forwarded_for = self.trusted_x_forwarded_for.clone();
        so
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ProxyConfigMsg {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(bool, tag = "2")]
    pub transport_layer_proxy: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct MultiplexingConfigMsg {
    #[prost(bool, tag = "1")]
    pub enabled: bool,
    #[prost(int32, tag = "2")]
    pub concurrency: i32,
    #[prost(int32, tag = "3")]
    pub xudp_concurrency: i32,
    #[prost(string, tag = "4")]
    pub xudp_proxy_udp443: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DestinationOverrideMsg {
    #[prost(message, optional, tag = "1")]
    pub server: Option<ServerEndpointMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TlsCertMsg {
    #[prost(bytes = "vec", tag = "1")]
    pub certificate: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub key: Vec<u8>,
    #[prost(int32, tag = "3")]
    pub usage: i32,
    #[prost(string, tag = "5")]
    pub certificate_path: String,
    #[prost(string, tag = "6")]
    pub key_path: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TlsConfigMsg {
    #[prost(message, repeated, tag = "2")]
    pub certificate: Vec<TlsCertMsg>,
    #[prost(string, tag = "3")]
    pub server_name: String,
    #[prost(string, repeated, tag = "4")]
    pub next_protocol: Vec<String>,
    #[prost(string, tag = "11")]
    pub fingerprint: String,
    #[prost(string, repeated, tag = "17")]
    pub verify_peer_cert_by_name: Vec<String>,
    #[prost(bytes = "vec", repeated, tag = "22")]
    pub pinned_peer_cert_sha256: Vec<Vec<u8>>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct LimitFallbackMsg {
    #[prost(uint64, tag = "1")]
    pub after_bytes: u64,
    #[prost(uint64, tag = "2")]
    pub bytes_per_sec: u64,
    #[prost(uint64, tag = "3")]
    pub burst_bytes_per_sec: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RealityConfigMsg {
    #[prost(bool, tag = "1")]
    pub show: bool,
    #[prost(string, tag = "2")]
    pub dest: String,
    #[prost(string, tag = "3")]
    pub r#type: String,
    #[prost(uint64, tag = "4")]
    pub xver: u64,
    #[prost(string, repeated, tag = "5")]
    pub server_names: Vec<String>,
    #[prost(bytes = "vec", tag = "6")]
    pub private_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "7")]
    pub min_client_ver: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    pub max_client_ver: Vec<u8>,
    #[prost(uint64, tag = "9")]
    pub max_time_diff: u64,
    #[prost(bytes = "vec", repeated, tag = "10")]
    pub short_ids: Vec<Vec<u8>>,
    #[prost(bytes = "vec", tag = "11")]
    pub mldsa65_seed: Vec<u8>,
    #[prost(message, optional, tag = "12")]
    pub limit_fallback_upload: Option<LimitFallbackMsg>,
    #[prost(message, optional, tag = "13")]
    pub limit_fallback_download: Option<LimitFallbackMsg>,
    #[prost(string, tag = "21")]
    pub fingerprint: String,
    #[prost(string, tag = "22")]
    pub server_name: String,
    #[prost(bytes = "vec", tag = "23")]
    pub public_key: Vec<u8>,
    #[prost(bytes = "vec", tag = "24")]
    pub short_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "25")]
    pub mldsa65_verify: Vec<u8>,
    #[prost(string, tag = "26")]
    pub spider_x: String,
    #[prost(int64, repeated, tag = "27")]
    pub spider_y: Vec<i64>,
    #[prost(string, tag = "31")]
    pub master_key_log: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct WsConfigMsg {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(map = "string, string", tag = "3")]
    pub header: HashMap<String, String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpUpgradeConfigMsg {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(map = "string, string", tag = "3")]
    pub header: HashMap<String, String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GrpcConfigMsg {
    #[prost(string, tag = "1")]
    pub authority: String,
    #[prost(string, tag = "2")]
    pub service_name: String,
    #[prost(bool, tag = "3")]
    pub multi_mode: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct RangeConfigMsg {
    #[prost(int32, tag = "1")]
    pub from: i32,
    #[prost(int32, tag = "2")]
    pub to: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct XhttpConfigMsg {
    #[prost(string, tag = "1")]
    pub host: String,
    #[prost(string, tag = "2")]
    pub path: String,
    #[prost(string, tag = "3")]
    pub mode: String,
    #[prost(map = "string, string", tag = "4")]
    pub headers: HashMap<String, String>,
    #[prost(message, optional, tag = "5")]
    pub x_padding_bytes: Option<RangeConfigMsg>,
    #[prost(bool, tag = "6")]
    pub no_grpc_header: bool,
    #[prost(bool, tag = "7")]
    pub no_sse_header: bool,
    #[prost(message, optional, tag = "8")]
    pub sc_max_each_post_bytes: Option<RangeConfigMsg>,
    #[prost(message, optional, tag = "9")]
    pub sc_min_posts_interval_ms: Option<RangeConfigMsg>,
    #[prost(int64, tag = "10")]
    pub sc_max_buffered_posts: i64,
    #[prost(message, optional, tag = "11")]
    pub sc_stream_up_server_secs: Option<RangeConfigMsg>,
    #[prost(bool, tag = "14")]
    pub x_padding_obfs_mode: bool,
    #[prost(string, tag = "15")]
    pub x_padding_key: String,
    #[prost(string, tag = "16")]
    pub x_padding_header: String,
    #[prost(string, tag = "17")]
    pub x_padding_placement: String,
    #[prost(string, tag = "18")]
    pub x_padding_method: String,
    #[prost(string, tag = "19")]
    pub uplink_http_method: String,
    #[prost(string, tag = "20")]
    pub session_id_placement: String,
    #[prost(string, tag = "21")]
    pub session_id_key: String,
    #[prost(string, tag = "22")]
    pub seq_placement: String,
    #[prost(string, tag = "23")]
    pub seq_key: String,
    #[prost(string, tag = "24")]
    pub uplink_data_placement: String,
    #[prost(string, tag = "25")]
    pub uplink_data_key: String,
    #[prost(message, optional, tag = "26")]
    pub uplink_chunk_size: Option<RangeConfigMsg>,
    #[prost(int32, tag = "27")]
    pub server_max_header_bytes: i32,
    #[prost(string, tag = "28")]
    pub session_id_table: String,
    #[prost(message, optional, tag = "29")]
    pub session_id_length: Option<RangeConfigMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SenderConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub via: Option<IpOrDomain>,
    #[prost(message, optional, tag = "2")]
    pub stream_settings: Option<StreamConfigMsg>,
    #[prost(message, optional, tag = "3")]
    pub proxy_settings: Option<ProxyConfigMsg>,
    #[prost(message, optional, tag = "4")]
    pub multiplex_settings: Option<MultiplexingConfigMsg>,
    #[prost(int32, tag = "6")]
    pub target_strategy: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SocksServerConfigMsg {
    #[prost(int32, tag = "1")]
    pub auth_type: i32,
    #[prost(map = "string, string", tag = "2")]
    pub accounts: HashMap<String, String>,
    #[prost(message, optional, tag = "3")]
    pub address: Option<IpOrDomain>,
    #[prost(bool, tag = "4")]
    pub udp_enabled: bool,
    #[prost(uint32, tag = "6")]
    pub user_level: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpServerConfigMsg {
    #[prost(map = "string, string", tag = "2")]
    pub accounts: HashMap<String, String>,
    #[prost(bool, tag = "3")]
    pub allow_transparent: bool,
    #[prost(uint32, tag = "4")]
    pub user_level: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DokodemoConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub rewrite_address: Option<IpOrDomain>,
    #[prost(uint32, tag = "2")]
    pub rewrite_port: u32,
    #[prost(map = "string, string", tag = "3")]
    pub port_map: HashMap<String, String>,
    #[prost(bool, tag = "5")]
    pub follow_redirect: bool,
    #[prost(uint32, tag = "6")]
    pub user_level: u32,
    #[prost(int32, repeated, tag = "7")]
    pub allowed_networks: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FreedomRangeMsg {
    #[prost(uint64, tag = "1")]
    pub min: u64,
    #[prost(uint64, tag = "2")]
    pub max: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FreedomFinalRuleMsg {
    #[prost(int32, tag = "1")]
    pub action: i32,
    #[prost(int32, repeated, tag = "2")]
    pub networks: Vec<i32>,
    #[prost(message, optional, tag = "3")]
    pub port_list: Option<PortList>,
    #[prost(message, repeated, tag = "4")]
    pub ip: Vec<crate::pb::xray::common::geodata::IpRule>,
    #[prost(message, optional, tag = "5")]
    pub block_delay: Option<FreedomRangeMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct FreedomConfigMsg {
    #[prost(int32, tag = "1")]
    pub domain_strategy: i32,
    #[prost(message, optional, tag = "3")]
    pub destination_override: Option<DestinationOverrideMsg>,
    #[prost(uint32, tag = "4")]
    pub user_level: u32,
    #[prost(message, repeated, tag = "8")]
    pub final_rules: Vec<FreedomFinalRuleMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct BlackholeConfigMsg {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ServerEndpointMsg {
    #[prost(message, optional, tag = "1")]
    pub address: Option<IpOrDomain>,
    #[prost(uint32, tag = "2")]
    pub port: u32,
    #[prost(message, optional, tag = "3")]
    pub user: Option<pb::xray::common::protocol::User>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SocksClientConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub server: Option<ServerEndpointMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpClientConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub server: Option<ServerEndpointMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct SocksAccountMsg {
    #[prost(string, tag = "1")]
    pub username: String,
    #[prost(string, tag = "2")]
    pub password: String,
}


#[derive(Clone, PartialEq, prost::Message)]
pub struct FallbackMsg {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub alpn: String,
    #[prost(string, tag = "3")]
    pub path: String,
    #[prost(string, tag = "4")]
    pub r#type: String,
    #[prost(string, tag = "5")]
    pub dest: String,
    #[prost(uint64, tag = "6")]
    pub xver: u64,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VlessReverseMsg {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(message, optional, tag = "2")]
    pub sniffing: Option<SniffingConfigMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VlessAccountMsg {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub flow: String,
    #[prost(string, tag = "3")]
    pub encryption: String,
    #[prost(uint32, tag = "4")]
    pub xor_mode: u32,
    #[prost(uint32, tag = "5")]
    pub seconds: u32,
    #[prost(string, tag = "6")]
    pub padding: String,
    #[prost(message, optional, tag = "7")]
    pub reverse: Option<VlessReverseMsg>,
    #[prost(uint32, tag = "8")]
    pub testpre: u32,
    #[prost(uint32, repeated, tag = "9")]
    pub testseed: Vec<u32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VlessInboundConfigMsg {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<pb::xray::common::protocol::User>,
    #[prost(message, repeated, tag = "2")]
    pub fallbacks: Vec<FallbackMsg>,
    #[prost(string, tag = "3")]
    pub decryption: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VlessOutboundConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub vnext: Option<ServerEndpointMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TrojanAccountMsg {
    #[prost(string, tag = "1")]
    pub password: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TrojanServerConfigMsg {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<pb::xray::common::protocol::User>,
    #[prost(message, repeated, tag = "2")]
    pub fallbacks: Vec<FallbackMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct TrojanClientConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub server: Option<ServerEndpointMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ShadowsocksAccountMsg {
    #[prost(string, tag = "1")]
    pub password: String,
    #[prost(int32, tag = "2")]
    pub cipher_type: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ShadowsocksServerConfigMsg {
    #[prost(message, repeated, tag = "1")]
    pub users: Vec<pb::xray::common::protocol::User>,
    #[prost(int32, repeated, tag = "2")]
    pub network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct KcpConfigMsg {
    #[prost(uint32, tag = "1")]
    pub mtu: u32,
    #[prost(uint32, tag = "2")]
    pub tti: u32,
    #[prost(uint32, tag = "3")]
    pub uplink_capacity: u32,
    #[prost(uint32, tag = "4")]
    pub downlink_capacity: u32,
    #[prost(uint32, tag = "5")]
    pub cwnd_multiplier: u32,
    #[prost(uint32, tag = "6")]
    pub max_sending_window: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ss2022AccountMsg {
    #[prost(string, tag = "1")]
    pub key: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ss2022ServerConfigMsg {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(string, tag = "3")]
    pub email: String,
    #[prost(int32, tag = "4")]
    pub level: i32,
    #[prost(int32, repeated, tag = "5")]
    pub network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ss2022MultiUserServerConfigMsg {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(message, repeated, tag = "3")]
    pub users: Vec<pb::xray::common::protocol::User>,
    #[prost(int32, repeated, tag = "4")]
    pub network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ss2022RelayDestinationMsg {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(message, optional, tag = "2")]
    pub address: Option<IpOrDomain>,
    #[prost(uint32, tag = "3")]
    pub port: u32,
    #[prost(string, tag = "4")]
    pub email: String,
    #[prost(int32, tag = "5")]
    pub level: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ss2022RelayServerConfigMsg {
    #[prost(string, tag = "1")]
    pub method: String,
    #[prost(string, tag = "2")]
    pub key: String,
    #[prost(message, repeated, tag = "3")]
    pub destinations: Vec<Ss2022RelayDestinationMsg>,
    #[prost(int32, repeated, tag = "4")]
    pub network: Vec<i32>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Ss2022ClientConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub address: Option<IpOrDomain>,
    #[prost(uint32, tag = "2")]
    pub port: u32,
    #[prost(string, tag = "3")]
    pub method: String,
    #[prost(string, tag = "4")]
    pub key: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ShadowsocksClientConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub server: Option<ServerEndpointMsg>,
}


#[derive(Clone, PartialEq, prost::Message)]
pub struct SecurityConfigMsg {
    #[prost(int32, tag = "1")]
    pub r#type: i32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VmessAccountMsg {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(message, optional, tag = "3")]
    pub security_settings: Option<SecurityConfigMsg>,
    #[prost(string, tag = "4")]
    pub tests_enabled: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VmessInboundConfigMsg {
    #[prost(message, repeated, tag = "1")]
    pub user: Vec<pb::xray::common::protocol::User>,
    #[prost(message, optional, tag = "2")]
    pub default: Option<VmessDefaultConfigMsg>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VmessDefaultConfigMsg {
    #[prost(uint32, tag = "2")]
    pub level: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct VmessOutboundConfigMsg {
    #[prost(message, optional, tag = "1")]
    pub receiver: Option<ServerEndpointMsg>,
}

fn vmess_security_name(t: i32) -> String {
    match t {
        3 => "aes-128-gcm",
        4 => "chacha20-poly1305",
        5 => "none",
        6 => "zero",
        _ => "auto",
    }
    .to_string()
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

pub fn ss_cipher_name(code: i32) -> Result<&'static str, String> {
    match code {
        5 => Ok("aes-128-gcm"),
        6 => Ok("aes-256-gcm"),
        7 => Ok("chacha20-poly1305"),
        8 => Ok("xchacha20-poly1305"),
        9 => Err("shadowsocks cipher none is not supported".to_string()),
        other => Err(format!("unsupported shadowsocks cipher type {other}")),
    }
}

pub fn ss_cipher_code(name: &str) -> Option<i32> {
    match name.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => Some(5),
        "aes-256-gcm" | "aead_aes_256_gcm" => Some(6),
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => Some(7),
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => Some(8),
        "none" | "plain" => Some(9),
        _ => None,
    }
}

pub fn user_entry_from_proto_user(
    protocol: &str,
    user: &pb::xray::common::protocol::User,
) -> Result<UserEntry, String> {
    let account = user
        .account
        .as_ref()
        .ok_or_else(|| format!("user {} has no account", user.email))?;
    let tm = TypedMsg::from(account);
    let (id, password, flow, cipher, testpre, testseed, reverse) = match protocol {
        "vless" => {
            if !tm.r#type.contains("vless") {
                return Err(format!("unexpected vless account type '{}'", tm.r#type));
            }
            let acc: VlessAccountMsg = decode(&tm)?;
            let id = normalize_uuid(&acc.id)?;
            if !acc.flow.is_empty() && acc.flow != "xtls-rprx-vision" {
                return Err(format!("unsupported vless flow '{}'", acc.flow));
            }
            let reverse = match acc.reverse {
                Some(r) => {
                    if r.tag.is_empty() {
                        return Err("VLESS user: \"tag\" can't be empty for \"reverse\"".to_string());
                    }
                    let sniffing = r
                        .sniffing
                        .as_ref()
                        .map(crate::sniff::SniffingConfig::from_proto);
                    Some(crate::users::VlessReverseConfig {
                        tag: r.tag,
                        sniffing,
                    })
                }
                None => None,
            };
            (
                id,
                String::new(),
                acc.flow,
                String::new(),
                acc.testpre,
                acc.testseed,
                reverse,
            )
        }
        "trojan" => {
            if !tm.r#type.contains("trojan") {
                return Err(format!("unexpected trojan account type '{}'", tm.r#type));
            }
            let acc: TrojanAccountMsg = decode(&tm)?;
            if acc.password.is_empty() {
                return Err("trojan account has empty password".to_string());
            }
            (
                sha224_key_hex(&acc.password),
                acc.password.clone(),
                String::new(),
                String::new(),
                0,
                Vec::new(),
                None,
            )
        }
        "shadowsocks" => {
            if !tm.r#type.contains("shadowsocks") {
                return Err(format!("unexpected shadowsocks account type '{}'", tm.r#type));
            }
            if tm.r#type.contains("shadowsocks_2022") {
                let acc: Ss2022AccountMsg = decode(&tm)?;
                if acc.key.is_empty() {
                    return Err("shadowsocks 2022 account has empty key".to_string());
                }
                (
                    acc.key.clone(),
                    acc.key.clone(),
                    String::new(),
                    String::new(),
                    0,
                    Vec::new(),
                    None,
                )
            } else {
                let acc: ShadowsocksAccountMsg = decode(&tm)?;
                if acc.password.is_empty() {
                    return Err("shadowsocks account has empty password".to_string());
                }
                let method = ss_cipher_name(acc.cipher_type)?;
                (
                    acc.password.clone(),
                    acc.password.clone(),
                    String::new(),
                    method.to_string(),
                    0,
                    Vec::new(),
                    None,
                )
            }
        }
        "vmess" => {
            if !tm.r#type.contains("vmess") {
                return Err(format!("unexpected vmess account type '{}'", tm.r#type));
            }
            let acc: VmessAccountMsg = decode(&tm)?;
            let id = normalize_uuid(&acc.id)?;
            let security = acc
                .security_settings
                .as_ref()
                .map(|s| vmess_security_name(s.r#type))
                .unwrap_or_else(|| "auto".to_string());
            (
                id,
                String::new(),
                String::new(),
                security,
                0,
                Vec::new(),
                None,
            )
        }
        other => return Err(format!("unsupported protocol {other} for user account")),
    };
    Ok(UserEntry {
        email: user.email.clone(),
        level: user.level,
        id,
        password,
        flow,
        cipher,
        testpre,
        testseed,
        reverse,
        raw_account: Some(account.clone()),
    })
}

pub fn proto_user_from_entry(
    protocol: &str,
    entry: &UserEntry,
) -> Result<pb::xray::common::protocol::User, String> {
    let account = if let Some(raw) = &entry.raw_account {
        raw.clone()
    } else {
        match protocol {
            "vless" => pb::xray::common::serial::TypedMessage {
                r#type: "xray.proxy.vless.Account".to_string(),
                value: VlessAccountMsg {
                    id: entry.id.clone(),
                    flow: entry.flow.clone(),
                    encryption: String::new(),
                    xor_mode: 0,
                    seconds: 0,
                    padding: String::new(),
                    reverse: entry.reverse.as_ref().map(|r| VlessReverseMsg {
                        tag: r.tag.clone(),
                        sniffing: r
                            .sniffing
                            .as_ref()
                            .map(crate::config_proto::sniffing_to_proto),
                    }),
                    testpre: entry.testpre,
                    testseed: entry.testseed.clone(),
                }
                .encode_to_vec(),
            },
            "trojan" => pb::xray::common::serial::TypedMessage {
                r#type: "xray.proxy.trojan.Account".to_string(),
                value: TrojanAccountMsg {
                    password: entry.password.clone(),
                }
                .encode_to_vec(),
            },
            "shadowsocks" => {
                if crate::proto::ss2022::Ss2022Method::from_str(&entry.cipher).is_some() {
                    pb::xray::common::serial::TypedMessage {
                        r#type: "xray.proxy.shadowsocks_2022.Account".to_string(),
                        value: Ss2022AccountMsg {
                            key: entry.password.clone(),
                        }
                        .encode_to_vec(),
                    }
                } else {
                let code = ss_cipher_code(&entry.cipher)
                    .ok_or_else(|| format!("unsupported cipher {}", entry.cipher))?;
                pb::xray::common::serial::TypedMessage {
                    r#type: "xray.proxy.shadowsocks.Account".to_string(),
                    value: ShadowsocksAccountMsg {
                        password: entry.password.clone(),
                        cipher_type: code,
                    }
                    .encode_to_vec(),
                }
                }
            }
            "vmess" => pb::xray::common::serial::TypedMessage {
                r#type: "xray.proxy.vmess.Account".to_string(),
                value: VmessAccountMsg {
                    id: entry.id.clone(),
                    security_settings: Some(SecurityConfigMsg {
                        r#type: vmess_security_code(&entry.cipher),
                    }),
                    tests_enabled: String::new(),
                }
                .encode_to_vec(),
            },
            other => {
                return Err(format!(
                    "cannot synthesize account for protocol {other}"
                ))
            }
        }
    };
    Ok(pb::xray::common::protocol::User {
        level: entry.level,
        email: entry.email.clone(),
        account: Some(account),
    })
}

pub fn inbound_user_manager(spec: &InboundSpec) -> Option<Arc<UserManager>> {
    match &spec.protocol {
        InboundProtocol::Vless(c) => Some(c.users.clone()),
        InboundProtocol::Trojan(c) => Some(c.users.clone()),
        InboundProtocol::Shadowsocks(c) => Some(c.users.clone()),
        InboundProtocol::Vmess(c) => Some(c.users.clone()),
        _ => None,
    }
}

fn parse_proto_users(protocol: &str, users: &[pb::xray::common::protocol::User]) -> Result<Vec<UserEntry>, String> {
    let mut out = Vec::with_capacity(users.len());
    for u in users {
        out.push(user_entry_from_proto_user(protocol, u)?);
    }
    Ok(out)
}

fn parse_receiver(
    tm: &TypedMsg,
) -> Result<(IpAddr, Option<String>, Vec<u16>, StreamSpec, crate::sniff::SniffingConfig), String> {
    if tm.r#type != "xray.app.proxyman.ReceiverConfig" {
        return Err(format!("unexpected receiver settings type '{}'", tm.r#type));
    }
    let cfg: ReceiverConfig = decode(tm)?;
    let (listen, listen_unix) = match &cfg.listen {
        Some(a) => match a.to_address()? {
            Address::Ip(ip) => (ip, None),
            Address::Domain(d) if d.starts_with('/') || d.starts_with('@') => {
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), Some(d))
            }
            Address::Domain(d) => match d.as_str() {
                "localhost" => (IpAddr::V4(Ipv4Addr::LOCALHOST), None),
                other => {
                    return Err(format!("unable to listen on domain address: {other}"))
                }
            },
        },
        None => (IpAddr::V4(Ipv4Addr::UNSPECIFIED), None),
    };
    let mut ports = Vec::new();
    if let Some(pl) = &cfg.port_list {
        for r in &pl.range {
            if r.from > 65535 || r.to > 65535 || r.from > r.to {
                return Err("invalid receiver port range".to_string());
            }
            for p in r.from..=r.to {
                ports.push(p as u16);
            }
        }
    }
    let stream = match &cfg.stream_settings {
        Some(sc) => StreamSpec::from_proto(sc)?,
        None => StreamSpec::tcp(),
    };
    let sniffing = match &cfg.sniffing_settings {
        Some(sc) => crate::sniff::SniffingConfig::from_proto(sc),
        None => crate::sniff::SniffingConfig::default(),
    };
    Ok((listen, listen_unix, ports, stream, sniffing))
}

fn parse_inbound_proxy(tm: &TypedMsg) -> Result<(String, InboundProtocol), String> {
    match tm.r#type.as_str() {
        "xray.proxy.socks.ServerConfig" => {
            let cfg: SocksServerConfigMsg = decode(tm)?;
            Ok((
                "socks".to_string(),
                InboundProtocol::Socks(SocksInbound {
                    accounts: cfg.accounts,
                    auth: if cfg.auth_type == 1 { "password".to_string() } else { "noauth".to_string() },
                    mixed: false,
                    udp_enabled: cfg.udp_enabled,
                    user_level: cfg.user_level,
                }),
            ))
        }
        "xray.proxy.http.ServerConfig" => {
            let cfg: HttpServerConfigMsg = decode(tm)?;
            Ok((
                "http".to_string(),
                InboundProtocol::Http(HttpInbound {
                    accounts: cfg.accounts,
                    allow_transparent: cfg.allow_transparent,
                    user_level: cfg.user_level,
                }),
            ))
        }
        "xray.proxy.dokodemo.Config" => {
            let cfg: DokodemoConfigMsg = decode(tm)?;
            let mut allowed = Vec::new();
            for n in &cfg.allowed_networks {
                match *n {
                    2 => allowed.push(Network::Tcp),
                    3 => allowed.push(Network::Udp),
                    _ => {}
                }
            }
            if allowed.is_empty() {
                allowed = vec![Network::Tcp];
            }
            Ok((
                "dokodemo-door".to_string(),
                InboundProtocol::Dokodemo(DokodemoInbound {
                    rewrite_address: match &cfg.rewrite_address {
                        Some(a) => Some(a.to_address()?),
                        None => None,
                    },
                    rewrite_port: if cfg.rewrite_port == 0 {
                        None
                    } else {
                        Some(cfg.rewrite_port as u16)
                    },
                    allowed_networks: allowed,
                    port_map: cfg.port_map,
                    user_level: cfg.user_level,
                    follow_redirect: cfg.follow_redirect,
                }),
            ))
        }
        "xray.proxy.vless.inbound.Config" => {
            let cfg: VlessInboundConfigMsg = decode(tm)?;
            let enc = crate::proto::vless_encryption::parse_server_decryption(&cfg.decryption)?;
            if enc.is_some() && !cfg.fallbacks.is_empty() {
                return Err("VLESS settings: \"fallbacks\" can not be used together with \"decryption\"".to_string());
            }
            let users = parse_proto_users("vless", &cfg.users)?;
            Ok((
                "vless".to_string(),
                InboundProtocol::Vless(VlessInbound {
                    users: Arc::new(UserManager::new(users)),
                    decryption: cfg.decryption,
                    enc,
                    fallbacks: convert_fallbacks(&cfg.fallbacks),
                }),
            ))
        }
        "xray.proxy.trojan.ServerConfig" => {
            let cfg: TrojanServerConfigMsg = decode(tm)?;
            let users = parse_proto_users("trojan", &cfg.users)?;
            Ok((
                "trojan".to_string(),
                InboundProtocol::Trojan(TrojanInbound {
                    users: Arc::new(UserManager::new(users)),
                    fallbacks: convert_fallbacks(&cfg.fallbacks),
                }),
            ))
        }
        "xray.proxy.shadowsocks_2022.ServerConfig" => {
            let cfg: Ss2022ServerConfigMsg = decode(tm)?;
            if cfg.key.is_empty() {
                return Err("shadowsocks 2022 psk is empty".to_string());
            }
            crate::proto::ss2022::Ss2022Method::from_str(&cfg.method)
                .ok_or_else(|| format!("unsupported shadowsocks 2022 method '{}'", cfg.method))?;
            let users = vec![UserEntry {
                email: cfg.email.clone(),
                level: cfg.level as u32,
                id: cfg.key.clone(),
                password: cfg.key.clone(),
                flow: String::new(),
                cipher: cfg.method.clone(),
                testpre: 0,
                testseed: Vec::new(),
                reverse: None,
                raw_account: Some(pb::xray::common::serial::TypedMessage {
                    r#type: "xray.proxy.shadowsocks_2022.Account".to_string(),
                    value: Ss2022AccountMsg { key: cfg.key.clone() }.encode_to_vec(),
                }),
            }];
            Ok((
                "shadowsocks".to_string(),
                InboundProtocol::Shadowsocks(ShadowsocksInbound {
                    users: Arc::new(UserManager::new(users)),
                    udp_enabled: cfg.network.is_empty() || cfg.network.contains(&3),
                    server_psk: None,
                    relay: None,
                }),
            ))
        }
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            let cfg: Ss2022MultiUserServerConfigMsg = decode(tm)?;
            if cfg.key.is_empty() {
                return Err("shadowsocks 2022 server key is empty".to_string());
            }
            let method = crate::proto::ss2022::Ss2022Method::from_str(&cfg.method)
                .ok_or_else(|| format!("unsupported shadowsocks 2022 method '{}'", cfg.method))?;
            crate::proto::ss2022::parse_psk_list(&cfg.key, method.key_len())?;
            let mut users = parse_proto_users("shadowsocks", &cfg.users)?;
            for u in &mut users {
                if u.cipher.is_empty() {
                    u.cipher = cfg.method.clone();
                }
            }
            Ok((
                "shadowsocks".to_string(),
                InboundProtocol::Shadowsocks(ShadowsocksInbound {
                    users: Arc::new(UserManager::new(users)),
                    udp_enabled: cfg.network.is_empty() || cfg.network.contains(&3),
                    server_psk: Some(cfg.key),
                    relay: None,
                }),
            ))
        }
        "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
            let cfg: Ss2022RelayServerConfigMsg = decode(tm)?;
            if cfg.key.is_empty() {
                return Err("shadowsocks 2022 relay server key is empty".to_string());
            }
            let method = crate::proto::ss2022::Ss2022Method::from_str(&cfg.method)
                .ok_or_else(|| format!("unsupported shadowsocks 2022 method '{}'", cfg.method))?;
            let mut dests = Vec::new();
            for d in &cfg.destinations {
                if d.key.is_empty() {
                    return Err("shadowsocks 2022 relay destination key is empty".to_string());
                }
                let addr_msg = d
                    .address
                    .as_ref()
                    .ok_or_else(|| "shadowsocks 2022 relay destination missing address".to_string())?;
                let addr = addr_msg.to_address()?;
                if d.port == 0 || d.port > u16::MAX as u32 {
                    return Err("shadowsocks 2022 relay destination invalid port".to_string());
                }
                dests.push((
                    d.key.clone(),
                    crate::net::Destination::new(addr, d.port as u16),
                    d.email.clone(),
                    d.level.max(0) as u32,
                ));
            }
            let relay = crate::proto::shadowsocks::Ss2022RelayServer::new(method, &cfg.key, dests)?;
            Ok((
                "shadowsocks".to_string(),
                InboundProtocol::Shadowsocks(ShadowsocksInbound {
                    users: Arc::new(UserManager::new(Vec::new())),
                    udp_enabled: cfg.network.is_empty() || cfg.network.contains(&3),
                    server_psk: None,
                    relay: Some(Arc::new(relay)),
                }),
            ))
        }
        "xray.proxy.shadowsocks.ServerConfig" => {
            let cfg: ShadowsocksServerConfigMsg = decode(tm)?;
            let users = parse_proto_users("shadowsocks", &cfg.users)?;
            Ok((
                "shadowsocks".to_string(),
                InboundProtocol::Shadowsocks(ShadowsocksInbound {
                    users: Arc::new(UserManager::new(users)),
                    udp_enabled: cfg.network.is_empty() || cfg.network.contains(&3),
                    server_psk: None,
                    relay: None,
                }),
            ))
        }
        "xray.proxy.vmess.inbound.Config" => {
            let cfg: VmessInboundConfigMsg = decode(tm)?;
            let users = parse_proto_users("vmess", &cfg.user)?;
            Ok((
                "vmess".to_string(),
                InboundProtocol::Vmess(VmessInbound::new(Arc::new(UserManager::new(users)))),
            ))
        }
        other => Err(format!(
            "unsupported inbound proxy settings type '{other}' in this phase"
        )),
    }
}

fn convert_fallbacks(list: &[FallbackMsg]) -> Vec<crate::fallback::FallbackConfig> {
    list.iter()
        .filter(|f| !f.dest.is_empty())
        .map(|f| crate::fallback::FallbackConfig {
            name: f.name.to_ascii_lowercase(),
            alpn: f.alpn.to_ascii_lowercase(),
            path: f.path.clone(),
            kind: f.r#type.clone(),
            dest: f.dest.clone(),
            xver: f.xver,
        })
        .collect()
}

pub fn inbound_from_handler(
    handler: &pb::xray::core::InboundHandlerConfig,
) -> Result<InboundSpec, String> {
    if handler.tag.is_empty() {
        return Err("inbound tag cannot be empty".to_string());
    }
    let receiver = handler
        .receiver_settings
        .as_ref()
        .ok_or_else(|| format!("inbound {} missing receiver_settings", handler.tag))?;
    let proxy = handler
        .proxy_settings
        .as_ref()
        .ok_or_else(|| format!("inbound {} missing proxy_settings", handler.tag))?;
    let (listen, listen_unix, ports, stream, sniffing) = parse_receiver(&TypedMsg::from(receiver))?;
    let (protocol_name, protocol) = parse_inbound_proxy(&TypedMsg::from(proxy))?;
    if ports.is_empty() && listen_unix.is_none() {
        return Err(format!("inbound {} has no port", handler.tag));
    }
    Ok(InboundSpec {
        tag: handler.tag.clone(),
        listen,
        listen_unix,
        ports,
        stream,
        protocol,
        protocol_name,
        sniffing,
    })
}

fn map_domain_strategy(v: i32) -> String {
    match v {
        0 => "AsIs",
        1 => "UseIP",
        2 => "UseIPv4",
        3 => "UseIPv6",
        4 => "UseIPv4v6",
        5 => "UseIPv6v4",
        6 => "ForceIP",
        7 => "ForceIPv4",
        8 => "ForceIPv6",
        9 => "ForceIPv4v6",
        10 => "ForceIPv6v4",
        _ => "AsIs",
    }
    .to_string()
}

fn endpoint_to_dest(ep: &ServerEndpointMsg) -> Result<Destination, String> {
    let address = ep
        .address
        .as_ref()
        .ok_or_else(|| "missing server address".to_string())?
        .to_address()?;
    if ep.port == 0 || ep.port > 65535 {
        return Err("invalid server port".to_string());
    }
    Ok(Destination::new(address, ep.port as u16))
}

fn endpoint_creds(ep: &ServerEndpointMsg) -> (String, String) {
    if let Some(user) = &ep.user {
        if let Some(acc) = &user.account {
            if let Ok(decoded) = SocksAccountMsg::decode(acc.value.as_slice()) {
                return (decoded.username, decoded.password);
            }
        }
    }
    (String::new(), String::new())
}

fn endpoint_user(
    protocol: &str,
    ep: &crate::api::payload::ServerEndpointMsg,
) -> Result<UserEntry, String> {
    let user = ep
        .user
        .as_ref()
        .ok_or_else(|| format!("{protocol} server endpoint has no user"))?;
    user_entry_from_proto_user(protocol, user)
}

pub fn outbound_from_handler(
    handler: &pb::xray::core::OutboundHandlerConfig,
) -> Result<OutboundSpec, String> {
    if handler.tag.is_empty() {
        return Err("outbound tag cannot be empty".to_string());
    }
    let sender = handler
        .sender_settings
        .as_ref()
        .ok_or_else(|| format!("outbound {} missing sender_settings", handler.tag))?;
    if sender.r#type != "xray.app.proxyman.SenderConfig" {
        return Err(format!("unexpected sender settings type '{}'", sender.r#type));
    }
    let sender_cfg: SenderConfigMsg = decode(&TypedMsg::from(sender))?;
    let mut stream = match &sender_cfg.stream_settings {
        Some(sc) => StreamSpec::from_proto(sc)?,
        None => StreamSpec::tcp(),
    };
    let proxy = handler
        .proxy_settings
        .as_ref()
        .ok_or_else(|| format!("outbound {} missing proxy_settings", handler.tag))?;
    let tm = TypedMsg::from(proxy);
    let protocol = match tm.r#type.as_str() {
        "xray.proxy.freedom.Config" => {
            let cfg: FreedomConfigMsg = decode(&tm)?;
            let mut final_rules = Vec::new();
            for r in &cfg.final_rules {
                let action = if r.action == 1 {
                    crate::proxy::FreedomRuleAction::Block
                } else {
                    crate::proxy::FreedomRuleAction::Allow
                };
                let networks = if r.networks.is_empty() {
                    None
                } else {
                    Some(
                        r.networks
                            .iter()
                            .filter_map(|n| match *n {
                                2 => Some("tcp".to_string()),
                                3 => Some("udp".to_string()),
                                _ => None,
                            })
                            .collect::<Vec<String>>(),
                    )
                };
                let ports = r.port_list.as_ref().map(|pl| {
                    pl.range
                        .iter()
                        .filter_map(|pr| {
                            if pr.from <= 65535 && pr.to <= 65535 && pr.from <= pr.to {
                                Some((pr.from as u16, pr.to as u16))
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<(u16, u16)>>()
                });
                let ips = if r.ip.is_empty() {
                    None
                } else {
                    let mut nets = Vec::new();
                    for rule in crate::router::compile_proto_ip(&r.ip) {
                        if !rule.negate && !rule.never {
                            nets.extend(rule.nets.iter().copied());
                        }
                    }
                    Some(nets)
                };
                let (min, max) = r
                    .block_delay
                    .as_ref()
                    .map(|d| (d.min, d.max))
                    .unwrap_or((30, 90));
                final_rules.push(crate::proxy::FreedomFinalRule {
                    action,
                    networks,
                    ports,
                    ips,
                    block_delay_min: min,
                    block_delay_max: max,
                });
            }
            let redirect = match cfg.destination_override.as_ref().and_then(|d| d.server.as_ref()).and_then(|srv| srv.address.as_ref().map(|a| (a, srv.port))) {
                Some((a, port)) => {
                    let ad = a.to_address()?;
                    Some(match &ad {
                        Address::Domain(d) if d.starts_with('/') || d.starts_with('@') => {
                            d.clone()
                        }
                        Address::Ip(std::net::IpAddr::V6(_)) => format!("[{}]:{}", ad, port),
                        _ => format!("{}:{}", ad, port),
                    })
                }
                None => None,
            };
            OutboundProtocol::Freedom(crate::proxy::FreedomConfig {
                domain_strategy: map_domain_strategy(cfg.domain_strategy),
                redirect,
                final_rules,
            })
        }
        "xray.proxy.blackhole.Config" => {
            let _cfg: BlackholeConfigMsg = decode(&tm)?;
            OutboundProtocol::Blackhole
        }
        "xray.proxy.socks.ClientConfig" => {
            let cfg: SocksClientConfigMsg = decode(&tm)?;
            let ep = cfg
                .server
                .as_ref()
                .ok_or_else(|| "socks client config missing server".to_string())?;
            let server = endpoint_to_dest(ep)?;
            let (username, password) = endpoint_creds(ep);
            OutboundProtocol::Socks(SocksClientConfig {
                server,
                username,
                password,
            })
        }
        "xray.proxy.http.ClientConfig" => {
            let cfg: HttpClientConfigMsg = decode(&tm)?;
            let ep = cfg
                .server
                .as_ref()
                .ok_or_else(|| "http client config missing server".to_string())?;
            let server = endpoint_to_dest(ep)?;
            let (username, password) = endpoint_creds(ep);
            OutboundProtocol::Http(HttpClientConfig {
                server,
                username,
                password,
            })
        }
        "xray.proxy.vless.outbound.Config" => {
            let cfg: VlessOutboundConfigMsg = decode(&tm)?;
            let ep = cfg
                .vnext
                .as_ref()
                .ok_or_else(|| "vless outbound config missing vnext".to_string())?;
            let server = endpoint_to_dest(ep)?;
            let user = endpoint_user("vless", ep)?;
            let encryption = user
                .raw_account
                .as_ref()
                .and_then(|acc| {
                    if acc.r#type.contains("vless") {
                        let tm = TypedMsg::from(acc);
                        decode::<VlessAccountMsg>(&tm).ok().map(|a| a.encryption)
                    } else {
                        None
                    }
                })
                .unwrap_or_default();
            let enc = crate::proto::vless_encryption::parse_client_encryption(&encryption)?;
            OutboundProtocol::Vless(VlessClientConfig {
                server,
                uuid: user.id.clone(),
                flow: user.flow.clone(),
                email: user.email.clone(),
                level: user.level,
                encryption,
                enc,
                testpre: user.testpre,
                testseed: user.testseed.clone(),
                reverse: user.reverse.clone(),
            })
        }
        "xray.proxy.trojan.ClientConfig" => {
            let cfg: TrojanClientConfigMsg = decode(&tm)?;
            let ep = cfg
                .server
                .as_ref()
                .ok_or_else(|| "trojan client config missing server".to_string())?;
            let server = endpoint_to_dest(ep)?;
            let user = endpoint_user("trojan", ep)?;
            OutboundProtocol::Trojan(TrojanClientConfig {
                server,
                password: user.password.clone(),
                email: user.email.clone(),
                level: user.level,
            })
        }
        "xray.proxy.shadowsocks_2022.ClientConfig" => {
            let cfg: Ss2022ClientConfigMsg = decode(&tm)?;
            let addr = cfg
                .address
                .as_ref()
                .ok_or_else(|| "shadowsocks 2022 client config missing address".to_string())?;
            let server = endpoint_to_dest(&ServerEndpointMsg {
                address: Some(addr.clone()),
                port: cfg.port,
                user: None,
            })?;
            OutboundProtocol::Shadowsocks(ShadowsocksClientConfig {
                server,
                method: cfg.method,
                password: cfg.key,
                email: String::new(),
                level: 0,
            })
        }
        "xray.proxy.shadowsocks.ClientConfig" => {
            let cfg: ShadowsocksClientConfigMsg = decode(&tm)?;
            let ep = cfg
                .server
                .as_ref()
                .ok_or_else(|| "shadowsocks client config missing server".to_string())?;
            let server = endpoint_to_dest(ep)?;
            let user = endpoint_user("shadowsocks", ep)?;
            OutboundProtocol::Shadowsocks(ShadowsocksClientConfig {
                server,
                method: user.cipher.clone(),
                password: user.password.clone(),
                email: user.email.clone(),
                level: user.level,
            })
        }
        "xray.proxy.vmess.outbound.Config" => {
            let cfg: VmessOutboundConfigMsg = decode(&tm)?;
            let ep = cfg
                .receiver
                .as_ref()
                .ok_or_else(|| "vmess outbound config missing receiver".to_string())?;
            let server = endpoint_to_dest(ep)?;
            let user = endpoint_user("vmess", ep)?;
            let experiments = ep
                .user
                .as_ref()
                .and_then(|u| u.account.as_ref())
                .and_then(|acc| VmessAccountMsg::decode(acc.value.as_slice()).ok())
                .map(|a| a.tests_enabled)
                .unwrap_or_default();
            OutboundProtocol::Vmess(VmessClientConfig {
                server,
                uuid: user.id.clone(),
                security: user.cipher.clone(),
                experiments,
                email: user.email.clone(),
                level: user.level,
            })
        }
        other => {
            return Err(format!(
                "unsupported outbound proxy settings type '{other}' in this phase"
            ))
        }
    };
    let mut dialer_proxy: Option<String> = None;
    if let Some(ps) = &sender_cfg.proxy_settings {
        if !ps.tag.is_empty() {
            if ps.transport_layer_proxy {
                let so = stream.sockopt.get_or_insert_with(Default::default);
                so.dialer_proxy = Some(ps.tag.clone());
            } else {
                dialer_proxy = Some(ps.tag.clone());
            }
        }
    }
    if dialer_proxy.is_none() {
        dialer_proxy = stream.sockopt.as_ref().and_then(|s| s.dialer_proxy.clone());
    }
    let target_strategy = if sender_cfg.target_strategy != 0 {
        Some(map_domain_strategy(sender_cfg.target_strategy))
    } else {
        None
    };
    let mux = sender_cfg.multiplex_settings.as_ref().map(|m| crate::proxy::MuxConfig {
        enabled: m.enabled,
        concurrency: m.concurrency,
        xudp_concurrency: m.xudp_concurrency,
        xudp_proxy_udp443: if m.xudp_proxy_udp443.is_empty() {
            "reject".to_string()
        } else {
            m.xudp_proxy_udp443.clone()
        },
    });
    Ok(OutboundSpec {
        tag: handler.tag.clone(),
        protocol,
        stream,
        send_through: match &sender_cfg.via {
            Some(v) => match v.to_address()? {
                Address::Ip(ip) => Some(ip.to_string()),
                Address::Domain(d) => Some(d),
            },
            None => None,
        },
        target_strategy,
        dialer_proxy,
        mux,
        resolver: None,
    })
}

pub fn ipv6_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V6(v4.to_ipv6_mapped()),
        other => other,
    }
}

pub fn ipv4_from(bytes: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(bytes))
}

pub fn ipv6_from(bytes: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(bytes))
}
