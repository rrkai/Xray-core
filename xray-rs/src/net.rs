use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Address {
    Ip(IpAddr),
    Domain(String),
}

impl Address {
    pub fn parse(s: &str) -> Self {
        let trimmed = s.trim().trim_start_matches('[').trim_end_matches(']');
        match IpAddr::from_str(trimmed) {
            Ok(ip) => Address::Ip(ip),
            Err(_) => Address::Domain(trimmed.to_string()),
        }
    }

    pub fn is_domain(&self) -> bool {
        matches!(self, Address::Domain(_))
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Address::Domain(d) => Some(d.as_str()),
            _ => None,
        }
    }

    pub fn to_ip_string(&self) -> Option<String> {
        match self {
            Address::Ip(ip) => Some(ip.to_string()),
            _ => None,
        }
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Address::Ip(ip) => write!(f, "{}", ip),
            Address::Domain(d) => write!(f, "{}", d),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Destination {
    pub address: Address,
    pub port: u16,
}

impl Destination {
    pub fn new(address: Address, port: u16) -> Self {
        Self { address, port }
    }

    pub fn domain(domain: impl Into<String>, port: u16) -> Self {
        Self {
            address: Address::Domain(domain.into()),
            port,
        }
    }

    pub fn ip(ip: IpAddr, port: u16) -> Self {
        Self {
            address: Address::Ip(ip),
            port,
        }
    }

    pub fn parse_host_port(input: &str, default_port: u16) -> Result<Self, String> {
        let input = input.trim();
        if let Some(rest) = input.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| format!("invalid host:port: {input}"))?;
            let port = match tail.strip_prefix(':') {
                Some(p) if !p.is_empty() => p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in {input}"))?,
                _ => default_port,
            };
            return Ok(Self::new(Address::parse(host), port));
        }
        match input.rsplit_once(':') {
            Some((host, port)) if !host.contains(':') => {
                if host.is_empty() {
                    return Err(format!("invalid host:port: {input}"));
                }
                let port = port
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in {input}"))?;
                Ok(Self::new(Address::parse(host), port))
            }
            _ => Ok(Self::new(Address::parse(input), default_port)),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.address {
            Address::Ip(IpAddr::V6(ip)) => write!(f, "[{}]:{}", ip, self.port),
            other => write!(f, "{}:{}", other, self.port),
        }
    }
}

/// Resolve the wildcard forms used in Xray listen addresses.
pub fn parse_listen_ip(s: &str) -> Result<IpAddr, String> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    if s.is_empty() || s == "0.0.0.0" {
        return Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    if s == "::" {
        return Ok(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    }
    IpAddr::from_str(s).map_err(|_| format!("invalid listen address: {s}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        }
    }
}
