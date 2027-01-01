use crate::pb::xray::common::geodata::{GeoIp, GeoIpList, GeoSite, GeoSiteList};
use ipnet::IpNet;
use prost::Message;
use regex::Regex;
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Debug)]
pub enum GeoDomainKind {
    Substr(String),
    Regex(Regex),
    Domain(String),
    Full(String),
}

impl GeoDomainKind {
    pub fn matches_lower(&self, host: &str) -> bool {
        match self {
            GeoDomainKind::Substr(s) => host.contains(s.as_str()),
            GeoDomainKind::Regex(r) => r.is_match(host),
            GeoDomainKind::Domain(d) => {
                host == d.as_str()
                    || (host.len() > d.len()
                        && host.as_bytes()[host.len() - d.len() - 1] == b'.'
                        && host.ends_with(d.as_str()))
            }
            GeoDomainKind::Full(f) => host == f,
        }
    }
}

#[derive(Clone, Debug)]
pub struct GeoDomain {
    pub kind: GeoDomainKind,
    pub attrs: Vec<String>,
}

type SiteFileMap = HashMap<String, Arc<Vec<GeoDomain>>>;
type IpFileMap = HashMap<String, Arc<Vec<IpNet>>>;

static SITE_FILES: OnceLock<Mutex<HashMap<String, Result<Arc<SiteFileMap>, String>>>> =
    OnceLock::new();
static IP_FILES: OnceLock<Mutex<HashMap<String, Result<Arc<IpFileMap>, String>>>> = OnceLock::new();

fn env_asset_dir() -> Option<String> {
    for key in ["XRAY_LOCATION_ASSET", "xray.location.asset"] {
        if let Ok(v) = std::env::var(key) {
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

pub fn resolve_asset(file: &str) -> Option<PathBuf> {
    let direct = Path::new(file);
    if direct.is_absolute() || direct.exists() {
        return Some(direct.to_path_buf());
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(dir) = env_asset_dir() {
        dirs.push(PathBuf::from(dir));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            dirs.push(parent.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd);
    }
    for p in [
        "/usr/local/share/xray",
        "/usr/share/xray",
        "/opt/share/xray",
        "/etc/xray",
    ] {
        dirs.push(PathBuf::from(p));
    }
    for d in dirs {
        let candidate = d.join(file);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn build_site_map(bytes: &[u8]) -> Result<SiteFileMap, String> {
    let entries: Vec<GeoSite> = match GeoSiteList::decode(bytes) {
        Ok(list) => list.entry,
        Err(list_err) => match GeoSite::decode(bytes) {
            Ok(single) => vec![single],
            Err(_) => return Err(format!("failed to decode geosite data: {list_err}")),
        },
    };
    let mut map = HashMap::new();
    for site in entries {
        let code = site.code.to_ascii_uppercase();
        let mut domains = Vec::with_capacity(site.domain.len());
        for d in site.domain {
            let kind = match d.r#type {
                0 => GeoDomainKind::Substr(d.value.to_ascii_lowercase()),
                1 => match Regex::new(&d.value) {
                    Ok(r) => GeoDomainKind::Regex(r),
                    Err(_) => continue,
                },
                2 => GeoDomainKind::Domain(d.value.to_ascii_lowercase()),
                3 => GeoDomainKind::Full(d.value.to_ascii_lowercase()),
                _ => continue,
            };
            let attrs = d.attribute.into_iter().map(|a| a.key).collect();
            domains.push(GeoDomain { kind, attrs });
        }
        map.insert(code, Arc::new(domains));
    }
    Ok(map)
}

fn load_site_file(file: &str) -> Result<Arc<SiteFileMap>, String> {
    let cache = SITE_FILES.get_or_init(|| Mutex::new(HashMap::new()));
    let path = resolve_asset(file).ok_or_else(|| format!("failed to open asset {file}"))?;
    let key = path.to_string_lossy().to_string();
    if let Some(existing) = cache.lock().unwrap().get(&key) {
        return existing.clone();
    }
    let result = (|| {
        let bytes =
            std::fs::read(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        build_site_map(&bytes).map(Arc::new)
    })();
    cache.lock().unwrap().insert(key, result.clone());
    result
}

pub fn clear_caches() {
    if let Some(cache) = SITE_FILES.get() {
        cache.lock().unwrap().clear();
    }
    if let Some(cache) = IP_FILES.get() {
        cache.lock().unwrap().clear();
    }
}

pub fn validate_asset_bytes(file: &str, bytes: &[u8]) -> Result<(), String> {
    let lower = file.to_ascii_lowercase();
    if lower.contains("site") {
        build_site_map(bytes).map(|_| ())
    } else if lower.contains("ip") {
        build_ip_map(bytes).map(|_| ())
    } else {
        let site = build_site_map(bytes);
        let ip = build_ip_map(bytes);
        if site.is_err() && ip.is_err() {
            return Err(format!("failed to decode geodata asset {}: {}", file, site.unwrap_err()));
        }
        Ok(())
    }
}

pub fn load_geosite(
    file: &str,
    code: &str,
    attrs: &str,
) -> Result<Arc<Vec<GeoDomain>>, String> {
    let file = if file.is_empty() { "geosite.dat" } else { file };
    let map = load_site_file(file)?;
    let list = map
        .get(&code.to_ascii_uppercase())
        .cloned()
        .ok_or_else(|| format!("code {} not found in {}", code, file))?;
    if attrs.is_empty() {
        return Ok(list);
    }
    let required: Vec<String> = attrs
        .split('@')
        .map(|a| a.to_ascii_lowercase())
        .collect();
    let filtered: Vec<GeoDomain> = list
        .iter()
        .filter(|d| {
            required
                .iter()
                .all(|req| d.attrs.iter().any(|a| a.eq_ignore_ascii_case(req)))
        })
        .cloned()
        .collect();
    Ok(Arc::new(filtered))
}

fn build_ip_map(bytes: &[u8]) -> Result<IpFileMap, String> {
    let entries: Vec<GeoIp> = match GeoIpList::decode(bytes) {
        Ok(list) => list.entry,
        Err(list_err) => match GeoIp::decode(bytes) {
            Ok(single) => vec![single],
            Err(_) => return Err(format!("failed to decode geoip data: {list_err}")),
        },
    };
    let mut map = HashMap::new();
    for entry in entries {
        let code = entry.code.to_ascii_uppercase();
        let mut nets = Vec::with_capacity(entry.cidr.len());
        for c in entry.cidr {
            let ip: IpAddr = if c.ip.len() == 4 {
                let mut b = [0u8; 4];
                b.copy_from_slice(&c.ip);
                IpAddr::from(b)
            } else if c.ip.len() == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(&c.ip);
                IpAddr::from(b)
            } else {
                continue;
            };
            if let Ok(net) = IpNet::new(ip, c.prefix as u8) {
                nets.push(net);
            }
        }
        map.insert(code, Arc::new(nets));
    }
    Ok(map)
}

fn load_ip_file(file: &str) -> Result<Arc<IpFileMap>, String> {
    let cache = IP_FILES.get_or_init(|| Mutex::new(HashMap::new()));
    let path = resolve_asset(file).ok_or_else(|| format!("failed to open asset {file}"))?;
    let key = path.to_string_lossy().to_string();
    if let Some(existing) = cache.lock().unwrap().get(&key) {
        return existing.clone();
    }
    let result = (|| {
        let bytes =
            std::fs::read(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        build_ip_map(&bytes).map(Arc::new)
    })();
    cache.lock().unwrap().insert(key, result.clone());
    result
}

pub fn load_geoip(file: &str, code: &str) -> Result<Arc<Vec<IpNet>>, String> {
    let file = if file.is_empty() { "geoip.dat" } else { file };
    let map = load_ip_file(file)?;
    map.get(&code.to_ascii_uppercase())
        .cloned()
        .ok_or_else(|| format!("code {} not found in {}", code, file))
}
