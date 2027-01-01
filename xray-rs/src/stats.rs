use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

#[derive(Default)]
struct IpEntry {
    ref_count: i64,
    last_seen: i64,
}

#[derive(Default)]
pub struct OnlineMap {
    entries: Mutex<HashMap<String, IpEntry>>,
    count: AtomicI64,
}

impl OnlineMap {
    pub fn add_ip(&self, ip: &str) {
        if ip == "127.0.0.1" || ip == "[::1]" || ip == "::1" {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        let mut entries = self.entries.lock().unwrap();
        match entries.get_mut(ip) {
            Some(e) => {
                e.ref_count += 1;
                e.last_seen = now;
            }
            None => {
                entries.insert(
                    ip.to_string(),
                    IpEntry {
                        ref_count: 1,
                        last_seen: now,
                    },
                );
                self.count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn remove_ip(&self, ip: &str) {
        let ip = if ip == "[::1]" { "::1" } else { ip };
        if ip == "127.0.0.1" || ip == "::1" {
            return;
        }
        let mut entries = self.entries.lock().unwrap();
        if let Some(e) = entries.get_mut(ip) {
            e.ref_count -= 1;
            if e.ref_count <= 0 {
                entries.remove(ip);
                self.count.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    pub fn count(&self) -> i64 {
        self.count.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> Vec<(String, i64)> {
        let entries = self.entries.lock().unwrap();
        entries
            .iter()
            .map(|(ip, e)| (ip.clone(), e.last_seen))
            .collect()
    }
}

pub(crate) struct OnlineIpGuard {
    map: Arc<OnlineMap>,
    ip: String,
}

impl OnlineIpGuard {
    pub(crate) fn new(map: Arc<OnlineMap>, ip: String) -> Self {
        map.add_ip(&ip);
        Self { map, ip }
    }
}

impl Drop for OnlineIpGuard {
    fn drop(&mut self) {
        self.map.remove_ip(&self.ip);
    }
}

pub struct StatsManager {
    counters: RwLock<HashMap<String, Arc<AtomicI64>>>,
    online_maps: Mutex<HashMap<String, Arc<OnlineMap>>>,
}

impl Default for StatsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl StatsManager {
    pub fn new() -> Self {
        Self {
            counters: RwLock::new(HashMap::new()),
            online_maps: Mutex::new(HashMap::new()),
        }
    }

    pub fn counter(&self, name: &str) -> Arc<AtomicI64> {
        if let Some(counter) = self.counters.read().unwrap().get(name) {
            return counter.clone();
        }
        let mut map = self.counters.write().unwrap();
        map.entry(name.to_string())
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .clone()
    }

    pub fn get_counter(&self, name: &str) -> Option<Arc<AtomicI64>> {
        self.counters.read().unwrap().get(name).cloned()
    }

    pub fn remove_counters_with_prefix(&self, prefix: &str) {
        self.counters
            .write()
            .unwrap()
            .retain(|name, _| !name.starts_with(prefix));
    }

    pub fn add(&self, name: &str, delta: i64) {
        if delta == 0 {
            return;
        }
        self.counter(name).fetch_add(delta, Ordering::Relaxed);
    }

    pub fn all_counters(&self) -> Vec<(String, i64)> {
        let map = self.counters.read().unwrap();
        map.iter()
            .map(|(name, c)| (name.clone(), c.load(Ordering::Relaxed)))
            .collect()
    }

    pub fn query_stats(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        let map = self.counters.read().unwrap();
        let mut out = Vec::new();
        for (name, c) in map.iter() {
            if name.contains(pattern) {
                let value = if reset {
                    c.swap(0, Ordering::Relaxed)
                } else {
                    c.load(Ordering::Relaxed)
                };
                out.push((name.clone(), value));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn online_map(&self, name: &str) -> Arc<OnlineMap> {
        let mut maps = self.online_maps.lock().unwrap();
        maps.entry(name.to_string())
            .or_insert_with(|| Arc::new(OnlineMap::default()))
            .clone()
    }

    pub fn get_online_map(&self, name: &str) -> Option<Arc<OnlineMap>> {
        self.online_maps.lock().unwrap().get(name).cloned()
    }

    fn visit_online_maps(&self) -> Vec<(String, Arc<OnlineMap>)> {
        let maps = self.online_maps.lock().unwrap();
        maps.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    pub fn get_all_online_users(&self) -> Vec<String> {
        let mut users = Vec::new();
        for (name, map) in self.visit_online_maps() {
            if map.count() == 0 {
                continue;
            }
            let parts: Vec<&str> = name.split(">>>").collect();
            if parts.len() >= 2 && parts[0] == "user" && parts[1] != "traffic" {
                users.push(parts[1].to_string());
            }
        }
        users.sort();
        users.dedup();
        users
    }

    pub fn get_users_stats(&self, include_traffic: bool, reset: bool) -> Vec<UserStat> {
        let mut user_map: HashMap<String, UserStat> = HashMap::new();
        for (name, map) in self.visit_online_maps() {
            if map.count() == 0 {
                continue;
            }
            let mut parts = name.split(">>>");
            let prefix = parts.next().unwrap_or("");
            if prefix != "user" {
                continue;
            }
            let email = match parts.next() {
                Some(e) if !e.is_empty() => e.to_string(),
                _ => continue,
            };
            let ips: Vec<(String, i64)> = map.snapshot();
            if ips.is_empty() {
                continue;
            }
            user_map
                .entry(email.clone())
                .or_insert_with(|| UserStat {
                    email,
                    ips: Vec::new(),
                    uplink: 0,
                    downlink: 0,
                })
                .ips
                .extend(ips);
        }

        if include_traffic {
            let counters: Vec<(String, Arc<AtomicI64>)> = {
                let map = self.counters.read().unwrap();
                map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            };
            for (name, c) in counters {
                let Some(rest) = name.strip_prefix("user>>>") else {
                    continue;
                };
                let Some((email, tail)) = rest.split_once(">>>") else {
                    continue;
                };
                let field = match tail {
                    "traffic>>>uplink" => "uplink",
                    "traffic>>>downlink" => "downlink",
                    _ => continue,
                };
                let Some(user) = user_map.get_mut(email) else {
                    continue;
                };
                let value = if reset {
                    c.swap(0, Ordering::Relaxed)
                } else {
                    c.load(Ordering::Relaxed)
                };
                if field == "uplink" {
                    user.uplink = value;
                } else {
                    user.downlink = value;
                }
            }
        }

        let mut out: Vec<UserStat> = user_map.into_values().collect();
        out.sort_by(|a, b| a.email.cmp(&b.email));
        out
    }
}

pub struct UserStat {
    pub email: String,
    pub ips: Vec<(String, i64)>,
    pub uplink: i64,
    pub downlink: i64,
}
