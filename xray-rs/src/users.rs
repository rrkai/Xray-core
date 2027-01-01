use std::collections::HashMap;
use std::sync::{Arc, RwLock};

#[derive(Clone, Debug, Default)]
pub struct VlessReverseConfig {
    pub tag: String,
    pub sniffing: Option<crate::sniff::SniffingConfig>,
}

#[derive(Clone, Debug, Default)]
pub struct UserEntry {
    pub email: String,
    pub level: u32,
    /// Primary identifier: UUID (vless/vmess) or plain password (trojan/shadowsocks).
    pub id: String,
    /// Plain secret for protocols that need to reconstruct account info (trojan/shadowsocks).
    pub password: String,
    pub flow: String,
    pub cipher: String,
    pub testpre: u32,
    pub testseed: Vec<u32>,
    pub reverse: Option<VlessReverseConfig>,
    pub raw_account: Option<crate::pb::xray::common::serial::TypedMessage>,
}

struct UserStore {
    list: Vec<Arc<UserEntry>>,
    by_id: HashMap<String, usize>,
}

impl UserStore {
    fn rebuild_index(&mut self) {
        self.by_id.clear();
        for (i, u) in self.list.iter().enumerate() {
            if !u.id.is_empty() {
                self.by_id.entry(u.id.to_ascii_lowercase()).or_insert(i);
            }
        }
    }
}

pub struct UserManager {
    store: RwLock<UserStore>,
}

impl UserManager {
    pub fn new(users: Vec<UserEntry>) -> Self {
        let mut store = UserStore {
            list: users.into_iter().map(Arc::new).collect(),
            by_id: HashMap::new(),
        };
        store.rebuild_index();
        Self {
            store: RwLock::new(store),
        }
    }

    pub fn add(&self, user: UserEntry) -> Result<(), String> {
        let mut store = self.store.write().unwrap();
        if store
            .list
            .iter()
            .any(|u| u.email == user.email && !user.email.is_empty())
        {
            return Err(format!("user with email {} already exists", user.email));
        }
        let idx = store.list.len();
        if !user.id.is_empty() {
            store
                .by_id
                .entry(user.id.to_ascii_lowercase())
                .or_insert(idx);
        }
        store.list.push(Arc::new(user));
        Ok(())
    }

    pub fn remove_by_email(&self, email: &str) -> Result<(), String> {
        let mut store = self.store.write().unwrap();
        let before = store.list.len();
        store.list.retain(|u| u.email != email);
        if store.list.len() == before {
            return Err(format!("User {email} not found."));
        }
        store.rebuild_index();
        Ok(())
    }

    pub fn get_by_email(&self, email: &str) -> Option<UserEntry> {
        self.store
            .read()
            .unwrap()
            .list
            .iter()
            .find(|u| u.email == email)
            .map(|u| (**u).clone())
    }

    pub fn all(&self) -> Vec<UserEntry> {
        self.store
            .read()
            .unwrap()
            .list
            .iter()
            .map(|u| (**u).clone())
            .collect()
    }

    pub fn count(&self) -> i64 {
        self.store.read().unwrap().list.len() as i64
    }

    pub fn find<F: Fn(&UserEntry) -> bool>(&self, f: F) -> Option<UserEntry> {
        self.store
            .read()
            .unwrap()
            .list
            .iter()
            .find(|u| f(u))
            .map(|u| (**u).clone())
    }

    /// O(1) lookup by primary id (UUID/password), case-insensitive, no full-table clone.
    pub fn find_by_id(&self, id: &str) -> Option<Arc<UserEntry>> {
        let store = self.store.read().unwrap();
        let idx = *store.by_id.get(&id.to_ascii_lowercase())?;
        store.list.get(idx).cloned()
    }
}