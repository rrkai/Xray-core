use std::sync::RwLock;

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

pub struct UserManager {
    users: RwLock<Vec<UserEntry>>,
}

impl UserManager {
    pub fn new(users: Vec<UserEntry>) -> Self {
        Self {
            users: RwLock::new(users),
        }
    }

    pub fn add(&self, user: UserEntry) -> Result<(), String> {
        let mut users = self.users.write().unwrap();
        if users.iter().any(|u| u.email == user.email && !user.email.is_empty()) {
            return Err(format!("user with email {} already exists", user.email));
        }
        users.push(user);
        Ok(())
    }

    pub fn remove_by_email(&self, email: &str) -> Result<(), String> {
        let mut users = self.users.write().unwrap();
        let before = users.len();
        users.retain(|u| u.email != email);
        if users.len() == before {
            return Err(format!("User {email} not found."));
        }
        Ok(())
    }

    pub fn get_by_email(&self, email: &str) -> Option<UserEntry> {
        self.users
            .read()
            .unwrap()
            .iter()
            .find(|u| u.email == email)
            .cloned()
    }

    pub fn all(&self) -> Vec<UserEntry> {
        self.users.read().unwrap().clone()
    }

    pub fn count(&self) -> i64 {
        self.users.read().unwrap().len() as i64
    }

    pub fn find<F: Fn(&UserEntry) -> bool>(&self, f: F) -> Option<UserEntry> {
        self.users.read().unwrap().iter().find(|u| f(u)).cloned()
    }
}
