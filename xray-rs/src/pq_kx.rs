use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, ProtocolVersion};

const X25519_LEN: usize = 32;
const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;

#[derive(Debug)]
struct X25519MlKem768Group;

struct ActiveX25519MlKem768 {
    x_priv: [u8; 32],
    dk: crate::mlkem::DecapsulationKey768,
    pub_key: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x_priv = crate::x25519::random_private();
        let x_pub = crate::x25519::public_key(&x_priv);
        let dk = crate::mlkem::DecapsulationKey768::generate();
        let mut pub_key = Vec::with_capacity(X25519_LEN + MLKEM768_EK_LEN);
        pub_key.extend_from_slice(&dk.encapsulation_key().to_bytes());
        pub_key.extend_from_slice(&x_pub);
        Ok(Box::new(ActiveX25519MlKem768 { x_priv, dk, pub_key }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != X25519_LEN + MLKEM768_EK_LEN {
            return Err(Error::General(
                "invalid X25519MLKEM768 client key share length".into(),
            ));
        }
        let mut peer_x = [0u8; X25519_LEN];
        peer_x.copy_from_slice(&client_share[MLKEM768_EK_LEN..]);
        let ek = crate::mlkem::EncapsulationKey768::from_bytes(&client_share[..MLKEM768_EK_LEN])
            .map_err(|e| Error::General(format!("invalid ML-KEM-768 key: {e}")))?;
        let server_x_priv = crate::x25519::random_private();
        let server_x_pub = crate::x25519::public_key(&server_x_priv);
        let x_secret = crate::x25519::shared_secret(&server_x_priv, &peer_x);
        if x_secret.iter().all(|&b| b == 0) {
            return Err(Error::General("invalid X25519 key share".into()));
        }
        let (ml_secret, ciphertext) = ek.encapsulate();
        let mut pub_key = Vec::with_capacity(X25519_LEN + MLKEM768_CT_LEN);
        pub_key.extend_from_slice(&ciphertext);
        pub_key.extend_from_slice(&server_x_pub);
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(&ml_secret);
        secret.extend_from_slice(&x_secret);
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        if server_share.len() != X25519_LEN + MLKEM768_CT_LEN {
            return Err(Error::General(
                "invalid X25519MLKEM768 server key share length".into(),
            ));
        }
        let mut peer_x = [0u8; X25519_LEN];
        peer_x.copy_from_slice(&server_share[MLKEM768_CT_LEN..]);
        let x_secret = crate::x25519::shared_secret(&self.x_priv, &peer_x);
        if x_secret.iter().all(|&b| b == 0) {
            return Err(Error::General("invalid X25519 key share".into()));
        }
        let ml_secret = self
            .dk
            .decapsulate(&server_share[..MLKEM768_CT_LEN])
            .map_err(|e| Error::General(format!("ML-KEM-768 decapsulation failed: {e}")))?;
        let mut secret = Vec::with_capacity(64);
        secret.extend_from_slice(&ml_secret);
        secret.extend_from_slice(&x_secret);
        Ok(SharedSecret::from(secret))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn custom_ecdh_secret(&self, peer_public_key: &[u8]) -> Option<Vec<u8>> {
        if peer_public_key.len() != X25519_LEN {
            return None;
        }
        let mut peer = [0u8; X25519_LEN];
        peer.copy_from_slice(peer_public_key);
        let secret = crate::x25519::shared_secret(&self.x_priv, &peer);
        if secret.iter().all(|&b| b == 0) {
            return None;
        }
        Some(secret.to_vec())
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_roundtrip() {
        let client = X25519MLKEM768.start().unwrap();
        let client_pub = client.pub_key().to_vec();
        assert_eq!(client_pub.len(), X25519_LEN + MLKEM768_EK_LEN);
        let server = X25519MLKEM768.start_and_complete(&client_pub).unwrap();
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), X25519_LEN + MLKEM768_CT_LEN);
        let client_secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), 64);
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 10]).is_err());
    }
}


#[derive(Debug)]
struct X25519OnlyGroup;

struct ActiveX25519Only {
    x_priv: [u8; 32],
    pub_key: [u8; 32],
}

impl SupportedKxGroup for X25519OnlyGroup {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x_priv = crate::x25519::random_private();
        let pub_key = crate::x25519::public_key(&x_priv);
        Ok(Box::new(ActiveX25519Only { x_priv, pub_key }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for ActiveX25519Only {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != X25519_LEN {
            return Err(Error::General("invalid X25519 key share".into()));
        }
        let mut peer = [0u8; X25519_LEN];
        peer.copy_from_slice(peer_pub_key);
        let secret = crate::x25519::shared_secret(&self.x_priv, &peer);
        if secret.iter().all(|&b| b == 0) {
            return Err(Error::General("invalid X25519 key share".into()));
        }
        Ok(SharedSecret::from(secret.to_vec()))
    }

    fn custom_ecdh_secret(&self, peer_public_key: &[u8]) -> Option<Vec<u8>> {
        if peer_public_key.len() != X25519_LEN {
            return None;
        }
        let mut peer = [0u8; X25519_LEN];
        peer.copy_from_slice(peer_public_key);
        let secret = crate::x25519::shared_secret(&self.x_priv, &peer);
        if secret.iter().all(|&b| b == 0) {
            return None;
        }
        Some(secret.to_vec())
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

pub static X25519: &dyn SupportedKxGroup = &X25519OnlyGroup;
