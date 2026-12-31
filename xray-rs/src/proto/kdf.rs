use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::rc::Rc;

#[derive(Clone)]
enum HashNode {
    Sha(Sha256),
    Hmac(HmacNode),
}

#[derive(Clone)]
struct HmacNode {
    inner: HashRef,
    outer: HashRef,
    ipad: Vec<u8>,
    opad: Vec<u8>,
}

type HashRef = Rc<RefCell<HashNode>>;

fn new_sha() -> HashRef {
    Rc::new(RefCell::new(HashNode::Sha(Sha256::new())))
}

fn hash_write(node: &HashRef, data: &[u8]) {
    let is_sha = matches!(&*node.borrow(), HashNode::Sha(_));
    if is_sha {
        if let HashNode::Sha(hh) = &mut *node.borrow_mut() {
            hh.update(data);
        }
        return;
    }
    let inner = match &*node.borrow() {
        HashNode::Hmac(hm) => hm.inner.clone(),
        HashNode::Sha(_) => return,
    };
    hash_write(&inner, data);
}

fn hash_reset(node: &HashRef) {
    let is_sha = matches!(&*node.borrow(), HashNode::Sha(_));
    if is_sha {
        *node.borrow_mut() = HashNode::Sha(Sha256::new());
        return;
    }
    let (inner, ipad) = match &*node.borrow() {
        HashNode::Hmac(hm) => (hm.inner.clone(), hm.ipad.clone()),
        HashNode::Sha(_) => return,
    };
    hash_reset(&inner);
    hash_write(&inner, &ipad);
}

fn hash_sum(node: &HashRef) -> Vec<u8> {
    enum Kind {
        Sha,
        Hmac {
            inner: HashRef,
            outer: HashRef,
            opad: Vec<u8>,
        },
    }
    let kind = match &*node.borrow() {
        HashNode::Sha(_) => Kind::Sha,
        HashNode::Hmac(hm) => Kind::Hmac {
            inner: hm.inner.clone(),
            outer: hm.outer.clone(),
            opad: hm.opad.clone(),
        },
    };
    match kind {
        Kind::Sha => {
            if let HashNode::Sha(h) = &*node.borrow() {
                let c = h.clone();
                c.finalize().to_vec()
            } else {
                unreachable!()
            }
        }
        Kind::Hmac { inner, outer, opad } => {
            let inner_digest = hash_sum(&inner);
            hash_reset(&outer);
            hash_write(&outer, &opad);
            hash_write(&outer, &inner_digest);
            hash_sum(&outer)
        }
    }
}

fn hmac_from_nodes(outer: HashRef, inner: HashRef, key: &[u8]) -> HashRef {
    let mut key = key.to_vec();
    if key.len() > 64 {
        hash_write(&outer, &key);
        key = hash_sum(&outer);
    }
    let mut ipad = vec![0x36u8; 64];
    let mut opad = vec![0x5cu8; 64];
    for (i, b) in key.iter().enumerate() {
        ipad[i] ^= *b;
        opad[i] ^= *b;
    }
    hash_write(&inner, &ipad);
    Rc::new(RefCell::new(HashNode::Hmac(HmacNode {
        inner,
        outer,
        ipad,
        opad,
    })))
}

fn hmac_new(key: &[u8]) -> HashRef {
    let outer = new_sha();
    let inner = new_sha();
    hmac_from_nodes(outer, inner, key)
}

/// Exact emulation of Xray's nested HMAC KDF (`proxy/vmess/aead/kdf.go`).
pub fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    let h0 = hmac_new(b"VMess AEAD KDF");
    let mut current = h0;
    for part in path {
        let prev = current.clone();
        let outer = prev.clone();
        let inner = prev;
        current = hmac_from_nodes(outer, inner, part);
    }
    hash_write(&current, key);
    hash_sum(&current)
}

pub fn vmess_kdf16(key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    vmess_kdf(key, path)[..16].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        crate::util::hex_encode(b)
    }

    #[test]
    fn vmess_kdf_matches_go() {
        let key: Vec<u8> = (1u8..=16).collect();
        let p1 = vmess_kdf(&key, &[b"AES Auth ID Encryption"]);
        assert_eq!(&hex(&p1[..16]), "d36dc1757471f558494c042fdcab9eae");
        let p2 = vmess_kdf(
            &key,
            &[
                b"VMess Header AEAD Key",
                b"authid0123456789",
                b"nonce123",
            ],
        );
        assert_eq!(&hex(&p2[..16]), "9ed7384141ca20f202b9962691c94b6b");
        let p3 = vmess_kdf(
            &key,
            &[
                b"VMess Header AEAD Key_Length",
                b"authid0123456789",
                b"nonce123",
            ],
        );
        assert_eq!(&hex(&p3[..16]), "445b85b051a96e9e4fe6bbaa368c1d16");
    }
}
