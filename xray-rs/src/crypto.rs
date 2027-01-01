use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha1::Sha1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SsCipherKind {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
    XChaCha20Poly1305,
}

impl SsCipherKind {
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Some(Self::Aes256Gcm),
            "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => {
                Some(Self::Chacha20Poly1305)
            }
            "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => {
                Some(Self::XChaCha20Poly1305)
            }
            _ => None,
        }
    }

    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    pub fn nonce_len(&self) -> usize {
        match self {
            Self::XChaCha20Poly1305 => 24,
            _ => 12,
        }
    }
}

pub fn ss_md5(data: &[u8]) -> Vec<u8> {
    md5_compat::md5(data)
}

/// EVP_BytesToKey-like password stretch used by Shadowsocks AEAD (MD5 iterative).
pub fn ss_password_to_key(password: &str, key_len: usize) -> Vec<u8> {
    use md5_compat::md5;
    let mut out = Vec::with_capacity(key_len);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut input = prev.clone();
        input.extend_from_slice(password.as_bytes());
        prev = md5(&input);
        out.extend_from_slice(&prev);
    }
    out.truncate(key_len);
    out
}

mod md5_compat {
    // Minimal MD5 implementation (RFC 1321) to avoid an extra dependency.
    fn md5_k() -> &'static [u32; 64] {
        static K: std::sync::OnceLock<[u32; 64]> = std::sync::OnceLock::new();
        K.get_or_init(|| {
            let mut k = [0u32; 64];
            for (i, slot) in k.iter_mut().enumerate() {
                *slot = (((i + 1) as f64).sin().abs() * 4294967296.0) as u32;
            }
            k
        })
    }

    pub fn md5(input: &[u8]) -> Vec<u8> {
        const S: [u32; 64] = [
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20,
            5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16,
            23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
        ];
        let k = md5_k();
        let mut a0: u32 = 0x67452301;
        let mut b0: u32 = 0xefcdab89;
        let mut c0: u32 = 0x98badcfe;
        let mut d0: u32 = 0x10325476;
        let mut msg = input.to_vec();
        let orig_len_bits = (input.len() as u64) * 8;
        msg.push(0x80);
        while msg.len() % 64 != 56 {
            msg.push(0);
        }
        msg.extend_from_slice(&orig_len_bits.to_le_bytes());
        for chunk in msg.chunks(64) {
            let mut m = [0u32; 16];
            for (i, word) in chunk.chunks(4).enumerate() {
                m[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
            }
            let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
            for i in 0..64 {
                let (f, g) = match i {
                    0..=15 => ((b & c) | (!b & d), i),
                    16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                    32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                    _ => (c ^ (b | !d), (7 * i) % 16),
                };
                let f = f
                    .wrapping_add(a)
                    .wrapping_add(k[i])
                    .wrapping_add(m[g]);
                a = d;
                d = c;
                c = b;
                b = b.wrapping_add(f.rotate_left(S[i]));
            }
            a0 = a0.wrapping_add(a);
            b0 = b0.wrapping_add(b);
            c0 = c0.wrapping_add(c);
            d0 = d0.wrapping_add(d);
        }
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&a0.to_le_bytes());
        out.extend_from_slice(&b0.to_le_bytes());
        out.extend_from_slice(&c0.to_le_bytes());
        out.extend_from_slice(&d0.to_le_bytes());
        out
    }
}

pub enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
    XChaCha([u8; 32]),
}

impl AeadCipher {
    pub fn new(kind: SsCipherKind, key: &[u8]) -> Result<Self, String> {
        match kind {
            SsCipherKind::Aes128Gcm => {
                if key.len() != 16 {
                    return Err("invalid aes-128-gcm key length".to_string());
                }
                Ok(Self::Aes128(Box::new(
                    Aes128Gcm::new_from_slice(key).map_err(|e| e.to_string())?,
                )))
            }
            SsCipherKind::Aes256Gcm => {
                if key.len() != 32 {
                    return Err("invalid aes-256-gcm key length".to_string());
                }
                Ok(Self::Aes256(Box::new(
                    Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?,
                )))
            }
            SsCipherKind::Chacha20Poly1305 => {
                if key.len() != 32 {
                    return Err("invalid chacha20 key length".to_string());
                }
                Ok(Self::ChaCha(Box::new(
                    ChaCha20Poly1305::new_from_slice(key).map_err(|e| e.to_string())?,
                )))
            }
            SsCipherKind::XChaCha20Poly1305 => {
                if key.len() != 32 {
                    return Err("invalid xchacha20 key length".to_string());
                }
                let mut k = [0u8; 32];
                k.copy_from_slice(key);
                Ok(Self::XChaCha(k))
            }
        }
    }

    pub fn nonce_len(&self) -> usize {
        match self {
            Self::XChaCha(_) => 24,
            _ => 12,
        }
    }

    pub fn seal(&self, nonce: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        self.seal_aad(nonce, plaintext, &[])
    }

    pub fn seal_aad(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        if let Self::XChaCha(k) = self {
            if !aad.is_empty() {
                return Err("xchacha aad not supported".to_string());
            }
            let n: &[u8; 24] = nonce
                .try_into()
                .map_err(|_| "invalid xchacha nonce length".to_string())?;
            return crate::proto::ss2022::xchacha_seal_pub(k, n, plaintext);
        }
        let n12: [u8; 12] = nonce
            .try_into()
            .map_err(|_| "invalid aead nonce length".to_string())?;
        let payload = Payload { msg: plaintext, aad };
        match self {
            Self::Aes128(c) => c
                .encrypt(&n12.into(), payload)
                .map_err(|e| format!("aead encrypt failed: {e}")),
            Self::Aes256(c) => c
                .encrypt(&n12.into(), payload)
                .map_err(|e| format!("aead encrypt failed: {e}")),
            Self::ChaCha(c) => c
                .encrypt(&n12.into(), payload)
                .map_err(|e| format!("aead encrypt failed: {e}")),
            Self::XChaCha(_) => unreachable!(),
        }
    }

    pub fn open(&self, nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        self.open_aad(nonce, ciphertext, &[])
    }

    pub fn open_aad(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        if let Self::XChaCha(k) = self {
            if !aad.is_empty() {
                return Err("xchacha aad not supported".to_string());
            }
            let n: &[u8; 24] = nonce
                .try_into()
                .map_err(|_| "invalid xchacha nonce length".to_string())?;
            return crate::proto::ss2022::xchacha_open_pub(k, n, ciphertext);
        }
        let n12: [u8; 12] = nonce
            .try_into()
            .map_err(|_| "invalid aead nonce length".to_string())?;
        let payload = Payload { msg: ciphertext, aad };
        match self {
            Self::Aes128(c) => c
                .decrypt(&n12.into(), payload)
                .map_err(|e| format!("aead decrypt failed: {e}")),
            Self::Aes256(c) => c
                .decrypt(&n12.into(), payload)
                .map_err(|e| format!("aead decrypt failed: {e}")),
            Self::ChaCha(c) => c
                .decrypt(&n12.into(), payload)
                .map_err(|e| format!("aead decrypt failed: {e}")),
            Self::XChaCha(_) => unreachable!(),
        }
    }
}

pub fn ss_hkdf_sha1(key: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha1>::new(Some(salt), key);
    let mut out = vec![0u8; len];
    hk.expand(b"ss-subkey", &mut out).expect("hkdf expand");
    out
}

pub fn increment_nonce(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_vectors() {
        assert_eq!(
            crate::util::hex_encode(&md5_compat::md5(b"")),
            "d41d8cd98f00b204e9800998ecf8427e"
        );
        assert_eq!(
            crate::util::hex_encode(&md5_compat::md5(b"abc")),
            "900150983cd24fb0d6963f7d28e17f72"
        );
        assert_eq!(
            crate::util::hex_encode(&md5_compat::md5(b"message digest")),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }

    #[test]
    fn hkdf_and_aead_roundtrip() {
        for kind in [
            SsCipherKind::Aes128Gcm,
            SsCipherKind::Aes256Gcm,
            SsCipherKind::Chacha20Poly1305,
        ] {
            let key = ss_password_to_key("ss-pass", kind.key_len());
            let salt = vec![7u8; kind.key_len()];
            let sub = ss_hkdf_sha1(&key, &salt, kind.key_len());
            let c = AeadCipher::new(kind, &sub).unwrap();
            let nonce = [0u8; 12];
            let ct = c.seal(&nonce, b"hello").unwrap();
            assert_eq!(c.open(&nonce, &ct).unwrap(), b"hello");
        }
    }
}
