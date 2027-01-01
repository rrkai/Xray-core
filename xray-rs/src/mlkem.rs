use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Digest, Sha3_256, Sha3_512, Shake128, Shake256};

const N: usize = 256;
const Q: u32 = 3329;
const K: usize = 3;

type Poly = [u16; N];
type NttPoly = [u16; N];

fn fadd(a: u16, b: u16) -> u16 {
    let s = a as u32 + b as u32;
    if s >= Q {
        (s - Q) as u16
    } else {
        s as u16
    }
}

fn fsub(a: u16, b: u16) -> u16 {
    let a = a as i32;
    let b = b as i32;
    let r = a - b;
    if r < 0 {
        (r + Q as i32) as u16
    } else {
        r as u16
    }
}

fn fmul(a: u16, b: u16) -> u16 {
    ((a as u32 * b as u32) % Q) as u16
}

fn bitrev7(x: u8) -> u8 {
    let mut r = 0u8;
    let mut v = x;
    for _ in 0..7 {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    r
}

fn pow_mod(mut base: u32, mut exp: u32) -> u16 {
    let mut acc = 1u32;
    base %= Q;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = (acc * base) % Q;
        }
        base = (base * base) % Q;
        exp >>= 1;
    }
    acc as u16
}

fn zetas_table() -> &'static [u16; 128] {
    static Z: std::sync::OnceLock<[u16; 128]> = std::sync::OnceLock::new();
    Z.get_or_init(|| {
        let mut out = [0u16; 128];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = pow_mod(17, bitrev7(i as u8) as u32);
        }
        out
    })
}

fn gammas_table() -> &'static [u16; 128] {
    static G: std::sync::OnceLock<[u16; 128]> = std::sync::OnceLock::new();
    G.get_or_init(|| {
        let mut out = [0u16; 128];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = pow_mod(17, 2 * bitrev7(i as u8) as u32 + 1);
        }
        out
    })
}

fn ntt(f: Poly) -> NttPoly {
    let z = zetas_table();
    let mut a = f;
    let mut k = 1usize;
    for len in [128usize, 64, 32, 16, 8, 4, 2] {
        let mut start = 0usize;
        while start < N {
            let zeta = z[k];
            k += 1;
            for j in 0..len {
                let t = fmul(zeta, a[start + j + len]);
                let x = a[start + j];
                a[start + j + len] = fsub(x, t);
                a[start + j] = fadd(x, t);
            }
            start += 2 * len;
        }
    }
    a
}

fn inv_ntt(f: NttPoly) -> Poly {
    let z = zetas_table();
    let mut a = f;
    let mut k = 127usize;
    for len in [2usize, 4, 8, 16, 32, 64, 128] {
        let mut start = 0usize;
        while start < N {
            let zeta = z[k];
            k -= 1;
            for j in 0..len {
                let t = a[start + j];
                let t2 = a[start + j + len];
                a[start + j] = fadd(t, t2);
                let diff = fsub(t2, t);
                a[start + j + len] = fmul(zeta, diff);
            }
            start += 2 * len;
        }
    }
    for c in a.iter_mut() {
        *c = fmul(*c, 3303);
    }
    a
}

fn ntt_mul(f: &NttPoly, g: &NttPoly) -> NttPoly {
    let gammas = gammas_table();
    let mut h = [0u16; N];
    let mut i = 0usize;
    while i < N {
        let a0 = f[i];
        let a1 = f[i + 1];
        let b0 = g[i];
        let b1 = g[i + 1];
        let p1 = fmul(a1, b1);
        let h0 = fadd(fmul(a0, b0), fmul(p1, gammas[i / 2]));
        let h1 = fadd(fmul(a0, b1), fmul(a1, b0));
        h[i] = h0;
        h[i + 1] = h1;
        i += 2;
    }
    h
}

fn ntt_add(a: &NttPoly, b: &NttPoly) -> NttPoly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = fadd(a[i], b[i]);
    }
    out
}

fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = fadd(a[i], b[i]);
    }
    out
}

fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u16; N];
    for i in 0..N {
        out[i] = fsub(a[i], b[i]);
    }
    out
}

fn compress(x: u16, d: u32) -> u16 {
    let mask = (1u32 << d) - 1;
    ((((x as u32) << d) + Q / 2) / Q & mask) as u16
}

fn decompress(y: u16, d: u32) -> u16 {
    let r = ((Q * y as u32 + (1u32 << (d - 1))) >> d) as u16;
    r
}

fn byte_encode(poly: &[u16; N], d: u32) -> Vec<u8> {
    let total_bits = N * d as usize;
    let mut out = vec![0u8; total_bits / 8];
    let mask = (1u32 << d) - 1;
    let mut bitpos = 0usize;
    for &c in poly.iter() {
        let v = (c as u32) & mask;
        for j in 0..d {
            if (v >> j) & 1 == 1 {
                out[bitpos / 8] |= 1u8 << (bitpos % 8);
            }
            bitpos += 1;
        }
    }
    out
}

fn byte_decode(bytes: &[u8], d: u32) -> Result<Poly, String> {
    let total_bits = N * d as usize;
    if bytes.len() * 8 < total_bits {
        return Err("mlkem decode: truncated input".to_string());
    }
    let mut poly = [0u16; N];
    let mut bitpos = 0usize;
    for c in poly.iter_mut() {
        let mut v = 0u32;
        for j in 0..d {
            let b = (bytes[bitpos / 8] >> (bitpos % 8)) & 1;
            v |= (b as u32) << j;
            bitpos += 1;
        }
        if d == 12 && v >= Q {
            return Err("mlkem decode: coefficient out of range".to_string());
        }
        *c = v as u16;
    }
    Ok(poly)
}

fn compress_encode(poly: &Poly, d: u32) -> Vec<u8> {
    let mut tmp = [0u16; N];
    for i in 0..N {
        tmp[i] = compress(poly[i], d);
    }
    byte_encode(&tmp, d)
}

fn decode_decompress(bytes: &[u8], d: u32) -> Result<Poly, String> {
    let mut poly = byte_decode(bytes, d)?;
    for c in poly.iter_mut() {
        *c = decompress(*c, d);
    }
    Ok(poly)
}

fn sample_ntt(rho: &[u8], ii: u8, jj: u8) -> NttPoly {
    let mut xof = Shake128::default();
    xof.update(rho);
    xof.update(&[ii, jj]);
    let mut reader = xof.finalize_xof();
    let mut a = [0u16; N];
    let mut j = 0usize;
    let mut buf = [0u8; 24];
    while j < N {
        reader.read(&mut buf);
        let mut off = 0usize;
        while off < 24 && j < N {
            let d1 = u16::from_le_bytes([buf[off], buf[off + 1]]) & 0x0fff;
            let d2 = u16::from_le_bytes([buf[off + 1], buf[off + 2]]) >> 4;
            off += 3;
            if d1 < Q as u16 {
                a[j] = d1;
                j += 1;
            }
            if j < N && d2 < Q as u16 {
                a[j] = d2;
                j += 1;
            }
        }
    }
    a
}

fn sample_poly_cbd(sigma: &[u8], nonce: u8) -> Poly {
    let mut shake = Shake256::default();
    shake.update(sigma);
    shake.update(&[nonce]);
    let mut reader = shake.finalize_xof();
    let mut b = [0u8; 128];
    reader.read(&mut b);
    let mut f = [0u16; N];
    for i in (0..N).step_by(2) {
        let byte = b[i / 2];
        let b7 = (byte >> 7) & 1;
        let b6 = (byte >> 6) & 1;
        let b5 = (byte >> 5) & 1;
        let b4 = (byte >> 4) & 1;
        let b3 = (byte >> 3) & 1;
        let b2 = (byte >> 2) & 1;
        let b1 = (byte >> 1) & 1;
        let b0 = byte & 1;
        let x0 = (b0 + b1) as u16;
        let y0 = (b2 + b3) as u16;
        let x1 = (b4 + b5) as u16;
        let y1 = (b6 + b7) as u16;
        f[i] = fsub(x0, y0);
        f[i + 1] = fsub(x1, y1);
    }
    f
}

fn hash256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    Update::update(&mut h, data);
    let out = sha3::Digest::finalize(h);
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

fn hash512_parts(parts: &[&[u8]]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    for p in parts {
        Update::update(&mut h, p);
    }
    let out = sha3::Digest::finalize(h);
    let mut r = [0u8; 64];
    r.copy_from_slice(&out);
    r
}

#[derive(Clone)]
pub struct EncapsulationKey768 {
    pub rho: [u8; 32],
    pub h: [u8; 32],
    t: [NttPoly; K],
    a: [NttPoly; K * K],
}

#[derive(Clone)]
pub struct DecapsulationKey768 {
    pub seed: [u8; 64],
    pub z: [u8; 32],
    ek: EncapsulationKey768,
    s: [NttPoly; K],
}

impl EncapsulationKey768 {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 1184 {
            return Err("mlkem: invalid encapsulation key length".to_string());
        }
        let h = hash256(bytes);
        let mut t: [NttPoly; K] = [[0u16; N]; K];
        for i in 0..K {
            let poly = byte_decode(&bytes[i * 384..(i + 1) * 384], 12)?;
            t[i] = poly;
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&bytes[3 * 384..]);
        let mut a: [NttPoly; K * K] = [[0u16; N]; K * K];
        for i in 0..K {
            for j in 0..K {
                a[i * K + j] = sample_ntt(&rho, j as u8, i as u8);
            }
        }
        Ok(Self { rho, h, t, a })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1184);
        for i in 0..K {
            out.extend_from_slice(&byte_encode(&self.t[i], 12));
        }
        out.extend_from_slice(&self.rho);
        out
    }

    pub fn encapsulate_deterministic(&self, m: &[u8; 32]) -> ([u8; 32], Vec<u8>) {
        let g = hash512_parts(&[m, &self.h]);
        let mut shared = [0u8; 32];
        shared.copy_from_slice(&g[..32]);
        let r = &g[32..64];
        let ct = pke_encrypt(self, m, r);
        (shared, ct)
    }

    pub fn encapsulate(&self) -> ([u8; 32], Vec<u8>) {
        let mut m = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut m);
        self.encapsulate_deterministic(&m)
    }
}

fn pke_encrypt(ek: &EncapsulationKey768, m: &[u8; 32], rnd: &[u8]) -> Vec<u8> {
    let mut nonce = 0u8;
    let mut r: [NttPoly; K] = [[0u16; N]; K];
    for i in 0..K {
        r[i] = ntt(sample_poly_cbd(rnd, nonce));
        nonce += 1;
    }
    let mut e1: [Poly; K] = [[0u16; N]; K];
    for i in 0..K {
        e1[i] = sample_poly_cbd(rnd, nonce);
        nonce += 1;
    }
    let e2 = sample_poly_cbd(rnd, nonce);
    let mut u: [Poly; K] = [[0u16; N]; K];
    for i in 0..K {
        let mut uhat = [0u16; N];
        for j in 0..K {
            let prod = ntt_mul(&ek.a[j * K + i], &r[j]);
            uhat = ntt_add(&uhat, &prod);
        }
        let base = inv_ntt(uhat);
        u[i] = poly_add(&base, &e1[i]);
    }
    // mu = Decompress_1(bits(m))
    let mut mu = [0u16; N];
    for i in 0..N {
        let bit = (m[i / 8] >> (i % 8)) & 1;
        mu[i] = decompress(bit as u16, 1);
    }
    let mut vhat = [0u16; N];
    for i in 0..K {
        let prod = ntt_mul(&ek.t[i], &r[i]);
        vhat = ntt_add(&vhat, &prod);
    }
    let vbase = inv_ntt(vhat);
    let v = poly_add(&poly_add(&vbase, &e2), &mu);
    let mut ct = Vec::with_capacity(1088);
    for i in 0..K {
        ct.extend_from_slice(&compress_encode(&u[i], 10));
    }
    ct.extend_from_slice(&compress_encode(&v, 4));
    ct
}

impl DecapsulationKey768 {
    pub fn from_seed(seed: &[u8]) -> Result<Self, String> {
        if seed.len() != 64 {
            return Err("mlkem: invalid seed length".to_string());
        }
        let mut seed_arr = [0u8; 64];
        seed_arr.copy_from_slice(seed);
        let mut z = [0u8; 32];
        z.copy_from_slice(&seed[32..]);
        let g = hash512_parts(&[&seed[..32], &[K as u8]]);
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&g[..32]);
        let sigma = &g[32..64];
        let mut a: [NttPoly; K * K] = [[0u16; N]; K * K];
        for i in 0..K {
            for j in 0..K {
                a[i * K + j] = sample_ntt(&rho, j as u8, i as u8);
            }
        }
        let mut nonce = 0u8;
        let mut s: [NttPoly; K] = [[0u16; N]; K];
        for i in 0..K {
            s[i] = ntt(sample_poly_cbd(sigma, nonce));
            nonce += 1;
        }
        let mut e: [NttPoly; K] = [[0u16; N]; K];
        for i in 0..K {
            e[i] = ntt(sample_poly_cbd(sigma, nonce));
            nonce += 1;
        }
        let mut t: [NttPoly; K] = [[0u16; N]; K];
        for i in 0..K {
            let mut ti = e[i];
            for j in 0..K {
                let prod = ntt_mul(&a[i * K + j], &s[j]);
                ti = ntt_add(&ti, &prod);
            }
            t[i] = ti;
        }
        let mut ek_bytes = Vec::with_capacity(1184);
        for i in 0..K {
            ek_bytes.extend_from_slice(&byte_encode(&t[i], 12));
        }
        ek_bytes.extend_from_slice(&rho);
        let h = hash256(&ek_bytes);
        let ek = EncapsulationKey768 { rho, h, t, a };
        Ok(Self {
            seed: seed_arr,
            z,
            ek,
            s,
        })
    }

    pub fn generate() -> Self {
        let mut seed = [0u8; 64];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut seed);
        Self::from_seed(&seed).expect("mlkem seed")
    }

    pub fn encapsulation_key(&self) -> EncapsulationKey768 {
        self.ek.clone()
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<[u8; 32], String> {
        if ciphertext.len() != 1088 {
            return Err("mlkem: invalid ciphertext length".to_string());
        }
        let mut u: [Poly; K] = [[0u16; N]; K];
        for i in 0..K {
            u[i] = decode_decompress(&ciphertext[i * 320..(i + 1) * 320], 10)?;
        }
        let v = decode_decompress(&ciphertext[3 * 320..], 4)?;
        let mut mask = [0u16; N];
        for i in 0..K {
            let uhat = ntt(u[i]);
            let prod = ntt_mul(&self.s[i], &uhat);
            mask = ntt_add(&mask, &prod);
        }
        let w = poly_sub(&v, &inv_ntt(mask));
        let mut m = [0u8; 32];
        for i in 0..N {
            let bit = compress(w[i], 1);
            if bit & 1 == 1 {
                m[i / 8] |= 1u8 << (i % 8);
            }
        }
        let g = hash512_parts(&[&m, &self.ek.h]);
        let mut kprime = [0u8; 32];
        kprime.copy_from_slice(&g[..32]);
        let rnd = &g[32..64];
        let ct1 = pke_encrypt(&self.ek, &m, rnd);
        if ct1.as_slice() == ciphertext {
            Ok(kprime)
        } else {
            let mut shake = Shake256::default();
            shake.update(&self.z);
            shake.update(ciphertext);
            let mut reader = shake.finalize_xof();
            let mut out = [0u8; 32];
            reader.read(&mut out);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_match_fips() {
        let z = zetas_table();
        assert_eq!(z[0], 1);
        assert_eq!(z[1], 1729);
        assert_eq!(z[2], 2580);
        let g = gammas_table();
        assert_eq!(g[0], 17);
        assert_eq!(g[1], 3312);
        assert_eq!(g[2], 2761);
    }

    #[test]
    fn ntt_roundtrip() {
        let mut p = [0u16; N];
        for i in 0..N {
            p[i] = ((i * 37 + 11) % Q as usize) as u16;
        }
        let r = inv_ntt(ntt(p));
        assert_eq!(p, r);
    }

    #[test]
    fn go_reference_vector() {
        let mut seed = [0u8; 64];
        for i in 0..64 {
            seed[i] = i as u8;
        }
        let dk = DecapsulationKey768::from_seed(&seed).unwrap();
        let ek = dk.encapsulation_key();
        let ek_bytes = ek.to_bytes();
        let ek_hash = {
            use sha2::Digest as _;
            let out = <sha2::Sha256 as sha2::Digest>::digest(&ek_bytes);
            crate::util::hex_encode(&out)
        };
        assert_eq!(
            ek_hash,
            "0b7934c83125c788995e2ba6bd761e33046b3e40571be53e023309a29f398cc9"
        );
        let mut m = [0u8; 32];
        for i in 0..32 {
            m[i] = (200 + i) as u8;
        }
        let (k, ct) = ek.encapsulate_deterministic(&m);
        assert_eq!(
            crate::util::hex_encode(&k),
            "bf290b679c23d05d40a6a5714647425c88a02e656f34a3124158c416c7c99aa0"
        );
        let ct_hash = {
            use sha2::Digest as _;
            let out = <sha2::Sha256 as sha2::Digest>::digest(&ct);
            crate::util::hex_encode(&out)
        };
        assert_eq!(
            ct_hash,
            "45605f769fdefca64e76ecc79e68d206080ca73dafa7dee78337fc3c74ec0751"
        );
        let dec = dk.decapsulate(&ct).unwrap();
        assert_eq!(dec, k);
    }
}
