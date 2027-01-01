use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Shake128, Shake256};
use std::sync::OnceLock;

const N: usize = 256;
const Q: u32 = 8380417;
const Q64: u64 = Q as u64;
const QINV: u32 = 4236238847;
const ROVER256: u32 = 41978;
const D: u32 = 13;
const K: usize = 6;
const L: usize = 5;
const ETA: u32 = 4;

type Poly = [u32; N];

fn pow_mod(mut a: u64, mut e: u64) -> u64 {
    let mut r = 1u64;
    a %= Q64;
    while e > 0 {
        if e & 1 == 1 {
            r = r * a % Q64;
        }
        a = a * a % Q64;
        e >>= 1;
    }
    r
}

fn bitrev8(x: usize) -> usize {
    let mut r = 0usize;
    for i in 0..8 {
        r = (r << 1) | ((x >> i) & 1);
    }
    r
}

fn zetas() -> &'static [u32; N] {
    static Z: OnceLock<[u32; N]> = OnceLock::new();
    Z.get_or_init(|| {
        let r = (1u64 << 32) % Q64;
        let mut out = [0u32; N];
        for i in 0..N {
            out[i] = ((pow_mod(1753, bitrev8(i) as u64) * r) % Q64) as u32;
        }
        out
    })
}

fn inv_zetas() -> &'static [u32; N] {
    static Z: OnceLock<[u32; N]> = OnceLock::new();
    Z.get_or_init(|| {
        let r = (1u64 << 32) % Q64;
        let inv = pow_mod(1753, Q64 - 2);
        let mut out = [0u32; N];
        for i in 0..N {
            let exp = 256u64 - bitrev8(255 - i) as u64;
            out[i] = ((pow_mod(inv, exp) * r) % Q64) as u32;
        }
        out
    })
}

fn mont_reduce_le2q(x: u64) -> u32 {
    let m = (x as u32).wrapping_mul(QINV);
    ((x + (m as u64) * Q64) >> 32) as u32
}

fn reduce_le2q(x: u32) -> u32 {
    let x1 = x >> 23;
    let x2 = x & 0x7fffff;
    x2.wrapping_add(x1 << 13).wrapping_sub(x1)
}

fn le2q_mod_q(x: u32) -> u32 {
    let y = x.wrapping_sub(Q);
    let mask = ((y as i32) >> 31) as u32;
    y.wrapping_add(mask & Q)
}

fn mod_q(x: u32) -> u32 {
    le2q_mod_q(reduce_le2q(x))
}

fn ntt(p: &mut Poly) {
    let z = zetas();
    let mut k = 0usize;
    let mut l = N / 2;
    while l > 0 {
        let mut offset = 0usize;
        while offset < N - l {
            k += 1;
            let zeta = z[k] as u64;
            for j in offset..offset + l {
                let t = mont_reduce_le2q(zeta * p[j + l] as u64);
                p[j + l] = p[j].wrapping_add((2 * Q).wrapping_sub(t));
                p[j] = p[j].wrapping_add(t);
            }
            offset += 2 * l;
        }
        l >>= 1;
    }
}

fn inv_ntt(p: &mut Poly) {
    let iz = inv_zetas();
    let mut k = 0usize;
    let mut l = 1usize;
    while l < N {
        let mut offset = 0usize;
        while offset < N - l {
            let zeta = iz[k] as u64;
            k += 1;
            for j in offset..offset + l {
                let t = p[j];
                p[j] = t.wrapping_add(p[j + l]);
                let t2 = t.wrapping_add((256u32.wrapping_mul(Q)).wrapping_sub(p[j + l]));
                p[j + l] = mont_reduce_le2q(zeta * t2 as u64);
            }
            offset += 2 * l;
        }
        l <<= 1;
    }
    for v in p.iter_mut() {
        *v = mont_reduce_le2q(ROVER256 as u64 * *v as u64);
    }
}

fn mul_hat(a: &Poly, b: &Poly) -> Poly {
    let mut out = [0u32; N];
    for i in 0..N {
        out[i] = mont_reduce_le2q(a[i] as u64 * b[i] as u64);
    }
    out
}

fn poly_derive_uniform(seed: &[u8; 32], nonce: u16) -> Poly {
    let mut iv = [0u8; 34];
    iv[..32].copy_from_slice(seed);
    iv[32..34].copy_from_slice(&nonce.to_le_bytes());
    let mut h = Shake128::default();
    h.update(&iv);
    let mut xof = h.finalize_xof();
    let mut p = [0u32; N];
    let mut buf = [0u8; 168];
    let mut i = 0usize;
    while i < N {
        xof.read(&mut buf);
        let mut j = 0usize;
        while j < buf.len() && i < N {
            let t = (buf[j] as u32)
                | ((buf[j + 1] as u32) << 8)
                | ((buf[j + 2] as u32) << 16);
            let t = t & 0x7fffff;
            if t < Q {
                p[i] = t;
                i += 1;
            }
            j += 3;
        }
    }
    p
}

fn poly_derive_uniform_leq_eta(seed: &[u8; 64], nonce: u16) -> Poly {
    let mut iv = [0u8; 66];
    iv[..64].copy_from_slice(seed);
    iv[64..66].copy_from_slice(&nonce.to_le_bytes());
    let mut h = Shake256::default();
    h.update(&iv);
    let mut xof = h.finalize_xof();
    let mut p = [0u32; N];
    let mut buf = [0u8; 136];
    let mut i = 0usize;
    while i < N {
        xof.read(&mut buf);
        for &b in buf.iter() {
            if i >= N {
                break;
            }
            let t1 = b as u32 & 15;
            let t2 = b as u32 >> 4;
            if t1 <= 2 * ETA {
                p[i] = Q + ETA - t1;
                i += 1;
            }
            if t2 <= 2 * ETA && i < N {
                p[i] = Q + ETA - t2;
                i += 1;
            }
        }
    }
    p
}

fn power2_round(a: u32) -> (u32, u32) {
    let mut a0 = a & ((1u32 << D) - 1);
    a0 = a0.wrapping_sub((1u32 << (D - 1)) + 1);
    let mask = ((a0 as i32) >> 31) as u32;
    a0 = a0.wrapping_add(mask & (1u32 << D));
    a0 = a0.wrapping_sub((1u32 << (D - 1)) - 1);
    let a1 = a.wrapping_sub(a0) >> D;
    (Q.wrapping_add(a0), a1)
}

fn pack_t1(t1: &Poly, out: &mut Vec<u8>) {
    let mut j = 0usize;
    for _i in 0..(N * (23 - D as usize)) / 8 / 5 {
        let p0 = t1[j];
        let p1 = t1[j + 1];
        let p2 = t1[j + 2];
        let p3 = t1[j + 3];
        out.push(p0 as u8);
        out.push(((p0 >> 8) as u8) | ((p1 as u8) << 2));
        out.push(((p1 >> 6) as u8) | ((p2 as u8) << 4));
        out.push(((p2 >> 4) as u8) | ((p3 as u8) << 6));
        out.push((p3 >> 2) as u8);
        j += 4;
    }
}

pub fn public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    derive_keypair(seed).0
}


const GAMMA1: u32 = 1 << 19;
const GAMMA2: u32 = (Q - 1) / 32;
const ALPHA: u32 = 2 * GAMMA2;
const BETA: u32 = 49 * ETA;
const OMEGA: usize = 55;
const TAU: usize = 49;
const CTILDE_SIZE: usize = 48;
const POLY_T1_SIZE: usize = (N * (23 - D as usize)) / 8;
const POLY_LE_GAMMA1_SIZE: usize = (19 + 1) * N / 8;
const POLY_W1_SIZE: usize = N * (23 - 19) / 8;
const SIGNATURE_SIZE: usize = L * POLY_LE_GAMMA1_SIZE + OMEGA + K + CTILDE_SIZE;

type VecL = [Poly; L];
type VecK = [Poly; K];
type Mat = [[Poly; L]; K];

fn shake256_parts(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    let mut xof = h.finalize_xof();
    xof.read(out);
}

fn normalize_le2q_all(v: &mut [Poly]) {
    for p in v.iter_mut() {
        for x in p.iter_mut() {
            *x = le2q_mod_q(*x);
        }
    }
}

fn ntt_all(v: &mut [Poly]) {
    for p in v.iter_mut() {
        ntt(p);
    }
}

fn poly_exceeds(p: &Poly, bound: u32) -> bool {
    let half = (Q - 1) / 2;
    p.iter().any(|&c| {
        let norm = if c <= half { c } else { Q - c };
        norm >= bound
    })
}

fn exceeds_all(v: &[Poly], bound: u32) -> bool {
    v.iter().any(|p| poly_exceeds(p, bound))
}

fn poly_dot_hat(a: &[Poly; L], b: &[Poly; L]) -> Poly {
    let mut out = [0u32; N];
    for j in 0..L {
        let prod = mul_hat(&a[j], &b[j]);
        for q in 0..N {
            out[q] = out[q].wrapping_add(prod[q]);
        }
    }
    out
}

fn decompose(a: u32) -> (u32, u32) {
    let mut a1 = a.wrapping_add(127) >> 7;
    a1 = (a1.wrapping_mul(1025).wrapping_add(1 << 21)) >> 22;
    a1 &= 15;
    let mut a0_plus_q = a.wrapping_sub(a1.wrapping_mul(ALPHA));
    let mask = (((a0_plus_q.wrapping_sub((Q - 1) / 2)) as i32) >> 31) as u32;
    a0_plus_q = a0_plus_q.wrapping_add(mask & Q);
    (a0_plus_q, a1)
}

fn decompose_vec(v: &VecK) -> (VecK, VecK) {
    let mut v0 = [[0u32; N]; K];
    let mut v1 = [[0u32; N]; K];
    for i in 0..K {
        for q in 0..N {
            let (a0, a1) = decompose(v[i][q]);
            v0[i][q] = a0;
            v1[i][q] = a1;
        }
    }
    (v0, v1)
}

fn make_hint(z0: u32, r1: u32) -> u32 {
    if z0 <= GAMMA2 || z0 > Q - GAMMA2 || (z0 == Q - GAMMA2 && r1 == 0) {
        0
    } else {
        1
    }
}

fn pack_w1(v: &VecK, out: &mut Vec<u8>) {
    for i in 0..K {
        let mut j = 0usize;
        while j < N {
            out.push(((v[i][j] & 0xf) | ((v[i][j + 1] & 0xf) << 4)) as u8);
            j += 2;
        }
    }
}

fn pack_le_gamma1(p: &Poly, out: &mut [u8]) {
    let mut j = 0usize;
    let mut i = 0usize;
    while i < POLY_LE_GAMMA1_SIZE {
        let mut p0 = GAMMA1.wrapping_sub(p[j]);
        p0 = p0.wrapping_add((((p0 as i32) >> 31) as u32) & Q);
        let mut p1 = GAMMA1.wrapping_sub(p[j + 1]);
        p1 = p1.wrapping_add((((p1 as i32) >> 31) as u32) & Q);
        out[i] = p0 as u8;
        out[i + 1] = (p0 >> 8) as u8;
        out[i + 2] = ((p0 >> 16) as u8) | ((p1 as u8) << 4);
        out[i + 3] = (p1 >> 4) as u8;
        out[i + 4] = (p1 >> 12) as u8;
        i += 5;
        j += 2;
    }
}

fn unpack_le_gamma1(buf: &[u8], p: &mut Poly) {
    let mut j = 0usize;
    let mut i = 0usize;
    while i < POLY_LE_GAMMA1_SIZE {
        let p0 = (buf[i] as u32)
            | ((buf[i + 1] as u32) << 8)
            | (((buf[i + 2] & 0xf) as u32) << 16);
        let p1 = ((buf[i + 2] >> 4) as u32)
            | ((buf[i + 3] as u32) << 4)
            | ((buf[i + 4] as u32) << 12);
        let mut q0 = GAMMA1.wrapping_sub(p0);
        q0 = q0.wrapping_add((((q0 as i32) >> 31) as u32) & Q);
        let mut q1 = GAMMA1.wrapping_sub(p1);
        q1 = q1.wrapping_add((((q1 as i32) >> 31) as u32) & Q);
        p[j] = q0;
        p[j + 1] = q1;
        i += 5;
        j += 2;
    }
}

fn pack_hint(v: &VecK) -> [u8; OMEGA + K] {
    let mut out = [0u8; OMEGA + K];
    let mut off = 0usize;
    for i in 0..K {
        for j in 0..N {
            if v[i][j] != 0 {
                out[off] = j as u8;
                off += 1;
            }
        }
        out[OMEGA + i] = off as u8;
    }
    out
}

fn unpack_hint(buf: &[u8]) -> Option<VecK> {
    if buf.len() < OMEGA + K {
        return None;
    }
    let mut v = [[0u32; N]; K];
    let mut prev = 0usize;
    for i in 0..K {
        let sop = buf[OMEGA + i] as usize;
        if sop < prev || sop > OMEGA {
            return None;
        }
        for j in prev..sop {
            if j > prev && buf[j] <= buf[j - 1] {
                return None;
            }
            v[i][buf[j] as usize] = 1;
        }
        prev = sop;
    }
    for j in prev..OMEGA {
        if buf[j] != 0 {
            return None;
        }
    }
    Some(v)
}

fn unpack_t1_poly(buf: &[u8], p: &mut Poly) {
    let mut j = 0usize;
    let mut i = 0usize;
    while i < POLY_T1_SIZE {
        p[j] = ((buf[i] as u32) | ((buf[i + 1] as u32) << 8)) & 0x3ff;
        p[j + 1] = (((buf[i + 1] >> 2) as u32) | ((buf[i + 2] as u32) << 6)) & 0x3ff;
        p[j + 2] = (((buf[i + 2] >> 4) as u32) | ((buf[i + 3] as u32) << 4)) & 0x3ff;
        p[j + 3] = (((buf[i + 3] >> 6) as u32) | ((buf[i + 4] as u32) << 2)) & 0x3ff;
        i += 5;
        j += 4;
    }
}

fn derive_uniform_ball(seed: &[u8; CTILDE_SIZE]) -> Poly {
    let mut h = Shake256::default();
    h.update(seed);
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; 136];
    xof.read(&mut buf);
    let mut signs = u64::from_le_bytes(buf[..8].try_into().unwrap());
    let mut buf_off = 8usize;
    let mut p = [0u32; N];
    for i in (N - TAU)..N {
        let b = loop {
            if buf_off >= 136 {
                xof.read(&mut buf);
                buf_off = 0;
            }
            let b = buf[buf_off] as u16;
            buf_off += 1;
            if b <= i as u16 {
                break b as usize;
            }
        };
        p[i] = p[b];
        p[b] = if signs & 1 != 0 { Q - 1 } else { 1 };
        signs >>= 1;
    }
    p
}

fn poly_derive_le_gamma1(seed: &[u8; 64], nonce: u16) -> Poly {
    let mut iv = [0u8; 66];
    iv[..64].copy_from_slice(seed);
    iv[64..66].copy_from_slice(&nonce.to_le_bytes());
    let mut h = Shake256::default();
    h.update(&iv);
    let mut xof = h.finalize_xof();
    let mut buf = [0u8; POLY_LE_GAMMA1_SIZE];
    xof.read(&mut buf);
    let mut p = [0u32; N];
    unpack_le_gamma1(&buf, &mut p);
    p
}

struct SecretKey {
    key: [u8; 32],
    tr: [u8; 64],
    a: Mat,
    s1h: VecL,
    s2h: VecK,
    t0h: VecK,
}

fn derive_keypair(seed: &[u8; 32]) -> (Vec<u8>, SecretKey) {
    let mut eseed = [0u8; 128];
    shake256_parts(&[seed, &[K as u8, L as u8]], &mut eseed);
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&eseed[..32]);
    let mut sseed = [0u8; 64];
    sseed.copy_from_slice(&eseed[32..96]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&eseed[96..128]);

    let mut a = [[[0u32; N]; L]; K];
    for i in 0..K {
        for j in 0..L {
            a[i][j] = poly_derive_uniform(&rho, ((i as u16) << 8) + j as u16);
        }
    }
    let mut s1 = [[0u32; N]; L];
    for i in 0..L {
        s1[i] = poly_derive_uniform_leq_eta(&sseed, i as u16);
    }
    let mut s2 = [[0u32; N]; K];
    for i in 0..K {
        s2[i] = poly_derive_uniform_leq_eta(&sseed, (i + L) as u16);
    }
    let mut s1h = s1;
    ntt_all(&mut s1h);
    let mut s2h = s2;
    ntt_all(&mut s2h);

    let mut t = [[0u32; N]; K];
    for i in 0..K {
        let sum = poly_dot_hat(&a[i], &s1h);
        let mut p = [0u32; N];
        for q in 0..N {
            p[q] = reduce_le2q(sum[q]);
        }
        inv_ntt(&mut p);
        for q in 0..N {
            t[i][q] = mod_q(p[q].wrapping_add(s2[i][q]));
        }
    }
    let mut t0 = [[0u32; N]; K];
    let mut t1 = [[0u32; N]; K];
    for i in 0..K {
        for q in 0..N {
            let (p0, p1) = power2_round(t[i][q]);
            t0[i][q] = p0;
            t1[i][q] = p1;
        }
    }
    let mut pk = Vec::with_capacity(32 + K * POLY_T1_SIZE);
    pk.extend_from_slice(&rho);
    for i in 0..K {
        pack_t1(&t1[i], &mut pk);
    }
    let mut tr = [0u8; 64];
    shake256_parts(&[&pk], &mut tr);
    let mut t0h = t0;
    ntt_all(&mut t0h);
    let sk = SecretKey {
        key,
        tr,
        a,
        s1h,
        s2h,
        t0h,
    };
    (pk, sk)
}

fn secret_key_for_seed(seed: &[u8; 32]) -> std::sync::Arc<SecretKey> {
    static CACHE: OnceLock<
        std::sync::Mutex<std::collections::HashMap<[u8; 32], std::sync::Arc<SecretKey>>>,
    > = OnceLock::new();
    let cache =
        CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Some(sk) = cache.lock().unwrap().get(seed) {
        return sk.clone();
    }
    let (_pk, sk) = derive_keypair(seed);
    let sk = std::sync::Arc::new(sk);
    cache.lock().unwrap().insert(*seed, sk.clone());
    sk
}

pub fn sign_message(seed: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    let sk = secret_key_for_seed(seed);
    let mut mu = [0u8; 64];
    shake256_parts(&[&sk.tr, &[0u8, 0u8], msg], &mut mu);
    let rnd = [0u8; 32];
    let mut rhop = [0u8; 64];
    shake256_parts(&[&sk.key, &rnd, &mu], &mut rhop);

    let mut y_nonce = 0u16;
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        if attempt >= 576 {
            panic!("ML-DSA signing failed after too many attempts");
        }
        let mut y = [[0u32; N]; L];
        for i in 0..L {
            y[i] = poly_derive_le_gamma1(&rhop, y_nonce + i as u16);
        }
        y_nonce = y_nonce.wrapping_add(L as u16);

        let mut yh = y;
        ntt_all(&mut yh);
        let mut w = [[0u32; N]; K];
        for i in 0..K {
            let mut p = poly_dot_hat(&sk.a[i], &yh);
            for q in 0..N {
                p[q] = reduce_le2q(p[q]);
            }
            inv_ntt(&mut p);
            w[i] = p;
        }
        normalize_le2q_all(&mut w);
        let (w0, w1) = decompose_vec(&w);

        let mut w1_packed = Vec::with_capacity(K * POLY_W1_SIZE);
        pack_w1(&w1, &mut w1_packed);
        let mut c = [0u8; CTILDE_SIZE];
        shake256_parts(&[&mu, &w1_packed], &mut c);

        let mut ch = derive_uniform_ball(&c);
        ntt(&mut ch);

        let mut w0mcs2 = [[0u32; N]; K];
        for i in 0..K {
            let mut p = mul_hat(&ch, &sk.s2h[i]);
            inv_ntt(&mut p);
            for q in 0..N {
                w0mcs2[i][q] = mod_q(
                    w0[i][q].wrapping_add((2 * Q).wrapping_sub(p[q])),
                );
            }
        }
        if exceeds_all(&w0mcs2, GAMMA2 - BETA) {
            continue;
        }

        let mut z = [[0u32; N]; L];
        for i in 0..L {
            let mut p = mul_hat(&ch, &sk.s1h[i]);
            inv_ntt(&mut p);
            for q in 0..N {
                z[i][q] = mod_q(p[q].wrapping_add(y[i][q]));
            }
        }
        if exceeds_all(&z, GAMMA1 - BETA) {
            continue;
        }

        let mut ct0 = [[0u32; N]; K];
        for i in 0..K {
            let mut p = mul_hat(&ch, &sk.t0h[i]);
            inv_ntt(&mut p);
            for q in 0..N {
                ct0[i][q] = le2q_mod_q(p[q]);
            }
        }
        if exceeds_all(&ct0, GAMMA2) {
            continue;
        }

        let mut w0mcs2pct0 = [[0u32; N]; K];
        for i in 0..K {
            for q in 0..N {
                w0mcs2pct0[i][q] =
                    le2q_mod_q(w0mcs2[i][q].wrapping_add(ct0[i][q]));
            }
        }
        let mut hint = [[0u32; N]; K];
        let mut pop = 0u32;
        for i in 0..K {
            for q in 0..N {
                let h = make_hint(w0mcs2pct0[i][q], w1[i][q]);
                hint[i][q] = h;
                pop += h;
            }
        }
        if pop > OMEGA as u32 {
            continue;
        }

        let mut sig = vec![0u8; SIGNATURE_SIZE];
        sig[..CTILDE_SIZE].copy_from_slice(&c);
        let mut off = CTILDE_SIZE;
        for i in 0..L {
            pack_le_gamma1(&z[i], &mut sig[off..off + POLY_LE_GAMMA1_SIZE]);
            off += POLY_LE_GAMMA1_SIZE;
        }
        let hb = pack_hint(&hint);
        sig[off..off + OMEGA + K].copy_from_slice(&hb);
        return sig;
    }
}

pub fn verify_message(public_key: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if public_key.len() != 32 + K * POLY_T1_SIZE || sig.len() != SIGNATURE_SIZE {
        return false;
    }
    let mut rho = [0u8; 32];
    rho.copy_from_slice(&public_key[..32]);
    let mut t1 = [[0u32; N]; K];
    for i in 0..K {
        let start = 32 + i * POLY_T1_SIZE;
        unpack_t1_poly(&public_key[start..start + POLY_T1_SIZE], &mut t1[i]);
    }
    let mut a = [[[0u32; N]; L]; K];
    for i in 0..K {
        for j in 0..L {
            a[i][j] = poly_derive_uniform(&rho, ((i as u16) << 8) + j as u16);
        }
    }
    let mut tr = [0u8; 64];
    shake256_parts(&[public_key], &mut tr);

    let mut c = [0u8; CTILDE_SIZE];
    c.copy_from_slice(&sig[..CTILDE_SIZE]);
    let mut z = [[0u32; N]; L];
    let mut off = CTILDE_SIZE;
    for i in 0..L {
        unpack_le_gamma1(&sig[off..off + POLY_LE_GAMMA1_SIZE], &mut z[i]);
        off += POLY_LE_GAMMA1_SIZE;
    }
    if exceeds_all(&z, GAMMA1 - BETA) {
        return false;
    }
    let hint = match unpack_hint(&sig[off..off + OMEGA + K]) {
        Some(h) => h,
        None => return false,
    };

    let mut mu = [0u8; 64];
    shake256_parts(&[&tr, &[0u8, 0u8], msg], &mut mu);

    let mut zh = z;
    ntt_all(&mut zh);
    let mut az = [[0u32; N]; K];
    for i in 0..K {
        az[i] = poly_dot_hat(&a[i], &zh);
    }

    let mut t1d = [[0u32; N]; K];
    for i in 0..K {
        for q in 0..N {
            t1d[i][q] = t1[i][q] << D;
        }
        ntt(&mut t1d[i]);
    }
    let mut ch = derive_uniform_ball(&c);
    ntt(&mut ch);
    let mut az2dct1 = [[0u32; N]; K];
    for i in 0..K {
        let p = mul_hat(&t1d[i], &ch);
        for q in 0..N {
            az2dct1[i][q] = reduce_le2q(
                az[i][q].wrapping_add((2 * Q).wrapping_sub(p[q])),
            );
        }
        inv_ntt(&mut az2dct1[i]);
        for q in 0..N {
            az2dct1[i][q] = le2q_mod_q(az2dct1[i][q]);
        }
    }
    let (q0plus, mut w1) = decompose_vec(&az2dct1);
    for i in 0..K {
        for q in 0..N {
            if hint[i][q] != 0 {
                if q0plus[i][q] > Q {
                    w1[i][q] = (w1[i][q] + 1) & 15;
                } else {
                    w1[i][q] = (w1[i][q] + 15) & 15;
                }
            }
        }
    }
    let mut w1_packed = Vec::with_capacity(K * POLY_W1_SIZE);
    pack_w1(&w1, &mut w1_packed);
    let mut cp = [0u8; CTILDE_SIZE];
    shake256_parts(&[&mu, &w1_packed], &mut cp);
    c == cp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = i as u8;
        }
        let pk = public_key_from_seed(&seed);
        let msg = b"hello mldsa65";
        let sig = sign_message(&seed, msg);
        assert_eq!(sig.len(), 3309);
        assert!(verify_message(&pk, msg, &sig));
        assert!(!verify_message(&pk, b"wrong", &sig));
    }

    #[test]
    fn go_signature_vector() {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = i as u8;
        }
        let sig = sign_message(&seed, b"test message");
        let digest = Sha256::digest(&sig);
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(digest),
            "qKV7zVbQZVKO6fOcjVIrh7EU1XfLN1Ip3tC0cVA/pt4="
        );
    }

    #[test]
    fn go_seed_vector() {
        let mut seed = [0u8; 32];
        for i in 0..32 {
            seed[i] = i as u8;
        }
        let pk = public_key_from_seed(&seed);
        use base64::Engine;
        let got = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&pk);
        assert_eq!(pk.len(), 1952);
        assert!(got.starts_with("SGg9kZeOMes93biwRzSC0riKX2JZSf2PWKVh5pa9TCfQWzjbsu3wHmZO_YG"));
    }
}
