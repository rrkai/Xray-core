//! Fixed browser ClientHello profiles.
//!
//! Mirrors the uTLS presets for Chrome, Safari and iOS: cipher suite lists,
//! GREASE values, key shares and extension set/order.

use alloc::vec;
use alloc::vec::Vec;

use crate::crypto::{SecureRandom, SupportedKxGroup};
use crate::enums::{CipherSuite, ProtocolVersion};
use crate::error::Error;
use crate::msgs::codec::Codec;
use crate::msgs::enums::NamedGroup;
use crate::msgs::handshake::{
    ClientExtensions, KeyShareEntry, ServerNamePayload, SupportedProtocolVersions,
};

/// Browser version whose ClientHello layout should be emitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserClientHello {
    Chrome131,
    Chrome133,
    Chrome155,
    Safari16_0,
    Safari26_3,
    Ios11_1,
    Ios12_1,
    Ios13,
    Ios14,
}

impl Default for BrowserClientHello {
    fn default() -> Self {
        Self::Chrome133
    }
}

impl BrowserClientHello {
    fn alps_extension_type(self) -> u16 {
        match self {
            Self::Chrome131 => 17513,
            Self::Chrome133 | Self::Chrome155 => 17613,
            _ => 0,
        }
    }

    pub fn default_alpn(self) -> &'static [&'static [u8]] {
        match self {
            Self::Ios11_1 | Self::Ios12_1 => &[
                b"h2",
                b"h2-16",
                b"h2-15",
                b"h2-14",
                b"spdy/3.1",
                b"spdy/3",
                b"http/1.1",
            ],
            _ => &[b"h2", b"http/1.1"],
        }
    }

    pub fn advertises_cert_compression(self) -> bool {
        matches!(
            self,
            Self::Chrome131
                | Self::Chrome133
                | Self::Chrome155
                | Self::Safari16_0
                | Self::Safari26_3
        )
    }

    pub fn uses_brotli_cert_compression(self) -> bool {
        matches!(self, Self::Chrome131 | Self::Chrome133 | Self::Chrome155)
    }

    pub fn uses_zlib_cert_compression(self) -> bool {
        matches!(self, Self::Safari16_0 | Self::Safari26_3)
    }

    pub fn is_legacy_tls12(self) -> bool {
        matches!(self, Self::Ios11_1 | Self::Ios12_1)
    }
}

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SCT: u16 = 0x0012;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_CERT_COMPRESSION: u16 = 0x001b;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;
const EXT_ECH: u16 = 0xfe0d;
const EXT_TRUST_ANCHORS: u16 = 0xca34;
const EXT_PADDING: u16 = 0x0015;
const EXT_NPN: u16 = 0x3374;

const CHROME155_TRUST_ANCHOR_IDS: &[&[u8]] = &[
    &[0x82, 0xdf, 0x13, 0x02, 0x01],
    &[0x82, 0xdf, 0x13, 0x02, 0x06],
    &[0x82, 0xdf, 0x13, 0x02, 0x0d],
    &[0x82, 0xdf, 0x13, 0x02, 0x0e],
    &[0x82, 0xdf, 0x13, 0x02, 0x0f],
    &[0x82, 0xdf, 0x13, 0x02, 0x12],
    &[0x82, 0xdf, 0x13, 0x02, 0x13],
    &[0x82, 0xdf, 0x13, 0x02, 0x14],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x07],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x08],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x09],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0a],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0b],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0c],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x0d],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x12],
    &[0x83, 0x9a, 0x64, 0x8c, 0x9b, 0x2d, 0x01, 0x13],
    &[0xd6, 0x79, 0x09, 0x01],
    &[0xd6, 0x79, 0x09, 0x04],
    &[0xd6, 0x79, 0x09, 0x05],
    &[0xd6, 0x79, 0x09, 0x06],
    &[0xd6, 0x79, 0x09, 0x07],
    &[0xd6, 0x79, 0x09, 0x08],
    &[0xd6, 0x79, 0x09, 0x0a],
    &[0xd6, 0x79, 0x09, 0x0b],
    &[0xd6, 0x79, 0x09, 0x0c],
    &[0xd6, 0x79, 0x09, 0x0d],
    &[0xd6, 0x79, 0x09, 0x0f],
];

fn trust_anchors_body() -> Vec<u8> {
    let list_len: usize = CHROME155_TRUST_ANCHOR_IDS
        .iter()
        .map(|id| 1 + id.len())
        .sum();
    let mut body = Vec::with_capacity(2 + list_len);
    body.extend_from_slice(&(list_len as u16).to_be_bytes());
    for id in CHROME155_TRUST_ANCHOR_IDS {
        body.push(id.len() as u8);
        body.extend_from_slice(id);
    }
    body
}

fn grease(byte: u8) -> u16 {
    let v = ((byte & 0xf0) | 0x0a) as u16;
    v | (v << 8)
}

fn random_fill(rng: &dyn SecureRandom, buf: &mut [u8]) -> Result<(), Error> {
    rng.fill(buf)
        .map_err(|_| Error::General("chrome client hello: random failed".into()))
}

fn group_rank(group: NamedGroup) -> u8 {
    match group {
        NamedGroup::X25519MLKEM768 => 0,
        NamedGroup::X25519 => 1,
        NamedGroup::secp256r1 => 2,
        NamedGroup::secp384r1 => 3,
        _ => 4,
    }
}

fn chrome_ciphers(grease_cipher: u16) -> Vec<CipherSuite> {
    let mut out = Vec::with_capacity(16);
    out.push(CipherSuite::from(grease_cipher));
    for v in [
        0x1301u16, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ] {
        out.push(CipherSuite::from(v));
    }
    out
}

fn supported_versions_body(versions: SupportedProtocolVersions, grease_version: u16) -> Vec<u8> {
    let mut vals = vec![grease_version];
    if versions.tls13 {
        vals.push(u16::from(ProtocolVersion::TLSv1_3));
    }
    if versions.tls12 {
        vals.push(u16::from(ProtocolVersion::TLSv1_2));
    }
    let mut body = Vec::with_capacity(1 + vals.len() * 2);
    body.push((vals.len() * 2) as u8);
    for v in vals {
        body.extend_from_slice(&v.to_be_bytes());
    }
    body
}

fn ech_grease_body(rng: &dyn SecureRandom) -> Result<Vec<u8>, Error> {
    let mut rand = [0u8; 64];
    random_fill(rng, &mut rand)?;
    let config_id = rand[0];
    let payload_len = [144usize, 176, 208, 240][rand[1] as usize % 4];
    let mut enc = [0u8; 32];
    random_fill(rng, &mut enc)?;
    let mut payload = vec![0u8; payload_len];
    random_fill(rng, &mut payload)?;
    let mut body = Vec::with_capacity(42 + payload.len());
    body.push(0x00); // OuterClientHello
    body.extend_from_slice(&0x0001u16.to_be_bytes()); // HKDF-SHA256
    body.extend_from_slice(&0x0001u16.to_be_bytes()); // AES-128-GCM
    body.push(config_id);
    body.extend_from_slice(&(enc.len() as u16).to_be_bytes());
    body.extend_from_slice(&enc);
    body.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    body.extend_from_slice(&payload);
    Ok(body)
}

/// Replace `exts` with the fixed Chrome extension set/order and return the
/// Chrome cipher-suite list. Intended for the initial ClientHello only.
pub(crate) fn apply_chrome_profile(
    profile: BrowserClientHello,
    exts: &mut ClientExtensions<'static>,
    key_shares: Option<&crate::client::tls13::KeyShares>,
    provider_groups: &[&'static dyn SupportedKxGroup],
    versions: SupportedProtocolVersions,
    rng: &dyn SecureRandom,
) -> Result<Vec<CipherSuite>, Error> {
    let mut seed = [0u8; 6];
    random_fill(rng, &mut seed)?;
    let grease_cipher = grease(seed[0]);
    let grease_group = grease(seed[1]);
    let grease_version = grease(seed[2]);
    let grease_ext1 = grease(seed[3]);
    let mut grease_ext2 = grease(seed[4]);
    let grease_sigalg = grease(seed[5]);
    if grease_ext1 == grease_ext2 {
        grease_ext2 ^= 0x1010;
    }

    let mut middle: Vec<(u16, Vec<u8>)> = Vec::with_capacity(16);

    if let Some(sni) = exts.server_name.as_ref() {
        if matches!(sni, ServerNamePayload::SingleDnsName(_)) {
            let mut body = Vec::new();
            sni.encode(&mut body);
            middle.push((EXT_SERVER_NAME, body));
        }
    }

    middle.push((EXT_EXTENDED_MASTER_SECRET, vec![]));
    middle.push((EXT_RENEGOTIATION_INFO, vec![0]));

    let mut curves = Vec::with_capacity(12);
    curves.extend_from_slice(&10u16.to_be_bytes());
    for g in [
        grease_group,
        u16::from(NamedGroup::X25519MLKEM768),
        u16::from(NamedGroup::X25519),
        u16::from(NamedGroup::secp256r1),
        u16::from(NamedGroup::secp384r1),
    ] {
        curves.extend_from_slice(&g.to_be_bytes());
    }
    middle.push((EXT_SUPPORTED_GROUPS, curves));
    middle.push((EXT_EC_POINT_FORMATS, vec![1, 0]));
    middle.push((EXT_SESSION_TICKET, vec![]));

    if let Some(protocols) = exts.protocols.as_ref() {
        if !protocols.is_empty() {
            let mut body = Vec::new();
            protocols.encode(&mut body);
            middle.push((EXT_ALPN, body));
        }
    }

    middle.push((EXT_STATUS_REQUEST, vec![1, 0, 0, 0, 0]));

    let schemes: Vec<u16> = if profile == BrowserClientHello::Chrome155 {
        vec![
            grease_sigalg, 0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503,
            0x0805, 0x0501, 0x0806, 0x0601,
        ]
    } else {
        vec![0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
    };
    let mut sigalgs = Vec::with_capacity(2 + schemes.len() * 2);
    sigalgs.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
    for scheme in schemes {
        sigalgs.extend_from_slice(&scheme.to_be_bytes());
    }
    middle.push((EXT_SIGNATURE_ALGORITHMS, sigalgs));
    middle.push((EXT_SCT, vec![]));

    if key_shares.is_some() {
        middle.push((EXT_KEY_SHARE, Vec::new()));
        if versions.tls13 {
            middle.push((EXT_PSK_MODES, vec![1, 1]));
        }
    }

    middle.push((
        EXT_SUPPORTED_VERSIONS,
        supported_versions_body(versions, grease_version),
    ));
    middle.push((EXT_CERT_COMPRESSION, vec![2, 0, 2]));

    let alpn_is_h1_only = exts
        .protocols
        .as_ref()
        .is_some_and(|protocols| {
            protocols.len() == 1 && {
                let protocol: &[u8] = &protocols[0];
                protocol == b"http/1.1"
            }
        });
    if !alpn_is_h1_only {
        let mut alps = Vec::with_capacity(5);
        alps.extend_from_slice(&3u16.to_be_bytes());
        alps.push(2);
        alps.extend_from_slice(b"h2");
        middle.push((profile.alps_extension_type(), alps));
    }

    if profile == BrowserClientHello::Chrome155 {
        middle.push((EXT_TRUST_ANCHORS, trust_anchors_body()));
    }

    middle.push((EXT_ECH, ech_grease_body(rng)?));

    // Shuffle all middle extensions, keeping the two GREASE extensions at the
    // first and last positions (matching uTLS ShuffleChromeTLSExtensions).
    let mut shuffle_bytes = [0u8; 32];
    random_fill(rng, &mut shuffle_bytes)?;
    for i in (1..middle.len()).rev() {
        let j = shuffle_bytes[i % shuffle_bytes.len()] as usize % (i + 1);
        middle.swap(i, j);
    }

    let mut fixed_order = Vec::with_capacity(middle.len() + 2);
    let mut raw_extensions = Vec::with_capacity(middle.len() + 2);
    fixed_order.push(grease_ext1);
    raw_extensions.push((grease_ext1, Vec::new()));
    for (typ, body) in middle {
        fixed_order.push(typ);
        // KeyShare is encoded from the typed field so the real key exchanges
        // remain linked with the connection state.
        if typ != EXT_KEY_SHARE {
            raw_extensions.push((typ, body));
        }
    }
    fixed_order.push(grease_ext2);
    raw_extensions.push((grease_ext2, vec![0]));

    if let Some(ks) = key_shares {
        let mut entries = ks.entries(provider_groups);
        entries.sort_by_key(|e| group_rank(e.group));
        entries.insert(
            0,
            KeyShareEntry::new(NamedGroup::Unknown(grease_group), vec![0u8]),
        );
        exts.key_shares = Some(entries);
    }

    let sni = exts.server_name.take();
    let protocols = exts.protocols.take();
    let key_shares_entries = exts.key_shares.take();
    *exts = ClientExtensions::default();
    let _ = sni;
    let _ = protocols;
    exts.key_shares = key_shares_entries;
    exts.fixed_order = fixed_order;
    exts.raw_extensions = raw_extensions;

    Ok(chrome_ciphers(grease_cipher))
}


pub(crate) fn apply_browser_profile(
    profile: BrowserClientHello,
    exts: &mut ClientExtensions<'static>,
    key_shares: Option<&crate::client::tls13::KeyShares>,
    provider_groups: &[&'static dyn SupportedKxGroup],
    versions: SupportedProtocolVersions,
    rng: &dyn SecureRandom,
    session_id_len: usize,
) -> Result<Vec<CipherSuite>, Error> {
    match profile {
        BrowserClientHello::Chrome131
        | BrowserClientHello::Chrome133
        | BrowserClientHello::Chrome155 => apply_chrome_profile(
            profile,
            exts,
            key_shares,
            provider_groups,
            versions,
            rng,
        ),
        _ => apply_safari_family_profile(
            profile,
            exts,
            key_shares,
            provider_groups,
            versions,
            rng,
            session_id_len,
        ),
    }
}

struct ExtensionOrderBuilder {
    order: Vec<u16>,
    raw: Vec<(u16, Vec<u8>)>,
    encoded_len: usize,
}

impl ExtensionOrderBuilder {
    fn new() -> Self {
        Self {
            order: Vec::new(),
            raw: Vec::new(),
            encoded_len: 0,
        }
    }

    fn raw(&mut self, typ: u16, body: Vec<u8>) {
        self.order.push(typ);
        self.encoded_len += 4 + body.len();
        self.raw.push((typ, body));
    }

    fn typed(&mut self, typ: u16, body_len: usize) {
        self.order.push(typ);
        self.encoded_len += 4 + body_len;
    }
}

fn alpn_body(protocols: Option<&Vec<crate::msgs::handshake::ProtocolName>>, fallback: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    if let Some(protocols) = protocols.filter(|p| !p.is_empty()) {
        protocols.encode(&mut body);
    } else {
        let total: usize = fallback.iter().map(|p| 1 + p.len()).sum();
        body.extend_from_slice(&(total as u16).to_be_bytes());
        for p in fallback {
            body.push(p.len() as u8);
            body.extend_from_slice(p);
        }
    }
    body
}

fn signature_algorithms_body(include_ecdsa_sha1: bool, duplicate_pss384: bool) -> Vec<u8> {
    let mut schemes = vec![
        0x0403u16, // ecdsa_secp256r1_sha256
        0x0804,    // rsa_pss_rsae_sha256
        0x0401,    // rsa_pkcs1_sha256
        0x0503,    // ecdsa_secp384r1_sha384
    ];
    if include_ecdsa_sha1 {
        schemes.push(0x0203); // ecdsa_sha1
    }
    schemes.push(0x0805); // rsa_pss_rsae_sha384
    if duplicate_pss384 {
        schemes.push(0x0805);
    }
    schemes.extend_from_slice(&[
        0x0501, // rsa_pkcs1_sha384
        0x0806, // rsa_pss_rsae_sha512
        0x0601, // rsa_pkcs1_sha512
        0x0201, // rsa_pkcs1_sha1
    ]);
    let mut body = Vec::with_capacity(2 + schemes.len() * 2);
    body.extend_from_slice(&((schemes.len() * 2) as u16).to_be_bytes());
    for scheme in schemes {
        body.extend_from_slice(&scheme.to_be_bytes());
    }
    body
}

fn supported_groups_body(groups: &[u16]) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + groups.len() * 2);
    body.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for group in groups {
        body.extend_from_slice(&group.to_be_bytes());
    }
    body
}

fn versions_body(versions: &[u16]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + versions.len() * 2);
    body.push((versions.len() * 2) as u8);
    for version in versions {
        body.extend_from_slice(&version.to_be_bytes());
    }
    body
}

fn key_share_body_len(entries: &[KeyShareEntry]) -> usize {
    let mut total = 2usize;
    for entry in entries {
        let mut tmp = Vec::new();
        entry.encode(&mut tmp);
        total += tmp.len();
    }
    total
}

fn boring_padding_style(unpadded_len: usize) -> (usize, bool) {
    if unpadded_len > 0xff && unpadded_len < 0x200 {
        let mut padding_len = 0x200 - unpadded_len;
        if padding_len >= 4 + 1 {
            padding_len -= 4;
        } else {
            padding_len = 1;
        }
        (padding_len, true)
    } else {
        (0, false)
    }
}

fn safari_family_ciphers(profile: BrowserClientHello, grease_cipher: u16) -> Vec<CipherSuite> {
    let mut values: Vec<u16> = Vec::with_capacity(30);
    let modern_safari = [
        0x1301u16, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc00a,
        0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
    ];
    match profile {
        BrowserClientHello::Safari26_3 => {
            values.push(grease_cipher);
            values.push(0x1302);
            values.push(0x1303);
            values.push(0x1301);
            values.extend_from_slice(&modern_safari[3..]);
        }
        BrowserClientHello::Safari16_0 => {
            values.push(grease_cipher);
            values.extend_from_slice(&modern_safari);
        }
        BrowserClientHello::Ios14 => {
            values.push(grease_cipher);
            values.extend_from_slice(&[
                0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8, 0xc024,
                0xc023, 0xc00a, 0xc009, 0xc028, 0xc027, 0xc014, 0xc013, 0x009d, 0x009c, 0x003d,
                0x003c, 0x0035, 0x002f, 0xc008, 0xc012, 0x000a,
            ]);
        }
        BrowserClientHello::Ios13 | BrowserClientHello::Ios12_1 => {
            if profile == BrowserClientHello::Ios13 {
                values.extend_from_slice(&[0x1301, 0x1302, 0x1303]);
            }
            values.extend_from_slice(&[
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9, 0xc030, 0xc02f, 0xc028,
                0xc027, 0xc014, 0xc013, 0xcca8, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
                0xc008, 0xc012, 0x000a,
            ]);
        }
        BrowserClientHello::Ios11_1 => {
            values.extend_from_slice(&[
                0xc02c, 0xc02b, 0xc024, 0xc023, 0xc00a, 0xc009, 0xcca9, 0xc030, 0xc02f, 0xc028,
                0xc027, 0xc014, 0xc013, 0xcca8, 0x009d, 0x009c, 0x003d, 0x003c, 0x0035, 0x002f,
            ]);
        }
        _ => {}
    }
    values.into_iter().map(CipherSuite::from).collect()
}

fn apply_safari_family_profile(
    profile: BrowserClientHello,
    exts: &mut ClientExtensions<'static>,
    key_shares: Option<&crate::client::tls13::KeyShares>,
    provider_groups: &[&'static dyn SupportedKxGroup],
    versions: SupportedProtocolVersions,
    rng: &dyn SecureRandom,
    session_id_len: usize,
) -> Result<Vec<CipherSuite>, Error> {
    let has_grease = matches!(
        profile,
        BrowserClientHello::Safari16_0 | BrowserClientHello::Safari26_3 | BrowserClientHello::Ios14
    );
    let mut seed = [0u8; 6];
    if has_grease {
        random_fill(rng, &mut seed)?;
    }
    let grease_cipher = grease(seed[0]);
    let grease_group = grease(seed[1]);
    let grease_version = grease(seed[2]);
    let grease_ext1 = grease(seed[3]);
    let mut grease_ext2 = grease(seed[4]);
    if grease_ext1 == grease_ext2 {
        grease_ext2 ^= 0x1010;
    }

    let ciphers = safari_family_ciphers(profile, grease_cipher);
    let sni = exts.server_name.take();
    let protocols = exts.protocols.take();

    let mut builder = ExtensionOrderBuilder::new();

    let sni_body = sni.as_ref().map(|s| {
        let mut b = Vec::new();
        s.encode(&mut b);
        b
    });
    let alpn = alpn_body(protocols.as_ref(), profile.default_alpn());

    enum ShareMode {
        None,
        GreaseThen(Vec<KeyShareEntry>),
        Plain(Vec<KeyShareEntry>),
    }
    let share_mode = match profile {
        BrowserClientHello::Ios11_1 | BrowserClientHello::Ios12_1 => ShareMode::None,
        BrowserClientHello::Safari26_3 => {
            let mut entries = key_shares
                .map(|ks| ks.entries(provider_groups))
                .unwrap_or_default();
            entries.retain(|e| {
                matches!(e.group, NamedGroup::X25519MLKEM768 | NamedGroup::X25519)
            });
            entries.insert(
                0,
                KeyShareEntry::new(
                    NamedGroup::Unknown(grease_group),
                    vec![0u8],
                ),
            );
            ShareMode::GreaseThen(entries)
        }
        _ => {
            let mut entries = key_shares
                .map(|ks| ks.entries(provider_groups))
                .unwrap_or_default();
            entries.retain(|e| {
                matches!(e.group, crate::msgs::enums::NamedGroup::X25519)
            });
            if matches!(
                profile,
                BrowserClientHello::Safari16_0 | BrowserClientHello::Ios14
            ) {
                entries.insert(
                    0,
                    KeyShareEntry::new(
                        NamedGroup::Unknown(grease_group),
                        vec![0u8],
                    ),
                );
                ShareMode::GreaseThen(entries)
            } else {
                ShareMode::Plain(entries)
            }
        }
    };
    let entries = match share_mode {
        ShareMode::None => Vec::new(),
        ShareMode::GreaseThen(e) | ShareMode::Plain(e) => e,
    };
    let include_key_share = !matches!(profile, BrowserClientHello::Ios11_1 | BrowserClientHello::Ios12_1)
        && key_shares.is_some()
        && !entries.is_empty();
    let key_share_len = key_share_body_len(&entries);

    let base_curves = [0x001du16, 0x0017, 0x0018, 0x0019];
    let curves = match profile {
        BrowserClientHello::Safari26_3 => {
            supported_groups_body(&[
                grease_group,
                0x11ec,
                0x001d,
                0x0017,
                0x0018,
                0x0019,
            ])
        }
        BrowserClientHello::Safari16_0 | BrowserClientHello::Ios14 => {
            supported_groups_body(&[grease_group, 0x001d, 0x0017, 0x0018, 0x0019])
        }
        _ => supported_groups_body(&base_curves),
    };
    let (include_ecdsa_sha1, duplicate_pss384) = match profile {
        BrowserClientHello::Safari26_3 => (false, true),
        BrowserClientHello::Ios11_1 => (false, false),
        _ => (true, true),
    };
    let sigalgs = signature_algorithms_body(include_ecdsa_sha1, duplicate_pss384);
    let safari_versions = if versions.tls13 {
        match profile {
            BrowserClientHello::Safari26_3 => {
                vec![grease_version, 0x0304, 0x0303]
            }
            BrowserClientHello::Safari16_0 | BrowserClientHello::Ios14 => {
                vec![grease_version, 0x0304, 0x0303, 0x0302, 0x0301]
            }
            _ => vec![0x0304, 0x0303, 0x0302, 0x0301],
        }
    } else {
        match profile {
            BrowserClientHello::Safari26_3
            | BrowserClientHello::Safari16_0
            | BrowserClientHello::Ios14 => vec![grease_version, 0x0303],
            _ => vec![0x0303],
        }
    };

    let push_sni_ems_reneg = |b: &mut ExtensionOrderBuilder| {
        if let Some(sni) = &sni_body {
            b.raw(EXT_SERVER_NAME, sni.clone());
        }
        b.raw(EXT_EXTENDED_MASTER_SECRET, Vec::new());
        b.raw(EXT_RENEGOTIATION_INFO, vec![0]);
    };

    match profile {
        BrowserClientHello::Safari26_3 | BrowserClientHello::Safari16_0 => {
            builder.raw(grease_ext1, Vec::new());
            push_sni_ems_reneg(&mut builder);
            builder.raw(EXT_SUPPORTED_GROUPS, curves);
            builder.raw(EXT_EC_POINT_FORMATS, vec![1, 0]);
            if !alpn.is_empty() {
                builder.raw(EXT_ALPN, alpn);
            }
            builder.raw(EXT_STATUS_REQUEST, vec![1, 0, 0, 0, 0]);
            builder.raw(EXT_SIGNATURE_ALGORITHMS, sigalgs);
            builder.raw(EXT_SCT, Vec::new());
            if include_key_share {
                builder.typed(EXT_KEY_SHARE, key_share_len);
                builder.raw(EXT_PSK_MODES, vec![1, 1]);
            }
            builder.raw(EXT_SUPPORTED_VERSIONS, versions_body(&safari_versions));
            builder.raw(EXT_CERT_COMPRESSION, vec![2, 0, 1]);
            builder.raw(grease_ext2, vec![0]);
        }
        BrowserClientHello::Ios14 => {
            builder.raw(grease_ext1, Vec::new());
            push_sni_ems_reneg(&mut builder);
            builder.raw(EXT_SUPPORTED_GROUPS, curves);
            builder.raw(EXT_EC_POINT_FORMATS, vec![1, 0]);
            if !alpn.is_empty() {
                builder.raw(EXT_ALPN, alpn);
            }
            builder.raw(EXT_STATUS_REQUEST, vec![1, 0, 0, 0, 0]);
            builder.raw(EXT_SIGNATURE_ALGORITHMS, sigalgs);
            builder.raw(EXT_SCT, Vec::new());
            if include_key_share {
                builder.typed(EXT_KEY_SHARE, key_share_len);
                builder.raw(EXT_PSK_MODES, vec![1, 1]);
            }
            builder.raw(EXT_SUPPORTED_VERSIONS, versions_body(&safari_versions));
            builder.raw(grease_ext2, vec![0]);
        }
        BrowserClientHello::Ios13 => {
            builder.raw(EXT_RENEGOTIATION_INFO, vec![0]);
            if let Some(sni) = &sni_body {
                builder.raw(EXT_SERVER_NAME, sni.clone());
            }
            builder.raw(EXT_EXTENDED_MASTER_SECRET, Vec::new());
            builder.raw(EXT_SIGNATURE_ALGORITHMS, sigalgs);
            builder.raw(EXT_STATUS_REQUEST, vec![1, 0, 0, 0, 0]);
            builder.raw(EXT_SCT, Vec::new());
            if !alpn.is_empty() {
                builder.raw(EXT_ALPN, alpn);
            }
            builder.raw(EXT_EC_POINT_FORMATS, vec![1, 0]);
            if include_key_share {
                builder.typed(EXT_KEY_SHARE, key_share_len);
                builder.raw(EXT_PSK_MODES, vec![1, 1]);
            }
            builder.raw(EXT_SUPPORTED_VERSIONS, versions_body(&safari_versions));
            builder.raw(EXT_SUPPORTED_GROUPS, curves);
        }
        BrowserClientHello::Ios12_1 | BrowserClientHello::Ios11_1 => {
            builder.raw(EXT_RENEGOTIATION_INFO, vec![0]);
            if let Some(sni) = &sni_body {
                builder.raw(EXT_SERVER_NAME, sni.clone());
            }
            builder.raw(EXT_EXTENDED_MASTER_SECRET, Vec::new());
            builder.raw(EXT_SIGNATURE_ALGORITHMS, sigalgs);
            builder.raw(EXT_STATUS_REQUEST, vec![1, 0, 0, 0, 0]);
            builder.raw(EXT_NPN, Vec::new());
            builder.raw(EXT_SCT, Vec::new());
            if !alpn.is_empty() {
                builder.raw(EXT_ALPN, alpn);
            }
            builder.raw(EXT_EC_POINT_FORMATS, vec![1, 0]);
            builder.raw(EXT_SUPPORTED_GROUPS, curves);
        }
        _ => {}
    }

    if matches!(
        profile,
        BrowserClientHello::Safari16_0 | BrowserClientHello::Ios14 | BrowserClientHello::Ios13
    ) {
        let header_len =
            2 + 32 + 1 + session_id_len + 2 + 2 * ciphers.len() + 1 + 1;
        let unpadded_len = header_len + 4 + builder.encoded_len + 2;
        let (pad_len, will_pad) = boring_padding_style(unpadded_len);
        if will_pad {
            builder.raw(EXT_PADDING, vec![0u8; pad_len]);
        }
    }

    *exts = ClientExtensions::default();
    exts.key_shares = if include_key_share {
        Some(entries)
    } else {
        None
    };
    exts.fixed_order = builder.order;
    exts.raw_extensions = builder.raw;
    Ok(ciphers)
}
