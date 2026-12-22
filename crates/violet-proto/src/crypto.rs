//! End-to-end cryptography, pairing invitations, HELLO handshake, and
//! ChaCha20-Poly1305 record framing matching `apps/open/agent/src/secure.rs`
//! and `companion/mac/VioletAgent/Secure.swift`.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

type HmacSha256 = Hmac<Sha256>;

pub const WIRE_HELLO: u8 = 0x01;
pub const WIRE_RECORD: u8 = 0x02;
pub const ROLE_PHONE: u8 = b'p';
pub const ROLE_HOST: u8 = b'm'; // VioletOS protocol uses 'm' ("Mac") for the companion host role.
pub const MODE_SESSION: u8 = 0;
pub const MODE_PAIRING: u8 = 1;

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &v)| acc | ((v as u32) << (16 - 8 * i)));
        for i in 0..chunk.len() + 1 {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        acc = (acc << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            b'+' => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// A pairing QR URI: `violet-agent:1?r=RELAY&k=KEY&s=SECRET&n=NAME[&o=m]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invitation {
    pub relay: String,
    pub key: [u8; 32],
    pub secret: [u8; 32],
    pub name: String,
    /// `true` when displayed by the companion host (`o=m`) for the phone's camera to scan.
    pub from_host: bool,
}

impl Invitation {
    /// Build a pairing code displayed by this companion for the phone to scan.
    pub fn host_code(relay: &str, host_pub: &[u8; 32], secret: &[u8; 32], name: &str) -> String {
        format!(
            "violet-agent:1?r={}&k={}&s={}&n={}&o=m",
            percent_encode(relay),
            b64url_encode(host_pub),
            b64url_encode(secret),
            percent_encode(name),
        )
    }

    pub fn parse(text: &str) -> Option<Self> {
        let query = text.trim().strip_prefix("violet-agent:1?")?;
        let item = |k: &str| {
            query
                .split('&')
                .find_map(|p| p.strip_prefix(k).and_then(|v| v.strip_prefix('=')))
                .map(percent_decode)
        };
        let key: [u8; 32] = b64url_decode(&item("k")?)?.try_into().ok()?;
        let secret: [u8; 32] = b64url_decode(&item("s")?)?.try_into().ok()?;
        let relay = item("r")?;
        if !relay.contains("://") {
            return None;
        }
        let from_host = item("o").as_deref() == Some("m");
        let name = item("n").unwrap_or_else(|| if from_host { "Companion".into() } else { "Phone".into() });
        Some(Self {
            relay,
            key,
            secret,
            name,
            from_host,
        })
    }
}

/// The 16-byte room identifier derived from a one-time pairing secret.
pub fn pairing_room(secret: &[u8; 32]) -> [u8; 16] {
    sha256(&[b"violet-agent pair", secret])[..16]
        .try_into()
        .expect("16 bytes")
}

/// The 16-byte persistent room identifier shared by a paired phone and companion host.
pub fn session_room(phone_pub: &[u8; 32], host_pub: &[u8; 32]) -> [u8; 16] {
    sha256(&[b"violet-agent room", phone_pub, host_pub])[..16]
        .try_into()
        .expect("16 bytes")
}

/// Long-term Ed25519 identity for this companion host.
#[derive(Clone)]
pub struct Identity {
    signing: SigningKey,
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_seed(random_bytes::<32>())
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub fn public(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

fn hello_signed_bytes(
    role: u8,
    mode: u8,
    room: &[u8; 16],
    ed: &[u8; 32],
    x: &[u8; 32],
    answer: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(21 + 2 + 16 + 32 + 32 + 32);
    buf.extend_from_slice(b"violet-agent hello v1");
    buf.push(role);
    buf.push(mode);
    buf.extend_from_slice(room);
    buf.extend_from_slice(ed);
    buf.extend_from_slice(x);
    buf.extend_from_slice(answer);
    buf
}

fn pair_proof(secret: &[u8; 32], ed: &[u8; 32], x: &[u8; 32]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(b"violet-agent pair");
    mac.update(ed);
    mac.update(x);
    mac.finalize().into_bytes().into()
}

/// A parsed and signature-verified HELLO frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub role: u8,
    pub mode: u8,
    pub ed: [u8; 32],
    pub x: [u8; 32],
    /// Phone's ephemeral X25519 key that a host HELLO answers (all zeros in a phone HELLO).
    pub answer: [u8; 32],
    pub proof: Option<[u8; 32]>,
}

pub fn parse_hello(bytes: &[u8], room: &[u8; 16]) -> Option<Hello> {
    if bytes.len() < 163 || bytes[0] != WIRE_HELLO {
        return None;
    }
    let role = bytes[1];
    let mode = bytes[2];
    let ed: [u8; 32] = bytes[3..35].try_into().ok()?;
    let x: [u8; 32] = bytes[35..67].try_into().ok()?;
    let sig_bytes: [u8; 64] = bytes[67..131].try_into().ok()?;
    let answer: [u8; 32] = bytes[131..163].try_into().ok()?;

    let vk = VerifyingKey::from_bytes(&ed).ok()?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = hello_signed_bytes(role, mode, room, &ed, &x, &answer);
    vk.verify(&msg, &sig).ok()?;

    let proof = if bytes.len() >= 195 {
        Some(bytes[163..195].try_into().ok()?)
    } else {
        None
    };

    Some(Hello {
        role,
        mode,
        ed,
        x,
        answer,
        proof,
    })
}

/// Our ephemeral half of a HELLO handshake.
pub struct Offer {
    secret: EphemeralSecret,
    pub x: [u8; 32],
    pub message: Vec<u8>,
}

pub fn offer(
    me: &Identity,
    role: u8,
    mode: u8,
    room: &[u8; 16],
    pairing_secret: Option<&[u8; 32]>,
) -> Offer {
    answer(me, role, mode, room, pairing_secret, &[0u8; 32])
}

/// Build a HELLO answering a peer's offer (`to` = peer's ephemeral X25519 public key).
pub fn answer(
    me: &Identity,
    role: u8,
    mode: u8,
    room: &[u8; 16],
    pairing_secret: Option<&[u8; 32]>,
    to: &[u8; 32],
) -> Offer {
    let secret = EphemeralSecret::random_from_rng(OsRng);
    let x = X25519PublicKey::from(&secret).to_bytes();
    let ed = me.public();
    let sig = me.sign(&hello_signed_bytes(role, mode, room, &ed, &x, to));

    let mut message = Vec::with_capacity(if pairing_secret.is_some() { 195 } else { 163 });
    message.push(WIRE_HELLO);
    message.push(role);
    message.push(mode);
    message.extend_from_slice(&ed);
    message.extend_from_slice(&x);
    message.extend_from_slice(&sig);
    message.extend_from_slice(to);
    if let Some(s) = pairing_secret {
        message.extend_from_slice(&pair_proof(s, &ed, &x));
    }

    Offer { secret, x, message }
}

/// Verify the peer's HMAC pairing proof against the one-time QR secret.
pub fn proof_ok(secret: &[u8; 32], hello: &Hello) -> bool {
    let Some(proof) = hello.proof else {
        return false;
    };
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(b"violet-agent pair");
    mac.update(&hello.ed);
    mac.update(&hello.x);
    mac.verify_slice(&proof).is_ok()
}

/// Replay-window check accepting counters higher than `received` or any unseen
/// counter within the 64 below `received` (handles relay/direct path crossovers).
pub fn replay_ok(received: u64, seen: u64, counter: u64) -> bool {
    if counter > received {
        return true;
    }
    let back = received - counter;
    counter > 0 && back > 0 && back < 64 && (seen & (1u64 << (back - 1))) == 0
}

fn replay_mark(received: &mut u64, seen: &mut u64, counter: u64) {
    if counter > *received {
        let shift = counter - *received;
        *seen = if shift >= 64 {
            0
        } else {
            (*seen << shift) | if *received > 0 { 1u64 << (shift - 1) } else { 0 }
        };
        *received = counter;
    } else {
        *seen |= 1u64 << (*received - counter - 1);
    }
}

/// Established ChaCha20-Poly1305 session with per-direction keys and replay protection.
pub struct Session {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    sent: u64,
    received: u64,
    seen: u64,
}

/// Complete a HELLO handshake into an encrypted [`Session`].
pub fn complete(
    ours: Offer,
    theirs: &Hello,
    role: u8,
    room: &[u8; 16],
    phone_ed: &[u8; 32],
    host_ed: &[u8; 32],
) -> Option<Session> {
    let (px, mx) = if role == ROLE_PHONE {
        (ours.x, theirs.x)
    } else {
        (theirs.x, ours.x)
    };
    let peer = X25519PublicKey::from(theirs.x);
    let shared = ours.secret.diffie_hellman(&peer);

    let mut info = Vec::with_capacity(15 + 32 * 4);
    info.extend_from_slice(b"violet-agent v1");
    info.extend_from_slice(phone_ed);
    info.extend_from_slice(host_ed);
    info.extend_from_slice(&px);
    info.extend_from_slice(&mx);

    let hk = Hkdf::<Sha256>::new(Some(room), shared.as_bytes());
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm).ok()?;

    let to_host = ChaCha20Poly1305::new(Key::from_slice(&okm[..32]));
    let to_phone = ChaCha20Poly1305::new(Key::from_slice(&okm[32..]));
    let (send, recv) = if role == ROLE_PHONE {
        (to_host, to_phone)
    } else {
        (to_phone, to_host)
    };

    Some(Session {
        send,
        recv,
        sent: 0,
        received: 0,
        seen: 0,
    })
}

fn make_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

impl Session {
    pub fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        self.sent += 1;
        let nonce_bytes = make_nonce(self.sent);
        let ciphertext = self
            .send
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
            .expect("ChaCha20-Poly1305 encryption should not fail");
        let mut out = Vec::with_capacity(1 + 8 + ciphertext.len());
        out.push(WIRE_RECORD);
        out.extend_from_slice(&self.sent.to_be_bytes());
        out.extend_from_slice(&ciphertext);
        out
    }

    pub fn open(&mut self, record: &[u8]) -> Option<Vec<u8>> {
        if record.len() < 25 || record[0] != WIRE_RECORD {
            return None;
        }
        let counter = u64::from_be_bytes(record[1..9].try_into().ok()?);
        if !replay_ok(self.received, self.seen, counter) {
            return None;
        }
        let nonce_bytes = make_nonce(counter);
        let plain = self
            .recv
            .decrypt(Nonce::from_slice(&nonce_bytes), &record[9..])
            .ok()?;
        replay_mark(&mut self.received, &mut self.seen, counter);
        Some(plain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_then_records() {
        let phone = Identity::from_seed([1; 32]);
        let host = Identity::from_seed([2; 32]);
        let secret = [7u8; 32];
        let room = pairing_room(&secret);

        let p = offer(&phone, ROLE_PHONE, MODE_PAIRING, &room, None);
        let hp = parse_hello(&p.message, &room).unwrap();
        let m = answer(&host, ROLE_HOST, MODE_PAIRING, &room, Some(&secret), &hp.x);
        let hm = parse_hello(&m.message, &room).unwrap();

        assert_eq!(hm.answer, p.x);
        assert!(proof_ok(&secret, &hm));
        assert!(!proof_ok(&[8; 32], &hm));
        assert!(!proof_ok(&secret, &hp));

        let (pk, mk) = (phone.public(), host.public());
        let mut a = complete(p, &hm, ROLE_PHONE, &room, &pk, &mk).unwrap();
        let mut b = complete(m, &hp, ROLE_HOST, &room, &pk, &mk).unwrap();

        let r = a.seal(b"hello windows");
        assert_eq!(b.open(&r).unwrap(), b"hello windows");
        assert!(b.open(&r).is_none(), "replayed record must be dropped");

        let r2 = b.seal(b"hi violet phone");
        assert_eq!(a.open(&r2).unwrap(), b"hi violet phone");

        let mut tampered = a.seal(b"x");
        *tampered.last_mut().unwrap() ^= 1;
        assert!(b.open(&tampered).is_none());
    }

    #[test]
    fn hello_is_bound_to_room() {
        let phone = Identity::from_seed([1; 32]);
        let room = [3u8; 16];
        let p = offer(&phone, ROLE_PHONE, MODE_SESSION, &room, None);
        assert!(parse_hello(&p.message, &room).is_some());
        assert!(parse_hello(&p.message, &[4u8; 16]).is_none());
    }

    #[test]
    fn out_of_order_window_accepts_once() {
        let phone = Identity::from_seed([1; 32]);
        let host = Identity::from_seed([2; 32]);
        let room = [5u8; 16];
        let p = offer(&phone, ROLE_PHONE, MODE_SESSION, &room, None);
        let hp = parse_hello(&p.message, &room).unwrap();
        let m = answer(&host, ROLE_HOST, MODE_SESSION, &room, None, &hp.x);
        let hm = parse_hello(&m.message, &room).unwrap();
        let (pk, mk) = (phone.public(), host.public());
        let mut a = complete(p, &hm, ROLE_PHONE, &room, &pk, &mk).unwrap();
        let mut b = complete(m, &hp, ROLE_HOST, &room, &pk, &mk).unwrap();

        let records: Vec<_> = (0..5u8).map(|i| a.seal(&[i])).collect();
        assert_eq!(b.open(&records[2]).unwrap(), [2]);
        assert_eq!(b.open(&records[0]).unwrap(), [0]);
        assert!(b.open(&records[0]).is_none());
        assert_eq!(b.open(&records[1]).unwrap(), [1]);
        assert!(b.open(&records[2]).is_none());
        assert_eq!(b.open(&records[4]).unwrap(), [4]);
        assert_eq!(b.open(&records[3]).unwrap(), [3]);
        for rec in &records {
            assert!(b.open(rec).is_none());
        }

        let far: Vec<_> = (0..70).map(|_| a.seal(b"x")).collect();
        assert!(b.open(&far[69]).is_some());
        assert!(b.open(&far[0]).is_none(), "counter older than 64-record window");
        assert!(b.open(&far[10]).is_some());
    }

    #[test]
    fn host_invitation_roundtrip() {
        let host = Identity::from_seed([2; 32]);
        let phone = Identity::from_seed([1; 32]);
        let secret = [9u8; 32];
        let uri = Invitation::host_code(
            "https://relay.chariots.sh",
            &host.public(),
            &secret,
            "Jeremy's PC",
        );
        let inv = Invitation::parse(&uri).unwrap();
        assert!(inv.from_host);
        assert_eq!(inv.relay, "https://relay.chariots.sh");
        assert_eq!(inv.name, "Jeremy's PC");
        assert_eq!(inv.key, host.public());

        let room = pairing_room(&inv.secret);
        let p = offer(&phone, ROLE_PHONE, MODE_PAIRING, &room, Some(&inv.secret));
        let hp = parse_hello(&p.message, &room).unwrap();
        assert!(proof_ok(&secret, &hp));
        let m = answer(&host, ROLE_HOST, MODE_PAIRING, &room, None, &hp.x);
        let hm = parse_hello(&m.message, &room).unwrap();
        assert_eq!(hm.ed, inv.key);
    }
}
