//! End-to-end integration tests exercising `violet-proto` against an in-process
//! Chariot-compatible relay server (WebSocket, HTTP long-poll fallback, and UDP
//! STUN responder) paired with a mock VioletOS phone.

use std::collections::{HashMap, VecDeque};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use flate2::read::DeflateDecoder;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_tungstenite::tungstenite::Message;

use violet_proto::crypto::{
    b64url_encode, complete, hex_encode, offer, pairing_room, parse_hello, proof_ok, random_bytes,
    session_room, Identity, Invitation, Session, MODE_PAIRING, MODE_SESSION, ROLE_HOST, ROLE_PHONE,
    WIRE_HELLO,
};
use violet_proto::direct::{
    build_packet, parse_packet, DirectTransport, KIND_DATA, KIND_PROBE, KIND_PROBE_ACK,
};
use violet_proto::package::AppPackage;
use violet_proto::record::{
    decode_inbound, encode_json, InboundRecord, KIND_APP_INSTALL_DATA,
};
use violet_proto::relay::{RelayEvent, RelayHandle};
use violet_proto::session::{LinkEvent, LinkOptions, PhoneLink};

// ---------------------------------------------------------------------------
// In-process Chariot relay (mirrors tools/chariot-relay/relay.py)
// ---------------------------------------------------------------------------

enum PeerSink {
    Ws(mpsc::UnboundedSender<Message>),
    Poll {
        id: String,
        queue: Arc<Mutex<VecDeque<(u8, Vec<u8>)>>>,
        notify: Arc<Notify>,
    },
}

impl PeerSink {
    async fn send(&self, opcode: u8, data: Vec<u8>) {
        match self {
            PeerSink::Ws(tx) => {
                let msg = if opcode == 1 {
                    Message::Text(String::from_utf8_lossy(&data).into_owned())
                } else {
                    Message::Binary(data)
                };
                let _ = tx.send(msg);
            }
            PeerSink::Poll { queue, notify, .. } => {
                queue.lock().await.push_back((opcode, data));
                notify.notify_waiters();
            }
        }
    }
}

#[derive(Default)]
struct RelayState {
    rooms: HashMap<String, HashMap<String, Arc<PeerSink>>>,
}

struct TestRelay {
    url: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestRelay {
    async fn start(poll_only: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(RelayState::default()));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = state.clone();
                tokio::spawn(handle_conn(stream, st, poll_only));
            }
        });
        Self {
            url: format!("http://127.0.0.1:{}", addr.port()),
            task,
        }
    }
}

async fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<RelayState>>, poll_only: bool) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = match stream.read(&mut tmp).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16384 {
            return;
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    if let Some(rest) = path.strip_prefix("/v1/pipe/") {
        if poll_only || method != "GET" {
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
        let Some((room, query)) = rest.split_once('?') else {
            return;
        };
        let Some(role) = query.strip_prefix("role=") else {
            return;
        };
        let Some(ws_key) = headers.get("sec-websocket-key") else {
            return;
        };
        let accept = ws_accept(ws_key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        if stream.write_all(resp.as_bytes()).await.is_err() {
            return;
        }
        let ws = tokio_tungstenite::WebSocketStream::from_raw_socket(
            stream,
            tokio_tungstenite::tungstenite::protocol::Role::Server,
            None,
        )
        .await;
        serve_ws(ws, state, room.to_string(), role.to_string()).await;
        return;
    }

    if let Some(rest) = path.strip_prefix("/v1/send/").or_else(|| path.strip_prefix("/v1/recv/")) {
        let is_send = path.starts_with("/v1/send/");
        let Some((room, query)) = rest.split_once('?') else {
            return;
        };
        let mut role = "";
        let mut cid = "";
        for pair in query.split('&') {
            if let Some(v) = pair.strip_prefix("role=") {
                role = v;
            } else if let Some(v) = pair.strip_prefix("id=") {
                cid = v;
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        let (sink, peer_to_notify) = {
            let mut st = state.lock().await;
            let slot = st.rooms.entry(room.to_string()).or_default();
            let need_new = match slot.get(role) {
                Some(s) => match s.as_ref() {
                    PeerSink::Poll { id, .. } => id != cid,
                    _ => true,
                },
                None => true,
            };
            let mut other_joined = None;
            if need_new {
                let s = Arc::new(PeerSink::Poll {
                    id: cid.to_string(),
                    queue: Arc::new(Mutex::new(VecDeque::new())),
                    notify: Arc::new(Notify::new()),
                });
                slot.insert(role.to_string(), s.clone());
                let other_role = if role == "phone" { "mac" } else { "phone" };
                if let Some(other) = slot.get(other_role) {
                    other_joined = Some((s.clone(), other.clone()));
                }
                (s, other_joined)
            } else {
                (slot.get(role).unwrap().clone(), None)
            }
        };

        if let Some((a, b)) = peer_to_notify {
            a.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
            b.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
        }

        let out = if is_send {
            let other = {
                let st = state.lock().await;
                let other_role = if role == "phone" { "mac" } else { "phone" };
                st.rooms.get(room).and_then(|s| s.get(other_role)).cloned()
            };
            let mut at = 0;
            while at + 5 <= body.len() {
                let op = body[at];
                let len = u32::from_be_bytes([body[at + 1], body[at + 2], body[at + 3], body[at + 4]]) as usize;
                if at + 5 + len > body.len() {
                    break;
                }
                if op == 2 {
                    if let Some(ref peer) = other {
                        peer.send(2, body[at + 5..at + 5 + len].to_vec()).await;
                    }
                }
                at += 5 + len;
            }
            Vec::new()
        } else {
            let PeerSink::Poll { queue, notify, .. } = sink.as_ref() else {
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                {
                    let mut q = queue.lock().await;
                    if !q.is_empty() {
                        let mut encoded = Vec::new();
                        while let Some((op, data)) = q.pop_front() {
                            encoded.push(op);
                            encoded.extend_from_slice(&(data.len() as u32).to_be_bytes());
                            encoded.extend_from_slice(&data);
                        }
                        break encoded;
                    }
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break Vec::new();
                }
                let _ = tokio::time::timeout(rem, notify.notified()).await;
            }
        };

        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            out.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(&out).await;
    }
}

async fn serve_ws(
    ws: tokio_tungstenite::WebSocketStream<TcpStream>,
    state: Arc<Mutex<RelayState>>,
    room: String,
    role: String,
) {
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Message>();
    let sink = Arc::new(PeerSink::Ws(tx));

    let other_opt = {
        let mut st = state.lock().await;
        let slot = st.rooms.entry(room.clone()).or_default();
        slot.insert(role.clone(), sink.clone());
        let other_role = if role == "phone" { "mac" } else { "phone" };
        slot.get(other_role).cloned()
    };

    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    if let Some(other) = other_opt {
        sink.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
        other.send(1, b"{\"peer\":\"up\"}".to_vec()).await;
    }

    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Binary(data) => {
                let other = {
                    let st = state.lock().await;
                    let other_role = if role == "phone" { "mac" } else { "phone" };
                    st.rooms.get(&room).and_then(|s| s.get(other_role)).cloned()
                };
                if let Some(peer) = other {
                    peer.send(2, data).await;
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    writer.abort();
    let other_left = {
        let mut st = state.lock().await;
        let mut notify_peer = None;
        if let Some(slot) = st.rooms.get_mut(&room) {
            if slot.get(&role).is_some_and(|s| Arc::ptr_eq(s, &sink)) {
                slot.remove(&role);
                let other_role = if role == "phone" { "mac" } else { "phone" };
                notify_peer = slot.get(other_role).cloned();
            }
            if slot.is_empty() {
                st.rooms.remove(&room);
            }
        }
        notify_peer
    };
    if let Some(peer) = other_left {
        peer.send(1, b"{\"peer\":\"down\"}".to_vec()).await;
    }
}

fn ws_accept(key: &str) -> String {
    // Standard RFC 6455 Sec-WebSocket-Accept = base64(SHA1(key + GUID)).
    use std::fmt::Write;
    let mut input = key.as_bytes().to_vec();
    input.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let digest = sha1_bytes(&input);
    let _ = write!(&mut String::new(), "");
    b64_standard(&digest)
}

/// Minimal RFC 3174 SHA-1 for the test relay's WebSocket handshake.
fn sha1_bytes(msg: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (msg.len() as u64) * 8;
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, v) in [h0, h1, h2, h3, h4].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn b64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

// ---------------------------------------------------------------------------
// In-process STUN responder (mirrors tools/chariot-relay/relay.py --stun)
// ---------------------------------------------------------------------------

struct TestStun {
    addr: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestStun {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestStun {
    async fn start() -> Self {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                if n < 20 || buf[0..2] != [0x00, 0x01] || buf[4..8] != [0x21, 0x12, 0xa4, 0x42] {
                    continue;
                }
                let SocketAddr::V4(v4) = from else { continue };
                let xip = u32::from(*v4.ip()) ^ 0x2112_a442;
                let xport = v4.port() ^ 0x2112;
                let mut resp = vec![0x01, 0x01, 0x00, 0x0c];
                resp.extend_from_slice(&buf[4..20]);
                resp.extend_from_slice(&0x0020u16.to_be_bytes());
                resp.extend_from_slice(&8u16.to_be_bytes());
                resp.push(0);
                resp.push(1);
                resp.extend_from_slice(&xport.to_be_bytes());
                resp.extend_from_slice(&xip.to_be_bytes());
                let _ = sock.send_to(&resp, from).await;
            }
        });
        Self {
            addr: format!("127.0.0.1:{port}"),
            task,
        }
    }
}

// ---------------------------------------------------------------------------
// Mock phone handshake helper
// ---------------------------------------------------------------------------

async fn phone_establish_session(
    phone_id: &Identity,
    host_pub: &[u8; 32],
    relay_url: &str,
) -> (RelayHandle, mpsc::UnboundedReceiver<RelayEvent>, Session) {
    let room = session_room(&phone_id.public(), host_pub);
    let (relay, mut rx) = RelayHandle::spawn(relay_url.to_string(), room, "phone");

    // Wait for Connected or PeerUp, then send HELLO offer.
    let mut offer_opt = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let ev = tokio::time::timeout(deadline.saturating_duration_since(Instant::now()), rx.recv())
            .await
            .expect("timed out waiting for session handshake")
            .expect("relay closed");
        match ev {
            RelayEvent::PeerUp => {
                let o = offer(phone_id, ROLE_PHONE, MODE_SESSION, &room, None);
                relay.send(o.message.clone());
                offer_opt = Some(o);
            }
            RelayEvent::Message(msg) if msg.first() == Some(&WIRE_HELLO) => {
                let Some(o) = offer_opt.take() else { continue };
                let h = parse_hello(&msg, &room).expect("valid host HELLO");
                assert_eq!(h.role, ROLE_HOST);
                assert_eq!(h.ed, *host_pub);
                assert_eq!(h.answer, o.x);
                let sess = complete(o, &h, ROLE_PHONE, &room, &phone_id.public(), host_pub)
                    .expect("complete session");
                return (relay, rx, sess);
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// E2E Test 1: WebSocket pairing (host QR), encrypted session, and app install
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_ws_pair_host_qr_and_app_install() {
    let relay = TestRelay::start(false).await;
    let host_id = Identity::from_seed([0x11; 32]);
    let phone_id = Identity::from_seed([0x22; 32]);

    // 1. Host generates QR invitation (`o=m`).
    let (uri, host_pair_link, mut host_pair_rx) =
        PhoneLink::invite(host_id.clone(), relay.url.clone(), "WinTest".into(), false);
    let inv = Invitation::parse(&uri).expect("valid host QR URI");
    assert!(inv.from_host);
    assert_eq!(inv.key, host_id.public());

    // 2. Mock phone joins pairing room and sends HELLO proving the QR secret.
    let pair_room = pairing_room(&inv.secret);
    let (phone_pair_relay, mut phone_pair_rx) =
        RelayHandle::spawn(inv.relay.clone(), pair_room, "phone");

    let phone_task = tokio::spawn(async move {
        let mut o_opt = None;
        while let Some(ev) = phone_pair_rx.recv().await {
            match ev {
                RelayEvent::PeerUp => {
                    let o = offer(&phone_id, ROLE_PHONE, MODE_PAIRING, &pair_room, Some(&inv.secret));
                    phone_pair_relay.send(o.message.clone());
                    o_opt = Some(o);
                }
                RelayEvent::Message(msg) if msg.first() == Some(&WIRE_HELLO) => {
                    let h = parse_hello(&msg, &pair_room).expect("valid host pair HELLO");
                    assert_eq!(h.ed, inv.key);
                    assert_eq!(h.answer, o_opt.as_ref().unwrap().x);
                    phone_pair_relay.stop();
                    return;
                }
                _ => {}
            }
        }
    });

    let paired = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_pair_rx.recv().await {
            if let LinkEvent::Paired(p) = ev {
                return p;
            }
        }
        panic!("pairing channel closed");
    })
    .await
    .expect("pairing timed out");
    assert_eq!(paired.key_hex, hex_encode(&Identity::from_seed([0x22; 32]).public()));
    phone_task.await.unwrap();
    host_pair_link.stop();

    // 3. Reconnect in persistent session room and stream a packaged Python app.
    let phone_id = Identity::from_seed([0x22; 32]);
    let (host_link, mut host_rx) = PhoneLink::connect(host_id.clone(), paired, false).unwrap();
    let (phone_relay, mut phone_rx, mut phone_sess) =
        phone_establish_session(&phone_id, &host_id.public(), &relay.url).await;

    // Phone sends hello.
    phone_relay.send(phone_sess.seal(&encode_json(&json!({"t": "hello", "name": "Moto", "python": true})).unwrap()));

    // Host waits for hello, then installs a multi-chunk Python app.
    let script = b"#!/bin/python3\nprint('hello violet from windows')\n".repeat(1500);
    let manifest = "caps: net\n";
    let pkg = AppPackage::build("tally", "Tally", &script, Some(manifest));
    let expected_sha = pkg.sha256_hex.clone();
    let expected_raw_len = pkg.raw_len;

    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_rx.recv().await {
            if let LinkEvent::Record(InboundRecord::Json(v)) = ev {
                if v["t"] == "hello" {
                    for rec in pkg.to_records(Some("req-42")) {
                        host_link.send_raw(rec, true);
                    }
                    return;
                }
            }
        }
    })
    .await
    .expect("host waiting for phone hello");

    // Phone receives install + 0x30 chunks + install_end, inflates & verifies SHA-256 + VMF1.
    let mut wire_buf = Vec::new();
    let mut install_deflated = false;
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = phone_rx.recv().await {
            if let RelayEvent::Message(raw) = ev {
                let plain = phone_sess.open(&raw).expect("decrypt");
                if plain[0] == KIND_APP_INSTALL_DATA {
                    wire_buf.extend_from_slice(&plain[5..]);
                } else if let Some(InboundRecord::Json(v)) = decode_inbound(&plain) {
                    if v["t"] == "install" {
                        assert_eq!(v["name"], "tally");
                        install_deflated = v["encoding"] == "deflate";
                    } else if v["t"] == "install_end" {
                        break;
                    }
                }
            }
        }
    })
    .await
    .expect("phone receiving app install");

    let inflated = if install_deflated {
        let mut out = Vec::new();
        DeflateDecoder::new(wire_buf.as_slice()).read_to_end(&mut out).unwrap();
        out
    } else {
        wire_buf
    };
    assert_eq!(inflated.len(), expected_raw_len);
    assert_eq!(hex_encode(&Sha256::digest(&inflated)), expected_sha);
    assert!(inflated.ends_with(b"VMF1"));

    // Phone replies installed; host receives confirmation.
    phone_relay.send(
        phone_sess.seal(
            &encode_json(&json!({"t": "installed", "name": "tally", "ok": true, "request": "req-42"}))
                .unwrap(),
        ),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_rx.recv().await {
            if let LinkEvent::Record(InboundRecord::Json(v)) = ev {
                if v["t"] == "installed" {
                    assert_eq!(v["ok"], true);
                    assert_eq!(v["request"], "req-42");
                    return;
                }
            }
        }
    })
    .await
    .expect("host receiving installed ack");

    phone_relay.stop();
    host_link.stop();
}

// ---------------------------------------------------------------------------
// E2E Test 2: HTTP long-poll fallback (`poll_only = true`) + phone QR pairing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_http_poll_fallback_pair_phone_qr_and_chat() {
    let relay = TestRelay::start(true).await; // Refuses WS upgrades with 403 -> forces HTTP polling!
    let host_id = Identity::from_seed([0x33; 32]);
    let phone_id = Identity::from_seed([0x44; 32]);
    let secret = random_bytes::<32>();

    // Phone displays its QR code (`from_host = false`).
    let phone_uri = format!(
        "violet-agent:1?r={}&k={}&s={}&n=MotoG",
        relay.url,
        b64url_encode(&phone_id.public()),
        b64url_encode(&secret),
    );
    let inv = Invitation::parse(&phone_uri).unwrap();
    assert!(!inv.from_host);

    let pair_room = pairing_room(&secret);
    let (host_pair_link, mut host_pair_rx) = PhoneLink::pair(host_id.clone(), inv, false);
    let (phone_pair_relay, mut phone_pair_rx) =
        RelayHandle::spawn(relay.url.clone(), pair_room, "phone");

    let phone_pair_task = tokio::spawn(async move {
        let mut o_opt = None;
        while let Some(ev) = phone_pair_rx.recv().await {
            match ev {
                RelayEvent::PeerUp => {
                    let o = offer(&phone_id, ROLE_PHONE, MODE_PAIRING, &pair_room, None);
                    phone_pair_relay.send(o.message.clone());
                    o_opt = Some(o);
                }
                RelayEvent::Message(msg) if msg.first() == Some(&WIRE_HELLO) => {
                    let h = parse_hello(&msg, &pair_room).expect("valid host HELLO");
                    assert!(proof_ok(&secret, &h), "host must prove phone QR secret");
                    assert_eq!(h.answer, o_opt.as_ref().unwrap().x);
                    phone_pair_relay.stop();
                    return;
                }
                _ => {}
            }
        }
    });

    let paired = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = host_pair_rx.recv().await {
            if let LinkEvent::Paired(p) = ev {
                return p;
            }
        }
        panic!("pairing ended unexpectedly");
    })
    .await
    .expect("HTTP poll pairing timed out");
    assert_eq!(paired.name, "MotoG");
    phone_pair_task.await.unwrap();
    host_pair_link.stop();

    // Establish session over HTTP polling and round-trip a typed chat turn.
    let phone_id = Identity::from_seed([0x44; 32]);
    let (host_link, mut host_rx) = PhoneLink::connect(host_id.clone(), paired, false).unwrap();
    let (phone_relay, mut phone_rx, mut phone_sess) =
        phone_establish_session(&phone_id, &host_id.public(), &relay.url).await;

    phone_relay.send(
        phone_sess.seal(&encode_json(&json!({"t": "typed", "text": "ping via poll"})).unwrap()),
    );

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = host_rx.recv().await {
            if let LinkEvent::Record(InboundRecord::Json(v)) = ev {
                if v["t"] == "typed" {
                    assert_eq!(v["text"], "ping via poll");
                    host_link
                        .send_json(&json!({"t": "transcript", "who": "agent", "text": "pong via poll", "final": true}))
                        .unwrap();
                    return;
                }
            }
        }
    })
    .await
    .expect("host waiting for typed turn over HTTP poll");

    tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(ev) = phone_rx.recv().await {
            if let RelayEvent::Message(raw) = ev {
                let plain = phone_sess.open(&raw).unwrap();
                if let Some(InboundRecord::Json(v)) = decode_inbound(&plain) {
                    if v["t"] == "transcript" {
                        assert_eq!(v["text"], "pong via poll");
                        return;
                    }
                }
            }
        }
    })
    .await
    .expect("phone waiting for transcript over HTTP poll");

    phone_relay.stop();
    host_link.stop();
}

// ---------------------------------------------------------------------------
// E2E Test 3: Direct UDP path upgrade via local STUN + hole punching
// ---------------------------------------------------------------------------

#[tokio::test]
async fn e2e_direct_udp_stun_upgrade_and_record_transfer() {
    let relay = TestRelay::start(false).await;
    let stun = TestStun::start().await;
    let host_id = Identity::from_seed([0x55; 32]);
    let phone_id = Identity::from_seed([0x66; 32]);

    let paired = violet_proto::session::PairedPhone {
        key_hex: hex_encode(&phone_id.public()),
        name: "DirectMoto".into(),
        relay: relay.url.clone(),
    };
    let opts = LinkOptions {
        enable_direct: true,
        stun_servers: vec![stun.addr.clone()],
    };

    let (host_link, mut host_rx) =
        PhoneLink::connect_with_options(host_id.clone(), paired, opts).unwrap();
    let (phone_relay, mut phone_rx, mut phone_sess) =
        phone_establish_session(&phone_id, &host_id.public(), &relay.url).await;

    // Phone binds a UDP socket and sends its direct key + 127.0.0.1 candidate over the session.
    let phone_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let phone_udp_addr = phone_udp.local_addr().unwrap();
    let direct_key = random_bytes::<32>();

    phone_relay.send(
        phone_sess.seal(
            &encode_json(&json!({
                "t": "direct",
                "key": hex_encode(&direct_key),
                "cands": [phone_udp_addr.to_string()],
            }))
            .unwrap(),
        ),
    );

    // Wait for host's direct candidates over the relay.
    let host_cands: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = phone_rx.recv().await {
            if let RelayEvent::Message(raw) = ev {
                let plain = phone_sess.open(&raw).unwrap();
                if let Some(InboundRecord::Json(v)) = decode_inbound(&plain) {
                    if v["t"] == "direct" {
                        return v["cands"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .filter_map(|s| s.as_str()?.parse::<SocketAddr>().ok())
                            .collect();
                    }
                }
            }
        }
        panic!("relay closed before direct candidates");
    })
    .await
    .expect("waiting for host direct candidates");
    assert!(
        host_cands.iter().any(|a| a.ip() == Ipv4Addr::LOCALHOST),
        "STUN should yield a 127.0.0.1 candidate; got {host_cands:?}"
    );

    // Phone answers host PROBE with PROBE_ACK, then sends an encrypted JSON record over UDP DATA.
    let mut phone_direct_tx = DirectTransport::new(direct_key);
    let mut buf = [0u8; 2048];
    let host_udp_addr = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let (n, from) = phone_udp.recv_from(&mut buf).await.unwrap();
            if let Some(pkt) = parse_packet(&direct_key, &buf[..n]) {
                if pkt.kind == KIND_PROBE {
                    let ack = build_packet(&direct_key, KIND_PROBE_ACK, pkt.seq, 0, 0, &[]);
                    phone_udp.send_to(&ack, from).await.unwrap();
                    return from;
                }
            }
        }
    })
    .await
    .expect("waiting for host UDP probe");

    // Confirm host reports DirectPath(Some(...)).
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_rx.recv().await {
            if let LinkEvent::DirectPath(Some(_)) = ev {
                return;
            }
        }
    })
    .await
    .expect("host DirectPath::Open event");

    // Send an encrypted multi-fragment record (> 1200 bytes) purely over the direct UDP socket.
    let big_text = "direct-udp-ok-".repeat(200);
    let sealed = phone_sess.seal(&encode_json(&json!({"t": "typed", "text": big_text})).unwrap());
    phone_direct_tx.enqueue(sealed);
    for dgram in phone_direct_tx.outgoing(Instant::now()) {
        assert_eq!(parse_packet(&direct_key, &dgram).unwrap().kind, KIND_DATA);
        phone_udp.send_to(&dgram, host_udp_addr).await.unwrap();
    }

    // Host receives and decrypts the multi-fragment record from the direct path!
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(ev) = host_rx.recv().await {
            if let LinkEvent::Record(InboundRecord::Json(v)) = ev {
                if v["t"] == "typed" {
                    assert_eq!(v["text"], big_text);
                    return;
                }
            }
        }
    })
    .await
    .expect("host receiving multi-fragment direct UDP record");

    phone_relay.stop();
    host_link.stop();
}
