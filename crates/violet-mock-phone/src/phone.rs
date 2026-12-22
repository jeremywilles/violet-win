//! Phone-side VioletOS Agent protocol driver: pairing handshakes, encrypted
//! session loop, direct UDP initiator, app installation receiver, and REPL bridge.

use std::io::Read;
use std::net::{IpAddr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use flate2::read::DeflateDecoder;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use violet_proto::crypto::{
    b64url_encode, complete, hex_encode, offer, pairing_room, parse_hello, proof_ok, random_bytes,
    session_room, Identity, Invitation, Offer, Session, MODE_PAIRING, MODE_SESSION, ROLE_HOST,
    ROLE_PHONE, WIRE_HELLO,
};
use violet_proto::direct::{
    build_packet, parse_packet, DirectTransport, KIND_DATA, KIND_PROBE, KIND_PROBE_ACK,
};
use violet_proto::record::{decode_inbound, encode_json, InboundRecord, KIND_APP_INSTALL_DATA};
use violet_proto::relay::{RelayEvent, RelayHandle};

use crate::state::{
    extract_vmf1_manifest, save, save_installed_payload, MockPhoneState, PairedHost, VirtualApp,
};

/// Pair by scanning/pasting a host's QR URI (`o=m`, displayed by VioletWin).
pub async fn pair_with_host_uri(
    phone_id: &Identity,
    uri: &str,
) -> Result<PairedHost, String> {
    let inv = Invitation::parse(uri)
        .ok_or_else(|| "Invalid pairing URI (expected violet-agent:1?...)".to_string())?;
    if !inv.from_host {
        return Err("That URI looks like a phone code (missing `o=m`). Paste VioletWin's QR URI instead.".into());
    }

    let room = pairing_room(&inv.secret);
    println!("Connecting to relay {} (pairing room {})...", inv.relay, &hex_encode(&room)[..8]);
    let (relay, mut rx) = RelayHandle::spawn(inv.relay.clone(), room, "phone");

    let mut current_offer: Option<Offer> = None;
    let mut offer_tick = tokio::time::interval(Duration::from_secs(4));
    offer_tick.tick().await;
    let mut peer_up = false;

    loop {
        tokio::select! {
            _ = offer_tick.tick() => {
                if peer_up {
                    let o = offer(phone_id, ROLE_PHONE, MODE_PAIRING, &room, Some(&inv.secret));
                    relay.send(o.message.clone());
                    current_offer = Some(o);
                }
            }
            maybe_ev = rx.recv() => {
                let Some(ev) = maybe_ev else {
                    return Err("Relay closed before pairing finished".into());
                };
                match ev {
                    RelayEvent::Connected => println!("[phone] relay connected; waiting for PC..."),
                    RelayEvent::PeerUp => {
                        peer_up = true;
                        println!("[phone] PC is in pairing room; sending HELLO + secret proof...");
                        let o = offer(phone_id, ROLE_PHONE, MODE_PAIRING, &room, Some(&inv.secret));
                        relay.send(o.message.clone());
                        current_offer = Some(o);
                    }
                    RelayEvent::Message(msg) if msg.first() == Some(&WIRE_HELLO) => {
                        let Some(h) = parse_hello(&msg, &room) else { continue };
                        if h.role != ROLE_HOST || h.mode != MODE_PAIRING || h.ed != inv.key {
                            continue;
                        }
                        if let Some(o) = current_offer.take() {
                            if h.answer != o.x {
                                current_offer = Some(o);
                                continue;
                            }
                            if complete(o, &h, ROLE_PHONE, &room, &phone_id.public(), &inv.key).is_some() {
                                println!("[phone] paired with {} ({})!", inv.name, &hex_encode(&inv.key)[..12]);
                                relay.stop();
                                return Ok(PairedHost {
                                    key_hex: hex_encode(&inv.key),
                                    name: inv.name,
                                    relay: inv.relay,
                                });
                            }
                        }
                    }
                    RelayEvent::Lost(why) => println!("[phone] relay lost: {why}"),
                    _ => {}
                }
            }
        }
    }
}

/// Display a phone-side QR URI and wait for VioletWin to pair using it.
pub async fn pair_showing_phone_code(
    phone_id: &Identity,
    device_name: &str,
    relay_url: &str,
) -> Result<PairedHost, String> {
    let secret = random_bytes::<32>();
    let uri = format!(
        "violet-agent:1?r={}&k={}&s={}&n={}",
        relay_url,
        b64url_encode(&phone_id.public()),
        b64url_encode(&secret),
        device_name.replace(' ', "%20"),
    );
    println!("\nPaste this URI into VioletWin (Violet Phone -> Pair with URI):\n\n  {uri}\n");

    let room = pairing_room(&secret);
    let (relay, mut rx) = RelayHandle::spawn(relay_url.to_string(), room, "phone");
    let mut current_offer: Option<Offer> = None;
    let mut offer_tick = tokio::time::interval(Duration::from_secs(4));
    offer_tick.tick().await;
    let mut peer_up = false;

    loop {
        tokio::select! {
            _ = offer_tick.tick() => {
                if peer_up {
                    let o = offer(phone_id, ROLE_PHONE, MODE_PAIRING, &room, None);
                    relay.send(o.message.clone());
                    current_offer = Some(o);
                }
            }
            maybe_ev = rx.recv() => {
                let Some(ev) = maybe_ev else {
                    return Err("Relay closed before pairing finished".into());
                };
                match ev {
                    RelayEvent::Connected => println!("[phone] relay connected; waiting for VioletWin..."),
                    RelayEvent::PeerUp => {
                        peer_up = true;
                        let o = offer(phone_id, ROLE_PHONE, MODE_PAIRING, &room, None);
                        relay.send(o.message.clone());
                        current_offer = Some(o);
                    }
                    RelayEvent::Message(msg) if msg.first() == Some(&WIRE_HELLO) => {
                        let Some(h) = parse_hello(&msg, &room) else { continue };
                        if h.role != ROLE_HOST || h.mode != MODE_PAIRING || !proof_ok(&secret, &h) {
                            continue;
                        }
                        if let Some(o) = current_offer.take() {
                            if h.answer != o.x {
                                current_offer = Some(o);
                                continue;
                            }
                            if complete(o, &h, ROLE_PHONE, &room, &phone_id.public(), &h.ed).is_some() {
                                println!("[phone] paired with PC ({})!", &hex_encode(&h.ed)[..12]);
                                relay.stop();
                                return Ok(PairedHost {
                                    key_hex: hex_encode(&h.ed),
                                    name: "VioletWin PC".into(),
                                    relay: relay_url.to_string(),
                                });
                            }
                        }
                    }
                    RelayEvent::Lost(why) => println!("[phone] relay lost: {why}"),
                    _ => {}
                }
            }
        }
    }
}

pub enum ReplCommand {
    Typed(String),
    AppLlm(String),
    ListApps,
    StartDirect,
    Unpair,
    Quit,
}

struct PendingInstall {
    name: String,
    title: String,
    expected_bytes: usize,
    expected_sha256: String,
    deflated: bool,
    request: Option<Value>,
    buf: Vec<u8>,
}

struct ActiveDirect {
    sock: UdpSocket,
    key: [u8; 32],
    transport: DirectTransport,
    peers: Vec<SocketAddr>,
    active_peer: Option<SocketAddr>,
    last_probe: Instant,
    last_ping: Instant,
}

fn local_candidates_for_phone(port: u16, include_loopback: bool) -> Vec<String> {
    let mut out = Vec::new();
    if include_loopback {
        out.push(format!("127.0.0.1:{port}"));
    }
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let IpAddr::V4(v4) = iface.ip() {
                if !v4.is_link_local() && !v4.is_unspecified() {
                    let s = format!("{v4}:{port}");
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

/// Run the live simulated VioletOS phone session with interactive REPL commands.
pub async fn run_phone_session(
    state_dir: PathBuf,
    mut state: MockPhoneState,
    auto_direct: bool,
    mut repl_rx: mpsc::UnboundedReceiver<ReplCommand>,
) {
    let phone_id = state.identity().expect("valid phone identity");
    let host = state.host.clone().expect("must be paired");
    let host_key = state.host_key().expect("valid host key");
    let room = session_room(&phone_id.public(), &host_key);

    println!(
        "[phone] connecting to {} (session room {})...",
        host.relay,
        &hex_encode(&room)[..8]
    );
    let (relay, mut relay_rx) = RelayHandle::spawn(host.relay.clone(), room, "phone");

    let mut current_offer: Option<Offer> = None;
    let mut session: Option<Session> = None;
    let mut peer_up = false;
    let mut pending_install: Option<PendingInstall> = None;
    let mut direct: Option<ActiveDirect> = None;
    let mut llm_seq: u32 = 0;

    let mut tick = tokio::time::interval(Duration::from_millis(25));
    let mut last_offer = Instant::now() - Duration::from_secs(10);
    let mut udp_buf = vec![0u8; 2048];

    loop {
        tokio::select! {
            maybe_cmd = repl_rx.recv() => {
                let Some(cmd) = maybe_cmd else { break };
                match cmd {
                    ReplCommand::Quit => {
                        relay.stop();
                        break;
                    }
                    ReplCommand::ListApps => {
                        println!("\n[phone] Virtual /apps ({}):", state.apps.len());
                        for app in &state.apps {
                            let tag = if app.builtin { "builtin" } else { "installed" };
                            let caps = app.manifest.as_deref().unwrap_or("(no caps)").trim();
                            println!("  - {:12} {:20} {:>7.1} KiB  [{}]  {}", app.name, app.title, app.bytes as f64 / 1024.0, tag, caps);
                        }
                    }
                    ReplCommand::Typed(text) => {
                        if let Some(sess) = session.as_mut() {
                            let msg_id = hex_encode(&random_bytes::<8>());
                            let payload = json!({
                                "t": "typed",
                                "text": text,
                                "message_id": msg_id,
                                "conversation_id": state.conversation_id,
                            });
                            send_encrypted(sess, &relay, direct.as_mut(), &encode_json(&payload).unwrap()).await;
                        } else {
                            println!("[phone] not online yet (waiting for VioletWin)");
                        }
                    }
                    ReplCommand::AppLlm(prompt) => {
                        if let Some(sess) = session.as_mut() {
                            llm_seq += 1;
                            let payload = json!({
                                "t": "llm",
                                "id": llm_seq,
                                "app": "mock-notes",
                                "prompt": prompt,
                                "max_tokens": 512,
                            });
                            println!("[phone] sending app violet.llm(#{llm_seq})...");
                            send_encrypted(sess, &relay, direct.as_mut(), &encode_json(&payload).unwrap()).await;
                        } else {
                            println!("[phone] not online yet");
                        }
                    }
                    ReplCommand::StartDirect => {
                        if let Some(sess) = session.as_mut() {
                            direct = start_direct_udp(sess, &relay, &host.relay).await;
                        } else {
                            println!("[phone] not online yet");
                        }
                    }
                    ReplCommand::Unpair => {
                        if let Some(sess) = session.as_mut() {
                            let _ = send_encrypted(sess, &relay, direct.as_mut(), &encode_json(&json!({"t": "unpair"})).unwrap()).await;
                        }
                        state.host = None;
                        let _ = save(&state_dir, &state);
                        println!("[phone] unpaired and cleared mock-phone.json");
                        relay.stop();
                        break;
                    }
                }
            }
            maybe_ev = relay_rx.recv() => {
                let Some(ev) = maybe_ev else { break };
                match ev {
                    RelayEvent::Connected => println!("[phone] relay connected"),
                    RelayEvent::PeerUp => {
                        peer_up = true;
                        session = None;
                        direct = None;
                        println!("[phone] VioletWin is online; initiating X25519 handshake...");
                        let o = offer(&phone_id, ROLE_PHONE, MODE_SESSION, &room, None);
                        relay.send(o.message.clone());
                        current_offer = Some(o);
                        last_offer = Instant::now();
                    }
                    RelayEvent::PeerDown => {
                        peer_up = false;
                        session = None;
                        direct = None;
                        println!("[phone] VioletWin disconnected");
                    }
                    RelayEvent::Lost(why) => {
                        peer_up = false;
                        session = None;
                        direct = None;
                        println!("[phone] relay lost: {why}");
                    }
                    RelayEvent::Message(msg) => {
                        handle_wire_from_host(
                            &msg,
                            &phone_id,
                            &host_key,
                            &room,
                            &host.relay,
                            auto_direct,
                            &state_dir,
                            &mut state,
                            &mut current_offer,
                            &mut session,
                            &relay,
                            &mut direct,
                            &mut pending_install,
                        ).await;
                    }
                }
            }
            recv_udp = recv_direct_udp(&mut direct, &mut udp_buf) => {
                if let Some((n, from)) = recv_udp {
                    let raw = udp_buf[..n].to_vec();
                    let mut delivered = Vec::new();
                    if let Some(d) = direct.as_mut() {
                        if let Some(pkt) = parse_packet(&d.key, &raw) {
                            let now = Instant::now();
                            match pkt.kind {
                                KIND_PROBE => {
                                    let ack = build_packet(&d.key, KIND_PROBE_ACK, pkt.seq, 0, 0, &[]);
                                    let _ = d.sock.send_to(&ack, from).await;
                                    if d.active_peer.is_none() {
                                        d.active_peer = Some(from);
                                        println!("[phone] direct UDP path OPEN to {from}");
                                    }
                                }
                                KIND_PROBE_ACK => {
                                    if d.active_peer.is_none() {
                                        d.active_peer = Some(from);
                                        println!("[phone] direct UDP path OPEN to {from}");
                                    }
                                }
                                _ => {
                                    if d.active_peer.is_none() && pkt.kind == KIND_DATA {
                                        d.active_peer = Some(from);
                                        println!("[phone] direct UDP path OPEN to {from}");
                                    }
                                    delivered = d.transport.receive(&pkt, now);
                                    if let Some(to) = d.active_peer {
                                        for out in d.transport.outgoing(now) {
                                            let _ = d.sock.send_to(&out, to).await;
                                            d.last_ping = now;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    for rec in delivered {
                        handle_wire_from_host(
                            &rec,
                            &phone_id,
                            &host_key,
                            &room,
                            &host.relay,
                            false,
                            &state_dir,
                            &mut state,
                            &mut current_offer,
                            &mut session,
                            &relay,
                            &mut direct,
                            &mut pending_install,
                        ).await;
                    }
                }
            }
            _ = tick.tick() => {
                let now = Instant::now();
                if peer_up && session.is_none() && now.duration_since(last_offer) >= Duration::from_secs(4) {
                    let o = offer(&phone_id, ROLE_PHONE, MODE_SESSION, &room, None);
                    relay.send(o.message.clone());
                    current_offer = Some(o);
                    last_offer = now;
                }
                if let Some(d) = direct.as_mut() {
                    if let Some(to) = d.active_peer {
                        for out in d.transport.outgoing(now) {
                            let _ = d.sock.send_to(&out, to).await;
                            d.last_ping = now;
                        }
                        if now.duration_since(d.last_ping) >= Duration::from_millis(1500) {
                            let _ = d.sock.send_to(&d.transport.ping_packet(), to).await;
                            d.last_ping = now;
                        }
                    } else if !d.peers.is_empty() && now.duration_since(d.last_probe) >= Duration::from_millis(200) {
                        d.last_probe = now;
                        let seq = u32::from_be_bytes(random_bytes::<4>());
                        let pkt = build_packet(&d.key, KIND_PROBE, seq, 0, 0, &[]);
                        for &p in &d.peers {
                            let _ = d.sock.send_to(&pkt, p).await;
                        }
                    }
                }
            }
        }
    }
}

async fn recv_direct_udp(
    direct: &mut Option<ActiveDirect>,
    buf: &mut [u8],
) -> Option<(usize, SocketAddr)> {
    match direct.as_mut() {
        Some(d) => d.sock.recv_from(buf).await.ok(),
        None => std::future::pending().await,
    }
}

async fn send_encrypted(
    sess: &mut Session,
    relay: &RelayHandle,
    direct: Option<&mut ActiveDirect>,
    plaintext: &[u8],
) {
    let sealed = sess.seal(plaintext);
    if let Some(d) = direct {
        if let Some(to) = d.active_peer {
            d.transport.enqueue(sealed);
            let now = Instant::now();
            for out in d.transport.outgoing(now) {
                let _ = d.sock.send_to(&out, to).await;
                d.last_ping = now;
            }
            return;
        }
    }
    relay.send(sealed);
}

async fn start_direct_udp(
    sess: &mut Session,
    relay: &RelayHandle,
    relay_url: &str,
) -> Option<ActiveDirect> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let port = sock.local_addr().ok()?.port();
    let include_loopback = relay_url.contains("127.0.0.1") || relay_url.contains("localhost");
    let cands = local_candidates_for_phone(port, include_loopback);
    let key = random_bytes::<32>();
    let msg = json!({
        "t": "direct",
        "key": hex_encode(&key),
        "cands": cands,
    });
    println!("[phone] initiating direct UDP path with candidates {cands:?}");
    relay.send(sess.seal(&encode_json(&msg).unwrap()));
    Some(ActiveDirect {
        sock,
        key,
        transport: DirectTransport::new(key),
        peers: Vec::new(),
        active_peer: None,
        last_probe: Instant::now() - Duration::from_secs(1),
        last_ping: Instant::now(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_wire_from_host(
    msg: &[u8],
    phone_id: &Identity,
    host_key: &[u8; 32],
    room: &[u8; 16],
    relay_url: &str,
    auto_direct: bool,
    state_dir: &PathBuf,
    state: &mut MockPhoneState,
    current_offer: &mut Option<Offer>,
    session: &mut Option<Session>,
    relay: &RelayHandle,
    direct: &mut Option<ActiveDirect>,
    pending_install: &mut Option<PendingInstall>,
) {
    if msg.first() == Some(&WIRE_HELLO) {
        let Some(h) = parse_hello(msg, room) else { return };
        if h.role != ROLE_HOST || h.mode != MODE_SESSION || h.ed != *host_key {
            return;
        }
        if let Some(o) = current_offer.take() {
            if h.answer != o.x {
                *current_offer = Some(o);
                return;
            }
            if let Some(mut s) = complete(o, &h, ROLE_PHONE, room, &phone_id.public(), host_key) {
                println!("[phone] encrypted session ESTABLISHED! Sending hello...");
                let hello = json!({
                    "t": "hello",
                    "name": state.device_name,
                    "version": "0.1.0-sim",
                    "arch": "aarch64",
                    "listening": true,
                    "python": true,
                    "typed_status": true,
                    "build_snapshot": 1,
                    "conversation_id": state.conversation_id,
                });
                relay.send(s.seal(&encode_json(&hello).unwrap()));
                if auto_direct {
                    *direct = start_direct_udp(&mut s, relay, relay_url).await;
                }
                *session = Some(s);
            }
        }
        return;
    }

    let Some(sess) = session.as_mut() else { return };
    let Some(plain) = sess.open(msg) else { return };

    if plain.first() == Some(&KIND_APP_INSTALL_DATA) && plain.len() >= 5 {
        if let Some(inst) = pending_install.as_mut() {
            let offset = u32::from_le_bytes(plain[1..5].try_into().unwrap()) as usize;
            let chunk = &plain[5..];
            if offset == inst.buf.len() {
                inst.buf.extend_from_slice(chunk);
            } else {
                if inst.buf.len() < offset + chunk.len() {
                    inst.buf.resize(offset + chunk.len(), 0);
                }
                inst.buf[offset..offset + chunk.len()].copy_from_slice(chunk);
            }
        }
        return;
    }

    let Some(InboundRecord::Json(val)) = decode_inbound(&plain) else {
        return;
    };
    let t = val.get("t").and_then(Value::as_str).unwrap_or("");
    match t {
        "hello" => {
            let name = val.get("name").and_then(Value::as_str).unwrap_or("PC");
            let agent = val.get("agent_name").and_then(Value::as_str).unwrap_or("Violet");
            println!("[phone] <- host hello: {name} (agent: {agent})");
        }
        "direct" => {
            if let Some(cands) = val.get("cands").and_then(Value::as_array) {
                if let Some(d) = direct.as_mut() {
                    d.peers = cands
                        .iter()
                        .filter_map(|s| s.as_str()?.parse::<SocketAddrV4>().ok().map(SocketAddr::V4))
                        .collect();
                    println!("[phone] <- host direct candidates: {:?}", d.peers);
                }
            } else if let Some(why) = val.get("down").and_then(Value::as_str) {
                println!("[phone] <- host closed direct path: {why}");
                *direct = None;
            }
        }
        "apps" => {
            let apps_json: Vec<Value> = state
                .apps
                .iter()
                .map(|a| json!({"name": a.name, "title": a.title, "bytes": a.bytes}))
                .collect();
            let resp = json!({
                "t": "apps",
                "apps": apps_json,
                "free": 32_000_000_000u64,
                "python": true,
            });
            send_encrypted(sess, relay, direct.as_mut(), &encode_json(&resp).unwrap()).await;
            println!("[phone] -> sent {} installed apps", state.apps.len());
        }
        "open" => {
            let name = val.get("name").and_then(Value::as_str).unwrap_or("");
            println!("[phone] -> launched app `{name}` on virtual screen");
            let resp = json!({ "t": "opened", "name": name });
            send_encrypted(sess, relay, direct.as_mut(), &encode_json(&resp).unwrap()).await;
        }
        "uninstall" => {
            let name = val.get("name").and_then(Value::as_str).unwrap_or("");
            state.apps.retain(|a| a.name != name);
            let _ = save(state_dir, state);
            println!("[phone] -> uninstalled `{name}`");
            let resp = json!({ "t": "uninstalled", "name": name, "ok": true });
            send_encrypted(sess, relay, direct.as_mut(), &encode_json(&resp).unwrap()).await;
        }
        "install" => {
            let name = val.get("name").and_then(Value::as_str).unwrap_or("app").to_string();
            let title = val.get("title").and_then(Value::as_str).unwrap_or(&name).to_string();
            let expected_bytes = val.get("bytes").and_then(Value::as_u64).unwrap_or(0) as usize;
            let expected_sha256 = val.get("sha256").and_then(Value::as_str).unwrap_or("").to_string();
            let deflated = val.get("encoding").and_then(Value::as_str) == Some("deflate");
            let request = val.get("request").cloned();
            println!("[phone] <- receiving app install `{name}` ({title}, {expected_bytes} B, deflate={deflated})...");
            *pending_install = Some(PendingInstall {
                name,
                title,
                expected_bytes,
                expected_sha256,
                deflated,
                request,
                buf: Vec::new(),
            });
        }
        "install_end" => {
            if let Some(inst) = pending_install.take() {
                let inflated = if inst.deflated {
                    let mut out = Vec::new();
                    match DeflateDecoder::new(inst.buf.as_slice()).read_to_end(&mut out) {
                        Ok(_) => Ok(out),
                        Err(e) => Err(format!("deflate decode failed: {e}")),
                    }
                } else {
                    Ok(inst.buf)
                };

                let result = match inflated {
                    Ok(payload) => {
                        let actual_sha = hex_encode(&Sha256::digest(&payload));
                        if !inst.expected_sha256.is_empty() && actual_sha != inst.expected_sha256 {
                            Err(format!(
                                "sha256 mismatch (got {}, want {})",
                                &actual_sha[..12],
                                &inst.expected_sha256[..12.min(inst.expected_sha256.len())]
                            ))
                        } else if inst.expected_bytes > 0 && payload.len() != inst.expected_bytes {
                            Err(format!(
                                "size mismatch (got {}, want {})",
                                payload.len(),
                                inst.expected_bytes
                            ))
                        } else {
                            let (prog_bytes, manifest) = extract_vmf1_manifest(&payload);
                            let saved_path = save_installed_payload(state_dir, &inst.name, prog_bytes);
                            println!(
                                "[phone] VERIFIED & INSTALLED `{}` ({} B, caps={:?}, saved={:?})",
                                inst.name,
                                prog_bytes.len(),
                                manifest.as_deref().map(str::trim),
                                saved_path.ok().map(|p| p.display().to_string())
                            );
                            state.apps.retain(|a| a.name != inst.name);
                            state.apps.push(VirtualApp {
                                name: inst.name.clone(),
                                title: inst.title.clone(),
                                bytes: prog_bytes.len() as u64,
                                manifest,
                                sha256: actual_sha,
                                builtin: false,
                            });
                            let _ = save(state_dir, state);
                            Ok(())
                        }
                    }
                    Err(e) => Err(e),
                };

                let mut ack = match result {
                    Ok(()) => json!({ "t": "installed", "name": inst.name, "ok": true, "ms": 42 }),
                    Err(err) => {
                        println!("[phone] install FAILED for `{}`: {err}", inst.name);
                        json!({ "t": "installed", "name": inst.name, "ok": false, "error": err })
                    }
                };
                if let Some(req) = inst.request {
                    ack["request"] = req;
                }
                send_encrypted(sess, relay, direct.as_mut(), &encode_json(&ack).unwrap()).await;
            }
        }
        "transcript" => {
            let who = val.get("who").and_then(Value::as_str).unwrap_or("agent");
            let text = val.get("text").and_then(Value::as_str).unwrap_or("");
            println!("\n[{who}] {text}");
        }
        "typed_status" => {
            let st = val.get("status").and_then(Value::as_str).unwrap_or("");
            if st == "error" {
                let err = val.get("error").and_then(Value::as_str).unwrap_or("unknown");
                println!("[phone] typed turn error: {err}");
            }
        }
        "state" => {
            if let Some(s) = val.get("state").and_then(Value::as_str) {
                println!("[phone] (agent state: {s})");
            }
        }
        "llm_result" => {
            let id = &val["id"];
            if val.get("ok").and_then(Value::as_bool) == Some(true) {
                let text = val.get("text").and_then(Value::as_str).unwrap_or("");
                let model = val.get("model").and_then(Value::as_str).unwrap_or("");
                println!("\n[violet.llm #{id} ({model})]\n{text}");
            } else {
                let err = val.get("error").and_then(Value::as_str).unwrap_or("failed");
                println!("\n[violet.llm #{id} ERROR] {err}");
            }
        }
        "unpair" => {
            println!("[phone] <- host requested unpair; clearing local trust");
            state.host = None;
            let _ = save(state_dir, state);
        }
        _ => {
            println!("[phone] <- json ({t}): {val}");
        }
    }
}
