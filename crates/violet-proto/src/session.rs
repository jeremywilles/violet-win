//! High-level `PhoneLink` session state machine coordinating relay transport,
//! pairing handshakes, encrypted records, direct UDP upgrades, and bulk pacing.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::crypto::{
    answer, complete, hex_decode, hex_encode, pairing_room, parse_hello, proof_ok, random_bytes,
    session_room, Identity, Invitation, Session, MODE_PAIRING, MODE_SESSION, ROLE_HOST, ROLE_PHONE,
    WIRE_HELLO,
};
use crate::direct::{DirectEvent, DirectHandle};
use crate::record::{decode_inbound, encode_json, InboundRecord};
use crate::relay::{RelayEvent, RelayHandle};
use crate::DEFAULT_STUN_SERVERS;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedPhone {
    /// Phone's 32-byte Ed25519 public key (64 hex chars).
    pub key_hex: String,
    pub name: String,
    pub relay: String,
}

#[derive(Debug, Clone)]
pub enum LinkEvent {
    RelayConnected(bool),
    Paired(PairedPhone),
    Online(bool),
    DirectPath(Option<String>),
    Record(InboundRecord),
    Note(String),
}

enum LinkMode {
    /// We showed a QR code (`o=m`); waiting for the phone to prove `secret`.
    Inviting {
        secret: [u8; 32],
        relay: String,
    },
    /// We scanned or pasted the phone's QR code.
    Pairing(Invitation),
    /// Normal authenticated session with an already-paired phone.
    Paired(PairedPhone),
}

struct SettledPairing {
    phone_ed: [u8; 32],
    secret: Option<[u8; 32]>,
}

enum LinkCmd {
    SendRecord { plaintext: Vec<u8>, bulk: bool },
    Stop,
}

/// Configuration for a [`PhoneLink`] connection.
#[derive(Debug, Clone)]
pub struct LinkOptions {
    pub enable_direct: bool,
    pub stun_servers: Vec<String>,
}

impl Default for LinkOptions {
    fn default() -> Self {
        Self {
            enable_direct: true,
            stun_servers: DEFAULT_STUN_SERVERS.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// Async handle to a running phone link (either pairing or connected).
pub struct PhoneLink {
    cmd_tx: mpsc::UnboundedSender<LinkCmd>,
    task: tokio::task::JoinHandle<()>,
}

impl PhoneLink {
    /// Generate a one-time QR invitation URI for the phone's camera and listen in its pairing room.
    pub fn invite(
        identity: Identity,
        relay_url: String,
        host_name: String,
        enable_direct: bool,
    ) -> (String, Self, mpsc::UnboundedReceiver<LinkEvent>) {
        let secret = random_bytes::<32>();
        let uri = Invitation::host_code(&relay_url, &identity.public(), &secret, &host_name);
        let room = pairing_room(&secret);
        let mode = LinkMode::Inviting {
            secret,
            relay: relay_url.clone(),
        };
        let opts = LinkOptions {
            enable_direct,
            ..Default::default()
        };
        let (handle, rx) = Self::spawn_inner(identity, relay_url, room, mode, opts);
        (uri, handle, rx)
    }

    /// Pair using an invitation URI shown by the phone (`--pair CODE`).
    pub fn pair(
        identity: Identity,
        inv: Invitation,
        enable_direct: bool,
    ) -> (Self, mpsc::UnboundedReceiver<LinkEvent>) {
        let room = pairing_room(&inv.secret);
        let relay_url = inv.relay.clone();
        let opts = LinkOptions {
            enable_direct,
            ..Default::default()
        };
        Self::spawn_inner(identity, relay_url, room, LinkMode::Pairing(inv), opts)
    }

    /// Connect to an already-paired phone in its persistent session room.
    pub fn connect(
        identity: Identity,
        phone: PairedPhone,
        enable_direct: bool,
    ) -> Option<(Self, mpsc::UnboundedReceiver<LinkEvent>)> {
        let opts = LinkOptions {
            enable_direct,
            ..Default::default()
        };
        Self::connect_with_options(identity, phone, opts)
    }

    /// Connect to an already-paired phone with custom direct-path / STUN options.
    pub fn connect_with_options(
        identity: Identity,
        phone: PairedPhone,
        options: LinkOptions,
    ) -> Option<(Self, mpsc::UnboundedReceiver<LinkEvent>)> {
        let phone_ed: [u8; 32] = hex_decode(&phone.key_hex)?.try_into().ok()?;
        let room = session_room(&phone_ed, &identity.public());
        let relay_url = phone.relay.clone();
        Some(Self::spawn_inner(
            identity,
            relay_url,
            room,
            LinkMode::Paired(phone),
            options,
        ))
    }

    fn spawn_inner(
        identity: Identity,
        relay_url: String,
        room: [u8; 16],
        mode: LinkMode,
        options: LinkOptions,
    ) -> (Self, mpsc::UnboundedReceiver<LinkEvent>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (evt_tx, evt_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(run_link(
            identity,
            relay_url,
            room,
            mode,
            options,
            cmd_rx,
            evt_tx,
        ));
        (Self { cmd_tx, task }, evt_rx)
    }

    pub fn send_json(&self, value: &Value) -> Result<(), serde_json::Error> {
        let plain = encode_json(value)?;
        let _ = self.cmd_tx.send(LinkCmd::SendRecord {
            plaintext: plain,
            bulk: false,
        });
        Ok(())
    }

    pub fn send_raw(&self, plaintext: Vec<u8>, bulk: bool) {
        let _ = self
            .cmd_tx
            .send(LinkCmd::SendRecord { plaintext, bulk });
    }

    pub fn stop(self) {
        let _ = self.cmd_tx.send(LinkCmd::Stop);
        self.task.abort();
    }
}

async fn run_link(
    identity: Identity,
    relay_url: String,
    room: [u8; 16],
    mut mode: LinkMode,
    options: LinkOptions,
    mut cmd_rx: mpsc::UnboundedReceiver<LinkCmd>,
    evt_tx: mpsc::UnboundedSender<LinkEvent>,
) {
    let (relay, mut relay_rx) = RelayHandle::spawn(relay_url, room, "mac");
    let mut session: Option<Session> = None;
    let mut answered_x: Option<[u8; 32]> = None;
    let mut settled: Option<SettledPairing> = None;

    let mut direct: Option<DirectHandle> = None;
    let mut direct_rx: Option<mpsc::UnboundedReceiver<DirectEvent>> = None;
    let mut direct_open = false;
    let mut bulk_queue: VecDeque<Vec<u8>> = VecDeque::new();

    let enable_direct = options.enable_direct;
    let stun_servers = options.stun_servers;

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                match maybe_cmd {
                    Some(LinkCmd::SendRecord { plaintext, bulk }) => {
                        if bulk && direct_open {
                            bulk_queue.push_back(plaintext);
                            pump_bulk(&mut session, &relay, &direct, direct_open, &mut bulk_queue);
                        } else if let Some(sess) = session.as_mut() {
                            let sealed = sess.seal(&plaintext);
                            if direct_open {
                                if let Some(d) = direct.as_ref() {
                                    d.send(sealed);
                                    continue;
                                }
                            }
                            relay.send(sealed);
                        }
                    }
                    Some(LinkCmd::Stop) | None => {
                        if let Some(d) = direct.take() {
                            d.stop();
                        }
                        relay.stop();
                        return;
                    }
                }
            }
            maybe_relay = relay_rx.recv() => {
                let Some(ev) = maybe_relay else { return; };
                match ev {
                    RelayEvent::Connected => {
                        let _ = evt_tx.send(LinkEvent::RelayConnected(true));
                    }
                    RelayEvent::PeerUp => {
                        debug!("relay reports phone is up; waiting for phone HELLO");
                    }
                    RelayEvent::PeerDown => {
                        let _ = evt_tx.send(LinkEvent::Note("relay: phone left".into()));
                        session = None;
                        bulk_queue.clear();
                        if let Some(d) = direct.take() {
                            d.stop();
                            direct_rx = None;
                            direct_open = false;
                            let _ = evt_tx.send(LinkEvent::DirectPath(None));
                        }
                        let _ = evt_tx.send(LinkEvent::Online(false));
                    }
                    RelayEvent::Lost(why) => {
                        let _ = evt_tx.send(LinkEvent::Note(format!("relay lost: {why}")));
                        session = None;
                        bulk_queue.clear();
                        if let Some(d) = direct.take() {
                            d.stop();
                            direct_rx = None;
                            direct_open = false;
                            let _ = evt_tx.send(LinkEvent::DirectPath(None));
                        }
                        let _ = evt_tx.send(LinkEvent::RelayConnected(false));
                        let _ = evt_tx.send(LinkEvent::Online(false));
                    }
                    RelayEvent::Message(msg) => {
                        handle_wire_message(
                            &msg,
                            &identity,
                            &room,
                            &mut mode,
                            &mut settled,
                            &mut session,
                            &mut answered_x,
                            &relay,
                            &mut direct,
                            &mut direct_rx,
                            &mut direct_open,
                            &mut bulk_queue,
                            enable_direct,
                            &stun_servers,
                            &evt_tx,
                        );
                    }
                }
            }
            maybe_direct = recv_direct(&mut direct_rx) => {
                if let Some(ev) = maybe_direct {
                    match ev {
                        DirectEvent::Gathered(cands) => {
                            if let Some(sess) = session.as_mut() {
                                if let Ok(plain) = encode_json(&json!({"t": "direct", "cands": cands})) {
                                    relay.send(sess.seal(&plain));
                                }
                            }
                        }
                        DirectEvent::Open(addr) => {
                            direct_open = true;
                            let _ = evt_tx.send(LinkEvent::DirectPath(Some(addr)));
                            pump_bulk(&mut session, &relay, &direct, direct_open, &mut bulk_queue);
                        }
                        DirectEvent::Message(msg) => {
                            handle_wire_message(
                                &msg,
                                &identity,
                                &room,
                                &mut mode,
                                &mut settled,
                                &mut session,
                                &mut answered_x,
                                &relay,
                                &mut direct,
                                &mut direct_rx,
                                &mut direct_open,
                                &mut bulk_queue,
                                enable_direct,
                                &stun_servers,
                                &evt_tx,
                            );
                        }
                        DirectEvent::RoomAvailable => {
                            pump_bulk(&mut session, &relay, &direct, direct_open, &mut bulk_queue);
                        }
                        DirectEvent::Down { reason, unsent } => {
                            direct = None;
                            direct_rx = None;
                            direct_open = false;
                            let _ = evt_tx.send(LinkEvent::DirectPath(None));
                            let _ = evt_tx.send(LinkEvent::Note(format!("direct down: {reason}")));
                            for rec in unsent {
                                relay.send(rec);
                            }
                            if let Some(sess) = session.as_mut() {
                                if let Ok(plain) = encode_json(&json!({"t": "direct", "down": reason})) {
                                    relay.send(sess.seal(&plain));
                                }
                            }
                            pump_bulk(&mut session, &relay, &direct, direct_open, &mut bulk_queue);
                        }
                    }
                }
            }
        }
    }
}

async fn recv_direct(rx: &mut Option<mpsc::UnboundedReceiver<DirectEvent>>) -> Option<DirectEvent> {
    match rx.as_mut() {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn pump_bulk(
    session: &mut Option<Session>,
    relay: &RelayHandle,
    direct: &Option<DirectHandle>,
    direct_open: bool,
    bulk_queue: &mut VecDeque<Vec<u8>>,
) {
    let Some(sess) = session.as_mut() else {
        return;
    };
    while let Some(plain) = bulk_queue.pop_front() {
        let sealed = sess.seal(&plain);
        if direct_open {
            if let Some(d) = direct.as_ref() {
                d.send(sealed);
                // Pace one bulk record per RoomAvailable signal when direct is active.
                break;
            }
        }
        relay.send(sealed);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_wire_message(
    msg: &[u8],
    identity: &Identity,
    room: &[u8; 16],
    mode: &mut LinkMode,
    settled: &mut Option<SettledPairing>,
    session: &mut Option<Session>,
    answered_x: &mut Option<[u8; 32]>,
    relay: &RelayHandle,
    direct: &mut Option<DirectHandle>,
    direct_rx: &mut Option<mpsc::UnboundedReceiver<DirectEvent>>,
    direct_open: &mut bool,
    bulk_queue: &mut VecDeque<Vec<u8>>,
    enable_direct: bool,
    stun_servers: &[String],
    evt_tx: &mpsc::UnboundedSender<LinkEvent>,
) {
    if msg.first() == Some(&WIRE_HELLO) {
        let Some(h) = parse_hello(msg, room) else {
            return;
        };
        if h.role != ROLE_PHONE {
            return;
        }
        if let Some(done) = settled.as_ref() {
            if h.mode == MODE_PAIRING && h.ed == done.phone_ed {
                let o = answer(
                    identity,
                    ROLE_HOST,
                    MODE_PAIRING,
                    room,
                    done.secret.as_ref(),
                    &h.x,
                );
                relay.send(o.message);
            }
            return;
        }

        match mode {
            LinkMode::Inviting { secret, relay: rel } => {
                if h.mode != MODE_PAIRING || !proof_ok(secret, &h) {
                    warn!("phone in pairing room failed secret proof");
                    return;
                }
                let o = answer(identity, ROLE_HOST, MODE_PAIRING, room, None, &h.x);
                relay.send(o.message.clone());
                if complete(o, &h, ROLE_HOST, room, &h.ed, &identity.public()).is_none() {
                    return;
                }
                let paired = PairedPhone {
                    key_hex: hex_encode(&h.ed),
                    name: "Violet Phone".into(),
                    relay: rel.clone(),
                };
                *settled = Some(SettledPairing {
                    phone_ed: h.ed,
                    secret: None,
                });
                info!(phone = %paired.key_hex, "paired via host QR code");
                let _ = evt_tx.send(LinkEvent::Paired(paired));
            }
            LinkMode::Pairing(inv) => {
                if h.mode != MODE_PAIRING || h.ed != inv.key {
                    warn!("phone in pairing room does not match invitation key");
                    return;
                }
                let o = answer(
                    identity,
                    ROLE_HOST,
                    MODE_PAIRING,
                    room,
                    Some(&inv.secret),
                    &h.x,
                );
                relay.send(o.message.clone());
                if complete(o, &h, ROLE_HOST, room, &h.ed, &identity.public()).is_none() {
                    return;
                }
                let paired = PairedPhone {
                    key_hex: hex_encode(&inv.key),
                    name: inv.name.clone(),
                    relay: inv.relay.clone(),
                };
                *settled = Some(SettledPairing {
                    phone_ed: h.ed,
                    secret: Some(inv.secret),
                });
                info!(phone = %paired.key_hex, "paired via phone QR code");
                let _ = evt_tx.send(LinkEvent::Paired(paired));
            }
            LinkMode::Paired(phone) => {
                let Some(expected_ed) = hex_decode(&phone.key_hex) else {
                    return;
                };
                if h.mode != MODE_SESSION || h.ed.as_slice() != expected_ed.as_slice() {
                    return;
                }
                if session.is_some() && *answered_x == Some(h.x) {
                    return;
                }
                let o = answer(identity, ROLE_HOST, MODE_SESSION, room, None, &h.x);
                relay.send(o.message.clone());
                let Some(new_sess) = complete(o, &h, ROLE_HOST, room, &h.ed, &identity.public()) else {
                    return;
                };
                if session.is_some() {
                    *session = None;
                    bulk_queue.clear();
                    if let Some(d) = direct.take() {
                        d.stop();
                        *direct_rx = None;
                        *direct_open = false;
                        let _ = evt_tx.send(LinkEvent::DirectPath(None));
                    }
                    let _ = evt_tx.send(LinkEvent::Online(false));
                }
                *session = Some(new_sess);
                *answered_x = Some(h.x);
                let _ = evt_tx.send(LinkEvent::Online(true));
            }
        }
        return;
    }

    let Some(sess) = session.as_mut() else {
        return;
    };
    let Some(plain) = sess.open(msg) else {
        return;
    };
    let Some(rec) = decode_inbound(&plain) else {
        return;
    };

    if let InboundRecord::Json(ref val) = rec {
        if val.get("t").and_then(Value::as_str) == Some("direct") {
            handle_direct_json(
                val,
                sess,
                relay,
                direct,
                direct_rx,
                direct_open,
                enable_direct,
                stun_servers,
                evt_tx,
            );
            return;
        }
    }

    let _ = evt_tx.send(LinkEvent::Record(rec));
}

#[allow(clippy::too_many_arguments)]
fn handle_direct_json(
    val: &Value,
    sess: &mut Session,
    relay: &RelayHandle,
    direct: &mut Option<DirectHandle>,
    direct_rx: &mut Option<mpsc::UnboundedReceiver<DirectEvent>>,
    direct_open: &mut bool,
    enable_direct: bool,
    stun_servers: &[String],
    evt_tx: &mpsc::UnboundedSender<LinkEvent>,
) {
    if let Some(why) = val.get("down").and_then(Value::as_str) {
        if let Some(d) = direct.take() {
            d.stop();
        }
        *direct_rx = None;
        *direct_open = false;
        let _ = evt_tx.send(LinkEvent::DirectPath(None));
        let _ = evt_tx.send(LinkEvent::Note(format!("phone closed direct path: {why}")));
        return;
    }

    let Some(key_hex) = val.get("key").and_then(Value::as_str) else {
        return;
    };
    let Some(key_vec) = hex_decode(key_hex) else {
        return;
    };
    let Ok(key): Result<[u8; 32], _> = key_vec.try_into() else {
        return;
    };

    if let Some(d) = direct.take() {
        d.stop();
    }
    *direct_rx = None;
    *direct_open = false;

    if !enable_direct {
        if let Ok(plain) = encode_json(&json!({"t": "direct", "down": "direct path disabled"})) {
            relay.send(sess.seal(&plain));
        }
        return;
    }

    let cands: Vec<String> = val
        .get("cands")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();

    let (handle, rx) = DirectHandle::spawn(key, cands, stun_servers.to_vec());
    *direct = Some(handle);
    *direct_rx = Some(rx);
}
