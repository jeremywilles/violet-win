//! Chariot relay client (`docs/agent-protocol.md` / `Relay.swift`):
//! connects via WebSocket (`GET /v1/pipe/ROOM?role=mac`) and automatically falls
//! back to HTTP long-polling (`POST /v1/send` + `GET /v1/recv`) when a proxy
//! refuses WebSocket upgrades.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use tracing::{debug, info, warn};

use crate::crypto::{hex_encode, random_bytes};

const MAX_POLL_POST_BYTES: usize = 512 * 1024;
const USER_AGENT: &str = "VioletAgent-Win/0.1";

#[derive(Debug, Clone)]
pub enum RelayEvent {
    Connected,
    PeerUp,
    PeerDown,
    Message(Vec<u8>),
    Lost(String),
}

/// Handle to a background relay connection task.
pub struct RelayHandle {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
}

impl RelayHandle {
    pub fn spawn(
        relay_url: String,
        room: [u8; 16],
        role: &'static str,
    ) -> (Self, mpsc::UnboundedReceiver<RelayEvent>) {
        let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (evt_tx, evt_rx) = mpsc::unbounded_channel::<RelayEvent>();
        let room_hex = hex_encode(&room);
        let task = tokio::spawn(run_relay_loop(relay_url, room_hex, role, out_rx, evt_tx));
        (Self { tx: out_tx, task }, evt_rx)
    }

    pub fn send(&self, payload: Vec<u8>) -> bool {
        self.tx.send(payload).is_ok()
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

fn to_http_base(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        trimmed.to_string()
    }
}

fn to_ws_url(http_base: &str, path: &str) -> String {
    let full = format!("{http_base}{path}");
    if let Some(rest) = full.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = full.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        full
    }
}

fn dispatch_control(text: &str, evt_tx: &mpsc::UnboundedSender<RelayEvent>) {
    if text.contains("\"up\"") {
        let _ = evt_tx.send(RelayEvent::PeerUp);
    }
    if text.contains("\"down\"") {
        let _ = evt_tx.send(RelayEvent::PeerDown);
    }
}

async fn run_relay_loop(
    relay_url: String,
    room_hex: String,
    role: &'static str,
    mut out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    evt_tx: mpsc::UnboundedSender<RelayEvent>,
) {
    let http_base = to_http_base(&relay_url);
    let mut use_polling = false;
    let mut backoff_secs = 1u64;

    let http_client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .build()
        .expect("reqwest client");

    loop {
        if !use_polling {
            let ws_url = to_ws_url(&http_base, &format!("/v1/pipe/{room_hex}?role={role}"));
            debug!(url = %ws_url, "connecting to Violet relay via WebSocket");
            match run_ws_once(&ws_url, &mut out_rx, &evt_tx).await {
                WsOutcome::RefusedUpgrade(code) => {
                    info!(status = code, "relay refused WebSocket upgrade; switching to HTTP polling");
                    use_polling = true;
                    backoff_secs = 1;
                    continue;
                }
                WsOutcome::Closed(reason, was_connected) => {
                    if was_connected {
                        backoff_secs = 1;
                    }
                    let _ = evt_tx.send(RelayEvent::Lost(reason));
                }
                WsOutcome::Shutdown => return,
            }
        } else {
            debug!(base = %http_base, "connecting to Violet relay via HTTP long-poll");
            match run_poll_once(&http_client, &http_base, &room_hex, role, &mut out_rx, &evt_tx).await {
                PollOutcome::Lost(reason, was_connected) => {
                    if was_connected {
                        backoff_secs = 1;
                    }
                    let _ = evt_tx.send(RelayEvent::Lost(reason));
                }
                PollOutcome::Shutdown => return,
            }
        }

        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

enum WsOutcome {
    RefusedUpgrade(u16),
    Closed(String, bool),
    Shutdown,
}

async fn run_ws_once(
    ws_url: &str,
    out_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    evt_tx: &mpsc::UnboundedSender<RelayEvent>,
) -> WsOutcome {
    let mut req = match ws_url.into_client_request() {
        Ok(r) => r,
        Err(e) => return WsOutcome::Closed(format!("invalid ws url: {e}"), false),
    };
    req.headers_mut()
        .insert("User-Agent", HeaderValue::from_static(USER_AGENT));

    let ws_stream = match tokio_tungstenite::connect_async(req).await {
        Ok((stream, _resp)) => stream,
        Err(WsError::Http(resp)) if resp.status().as_u16() != 101 => {
            return WsOutcome::RefusedUpgrade(resp.status().as_u16());
        }
        Err(e) => return WsOutcome::Closed(e.to_string(), false),
    };

    let _ = evt_tx.send(RelayEvent::Connected);
    let (mut sink, mut stream) = ws_stream.split();
    let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
    ping_interval.tick().await; // skip immediate tick

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if let Err(e) = sink.send(Message::Ping(Vec::new())).await {
                    return WsOutcome::Closed(format!("ping failed: {e}"), true);
                }
            }
            maybe_out = out_rx.recv() => {
                match maybe_out {
                    Some(data) => {
                        if let Err(e) = sink.send(Message::Binary(data)).await {
                            return WsOutcome::Closed(format!("ws send failed: {e}"), true);
                        }
                    }
                    None => return WsOutcome::Shutdown,
                }
            }
            maybe_in = stream.next() => {
                match maybe_in {
                    Some(Ok(Message::Binary(data))) => {
                        let _ = evt_tx.send(RelayEvent::Message(data));
                    }
                    Some(Ok(Message::Text(text))) => {
                        dispatch_control(&text, evt_tx);
                    }
                    Some(Ok(Message::Ping(p))) => {
                        let _ = sink.send(Message::Pong(p)).await;
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) => {
                        return WsOutcome::Closed("closed by relay".into(), true);
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(e)) => {
                        return WsOutcome::Closed(e.to_string(), true);
                    }
                    None => {
                        return WsOutcome::Closed("stream ended".into(), true);
                    }
                }
            }
        }
    }
}

enum PollOutcome {
    Lost(String, bool),
    Shutdown,
}

async fn post_with_retries(
    client: &reqwest::Client,
    url: &str,
    body: Vec<u8>,
) -> Result<(), String> {
    for attempt in 0..6u64 {
        let resp = client
            .post(url)
            .timeout(Duration::from_secs(10))
            .body(body.clone())
            .send()
            .await;
        match resp {
            Ok(r) if r.status().as_u16() == 200 => return Ok(()),
            Ok(r) => {
                let code = r.status().as_u16();
                if code >= 500 && code != 501 && attempt < 5 {
                    tokio::time::sleep(Duration::from_millis(300 * (attempt + 1))).await;
                    continue;
                }
                return Err(format!("relay POST returned {code}"));
            }
            Err(e) => {
                if attempt < 5 {
                    tokio::time::sleep(Duration::from_millis(300 * (attempt + 1))).await;
                    continue;
                }
                return Err(format!("relay POST error: {e}"));
            }
        }
    }
    Err("relay POST exhausted retries".into())
}

async fn run_poll_once(
    client: &reqwest::Client,
    http_base: &str,
    room_hex: &str,
    role: &'static str,
    out_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
    evt_tx: &mpsc::UnboundedSender<RelayEvent>,
) -> PollOutcome {
    let poll_id = hex_encode(&random_bytes::<8>());
    let send_url = format!("{http_base}/v1/send/{room_hex}?role={role}&id={poll_id}");
    let recv_url = format!("{http_base}/v1/recv/{room_hex}?role={role}&id={poll_id}");

    // Empty initial POST registers this poll ID in the room.
    if let Err(e) = post_with_retries(client, &send_url, Vec::new()).await {
        return PollOutcome::Lost(e, false);
    }
    let _ = evt_tx.send(RelayEvent::Connected);

    let (err_tx, mut err_rx) = mpsc::unbounded_channel::<String>();

    // Spawn long-poll receiver task.
    let recv_client = client.clone();
    let recv_evt = evt_tx.clone();
    let recv_err = err_tx.clone();
    let recv_task = tokio::spawn(async move {
        let mut misses = 0u32;
        loop {
            match recv_client
                .get(&recv_url)
                .timeout(Duration::from_secs(15))
                .send()
                .await
            {
                Ok(r) => {
                    let code = r.status().as_u16();
                    if code >= 500 && code != 501 {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        continue;
                    }
                    if code != 200 {
                        let _ = recv_err.send(format!("relay poll answered {code}"));
                        return;
                    }
                    match r.bytes().await {
                        Ok(bytes) => {
                            misses = 0;
                            let b = bytes.as_ref();
                            let mut at = 0;
                            while at + 5 <= b.len() {
                                let kind = b[at];
                                let len = u32::from_be_bytes([
                                    b[at + 1],
                                    b[at + 2],
                                    b[at + 3],
                                    b[at + 4],
                                ]) as usize;
                                if at + 5 + len > b.len() {
                                    break;
                                }
                                let payload = &b[at + 5..at + 5 + len];
                                if kind == 1 {
                                    let text = String::from_utf8_lossy(payload);
                                    dispatch_control(&text, &recv_evt);
                                } else if kind == 2 && !payload.is_empty() {
                                    let _ = recv_evt.send(RelayEvent::Message(payload.to_vec()));
                                }
                                at += 5 + len;
                            }
                        }
                        Err(e) => {
                            misses += 1;
                            if misses >= 4 {
                                let _ = recv_err.send(format!("poll read error: {e}"));
                                return;
                            }
                            tokio::time::sleep(Duration::from_millis(250)).await;
                        }
                    }
                }
                Err(e) => {
                    misses += 1;
                    if misses >= 4 {
                        let _ = recv_err.send(format!("poll timeout/error: {e}"));
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    });

    // Sender loop coalesces bursts into <= 512 KiB POSTs.
    let outcome = loop {
        tokio::select! {
            maybe_err = err_rx.recv() => {
                let msg = maybe_err.unwrap_or_else(|| "poll receiver stopped".into());
                break PollOutcome::Lost(msg, true);
            }
            maybe_out = out_rx.recv() => {
                let first = match maybe_out {
                    Some(d) => d,
                    None => break PollOutcome::Shutdown,
                };
                let mut batch = Vec::with_capacity(first.len() + 5);
                append_poll_frame(&mut batch, &first);

                // Briefly drain any already-queued frames up to MAX_POLL_POST_BYTES.
                while batch.len() < MAX_POLL_POST_BYTES {
                    match out_rx.try_recv() {
                        Ok(next) => {
                            if !batch.is_empty() && batch.len() + 5 + next.len() > MAX_POLL_POST_BYTES {
                                // Send current batch first, then send `next` right after.
                                if let Err(e) = post_with_retries(client, &send_url, batch).await {
                                    warn!(error = %e, "poll send failed");
                                    recv_task.abort();
                                    return PollOutcome::Lost(e, true);
                                }
                                batch = Vec::with_capacity(next.len() + 5);
                            }
                            append_poll_frame(&mut batch, &next);
                        }
                        Err(_) => break,
                    }
                }

                if let Err(e) = post_with_retries(client, &send_url, batch).await {
                    break PollOutcome::Lost(e, true);
                }
            }
        }
    };

    recv_task.abort();
    outcome
}

fn append_poll_frame(out: &mut Vec<u8>, payload: &[u8]) {
    out.push(2);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}
