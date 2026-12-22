use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use directories::ProjectDirs;
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};
use tokio::sync::Mutex;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use violet_ai::{AiProvider, ChatMessage, ChatRequest, ProviderConfig, Role};
use violet_proto::crypto::{hex_decode, hex_encode, Identity, Invitation};
use violet_proto::package::AppPackage;
use violet_proto::record::{InboundRecord, InstalledApp};
use violet_proto::session::{LinkEvent, PairedPhone, PhoneLink};
use violet_proto::DEFAULT_RELAY_URL;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub host_name: String,
    pub agent_name: String,
    pub seed_hex: String,
    #[serde(default)]
    pub phone: Option<PairedPhone>,
    #[serde(default)]
    pub provider: Option<ProviderConfig>,
}

impl Profile {
    fn identity(&self) -> Result<Identity, String> {
        let bytes = hex_decode(&self.seed_hex).ok_or("corrupt seed_hex in profile")?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "seed_hex must be exactly 32 bytes")?;
        Ok(Identity::from_seed(seed))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiChatMessage {
    pub id: String,
    pub who: String, // "user" | "agent" | "system"
    pub text: String,
    pub source: String, // "desktop" | "phone"
}

#[derive(Debug, Clone, Serialize)]
pub struct StatusSnapshot {
    pub host_name: String,
    pub agent_name: String,
    pub host_pubkey: String,
    pub phone: Option<PairedPhone>,
    pub provider: ProviderConfig,
    pub relay_connected: bool,
    pub phone_online: bool,
    pub direct_addr: Option<String>,
    pub phone_hello: Option<Value>,
    pub apps: Vec<InstalledApp>,
    pub messages: Vec<UiChatMessage>,
    pub logs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvitePayload {
    pub uri: String,
    pub qr_svg: String,
}

struct RuntimeState {
    profile_dir: PathBuf,
    profile: Profile,
    link: Option<PhoneLink>,
    relay_connected: bool,
    phone_online: bool,
    direct_addr: Option<String>,
    phone_hello: Option<Value>,
    apps: Vec<InstalledApp>,
    messages: Vec<UiChatMessage>,
    logs: Vec<String>,
    msg_seq: u64,
}

impl RuntimeState {
    fn effective_provider(&self) -> ProviderConfig {
        self.profile
            .provider
            .clone()
            .unwrap_or_else(|| ProviderConfig::ollama("llama3.2"))
    }

    fn build_ai(&self) -> Result<Box<dyn AiProvider>, String> {
        self.effective_provider().build().map_err(|e| e.to_string())
    }

    fn push_log(&mut self, line: impl Into<String>) {
        self.logs.push(line.into());
        if self.logs.len() > 80 {
            let excess = self.logs.len() - 80;
            self.logs.drain(0..excess);
        }
    }

    fn push_msg(&mut self, who: &str, text: String, source: &str) {
        self.msg_seq += 1;
        self.messages.push(UiChatMessage {
            id: format!("m-{}", self.msg_seq),
            who: who.to_string(),
            text,
            source: source.to_string(),
        });
    }

    fn snapshot(&self) -> StatusSnapshot {
        let host_pubkey = self
            .profile
            .identity()
            .map(|id| hex_encode(&id.public()))
            .unwrap_or_default();
        StatusSnapshot {
            host_name: self.profile.host_name.clone(),
            agent_name: self.profile.agent_name.clone(),
            host_pubkey,
            phone: self.profile.phone.clone(),
            provider: self.effective_provider(),
            relay_connected: self.relay_connected,
            phone_online: self.phone_online,
            direct_addr: self.direct_addr.clone(),
            phone_hello: self.phone_hello.clone(),
            apps: self.apps.clone(),
            messages: self.messages.clone(),
            logs: self.logs.clone(),
        }
    }
}

struct SharedState(Arc<Mutex<RuntimeState>>);

fn default_profile_dir() -> PathBuf {
    ProjectDirs::from("org", "VioletWin", "VioletWin")
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".violet-win"))
}

fn load_or_create_profile(dir: &Path) -> Result<Profile, String> {
    let path = dir.join("profile.json");
    if path.exists() {
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        return serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()));
    }
    let id = Identity::generate();
    let host_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows PC".into());
    let profile = Profile {
        host_name,
        agent_name: "Violet".into(),
        seed_hex: hex_encode(&id.seed()),
        phone: None,
        provider: Some(ProviderConfig::ollama("llama3.2")),
    };
    save_profile(dir, &profile)?;
    Ok(profile)
}

fn save_profile(dir: &Path, profile: &Profile) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let path = dir.join("profile.json");
    let json = serde_json::to_string_pretty(profile).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

fn emit_snapshot(app: &AppHandle, snap: &StatusSnapshot) {
    let _ = app.emit("violet://state", snap);
}

fn spawn_link_listener(
    app: AppHandle,
    shared: Arc<Mutex<RuntimeState>>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<LinkEvent>,
) {
    tokio::spawn(async move {
        let mut phone_hello_seen = false;
        while let Some(ev) = rx.recv().await {
            match ev {
                LinkEvent::RelayConnected(up) => {
                    let mut st = shared.lock().await;
                    st.relay_connected = up;
                    st.push_log(if up {
                        "Relay connected".to_string()
                    } else {
                        "Relay disconnected".to_string()
                    });
                    emit_snapshot(&app, &st.snapshot());
                }
                LinkEvent::Paired(phone) => {
                    let should_reconnect = {
                        let mut st = shared.lock().await;
                        st.push_log(format!("Paired with {} ({})", phone.name, &phone.key_hex[..12]));
                        st.profile.phone = Some(phone.clone());
                        if let Err(e) = save_profile(&st.profile_dir, &st.profile) {
                            st.push_log(format!("Failed to save profile: {e}"));
                        }
                        emit_snapshot(&app, &st.snapshot());
                        st.profile.identity().ok()
                    };
                    // Give the pairing HELLO answer a brief moment to flush, then switch to session room.
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    if let Some(id) = should_reconnect {
                        let mut st = shared.lock().await;
                        if let Some(old) = st.link.take() {
                            old.stop();
                        }
                        if let Some((link, new_rx)) = PhoneLink::connect(id, phone, true) {
                            st.link = Some(link);
                            st.push_log("Connecting to paired phone session room...");
                            emit_snapshot(&app, &st.snapshot());
                            spawn_link_listener(app.clone(), shared.clone(), new_rx);
                        }
                    }
                    return;
                }
                LinkEvent::Online(up) => {
                    let mut st = shared.lock().await;
                    st.phone_online = up;
                    if !up {
                        st.direct_addr = None;
                        phone_hello_seen = false;
                    }
                    st.push_log(if up {
                        "Encrypted session established with phone".to_string()
                    } else {
                        "Phone went offline".to_string()
                    });
                    emit_snapshot(&app, &st.snapshot());
                }
                LinkEvent::DirectPath(addr) => {
                    let mut st = shared.lock().await;
                    st.direct_addr = addr.clone();
                    st.push_log(match addr {
                        Some(a) => format!("Direct UDP path active ({a})"),
                        None => "Switched back to relay path".to_string(),
                    });
                    emit_snapshot(&app, &st.snapshot());
                }
                LinkEvent::Note(note) => {
                    let mut st = shared.lock().await;
                    st.push_log(note);
                    emit_snapshot(&app, &st.snapshot());
                }
                LinkEvent::Record(InboundRecord::Json(val)) => {
                    let t = val.get("t").and_then(Value::as_str).unwrap_or("");
                    match t {
                        "hello" => {
                            let mut st = shared.lock().await;
                            st.phone_hello = Some(val.clone());
                            if !phone_hello_seen {
                                phone_hello_seen = true;
                                let hello = json!({
                                    "t": "hello",
                                    "name": st.profile.host_name,
                                    "agent_name": st.profile.agent_name,
                                    "llm": true,
                                    "typed_status": true,
                                });
                                if let Some(link) = st.link.as_ref() {
                                    let _ = link.send_json(&hello);
                                    let _ = link.send_json(&json!({ "t": "apps" }));
                                }
                            }
                            emit_snapshot(&app, &st.snapshot());
                        }
                        "apps" => {
                            let mut st = shared.lock().await;
                            if let Some(arr) = val.get("apps") {
                                if let Ok(parsed) = serde_json::from_value::<Vec<InstalledApp>>(arr.clone()) {
                                    st.apps = parsed;
                                }
                            }
                            emit_snapshot(&app, &st.snapshot());
                        }
                        "installed" => {
                            let mut st = shared.lock().await;
                            let name = val.get("name").and_then(Value::as_str).unwrap_or("app");
                            let ok = val.get("ok").and_then(Value::as_bool).unwrap_or(false);
                            st.push_log(if ok {
                                format!("Installed `{name}` on phone")
                            } else {
                                format!(
                                    "Install of `{name}` failed: {}",
                                    val.get("error").and_then(Value::as_str).unwrap_or("unknown")
                                )
                            });
                            if ok {
                                if let Some(link) = st.link.as_ref() {
                                    let _ = link.send_json(&json!({ "t": "apps" }));
                                }
                            }
                            emit_snapshot(&app, &st.snapshot());
                        }
                        "typed" => {
                            let text = val
                                .get("text")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let conv_id = val.get("conversation_id").cloned();
                            let msg_id = val.get("message_id").cloned();
                            let ai_and_history = {
                                let mut st = shared.lock().await;
                                st.push_msg("user", text.clone(), "phone");
                                if let Some(link) = st.link.as_ref() {
                                    let _ = link.send_json(&json!({
                                        "t": "typed_status",
                                        "conversation_id": conv_id,
                                        "message_id": msg_id,
                                        "status": "accepted",
                                    }));
                                    let _ = link.send_json(&json!({
                                        "t": "state",
                                        "state": "thinking",
                                        "conversation_id": conv_id,
                                    }));
                                }
                                let history = build_chat_history(&st.messages);
                                let provider = st.build_ai();
                                emit_snapshot(&app, &st.snapshot());
                                (provider, history)
                            };

                            let (provider_res, history) = ai_and_history;
                            let reply_res = match provider_res {
                                Ok(ai) => {
                                    ai.complete(ChatRequest {
                                        system: Some(
                                            "You are Violet, a concise and helpful mobile OS assistant."
                                                .into(),
                                        ),
                                        messages: history,
                                        max_tokens: Some(1024),
                                        json_schema: None,
                                    })
                                    .await
                                    .map(|r| r.text)
                                    .map_err(|e| e.to_string())
                                }
                                Err(e) => Err(e),
                            };

                            let mut st = shared.lock().await;
                            match reply_res {
                                Ok(reply) => {
                                    st.push_msg("agent", reply.clone(), "phone");
                                    if let Some(link) = st.link.as_ref() {
                                        let _ = link.send_json(&json!({
                                            "t": "transcript",
                                            "who": "agent",
                                            "text": reply,
                                            "final": true,
                                            "conversation_id": conv_id,
                                            "message_id": msg_id,
                                        }));
                                        let _ = link.send_json(&json!({
                                            "t": "state",
                                            "state": "listening",
                                            "conversation_id": conv_id,
                                        }));
                                    }
                                }
                                Err(err) => {
                                    st.push_log(format!("AI error: {err}"));
                                    if let Some(link) = st.link.as_ref() {
                                        let _ = link.send_json(&json!({
                                            "t": "typed_status",
                                            "conversation_id": conv_id,
                                            "message_id": msg_id,
                                            "status": "error",
                                            "error": err,
                                        }));
                                    }
                                }
                            }
                            emit_snapshot(&app, &st.snapshot());
                        }
                        "llm" => {
                            let id = val.get("id").cloned().unwrap_or(Value::Null);
                            let prompt = val
                                .get("prompt")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let system = val
                                .get("system")
                                .and_then(Value::as_str)
                                .map(ToString::to_string);
                            let schema = val.get("schema").cloned();
                            let max_tokens = val
                                .get("max_tokens")
                                .and_then(Value::as_u64)
                                .map(|n| n as u32);
                            let provider_res = { shared.lock().await.build_ai() };
                            let res = match provider_res {
                                Ok(ai) => ai
                                    .complete(ChatRequest {
                                        system,
                                        messages: vec![ChatMessage {
                                            role: Role::User,
                                            content: prompt,
                                        }],
                                        max_tokens,
                                        json_schema: schema,
                                    })
                                    .await
                                    .map_err(|e| e.to_string()),
                                Err(e) => Err(e),
                            };
                            let st = shared.lock().await;
                            if let Some(link) = st.link.as_ref() {
                                match res {
                                    Ok(resp) => {
                                        let _ = link.send_json(&json!({
                                            "t": "llm_result",
                                            "id": id,
                                            "ok": true,
                                            "text": resp.text,
                                            "json": resp.json,
                                            "model": resp.model,
                                        }));
                                    }
                                    Err(err) => {
                                        let _ = link.send_json(&json!({
                                            "t": "llm_result",
                                            "id": id,
                                            "ok": false,
                                            "code": "failed",
                                            "error": err,
                                        }));
                                    }
                                }
                            }
                        }
                        _ => {
                            info!(kind = %t, "unhandled json record from phone");
                        }
                    }
                }
                LinkEvent::Record(_) => {}
            }
        }
    });
}

fn build_chat_history(msgs: &[UiChatMessage]) -> Vec<ChatMessage> {
    msgs.iter()
        .filter_map(|m| match m.who.as_str() {
            "user" => Some(ChatMessage {
                role: Role::User,
                content: m.text.clone(),
            }),
            "agent" => Some(ChatMessage {
                role: Role::Assistant,
                content: m.text.clone(),
            }),
            _ => None,
        })
        .collect()
}

#[tauri::command]
async fn get_status(state: State<'_, SharedState>) -> Result<StatusSnapshot, String> {
    let st = state.0.lock().await;
    Ok(st.snapshot())
}

#[tauri::command]
async fn start_invite(
    app: AppHandle,
    state: State<'_, SharedState>,
    relay: Option<String>,
) -> Result<InvitePayload, String> {
    let relay_url = relay
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY_URL.to_string());
    let mut st = state.0.lock().await;
    if let Some(old) = st.link.take() {
        old.stop();
    }
    st.relay_connected = false;
    st.phone_online = false;
    st.direct_addr = None;

    let id = st.profile.identity()?;
    let (uri, link, rx) = PhoneLink::invite(id, relay_url, st.profile.host_name.clone(), true);
    let qr_svg = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M)
        .map_err(|e| e.to_string())?
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .dark_color(svg::Color("#18181b"))
        .light_color(svg::Color("#ffffff"))
        .quiet_zone(true)
        .build();

    st.link = Some(link);
    st.push_log("Showing pairing QR code; waiting for phone...");
    emit_snapshot(&app, &st.snapshot());
    drop(st);

    spawn_link_listener(app, state.0.clone(), rx);
    Ok(InvitePayload { uri, qr_svg })
}

#[tauri::command]
async fn pair_with_code(
    app: AppHandle,
    state: State<'_, SharedState>,
    code: String,
) -> Result<(), String> {
    let inv = Invitation::parse(&code)
        .ok_or_else(|| "Invalid pairing URI (expected violet-agent:1?...)".to_string())?;
    let mut st = state.0.lock().await;
    if let Some(old) = st.link.take() {
        old.stop();
    }
    let id = st.profile.identity()?;
    let (link, rx) = PhoneLink::pair(id, inv, true);
    st.link = Some(link);
    st.push_log("Joining phone pairing room...");
    emit_snapshot(&app, &st.snapshot());
    drop(st);

    spawn_link_listener(app, state.0.clone(), rx);
    Ok(())
}

#[tauri::command]
async fn connect_phone(app: AppHandle, state: State<'_, SharedState>) -> Result<(), String> {
    let mut st = state.0.lock().await;
    let Some(phone) = st.profile.phone.clone() else {
        return Err("No paired phone yet. Pair a phone first.".into());
    };
    if let Some(old) = st.link.take() {
        old.stop();
    }
    let id = st.profile.identity()?;
    let (link, rx) = PhoneLink::connect(id, phone, true)
        .ok_or_else(|| "Stored phone key is invalid".to_string())?;
    st.link = Some(link);
    st.push_log("Connecting to paired phone...");
    emit_snapshot(&app, &st.snapshot());
    drop(st);

    spawn_link_listener(app, state.0.clone(), rx);
    Ok(())
}

#[tauri::command]
async fn disconnect_phone(app: AppHandle, state: State<'_, SharedState>) -> Result<(), String> {
    let mut st = state.0.lock().await;
    if let Some(old) = st.link.take() {
        old.stop();
    }
    st.relay_connected = false;
    st.phone_online = false;
    st.direct_addr = None;
    st.push_log("Disconnected from phone");
    emit_snapshot(&app, &st.snapshot());
    Ok(())
}

#[tauri::command]
async fn unpair_phone(app: AppHandle, state: State<'_, SharedState>) -> Result<(), String> {
    let mut st = state.0.lock().await;
    if let Some(link) = st.link.as_ref() {
        let _ = link.send_json(&json!({ "t": "unpair" }));
    }
    if let Some(old) = st.link.take() {
        old.stop();
    }
    st.profile.phone = None;
    st.relay_connected = false;
    st.phone_online = false;
    st.direct_addr = None;
    st.apps.clear();
    save_profile(&st.profile_dir, &st.profile)?;
    st.push_log("Unpaired phone");
    emit_snapshot(&app, &st.snapshot());
    Ok(())
}

#[tauri::command]
async fn configure_ai(
    app: AppHandle,
    state: State<'_, SharedState>,
    provider: ProviderConfig,
) -> Result<StatusSnapshot, String> {
    let mut st = state.0.lock().await;
    st.profile.provider = Some(provider);
    save_profile(&st.profile_dir, &st.profile)?;
    st.push_log("Updated AI provider configuration");
    let snap = st.snapshot();
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
async fn send_chat(
    app: AppHandle,
    state: State<'_, SharedState>,
    text: String,
) -> Result<StatusSnapshot, String> {
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        return Err("Message is empty".into());
    }

    let (provider_res, history) = {
        let mut st = state.0.lock().await;
        st.push_msg("user", trimmed, "desktop");
        let history = build_chat_history(&st.messages);
        let provider = st.build_ai();
        emit_snapshot(&app, &st.snapshot());
        (provider, history)
    };

    let ai = provider_res?;
    let resp = ai
        .complete(ChatRequest {
            system: Some("You are Violet, a concise and helpful VioletOS companion assistant.".into()),
            messages: history,
            max_tokens: Some(1024),
            json_schema: None,
        })
        .await
        .map_err(|e| e.to_string())?;

    let mut st = state.0.lock().await;
    st.push_msg("agent", resp.text.clone(), "desktop");
    if st.phone_online {
        if let Some(link) = st.link.as_ref() {
            let _ = link.send_json(&json!({
                "t": "transcript",
                "who": "agent",
                "text": resp.text,
                "final": true,
            }));
        }
    }
    let snap = st.snapshot();
    emit_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
async fn refresh_apps(state: State<'_, SharedState>) -> Result<(), String> {
    let st = state.0.lock().await;
    let Some(link) = st.link.as_ref() else {
        return Err("Not connected to phone".into());
    };
    link.send_json(&json!({ "t": "apps" }))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn open_app(state: State<'_, SharedState>, name: String) -> Result<(), String> {
    let st = state.0.lock().await;
    let Some(link) = st.link.as_ref() else {
        return Err("Not connected to phone".into());
    };
    link.send_json(&json!({ "t": "open", "name": name }))
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn install_app(
    app: AppHandle,
    state: State<'_, SharedState>,
    name: String,
    title: String,
    file_path: String,
    manifest: Option<String>,
) -> Result<(), String> {
    let bytes = fs::read(&file_path).map_err(|e| format!("Failed to read {file_path}: {e}"))?;
    let manifest_clean = manifest.filter(|m| !m.trim().is_empty());
    let pkg = AppPackage::build(&name, &title, &bytes, manifest_clean.as_deref());

    let mut st = state.0.lock().await;
    let Some(link) = st.link.as_ref() else {
        return Err("Not connected to phone".into());
    };
    for rec in pkg.to_records(Some(&format!("desktop-{}", pkg.name))) {
        link.send_raw(rec, true);
    }
    st.push_log(format!(
        "Streaming `{}` ({} B on wire, deflated={})",
        pkg.name,
        pkg.wire_bytes.len(),
        pkg.deflated
    ));
    emit_snapshot(&app, &st.snapshot());
    Ok(())
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let profile_dir = default_profile_dir();
    let profile = load_or_create_profile(&profile_dir).unwrap_or_else(|e| {
        error!("failed to load profile: {e}");
        let id = Identity::generate();
        Profile {
            host_name: "Windows PC".into(),
            agent_name: "Violet".into(),
            seed_hex: hex_encode(&id.seed()),
            phone: None,
            provider: Some(ProviderConfig::ollama("llama3.2")),
        }
    });

    let shared = Arc::new(Mutex::new(RuntimeState {
        profile_dir,
        profile,
        link: None,
        relay_connected: false,
        phone_online: false,
        direct_addr: None,
        phone_hello: None,
        apps: Vec::new(),
        messages: Vec::new(),
        logs: vec!["VioletWin ready".to_string()],
        msg_seq: 0,
    }));

    tauri::Builder::default()
        .manage(SharedState(shared.clone()))
        .setup(move |app| {
            // Auto-connect on startup if a phone is already paired.
            let handle = app.handle().clone();
            let shared_boot = shared.clone();
            tauri::async_runtime::spawn(async move {
                let mut st = shared_boot.lock().await;
                if let (Some(phone), Ok(id)) = (st.profile.phone.clone(), st.profile.identity()) {
                    if let Some((link, rx)) = PhoneLink::connect(id, phone, true) {
                        st.link = Some(link);
                        st.push_log("Auto-connecting to paired phone...");
                        emit_snapshot(&handle, &st.snapshot());
                        drop(st);
                        spawn_link_listener(handle, shared_boot, rx);
                    }
                }
            });
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
                info!(
                    visible = ?win.is_visible(),
                    position = ?win.outer_position(),
                    "VioletWin window ready"
                );
            } else {
                error!("main webview window not found");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_status,
            start_invite,
            pair_with_code,
            connect_phone,
            disconnect_phone,
            unpair_phone,
            configure_ai,
            send_chat,
            refresh_apps,
            open_app,
            install_app,
        ])
        .run(tauri::generate_context!())
        .expect("error while running VioletWin desktop app");
}
