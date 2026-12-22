//! Persistent state and virtual `/apps` storage for the mock VioletOS handset.

use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use violet_proto::crypto::{hex_decode, hex_encode, Identity};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedHost {
    pub key_hex: String,
    pub name: String,
    pub relay: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VirtualApp {
    pub name: String,
    pub title: String,
    pub bytes: u64,
    #[serde(default)]
    pub manifest: Option<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MockPhoneState {
    pub device_name: String,
    pub seed_hex: String,
    #[serde(default)]
    pub host: Option<PairedHost>,
    #[serde(default)]
    pub apps: Vec<VirtualApp>,
    #[serde(default)]
    pub conversation_id: String,
}

impl MockPhoneState {
    pub fn identity(&self) -> Result<Identity, String> {
        let bytes = hex_decode(&self.seed_hex).ok_or("corrupt seed_hex")?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| "seed must be 32 bytes")?;
        Ok(Identity::from_seed(seed))
    }

    pub fn host_key(&self) -> Option<[u8; 32]> {
        let host = self.host.as_ref()?;
        hex_decode(&host.key_hex)?.try_into().ok()
    }
}

pub fn default_state_dir() -> PathBuf {
    ProjectDirs::from("org", "VioletWin", "VioletWin")
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".violet-win"))
}

pub fn load_or_create(dir: &Path, device_name: Option<&str>) -> Result<MockPhoneState, String> {
    let path = dir.join("mock-phone.json");
    if path.exists() {
        let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let mut st: MockPhoneState =
            serde_json::from_str(&raw).map_err(|e| format!("parse {}: {e}", path.display()))?;
        if let Some(name) = device_name {
            st.device_name = name.to_string();
        }
        return Ok(st);
    }

    let id = Identity::generate();
    let conv_id = hex_encode(&violet_proto::crypto::random_bytes::<16>());
    let state = MockPhoneState {
        device_name: device_name.unwrap_or("Moto G Play (Sim)").to_string(),
        seed_hex: hex_encode(&id.seed()),
        host: None,
        apps: default_apps(),
        conversation_id: conv_id,
    };
    save(dir, &state)?;
    Ok(state)
}

pub fn save(dir: &Path, state: &MockPhoneState) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let path = dir.join("mock-phone.json");
    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}

pub fn save_installed_payload(dir: &Path, app_name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let apps_dir = dir.join("mock-apps");
    fs::create_dir_all(&apps_dir).map_err(|e| format!("mkdir {}: {e}", apps_dir.display()))?;
    let out = apps_dir.join(app_name);
    fs::write(&out, bytes).map_err(|e| format!("write {}: {e}", out.display()))?;
    Ok(out)
}

/// Strip an optional `manifest_bytes || (u16 LE len) || b"VMF1"` footer per `docs/agent-protocol.md`.
pub fn extract_vmf1_manifest(payload: &[u8]) -> (&[u8], Option<String>) {
    if payload.len() >= 6 && &payload[payload.len() - 4..] == b"VMF1" {
        let len_pos = payload.len() - 6;
        let mlen = u16::from_le_bytes([payload[len_pos], payload[len_pos + 1]]) as usize;
        if mlen <= len_pos {
            let start = len_pos - mlen;
            let manifest = String::from_utf8_lossy(&payload[start..len_pos]).into_owned();
            return (&payload[..start], Some(manifest));
        }
    }
    (payload, None)
}

fn default_apps() -> Vec<VirtualApp> {
    vec![
        VirtualApp {
            name: "home".into(),
            title: "Home".into(),
            bytes: 184_320,
            manifest: Some("caps: system".into()),
            sha256: String::new(),
            builtin: true,
        },
        VirtualApp {
            name: "ladybird".into(),
            title: "Ladybird Browser".into(),
            bytes: 1_245_184,
            manifest: Some("caps: net".into()),
            sha256: String::new(),
            builtin: true,
        },
        VirtualApp {
            name: "bitchat".into(),
            title: "Bitchat".into(),
            bytes: 312_000,
            manifest: Some("caps: net bluetooth".into()),
            sha256: String::new(),
            builtin: true,
        },
        VirtualApp {
            name: "settings".into(),
            title: "Settings".into(),
            bytes: 142_000,
            manifest: Some("caps: system".into()),
            sha256: String::new(),
            builtin: true,
        },
    ]
}
