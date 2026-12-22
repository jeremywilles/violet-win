//! Local profile storage for host identity and paired phone metadata.
//!
//! Stores profile state in `%APPDATA%\VioletWin\profile.json` (or an explicit
//! `--profile-dir` override for multi-phone / emulator testing).
//!
//! TODO: Move the 32-byte Ed25519 private seed into Windows Credential Manager
//! / DPAPI (via the `keyring` crate) for production builds.

use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use violet_proto::crypto::{hex_decode, hex_encode, Identity};
use violet_proto::session::PairedPhone;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub host_name: String,
    pub agent_name: String,
    pub seed_hex: String,
    #[serde(default)]
    pub phone: Option<PairedPhone>,
}

impl Profile {
    pub fn identity(&self) -> Result<Identity, String> {
        let bytes = hex_decode(&self.seed_hex).ok_or("corrupt seed_hex in profile")?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "seed_hex must be exactly 32 bytes")?;
        Ok(Identity::from_seed(seed))
    }
}

pub fn default_profile_dir() -> PathBuf {
    ProjectDirs::from("org", "VioletWin", "VioletWin")
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".violet-win"))
}

pub fn profile_path(dir: &Path) -> PathBuf {
    dir.join("profile.json")
}

pub fn load_or_create(dir: &Path) -> Result<Profile, String> {
    let path = profile_path(dir);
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
    };
    save(dir, &profile)?;
    Ok(profile)
}

pub fn save(dir: &Path, profile: &Profile) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let path = profile_path(dir);
    let json = serde_json::to_string_pretty(profile).map_err(|e| e.to_string())?;
    fs::write(&path, json).map_err(|e| format!("write {}: {e}", path.display()))
}
