mod store;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use qrcode::render::unicode;
use qrcode::{EcLevel, QrCode};
use serde_json::{json, Value};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use violet_ai::{AiProvider, ChatMessage, ChatRequest, ProviderConfig, Role};
use violet_proto::crypto::{hex_encode, Invitation};
use violet_proto::package::AppPackage;
use violet_proto::record::InboundRecord;
use violet_proto::session::{LinkEvent, PhoneLink};
use violet_proto::DEFAULT_RELAY_URL;

#[derive(Parser, Debug)]
#[command(name = "violet", about = "Open Rust companion for VioletOS on Windows")]
struct Cli {
    /// Override profile directory (useful for QEMU emulator or multiple handsets)
    #[arg(long, env = "VIOLET_PROFILE_DIR")]
    profile_dir: Option<PathBuf>,

    /// Disable direct UDP hole-punching and stay on the relay
    #[arg(long)]
    no_direct: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Debug, ValueEnum)]
enum ProviderKind {
    Openai,
    Ollama,
    Anthropic,
    Codex,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print this PC's Ed25519 public key and paired phone info
    Whoami,

    /// Pair with a VioletOS phone (displays a QR code, or accepts `--code <URI>`)
    Pair {
        /// Relay URL to advertise when showing a QR code
        #[arg(long, env = "VIOLET_AGENT_RELAY", default_value = DEFAULT_RELAY_URL)]
        relay: String,

        /// Paste a phone's `violet-agent:1?...` URI instead of showing our QR code
        #[arg(long)]
        code: Option<String>,
    },

    /// Connect to the paired phone, handle typed chat & app `violet.llm` requests
    Connect {
        /// AI backend provider for chat turns and phone app `violet.llm` calls
        #[arg(long, value_enum, default_value = "ollama")]
        provider: ProviderKind,

        /// Model identifier (defaults depend on provider)
        #[arg(long, env = "VIOLET_AI_MODEL")]
        model: Option<String>,

        /// Custom base URL for OpenAI-compatible servers (e.g. Ollama / llama.cpp)
        #[arg(long, env = "VIOLET_AI_BASE_URL")]
        base_url: Option<String>,

        /// API key for OpenAI / Anthropic (reads OPENAI_API_KEY / ANTHROPIC_API_KEY if omitted)
        #[arg(long)]
        api_key: Option<String>,
    },

    /// List apps installed on the paired phone
    Apps,

    /// Package and install a Python script or Linux ARM binary onto the paired phone
    Install {
        /// Short app identifier (e.g. `tally`)
        name: String,

        /// Path to the `#!/bin/python3` script or Linux ARM ELF binary
        path: PathBuf,

        /// Display title shown on VioletOS Home
        #[arg(long)]
        title: Option<String>,

        /// Optional path to `manifest.txt` (`caps: ...` lines)
        #[arg(long)]
        manifest: Option<PathBuf>,
    },

    /// Remove saved pairing locally (use `--remote` to also notify an online phone)
    Unpair {
        #[arg(long)]
        remote: bool,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let profile_dir = cli.profile_dir.unwrap_or_else(store::default_profile_dir);
    let mut profile = match store::load_or_create(&profile_dir) {
        Ok(p) => p,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let identity = match profile.identity() {
        Ok(id) => id,
        Err(e) => {
            error!("{e}");
            std::process::exit(1);
        }
    };
    let enable_direct = !cli.no_direct;

    match cli.command {
        Command::Whoami => {
            println!("Profile dir : {}", profile_dir.display());
            println!("Host name   : {}", profile.host_name);
            println!("Host pubkey : {}", hex_encode(&identity.public()));
            match &profile.phone {
                Some(p) => {
                    println!("Paired phone: {} ({})", p.name, p.key_hex);
                    println!("Relay       : {}", p.relay);
                }
                None => println!("Paired phone: <none> (run `violet pair`)"),
            }
        }
        Command::Pair { relay, code } => {
            let (_link, mut rx) = if let Some(uri) = code {
                let Some(inv) = Invitation::parse(&uri) else {
                    error!("Invalid pairing URI; expected `violet-agent:1?r=...&k=...&s=...`");
                    std::process::exit(1);
                };
                println!("Joining phone pairing room on {} ...", inv.relay);
                PhoneLink::pair(identity, inv, enable_direct)
            } else {
                let (uri, link, rx) =
                    PhoneLink::invite(identity, relay, profile.host_name.clone(), enable_direct);
                print_qr(&uri);
                println!("\nURI: {uri}");
                println!("On your Violet phone: open Agent -> Scan code.\nWaiting for phone...");
                (link, rx)
            };

            while let Some(ev) = rx.recv().await {
                match ev {
                    LinkEvent::RelayConnected(true) => info!("connected to relay"),
                    LinkEvent::Paired(phone) => {
                        println!("Paired with {} ({})", phone.name, phone.key_hex);
                        profile.phone = Some(phone);
                        if let Err(e) = store::save(&profile_dir, &profile) {
                            error!("failed to save pairing: {e}");
                            std::process::exit(1);
                        }
                        // Give the relay a moment to flush our pairing HELLO answer before exiting.
                        tokio::time::sleep(Duration::from_millis(800)).await;
                        break;
                    }
                    LinkEvent::Note(n) => info!("{n}"),
                    _ => {}
                }
            }
        }
        Command::Connect {
            provider,
            model,
            base_url,
            api_key,
        } => {
            let Some(phone) = profile.phone.clone() else {
                error!("No paired phone found. Run `violet pair` first.");
                std::process::exit(1);
            };
            let ai = match build_ai_provider(provider, model, base_url, api_key) {
                Ok(p) => Some(p),
                Err(e) => {
                    warn!("AI provider disabled ({e}); connecting in monitor-only mode");
                    None
                }
            };
            let (link, mut rx) = PhoneLink::connect(identity, phone, enable_direct)
                .expect("valid paired phone key");
            let mut history: Vec<ChatMessage> = Vec::new();
            let mut phone_hello_seen = false;

            while let Some(ev) = rx.recv().await {
                match ev {
                    LinkEvent::RelayConnected(up) => info!(up, "relay status"),
                    LinkEvent::Online(true) => {
                        info!("encrypted session established; waiting for phone hello");
                        phone_hello_seen = false;
                    }
                    LinkEvent::Online(false) => {
                        info!("phone went offline");
                        phone_hello_seen = false;
                    }
                    LinkEvent::DirectPath(Some(addr)) => info!(%addr, "direct UDP path active"),
                    LinkEvent::DirectPath(None) => info!("using relay path"),
                    LinkEvent::Note(note) => info!("{note}"),
                    LinkEvent::Record(InboundRecord::Json(val)) => {
                        let t = val.get("t").and_then(Value::as_str).unwrap_or("");
                        match t {
                            "hello" => {
                                info!(hello = %val, "received phone hello");
                                if !phone_hello_seen {
                                    phone_hello_seen = true;
                                    let _ = link.send_json(&json!({
                                        "t": "hello",
                                        "name": profile.host_name,
                                        "agent_name": profile.agent_name,
                                        "llm": ai.is_some(),
                                        "typed_status": true,
                                    }));
                                }
                            }
                            "typed" => {
                                handle_typed_turn(&link, ai.as_deref(), &mut history, &val).await;
                            }
                            "llm" => {
                                handle_app_llm(&link, ai.as_deref(), &val).await;
                            }
                            _ => {
                                info!(kind = %t, payload = %val, "json from phone");
                            }
                        }
                    }
                    LinkEvent::Record(InboundRecord::MicPcm16(samples)) => {
                        tracing::debug!(samples = samples.len(), "mic audio chunk");
                    }
                    LinkEvent::Record(other) => {
                        tracing::debug!(?other, "inbound record");
                    }
                    LinkEvent::Paired(_) => {}
                }
            }
        }
        Command::Apps => {
            let Some(phone) = profile.phone.clone() else {
                error!("No paired phone found. Run `violet pair` first.");
                std::process::exit(1);
            };
            let (link, mut rx) = PhoneLink::connect(identity, phone, enable_direct)
                .expect("valid paired phone key");
            let mut requested = false;
            while let Some(ev) = rx.recv().await {
                if let LinkEvent::Record(InboundRecord::Json(val)) = ev {
                    match val.get("t").and_then(Value::as_str) {
                        Some("hello") if !requested => {
                            requested = true;
                            let _ = link.send_json(&json!({
                                "t": "hello",
                                "name": profile.host_name,
                                "agent_name": profile.agent_name,
                            }));
                            let _ = link.send_json(&json!({ "t": "apps" }));
                        }
                        Some("apps") => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&val).unwrap_or_default()
                            );
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        Command::Install {
            name,
            path,
            title,
            manifest,
        } => {
            let Some(phone) = profile.phone.clone() else {
                error!("No paired phone found. Run `violet pair` first.");
                std::process::exit(1);
            };
            let program = fs::read(&path).unwrap_or_else(|e| {
                error!("failed to read {}: {e}", path.display());
                std::process::exit(1);
            });
            let manifest_text = manifest.map(|p| {
                fs::read_to_string(&p).unwrap_or_else(|e| {
                    error!("failed to read manifest {}: {e}", p.display());
                    std::process::exit(1);
                })
            });
            let display_title = title.unwrap_or_else(|| name.clone());
            let pkg = AppPackage::build(&name, &display_title, &program, manifest_text.as_deref());
            info!(
                name = %pkg.name,
                raw_bytes = pkg.raw_len,
                wire_bytes = pkg.wire_bytes.len(),
                deflated = pkg.deflated,
                "packaged app for VioletOS"
            );

            let (link, mut rx) = PhoneLink::connect(identity, phone, enable_direct)
                .expect("valid paired phone key");
            let mut sent = false;
            while let Some(ev) = rx.recv().await {
                if let LinkEvent::Record(InboundRecord::Json(val)) = ev {
                    match val.get("t").and_then(Value::as_str) {
                        Some("hello") if !sent => {
                            sent = true;
                            let _ = link.send_json(&json!({
                                "t": "hello",
                                "name": profile.host_name,
                                "agent_name": profile.agent_name,
                            }));
                            for rec in pkg.to_records(Some("cli-install-1")) {
                                link.send_raw(rec, true);
                            }
                            info!("streamed install payload; waiting for phone confirmation...");
                        }
                        Some("installed") => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&val).unwrap_or_default()
                            );
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }
        Command::Unpair { remote } => {
            if remote {
                if let Some(phone) = profile.phone.clone() {
                    let (link, mut rx) = PhoneLink::connect(identity, phone, enable_direct)
                        .expect("valid paired phone key");
                    info!("waiting up to 10 s for phone to come online to send remote unpair...");
                    let _ = tokio::time::timeout(Duration::from_secs(10), async {
                        while let Some(ev) = rx.recv().await {
                            if let LinkEvent::Online(true) = ev {
                                let _ = link.send_json(&json!({ "t": "unpair" }));
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                break;
                            }
                        }
                    })
                    .await;
                }
            }
            profile.phone = None;
            if let Err(e) = store::save(&profile_dir, &profile) {
                error!("failed to save profile: {e}");
                std::process::exit(1);
            }
            println!("Local pairing removed.");
        }
    }
}

fn print_qr(uri: &str) {
    match QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M) {
        Ok(code) => {
            let rendered = code
                .render::<unicode::Dense1x2>()
                .dark_color(unicode::Dense1x2::Dark)
                .light_color(unicode::Dense1x2::Light)
                .quiet_zone(true)
                .build();
            println!("{rendered}");
        }
        Err(e) => warn!("could not render terminal QR code: {e}"),
    }
}

fn build_ai_provider(
    kind: ProviderKind,
    model: Option<String>,
    base_url: Option<String>,
    api_key: Option<String>,
) -> Result<Box<dyn AiProvider>, String> {
    let cfg = match kind {
        ProviderKind::Ollama => ProviderConfig::OpenAiCompat {
            base_url: base_url.unwrap_or_else(|| "http://127.0.0.1:11434/v1".into()),
            model: model.unwrap_or_else(|| "llama3.2".into()),
            api_key,
        },
        ProviderKind::Openai => ProviderConfig::OpenAiCompat {
            base_url: base_url.unwrap_or_else(|| "https://api.openai.com/v1".into()),
            model: model.unwrap_or_else(|| "gpt-4o-mini".into()),
            api_key: api_key.or_else(|| std::env::var("OPENAI_API_KEY").ok()),
        },
        ProviderKind::Anthropic => ProviderConfig::Anthropic {
            model: model.unwrap_or_else(|| "claude-sonnet-4-20250514".into()),
            api_key: api_key
                .or_else(|| std::env::var("ANTHROPIC_API_KEY").ok())
                .unwrap_or_default(),
        },
        ProviderKind::Codex => ProviderConfig::CodexCli {
            binary: None,
            model,
        },
    };
    cfg.build().map_err(|e| e.to_string())
}

async fn handle_typed_turn(
    link: &PhoneLink,
    ai: Option<&dyn AiProvider>,
    history: &mut Vec<ChatMessage>,
    msg: &Value,
) {
    let text = msg.get("text").and_then(Value::as_str).unwrap_or("");
    let conv_id = msg.get("conversation_id").and_then(Value::as_str);
    let msg_id = msg.get("message_id").and_then(Value::as_str);

    let Some(provider) = ai else {
        let _ = link.send_json(&json!({
            "t": "typed_status",
            "conversation_id": conv_id,
            "message_id": msg_id,
            "status": "error",
            "error": "No AI provider configured on Windows companion",
        }));
        return;
    };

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

    history.push(ChatMessage {
        role: Role::User,
        content: text.to_string(),
    });

    let req = ChatRequest {
        system: Some("You are Violet, a concise and helpful mobile OS assistant.".into()),
        messages: history.clone(),
        max_tokens: Some(1024),
        json_schema: None,
    };

    match provider.complete(req).await {
        Ok(resp) => {
            history.push(ChatMessage {
                role: Role::Assistant,
                content: resp.text.clone(),
            });
            let _ = link.send_json(&json!({
                "t": "transcript",
                "who": "agent",
                "text": resp.text,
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
        Err(e) => {
            error!("AI completion failed: {e}");
            let _ = link.send_json(&json!({
                "t": "typed_status",
                "conversation_id": conv_id,
                "message_id": msg_id,
                "status": "error",
                "error": e.to_string(),
            }));
        }
    }
}

async fn handle_app_llm(link: &PhoneLink, ai: Option<&dyn AiProvider>, msg: &Value) {
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    let prompt = msg.get("prompt").and_then(Value::as_str).unwrap_or("");
    let system = msg.get("system").and_then(Value::as_str).map(ToString::to_string);
    let schema = msg.get("schema").cloned();
    let max_tokens = msg
        .get("max_tokens")
        .and_then(Value::as_u64)
        .map(|n| n as u32);

    let Some(provider) = ai else {
        let _ = link.send_json(&json!({
            "t": "llm_result",
            "id": id,
            "ok": false,
            "code": "unavailable",
            "error": "No AI provider configured on companion",
        }));
        return;
    };

    let req = ChatRequest {
        system,
        messages: vec![ChatMessage {
            role: Role::User,
            content: prompt.to_string(),
        }],
        max_tokens,
        json_schema: schema,
    };

    match provider.complete(req).await {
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
        Err(e) => {
            let _ = link.send_json(&json!({
                "t": "llm_result",
                "id": id,
                "ok": false,
                "code": "failed",
                "error": e.to_string(),
            }));
        }
    }
}
