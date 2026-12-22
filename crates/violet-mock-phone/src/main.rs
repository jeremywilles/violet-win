mod local_relay;
mod phone;
mod state;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;
use violet_proto::crypto::hex_encode;
use violet_proto::DEFAULT_RELAY_URL;

use crate::phone::{
    pair_showing_phone_code, pair_with_host_uri, run_phone_session, ReplCommand,
};
use crate::state::{default_state_dir, load_or_create, save};

#[derive(Parser, Debug)]
#[command(
    name = "violet-mock-phone",
    about = "Interactive VioletOS mock phone simulator for testing VioletWin without hardware"
)]
struct Cli {
    /// Override directory storing `mock-phone.json` and virtual `/apps`
    #[arg(long, env = "VIOLET_MOCK_DIR")]
    state_dir: Option<PathBuf>,

    /// Simulated handset display name
    #[arg(long)]
    name: Option<String>,

    /// Do not automatically attempt direct UDP upgrade after connecting
    #[arg(long)]
    no_direct: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Print the mock phone's Ed25519 key, pairing status, and virtual apps
    Status,

    /// Scan/paste VioletWin's QR URI (`o=m`), pair, and immediately enter interactive session
    Pair {
        /// The `violet-agent:1?...&o=m` URI shown in VioletWin
        uri: String,
    },

    /// Print a phone-side pairing URI to paste into VioletWin, then enter interactive session
    ShowCode {
        /// Relay URL to meet on
        #[arg(long, default_value = DEFAULT_RELAY_URL)]
        relay: String,
    },

    /// Connect to the already-paired VioletWin PC and start the interactive handset REPL
    Run,

    /// Run a local Chariot-compatible relay server (WS + HTTP long-poll + optional STUN)
    Relay {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 8787)]
        port: u16,
        /// Refuse WebSocket upgrades with HTTP 403 to test HTTP long-poll fallback
        #[arg(long)]
        poll_only: bool,
        /// Also answer RFC 5389 STUN requests on this UDP port
        #[arg(long)]
        stun: Option<u16>,
    },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let state_dir = cli.state_dir.unwrap_or_else(default_state_dir);

    if let Command::Relay {
        host,
        port,
        poll_only,
        stun,
    } = cli.command
    {
        local_relay::run_local_relay(host, port, poll_only, stun).await;
        return;
    }

    let mut st = load_or_create(&state_dir, cli.name.as_deref()).unwrap_or_else(|e| {
        eprintln!("Failed to load mock phone state: {e}");
        std::process::exit(1);
    });
    let id = st.identity().expect("valid phone identity");

    match cli.command {
        Command::Status => {
            println!("State dir   : {}", state_dir.display());
            println!("Device name : {}", st.device_name);
            println!("Phone pubkey: {}", hex_encode(&id.public()));
            match &st.host {
                Some(h) => {
                    println!("Paired PC   : {} ({})", h.name, h.key_hex);
                    println!("Relay       : {}", h.relay);
                }
                None => println!("Paired PC   : <none> (run `pair <URI>` or `show-code`)"),
            }
            println!("Virtual apps: {}", st.apps.len());
        }
        Command::Pair { uri } => match pair_with_host_uri(&id, &uri).await {
            Ok(host) => {
                st.host = Some(host);
                if let Err(e) = save(&state_dir, &st) {
                    eprintln!("Failed to save pairing: {e}");
                    std::process::exit(1);
                }
                // Brief pause so VioletWin transitions into the session room.
                tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                start_interactive_repl(state_dir, st, !cli.no_direct).await;
            }
            Err(e) => {
                eprintln!("Pairing failed: {e}");
                std::process::exit(1);
            }
        },
        Command::ShowCode { relay } => {
            match pair_showing_phone_code(&id, &st.device_name, &relay).await {
                Ok(host) => {
                    st.host = Some(host);
                    if let Err(e) = save(&state_dir, &st) {
                        eprintln!("Failed to save pairing: {e}");
                        std::process::exit(1);
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(900)).await;
                    start_interactive_repl(state_dir, st, !cli.no_direct).await;
                }
                Err(e) => {
                    eprintln!("Pairing failed: {e}");
                    std::process::exit(1);
                }
            }
        }
        Command::Run => {
            if st.host.is_none() {
                eprintln!("Mock phone is not paired yet. Run `pair <URI>` or `show-code` first.");
                std::process::exit(1);
            }
            start_interactive_repl(state_dir, st, !cli.no_direct).await;
        }
        Command::Relay { .. } => unreachable!(),
    }
}

async fn start_interactive_repl(
    state_dir: PathBuf,
    st: state::MockPhoneState,
    auto_direct: bool,
) {
    print_help();
    let (tx, rx) = mpsc::unbounded_channel();

    let stdin_task = tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "/help" {
                print_help();
            } else if trimmed == "/apps" {
                let _ = tx.send(ReplCommand::ListApps);
            } else if trimmed == "/direct" {
                let _ = tx.send(ReplCommand::StartDirect);
            } else if trimmed == "/unpair" {
                let _ = tx.send(ReplCommand::Unpair);
                break;
            } else if trimmed == "/quit" || trimmed == "/exit" {
                let _ = tx.send(ReplCommand::Quit);
                break;
            } else if let Some(prompt) = trimmed.strip_prefix("/llm ") {
                let _ = tx.send(ReplCommand::AppLlm(prompt.trim().to_string()));
            } else {
                let _ = tx.send(ReplCommand::Typed(trimmed.to_string()));
            }
        }
        let _ = tx.send(ReplCommand::Quit);
    });

    run_phone_session(state_dir, st, auto_direct, rx).await;
    stdin_task.abort();
}

fn print_help() {
    println!(
        "\n--- VioletOS Mock Phone REPL ---\n\
         Type any text   -> send a handset chat turn to VioletWin\n\
         /llm <prompt>   -> simulate an on-phone app calling violet.llm()\n\
         /apps           -> list virtual /apps on this mock phone\n\
         /direct         -> initiate a direct UDP path upgrade\n\
         /unpair         -> unpair from VioletWin and exit\n\
         /help           -> show this help\n\
         /quit           -> disconnect and exit\n\
         --------------------------------"
    );
}
