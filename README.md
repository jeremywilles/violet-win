# VioletWin

An open-source, pure-Rust companion client for **[VioletOS](https://github.com/Immortal-Protocols/VioletOS)** on Windows (and cross-platform Linux/macOS), built around a shared protocol library, a headless CLI/daemon, and a planned **Tauri v2** desktop UI.

## Workspace Layout

```text
├── Cargo.toml
├── crates/
│   ├── violet-proto/   # Pure-Rust VioletOS Agent wire protocol (zero C/OpenSSL deps)
│   │   ├── crypto.rs   # Ed25519 identities, X25519 HELLO, HKDF-SHA256, ChaCha20-Poly1305, 64-window replay guard, QR URIs
│   │   ├── record.rs   # Multiplexed record framing (0x10 JSON, 0x20-0x25 audio/µ-law/silence, 0x30 install, etc.)
│   │   ├── relay.rs    # Chariot relay (WebSocket RFC 6455 + automatic HTTP long-poll fallback)
│   │   ├── direct.rs   # Direct UDP path (RFC 5389 STUN, hole punching, HMAC-tagged go-back-N fragments)
│   │   ├── package.rs  # App packaging (VMF1 manifest footer, raw DEFLATE, SHA-256, 14 KiB chunking)
│   │   └── session.rs  # High-level PhoneLink state machine + relay/direct failover
│   ├── violet-ai/        # Pluggable AI provider trait (OpenAI / Ollama / Anthropic / Codex CLI)
│   ├── violet-cli/       # Headless CLI (`violet pair`, `connect`, `apps`, `install`, `whoami`, `unpair`)
│   └── violet-mock-phone/ # Interactive VioletOS mock phone simulator + optional local Chariot relay
└── apps/
    └── desktop/          # Tauri v2 + React desktop UI linking `violet-proto` + `violet-ai`
```

---

## Windows Prerequisites (Install Rust + MSVC Linker)

Because this machine currently has `git`, `node`, `pnpm`, `python`, and `wsl`—but not yet `rustc` or the Windows C++ linker (`link.exe`)—install these two components once:

### 1. Visual Studio C++ Build Tools (provides `link.exe` & Windows SDK)

Run in an elevated PowerShell (or download the installer from <https://visualstudio.microsoft.com/visual-cpp-build-tools/> and select **"Desktop development with C++"**):

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
```

*(If `winget` is unavailable on your account, download `vs_BuildTools.exe` directly from Microsoft and check **Desktop development with C++**.)*

### 2. Rust (`rustup`)

Download and run <https://win.rustup.rs/x86_64> (or via `winget`):

```powershell
winget install Rustlang.Rustup
```

Accept the default (`x86_64-pc-windows-msvc`), then **open a new PowerShell window** and verify:

```powershell
rustc --version
cargo --version
```

---

## Build & Test

Once `cargo` is on your `PATH`:

```powershell
# Run protocol, crypto, direct-UDP, and app-packaging unit tests
cargo test

# Build the CLI
cargo build -p violet-cli
```

---

## CLI Usage

```powershell
# Inspect this PC's Ed25519 identity and paired phone
cargo run -p violet-cli -- whoami

# Show a QR code in Windows Terminal for your Violet phone to scan
cargo run -p violet-cli -- pair

# Or paste a pairing URI displayed by the phone / QEMU emulator
cargo run -p violet-cli -- pair --code "violet-agent:1?r=..."

# Connect to the paired phone with Ollama (default), OpenAI, Anthropic, or Codex CLI
cargo run -p violet-cli -- connect --provider ollama --model llama3.2
cargo run -p violet-cli -- connect --provider openai --model gpt-4o-mini
cargo run -p violet-cli -- connect --provider anthropic --model claude-sonnet-4-20250514
cargo run -p violet-cli -- connect --provider codex

# List installed apps on the phone
cargo run -p violet-cli -- apps

# Package & install a Python script (or Linux ARM binary) onto the phone
cargo run -p violet-cli -- install tally .\my-app\main.py --title "Tally" --manifest .\my-app\manifest.txt
```

---

## Testing Without Hardware (`violet-mock-phone`)

You can test the full VioletWin desktop app end-to-end before your physical handset arrives:

1. Start the desktop app (`cd apps\desktop; pnpm tauri dev`), open **Violet Phone**, and click **Generate Pairing QR**.
2. Copy the `violet-agent:1?...&o=m` URI shown under the QR code and pass it to the mock phone in a second terminal:
   ```powershell
   cargo run -p violet-mock-phone -- pair "violet-agent:1?..."
   ```
3. Watch **VioletWin** pair, establish the encrypted session, upgrade to **Direct UDP**, and populate **Phone Apps** with the mock handset's virtual `/apps`.
4. Type messages in the mock phone REPL (or `/llm <prompt>`, `/apps`, `/direct`) and try sideloading a `.py` file from **Phone Apps → Install to Phone**!

For completely offline localhost testing (or testing HTTP long-poll fallback with `--poll-only`), run the built-in local relay in a third terminal and set VioletWin's Relay URL to `http://127.0.0.1:8787`:

```powershell
cargo run -p violet-mock-phone -- relay --port 8787
```

---

## Roadmap

- [x] **Phase 0 (Scaffold):** Pure-Rust `violet-proto` (crypto, pairing, WS + HTTP-poll relay, direct UDP/STUN, app packaging), pluggable `violet-ai`, and `violet-cli`.
- [x] **Phase 1 (Verify):** Unit + end-to-end integration tests (`crates/violet-proto/tests/e2e.rs`) covering WebSocket pairing, DEFLATE/`VMF1` app installs, HTTP long-poll fallback (`403`), and RFC 5389 STUN + multi-fragment direct UDP transfers.
- [x] **Phase 2 (Desktop UI):** **Tauri v2** desktop app in `apps/desktop/` with QR pairing, live connection status, chat, installed apps/sideloader, and pluggable AI settings.
- [ ] **Phase 3 (App Builder):** Agentic app-building loop (prompt → generate Python or `aarch64` Rust VioletOS app → compile/validate → stream to phone with live `builds` snapshot sync).
- [ ] **Phase 4 (Voice Pipeline & Keyring):** Decode `0x22`/`0x23` mic audio, run VAD + ASR + 24 kHz TTS (`0x21`/`0x24`), and store Ed25519 keys in Windows Credential Manager (`keyring`).

---

## Status & Upstream Alignment

> **Work in progress:** Protocol compatibility is currently verified against an in-process Chariot relay and mock VioletOS phone (`crates/violet-proto/tests/e2e.rs`) matching upstream `docs/agent-protocol.md` and `apps/open/agent/src/`; physical handset testing is planned as soon as hardware arrives.

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
