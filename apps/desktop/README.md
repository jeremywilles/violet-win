# VioletWin Desktop App (Tauri v2)

Native Windows desktop companion for VioletOS built with **Tauri v2**, **React 19 + TypeScript + Vite**, and direct Rust bindings to `violet-proto` and `violet-ai`.

## Features

- **Violet Phone & QR Pairing:** Generate a crisp SVG QR code (`o=m`) for the phone's rear camera to scan, or paste a phone's `violet-agent:1?...` URI. Displays live Relay / Encrypted Session / Direct UDP status and connection logs.
- **Agent Chat:** Talk to Violet on Windows and automatically respond to handset `typed` messages and phone app `violet.llm()` calls.
- **Phone Apps:** View installed Open Apps, launch them remotely, and package/sideload any `#!/bin/python3` script or Linux ARM binary with DEFLATE compression and optional `VMF1` capabilities manifest.
- **Pluggable AI Provider:** Switch between Ollama / llama.cpp, OpenAI, Anthropic, and Codex CLI—shared with `violet-cli` via `%APPDATA%\VioletWin\profile.json`.

## Running Locally

```powershell
cd apps/desktop
pnpm tauri dev
```

## Production Build

```powershell
cd apps/desktop
pnpm tauri build
```
