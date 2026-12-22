import { useEffect, useState } from "react";
import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  Cpu,
  MessageSquare,
  Package,
  Plug,
  QrCode,
  RefreshCw,
  Send,
  Smartphone,
  Unplug,
} from "lucide-react";
import type { InvitePayload, ProviderConfig, StatusSnapshot } from "./types";

type Tab = "chat" | "phone" | "apps" | "settings";

export default function App() {
  const [tab, setTab] = useState<Tab>("chat");
  const [status, setStatus] = useState<StatusSnapshot | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Chat state
  const [draft, setDraft] = useState("");
  const [sending, setSending] = useState(false);

  // Pairing state
  const [relayInput, setRelayInput] = useState("https://relay.chariots.sh");
  const [invite, setInvite] = useState<InvitePayload | null>(null);
  const [pasteCode, setPasteCode] = useState("");

  // App installer state
  const [appName, setAppName] = useState("");
  const [appTitle, setAppTitle] = useState("");
  const [appPath, setAppPath] = useState("");
  const [appManifest, setAppManifest] = useState("");

  // Provider form state
  const [provKind, setProvKind] = useState<ProviderConfig["kind"]>("open-ai-compat");
  const [provBaseUrl, setProvBaseUrl] = useState("http://127.0.0.1:11434/v1");
  const [provModel, setProvModel] = useState("llama3.2");
  const [provApiKey, setProvApiKey] = useState("");
  const [provBinary, setProvBinary] = useState("codex");

  const syncProviderForm = (cfg: ProviderConfig) => {
    setProvKind(cfg.kind);
    if (cfg.kind === "open-ai-compat") {
      setProvBaseUrl(cfg.base_url);
      setProvModel(cfg.model);
      setProvApiKey(cfg.api_key ?? "");
    } else if (cfg.kind === "anthropic") {
      setProvModel(cfg.model);
      setProvApiKey(cfg.api_key);
    } else {
      setProvBinary(cfg.binary ?? "codex");
      setProvModel(cfg.model ?? "");
    }
  };

  const inTauri = isTauri();

  useEffect(() => {
    if (!inTauri) {
      setError(
        "Opened in a regular browser tab—use the native VioletWin desktop window launched by `pnpm tauri dev` to connect to the Rust backend.",
      );
      return;
    }

    invoke<StatusSnapshot>("get_status")
      .then((snap) => {
        setStatus(snap);
        syncProviderForm(snap.provider);
        if (!snap.phone) {
          setTab("phone");
        }
      })
      .catch((e) => setError(String(e)));

    const unlistenPromise = listen<StatusSnapshot>("violet://state", (ev) => {
      setStatus(ev.payload);
      if (ev.payload.phone) {
        setInvite(null);
      }
    });

    return () => {
      unlistenPromise.then((fn) => fn());
    };
  }, [inTauri]);

  const runAction = async (fn: () => Promise<unknown>) => {
    if (!inTauri) {
      setError("Rust backend is only available inside the native VioletWin Tauri window.");
      return;
    }
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(String(e));
    }
  };

  const handleSendChat = async () => {
    if (!draft.trim() || sending) return;
    const text = draft;
    setDraft("");
    setSending(true);
    await runAction(() => invoke("send_chat", { text }));
    setSending(false);
  };

  const handleSaveProvider = async () => {
    let provider: ProviderConfig;
    if (provKind === "open-ai-compat") {
      provider = {
        kind: "open-ai-compat",
        base_url: provBaseUrl.trim(),
        model: provModel.trim(),
        api_key: provApiKey.trim() || null,
      };
    } else if (provKind === "anthropic") {
      provider = {
        kind: "anthropic",
        model: provModel.trim(),
        api_key: provApiKey.trim(),
      };
    } else {
      provider = {
        kind: "codex-cli",
        binary: provBinary.trim() || null,
        model: provModel.trim() || null,
      };
    }
    await runAction(() => invoke("configure_ai", { provider }));
  };

  const ringClass = status?.direct_addr
    ? "ring direct"
    : status?.phone_online
      ? "ring online"
      : "ring";

  const connectionLabel = status?.direct_addr
    ? `Direct UDP (${status.direct_addr})`
    : status?.phone_online
      ? "Online via Relay"
      : status?.relay_connected
        ? "Relay Ready (Phone Offline)"
        : "Disconnected";

  const providerLabel = status
    ? status.provider.kind === "codex-cli"
      ? `Codex CLI`
      : `${status.provider.kind} · ${status.provider.model}`
    : "Loading...";

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className={ringClass} />
          <div>
            <div className="brand-title">VioletWin</div>
            <div className="brand-sub">{status?.host_name ?? "Windows Companion"}</div>
          </div>
        </div>

        <nav className="nav">
          <button
            className={`nav-btn ${tab === "chat" ? "active" : ""}`}
            onClick={() => setTab("chat")}
          >
            <MessageSquare size={16} />
            Agent Chat
          </button>
          <button
            className={`nav-btn ${tab === "phone" ? "active" : ""}`}
            onClick={() => setTab("phone")}
          >
            <Smartphone size={16} />
            Violet Phone
          </button>
          <button
            className={`nav-btn ${tab === "apps" ? "active" : ""}`}
            onClick={() => setTab("apps")}
          >
            <Package size={16} />
            Phone Apps
          </button>
          <button
            className={`nav-btn ${tab === "settings" ? "active" : ""}`}
            onClick={() => setTab("settings")}
          >
            <Cpu size={16} />
            AI Provider
          </button>
        </nav>

        <div className="sidebar-foot">
          <div className="status-row">
            <span
              className={`dot ${
                status?.phone_online ? "ok" : status?.relay_connected ? "warn" : ""
              }`}
            />
            <span>{status?.phone ? status.phone.name : "Unpaired"}</span>
          </div>
          <div className="mono">{connectionLabel}</div>
          {status?.host_pubkey && (
            <div className="mono" title={status.host_pubkey}>
              Key: {status.host_pubkey.slice(0, 14)}…
            </div>
          )}
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <h1>
            {tab === "chat" && "Agent Chat"}
            {tab === "phone" && "Violet Phone & Pairing"}
            {tab === "apps" && "Installed Apps & Sideloader"}
            {tab === "settings" && "AI Backend Settings"}
          </h1>
          <div className="row">
            <span className="pill accent">{providerLabel}</span>
            <span className="pill">{connectionLabel}</span>
          </div>
        </header>

        {error && (
          <div style={{ padding: "12px 24px 0" }}>
            <div className="error-banner">{error}</div>
          </div>
        )}

        {tab === "chat" && (
          <div className="chat-shell">
            <div className="chat-feed">
              {(!status || status.messages.length === 0) && (
                <div className="card" style={{ maxWidth: 520, margin: "40px auto" }}>
                  <h2>Talk to Violet</h2>
                  <p className="muted">
                    Messages sent here use your configured AI provider and sync to your paired
                    VioletOS phone when online. Typed turns and <code>violet.llm()</code> requests
                    from your phone also appear automatically.
                  </p>
                </div>
              )}
              {status?.messages.map((m) => (
                <div key={m.id} className={`msg ${m.who}`}>
                  <div className="msg-meta">
                    {m.who === "user" ? "You" : status.agent_name} · {m.source}
                  </div>
                  {m.text}
                </div>
              ))}
            </div>

            <div className="composer">
              <textarea
                placeholder="Ask Violet anything…"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void handleSendChat();
                  }
                }}
              />
              <button
                className="btn primary"
                disabled={sending || !draft.trim()}
                onClick={() => void handleSendChat()}
              >
                <Send size={15} />
                {sending ? "Thinking…" : "Send"}
              </button>
            </div>
          </div>
        )}

        {tab === "phone" && (
          <div className="content">
            <div className="grid-2">
              <section className="card">
                <h2>Show PC QR Code (Phone Scans PC)</h2>
                <p className="muted">
                  On your Violet phone, open <strong>Agent → Scan code</strong> and point the rear
                  camera at this QR code.
                </p>
                <label>
                  Relay URL
                  <input
                    value={relayInput}
                    onChange={(e) => setRelayInput(e.target.value)}
                    placeholder="https://relay.chariots.sh"
                  />
                </label>
                <div className="row">
                  <button
                    className="btn primary"
                    onClick={() =>
                      void runAction(async () => {
                        const payload = await invoke<InvitePayload>("start_invite", {
                          relay: relayInput,
                        });
                        setInvite(payload);
                      })
                    }
                  >
                    <QrCode size={15} />
                    Generate Pairing QR
                  </button>
                </div>
                {invite && (
                  <>
                    <div
                      className="qr-wrap"
                      dangerouslySetInnerHTML={{ __html: invite.qr_svg }}
                    />
                    <div className="mono">{invite.uri}</div>
                  </>
                )}
              </section>

              <section className="card">
                <h2>Paired Handset &amp; Code Entry</h2>
                {status?.phone ? (
                  <>
                    <p className="muted">
                      Paired with <strong>{status.phone.name}</strong>
                    </p>
                    <div className="mono">Phone Key: {status.phone.key_hex}</div>
                    <div className="mono">Relay: {status.phone.relay}</div>
                    <div className="row">
                      <button
                        className="btn primary"
                        onClick={() => void runAction(() => invoke("connect_phone"))}
                      >
                        <Plug size={15} />
                        Connect
                      </button>
                      <button
                        className="btn"
                        onClick={() => void runAction(() => invoke("disconnect_phone"))}
                      >
                        <Unplug size={15} />
                        Disconnect
                      </button>
                      <button
                        className="btn danger"
                        onClick={() => void runAction(() => invoke("unpair_phone"))}
                      >
                        Unpair
                      </button>
                    </div>
                  </>
                ) : (
                  <p className="muted">No handset paired yet.</p>
                )}

                <hr style={{ border: "none", borderTop: "1px solid var(--border)", width: "100%" }} />

                <label>
                  Or paste phone pairing URI (<code>violet-agent:1?...</code>)
                  <input
                    value={pasteCode}
                    onChange={(e) => setPasteCode(e.target.value)}
                    placeholder="violet-agent:1?r=https://relay.chariots.sh&k=...&s=..."
                  />
                </label>
                <div className="row">
                  <button
                    className="btn"
                    disabled={!pasteCode.trim()}
                    onClick={() =>
                      void runAction(async () => {
                        await invoke("pair_with_code", { code: pasteCode.trim() });
                        setPasteCode("");
                      })
                    }
                  >
                    Pair with URI
                  </button>
                </div>
              </section>
            </div>

            <section className="card">
              <h2>Connection Log</h2>
              <div className="log-box">
                {(status?.logs ?? []).map((line, i) => (
                  <div key={i}>{line}</div>
                ))}
              </div>
            </section>
          </div>
        )}

        {tab === "apps" && (
          <div className="content">
            <div className="grid-2">
              <section className="card">
                <div className="row" style={{ justifyContent: "space-between" }}>
                  <h2>Installed on Phone</h2>
                  <button
                    className="btn"
                    disabled={!status?.phone_online}
                    onClick={() => void runAction(() => invoke("refresh_apps"))}
                  >
                    <RefreshCw size={14} />
                    Refresh
                  </button>
                </div>
                {(!status || status.apps.length === 0) && (
                  <p className="muted">
                    {status?.phone_online
                      ? "No Open Apps reported yet—click Refresh."
                      : "Connect your paired Violet phone to view and launch apps."}
                  </p>
                )}
                {status?.apps.map((app) => (
                  <div key={app.name} className="app-item">
                    <div>
                      <div style={{ fontWeight: 500, fontSize: 13.5 }}>
                        {app.title || app.name}
                      </div>
                      <div className="mono">
                        {app.name} · {(app.bytes / 1024).toFixed(1)} KiB
                      </div>
                    </div>
                    <button
                      className="btn"
                      onClick={() => void runAction(() => invoke("open_app", { name: app.name }))}
                    >
                      Open
                    </button>
                  </div>
                ))}
              </section>

              <section className="card">
                <h2>Package &amp; Install Open App</h2>
                <p className="muted">
                  Packages any <code>#!/bin/python3</code> script or Linux ARM binary with DEFLATE
                  compression and an optional <code>VMF1</code> capabilities manifest.
                </p>
                <label>
                  App Name (lowercase slug)
                  <input
                    value={appName}
                    onChange={(e) => setAppName(e.target.value)}
                    placeholder="tally"
                  />
                </label>
                <label>
                  Display Title
                  <input
                    value={appTitle}
                    onChange={(e) => setAppTitle(e.target.value)}
                    placeholder="Tally"
                  />
                </label>
                <label>
                  Local File Path (.py or Linux ARM binary)
                  <input
                    value={appPath}
                    onChange={(e) => setAppPath(e.target.value)}
                    placeholder="C:\dev\apps\tally\main.py"
                  />
                </label>
                <label>
                  Optional Manifest (<code>caps: net mic llm</code>)
                  <textarea
                    rows={2}
                    value={appManifest}
                    onChange={(e) => setAppManifest(e.target.value)}
                    placeholder="caps: net"
                  />
                </label>
                <div className="row">
                  <button
                    className="btn primary"
                    disabled={!status?.phone_online || !appName.trim() || !appPath.trim()}
                    onClick={() =>
                      void runAction(() =>
                        invoke("install_app", {
                          name: appName.trim(),
                          title: appTitle.trim() || appName.trim(),
                          filePath: appPath.trim(),
                          manifest: appManifest.trim() || null,
                        }),
                      )
                    }
                  >
                    <Package size={15} />
                    Install to Phone
                  </button>
                </div>
              </section>
            </div>
          </div>
        )}

        {tab === "settings" && (
          <div className="content">
            <section className="card" style={{ maxWidth: 560 }}>
              <h2>Pluggable AI Provider</h2>
              <p className="muted">
                Used for desktop chat, handset typed conversations, and phone app{" "}
                <code>violet.llm()</code> requests. Saved to{" "}
                <code>%APPDATA%\VioletWin\profile.json</code>.
              </p>

              <label>
                Provider
                <select
                  value={provKind}
                  onChange={(e) => {
                    const next = e.target.value as ProviderConfig["kind"];
                    setProvKind(next);
                    if (next === "open-ai-compat") {
                      setProvBaseUrl("http://127.0.0.1:11434/v1");
                      setProvModel("llama3.2");
                    } else if (next === "anthropic") {
                      setProvModel("claude-sonnet-4-20250514");
                    } else {
                      setProvBinary("codex");
                      setProvModel("");
                    }
                  }}
                >
                  <option value="open-ai-compat">OpenAI / Ollama / llama.cpp (OpenAI-Compat)</option>
                  <option value="anthropic">Anthropic Messages API</option>
                  <option value="codex-cli">Codex CLI (ChatGPT subscription)</option>
                </select>
              </label>

              {provKind === "open-ai-compat" && (
                <>
                  <label>
                    Base URL
                    <input
                      value={provBaseUrl}
                      onChange={(e) => setProvBaseUrl(e.target.value)}
                      placeholder="http://127.0.0.1:11434/v1 or https://api.openai.com/v1"
                    />
                  </label>
                  <label>
                    Model
                    <input
                      value={provModel}
                      onChange={(e) => setProvModel(e.target.value)}
                      placeholder="llama3.2 or gpt-4o-mini"
                    />
                  </label>
                  <label>
                    API Key (optional for local Ollama / llama.cpp)
                    <input
                      type="password"
                      value={provApiKey}
                      onChange={(e) => setProvApiKey(e.target.value)}
                      placeholder="sk-..."
                    />
                  </label>
                </>
              )}

              {provKind === "anthropic" && (
                <>
                  <label>
                    Model
                    <input
                      value={provModel}
                      onChange={(e) => setProvModel(e.target.value)}
                      placeholder="claude-sonnet-4-20250514"
                    />
                  </label>
                  <label>
                    Anthropic API Key
                    <input
                      type="password"
                      value={provApiKey}
                      onChange={(e) => setProvApiKey(e.target.value)}
                      placeholder="sk-ant-..."
                    />
                  </label>
                </>
              )}

              {provKind === "codex-cli" && (
                <>
                  <label>
                    Codex Binary
                    <input
                      value={provBinary}
                      onChange={(e) => setProvBinary(e.target.value)}
                      placeholder="codex"
                    />
                  </label>
                  <label>
                    Model Override (optional)
                    <input
                      value={provModel}
                      onChange={(e) => setProvModel(e.target.value)}
                      placeholder="Leave blank for Codex CLI default"
                    />
                  </label>
                </>
              )}

              <div className="row">
                <button className="btn primary" onClick={() => void handleSaveProvider()}>
                  Save Provider Settings
                </button>
              </div>
            </section>
          </div>
        )}
      </main>
    </div>
  );
}
