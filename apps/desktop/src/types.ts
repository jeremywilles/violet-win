export interface PairedPhone {
  key_hex: string;
  name: string;
  relay: string;
}

export type ProviderConfig =
  | {
      kind: "open-ai-compat";
      base_url: string;
      model: string;
      api_key?: string | null;
    }
  | {
      kind: "anthropic";
      model: string;
      api_key: string;
    }
  | {
      kind: "codex-cli";
      binary?: string | null;
      model?: string | null;
    };

export interface InstalledApp {
  name: string;
  title: string;
  bytes: number;
}

export interface UiChatMessage {
  id: string;
  who: "user" | "agent" | "system";
  text: string;
  source: "desktop" | "phone";
}

export interface StatusSnapshot {
  host_name: string;
  agent_name: string;
  host_pubkey: string;
  phone: PairedPhone | null;
  provider: ProviderConfig;
  relay_connected: boolean;
  phone_online: boolean;
  direct_addr: string | null;
  phone_hello: Record<string, unknown> | null;
  apps: InstalledApp[];
  messages: UiChatMessage[];
  logs: string[];
}

export interface InvitePayload {
  uri: string;
  qr_svg: string;
}
