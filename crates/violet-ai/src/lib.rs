//! Pluggable AI provider abstraction for VioletWin chat turns, phone app
//! `violet.llm(...)` requests, and on-demand VioletOS app generation.

pub mod anthropic;
pub mod codex;
pub mod openai;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AiError {
    #[error("provider not configured: {0}")]
    NotConfigured(String),
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("provider returned HTTP {status}: {body}")]
    Api { status: u16, body: String },
    #[error("failed to parse provider response: {0}")]
    Parse(String),
    #[error("subprocess error: {0}")]
    Process(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: Role,
    pub content: String,
}

#[derive(Debug, Clone, Default)]
pub struct ChatRequest {
    pub system: Option<String>,
    pub messages: Vec<ChatMessage>,
    pub max_tokens: Option<u32>,
    /// Optional JSON Schema for structured outputs (used by phone apps calling `violet.llm`).
    pub json_schema: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct ChatResponse {
    pub text: String,
    pub model: String,
    pub json: Option<Value>,
}

#[async_trait]
pub trait AiProvider: Send + Sync {
    fn id(&self) -> &'static str;
    fn model(&self) -> &str;
    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse, AiError>;
}

/// Declarative provider selection for CLI flags, config files, and Tauri settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProviderConfig {
    /// OpenAI API or any OpenAI-compatible server (Ollama, llama.cpp, LM Studio, OpenRouter).
    OpenAiCompat {
        base_url: String,
        model: String,
        #[serde(default)]
        api_key: Option<String>,
    },
    /// Anthropic Messages API.
    Anthropic {
        model: String,
        api_key: String,
    },
    /// Local Codex CLI (`codex`) matching the Mac companion's ChatGPT sign-in workflow.
    CodexCli {
        #[serde(default)]
        binary: Option<String>,
        #[serde(default)]
        model: Option<String>,
    },
}

impl ProviderConfig {
    pub fn ollama(model: impl Into<String>) -> Self {
        Self::OpenAiCompat {
            base_url: "http://127.0.0.1:11434/v1".into(),
            model: model.into(),
            api_key: None,
        }
    }

    pub fn build(self) -> Result<Box<dyn AiProvider>, AiError> {
        match self {
            Self::OpenAiCompat {
                base_url,
                model,
                api_key,
            } => Ok(Box::new(openai::OpenAiCompatProvider::new(
                base_url, model, api_key,
            ))),
            Self::Anthropic { model, api_key } => {
                if api_key.trim().is_empty() {
                    return Err(AiError::NotConfigured("ANTHROPIC_API_KEY is empty".into()));
                }
                Ok(Box::new(anthropic::AnthropicProvider::new(model, api_key)))
            }
            Self::CodexCli { binary, model } => {
                Ok(Box::new(codex::CodexCliProvider::new(binary, model)))
            }
        }
    }
}
