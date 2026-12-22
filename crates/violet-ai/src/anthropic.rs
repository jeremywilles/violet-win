//! Anthropic Messages API provider.

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::{AiError, AiProvider, ChatRequest, ChatResponse, Role};

const ANTHROPIC_URL: &str = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_VERSION: &str = "2023-06-01";

pub struct AnthropicProvider {
    client: reqwest::Client,
    model: String,
    api_key: String,
}

impl AnthropicProvider {
    pub fn new(model: impl Into<String>, api_key: impl Into<String>) -> Self {
        Self {
            client: reqwest::Client::new(),
            model: model.into(),
            api_key: api_key.into(),
        }
    }
}

#[async_trait]
impl AiProvider for AnthropicProvider {
    fn id(&self) -> &'static str {
        "anthropic"
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse, AiError> {
        let mut system_parts = Vec::new();
        if let Some(sys) = req.system {
            system_parts.push(sys);
        }
        let mut messages = Vec::new();
        for m in req.messages {
            match m.role {
                Role::System => system_parts.push(m.content),
                Role::User => messages.push(json!({ "role": "user", "content": m.content })),
                Role::Assistant => {
                    messages.push(json!({ "role": "assistant", "content": m.content }))
                }
            }
        }
        if let Some(schema) = req.json_schema {
            system_parts.push(format!(
                "Respond with valid JSON matching this JSON Schema only (no markdown fences): {schema}"
            ));
        }

        let mut body = json!({
            "model": self.model,
            "max_tokens": req.max_tokens.unwrap_or(2048),
            "messages": messages,
        });
        if !system_parts.is_empty() {
            body["system"] = json!(system_parts.join("\n\n"));
        }

        let resp = self
            .client
            .post(ANTHROPIC_URL)
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", ANTHROPIC_VERSION)
            .json(&body)
            .send()
            .await?;

        let status = resp.status().as_u16();
        let text_body = resp.text().await?;
        if status >= 400 {
            return Err(AiError::Api {
                status,
                body: text_body,
            });
        }

        let parsed: Value =
            serde_json::from_str(&text_body).map_err(|e| AiError::Parse(e.to_string()))?;
        let text = parsed["content"]
            .as_array()
            .and_then(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("text").and_then(Value::as_str))
                    .next()
            })
            .ok_or_else(|| AiError::Parse("missing content[0].text".into()))?
            .to_string();
        let model = parsed["model"]
            .as_str()
            .unwrap_or(&self.model)
            .to_string();
        let json_val = serde_json::from_str::<Value>(&text).ok();

        Ok(ChatResponse {
            text,
            model,
            json: json_val,
        })
    }
}
