//! OpenAI & OpenAI-compatible HTTP provider (works with OpenAI, Ollama,
//! llama.cpp server, LM Studio, and OpenRouter).

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::{AiError, AiProvider, ChatRequest, ChatResponse, Role};

pub struct OpenAiCompatProvider {
    client: reqwest::Client,
    base_url: String,
    model: String,
    api_key: Option<String>,
}

impl OpenAiCompatProvider {
    pub fn new(
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: Option<String>,
    ) -> Self {
        Self {
            client: reqwest::Client::new(),
            base_url: base_url.into().trim_end_matches('/').to_string(),
            model: model.into(),
            api_key,
        }
    }
}

#[async_trait]
impl AiProvider for OpenAiCompatProvider {
    fn id(&self) -> &'static str {
        "openai-compat"
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse, AiError> {
        let mut messages = Vec::new();
        if let Some(sys) = req.system {
            messages.push(json!({ "role": "system", "content": sys }));
        }
        for m in req.messages {
            let role = match m.role {
                Role::System => "system",
                Role::User => "user",
                Role::Assistant => "assistant",
            };
            messages.push(json!({ "role": role, "content": m.content }));
        }

        let mut body = json!({
            "model": self.model,
            "messages": messages,
        });
        if let Some(max_tokens) = req.max_tokens {
            body["max_tokens"] = json!(max_tokens);
        }
        if let Some(schema) = req.json_schema {
            body["response_format"] = json!({
                "type": "json_schema",
                "json_schema": {
                    "name": "violet_response",
                    "schema": schema,
                }
            });
        }

        let url = format!("{}/chat/completions", self.base_url);
        let mut http = self.client.post(&url).json(&body);
        if let Some(ref key) = self.api_key {
            if !key.trim().is_empty() {
                http = http.bearer_auth(key);
            }
        }

        let resp = http.send().await?;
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
        let text = parsed["choices"][0]["message"]["content"]
            .as_str()
            .ok_or_else(|| AiError::Parse("missing choices[0].message.content".into()))?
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
