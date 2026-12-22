//! Codex CLI provider wrapping an installed `codex` binary (`codex exec`),
//! giving Windows users access to their ChatGPT plan just like the Mac companion.

use async_trait::async_trait;
use tokio::process::Command;

use crate::{AiError, AiProvider, ChatRequest, ChatResponse, Role};

pub struct CodexCliProvider {
    binary: String,
    model: String,
}

impl CodexCliProvider {
    pub fn new(binary: Option<String>, model: Option<String>) -> Self {
        Self {
            binary: binary.unwrap_or_else(|| "codex".into()),
            model: model.unwrap_or_else(|| "default".into()),
        }
    }
}

#[async_trait]
impl AiProvider for CodexCliProvider {
    fn id(&self) -> &'static str {
        "codex-cli"
    }

    fn model(&self) -> &str {
        &self.model
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse, AiError> {
        let mut prompt = String::new();
        if let Some(sys) = req.system {
            prompt.push_str("System: ");
            prompt.push_str(&sys);
            prompt.push_str("\n\n");
        }
        for msg in req.messages {
            let tag = match msg.role {
                Role::System => "System",
                Role::User => "User",
                Role::Assistant => "Assistant",
            };
            prompt.push_str(tag);
            prompt.push_str(": ");
            prompt.push_str(&msg.content);
            prompt.push('\n');
        }

        let mut cmd = Command::new(&self.binary);
        cmd.arg("exec");
        if self.model != "default" {
            cmd.arg("--model").arg(&self.model);
        }
        cmd.arg(&prompt);

        let output = cmd
            .output()
            .await
            .map_err(|e| AiError::Process(format!("failed to launch `{}`: {e}", self.binary)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AiError::Process(format!(
                "`{}` exited with {}: {}",
                self.binary, output.status, stderr
            )));
        }

        let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let json_val = serde_json::from_str(&text).ok();

        Ok(ChatResponse {
            text,
            model: self.model.clone(),
            json: json_val,
        })
    }
}
