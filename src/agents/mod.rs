//! Native conversations. Provider access and project context are independent.
pub mod automation;
pub mod blueprint;
pub mod context;
pub mod kibo;
pub mod orchestrator;
pub mod providers;
pub mod runtime;
pub mod subscription;
pub mod tools;
pub mod vault;

use providers::Format;
use tools::ChatTurn;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    OpenAI,
    Anthropic,
    Glm,
    DeepSeek,
    Custom,
    Codex,
    Claude,
}
impl Provider {
    pub const ALL: [Self; 7] = [
        Self::OpenAI,
        Self::Anthropic,
        Self::Glm,
        Self::DeepSeek,
        Self::Custom,
        Self::Codex,
        Self::Claude,
    ];

    pub fn cli(self) -> Option<&'static str> {
        match self {
            Self::Codex => Some("codex"),
            Self::Claude => Some("claude"),
            _ => None,
        }
    }

    pub fn profile(self) -> Profile {
        let (url, format) = match self {
            Self::OpenAI => ("https://api.openai.com/v1/responses", Format::Responses),
            Self::Anthropic => ("https://api.anthropic.com/v1/messages", Format::Messages),
            Self::DeepSeek => ("https://api.deepseek.com/chat/completions", Format::Chat),
            Self::Glm => (
                "https://api.z.ai/api/paas/v4/chat/completions",
                Format::Chat,
            ),
            _ => ("", Format::Chat),
        };
        Profile {
            provider: self,
            url: url.into(),
            format,
            model: String::new(),
            key: Default::default(),
            context: "524288".into(),
            output: "2048".into(),
            temperature: String::new(),
            reasoning_effort: None,
            stream: true,
        }
    }
}
impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::OpenAI => "OpenAI",
            Self::Anthropic => "Anthropic",
            Self::Glm => "GLM / Z.ai",
            Self::DeepSeek => "DeepSeek",
            Self::Custom => "Custom API",
            Self::Codex => "ChatGPT via Codex",
            Self::Claude => "Claude via local CLI",
        })
    }
}

#[derive(Clone)]
pub struct Profile {
    pub provider: Provider,
    pub url: String,
    pub format: Format,
    pub model: String,
    pub key: Zeroizing<String>,
    pub context: String,
    pub output: String,
    pub temperature: String,
    pub reasoning_effort: Option<orchestrator::ReasoningEffort>,
    pub stream: bool,
}

#[derive(serde::Serialize)]
pub struct Turn<'a> {
    pub role: &'static str,
    pub content: &'a str,
}

impl Profile {
    pub fn validate(&self, turns: &[Turn<'_>]) -> Result<(), &'static str> {
        let len_sum: usize = turns.iter().map(|t| t.content.len()).sum();
        self.validate_counts(turns.len(), len_sum)
    }

    pub fn validate_chat_turns(&self, turns: &[ChatTurn]) -> Result<(), &'static str> {
        let len_sum: usize = turns.iter().map(ChatTurn::byte_len).sum();
        self.validate_counts(turns.len(), len_sum)
    }

    fn validate_counts(&self, count: usize, total_bytes: usize) -> Result<(), &'static str> {
        let Some(limit) = self
            .context
            .parse::<usize>()
            .ok()
            .filter(|v| (1..=1_048_576).contains(v))
        else {
            return Err("Set context to 1-1048576 bytes.");
        };
        if count == 0 || count > 256 || total_bytes > limit {
            return Err(
                "Conversation exceeds context. Start a new chat or increase the byte limit.",
            );
        }
        if !(providers::catalog::valid_id(&self.model)
            || self.model.is_empty() && self.provider.cli().is_some())
        {
            return Err("Select a model from your provider.");
        }
        Ok(())
    }
}
