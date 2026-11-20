//! Tool definition trait, execution context, and output structures.
//!
//! Adapted from upstream tool harness (`crates/pa-core/src/tools/tool_definition.rs`) and
//! `OpenCode` (`packages/core/src/tool/runtime.ts`).

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::ToolError;

/// Individual content block in a tool's output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ToolContent {
    Text {
        text: String,
    },
    Image {
        data: String,
        #[serde(rename = "mimeType")]
        mime_type: String,
    },
}

impl ToolContent {
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text { text: text.into() }
    }

    #[must_use]
    pub fn image(data: impl Into<String>, mime_type: impl Into<String>) -> Self {
        Self::Image {
            data: data.into(),
            mime_type: mime_type.into(),
        }
    }

    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text { text } => Some(text),
            Self::Image { .. } => None,
        }
    }
}

/// The result returned by a tool run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ToolOutput {
    pub content: Vec<ToolContent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
    #[serde(default)]
    pub is_error: bool,
}

impl ToolOutput {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![ToolContent::text(text)],
            details: None,
            is_error: false,
        }
    }

    #[must_use]
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ToolContent::text(message)],
            details: None,
            is_error: true,
        }
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn push_text(&mut self, text: impl Into<String>) {
        self.content.push(ToolContent::text(text));
    }

    #[must_use]
    pub fn first_text(&self) -> Option<&str> {
        self.content.iter().find_map(ToolContent::as_text)
    }

    #[must_use]
    pub fn all_text(&self) -> String {
        self.content
            .iter()
            .filter_map(ToolContent::as_text)
            .collect::<Vec<_>>()
            .join("\n\n")
    }
}

/// Context supplied to every tool execution.
#[derive(Clone)]
pub struct ToolContext {
    pub cwd: PathBuf,
    pub cancel: resec_sandbox::CancelToken,
    pub on_update: Option<Arc<dyn Fn(ToolOutput) + Send + Sync>>,
    pub metadata: serde_json::Value,
}

impl std::fmt::Debug for ToolContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolContext")
            .field("cwd", &self.cwd)
            .field("metadata", &self.metadata)
            .finish_non_exhaustive()
    }
}

impl ToolContext {
    #[must_use]
    pub fn new(cwd: impl AsRef<Path>) -> Self {
        Self {
            cwd: cwd.as_ref().to_path_buf(),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    #[must_use]
    pub fn with_cancel(mut self, cancel: resec_sandbox::CancelToken) -> Self {
        self.cancel = cancel;
        self
    }

    #[must_use]
    pub fn with_update_handler(mut self, on_update: Arc<dyn Fn(ToolOutput) + Send + Sync>) -> Self {
        self.on_update = Some(on_update);
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, metadata: serde_json::Value) -> Self {
        self.metadata = metadata;
        self
    }
}

/// Dynamic future type returned by tool execution.
pub type ToolFuture<'a> =
    Pin<Box<dyn std::future::Future<Output = Result<ToolOutput, ToolError>> + Send + 'a>>;

/// Core model-facing tool interface.
pub trait Tool: Send + Sync {
    /// Unique identifier for this tool (e.g. `"read"`, `"write"`, `"shell"`).
    fn id(&self) -> &str;

    /// Human- and model-facing description of what the tool does.
    fn description(&self) -> &str;

    /// Valid JSON schema describing the expected input parameters.
    fn parameters_schema(&self) -> serde_json::Value;

    /// Execute the tool within the provided context and input arguments.
    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a>;

    /// Wire representation sent to language model providers.
    fn to_model_tool(&self) -> resec_types::ai::Tool {
        resec_types::ai::Tool {
            name: self.id().to_string(),
            description: self.description().to_string(),
            parameters: self.parameters_schema(),
        }
    }
}

/// Helper generating JSON Schema using `schemars`.
#[must_use]
pub fn schema_of<T: schemars::JsonSchema>() -> serde_json::Value {
    let schema = schemars::schema_for!(T);
    serde_json::to_value(schema).unwrap_or(serde_json::Value::Null)
}
