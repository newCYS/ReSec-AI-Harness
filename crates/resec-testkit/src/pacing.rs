//! Streaming simulation, chunking, and event stream collectors.

use std::time::Duration;

use futures::StreamExt;
use resec_agent::stream::{AssistantMessageEvent, ModelStream};
use resec_agent::types::{AssistantMessage, StopReason, ToolCall, Usage};
use resec_ai::AssistantMessageEventStream;
use resec_types::ai::{
    AssistantMessage as AiAssistantMessage, AssistantMessageEvent as AiAssistantMessageEvent,
    DoneStopReason, ErrorStopReason, ToolCall as AiToolCall, Usage as AiUsage,
};

/// Collector that consumes an agent [`ModelStream`] and aggregates all events, text, thinking, and tool calls.
#[derive(Debug, Clone, Default)]
pub struct StreamCollector {
    pub events: Vec<AssistantMessageEvent>,
    pub accumulated_text: String,
    pub accumulated_thinking: String,
    pub tool_calls: Vec<ToolCall>,
    pub final_message: Option<AssistantMessage>,
    pub stop_reason: Option<StopReason>,
    pub usage: Option<Usage>,
}

impl StreamCollector {
    /// Create a new empty stream collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest a single [`AssistantMessageEvent`] into the collector.
    pub fn ingest(&mut self, event: AssistantMessageEvent) {
        match &event {
            AssistantMessageEvent::TextDelta { delta, .. } => {
                self.accumulated_text.push_str(delta);
            }
            AssistantMessageEvent::ThinkingDelta { delta, .. } => {
                self.accumulated_thinking.push_str(delta);
            }
            AssistantMessageEvent::ToolCallEnd { tool_call, .. } => {
                self.tool_calls.push(tool_call.clone());
            }
            AssistantMessageEvent::Done { reason, message } => {
                self.stop_reason = Some(*reason);
                self.usage = Some(message.usage.clone());
                self.final_message = Some(message.clone());
            }
            AssistantMessageEvent::Error { reason, error } => {
                self.stop_reason = Some(*reason);
                self.usage = Some(error.usage.clone());
                self.final_message = Some(error.clone());
            }
            _ => {}
        }
        self.events.push(event);
    }

    /// Consume a [`ModelStream`] until completion and return the aggregated collector.
    ///
    /// # Errors
    ///
    /// Returns any error emitted by the stream result future.
    pub async fn from_model_stream(
        mut stream: Box<dyn ModelStream>,
    ) -> Result<Self, anyhow::Error> {
        let mut collector = Self::new();
        while let Some(event) = stream.next_event().await {
            collector.ingest(event);
        }
        if collector.final_message.is_none() {
            if let Ok(msg) = stream.result().await {
                collector.final_message = Some(msg);
            }
        }
        Ok(collector)
    }

    /// Access accumulated text content.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.accumulated_text
    }

    /// Access accumulated thinking content.
    #[must_use]
    pub fn thinking(&self) -> &str {
        &self.accumulated_thinking
    }

    /// Access captured tool calls.
    #[must_use]
    pub fn tool_calls(&self) -> &[ToolCall] {
        &self.tool_calls
    }

    /// Access the completion stop reason, if finished.
    #[must_use]
    pub fn stop_reason(&self) -> Option<StopReason> {
        self.stop_reason
    }
}

/// Collector that consumes a provider-level [`AssistantMessageEventStream`] and aggregates all events, text, thinking, and tool calls.
#[derive(Debug, Clone, Default)]
pub struct AiEventCollector {
    pub events: Vec<AiAssistantMessageEvent>,
    pub accumulated_text: String,
    pub accumulated_thinking: String,
    pub tool_calls: Vec<AiToolCall>,
    pub final_message: Option<AiAssistantMessage>,
    pub done_reason: Option<DoneStopReason>,
    pub error_reason: Option<ErrorStopReason>,
    pub usage: Option<AiUsage>,
}

impl AiEventCollector {
    /// Create a new empty AI event stream collector.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest a single [`AiAssistantMessageEvent`] into the collector.
    pub fn ingest(&mut self, event: AiAssistantMessageEvent) {
        match &event {
            AiAssistantMessageEvent::TextDelta { delta, .. } => {
                self.accumulated_text.push_str(delta);
            }
            AiAssistantMessageEvent::ThinkingDelta { delta, .. } => {
                self.accumulated_thinking.push_str(delta);
            }
            AiAssistantMessageEvent::ToolcallEnd { tool_call, .. } => {
                self.tool_calls.push(tool_call.clone());
            }
            AiAssistantMessageEvent::Done { reason, message } => {
                self.done_reason = Some(*reason);
                self.usage = Some(message.usage);
                self.final_message = Some(message.clone());
            }
            AiAssistantMessageEvent::Error { reason, error } => {
                self.error_reason = Some(*reason);
                self.usage = Some(error.usage);
                self.final_message = Some(error.clone());
            }
            _ => {}
        }
        self.events.push(event);
    }

    /// Consume an [`AssistantMessageEventStream`] until completion.
    pub async fn from_event_stream(mut stream: AssistantMessageEventStream) -> Self {
        let mut collector = Self::new();
        while let Some(event) = stream.next().await {
            collector.ingest(event);
        }
        collector
    }

    /// Access accumulated text content.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.accumulated_text
    }

    /// Access accumulated thinking content.
    #[must_use]
    pub fn thinking(&self) -> &str {
        &self.accumulated_thinking
    }

    /// Access captured tool calls.
    #[must_use]
    pub fn tool_calls(&self) -> &[AiToolCall] {
        &self.tool_calls
    }
}

/// Chunker utility for simulating streaming token/chunk delivery.
pub struct PacingChunker;

impl PacingChunker {
    /// Slice a string into character chunks of approximately `chunk_size` characters.
    #[must_use]
    pub fn chunk_by_chars(text: &str, chunk_size: usize) -> Vec<String> {
        if chunk_size == 0 || text.is_empty() {
            return if text.is_empty() {
                Vec::new()
            } else {
                vec![text.to_string()]
            };
        }
        let chars: Vec<char> = text.chars().collect();
        chars
            .chunks(chunk_size)
            .map(|chunk| chunk.iter().collect::<String>())
            .collect()
    }

    /// Slice a string into whitespace-separated word chunks (preserving whitespace).
    #[must_use]
    pub fn chunk_by_words(text: &str) -> Vec<String> {
        let mut chunks = Vec::new();
        let mut current = String::new();
        for ch in text.chars() {
            current.push(ch);
            if ch.is_whitespace() {
                chunks.push(std::mem::take(&mut current));
            }
        }
        if !current.is_empty() {
            chunks.push(current);
        }
        chunks
    }
}

/// Stream generator helper simulating paced chunk delivery with async delays.
///
/// If `delay` is `Duration::ZERO`, chunks are yielded without sleeping.
pub async fn sleep_paced_step(delay: Duration) {
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
}
