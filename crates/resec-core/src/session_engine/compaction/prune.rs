//! Non-destructive pruning of old tool-result payloads in active model context.
//!
//! Operates strictly on cloned in-memory message slices so full pre-compaction
//! tool outputs remain intact on disk in the append-only `JSONL` tree.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use serde_json::json;

use resec_types::ai::{TextContent, ToolResultMessage, UserContentBlock};
use resec_types::session::AgentMessage;
use resec_types::JsonMap;

use super::{div4, estimate_tokens};

/// Default token volume of recent tool outputs protected from pruning.
pub const DEFAULT_PRUNE_PROTECT_TOKENS: u64 = 40_000;
/// Default minimum net tokens that must be reclaimable before pruning applies.
pub const DEFAULT_PRUNE_MINIMUM_TOKENS: u64 = 20_000;
/// Default number of most-recent user turns whose tool outputs stay protected.
pub const DEFAULT_PRUNE_PROTECTED_RECENT_TURNS: usize = 2;
/// Default tool names exempt from non-destructive pruning.
pub const DEFAULT_PRUNE_PROTECTED_TOOLS: &[&str] = &["skill"];
/// Replacement text substituted into pruned in-memory tool results.
pub const PRUNED_TOOL_OUTPUT_PLACEHOLDER: &str =
    "[Old tool result content cleared; full output remains recoverable in session history]";

/// Policy configuring non-destructive pruning of old tool-result payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolResultPruneConfig {
    /// Whether tool-result pruning is enabled.
    pub enabled: bool,
    /// Token volume of recent tool outputs to retain untouched.
    pub protect_tokens: u64,
    /// Minimum total tokens that must be reclaimed before applying any prune.
    pub minimum_reclaim_tokens: u64,
    /// Number of most-recent user turns whose tool outputs stay protected.
    pub protect_recent_user_turns: usize,
    /// Tool names excluded from pruning (default: `["skill"]`).
    pub protected_tools: Vec<String>,
}

impl Default for ToolResultPruneConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            protect_tokens: DEFAULT_PRUNE_PROTECT_TOKENS,
            minimum_reclaim_tokens: DEFAULT_PRUNE_MINIMUM_TOKENS,
            protect_recent_user_turns: DEFAULT_PRUNE_PROTECTED_RECENT_TURNS,
            protected_tools: DEFAULT_PRUNE_PROTECTED_TOOLS
                .iter()
                .map(|name| (*name).to_string())
                .collect(),
        }
    }
}

/// Metadata describing a single pruned tool-result message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrunedToolResultInfo {
    /// Zero-based index inside the pruned message slice.
    pub message_index: usize,
    /// Original tool-call identifier (`toolCallId`).
    pub tool_call_id: String,
    /// Tool name associated with the result (`toolName`).
    pub tool_name: String,
    /// Estimated tokens before pruning.
    pub tokens_before: u64,
    /// Estimated tokens remaining in the placeholder.
    pub tokens_after: u64,
}

/// Result of running [`prune_tool_results`] over an in-memory message list.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolResultPruneReport {
    /// Message list with eligible old tool results cleared (or unchanged clone when not applied).
    pub messages: Vec<AgentMessage>,
    /// Sorted list of pruned entries (empty when `applied` is `false`).
    pub pruned: Vec<PrunedToolResultInfo>,
    /// Net tokens reclaimed (`sum(tokens_before - tokens_after)`).
    pub tokens_reclaimed: u64,
    /// Whether pruning met `minimum_reclaim_tokens` and mutated `messages`.
    pub applied: bool,
}

/// Prunes older tool-result payloads from `messages` without mutating any persisted `JSONL` entry.
///
/// Walks `messages` in reverse:
/// - stops upon reaching a [`AgentMessage::CompactionSummary`] boundary,
/// - keeps all tool outputs inside the most recent `protect_recent_user_turns` user turns,
/// - skips tools listed in `protected_tools` (such as `skill`),
/// - stops if an already-pruned tool result is encountered,
/// - protects the most recent `protect_tokens` worth of tool output,
/// - applies the replacement only if net reclaimed tokens meet `minimum_reclaim_tokens`.
#[must_use]
pub fn prune_tool_results(
    messages: &[AgentMessage],
    config: &ToolResultPruneConfig,
) -> ToolResultPruneReport {
    let mut output = messages.to_vec();
    if !config.enabled || output.is_empty() {
        return ToolResultPruneReport {
            messages: output,
            pruned: Vec::new(),
            tokens_reclaimed: 0,
            applied: false,
        };
    }

    let placeholder_tokens = div4(PRUNED_TOOL_OUTPUT_PLACEHOLDER.chars().count() as u64);
    let mut user_turns_seen: usize = 0;
    let mut total_tool_tokens_seen: u64 = 0;
    let mut reclaimable: u64 = 0;
    let mut candidates: Vec<PrunedToolResultInfo> = Vec::new();

    for idx in (0..output.len()).rev() {
        match &output[idx] {
            AgentMessage::CompactionSummary(_) => break,
            AgentMessage::User(_) => {
                user_turns_seen = user_turns_seen.saturating_add(1);
            }
            AgentMessage::ToolResult(result) => {
                if user_turns_seen < config.protect_recent_user_turns {
                    continue;
                }
                if config
                    .protected_tools
                    .iter()
                    .any(|name| name == &result.tool_name)
                {
                    continue;
                }
                if is_already_pruned(result) {
                    break;
                }
                let tokens = estimate_tokens(&output[idx]);
                total_tool_tokens_seen = total_tool_tokens_seen.saturating_add(tokens);
                if total_tool_tokens_seen > config.protect_tokens && tokens > placeholder_tokens {
                    let net = tokens - placeholder_tokens;
                    reclaimable = reclaimable.saturating_add(net);
                    candidates.push(PrunedToolResultInfo {
                        message_index: idx,
                        tool_call_id: result.tool_call_id.clone(),
                        tool_name: result.tool_name.clone(),
                        tokens_before: tokens,
                        tokens_after: placeholder_tokens,
                    });
                }
            }
            _ => {}
        }
    }

    if candidates.is_empty() || reclaimable < config.minimum_reclaim_tokens {
        return ToolResultPruneReport {
            messages: output,
            pruned: Vec::new(),
            tokens_reclaimed: 0,
            applied: false,
        };
    }

    for candidate in &candidates {
        if let Some(AgentMessage::ToolResult(result)) = output.get_mut(candidate.message_index) {
            result.content = vec![UserContentBlock::Text(TextContent {
                text: PRUNED_TOOL_OUTPUT_PLACEHOLDER.to_string(),
                text_signature: None,
                rest: JsonMap::new(),
            })];
            result.details = Some(json!({
                "pruned": true,
                "tokensBefore": candidate.tokens_before,
            }));
        }
    }

    candidates.sort_by_key(|info| info.message_index);

    ToolResultPruneReport {
        messages: output,
        pruned: candidates,
        tokens_reclaimed: reclaimable,
        applied: true,
    }
}

fn is_already_pruned(result: &ToolResultMessage) -> bool {
    if result.content.len() != 1 {
        return false;
    }
    matches!(
        result.content.first(),
        Some(UserContentBlock::Text(text)) if text.text == PRUNED_TOOL_OUTPUT_PLACEHOLDER
    )
}
