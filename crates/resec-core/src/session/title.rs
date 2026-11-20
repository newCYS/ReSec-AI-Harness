//! Automatic and on-demand session title generation (`PROMPT_TITLE`).
//!
//! Generates concise, sentence-cased session titles using the configured small model (falling back
//! to the primary session model when unavailable or failing), frames transcripts in `<message>` /
//! `<conversation>` blocks so the model names rather than answers requests, and persists titles
//! into `JSONL` `session_info` entries.

#![forbid(unsafe_code)]

use std::future::Future;

use resec_ai::types::{
    AssistantContent, AssistantMessage, Context, Message, Model, SimpleStreamOptions,
    StreamOptions, TextSignaturePhase, TextSignatureV1, Usage, UserMessage,
    UserMessageContent as AiUserContent,
};
use resec_config::{ModelSelection, ResecConfig};
use resec_store::jsonl::{format_iso, parse_iso_to_millis, JsonlSession, JsonlStoreError};
use resec_types::session::{AgentMessage, SessionStateStatus};
use thiserror::Error;

use crate::agents::{AgentRegistry, PROMPT_TITLE};

/// Maximum title length before UTF-8 safe `...` truncation (matches `OpenCode` `MAX_LENGTH`).
pub const MAX_TITLE_CHARS: usize = 100;
/// Maximum characters from the first user message in `<message>` / `Original request:`.
pub const MAX_FIRST_MESSAGE_CHARS: usize = 2_000;
/// Maximum total characters for bounded conversation regeneration prompts.
pub const MAX_CONVERSATION_CONTEXT_CHARS: usize = 8_000;
/// Default output token cap for title generation requests.
pub const DEFAULT_TITLE_MAX_TOKENS: u64 = 64;
/// Default sampling temperature for title generation requests.
pub const DEFAULT_TITLE_TEMPERATURE: f64 = 0.5;

const SMALL_MODEL_HINTS: &[&str] = &["flash-lite", "flash", "haiku", "mini", "nano", "small"];

const TITLE_STOPWORDS: &[&str] = &[
    "a", "an", "and", "as", "at", "by", "for", "from", "in", "into", "nor", "of", "on", "onto",
    "or", "over", "per", "the", "to", "via", "with",
];

const KNOWN_PROPER_NOUNS: &[&str] = &[
    "anthropic",
    "aws",
    "azure",
    "cargo",
    "chrome",
    "claude",
    "cloudflare",
    "debian",
    "docker",
    "firefox",
    "gemini",
    "git",
    "github",
    "gitlab",
    "google",
    "java",
    "javascript",
    "kubernetes",
    "linux",
    "macos",
    "microsoft",
    "node",
    "openai",
    "postgres",
    "postgresql",
    "python",
    "react",
    "resec",
    "rust",
    "sqlite",
    "svelte",
    "tokio",
    "typescript",
    "ubuntu",
    "vite",
    "windows",
];

/// Distinguishes root sessions from forked/child sessions for fallback display labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    /// Top-level user session.
    Root,
    /// Forked or subagent child session.
    Child,
}

/// Controls whether title generation builds a first-message prompt or full-conversation prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TitleGenerationMode {
    /// First automatic title after the opening user+assistant exchange.
    InitialAfterFirstExchange,
    /// Explicit regeneration using recent conversation context.
    Regenerate,
}

/// Ordered model candidates for title generation (small/fast model first, primary fallback).
#[derive(Debug, Clone, PartialEq)]
pub struct TitleModelPlan {
    /// Primary candidate selected for title generation.
    pub preferred: Model,
    /// Fallback candidate when `preferred` fails or yields no usable title.
    pub fallback: Option<Model>,
}

/// Result returned after a model successfully produces a normalized session title.
#[derive(Debug, Clone, PartialEq)]
pub struct TitleGenerationOutcome {
    /// Sanitized, sentence-cased title ready for persistence.
    pub title: String,
    /// Concrete model id that produced the title.
    pub model_used: String,
    /// Provider id that served the request.
    pub provider_used: String,
    /// Token/cost accounting from the winning completion.
    pub usage: Usage,
}

/// Errors returned by title generation and persistence helpers.
#[derive(Debug, Error)]
pub enum TitleError {
    /// Conversation contains no non-empty user message to summarize.
    #[error("cannot generate session title without a user message")]
    NoUserMessage,
    /// Model failed to produce a usable title on all candidate models.
    #[error("title generation failed: {0}")]
    CompletionFailed(String),
    /// Provider returned only empty/unusable title text on all candidates.
    #[error("model returned empty title output")]
    EmptyModelResponse,
    /// Failed to persist generated title into the `JSONL` session log.
    #[error("failed to persist generated session title: {0}")]
    Store(#[from] JsonlStoreError),
}

/// Asynchronous completion seam used to decouple title generation from HTTP transport in tests.
pub trait TitleCompleter: Send + Sync {
    /// Executes one non-streaming completion for `model` and `context`.
    fn complete(
        &self,
        model: &Model,
        context: Context,
        options: SimpleStreamOptions,
    ) -> impl Future<Output = Result<AssistantMessage, String>> + Send;
}

/// Production [`TitleCompleter`] backed by [`resec_ai::complete_simple`].
#[derive(Debug, Default, Clone)]
pub struct AiTitleCompleter {
    /// Optional explicit API key override passed in `StreamOptions`.
    pub api_key: Option<String>,
}

impl TitleCompleter for AiTitleCompleter {
    async fn complete(
        &self,
        model: &Model,
        context: Context,
        mut options: SimpleStreamOptions,
    ) -> Result<AssistantMessage, String> {
        if options.base.api_key.is_none() {
            options.base.api_key.clone_from(&self.api_key);
        }
        resec_ai::complete_simple(model, &context, Some(options))
            .await
            .map_err(|err| err.to_string())
    }
}

/// Formats the timestamped fallback session title (`New session - ...` / `Child session - ...`).
#[must_use]
pub fn format_fallback_title(kind: SessionKind, created_ms: u64) -> String {
    let prefix = match kind {
        SessionKind::Root => "New session",
        SessionKind::Child => "Child session",
    };
    let clamped = i64::try_from(created_ms).unwrap_or(i64::MAX);
    format!("{prefix} - {}", format_iso(clamped))
}

/// Returns `true` when `title` is missing, blank, or matches the historical fallback timestamp shape.
#[must_use]
pub fn is_fallback_title(title: Option<&str>) -> bool {
    let Some(raw) = title.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let rest = raw
        .strip_prefix("New session - ")
        .or_else(|| raw.strip_prefix("Child session - "));
    let Some(ts) = rest else {
        return false;
    };
    is_iso_millis_stamp(ts)
}

/// Returns `true` when `title` is unset/blank or equals the exact root fallback for `created_ms`.
#[must_use]
pub fn is_exact_root_fallback(title: Option<&str>, created_ms: u64) -> bool {
    let Some(raw) = title.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    raw == format_fallback_title(SessionKind::Root, created_ms)
}

/// Collapses missing and fallback titles to compact display labels (`New session` / `Child session`).
#[must_use]
pub fn display_label(title: Option<&str>, kind: SessionKind) -> String {
    match title.map(str::trim).filter(|s| !s.is_empty()) {
        Some(t) if !is_fallback_title(Some(t)) => t.to_string(),
        _ => match kind {
            SessionKind::Root => "New session".to_string(),
            SessionKind::Child => "Child session".to_string(),
        },
    }
}

/// Returns `true` when a session is still untitled and has completed at least one user+assistant
/// exchange (the auto-title trigger after the first exchange).
#[must_use]
pub fn should_auto_title(
    current_title: Option<&str>,
    created_ms: u64,
    messages: &[AgentMessage],
) -> bool {
    if !is_exact_root_fallback(current_title, created_ms) {
        return false;
    }
    let mut saw_user = false;
    let mut saw_assistant = false;
    for msg in messages {
        match msg {
            AgentMessage::User(u) if !u.content.text().trim().is_empty() => saw_user = true,
            AgentMessage::Assistant(_) if saw_user => saw_assistant = true,
            _ => {}
        }
        if saw_user && saw_assistant {
            return true;
        }
    }
    false
}

/// Resolves the system prompt for title generation from the `title` agent config, falling back
/// to built-in [`PROMPT_TITLE`].
#[must_use]
pub fn resolve_title_system_prompt(agents: Option<&AgentRegistry>) -> String {
    agents
        .and_then(|reg| reg.get("title"))
        .and_then(|agent| agent.system.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| PROMPT_TITLE.to_string(), str::to_string)
}

/// Chooses the preferred small model for title generation plus an optional primary fallback.
///
/// Priority:
/// 1. Explicit `title` agent `model` override (resolved in `available`)
/// 2. `config.small_model` (resolved in `available`)
/// 3. Same-provider small-tier model from `available` (`flash-lite`, `flash`, `haiku`, `mini`,
///    `nano`, `small`) when `available` exposes a cheaper/smaller sibling
/// 4. `primary` itself (with `fallback: None`)
#[must_use]
pub fn select_title_models(
    config: &ResecConfig,
    agents: Option<&AgentRegistry>,
    primary: &Model,
    available: &[Model],
) -> TitleModelPlan {
    let agent_override = agents
        .and_then(|reg| reg.get("title"))
        .and_then(|agent| agent.model.as_ref())
        .and_then(|sel| resolve_selection(sel, available));

    let small_config = config
        .small_model
        .as_ref()
        .and_then(|sel| resolve_selection(sel, available));

    let preferred = agent_override
        .or(small_config)
        .or_else(|| pick_small_sibling(primary, available))
        .unwrap_or_else(|| primary.clone());

    let same_model = preferred.provider == primary.provider && preferred.id == primary.id;
    let fallback = (!same_model).then(|| primary.clone());

    TitleModelPlan {
        preferred,
        fallback,
    }
}

fn resolve_selection(selection: &ModelSelection, available: &[Model]) -> Option<Model> {
    available
        .iter()
        .find(|m| {
            m.provider.eq_ignore_ascii_case(&selection.provider_id)
                && m.id.eq_ignore_ascii_case(&selection.model)
        })
        .cloned()
}

fn pick_small_sibling(primary: &Model, available: &[Model]) -> Option<Model> {
    if is_small_model_id(&primary.id) {
        return None;
    }
    let mut best: Option<(usize, f64, &Model)> = None;
    for candidate in available {
        if candidate.provider != primary.provider || candidate.id == primary.id {
            continue;
        }
        let Some(tier) = small_hint_rank(&candidate.id) else {
            continue;
        };
        let price = candidate.cost.input.as_f64() + candidate.cost.output.as_f64();
        let replace = match best {
            None => true,
            Some((best_tier, best_price, _)) => (tier, price) < (best_tier, best_price),
        };
        if replace {
            best = Some((tier, price, candidate));
        }
    }
    best.map(|(_, _, m)| m.clone())
}

fn is_small_model_id(id: &str) -> bool {
    small_hint_rank(id).is_some()
}

fn small_hint_rank(id: &str) -> Option<usize> {
    let lower = id.to_ascii_lowercase();
    SMALL_MODEL_HINTS
        .iter()
        .position(|hint| lower.contains(hint))
}

/// Frames the first user message inside `<message>...</message>` for initial title generation.
#[must_use]
pub fn build_first_message_prompt(first_user_text: &str) -> String {
    let bounded = truncate_chars_plain(first_user_text.trim(), MAX_FIRST_MESSAGE_CHARS);
    format!(
        "Here is the first message of the conversation:\n\n<message>\n{bounded}\n</message>\n\nReply with only the title."
    )
}

/// Frames the opening request plus bounded recent user/assistant turns for regeneration.
#[must_use]
pub fn build_conversation_prompt(first_user_text: &str, messages: &[AgentMessage]) -> String {
    let original_slice = truncate_chars_plain(first_user_text.trim(), MAX_FIRST_MESSAGE_CHARS);
    let original = format!("Original request:\n{original_slice}");

    let mut skipped_first_user = false;
    let mut recent_parts = Vec::new();
    for msg in messages {
        match msg {
            AgentMessage::User(u) => {
                let text = u.content.text();
                let trimmed = text.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if !skipped_first_user && trimmed == first_user_text.trim() {
                    skipped_first_user = true;
                    continue;
                }
                skipped_first_user = true;
                recent_parts.push(format!("User: {trimmed}"));
            }
            AgentMessage::Assistant(a) => {
                let text = assistant_visible_text(a);
                if !text.is_empty() {
                    recent_parts.push(format!("Assistant: {text}"));
                }
            }
            _ => {}
        }
    }

    if recent_parts.is_empty() {
        return wrap_conversation_prompt(&original);
    }

    let prefix = format!("{original}\n\nRecent conversation:\n");
    let wrapper_len = wrap_conversation_prompt("").chars().count();
    let budget = MAX_CONVERSATION_CONTEXT_CHARS
        .saturating_sub(wrapper_len)
        .saturating_sub(prefix.chars().count());
    let joined = recent_parts.join("\n\n");
    let bounded_recent = tail_chars(&joined, budget);
    wrap_conversation_prompt(&format!("{prefix}{bounded_recent}"))
}

fn wrap_conversation_prompt(body: &str) -> String {
    format!(
        "Here is the conversation so far:\n\n<conversation>\n{body}\n</conversation>\n\nReply with only the title."
    )
}

/// Sanitizes model output (stripping quotes, labels, reasoning tags, and trailing periods),
/// normalizes Title Case or ALL-CAPS shouting into `PROMPT_TITLE` sentence case while keeping code
/// identifiers/acronyms/proper nouns intact, and caps at [`MAX_TITLE_CHARS`].
#[must_use]
pub fn sanitize_and_normalize_title(raw: &str) -> Option<String> {
    let cleaned_thoughts = strip_think_blocks(raw);
    let mut chosen: Option<String> = None;

    for raw_line in cleaned_thoughts.lines() {
        let mut line = strip_outer_quotes(raw_line.trim()).trim().to_string();
        line = strip_label_prefixes(&line);
        line = strip_outer_quotes(&line).trim().to_string();
        if !line.is_empty() {
            chosen = Some(line);
            break;
        }
    }

    let mut title = chosen?;
    title = title.split_whitespace().collect::<Vec<_>>().join(" ");
    if title.ends_with('.') && !title.ends_with("...") {
        title.pop();
        title = title.trim_end().to_string();
    }
    if title.is_empty() {
        return None;
    }

    let normalized = normalize_sentence_case(&title);
    let final_title = truncate_with_ellipsis(&normalized, MAX_TITLE_CHARS);
    (!final_title.is_empty()).then_some(final_title)
}

/// Generates a sanitized title using `plan.preferred`, falling back to `plan.fallback` on error or
/// empty output.
///
/// # Errors
///
/// Returns [`TitleError::NoUserMessage`] if `messages` has no non-empty user turn,
/// [`TitleError::CompletionFailed`] if all model attempts error, or
/// [`TitleError::EmptyModelResponse`] if all model outputs sanitize to empty text.
pub async fn generate_title<C: TitleCompleter>(
    completer: &C,
    plan: &TitleModelPlan,
    system_prompt: &str,
    messages: &[AgentMessage],
    mode: TitleGenerationMode,
) -> Result<TitleGenerationOutcome, TitleError> {
    let first_user = first_user_message_text(messages).ok_or(TitleError::NoUserMessage)?;
    let prompt = match mode {
        TitleGenerationMode::InitialAfterFirstExchange => build_first_message_prompt(&first_user),
        TitleGenerationMode::Regenerate => build_conversation_prompt(&first_user, messages),
    };

    let mut candidates: Vec<&Model> = vec![&plan.preferred];
    if let Some(fb) = plan.fallback.as_ref() {
        candidates.push(fb);
    }

    let mut last_error: Option<String> = None;
    let mut saw_empty = false;

    for candidate in candidates {
        let context = Context {
            system_prompt: (!system_prompt.trim().is_empty()).then(|| system_prompt.to_string()),
            messages: vec![Message::User(UserMessage {
                content: AiUserContent::Text(prompt.clone()),
                timestamp: 0,
                rest: resec_types::JsonMap::new(),
            })],
            tools: None,
        };
        let mut options = SimpleStreamOptions::from_base(StreamOptions {
            temperature: Some(DEFAULT_TITLE_TEMPERATURE),
            max_tokens: Some(title_max_tokens_for_model(candidate)),
            ..StreamOptions::default()
        });
        options.reasoning = None;

        match completer.complete(candidate, context, options).await {
            Ok(assistant) => {
                let raw = extract_non_commentary_text(&assistant);
                if let Some(title) = sanitize_and_normalize_title(&raw) {
                    return Ok(TitleGenerationOutcome {
                        title,
                        model_used: assistant.model,
                        provider_used: assistant.provider,
                        usage: assistant.usage,
                    });
                }
                saw_empty = true;
            }
            Err(err) => {
                tracing::warn!(
                    provider = %candidate.provider,
                    model = %candidate.id,
                    error = %err,
                    "title generation candidate failed"
                );
                last_error = Some(err);
            }
        }
    }

    if let Some(err) = last_error {
        if !saw_empty {
            return Err(TitleError::CompletionFailed(err));
        }
    }
    Err(TitleError::EmptyModelResponse)
}

/// Automatically generates and persists a session title onto `session` after the first exchange.
///
/// Returns `Ok(None)` without invoking any model if the session is already explicitly titled or
/// has not yet completed a user+assistant exchange on its active branch. Archived or crash sessions
/// continue untouched if no active branch exists.
///
/// # Errors
///
/// Returns [`TitleError`] on tree traversal, model completion, or `JSONL` append failure.
pub async fn auto_title_jsonl_session<C: TitleCompleter>(
    session: &mut JsonlSession,
    completer: &C,
    plan: &TitleModelPlan,
    system_prompt: &str,
) -> Result<Option<TitleGenerationOutcome>, TitleError> {
    let created_ms = parse_iso_to_millis(&session.header().timestamp).unwrap_or(0);
    if !is_exact_root_fallback(session.title(), created_ms) {
        return Ok(None);
    }

    let messages: Vec<AgentMessage> = session
        .active_branch()?
        .into_iter()
        .filter_map(|entry| match entry {
            resec_types::session::FileEntry::Message { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect();

    if !should_auto_title(session.title(), created_ms, &messages) {
        return Ok(None);
    }

    // Skip auto-titling when the latest session lifecycle state is Archived.
    let latest_status = session.entries().iter().rev().find_map(|e| match e {
        resec_types::session::FileEntry::SessionState { payload, .. } => Some(payload.state.status),
        _ => None,
    });
    if latest_status == Some(SessionStateStatus::Archived) {
        return Ok(None);
    }

    let outcome = generate_title(
        completer,
        plan,
        system_prompt,
        &messages,
        TitleGenerationMode::InitialAfterFirstExchange,
    )
    .await?;

    // Re-check right before committing in case a manual rename happened concurrently.
    if !is_exact_root_fallback(session.title(), created_ms) {
        return Ok(None);
    }
    session.append_session_info(Some(outcome.title.clone()))?;
    Ok(Some(outcome))
}

fn title_max_tokens_for_model(model: &Model) -> u64 {
    if model.max_tokens == 0 {
        DEFAULT_TITLE_MAX_TOKENS
    } else {
        DEFAULT_TITLE_MAX_TOKENS.min(model.max_tokens)
    }
}

fn first_user_message_text(messages: &[AgentMessage]) -> Option<String> {
    messages.iter().find_map(|msg| match msg {
        AgentMessage::User(u) => {
            let text = u.content.text();
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        _ => None,
    })
}

fn assistant_visible_text(assistant: &AssistantMessage) -> String {
    assistant
        .content
        .iter()
        .filter_map(|block| match block {
            AssistantContent::Text(t) => {
                let is_commentary = t
                    .text_signature
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<TextSignatureV1>(raw).ok())
                    .is_some_and(|sig| sig.phase == Some(TextSignaturePhase::Commentary));
                if is_commentary {
                    None
                } else {
                    let trimmed = t.text.trim();
                    (!trimmed.is_empty()).then_some(trimmed)
                }
            }
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn extract_non_commentary_text(assistant: &AssistantMessage) -> String {
    assistant_visible_text(assistant)
}

fn strip_think_blocks(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<think>") {
        out.push_str(&rest[..start]);
        let after = &rest[start + "<think>".len()..];
        if let Some(end) = after.find("</think>") {
            rest = &after[end + "</think>".len()..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn strip_outer_quotes(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        let next = if trimmed.len() >= 2
            && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
                || (trimmed.starts_with('\'') && trimmed.ends_with('\''))
                || (trimmed.starts_with('`') && trimmed.ends_with('`')))
        {
            &trimmed[1..trimmed.len() - 1]
        } else if let Some(inner) = trimmed
            .strip_prefix('\u{201c}')
            .and_then(|v| v.strip_suffix('\u{201d}'))
        {
            inner
        } else if let Some(inner) = trimmed
            .strip_prefix('\u{2018}')
            .and_then(|v| v.strip_suffix('\u{2019}'))
        {
            inner
        } else {
            return trimmed;
        };
        s = next;
    }
}

fn strip_label_prefixes(s: &str) -> String {
    let mut current = s.trim();
    loop {
        let lower = current.to_ascii_lowercase();
        let stripped = [
            "session title:",
            "conversation title:",
            "title:",
            "subject:",
        ]
        .into_iter()
        .find_map(|prefix| {
            lower
                .starts_with(prefix)
                .then(|| current[prefix.len()..].trim_start())
        });
        match stripped {
            Some(next) => current = next,
            None => return current.to_string(),
        }
    }
}

fn normalize_sentence_case(input: &str) -> String {
    let words: Vec<&str> = input.split_whitespace().collect();
    if words.is_empty() {
        return String::new();
    }

    let shouting = is_all_caps_shouting(&words);
    let title_case = !shouting && looks_like_title_case(&words);

    let mut out = Vec::with_capacity(words.len());
    for (idx, &raw_word) in words.iter().enumerate() {
        if idx == 0 {
            if shouting && is_plain_alpha_token(raw_word) && raw_word != "I" {
                out.push(capitalize_first_lowercase_rest(raw_word));
            } else if is_protected_first_word(raw_word) {
                out.push(raw_word.to_string());
            } else {
                out.push(capitalize_first_char(raw_word));
            }
            continue;
        }

        if shouting && is_plain_alpha_token(raw_word) && raw_word != "I" {
            let core = trim_word_punct(raw_word);
            if is_known_proper_noun(core) {
                out.push(capitalize_first_lowercase_rest(raw_word));
            } else {
                out.push(raw_word.to_lowercase());
            }
        } else if title_case && should_lowercase_non_initial(raw_word) {
            out.push(lowercase_plain_word(raw_word));
        } else {
            out.push(raw_word.to_string());
        }
    }
    out.join(" ")
}

fn looks_like_title_case(words: &[&str]) -> bool {
    if words.len() < 2 {
        return false;
    }
    let mut capitalized_unprotected = 0usize;
    let mut lowercase_content = 0usize;

    for &raw_word in words.iter().skip(1) {
        let core = trim_word_punct(raw_word);
        if core.is_empty() || is_stopword(core) || is_protected_token(core) {
            continue;
        }
        let mut chars = core.chars();
        if let Some(first) = chars.next() {
            if first.is_uppercase() && chars.all(char::is_lowercase) {
                capitalized_unprotected += 1;
            } else if first.is_lowercase() {
                lowercase_content += 1;
            }
        }
    }

    capitalized_unprotected > 0 && capitalized_unprotected >= lowercase_content
}

fn is_all_caps_shouting(words: &[&str]) -> bool {
    let mut plain_multi = 0usize;
    let mut all_caps = 0usize;
    for &raw_word in words {
        let core = trim_word_punct(raw_word);
        if core.chars().count() < 2 || !core.chars().all(char::is_alphabetic) {
            continue;
        }
        plain_multi += 1;
        if core.chars().all(char::is_uppercase) {
            all_caps += 1;
        }
    }
    plain_multi >= 3 && all_caps == plain_multi
}

fn should_lowercase_non_initial(raw_word: &str) -> bool {
    let core = trim_word_punct(raw_word);
    if core.is_empty() || core == "I" || core.starts_with("I'") {
        return false;
    }
    !is_protected_token(core) && !is_known_proper_noun(core)
}

fn is_protected_first_word(raw_word: &str) -> bool {
    let core = trim_word_punct(raw_word);
    if core.is_empty() {
        return true;
    }
    // Preserve leading code identifiers, CLI flags, file paths, or version tokens verbatim.
    let starts_lowercase = core.chars().next().is_some_and(char::is_lowercase);
    if !starts_lowercase {
        return is_protected_token(core);
    }
    raw_word.starts_with("--")
        || raw_word.starts_with('$')
        || raw_word.starts_with('.')
        || core.contains(['_', '/', '\\', '.', '-', ':'])
        || core.chars().any(char::is_uppercase)
        || core.chars().any(|c| c.is_ascii_digit())
}

fn is_protected_token(core: &str) -> bool {
    if core.chars().any(|c| c.is_ascii_digit()) {
        return true;
    }
    if core.contains(['_', '/', '\\', '.', ':', '#', '$', '@', '*', '=']) {
        return true;
    }
    if core.contains('-') {
        // Protect kebab-case identifiers, model/crate names, and multi-cap tokens.
        return core.chars().next().is_some_and(char::is_lowercase)
            || core.chars().filter(|c| c.is_uppercase()).count() >= 2;
    }
    // Two or more uppercase letters -> acronym, PascalCase, or CamelCase identifier (`SQLite`, `PR`).
    core.chars().filter(|c| c.is_uppercase()).count() >= 2
}

fn is_known_proper_noun(core: &str) -> bool {
    let lower = core.to_ascii_lowercase();
    KNOWN_PROPER_NOUNS.binary_search(&lower.as_str()).is_ok()
}

fn is_stopword(core: &str) -> bool {
    let lower = core.to_ascii_lowercase();
    TITLE_STOPWORDS.contains(&lower.as_str())
}

fn is_plain_alpha_token(raw_word: &str) -> bool {
    let core = trim_word_punct(raw_word);
    !core.is_empty() && core.chars().all(char::is_alphabetic)
}

fn trim_word_punct(word: &str) -> &str {
    word.trim_matches(|c: char| matches!(c, ',' | ';' | '(' | ')' | '[' | ']' | '"' | '\'' | '`'))
}

fn capitalize_first_char(word: &str) -> String {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out: String = first.to_uppercase().collect();
    out.push_str(chars.as_str());
    out
}

fn capitalize_first_lowercase_rest(word: &str) -> String {
    let mut chars = word.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut out: String = first.to_uppercase().collect();
    out.push_str(&chars.as_str().to_lowercase());
    out
}

fn lowercase_plain_word(raw_word: &str) -> String {
    let core = trim_word_punct(raw_word);
    if core.is_empty() {
        return raw_word.to_string();
    }
    if is_known_proper_noun(core) {
        return raw_word.to_string();
    }
    raw_word.to_lowercase()
}

fn truncate_chars_plain(s: &str, max_chars: usize) -> &str {
    if s.chars().count() <= max_chars {
        return s;
    }
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

fn tail_chars(s: &str, max_chars: usize) -> &str {
    let count = s.chars().count();
    if count <= max_chars {
        return s;
    }
    let skip = count - max_chars;
    match s.char_indices().nth(skip) {
        Some((idx, _)) => &s[idx..],
        None => "",
    }
}

fn truncate_with_ellipsis(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let prefix = truncate_chars_plain(s, keep).trim_end();
    format!("{prefix}...")
}

fn is_iso_millis_stamp(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 24 {
        return false;
    }
    let dashes_and_colons = b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'.'
        && b[23] == b'Z';
    if !dashes_and_colons {
        return false;
    }
    let digit_ranges = [0..4, 5..7, 8..10, 11..13, 14..16, 17..19, 20..23];
    digit_ranges
        .into_iter()
        .all(|r| b[r].iter().all(u8::is_ascii_digit))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use resec_ai::types::{
        KnownApi, ModelCost, ModelInput, StopReason, TextContent, UsageCost,
        UserMessage as SessionUserMessage, UserMessageContent as UserContent,
    };
    use resec_types::{JsNumber, JsonMap};
    use tempfile::tempdir;

    use super::*;
    use crate::agents::AgentInfo;
    use resec_store::jsonl::{FsyncPolicy, NewSessionParams};

    fn test_model(provider: &str, id: &str, input_price: f64) -> Model {
        Model {
            id: id.to_string(),
            name: id.to_string(),
            api: format!("{provider}-api"),
            provider: provider.to_string(),
            base_url: "https://example.invalid".to_string(),
            reasoning: false,
            thinking_level_map: None,
            input: vec![ModelInput::Text],
            cost: ModelCost {
                input: JsNumber(input_price),
                output: JsNumber(input_price * 2.0),
                cache_read: JsNumber(0.0),
                cache_write: JsNumber(0.0),
            },
            context_window: 128_000,
            max_tokens: 4_096,
            max_tokens_explicit: false,
            featured: None,
            headers: None,
            compat: None,
        }
    }

    fn user_msg(text: &str, ts: u64) -> AgentMessage {
        AgentMessage::User(SessionUserMessage {
            content: UserContent::Text(text.to_string()),
            timestamp: ts,
            rest: JsonMap::new(),
        })
    }

    fn assistant_msg(provider: &str, model: &str, blocks: Vec<AssistantContent>) -> AgentMessage {
        AgentMessage::Assistant(AssistantMessage {
            content: blocks,
            api: "api".to_string(),
            provider: provider.to_string(),
            model: model.to_string(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: Usage {
                input: 25,
                output: 8,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 33,
                cost: UsageCost {
                    total: JsNumber(0.001),
                    ..UsageCost::default()
                },
            },
            stop_reason: StopReason::Stop,
            stop_reason_raw: None,
            error_message: None,
            timestamp: 20,
            rest: JsonMap::new(),
        })
    }

    struct MockCompleter {
        responses: Mutex<Vec<(String, Result<AssistantMessage, String>)>>,
        calls: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    impl MockCompleter {
        fn new(responses: Vec<(&str, Result<AssistantMessage, String>)>) -> Self {
            Self {
                responses: Mutex::new(
                    responses
                        .into_iter()
                        .map(|(m, r)| (m.to_string(), r))
                        .collect(),
                ),
                calls: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl TitleCompleter for MockCompleter {
        fn complete(
            &self,
            model: &Model,
            context: Context,
            _options: SimpleStreamOptions,
        ) -> impl Future<Output = Result<AssistantMessage, String>> + Send {
            let prompt = context
                .messages
                .first()
                .map(|m| match m {
                    Message::User(u) => u.content.text(),
                    _ => String::new(),
                })
                .unwrap_or_default();
            self.calls
                .lock()
                .unwrap()
                .push((model.provider.clone(), model.id.clone(), prompt));

            let mut guard = self.responses.lock().unwrap();
            let result = if let Some(pos) = guard.iter().position(|(id, _)| id == &model.id) {
                guard.remove(pos).1
            } else {
                Err(format!("unexpected model call: {}", model.id))
            };
            std::future::ready(result)
        }
    }

    #[test]
    fn fallback_title_detection_and_exchange_readiness() {
        let created_ms = 1_735_689_600_123;
        let root_fb = format_fallback_title(SessionKind::Root, created_ms);
        let child_fb = format_fallback_title(SessionKind::Child, created_ms);
        assert!(root_fb.starts_with("New session - 2025-01-01T00:00:00.123Z"));
        assert!(is_fallback_title(Some(&root_fb)));
        assert!(is_fallback_title(Some(&child_fb)));
        assert!(!is_fallback_title(Some("Fix auth token expiry")));
        assert!(is_exact_root_fallback(None, created_ms));
        assert!(is_exact_root_fallback(Some(&root_fb), created_ms));
        assert!(!is_exact_root_fallback(Some(&child_fb), created_ms));
        assert_eq!(
            display_label(Some(&child_fb), SessionKind::Child),
            "Child session"
        );
        assert_eq!(
            display_label(Some("My custom title"), SessionKind::Root),
            "My custom title"
        );

        let user_only = vec![user_msg("hello", 1)];
        assert!(!should_auto_title(None, created_ms, &user_only));

        let exchanged = vec![
            user_msg("fix FTS5 query crash", 1),
            assistant_msg(
                "anthropic",
                "claude-sonnet-4",
                vec![AssistantContent::Text(TextContent {
                    text: "done".to_string(),
                    text_signature: None,
                    rest: JsonMap::new(),
                })],
            ),
        ];
        assert!(should_auto_title(Some(&root_fb), created_ms, &exchanged));
        assert!(!should_auto_title(
            Some("Already named"),
            created_ms,
            &exchanged
        ));
    }

    #[test]
    fn sentence_case_and_sanitization_follow_prompt_title_spec() {
        assert_eq!(
            sanitize_and_normalize_title(
                "<think>considering options...</think>\nTitle: \"Fix Auth Token Parsing Bug.\""
            )
            .as_deref(),
            Some("Fix auth token parsing bug")
        );
        assert_eq!(
            sanitize_and_normalize_title("`Update SQLite FTS5 Search Ranking.`").as_deref(),
            Some("Update SQLite FTS5 search ranking")
        );
        assert_eq!(
            sanitize_and_normalize_title("Add resec-core Session Title Module").as_deref(),
            Some("Add resec-core session title module")
        );
        assert_eq!(
            sanitize_and_normalize_title("Inspect CVE-2024-1234 in main.rs for PR #42").as_deref(),
            Some("Inspect CVE-2024-1234 in main.rs for PR #42")
        );
        assert_eq!(
            sanitize_and_normalize_title("Fix Windows Path Normalization in Rust").as_deref(),
            Some("Fix Windows path normalization in Rust")
        );
        assert_eq!(
            sanitize_and_normalize_title("FIX AUTH TOKEN TIMEOUT BUG").as_deref(),
            Some("Fix auth token timeout bug")
        );
        assert_eq!(
            sanitize_and_normalize_title("Investigate bug with Saruman module").as_deref(),
            Some("Investigate bug with Saruman module")
        );
        assert_eq!(
            sanitize_and_normalize_title("resec-store crash recovery checks").as_deref(),
            Some("resec-store crash recovery checks")
        );
        assert_eq!(
            sanitize_and_normalize_title("修复登录超时错误。").as_deref(),
            Some("修复登录超时错误。")
        );
        let overlong = format!("{} bug", "word ".repeat(30));
        let capped = sanitize_and_normalize_title(&overlong).unwrap();
        assert!(capped.chars().count() <= MAX_TITLE_CHARS);
        assert!(capped.ends_with("..."));
    }

    #[test]
    fn prompt_framing_handles_multibyte_utf8_boundaries() {
        let emoji_prefix = "🔍".repeat(MAX_FIRST_MESSAGE_CHARS + 50);
        let first_prompt = build_first_message_prompt(&emoji_prefix);
        assert!(first_prompt.contains("<message>"));
        assert!(first_prompt.contains("Reply with only the title."));

        let long_turn = format!(
            "这是一个测试消息{}",
            "字".repeat(MAX_CONVERSATION_CONTEXT_CHARS)
        );
        let msgs = vec![
            user_msg(&emoji_prefix, 1),
            assistant_msg(
                "anthropic",
                "claude",
                vec![AssistantContent::Text(TextContent {
                    text: long_turn,
                    text_signature: None,
                    rest: JsonMap::new(),
                })],
            ),
        ];
        let conv = build_conversation_prompt(&emoji_prefix, &msgs);
        assert!(conv.contains("<conversation>"));
        assert!(conv.chars().count() <= MAX_CONVERSATION_CONTEXT_CHARS);
    }

    #[test]
    fn model_selection_prefers_title_agent_then_small_config_then_small_sibling() {
        let primary = test_model("anthropic", "claude-sonnet-4", 3.0);
        let haiku = test_model("anthropic", "claude-haiku-4.5", 0.8);
        let flash_lite = test_model("google", "gemini-2.5-flash-lite", 0.1);
        let available = vec![primary.clone(), haiku.clone(), flash_lite.clone()];

        // 1. Default without config: picks cheaper small-tier sibling from same provider.
        let plan_sibling = select_title_models(&ResecConfig::default(), None, &primary, &available);
        assert_eq!(plan_sibling.preferred.id, haiku.id);
        assert_eq!(
            plan_sibling.fallback.as_ref().map(|m| m.id.as_str()),
            Some("claude-sonnet-4")
        );

        // 2. config.small_model overrides same-provider heuristic.
        let cfg = ResecConfig {
            small_model: Some(ModelSelection {
                provider_id: "google".to_string(),
                model: "gemini-2.5-flash-lite".to_string(),
                variant: None,
            }),
            ..ResecConfig::default()
        };
        let plan_cfg = select_title_models(&cfg, None, &primary, &available);
        assert_eq!(plan_cfg.preferred.id, flash_lite.id);
        assert_eq!(
            plan_cfg.fallback.as_ref().map(|m| m.id.as_str()),
            Some("claude-sonnet-4")
        );

        // 3. Explicit title agent model wins over config.small_model.
        let mut reg = AgentRegistry::default();
        let mut title_agent = AgentInfo::default_custom("title");
        title_agent.hidden = true;
        title_agent.model = Some(ModelSelection {
            provider_id: "anthropic".to_string(),
            model: "claude-haiku-4.5".to_string(),
            variant: None,
        });
        reg.upsert(title_agent);
        let plan_agent = select_title_models(&cfg, Some(&reg), &primary, &available);
        assert_eq!(plan_agent.preferred.id, haiku.id);
    }

    #[tokio::test]
    async fn auto_title_uses_small_model_filters_commentary_and_persists_once() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("titled.jsonl");
        let mut session = JsonlSession::create(
            &path,
            NewSessionParams {
                cwd: "/repo".to_string(),
                timestamp: Some("2026-01-01T00:00:00.000Z".to_string()),
                ..NewSessionParams::default()
            },
            FsyncPolicy::Never,
        )
        .unwrap();

        let small = test_model("google", "gemini-2.5-flash-lite", 0.1);
        let primary = test_model("anthropic", "claude-sonnet-4", 3.0);
        let plan = TitleModelPlan {
            preferred: small.clone(),
            fallback: Some(primary.clone()),
        };

        // Not ready after only the user message.
        session
            .append_message(user_msg("Fix FTS5 query crash in resec-store", 10))
            .unwrap();
        let empty_mock = MockCompleter::new(vec![]);
        let before = auto_title_jsonl_session(&mut session, &empty_mock, &plan, PROMPT_TITLE)
            .await
            .unwrap();
        assert!(before.is_none());
        assert!(empty_mock.calls.lock().unwrap().is_empty());

        // Complete the first exchange.
        session
            .append_message(assistant_msg(
                "anthropic",
                "claude-sonnet-4",
                vec![AssistantContent::Text(TextContent {
                    text: "Updated FTS5 tokenizer".to_string(),
                    text_signature: None,
                    rest: JsonMap::new(),
                })],
            ))
            .unwrap();

        let commentary_sig = serde_json::to_string(&TextSignatureV1 {
            v: 1,
            id: "c1".to_string(),
            phase: Some(TextSignaturePhase::Commentary),
        })
        .unwrap();
        let final_sig = serde_json::to_string(&TextSignatureV1 {
            v: 1,
            id: "f1".to_string(),
            phase: Some(TextSignaturePhase::FinalAnswer),
        })
        .unwrap();

        let resp_msg = AssistantMessage {
            content: vec![
                AssistantContent::Text(TextContent {
                    text: "Let me pick a title...".to_string(),
                    text_signature: Some(commentary_sig),
                    rest: JsonMap::new(),
                }),
                AssistantContent::Text(TextContent {
                    text: "\"Fix FTS5 Query Crash in resec-store.\"".to_string(),
                    text_signature: Some(final_sig),
                    rest: JsonMap::new(),
                }),
            ],
            api: serde_json::to_value(KnownApi::GoogleGenerativeAi)
                .unwrap()
                .as_str()
                .unwrap()
                .to_string(),
            provider: small.provider.clone(),
            model: small.id.clone(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: Usage {
                input: 40,
                output: 6,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 46,
                cost: UsageCost::default(),
            },
            stop_reason: StopReason::Stop,
            stop_reason_raw: None,
            error_message: None,
            timestamp: 30,
            rest: JsonMap::new(),
        };

        let mock = MockCompleter::new(vec![(&small.id, Ok(resp_msg))]);
        let outcome = auto_title_jsonl_session(&mut session, &mock, &plan, PROMPT_TITLE)
            .await
            .unwrap()
            .expect("first exchange should auto-title");
        assert_eq!(outcome.title, "Fix FTS5 query crash in resec-store");
        assert_eq!(outcome.model_used, small.id);
        assert_eq!(session.title(), Some("Fix FTS5 query crash in resec-store"));

        // Reopen from disk confirms SessionInfo persisted.
        let (reopened, _) = JsonlSession::open(&path, FsyncPolicy::Never).unwrap();
        assert_eq!(
            reopened.title(),
            Some("Fix FTS5 query crash in resec-store")
        );

        // Calling auto_title again does not overwrite existing non-fallback title.
        let mock2 = MockCompleter::new(vec![]);
        let second = auto_title_jsonl_session(&mut session, &mock2, &plan, PROMPT_TITLE)
            .await
            .unwrap();
        assert!(second.is_none());
    }

    #[tokio::test]
    async fn generate_title_falls_back_to_primary_on_small_model_failure_and_regenerates() {
        let small = test_model("google", "gemini-2.5-flash-lite", 0.1);
        let primary = test_model("anthropic", "claude-sonnet-4", 3.0);
        let plan = TitleModelPlan {
            preferred: small.clone(),
            fallback: Some(primary.clone()),
        };

        let messages = vec![
            user_msg("Audit SSRF webhook handler", 1),
            assistant_msg(
                "anthropic",
                "claude-sonnet-4",
                vec![AssistantContent::Text(TextContent {
                    text: "Found redirect bypass in webhook fetch".to_string(),
                    text_signature: None,
                    rest: JsonMap::new(),
                })],
            ),
        ];

        let AgentMessage::Assistant(mut fallback_reply) = assistant_msg(
            &primary.provider,
            &primary.id,
            vec![AssistantContent::Text(TextContent {
                text: "Audit SSRF Webhook Redirect Bypass".to_string(),
                text_signature: None,
                rest: JsonMap::new(),
            })],
        ) else {
            unreachable!();
        };
        fallback_reply.model.clone_from(&primary.id);

        let mock = MockCompleter::new(vec![
            (&small.id, Err("429 rate limited".to_string())),
            (&primary.id, Ok(fallback_reply)),
        ]);

        let outcome = generate_title(
            &mock,
            &plan,
            PROMPT_TITLE,
            &messages,
            TitleGenerationMode::Regenerate,
        )
        .await
        .unwrap();

        assert_eq!(outcome.model_used, primary.id);
        assert_eq!(outcome.title, "Audit SSRF webhook redirect bypass");
        let calls = mock.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert!(calls[1].2.contains("<conversation>"));
        assert!(calls[1].2.contains("Found redirect bypass"));
    }
}
