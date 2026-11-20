//! Interactive user-elicitation `question` tool matching `OpenCode` prompt,
//! answer formatting, and cancellation semantics.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use resec_sandbox::CancelToken;

use crate::error::{ErrorCode, ToolError};
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

const QUESTION_DESCRIPTION: &str = "\
Use this tool when you need to ask the user questions during execution. This allows you to:
1. Gather user preferences or requirements
2. Clarify ambiguous instructions
3. Get decisions on implementation choices as you work
4. Offer choices to the user about what direction to take.

Usage notes:
- A \"Type your own answer\" option is added automatically; don't include a separate option for free form answers
- Set `multiple: true` to allow selecting more than one option
- If you recommend a specific option, make that the first option in the list and add \"(Recommended)\" at the end of the label";

/// Selectable answer choice displayed under a [`QuestionPrompt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuestionOption {
    /// Display text (1-5 words, concise).
    pub label: String,
    /// Explanation of choice.
    pub description: String,
}

/// Single prompt presented to the user via [`QuestionTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuestionPrompt {
    /// Complete question text.
    pub question: String,
    /// Very short label (max 30 chars).
    pub header: String,
    /// Available choices.
    pub options: Vec<QuestionOption>,
    /// Allow selecting multiple choices.
    #[serde(default)]
    pub multiple: Option<bool>,
}

/// Parameters accepted by [`QuestionTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct QuestionParams {
    /// Non-empty list of questions to ask the user.
    pub questions: Vec<QuestionPrompt>,
}

/// User selections (or typed free-text answers) for a single [`QuestionPrompt`].
pub type QuestionAnswer = Vec<String>;

/// Outcome returned by a [`QuestionHandler`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionResponse {
    /// User submitted answers corresponding positionally to `questions`.
    Answered(Vec<QuestionAnswer>),
    /// User dismissed or declined the question prompt.
    Cancelled {
        /// Optional feedback supplied on dismissal (e.g., non-interactive client reason).
        message: Option<String>,
    },
}

/// Async UI/TUI/API callback responsible for presenting questions to a user
/// and returning their [`QuestionResponse`].
pub trait QuestionHandler: Send + Sync {
    /// Present `questions` for `session_id` and await user input or dismissal.
    fn ask<'a>(
        &'a self,
        session_id: Option<&'a str>,
        questions: &'a [QuestionPrompt],
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<QuestionResponse, ToolError>> + Send + 'a>>;
}

/// Interactive user-question tool (`question`).
#[derive(Clone, Default)]
pub struct QuestionTool {
    handler: Option<Arc<dyn QuestionHandler>>,
}

impl fmt::Debug for QuestionTool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuestionTool")
            .field("has_handler", &self.handler.is_some())
            .finish()
    }
}

impl QuestionTool {
    /// Create a [`QuestionTool`] without an interactive handler (uses
    /// `ctx.metadata["questionAnswers"]` when provided, otherwise fails with
    /// [`ErrorCode::NotSupported`]).
    #[must_use]
    pub fn new() -> Self {
        Self { handler: None }
    }

    /// Create a [`QuestionTool`] backed by `handler`.
    #[must_use]
    pub fn with_handler(handler: Arc<dyn QuestionHandler>) -> Self {
        Self {
            handler: Some(handler),
        }
    }
}

/// Format question prompts and positional user answers into model-facing prose,
/// matching `OpenCode` `QuestionTool.toModelContent`.
#[must_use]
pub fn format_question_answers(questions: &[QuestionPrompt], answers: &[QuestionAnswer]) -> String {
    let formatted = questions
        .iter()
        .enumerate()
        .map(|(idx, q)| {
            let answer_text = answers
                .get(idx)
                .filter(|choices| !choices.is_empty())
                .map_or_else(|| String::from("Unanswered"), |choices| choices.join(", "));
            format!("\"{}\"=\"{answer_text}\"", q.question)
        })
        .collect::<Vec<_>>()
        .join(", ");

    format!(
        "User has answered your questions: {formatted}. You can now continue with the user's answers in mind."
    )
}

impl Tool for QuestionTool {
    fn id(&self) -> &'static str {
        "question"
    }

    fn description(&self) -> &'static str {
        QUESTION_DESCRIPTION
    }

    fn parameters_schema(&self) -> Value {
        schema_of::<QuestionParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: QuestionParams = serde_json::from_value(args)
                .map_err(|err| ToolError::invalid(format!("Invalid question arguments: {err}")))?;
            if params.questions.is_empty() {
                return Err(ToolError::invalid("question requires at least one prompt"));
            }

            let session_id = ctx
                .metadata
                .get("sessionID")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());

            let response = match &self.handler {
                Some(handler) => {
                    handler
                        .ask(session_id, &params.questions, &ctx.cancel)
                        .await?
                }
                None => resolve_from_metadata(&ctx.metadata)?,
            };

            ctx.cancel.check().map_err(ToolError::from)?;

            match response {
                QuestionResponse::Cancelled { message: Some(msg) } => {
                    Err(ToolError::new(ErrorCode::Cancelled, msg))
                }
                QuestionResponse::Cancelled { message: None } => Err(ToolError::new(
                    ErrorCode::Cancelled,
                    "The user dismissed this question",
                )),
                QuestionResponse::Answered(mut answers) => {
                    answers.resize_with(params.questions.len(), Vec::new);
                    let content = format_question_answers(&params.questions, &answers);
                    Ok(ToolOutput::text(content)
                        .with_details(serde_json::json!({ "answers": answers })))
                }
            }
        })
    }
}

fn resolve_from_metadata(metadata: &Value) -> Result<QuestionResponse, ToolError> {
    if let Some(cancel_val) = metadata.get("questionCancelled") {
        match cancel_val {
            Value::Bool(true) => return Ok(QuestionResponse::Cancelled { message: None }),
            Value::String(msg) if !msg.is_empty() => {
                return Ok(QuestionResponse::Cancelled {
                    message: Some(msg.clone()),
                });
            }
            _ => {}
        }
    }

    let Some(raw) = metadata.get("questionAnswers").and_then(Value::as_array) else {
        return Err(ToolError::new(
            ErrorCode::NotSupported,
            "Interactive question handler is unavailable in non-interactive execution",
        ));
    };

    let mut answers = Vec::with_capacity(raw.len());
    for entry in raw {
        match entry {
            Value::Array(items) => {
                let choices = items
                    .iter()
                    .filter_map(|v| v.as_str().map(ToString::to_string))
                    .collect();
                answers.push(choices);
            }
            Value::String(single) => {
                if single.is_empty() {
                    answers.push(Vec::new());
                } else {
                    answers.push(vec![single.clone()]);
                }
            }
            Value::Null => answers.push(Vec::new()),
            other => {
                return Err(ToolError::invalid(format!(
                    "Unsupported questionAnswers element in metadata: {other}"
                )));
            }
        }
    }
    Ok(QuestionResponse::Answered(answers))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHandler {
        seen_session: Arc<std::sync::Mutex<Option<String>>>,
        response: QuestionResponse,
    }

    impl QuestionHandler for MockHandler {
        fn ask<'a>(
            &'a self,
            session_id: Option<&'a str>,
            _questions: &'a [QuestionPrompt],
            _cancel: &'a CancelToken,
        ) -> Pin<Box<dyn Future<Output = Result<QuestionResponse, ToolError>> + Send + 'a>>
        {
            let seen = session_id.map(ToString::to_string);
            let resp = self.response.clone();
            Box::pin(async move {
                *self.seen_session.lock().unwrap() = seen;
                Ok(resp)
            })
        }
    }

    fn sample_args() -> Value {
        serde_json::json!({
            "questions": [
                {
                    "header": "Database",
                    "question": "Which database should we use?",
                    "options": [
                        { "label": "PostgreSQL (Recommended)", "description": "Relational DB" },
                        { "label": "SQLite", "description": "Embedded DB" }
                    ],
                    "multiple": false
                },
                {
                    "header": "Features",
                    "question": "Which extras do you want?",
                    "options": [
                        { "label": "Metrics", "description": "Prometheus metrics" },
                        { "label": "Tracing", "description": "OpenTelemetry spans" }
                    ],
                    "multiple": true
                },
                {
                    "header": "Notes",
                    "question": "Any deployment notes?",
                    "options": []
                }
            ]
        })
    }

    fn base_ctx() -> ToolContext {
        ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: CancelToken::new(),
            on_update: None,
            metadata: Value::Null,
        }
    }

    #[tokio::test]
    async fn question_tool_formats_single_multi_and_unanswered_via_handler() {
        let seen = Arc::new(std::sync::Mutex::new(None));
        let handler = Arc::new(MockHandler {
            seen_session: Arc::clone(&seen),
            response: QuestionResponse::Answered(vec![
                vec!["PostgreSQL (Recommended)".into()],
                vec!["Metrics".into(), "Tracing".into()],
            ]),
        });
        let tool = QuestionTool::with_handler(handler);

        let mut ctx = base_ctx();
        ctx.metadata = serde_json::json!({ "sessionID": "sess-q1" });

        let out = tool.run(&ctx, sample_args()).await.unwrap();
        assert_eq!(seen.lock().unwrap().as_deref(), Some("sess-q1"));
        assert_eq!(
            out.first_text().unwrap(),
            "User has answered your questions: \"Which database should we use?\"=\"PostgreSQL (Recommended)\", \"Which extras do you want?\"=\"Metrics, Tracing\", \"Any deployment notes?\"=\"Unanswered\". You can now continue with the user's answers in mind."
        );
        assert_eq!(
            out.details.as_ref().unwrap()["answers"],
            serde_json::json!([["PostgreSQL (Recommended)"], ["Metrics", "Tracing"], []])
        );
    }

    #[tokio::test]
    async fn question_tool_handles_dismissal_metadata_fallback_validation_and_cancel() {
        // Dismissal with default message
        let dismissed = QuestionTool::with_handler(Arc::new(MockHandler {
            seen_session: Arc::new(std::sync::Mutex::new(None)),
            response: QuestionResponse::Cancelled { message: None },
        }));
        let err_default = dismissed.run(&base_ctx(), sample_args()).await.unwrap_err();
        assert_eq!(err_default.code, ErrorCode::Cancelled);
        assert_eq!(err_default.message, "The user dismissed this question");

        // Dismissal with custom feedback message
        let dismissed_msg = QuestionTool::with_handler(Arc::new(MockHandler {
            seen_session: Arc::new(std::sync::Mutex::new(None)),
            response: QuestionResponse::Cancelled {
                message: Some("Skipped in batch mode".into()),
            },
        }));
        let err_custom = dismissed_msg
            .run(&base_ctx(), sample_args())
            .await
            .unwrap_err();
        assert_eq!(err_custom.code, ErrorCode::Cancelled);
        assert_eq!(err_custom.message, "Skipped in batch mode");

        // Non-interactive without handler or metadata returns NotSupported
        let no_handler = QuestionTool::new();
        let unsupported = no_handler
            .run(&base_ctx(), sample_args())
            .await
            .unwrap_err();
        assert_eq!(unsupported.code, ErrorCode::NotSupported);

        // Metadata answer fallback
        let mut meta_ctx = base_ctx();
        meta_ctx.metadata = serde_json::json!({
            "questionAnswers": ["SQLite", ["Metrics"]]
        });
        let meta_out = no_handler.run(&meta_ctx, sample_args()).await.unwrap();
        assert!(meta_out
            .first_text()
            .unwrap()
            .contains("\"Which database should we use?\"=\"SQLite\""));

        // Empty questions rejected with BadInput
        let empty_err = no_handler
            .run(&meta_ctx, serde_json::json!({ "questions": [] }))
            .await
            .unwrap_err();
        assert_eq!(empty_err.code, ErrorCode::BadInput);

        // Cancellation honored upfront
        let cancel_ctx = base_ctx();
        cancel_ctx.cancel.cancel();
        let cancel_err = no_handler
            .run(&cancel_ctx, sample_args())
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);
    }
}
