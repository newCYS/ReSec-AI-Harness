//! Session-scoped `todowrite` tool matching `OpenCode` task list semantics.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ToolError;
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

const TODOWRITE_DESCRIPTION: &str = "\
Create and update a todo list for the current session. The user sees it as your working plan.

Use it proactively when a task has 3 or more distinct steps, or when the user gives several tasks or asks for a todo list. Skip it for a single simple task or a purely conversational request. When in doubt, use it.

- Send the full list on every call; it replaces the previous one.
- Mark items `in_progress` when you start them and `completed` as soon as they're actually done.
- Only call it when the list changes.";

/// Lifecycle status of a [`TodoItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TodoStatus {
    /// Task has not been started yet.
    Pending,
    /// Task is actively being worked on.
    InProgress,
    /// Task finished successfully.
    Completed,
    /// Task was dropped or superseded.
    Cancelled,
}

impl TodoStatus {
    const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in progress",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Single task entry stored in a session's todo list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TodoItem {
    /// Brief description of the task.
    pub content: String,
    /// Current status of the task (`pending`, `in_progress`, `completed`, `cancelled`).
    pub status: TodoStatus,
}

/// Parameters accepted by [`TodoTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TodoParams {
    /// Updated full todo list replacing the previous list for this session.
    pub todos: Vec<TodoItem>,
}

/// Callback invoked whenever a session's todo list is updated.
pub type TodoListener = Arc<dyn Fn(&str, &[TodoItem]) + Send + Sync>;

/// Thread-safe session-scoped store holding active todo lists per session ID.
#[derive(Clone, Default)]
pub struct TodoStore {
    sessions: Arc<Mutex<HashMap<String, Vec<TodoItem>>>>,
    listener: Option<TodoListener>,
}

impl fmt::Debug for TodoStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TodoStore")
            .field("has_listener", &self.listener.is_some())
            .finish_non_exhaustive()
    }
}

impl TodoStore {
    /// Create an empty [`TodoStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach a change listener notified whenever a session's todos change.
    #[must_use]
    pub fn with_listener(mut self, listener: TodoListener) -> Self {
        self.listener = Some(listener);
        self
    }

    /// Return a cloned snapshot of `session_id`'s current todo list.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Vec<TodoItem> {
        let guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        guard.get(session_id).cloned().unwrap_or_default()
    }

    /// Replace `session_id`'s todo list and notify any registered listener.
    pub fn set(&self, session_id: &str, todos: Vec<TodoItem>) {
        let snapshot = todos.clone();
        {
            let mut guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            if todos.is_empty() {
                guard.remove(session_id);
            } else {
                guard.insert(session_id.to_string(), todos);
            }
        }
        if let Some(cb) = &self.listener {
            cb(session_id, &snapshot);
        }
    }

    /// Clear `session_id`'s todo list and notify any registered listener.
    pub fn clear(&self, session_id: &str) {
        self.set(session_id, Vec::new());
    }
}

/// Summarize a todo list for model-facing tool output, matching `OpenCode` formatting.
#[must_use]
pub fn summarize_todos(todos: &[TodoItem]) -> String {
    if todos.is_empty() {
        return String::from("Todos cleared");
    }

    let total = todos.len();
    let count = |status: TodoStatus| todos.iter().filter(|t| t.status == status).count();

    let mut counts = vec![format!(
        "{}/{total} completed",
        count(TodoStatus::Completed)
    )];
    for status in [
        TodoStatus::InProgress,
        TodoStatus::Pending,
        TodoStatus::Cancelled,
    ] {
        let n = count(status);
        if n > 0 {
            counts.push(format!("{n} {}", status.label()));
        }
    }

    let active: Vec<String> = todos
        .iter()
        .filter(|t| t.status == TodoStatus::InProgress)
        .map(|t| {
            serde_json::to_string(&t.content)
                .unwrap_or_else(|_| format!("\"{}\"", t.content.replace('"', "\\\"")))
        })
        .collect();

    let suffix = if active.is_empty() {
        String::new()
    } else {
        format!(". In progress: {}", active.join(", "))
    };
    format!("Todos updated: {}{suffix}", counts.join(", "))
}

/// Session-scoped task-planning tool (`todowrite`).
#[derive(Clone, Default)]
pub struct TodoTool {
    store: TodoStore,
}

impl TodoTool {
    /// Create a [`TodoTool`] backed by a fresh [`TodoStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`TodoTool`] sharing the provided [`TodoStore`].
    #[must_use]
    pub const fn with_store(store: TodoStore) -> Self {
        Self { store }
    }

    /// Access the underlying session [`TodoStore`].
    #[must_use]
    pub const fn store(&self) -> &TodoStore {
        &self.store
    }
}

impl Tool for TodoTool {
    fn id(&self) -> &'static str {
        "todowrite"
    }

    fn description(&self) -> &'static str {
        TODOWRITE_DESCRIPTION
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<TodoParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: TodoParams = serde_json::from_value(args)
                .map_err(|err| ToolError::invalid(format!("Invalid todowrite arguments: {err}")))?;

            let session_id = ctx
                .metadata
                .get("sessionID")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("default");

            self.store.set(session_id, params.todos.clone());

            let summary = summarize_todos(&params.todos);
            let output = ToolOutput::text(summary)
                .with_details(serde_json::json!({ "todos": params.todos }));

            if let Some(on_update) = &ctx.on_update {
                on_update(output.clone());
            }

            Ok(output)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use crate::error::ErrorCode;

    use super::*;

    fn item(content: &str, status: TodoStatus) -> TodoItem {
        TodoItem {
            content: content.to_string(),
            status,
        }
    }

    #[test]
    fn summarize_todos_formats_empty_counts_and_in_progress_items() {
        assert_eq!(summarize_todos(&[]), "Todos cleared");

        let mixed = vec![
            item("Parse CLI", TodoStatus::Completed),
            item("Run \"tests\"", TodoStatus::InProgress),
            item("Write docs", TodoStatus::Pending),
            item("Old step", TodoStatus::Cancelled),
        ];
        assert_eq!(
            summarize_todos(&mixed),
            r#"Todos updated: 1/4 completed, 1 in progress, 1 pending, 1 cancelled. In progress: "Run \"tests\"""#
        );

        let all_done = vec![item("Only step", TodoStatus::Completed)];
        assert_eq!(summarize_todos(&all_done), "Todos updated: 1/1 completed");
    }

    #[tokio::test]
    async fn todo_tool_isolates_sessions_notifies_listener_and_on_update() {
        let events = Arc::new(Mutex::new(Vec::<(String, Vec<TodoItem>)>::new()));
        let events_cb = Arc::clone(&events);

        let store = TodoStore::new().with_listener(Arc::new(move |sid, items| {
            events_cb
                .lock()
                .unwrap()
                .push((sid.to_string(), items.to_vec()));
        }));
        let tool = TodoTool::with_store(store.clone());

        let updates = Arc::new(Mutex::new(Vec::new()));
        let updates_cb = Arc::clone(&updates);

        let ctx_a = ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: Some(Arc::new(move |out| {
                updates_cb.lock().unwrap().push(out);
            })),
            metadata: serde_json::json!({ "sessionID": "sess-a" }),
        };

        let out_a = tool
            .run(
                &ctx_a,
                serde_json::json!({
                    "todos": [
                        { "content": "Inspect", "status": "completed" },
                        { "content": "Build", "status": "in_progress" }
                    ]
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            out_a.first_text().unwrap(),
            r#"Todos updated: 1/2 completed, 1 in progress. In progress: "Build""#
        );
        assert_eq!(store.get("sess-a").len(), 2);
        assert!(store.get("sess-b").is_empty());

        // Separate session tracks independently without overwriting sess-a.
        let ctx_b = ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::json!({ "sessionID": "sess-b" }),
        };
        tool.run(
            &ctx_b,
            serde_json::json!({ "todos": [{ "content": "Other", "status": "pending" }] }),
        )
        .await
        .unwrap();
        assert_eq!(store.get("sess-a").len(), 2);
        assert_eq!(store.get("sess-b").len(), 1);

        // Clearing todos in sess-a.
        let cleared = tool
            .run(&ctx_a, serde_json::json!({ "todos": [] }))
            .await
            .unwrap();
        assert_eq!(cleared.first_text().unwrap(), "Todos cleared");
        assert!(store.get("sess-a").is_empty());
        assert_eq!(updates.lock().unwrap().len(), 2);
        assert_eq!(events.lock().unwrap().len(), 3);

        // Cancellation stops execution before modifying store.
        ctx_a.cancel.cancel();
        let err = tool
            .run(
                &ctx_a,
                serde_json::json!({ "todos": [{ "content": "Never", "status": "pending" }] }),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert!(store.get("sess-a").is_empty());
    }
}
