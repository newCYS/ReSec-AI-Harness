//! Server event bus and daemon-event translation into `OpenCode` SSE payloads.

use serde_json::{json, Value};
use tokio::sync::broadcast;

const EVENT_BUS_CAPACITY: usize = 1024;

/// Structured event published to `/event` and `/global/event` SSE subscribers.
#[derive(Debug, Clone)]
pub struct ServerEvent {
    pub event_type: String,
    pub properties: Value,
}

impl ServerEvent {
    #[must_use]
    pub fn new(event_type: impl Into<String>, properties: Value) -> Self {
        Self {
            event_type: event_type.into(),
            properties,
        }
    }

    /// Format this event as an SSE `data:` frame for `/event`.
    #[must_use]
    pub fn to_sse_frame(&self) -> String {
        let payload = json!({
            "type": self.event_type,
            "properties": self.properties,
        });
        format!("data: {payload}\n\n")
    }

    /// Format this event as an SSE `data:` frame for `/global/event`.
    #[must_use]
    pub fn to_global_sse_frame(&self, directory: &str) -> String {
        let payload = json!({
            "directory": directory,
            "payload": {
                "type": self.event_type,
                "properties": self.properties,
            },
        });
        format!("data: {payload}\n\n")
    }
}

/// Broadcast bus shared between the daemon bridge, REST handlers, and SSE streams.
#[derive(Clone)]
pub(crate) struct EventBus {
    tx: broadcast::Sender<ServerEvent>,
}

impl EventBus {
    pub(crate) fn new() -> Self {
        let (tx, _) = broadcast::channel(EVENT_BUS_CAPACITY);
        Self { tx }
    }

    pub(crate) fn publish(&self, event: ServerEvent) {
        let _ = self.tx.send(event);
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<ServerEvent> {
        self.tx.subscribe()
    }
}

fn extract_text_content(message: &Value) -> String {
    match message.get("content") {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|block| {
                if block.get("type").and_then(Value::as_str) == Some("text") {
                    block.get("text").and_then(Value::as_str)
                } else {
                    None
                }
            })
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn translate_message_start_or_update(session_id: &str, event: &Value) -> Vec<ServerEvent> {
    let message = event.get("message").unwrap_or(&Value::Null);
    let text = extract_text_content(message);
    let delta = event
        .get("assistantMessageEvent")
        .and_then(|ev| ev.get("delta"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let role = message
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("assistant");
    vec![ServerEvent::new(
        "message.part.updated",
        json!({
            "sessionID": session_id,
            "role": role,
            "part": {
                "type": "text",
                "sessionID": session_id,
                "text": text,
            },
            "delta": delta,
        }),
    )]
}

fn translate_message_end(session_id: &str, event: &Value) -> Vec<ServerEvent> {
    let message = event.get("message").cloned().unwrap_or(Value::Null);
    let role = message
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("assistant")
        .to_string();
    let mut out = vec![ServerEvent::new(
        "message.updated",
        json!({
            "sessionID": session_id,
            "info": {
                "sessionID": session_id,
                "role": role,
                "message": message,
            },
        }),
    )];
    let text = extract_text_content(&message);
    if !text.is_empty() {
        out.push(ServerEvent::new(
            "message.part.updated",
            json!({
                "sessionID": session_id,
                "role": role,
                "part": {
                    "type": "text",
                    "sessionID": session_id,
                    "text": text,
                },
            }),
        ));
    }
    out
}

fn translate_tool_execution(session_id: &str, inner_type: &str, event: &Value) -> Vec<ServerEvent> {
    let status = if inner_type == "tool_execution_end" {
        "completed"
    } else {
        "running"
    };
    vec![ServerEvent::new(
        "message.part.updated",
        json!({
            "sessionID": session_id,
            "part": {
                "type": "tool",
                "sessionID": session_id,
                "callID": event.get("toolCallId").cloned().unwrap_or(Value::Null),
                "tool": event.get("toolName").cloned().unwrap_or(Value::Null),
                "state": { "status": status },
            },
        }),
    )]
}

/// Translate one daemon NDJSON `session_event` frame into one or more HTTP SSE events.
pub(crate) fn translate_daemon_event(raw: &Value) -> Vec<ServerEvent> {
    if raw.get("type").and_then(Value::as_str) != Some("session_event") {
        return Vec::new();
    }
    let session_id = raw
        .get("activeSessionId")
        .or_else(|| raw.get("sessionId"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let event = raw.get("event").unwrap_or(&Value::Null);
    let inner_type = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or_default();

    match inner_type {
        "turn_start" | "agent_start" => vec![ServerEvent::new(
            "session.status",
            json!({
                "sessionID": session_id,
                "status": { "type": "busy" },
            }),
        )],
        "message_start" | "message_update" => translate_message_start_or_update(session_id, event),
        "message_end" => translate_message_end(session_id, event),
        "tool_execution_start" | "tool_execution_end" => {
            translate_tool_execution(session_id, inner_type, event)
        }
        "turn_end" | "agent_end" => vec![
            ServerEvent::new(
                "session.status",
                json!({
                    "sessionID": session_id,
                    "status": { "type": "idle" },
                }),
            ),
            ServerEvent::new("session.idle", json!({ "sessionID": session_id })),
        ],
        other if !other.is_empty() => vec![ServerEvent::new(
            "session.event",
            json!({
                "sessionID": session_id,
                "name": other,
                "event": event,
            }),
        )],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_daemon_turn_and_message_lifecycle_into_sse_events() {
        let start = translate_daemon_event(&json!({
            "type": "session_event",
            "activeSessionId": "s1",
            "event": { "type": "turn_start" }
        }));
        assert_eq!(start.len(), 1);
        assert_eq!(start[0].event_type, "session.status");
        assert_eq!(start[0].properties["status"]["type"], "busy");

        let end_msg = translate_daemon_event(&json!({
            "type": "session_event",
            "activeSessionId": "s1",
            "event": {
                "type": "message_end",
                "message": { "role": "assistant", "content": "hello world" }
            }
        }));
        assert_eq!(end_msg.len(), 2);
        assert_eq!(end_msg[0].event_type, "message.updated");
        assert_eq!(end_msg[1].event_type, "message.part.updated");
        assert_eq!(end_msg[1].properties["part"]["text"], "hello world");

        let turn_end = translate_daemon_event(&json!({
            "type": "session_event",
            "activeSessionId": "s1",
            "event": { "type": "turn_end" }
        }));
        assert_eq!(turn_end.len(), 2);
        assert_eq!(turn_end[0].event_type, "session.status");
        assert_eq!(turn_end[0].properties["status"]["type"], "idle");
        assert_eq!(turn_end[1].event_type, "session.idle");
    }
}
