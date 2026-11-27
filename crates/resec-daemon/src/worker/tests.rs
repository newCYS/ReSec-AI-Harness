//! Worker tests.
use super::*;

/// A created worker over the scripted engine.
async fn created_dispatch_worker() -> std::sync::Arc<Worker> {
    let dir = std::env::temp_dir().join(format!("pa-worker-susp-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = WorkerConfig {
        socket_path: dir.join("worker.sock"),
        supervisor_socket_path: std::path::PathBuf::new(),
        token: "token".to_string(),
        worker_instance_id: String::new(),
        active_session_id: "suspension-session".to_string(),
        agent_dir: dir.join("agent"),
        recovery_journal_path: dir.join("recovery.jsonl"),
        telemetry_disabled: None,
        script: Some(json!({ "responses": ["ack"] })),
        decision_child: false,
    };
    let worker = std::sync::Arc::new(Worker::new(config, None));
    let created = worker
        .dispatch(
            "create",
            &json!({ "noSession": true, "cwd": "/tmp", "name": "suspension" }),
        )
        .await;
    assert!(created.success, "create failed: {created:?}");
    worker
}

/// The session events seen by an attached client since `mark`, in
/// wire order.
fn session_events_since(
    subscription: &mut tokio::sync::broadcast::Receiver<Arc<OutboundFrame>>,
) -> Vec<Value> {
    let mut events = Vec::new();
    while let Ok(frame) = subscription.try_recv() {
        if frame.outbound_type == "session_event" {
            if let Ok(outbound) = serde_json::from_slice::<Value>(&frame.payload) {
                events.push(outbound["event"].clone());
            }
        }
    }
    events
}

mod abort_boundary_tests;
mod connection_state_tests;
mod goal_tests;
mod kill_broadcast_tests;
mod queue_tests;
mod summary_tests;
mod warning_marker_tests;
#[tokio::test]
async fn background_refinement_event_is_fenced_to_its_review_session() {
    let dir = std::env::temp_dir().join(format!("pa-refine-event-{}", uuid::Uuid::new_v4()));
    let worker = Worker::new(
        WorkerConfig {
            socket_path: dir.join("worker.sock"),
            supervisor_socket_path: std::path::PathBuf::new(),
            token: "token".to_string(),
            worker_instance_id: String::new(),
            active_session_id: "refinement-session".to_string(),
            agent_dir: dir.join("agent"),
            recovery_journal_path: dir.join("recovery.jsonl"),
            telemetry_disabled: None,
            script: Some(json!({ "responses": [] })),
            decision_child: false,
        },
        None,
    );
    let mut subscription = worker.events.subscribe();
    let original = SessionFile::create("/tmp", None, 0);
    let original_id = original.session_id().to_string();
    worker.core.lock().unwrap().store = Some(original);
    assert!(emit_refinement_event_for_session(
        &worker.core,
        &worker.events,
        &original_id,
        json!({ "type": "refine_complete" }),
    ));
    assert_eq!(session_events_since(&mut subscription).len(), 1);

    worker.core.lock().unwrap().store = Some(SessionFile::create("/tmp", None, 0));
    assert!(!emit_refinement_event_for_session(
        &worker.core,
        &worker.events,
        &original_id,
        json!({ "type": "refine_complete" }),
    ));
    assert!(!emit_refinement_event_for_session(
        &worker.core,
        &worker.events,
        &original_id,
        json!({ "type": "refine_failed", "error": "old session" }),
    ));
    assert!(session_events_since(&mut subscription).is_empty());
}

#[tokio::test]
async fn permission_and_question_reply_commands_validate_and_broadcast() {
    let worker = created_dispatch_worker().await;
    let mut subscription = worker.events.subscribe();

    let bad_perm = worker
        .dispatch(
            "permission_reply",
            &json!({ "requestId": "", "reply": "once" }),
        )
        .await;
    assert!(!bad_perm.success);

    let bad_reply_kind = worker
        .dispatch(
            "permission_reply",
            &json!({ "requestId": "perm-1", "reply": "bogus" }),
        )
        .await;
    assert!(!bad_reply_kind.success);

    let ok_perm = worker
        .dispatch(
            "permission_reply",
            &json!({
                "requestId": "perm-1",
                "reply": "reject",
                "message": "use read-only flag",
                "scope": "session",
            }),
        )
        .await;
    assert!(ok_perm.success, "{ok_perm:?}");
    assert_eq!(ok_perm.data.as_ref().unwrap()["requestId"], "perm-1");
    assert_eq!(ok_perm.data.as_ref().unwrap()["reply"], "reject");

    let bad_answers = worker
        .dispatch(
            "question_reply",
            &json!({ "requestId": "q-1", "answers": ["not-an-inner-array"] }),
        )
        .await;
    assert!(!bad_answers.success);

    let ok_question = worker
        .dispatch(
            "question_reply",
            &json!({
                "requestId": "q-1",
                "answers": [["PostgreSQL"], ["custom note"]],
                "cancelled": false,
            }),
        )
        .await;
    assert!(ok_question.success, "{ok_question:?}");

    let events = session_events_since(&mut subscription);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["type"], "permission_replied");
    assert_eq!(events[0]["requestId"], "perm-1");
    assert_eq!(events[0]["reply"], "reject");
    assert_eq!(events[0]["message"], "use read-only flag");
    assert_eq!(events[1]["type"], "question_replied");
    assert_eq!(events[1]["requestId"], "q-1");
    assert_eq!(events[1]["cancelled"], false);
    assert_eq!(
        events[1]["answers"],
        json!([["PostgreSQL"], ["custom note"]])
    );
}

#[tokio::test]
async fn set_agent_command_validates_updates_state_and_broadcasts() {
    let worker = created_dispatch_worker().await;
    let mut subscription = worker.events.subscribe();

    let empty = worker
        .dispatch("set_agent", &json!({ "agent": "   " }))
        .await;
    assert!(!empty.success);

    let ctrl = worker
        .dispatch("set_agent", &json!({ "agent": "plan\n" }))
        .await;
    assert!(!ctrl.success);

    let ok = worker
        .dispatch("set_agent", &json!({ "agent": "plan" }))
        .await;
    assert!(ok.success, "{ok:?}");
    assert_eq!(ok.data.as_ref().unwrap()["agent"], "plan");

    let conn_state = worker.dispatch("get_connection_state", &json!({})).await;
    assert!(conn_state.success, "{conn_state:?}");
    assert_eq!(conn_state.data.as_ref().unwrap()["agent"], "plan");

    let events = session_events_since(&mut subscription);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["type"], "agent_changed");
    assert_eq!(events[0]["agent"], "plan");
}
