#![allow(
    clippy::large_futures,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use resec_agent::types::{
    AssistantContent, AssistantMessage, AssistantMessageDiagnostic, StopReason, TextContent, Usage,
};
use resec_core::session_engine::auto_retry::{
    run_turn_with_auto_retry, AutoRetryEvent, RetryStartReason,
};
use resec_core::session_engine::provider_failover::{
    run_turn_with_provider_failover, ProviderFailoverPolicy,
};
use resec_core::session_engine::provider_park::{ParkDecisionCallback, ProviderParkOutcome};
use resec_core::session_engine::provider_retry::{
    is_context_overflow_failure, ProviderRetryPolicy, UNBOUNDED_BACKOFF_MS,
};
use resec_types::ai::Model;

fn make_model(id: &str, provider: &str, api: &str) -> Model {
    serde_json::from_value(serde_json::json!({
        "id": id,
        "name": id,
        "api": api,
        "provider": provider,
        "baseUrl": "",
        "reasoning": false,
        "input": [],
        "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
        "contextWindow": 1_000_000,
        "maxTokens": 8192
    }))
    .expect("deserialize model")
}

fn make_error_message(
    kind: Option<&str>,
    status: Option<u16>,
    retry_after_ms: Option<u64>,
    error_text: &str,
) -> AssistantMessage {
    let details = serde_json::json!({
        "kind": kind,
        "status": status,
        "retryAfterMs": retry_after_ms,
    });
    AssistantMessage {
        content: vec![AssistantContent::Text(TextContent {
            text: String::new(),
            text_signature: None,
        })],
        api: "google".to_string(),
        provider: "google".to_string(),
        model: "gemini-2.5-pro".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: Some(vec![AssistantMessageDiagnostic {
            kind: "provider_stream_failure".to_string(),
            timestamp: 0,
            error: None,
            details: Some(details),
        }]),
        usage: Usage::zero(),
        stop_reason: StopReason::Error,
        stop_reason_raw: None,
        error_message: Some(error_text.to_string()),
        timestamp: 0,
    }
}

fn make_ok_message(text: &str) -> AssistantMessage {
    AssistantMessage {
        content: vec![AssistantContent::Text(TextContent {
            text: text.to_string(),
            text_signature: None,
        })],
        api: "google".to_string(),
        provider: "google".to_string(),
        model: "gemini-2.5-pro".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage::zero(),
        stop_reason: StopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp: 0,
    }
}

fn fast_policy() -> ProviderRetryPolicy {
    ProviderRetryPolicy {
        enabled: true,
        max_retries: 3,
        base_delay_ms: 5,
        max_retry_delay_ms: 100,
        max_delay_ms: UNBOUNDED_BACKOFF_MS,
    }
}

#[tokio::test]
async fn test_fault_injection_gemini_429_quota_backoff_and_recovery() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(Mutex::new(Vec::new()));
    let events_for_emit = Arc::clone(&events);

    let message = run_turn_with_auto_retry(
        &fast_policy(),
        0,
        None,
        || {
            let attempts = Arc::clone(&attempts);
            async move {
                let call = attempts.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    // Gemini 429 RESOURCE_EXHAUSTED
                    Ok(make_error_message(
                        Some("rate_limit"),
                        Some(429),
                        Some(10),
                        r"Google API error (429): RESOURCE_EXHAUSTED quota exceeded",
                    ))
                } else {
                    Ok(make_ok_message("recovered successfully"))
                }
            }
        },
        move |event| {
            let events = Arc::clone(&events_for_emit);
            async move {
                events.lock().unwrap().push(event);
                Ok(())
            }
        },
        |_| async { true },
        None,
    )
    .await
    .expect("turn should succeed after retry");

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(message.stop_reason, StopReason::Stop);

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    match &recorded[0] {
        AutoRetryEvent::Start {
            attempt,
            max_attempts,
            delay_ms,
            reason,
            ..
        } => {
            assert_eq!(*attempt, 1);
            assert_eq!(*max_attempts, 3);
            assert!(*delay_ms >= 5);
            assert_eq!(*reason, RetryStartReason::Quick);
        }
        AutoRetryEvent::End { .. } => panic!("expected Start event"),
    }
    match &recorded[1] {
        AutoRetryEvent::End {
            success, attempt, ..
        } => {
            assert!(success);
            assert_eq!(*attempt, 1);
        }
        AutoRetryEvent::Start { .. } => panic!("expected End event"),
    }
}

#[tokio::test]
async fn test_fault_injection_gemini_quota_reset_beyond_cap_triggers_park() {
    let parked_calls = Arc::new(AtomicUsize::new(0));
    let parked_calls_for_seam = Arc::clone(&parked_calls);

    let mut seam = move |message: AssistantMessage, abort: &str| {
        let parked_calls = Arc::clone(&parked_calls_for_seam);
        let abort = abort.to_string();
        Box::pin(async move {
            parked_calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(message.stop_reason, StopReason::Error);
            assert!(abort.contains("Provider requested a 7200s wait"));
            Some(ProviderParkOutcome {
                status_message: format!(
                    "{abort}. Session parked until reset: {}",
                    message.error_message.as_deref().unwrap_or("unknown")
                ),
            })
        }) as resec_core::session_engine::provider_park::ParkFuture
    };

    let events = Arc::new(Mutex::new(Vec::new()));
    let events_for_emit = Arc::clone(&events);

    let message = run_turn_with_auto_retry(
        &fast_policy(),
        0,
        None,
        || async {
            // Gemini requested 2 hour wait (7200000ms), exceeding 100ms cap
            Ok(make_error_message(
                Some("rate_limit"),
                Some(429),
                Some(7_200_000),
                "Quota exceeded for quota metric",
            ))
        },
        move |event| {
            let events = Arc::clone(&events_for_emit);
            async move {
                events.lock().unwrap().push(event);
                Ok(())
            }
        },
        |_| async { true },
        Some(&mut seam as ParkDecisionCallback<'_>),
    )
    .await
    .expect("turn completes with park");

    assert_eq!(parked_calls.load(Ordering::SeqCst), 1);
    assert_eq!(message.stop_reason, StopReason::Error);

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    match &recorded[0] {
        AutoRetryEvent::End {
            success,
            final_error,
            ..
        } => {
            assert!(!success);
            let err = final_error.as_deref().unwrap_or_default();
            assert!(err.contains("Session parked until reset"));
        }
        AutoRetryEvent::Start { .. } => panic!("expected End event"),
    }
}

#[tokio::test]
async fn test_fault_injection_gemini_5xx_unavailable_backoff_and_recovery() {
    let attempts = Arc::new(AtomicUsize::new(0));

    let message = run_turn_with_auto_retry(
        &fast_policy(),
        0,
        None,
        || {
            let attempts = Arc::clone(&attempts);
            async move {
                let call = attempts.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    // 503 UNAVAILABLE
                    Ok(make_error_message(
                        Some("server_error"),
                        Some(503),
                        None,
                        "Google API returned 503 UNAVAILABLE",
                    ))
                } else {
                    Ok(make_ok_message("recovered from 503"))
                }
            }
        },
        |_| async { Ok(()) },
        |_| async { true },
        None,
    )
    .await
    .expect("recovered from 503");

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(message.stop_reason, StopReason::Stop);
}

#[tokio::test]
async fn test_fault_injection_gemini_safety_block_is_permanent() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let events = Arc::new(Mutex::new(Vec::new()));
    let events_for_emit = Arc::clone(&events);

    let message = run_turn_with_auto_retry(
        &fast_policy(),
        0,
        None,
        || {
            let attempts = Arc::clone(&attempts);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                // Gemini SAFETY block
                Ok(make_error_message(
                    Some("safety"),
                    Some(400),
                    None,
                    "Provider finish_reason: safety",
                ))
            }
        },
        move |event| {
            let events = Arc::clone(&events_for_emit);
            async move {
                events.lock().unwrap().push(event);
                Ok(())
            }
        },
        |_| async { true },
        None,
    )
    .await
    .expect("safety error surfaces directly");

    // Must NOT retry: exactly 1 attempt
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(message.stop_reason, StopReason::Error);

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    match &recorded[0] {
        AutoRetryEvent::End {
            success, attempt, ..
        } => {
            assert!(!success);
            assert_eq!(*attempt, 0);
        }
        AutoRetryEvent::Start { .. } => panic!("expected failure disclosure"),
    }
}

#[tokio::test]
async fn test_fault_injection_gemini_malformed_function_call_retries_and_repairs() {
    let attempts = Arc::new(AtomicUsize::new(0));

    let message = run_turn_with_auto_retry(
        &fast_policy(),
        0,
        None,
        || {
            let attempts = Arc::clone(&attempts);
            async move {
                let call = attempts.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    // Malformed tool call
                    Ok(make_error_message(
                        Some("malformed_response"),
                        None,
                        None,
                        "Provider returned malformed function call",
                    ))
                } else {
                    Ok(make_ok_message("repaired function call output"))
                }
            }
        },
        |_| async { Ok(()) },
        |_| async { true },
        None,
    )
    .await
    .expect("repaired on retry");

    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert_eq!(message.stop_reason, StopReason::Stop);
}

#[tokio::test]
async fn test_fault_injection_gemini_context_overflow_triggers_compaction_exit() {
    let attempts = Arc::new(AtomicUsize::new(0));

    let overflow_msg = make_error_message(
        Some("context_limit"),
        Some(400),
        None,
        "input token count (1048580) exceeds the maximum allowed (1048576)",
    );
    assert!(is_context_overflow_failure(&overflow_msg, 1_000_000));

    let message = run_turn_with_auto_retry(
        &fast_policy(),
        1_000_000,
        None,
        || {
            let attempts = Arc::clone(&attempts);
            let msg = overflow_msg.clone();
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Ok(msg)
            }
        },
        |_| async { Ok(()) },
        |_| async { true },
        None,
    )
    .await
    .expect("context overflow returns immediately for compaction");

    // Must NOT retry in the blind quick loop
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(message.stop_reason, StopReason::Error);
}

#[tokio::test]
async fn test_fault_injection_provider_failover_switches_to_backup_candidate() {
    let model_primary = make_model("gemini-2.5-pro", "google", "google");
    let model_backup = make_model("gemini-2.5-pro", "vertex", "google-vertex");

    let candidates = vec![model_backup.clone()];

    let quick_policy = fast_policy();
    let failover_policy = ProviderFailoverPolicy {
        enabled: true,
        max_retries: 2,
        base_delay_ms: 5,
        max_delay_ms: 50,
    };

    let current_model = Arc::new(Mutex::new(model_primary.clone()));
    let switches = Arc::new(Mutex::new(Vec::new()));
    let switches_for_callback = Arc::clone(&switches);

    let message = run_turn_with_provider_failover(
        &quick_policy,
        &failover_policy,
        &candidates,
        0,
        None,
        {
            let current_model = Arc::clone(&current_model);
            move || {
                let current_model = Arc::clone(&current_model);
                async move {
                    let provider = current_model.lock().unwrap().provider.clone();
                    if provider == "google" {
                        // Primary fails continuously
                        Ok(make_error_message(
                            Some("server_error"),
                            Some(500),
                            None,
                            "Google provider internal error",
                        ))
                    } else {
                        // Backup succeeds
                        let mut ok = make_ok_message("served from vertex backup");
                        ok.provider = "vertex".to_string();
                        Ok(ok)
                    }
                }
            }
        },
        |_| async { Ok(()) },
        |_| async { true },
        {
            let current_model = Arc::clone(&current_model);
            move |new_model: &Model| {
                let current_model = Arc::clone(&current_model);
                let switches = Arc::clone(&switches_for_callback);
                let model = new_model.clone();
                async move {
                    switches.lock().unwrap().push(model.provider.clone());
                    *current_model.lock().unwrap() = model;
                    Ok(())
                }
            }
        },
        || async { Ok(Some("google/gemini-2.5-pro".to_string())) },
        None,
    )
    .await
    .expect("failover should succeed with backup candidate");

    assert_eq!(message.stop_reason, StopReason::Stop);
    assert_eq!(message.provider, "vertex");
    assert_eq!(switches.lock().unwrap().as_slice(), &["vertex"]);
}
