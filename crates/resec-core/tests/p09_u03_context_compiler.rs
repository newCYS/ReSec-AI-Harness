#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use resec_store::kg::KnowledgeGraphStore;
use resec_types::cognitive::{
    CognitiveStrategy, ContextBudget, ContextCandidate, ContextSourceKind, ModelTierHint, PlanStep,
    PlanStepStatus, TaskPlan,
};
use resec_types::kg::{KgEntityInput, KgRelationInput};
use resec_types::JsonMap;

use resec_core::context_compiler::{
    compile_context, estimate_tokens, harness_candidates_for_state, kg_candidates_for_query,
    plan_candidates_for_plan,
};
use resec_core::refinement::{HarnessEntry, HarnessState, RefinementKind};

fn make_candidate(
    id: &str,
    kind: ContextSourceKind,
    content: String,
    priority: i32,
    relevance_milli: u16,
    pinned: bool,
) -> ContextCandidate {
    ContextCandidate {
        id: id.to_owned(),
        kind,
        title: format!("Section {id}"),
        content,
        priority,
        relevance_milli,
        pinned,
        source_ref: Some(format!("ref://{id}")),
    }
}

#[test]
fn ten_x_overflow_enforces_2048_budget_and_preserves_prefix_bytes() {
    let prefix = "SYSTEM PREFIX :: ReSec AI immutable cache anchor\nline 2";
    let mut candidates = Vec::new();
    for idx in 0..32 {
        let body = format!("item-{idx} ") + &"evidence token stream ".repeat(320);
        candidates.push(make_candidate(
            &format!("c-{idx}"),
            if idx % 2 == 0 {
                ContextSourceKind::Trace
            } else {
                ContextSourceKind::ToolOutput
            },
            body,
            200 - idx,
            900,
            idx == 0,
        ));
    }
    let raw_tokens: usize = candidates
        .iter()
        .map(|c| estimate_tokens(&c.content, 4))
        .sum();
    assert!(
        raw_tokens > 40_000,
        "raw tokens={raw_tokens} must exceed 40k"
    );

    let budget = ContextBudget {
        max_tokens: 2_560,
        reserve_response_tokens: 512,
        chars_per_token: 4,
        category_caps: BTreeMap::new(),
    };
    let compiled = compile_context(prefix, &candidates, &budget);
    assert_eq!(compiled.budget_tokens, 2_048);
    assert_eq!(compiled.static_prefix.as_bytes(), prefix.as_bytes());
    assert!(compiled.total_tokens <= 2_048);
    assert!(!compiled.sections.is_empty());
    assert!(!compiled.omitted.is_empty());
    assert_eq!(compiled.sections[0].id, "c-0");
}

#[test]
fn category_caps_deduplication_and_relevance_ranking_are_deterministic() {
    let mut caps = BTreeMap::new();
    caps.insert(ContextSourceKind::Trace, 25);
    let budget = ContextBudget {
        max_tokens: 400,
        reserve_response_tokens: 100,
        chars_per_token: 4,
        category_caps: caps,
    };

    let candidates = vec![
        make_candidate(
            "t-low",
            ContextSourceKind::Trace,
            "trace ".repeat(20),
            50,
            200,
            false,
        ),
        make_candidate(
            "t-high",
            ContextSourceKind::Trace,
            "trace high ".repeat(9),
            50,
            950,
            false,
        ),
        make_candidate(
            "dup-1",
            ContextSourceKind::Conversation,
            "Alpha Beta  Gamma".to_owned(),
            70,
            500,
            false,
        ),
        make_candidate(
            "dup-2",
            ContextSourceKind::Conversation,
            "  alpha   beta gamma ".to_owned(),
            40,
            500,
            false,
        ),
        make_candidate(
            "dup-id",
            ContextSourceKind::Conversation,
            "unique text".to_owned(),
            60,
            500,
            false,
        ),
        make_candidate(
            "dup-id",
            ContextSourceKind::Conversation,
            "different body same id".to_owned(),
            60,
            500,
            false,
        ),
    ];

    let compiled = compile_context("prefix", &candidates, &budget);
    let included_ids: Vec<&str> = compiled.sections.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(included_ids, vec!["dup-1", "dup-id", "t-high"]);
    assert!(compiled
        .omitted
        .iter()
        .any(|o| o.id == "dup-2" && o.reason == "duplicate"));
    assert!(compiled
        .omitted
        .iter()
        .any(|o| o.id == "t-low" && o.reason == "category_cap_reached"));
}

#[test]
fn utf8_multibyte_truncation_stays_within_budget_and_char_boundaries() {
    let budget = ContextBudget {
        max_tokens: 40,
        reserve_response_tokens: 10,
        chars_per_token: 4,
        category_caps: BTreeMap::new(),
    };
    let emoji_text = "🦀日本語テスト検証 ".repeat(25);
    let candidate = make_candidate(
        "utf8",
        ContextSourceKind::KnowledgeGraph,
        emoji_text,
        10,
        500,
        true,
    );
    let compiled = compile_context("sys", &[candidate], &budget);
    assert!(compiled.total_tokens <= 30);
    assert_eq!(compiled.sections.len(), 1);
    assert!(compiled.sections[0].truncated);
    assert!(compiled.sections[0].content.ends_with("...[truncated]"));
}

#[test]
fn kg_harness_and_plan_adapters_produce_ranked_candidates() {
    let mut store = KnowledgeGraphStore::in_memory().expect("in-memory kg");
    let mut props = JsonMap::new();
    props.insert(
        "summary".to_owned(),
        serde_json::Value::String("JWT verifier".to_owned()),
    );
    store
        .upsert_entity(&KgEntityInput {
            id: Some("svc:auth".to_owned()),
            kind: "service".to_owned(),
            name: "auth-gateway".to_owned(),
            properties: props,
            confidence: Some(0.9),
            source_session_id: None,
        })
        .expect("entity 1");
    store
        .upsert_entity(&KgEntityInput {
            id: Some("db:users".to_owned()),
            kind: "database".to_owned(),
            name: "users-pg".to_owned(),
            properties: JsonMap::new(),
            confidence: Some(0.8),
            source_session_id: None,
        })
        .expect("entity 2");
    store
        .upsert_relation(&KgRelationInput {
            source_id: "svc:auth".to_owned(),
            relation: "reads_from".to_owned(),
            target_id: "db:users".to_owned(),
            properties: JsonMap::new(),
            confidence: Some(0.85),
            source_session_id: None,
        })
        .expect("rel 1");

    let kg_cands = kg_candidates_for_query(&store, "auth", 8).expect("kg query");
    assert!(!kg_cands.is_empty());

    let mut prompts = BTreeMap::new();
    prompts.insert(
        "verify-first".to_owned(),
        HarnessEntry {
            id: "verify-first".to_owned(),
            kind: RefinementKind::Prompt,
            title: "Verify First".to_owned(),
            content: "Always run tests before declaring done.".to_owned(),
            path: ".resec/harness/prompts/verify-first.md".to_owned(),
            scope: None,
            reference: serde_json::Map::new(),
            arguments: serde_json::Map::new(),
            metadata: serde_json::Map::new(),
            source: "manual".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            version: 1,
        },
    );
    let mut entries = BTreeMap::new();
    entries.insert(RefinementKind::Prompt, prompts);
    let state = HarnessState {
        schema: 1,
        entries,
        refinements: Vec::new(),
    };
    let harness_cands = harness_candidates_for_state(&state);
    assert_eq!(harness_cands.len(), 1);
    assert!(harness_cands[0].pinned);

    let plan = TaskPlan {
        plan_id: "p1".to_owned(),
        goal: "Fix JWT expiry check".to_owned(),
        revision: 2,
        steps: vec![PlanStep {
            id: "s1".to_owned(),
            title: "Inspect middleware".to_owned(),
            description: "Check token exp skew handling".to_owned(),
            depends_on: Vec::new(),
            status: PlanStepStatus::InProgress,
            strategy: CognitiveStrategy::Planned,
            tier: ModelTierHint::Reasoning,
            attempt: 1,
            max_attempts: 3,
            verification_note: None,
        }],
    };
    let plan_cands = plan_candidates_for_plan(&plan);
    assert_eq!(plan_cands.len(), 2);
}
