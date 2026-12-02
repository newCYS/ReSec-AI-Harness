#![forbid(unsafe_code)]

//! Deterministic, cache-aware context compiler enforcing token budgets.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use resec_store::kg::KnowledgeGraphStore;
use resec_types::cognitive::{
    CompiledContext, CompiledContextSection, ContextBudget, ContextCandidate, ContextSourceKind,
    OmittedContextEntry, PlanStepStatus, TaskPlan,
};
use resec_types::kg::KgQueryFilter;
use resec_types::JsonMap;

use crate::refinement::{HarnessState, RefinementKind};

const MIN_TRUNCATED_TOKENS: usize = 8;

/// Estimates the token count of `text` using `chars_per_token`.
#[must_use]
pub fn estimate_tokens(text: &str, chars_per_token: usize) -> usize {
    if text.is_empty() {
        return 0;
    }
    let cpt = chars_per_token.max(1);
    text.chars().count().div_ceil(cpt).max(1)
}

/// Compiles `candidates` under `budget` while preserving `static_prefix` byte-for-byte.
#[must_use]
pub fn compile_context(
    static_prefix: &str,
    candidates: &[ContextCandidate],
    budget: &ContextBudget,
) -> CompiledContext {
    let cpt = budget.chars_per_token.max(1);
    let prefix_tokens = estimate_tokens(static_prefix, cpt);
    let budget_tokens = budget.effective_input_budget();
    let mut remaining_total = budget_tokens.saturating_sub(prefix_tokens);

    let ordered = sort_candidates(candidates);
    let mut seen_ids = HashSet::new();
    let mut seen_bodies = HashSet::new();
    let mut category_used: BTreeMap<ContextSourceKind, usize> = BTreeMap::new();
    let mut sections = Vec::new();
    let mut omitted = Vec::new();
    let mut dynamic_tokens = 0_usize;

    for candidate in ordered {
        let est = estimate_tokens(&candidate.content, cpt);
        if is_duplicate(candidate, &mut seen_ids, &mut seen_bodies) {
            omitted.push(omit(candidate, "duplicate", est));
            continue;
        }
        if remaining_total == 0 {
            omitted.push(omit(candidate, "global_budget_exhausted", est));
            continue;
        }
        let Some(allowed) = allowed_tokens_for(candidate, budget, &category_used, remaining_total)
        else {
            omitted.push(omit(candidate, "category_cap_reached", est));
            continue;
        };
        match fit_candidate(candidate, est, allowed, cpt) {
            FitOutcome::Included(section) => {
                remaining_total = remaining_total.saturating_sub(section.estimated_tokens);
                dynamic_tokens = dynamic_tokens.saturating_add(section.estimated_tokens);
                *category_used.entry(section.kind).or_insert(0) += section.estimated_tokens;
                sections.push(section);
            }
            FitOutcome::Omitted(reason) => {
                omitted.push(omit(candidate, reason, est));
            }
        }
    }

    CompiledContext {
        static_prefix: static_prefix.to_owned(),
        prefix_tokens,
        sections,
        omitted,
        total_tokens: prefix_tokens.saturating_add(dynamic_tokens),
        budget_tokens,
    }
}

/// Adapts knowledge graph query hits into prioritized [`ContextCandidate`] items.
///
/// # Errors
///
/// Returns an error if querying `store` fails.
pub fn kg_candidates_for_query(
    store: &KnowledgeGraphStore,
    query_text: &str,
    limit: usize,
) -> anyhow::Result<Vec<ContextCandidate>> {
    let result = store.query(query_text, limit, &KgQueryFilter::default())?;
    let mut out =
        Vec::with_capacity(result.matches.len() + result.neighbors.len() + result.relations.len());

    for entity in result.matches.into_iter().chain(result.neighbors) {
        let mut body = format!("[{}] {}", entity.kind, entity.name);
        if let Some(summary) = format_json_map(&entity.properties) {
            let _ = write!(body, ": {summary}");
        }
        out.push(ContextCandidate {
            id: format!("kg:entity:{}", entity.id),
            kind: ContextSourceKind::KnowledgeGraph,
            title: format!("KG Entity {}", entity.name),
            content: body,
            priority: 65,
            relevance_milli: confidence_to_milli(entity.confidence),
            pinned: false,
            source_ref: Some(entity.id),
        });
    }

    for rel in result.relations {
        let state = if rel.valid_until_ms.is_some() {
            "superseded"
        } else {
            "active"
        };
        let mut body = format!(
            "{} -[{} ({state})]-> {}",
            rel.source_id, rel.relation, rel.target_id
        );
        if let Some(props) = format_json_map(&rel.properties) {
            let _ = write!(body, " | {props}");
        }
        out.push(ContextCandidate {
            id: format!("kg:rel:{}", rel.id),
            kind: ContextSourceKind::KnowledgeGraph,
            title: format!("KG Relation {}", rel.relation),
            content: body,
            priority: 60,
            relevance_milli: confidence_to_milli(rel.confidence),
            pinned: false,
            source_ref: Some(rel.id),
        });
    }

    Ok(out)
}

/// Adapts self-refinement [`HarnessState`] entries into [`ContextCandidate`] items.
#[must_use]
pub fn harness_candidates_for_state(state: &HarnessState) -> Vec<ContextCandidate> {
    let mut out = Vec::new();
    for entries in state.entries.values() {
        for entry in entries.values() {
            let pinned = entry.kind == RefinementKind::Prompt;
            let priority = match entry.kind {
                RefinementKind::Prompt => 95,
                RefinementKind::Memory => 85,
                RefinementKind::Subagent => 80,
                RefinementKind::Skill => 75,
                RefinementKind::Factory => 70,
            };
            out.push(ContextCandidate {
                id: format!("harness:{:?}:{}", entry.kind, entry.id),
                kind: ContextSourceKind::Harness,
                title: format!("Harness {}", entry.title),
                content: entry.content.clone(),
                priority,
                relevance_milli: 900,
                pinned,
                source_ref: Some(entry.path.clone()),
            });
        }
    }
    out
}

/// Adapts a [`TaskPlan`] into summary and active-step [`ContextCandidate`] items.
#[must_use]
pub fn plan_candidates_for_plan(plan: &TaskPlan) -> Vec<ContextCandidate> {
    let mut out = Vec::with_capacity(plan.steps.len() + 1);
    let mut summary = format!("Goal: {}\nRevision: {}", plan.goal, plan.revision);
    for step in &plan.steps {
        let _ = write!(
            summary,
            "\n- {} [{:?}]: {}",
            step.id, step.status, step.title
        );
    }
    out.push(ContextCandidate {
        id: format!("plan:summary:{}", plan.plan_id),
        kind: ContextSourceKind::Plan,
        title: format!("Plan Overview {}", plan.plan_id),
        content: summary,
        priority: 92,
        relevance_milli: 1_000,
        pinned: true,
        source_ref: Some(plan.plan_id.clone()),
    });

    for step in &plan.steps {
        let priority = match step.status {
            PlanStepStatus::InProgress => 90,
            PlanStepStatus::Failed => 88,
            PlanStepStatus::Pending => 70,
            PlanStepStatus::Blocked => 50,
            PlanStepStatus::Completed | PlanStepStatus::Skipped => 35,
        };
        let mut body = format!(
            "Step {} ({}) status={:?} attempt={}/{}: {}",
            step.id, step.title, step.status, step.attempt, step.max_attempts, step.description
        );
        if let Some(note) = step.verification_note.as_deref().filter(|s| !s.is_empty()) {
            let _ = write!(body, "\nNote: {note}");
        }
        out.push(ContextCandidate {
            id: format!("plan:step:{}:{}", plan.plan_id, step.id),
            kind: ContextSourceKind::Plan,
            title: format!("Step {}: {}", step.id, step.title),
            content: body,
            priority,
            relevance_milli: 950,
            pinned: step.status == PlanStepStatus::InProgress,
            source_ref: Some(step.id.clone()),
        });
    }
    out
}

fn format_json_map(map: &JsonMap) -> Option<String> {
    if map.is_empty() {
        return None;
    }
    let parts: Vec<String> = map.iter().map(|(k, v)| format!("{k}={v}")).collect();
    Some(parts.join(", "))
}

enum FitOutcome {
    Included(CompiledContextSection),
    Omitted(&'static str),
}

fn fit_candidate(
    candidate: &ContextCandidate,
    estimated: usize,
    allowed_tokens: usize,
    chars_per_token: usize,
) -> FitOutcome {
    if candidate.content.trim().is_empty() {
        return FitOutcome::Omitted("empty_content");
    }
    if estimated <= allowed_tokens {
        return FitOutcome::Included(CompiledContextSection {
            id: candidate.id.clone(),
            kind: candidate.kind,
            title: candidate.title.clone(),
            content: candidate.content.clone(),
            estimated_tokens: estimated,
            truncated: false,
            pinned: candidate.pinned,
            source_ref: candidate.source_ref.clone(),
        });
    }
    if !candidate.pinned && allowed_tokens < MIN_TRUNCATED_TOKENS {
        return FitOutcome::Omitted("insufficient_remaining_budget");
    }
    let truncated = truncate_to_tokens(&candidate.content, allowed_tokens, chars_per_token);
    if truncated.is_empty() {
        return FitOutcome::Omitted("insufficient_remaining_budget");
    }
    let actual_tokens = estimate_tokens(&truncated, chars_per_token);
    if actual_tokens > allowed_tokens {
        return FitOutcome::Omitted("insufficient_remaining_budget");
    }
    FitOutcome::Included(CompiledContextSection {
        id: candidate.id.clone(),
        kind: candidate.kind,
        title: candidate.title.clone(),
        content: truncated,
        estimated_tokens: actual_tokens,
        truncated: true,
        pinned: candidate.pinned,
        source_ref: candidate.source_ref.clone(),
    })
}

fn sort_candidates(candidates: &[ContextCandidate]) -> Vec<&ContextCandidate> {
    let mut indexed: Vec<(usize, &ContextCandidate)> = candidates.iter().enumerate().collect();
    indexed.sort_by(|(idx_a, a), (idx_b, b)| {
        b.pinned
            .cmp(&a.pinned)
            .then_with(|| b.priority.cmp(&a.priority))
            .then_with(|| b.relevance_milli.cmp(&a.relevance_milli))
            .then_with(|| idx_a.cmp(idx_b))
    });
    indexed.into_iter().map(|(_, item)| item).collect()
}

fn is_duplicate<'a>(
    candidate: &'a ContextCandidate,
    seen_ids: &mut HashSet<&'a str>,
    seen_bodies: &mut HashSet<String>,
) -> bool {
    if !seen_ids.insert(candidate.id.as_str()) {
        return true;
    }
    let normalized = normalize_body(&candidate.content);
    !normalized.is_empty() && !seen_bodies.insert(normalized)
}

fn normalize_body(content: &str) -> String {
    content
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

fn allowed_tokens_for(
    candidate: &ContextCandidate,
    budget: &ContextBudget,
    category_used: &BTreeMap<ContextSourceKind, usize>,
    remaining_total: usize,
) -> Option<usize> {
    if let Some(&cap) = budget.category_caps.get(&candidate.kind) {
        let used = category_used.get(&candidate.kind).copied().unwrap_or(0);
        let cat_rem = cap.saturating_sub(used);
        if cat_rem == 0 {
            return None;
        }
        Some(remaining_total.min(cat_rem))
    } else {
        Some(remaining_total)
    }
}

fn omit(
    candidate: &ContextCandidate,
    reason: &str,
    estimated_tokens: usize,
) -> OmittedContextEntry {
    OmittedContextEntry {
        id: candidate.id.clone(),
        kind: candidate.kind,
        reason: reason.to_owned(),
        estimated_tokens,
    }
}

fn truncate_to_tokens(text: &str, max_tokens: usize, chars_per_token: usize) -> String {
    if max_tokens == 0 || text.is_empty() {
        return String::new();
    }
    let suffix = "...[truncated]";
    let cpt = chars_per_token.max(1);
    let max_chars = max_tokens.saturating_mul(cpt);
    let suffix_chars = suffix.chars().count();
    if text.chars().count() <= max_chars {
        return text.to_owned();
    }
    if max_chars <= suffix_chars {
        let hard_cut: String = text.chars().take(max_chars).collect();
        return hard_cut;
    }
    let keep_chars = max_chars.saturating_sub(suffix_chars);
    let byte_limit = text
        .char_indices()
        .nth(keep_chars)
        .map_or(text.len(), |(idx, _)| idx);
    let slice = &text[..byte_limit];
    let trimmed = slice
        .rfind(char::is_whitespace)
        .filter(|pos| *pos > byte_limit / 2)
        .map_or(slice, |pos| &slice[..pos])
        .trim_end();
    format!("{trimmed}{suffix}")
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn confidence_to_milli(confidence: f64) -> u16 {
    if !confidence.is_finite() {
        return 0;
    }
    (confidence.clamp(0.0, 1.0) * 1000.0).round() as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_tokens_scales_with_chars_per_token() {
        assert_eq!(estimate_tokens("", 4), 0);
        assert_eq!(estimate_tokens("abcd", 4), 1);
        assert_eq!(estimate_tokens("abcde", 4), 2);
        assert_eq!(estimate_tokens("中文字", 2), 2);
    }

    #[test]
    fn truncate_to_tokens_respects_utf8_boundaries() {
        let text = "αβγδεζηθικλμνξοπρστυφχψω ".repeat(10);
        let truncated = truncate_to_tokens(&text, 6, 4);
        assert!(truncated.ends_with("...[truncated]"));
        assert!(estimate_tokens(&truncated, 4) <= 6);
    }
}
