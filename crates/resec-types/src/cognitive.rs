#![forbid(unsafe_code)]

//! Cognitive orchestration, task planning, and budgeted context compilation types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Category of a context item considered by the context compiler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSourceKind {
    /// Core system instructions and runtime policy.
    System,
    /// Self-refinement harness entries (skills, subagents, guardrails).
    Harness,
    /// Active task plan summary and step states.
    Plan,
    /// Persistent knowledge graph entities and relations.
    KnowledgeGraph,
    /// Historical failure or execution trace excerpts.
    Trace,
    /// Recent conversation turns.
    Conversation,
    /// Raw or summarized tool output.
    ToolOutput,
}

/// Token budget configuration for [`crate::cognitive::CompiledContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextBudget {
    /// Hard maximum input + response window size in tokens.
    pub max_tokens: usize,
    /// Tokens reserved for the model's response generation.
    pub reserve_response_tokens: usize,
    /// Approximate characters per token used for deterministic estimation.
    pub chars_per_token: usize,
    /// Optional per-category token caps.
    #[serde(default)]
    pub category_caps: BTreeMap<ContextSourceKind, usize>,
}

impl Default for ContextBudget {
    fn default() -> Self {
        Self {
            max_tokens: 8_192,
            reserve_response_tokens: 1_024,
            chars_per_token: 4,
            category_caps: BTreeMap::new(),
        }
    }
}

impl ContextBudget {
    /// Effective token ceiling available for compiled input prompt content.
    #[must_use]
    pub const fn effective_input_budget(&self) -> usize {
        self.max_tokens.saturating_sub(self.reserve_response_tokens)
    }
}

/// Candidate context snippet submitted to the context compiler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextCandidate {
    /// Stable identifier used for deduplication and reporting.
    pub id: String,
    /// Source category of the candidate.
    pub kind: ContextSourceKind,
    /// Short human-readable section heading.
    pub title: String,
    /// Candidate text payload.
    pub content: String,
    /// Relative importance priority (higher sorts earlier).
    pub priority: i32,
    /// Query relevance score in `[0, 1000]`.
    pub relevance_milli: u16,
    /// Whether this candidate should be prioritized ahead of unpinned items.
    pub pinned: bool,
    /// Optional origin reference (file path, entity ID, trace ID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

/// Included section in a [`CompiledContext`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledContextSection {
    /// Identifier of the selected candidate.
    pub id: String,
    /// Source category.
    pub kind: ContextSourceKind,
    /// Section heading.
    pub title: String,
    /// Compiled (possibly truncated) text content.
    pub content: String,
    /// Estimated token cost of [`Self::content`].
    pub estimated_tokens: usize,
    /// Whether [`Self::content`] was truncated to fit the budget.
    pub truncated: bool,
    /// Whether the source candidate was pinned.
    pub pinned: bool,
    /// Optional origin reference preserved from the candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ref: Option<String>,
}

/// Audit record for a candidate excluded by the context compiler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmittedContextEntry {
    /// Identifier of the excluded candidate.
    pub id: String,
    /// Source category.
    pub kind: ContextSourceKind,
    /// Machine-readable omission reason.
    pub reason: String,
    /// Estimated token cost prior to omission.
    pub estimated_tokens: usize,
}

/// Budget-enforced prompt payload produced by the context compiler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledContext {
    /// Immutable prefix preserved byte-for-byte for prompt caching.
    pub static_prefix: String,
    /// Estimated token cost of [`Self::static_prefix`].
    pub prefix_tokens: usize,
    /// Selected dynamic sections ordered by inclusion.
    pub sections: Vec<CompiledContextSection>,
    /// Excluded candidates with reasons.
    pub omitted: Vec<OmittedContextEntry>,
    /// Total estimated tokens across `static_prefix` and all included `sections`.
    pub total_tokens: usize,
    /// Effective input token ceiling enforced by compilation.
    pub budget_tokens: usize,
}

/// Execution strategy selected by the cognitive orchestrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CognitiveStrategy {
    /// Single-turn direct model response.
    Direct,
    /// Structured multi-step plan execution.
    Planned,
    /// Recursive Language Model execution backed by REPL + persistent memory.
    Rlm,
    /// Delegated execution via child worker or subagent.
    Delegated,
}

/// Model capability tier hint emitted by routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTierHint {
    /// Low-latency / lightweight model tier.
    Fast,
    /// General-purpose balanced tier.
    Balanced,
    /// High-rigor planning and verification tier.
    Reasoning,
    /// Large-window / synthesis tier.
    LongContext,
}

/// Lifecycle state of a [`PlanStep`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanStepStatus {
    /// Waiting for dependencies or scheduler slot.
    Pending,
    /// Currently executing.
    InProgress,
    /// Verified complete.
    Completed,
    /// Execution failed and may require replanning or retry.
    Failed,
    /// Blocked by an unsatisfied or failed dependency.
    Blocked,
    /// Explicitly skipped during replanning.
    Skipped,
}

/// Single node in a [`TaskPlan`] directed acyclic graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanStep {
    /// Unique step identifier within the plan.
    pub id: String,
    /// Short imperative title.
    pub title: String,
    /// Detailed step instructions.
    pub description: String,
    /// Prerequisite step IDs that must complete before this step is ready.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Current step lifecycle state.
    pub status: PlanStepStatus,
    /// Recommended execution strategy for this step.
    pub strategy: CognitiveStrategy,
    /// Recommended model tier for this step.
    pub tier: ModelTierHint,
    /// Number of execution attempts started so far.
    pub attempt: u32,
    /// Maximum allowed attempts before triggering refinement or escalation.
    pub max_attempts: u32,
    /// Latest verification note or failure diagnostic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_note: Option<String>,
}

/// Directed acyclic plan of steps managed by the cognitive orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskPlan {
    /// Unique plan identifier.
    pub plan_id: String,
    /// High-level objective statement.
    pub goal: String,
    /// Ordered step definitions.
    pub steps: Vec<PlanStep>,
    /// Monotonic revision incremented on replans or step updates.
    pub revision: u32,
}

/// Routing and scheduling decision returned by the cognitive orchestrator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrchestratorDecision {
    /// Selected execution strategy.
    pub strategy: CognitiveStrategy,
    /// Recommended model tier.
    pub tier: ModelTierHint,
    /// Whether RLM execution mode should be active.
    pub rlm_recommended: bool,
    /// Whether persistent `/refine` harness updates are recommended after repeated failures.
    pub suggest_refine: bool,
    /// Next schedulable step ID when operating under a valid [`TaskPlan`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_step_id: Option<String>,
    /// Concise explanation of the routing decision.
    pub rationale: String,
}
