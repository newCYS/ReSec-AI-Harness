#![forbid(unsafe_code)]

//! Cognitive orchestrator coordinating routing, DAG planning, context compilation, and
//! observation-driven knowledge-graph memory updates.

pub mod planner;
pub mod router;

pub use planner::{
    complete_step, fail_step, mark_step_in_progress, ready_steps, replan_step, validate_plan,
    PlanValidationError,
};
pub use router::{route_task, RoutingSignals, REFINE_FAILURE_THRESHOLD};

use resec_types::cognitive::{
    CompiledContext, ContextBudget, ContextCandidate, OrchestratorDecision, TaskPlan,
};

use crate::context_compiler::{
    compile_context, harness_candidates_for_state, kg_candidates_for_query,
    plan_candidates_for_plan,
};
use crate::kg::{extract_facts_from_text, ingest_extracted_facts, SharedKgStore};
use crate::refinement::HarnessState;

/// Input parameters for preparing one cognitive turn via [`CognitiveOrchestrator::prepare_turn`].
#[derive(Debug, Clone)]
pub struct TurnInput {
    /// Active session identifier.
    pub session_id: String,
    /// Immutable prompt prefix preserved byte-for-byte for prompt caching.
    pub static_prefix: String,
    /// Current user or step query used to retrieve relevant KG memories.
    pub query: String,
    /// Routing signals for this turn.
    pub signals: RoutingSignals,
    /// Token budget enforced by the context compiler.
    pub budget: ContextBudget,
    /// Caller-supplied conversation/tool/trace candidates.
    pub extra_candidates: Vec<ContextCandidate>,
}

/// Output of [`CognitiveOrchestrator::prepare_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedTurn {
    /// Routing decision (strategy, tier, RLM recommendation, refine hint, active step).
    pub decision: OrchestratorDecision,
    /// Budget-enforced compiled context.
    pub compiled: CompiledContext,
}

/// Observation recorded after a turn or plan step executes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationInput {
    /// Optional source session ID recorded onto extracted KG facts.
    pub session_id: Option<String>,
    /// Execution text/log from which deterministic facts may be extracted.
    pub text: String,
    /// Optional active plan step ID updated by this observation.
    pub step_id: Option<String>,
    /// Whether execution succeeded.
    pub succeeded: bool,
}

/// Result summary emitted by [`CognitiveOrchestrator::record_observation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationReport {
    /// Entities extracted from the observation text.
    pub extracted_entities: usize,
    /// Relations extracted from the observation text.
    pub extracted_relations: usize,
    /// Entities created or updated in the KG store.
    pub ingested_entities: usize,
    /// Relations created or updated in the KG store.
    pub ingested_relations: usize,
    /// Existing relations temporally superseded by new observations.
    pub relations_superseded: usize,
    /// Whether consecutive failures reached [`REFINE_FAILURE_THRESHOLD`].
    pub suggest_refine: bool,
}

/// High-level coordinator tying together routing, DAG planning, context compilation, and KG memory.
#[derive(Clone, Default)]
pub struct CognitiveOrchestrator {
    kg_store: Option<SharedKgStore>,
    harness_state: Option<HarnessState>,
    plan: Option<TaskPlan>,
    consecutive_failures: u32,
}

impl CognitiveOrchestrator {
    /// Creates an empty [`CognitiveOrchestrator`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a shared [`resec_store::kg::KnowledgeGraphStore`] for recall and ingestion.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Attaches self-refinement [`HarnessState`] for context compilation.
    #[must_use]
    pub fn with_harness_state(mut self, state: HarnessState) -> Self {
        self.harness_state = Some(state);
        self
    }

    /// Validates and installs `plan` as the active DAG task plan.
    ///
    /// # Errors
    ///
    /// Returns [`PlanValidationError`] if `plan` fails DAG validation.
    pub fn set_plan(&mut self, plan: TaskPlan) -> Result<Vec<String>, PlanValidationError> {
        let topo = validate_plan(&plan)?;
        self.plan = Some(plan);
        Ok(topo)
    }

    /// Returns an immutable reference to the active [`TaskPlan`], if any.
    #[must_use]
    pub fn plan(&self) -> Option<&TaskPlan> {
        self.plan.as_ref()
    }

    /// Returns a mutable reference to the active [`TaskPlan`], if any.
    pub fn plan_mut(&mut self) -> Option<&mut TaskPlan> {
        self.plan.as_mut()
    }

    /// Current count of consecutive failed observations.
    #[must_use]
    pub const fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Routes the upcoming turn and compiles its budgeted prompt context.
    ///
    /// # Errors
    ///
    /// Returns an error if querying the attached knowledge graph fails.
    pub fn prepare_turn(&self, input: &TurnInput) -> anyhow::Result<PreparedTurn> {
        let mut signals = input.signals.clone();
        signals.consecutive_failures = signals.consecutive_failures.max(self.consecutive_failures);
        let decision = route_task(&signals, self.plan.as_ref());

        let mut candidates = Vec::new();
        if let Some(state) = &self.harness_state {
            candidates.extend(harness_candidates_for_state(state));
        }
        if let Some(plan) = &self.plan {
            candidates.extend(plan_candidates_for_plan(plan));
        }
        if let Some(store) = &self.kg_store {
            if !input.query.trim().is_empty() {
                let guard = store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                candidates.extend(kg_candidates_for_query(&guard, &input.query, 12)?);
            }
        }
        candidates.extend(input.extra_candidates.iter().cloned());

        let compiled = compile_context(&input.static_prefix, &candidates, &input.budget);
        Ok(PreparedTurn { decision, compiled })
    }

    /// Extracts facts into the knowledge graph and updates failure/plan step state.
    ///
    /// # Errors
    ///
    /// Returns an error if KG ingestion or plan step update fails.
    pub fn record_observation(
        &mut self,
        obs: &ObservationInput,
    ) -> anyhow::Result<ObservationReport> {
        let facts = extract_facts_from_text(&obs.text, obs.session_id.as_deref());
        let extracted_entities = facts.entities.len();
        let extracted_relations = facts.relations.len();

        let (ingested_entities, ingested_relations, relations_superseded) =
            if let Some(store) = &self.kg_store {
                let mut guard = store
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let report = ingest_extracted_facts(&mut guard, &facts)?;
                (
                    report.entities_created + report.entities_updated,
                    report.relations_created + report.relations_updated,
                    report.relations_superseded,
                )
            } else {
                (0, 0, 0)
            };

        if obs.succeeded {
            self.consecutive_failures = 0;
        } else {
            self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        }

        if let (Some(plan), Some(step_id)) = (self.plan.as_mut(), obs.step_id.as_deref()) {
            let note = obs.text.lines().next().unwrap_or("observation").trim();
            if obs.succeeded {
                complete_step(plan, step_id, Some(note))?;
            } else {
                fail_step(plan, step_id, note)?;
            }
        }

        Ok(ObservationReport {
            extracted_entities,
            extracted_relations,
            ingested_entities,
            ingested_relations,
            relations_superseded,
            suggest_refine: self.consecutive_failures >= REFINE_FAILURE_THRESHOLD,
        })
    }
}
