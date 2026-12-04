#![forbid(unsafe_code)]

//! Multi-specialist Sentinel coordinator enforcing mandatory security-gate sign-off.

use std::future::Future;
use std::path::Path;

use resec_types::sentinel::{
    HandoffArtifact, SecurityFinding, SecurityGatePolicy, SentinelRole, SentinelStageStatus,
    SentinelWorkflowReport,
};
use uuid::Uuid;

use crate::kg::{extract_facts_from_text, ingest_extracted_facts, SharedKgStore};
use crate::sentinel::{
    build_sentinel_team, evaluate_security_gate, scan_artifacts_for_findings,
    validate_team_separation, ArtifactChange,
};

/// Result emitted by one specialist execution step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpecialistOutput {
    /// Human-readable summary of actions performed by the specialist.
    pub summary: String,
    /// Artifacts created or modified by the specialist.
    pub artifacts: Vec<ArtifactChange>,
    /// Verification commands executed during this specialist step.
    pub verification_commands: Vec<String>,
    /// Any additional findings surfaced directly by the specialist.
    pub extra_findings: Vec<SecurityFinding>,
}

/// Asynchronous specialist execution backend invoked by [`SentinelTeamCoordinator`].
pub trait SpecialistExecutor: Send {
    /// Executes `role` for `goal` given prior `handoffs`.
    fn execute(
        &mut self,
        role: SentinelRole,
        goal: &str,
        handoffs: &[HandoffArtifact],
    ) -> impl Future<Output = anyhow::Result<SpecialistOutput>> + Send;
}

/// Deterministically selects Sentinel specialists for `goal` and `touched_paths`.
#[must_use]
pub fn route_specialists(goal: &str, touched_paths: &[String]) -> Vec<SentinelRole> {
    let lower_goal = goal.to_ascii_lowercase();
    let mut need_coding = false;
    let mut need_devops = false;
    let mut need_infra = false;
    let mut need_docs = false;

    for raw in touched_paths {
        let lower_path = raw.to_ascii_lowercase();
        let ext = Path::new(raw)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("rs" | "py" | "ts" | "js" | "toml") => need_coding = true,
            Some("yml" | "yaml") => need_devops = true,
            Some("tf" | "hcl") => need_infra = true,
            Some("md" | "txt") => need_docs = true,
            Some("json") if lower_path.contains("infra") || lower_path.contains("policy") => {
                need_infra = true;
            }
            _ => {}
        }
        if lower_path.contains("dockerfile") || lower_path.contains(".github/") {
            need_devops = true;
        }
    }

    if lower_goal.contains("implement")
        || lower_goal.contains("fix")
        || lower_goal.contains("rust")
        || lower_goal.contains("refactor")
    {
        need_coding = true;
    }
    if lower_goal.contains("ci")
        || lower_goal.contains("pipeline")
        || lower_goal.contains("docker")
        || lower_goal.contains("release")
    {
        need_devops = true;
    }
    if lower_goal.contains("infra")
        || lower_goal.contains("iam")
        || lower_goal.contains("terraform")
        || lower_goal.contains("sandbox")
    {
        need_infra = true;
    }
    if lower_goal.contains("doc") || lower_goal.contains("readme") || lower_goal.contains("guide") {
        need_docs = true;
    }

    let mut roles = Vec::new();
    if need_coding {
        roles.push(SentinelRole::Coding);
    }
    if need_devops {
        roles.push(SentinelRole::DevOps);
    }
    if need_infra {
        roles.push(SentinelRole::Infrastructure);
    }
    if need_docs {
        roles.push(SentinelRole::Documentation);
    }
    if roles.is_empty() {
        roles.push(SentinelRole::Coding);
    }

    let security_goal = lower_goal.contains("security")
        || lower_goal.contains("audit")
        || lower_goal.contains("auth")
        || lower_goal.contains("secret");
    if security_goal || roles.iter().any(|r| *r != SentinelRole::Documentation) {
        roles.push(SentinelRole::SecurityTesting);
    }
    roles
}

/// Coordinates specialist handoffs and enforces the non-bypassable Sentinel security gate.
#[derive(Clone, Default)]
pub struct SentinelTeamCoordinator {
    policy: SecurityGatePolicy,
    kg_store: Option<SharedKgStore>,
}

impl SentinelTeamCoordinator {
    /// Creates a coordinator enforcing `policy`.
    #[must_use]
    pub const fn new(policy: SecurityGatePolicy) -> Self {
        Self {
            policy,
            kg_store: None,
        }
    }

    /// Attaches a shared [`resec_store::kg::KnowledgeGraphStore`] to persist workflow outcomes.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Executes specialists and mandatory security review for `goal` and `touched_paths`.
    ///
    /// # Errors
    ///
    /// Returns an error if team separation validation fails, any specialist fails to execute,
    /// gate evaluation errors, or knowledge-graph persistence fails.
    pub async fn run_workflow<E: SpecialistExecutor>(
        &self,
        goal: &str,
        touched_paths: &[String],
        executor: &mut E,
    ) -> anyhow::Result<SentinelWorkflowReport> {
        validate_team_separation(&build_sentinel_team()).map_err(anyhow::Error::msg)?;
        let workflow_id = format!("wf_{}", Uuid::new_v4());
        let route = route_specialists(goal, touched_paths);
        let mut delegations = Vec::new();
        let mut collected_artifacts = Vec::new();
        let mut collected_findings = Vec::new();
        let mut audit_log = vec![format!("routed={route:?}")];

        for role in route {
            if role == SentinelRole::SecurityTesting {
                continue;
            }
            let out = executor.execute(role, goal, &delegations).await?;
            audit_log.push(format!(
                "specialist={:?} artifacts={} findings={}",
                role,
                out.artifacts.len(),
                out.extra_findings.len()
            ));
            let changed_files = out.artifacts.iter().map(|a| a.path.clone()).collect();
            collected_artifacts.extend(out.artifacts);
            collected_findings.extend(out.extra_findings.clone());
            delegations.push(HandoffArtifact {
                artifact_id: format!("ho_{}", Uuid::new_v4()),
                from_role: SentinelRole::Orchestrator,
                to_role: role,
                summary: out.summary,
                changed_files,
                verification_commands: out.verification_commands,
                findings: out.extra_findings,
            });
        }

        let sec_out = executor
            .execute(SentinelRole::SecurityTesting, goal, &delegations)
            .await?;
        let sec_files = sec_out.artifacts.iter().map(|a| a.path.clone()).collect();
        collected_artifacts.extend(sec_out.artifacts);
        collected_findings.extend(sec_out.extra_findings.clone());
        delegations.push(HandoffArtifact {
            artifact_id: format!("ho_{}", Uuid::new_v4()),
            from_role: SentinelRole::Orchestrator,
            to_role: SentinelRole::SecurityTesting,
            summary: sec_out.summary,
            changed_files: sec_files,
            verification_commands: sec_out.verification_commands,
            findings: sec_out.extra_findings,
        });

        let scanned = scan_artifacts_for_findings(&collected_artifacts);
        collected_findings.extend(scanned);
        let verdict = evaluate_security_gate(
            SentinelRole::SecurityTesting,
            &collected_findings,
            &self.policy,
        )?;
        let final_status = if verdict.approved {
            SentinelStageStatus::Completed
        } else {
            SentinelStageStatus::Blocked
        };
        audit_log.push(format!(
            "security_gate approved={} blocking={} final_status={final_status:?}",
            verdict.approved,
            verdict.blocking_findings.len()
        ));

        self.persist_kg_summary(&workflow_id, final_status)?;

        Ok(SentinelWorkflowReport {
            workflow_id,
            goal: goal.to_owned(),
            delegations,
            gate_verdict: Some(verdict),
            final_status,
            audit_log,
        })
    }

    fn persist_kg_summary(
        &self,
        workflow_id: &str,
        final_status: SentinelStageStatus,
    ) -> anyhow::Result<()> {
        let Some(store) = &self.kg_store else {
            return Ok(());
        };
        let state = match final_status {
            SentinelStageStatus::Completed => "completed",
            SentinelStageStatus::Blocked => "blocked",
            SentinelStageStatus::Approved => "approved",
            SentinelStageStatus::AwaitingSecurityGate => "awaiting_gate",
            SentinelStageStatus::InProgress => "in_progress",
            SentinelStageStatus::Pending => "pending",
        };
        let fact_line = format!("FACT: sentinel-workflow-{workflow_id} status {state}");
        let facts = extract_facts_from_text(&fact_line, None);
        let mut guard = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ingest_extracted_facts(&mut guard, &facts)?;
        Ok(())
    }
}

/// Validates that any approved/completed workflow report passed a non-bypassable security gate.
///
/// # Errors
///
/// Returns an error when an `Approved` or `Completed` workflow lacks a valid
/// [`SentinelRole::SecurityTesting`] gate approval or still holds blocking findings.
pub fn verify_handoff_chain(
    report: &SentinelWorkflowReport,
    policy: &SecurityGatePolicy,
) -> Result<(), String> {
    if matches!(
        report.final_status,
        SentinelStageStatus::Approved | SentinelStageStatus::Completed
    ) && policy.require_security_review
    {
        let Some(verdict) = &report.gate_verdict else {
            return Err("workflow claims completion without a security gate verdict".to_owned());
        };
        if verdict.reviewer_role != SentinelRole::SecurityTesting {
            return Err(format!(
                "security gate reviewer must be {:?}, found {:?}",
                SentinelRole::SecurityTesting,
                verdict.reviewer_role
            ));
        }
        if !verdict.approved || !verdict.blocking_findings.is_empty() {
            return Err(
                "workflow claims completion while security gate is unapproved or has blockers"
                    .to_owned(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_specialists_selects_expected_roles_with_security_tail() {
        let roles = route_specialists(
            "Implement CI docker pipeline and update docs",
            &[
                "crates/resec-core/src/lib.rs".to_owned(),
                ".github/workflows/ci.yml".to_owned(),
                "README.md".to_owned(),
            ],
        );
        assert_eq!(
            roles,
            vec![
                SentinelRole::Coding,
                SentinelRole::DevOps,
                SentinelRole::Documentation,
                SentinelRole::SecurityTesting,
            ]
        );
    }
}
