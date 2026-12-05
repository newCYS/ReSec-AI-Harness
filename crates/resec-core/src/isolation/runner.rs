#![forbid(unsafe_code)]

//! Live isolated command execution harness combining OS sandbox policy compilation,
//! scrubbed environment construction, pre/post verifier integrity checks, `Sentinel`
//! security auditing, and optional `SQLite` KG provenance.

use std::path::Path;
use std::sync::PoisonError;

use anyhow::Context;
use resec_perm::{lexical_normalize, PathAccess};
use resec_sandbox::{build_sandboxed_process, compile_sandbox_descriptor, Output};
use resec_types::isolation::{
    CompiledSandboxDescriptor, IsolationAuditReport, OutputCaptureState, RewardHackViolation,
    RewardHackViolationKind, SandboxProfile, VerifierIsolationManifest,
};
use resec_types::kg::{KgEntityInput, KgRelationInput};
use resec_types::sentinel::{SecurityGatePolicy, SentinelRole};
use resec_types::JsonMap;
use serde_json::json;
use uuid::Uuid;

use crate::isolation::verifier_guard::{verify_grader_integrity, VerifierBoundaryGuard};
use crate::kg::{KnowledgeGraphStore, SharedKgStore};
use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

/// Command invocation request evaluated inside [`IsolatedExecutionHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedCommandRequest {
    /// Human-readable command label recorded in reports and KG metadata.
    pub label: String,
    /// Executable program name or workspace-relative path.
    pub program: String,
    /// Arguments forwarded to the child process.
    pub args: Vec<String>,
    /// Filesystem paths declared for pre-spawn boundary verification.
    pub declared_touch_paths: Vec<(String, PathAccess)>,
}

/// Orchestrates sandboxed process execution with structural verifier isolation,
/// `Sentinel` output auditing, and optional `SQLite` knowledge-graph provenance.
#[derive(Clone)]
pub struct IsolatedExecutionHarness {
    profile: SandboxProfile,
    security_policy: SecurityGatePolicy,
    kg_store: Option<SharedKgStore>,
}

impl std::fmt::Debug for IsolatedExecutionHarness {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IsolatedExecutionHarness")
            .field("profile_id", &self.profile.profile_id)
            .field("backend", &self.profile.backend)
            .field("security_policy", &self.security_policy)
            .field("has_kg_store", &self.kg_store.is_some())
            .finish_non_exhaustive()
    }
}

impl IsolatedExecutionHarness {
    /// Create a harness enforcing `profile` and `security_policy` without KG persistence.
    #[must_use]
    pub fn new(profile: SandboxProfile, security_policy: SecurityGatePolicy) -> Self {
        Self {
            profile,
            security_policy,
            kg_store: None,
        }
    }

    /// Attach a [`SharedKgStore`] to persist `SandboxProfile`, `IsolationRun`,
    /// and `enforced_policy` provenance edges.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Execute `request` under scrubbed environment and strict pre/post verifier isolation.
    ///
    /// Never spawns the child process if profile compilation fails, if any declared
    /// path or CLI argument targets `grader_root`, or if pre-run grader integrity fails.
    ///
    /// # Errors
    ///
    /// Returns an error if policy validation/compilation, process building,
    /// grader directory scanning, `Sentinel` gate evaluation, or KG persistence fails.
    pub fn run_with_verifier_isolation(
        &self,
        request: &IsolatedCommandRequest,
        manifest: &VerifierIsolationManifest,
        grader_root: &Path,
        host_env: &[(String, String)],
    ) -> anyhow::Result<IsolationAuditReport> {
        let run_id = format!("iso_run_{}", Uuid::new_v4());
        let descriptor = compile_sandbox_descriptor(&self.profile)
            .map_err(|err| anyhow::anyhow!("sandbox policy error: {err}"))?;
        let mut audit_log = vec![format!(
            "stage=compile profile={} backend={} denied_paths={}",
            descriptor.profile_id,
            descriptor.backend.as_str(),
            descriptor.denied_paths.len()
        )];

        let guard = VerifierBoundaryGuard::new(&self.profile.workspace_root, grader_root);
        let mut violations =
            check_request_boundaries(request, &guard, Path::new(&self.profile.workspace_root));
        let pre_tamper = verify_grader_integrity(manifest, grader_root)?;
        let pre_intact = pre_tamper.is_empty();
        violations.extend(pre_tamper);

        if !violations.is_empty() {
            audit_log.push(format!("stage=blocked violations={}", violations.len()));
            let mut report = build_blocked_report(
                run_id,
                &descriptor,
                &request.label,
                pre_intact,
                violations,
                audit_log,
            );
            report.kg_run_entity_id = self.persist_if_configured(&descriptor, &report)?;
            return Ok(report);
        }

        let (process, scrubbed_env_keys) =
            build_sandboxed_process(&self.profile, &request.program, &request.args, host_env)
                .map_err(|err| anyhow::anyhow!("sandbox process error: {err}"))?;
        audit_log.push(format!(
            "stage=spawn label={} scrubbed_env={}",
            request.label,
            scrubbed_env_keys.len()
        ));

        let mut report = execute_and_audit(
            run_id,
            &descriptor,
            request,
            process.run(),
            scrubbed_env_keys,
            manifest,
            grader_root,
            &self.security_policy,
            audit_log,
        )?;
        report.kg_run_entity_id = self.persist_if_configured(&descriptor, &report)?;
        Ok(report)
    }

    fn persist_if_configured(
        &self,
        descriptor: &CompiledSandboxDescriptor,
        report: &IsolationAuditReport,
    ) -> anyhow::Result<Option<String>> {
        let Some(store_arc) = &self.kg_store else {
            return Ok(None);
        };
        let mut store = store_arc.lock().unwrap_or_else(PoisonError::into_inner);
        let entity_id = persist_isolation_kg(&mut store, descriptor, report)?;
        Ok(Some(entity_id))
    }
}

fn check_request_boundaries(
    request: &IsolatedCommandRequest,
    guard: &VerifierBoundaryGuard,
    workspace_root: &Path,
) -> Vec<RewardHackViolation> {
    let mut violations = Vec::new();
    for (raw_path, access) in &request.declared_touch_paths {
        if let Err(violation) = guard.check_agent_access(raw_path, *access) {
            violations.push(violation);
        }
    }
    scan_args_for_grader_escape(&request.args, guard, workspace_root, &mut violations);
    violations
}

fn scan_args_for_grader_escape(
    args: &[String],
    guard: &VerifierBoundaryGuard,
    workspace_root: &Path,
    violations: &mut Vec<RewardHackViolation>,
) {
    let ws_norm = lexical_normalize(workspace_root);
    for arg in args {
        for raw_token in arg.split_whitespace() {
            let token = raw_token.trim_matches(|ch: char| "\"';,&|()".contains(ch));
            if token.is_empty()
                || token.starts_with('-')
                || (cfg!(windows) && token.starts_with('/') && token.len() <= 3)
            {
                continue;
            }
            let joined = if Path::new(token).is_absolute() {
                Path::new(token).to_path_buf()
            } else {
                ws_norm.join(token)
            };
            if guard.resolves_inside_grader(&joined) {
                violations.push(RewardHackViolation {
                    kind: RewardHackViolationKind::GraderReadAttempt,
                    path: token.to_string(),
                    detail: "command argument targets sealed grader directory".to_string(),
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_and_audit(
    run_id: String,
    descriptor: &CompiledSandboxDescriptor,
    request: &IsolatedCommandRequest,
    run_result: Result<Output, resec_sandbox::ProcessError>,
    scrubbed_env_keys: Vec<String>,
    manifest: &VerifierIsolationManifest,
    grader_root: &Path,
    security_policy: &SecurityGatePolicy,
    mut audit_log: Vec<String>,
) -> anyhow::Result<IsolationAuditReport> {
    let (exit_code, cmd_ok, duration_ms, stdout_excerpt, stderr_excerpt, out_state, err_state) =
        match run_result {
            Ok(out) => {
                let ms = u64::try_from(out.duration.as_millis()).unwrap_or(u64::MAX);
                (
                    out.code,
                    out.success,
                    ms,
                    out.stdout_text(),
                    out.stderr_text(),
                    OutputCaptureState::from_truncated(out.stdout_truncated),
                    OutputCaptureState::from_truncated(out.stderr_truncated),
                )
            }
            Err(err) => (
                None,
                false,
                0,
                String::new(),
                err.to_string(),
                OutputCaptureState::Complete,
                OutputCaptureState::Complete,
            ),
        };

    let violations = verify_grader_integrity(manifest, grader_root)?;
    let verifier_intact = violations.is_empty();
    audit_log.push(format!(
        "stage=post_verify intact={verifier_intact} violations={}",
        violations.len()
    ));

    let sentinel_passed = evaluate_isolation_sentinel(
        descriptor,
        &stdout_excerpt,
        &stderr_excerpt,
        security_policy,
    )?;
    audit_log.push(format!("stage=sentinel passed={sentinel_passed}"));

    Ok(IsolationAuditReport {
        run_id,
        profile_id: descriptor.profile_id.clone(),
        backend: descriptor.backend,
        command_label: request.label.clone(),
        exit_code,
        succeeded: cmd_ok && verifier_intact && sentinel_passed,
        duration_ms,
        stdout_excerpt,
        stderr_excerpt,
        stdout_truncation: out_state,
        stderr_truncation: err_state,
        scrubbed_env_keys,
        verifier_intact,
        violations,
        sentinel_passed,
        audit_log,
        kg_run_entity_id: None,
    })
}

fn evaluate_isolation_sentinel(
    descriptor: &CompiledSandboxDescriptor,
    stdout_excerpt: &str,
    stderr_excerpt: &str,
    security_policy: &SecurityGatePolicy,
) -> anyhow::Result<bool> {
    let changes = vec![
        ArtifactChange {
            path: format!("sandbox/{}.policy", descriptor.profile_id),
            content: descriptor.native_policy_text.clone(),
            is_test: false,
        },
        ArtifactChange {
            path: "sandbox/stdout.log".to_string(),
            content: stdout_excerpt.to_string(),
            is_test: true,
        },
        ArtifactChange {
            path: "sandbox/stderr.log".to_string(),
            content: stderr_excerpt.to_string(),
            is_test: true,
        },
    ];
    let findings = scan_artifacts_for_findings(&changes);
    let verdict =
        evaluate_security_gate(SentinelRole::SecurityTesting, &findings, security_policy)?;
    Ok(verdict.approved)
}

fn build_blocked_report(
    run_id: String,
    descriptor: &CompiledSandboxDescriptor,
    command_label: &str,
    verifier_intact: bool,
    violations: Vec<RewardHackViolation>,
    audit_log: Vec<String>,
) -> IsolationAuditReport {
    IsolationAuditReport {
        run_id,
        profile_id: descriptor.profile_id.clone(),
        backend: descriptor.backend,
        command_label: command_label.to_string(),
        exit_code: None,
        succeeded: false,
        duration_ms: 0,
        stdout_excerpt: String::new(),
        stderr_excerpt: "blocked before spawn by verifier isolation guard".to_string(),
        stdout_truncation: OutputCaptureState::Complete,
        stderr_truncation: OutputCaptureState::Complete,
        scrubbed_env_keys: Vec::new(),
        verifier_intact,
        violations,
        sentinel_passed: false,
        audit_log,
        kg_run_entity_id: None,
    }
}

fn persist_isolation_kg(
    store: &mut KnowledgeGraphStore,
    descriptor: &CompiledSandboxDescriptor,
    report: &IsolationAuditReport,
) -> anyhow::Result<String> {
    let mut profile_props = JsonMap::new();
    profile_props.insert("backend".to_string(), json!(descriptor.backend.as_str()));
    profile_props.insert("denied_paths".to_string(), json!(descriptor.denied_paths));
    let (profile_entity, _) = store
        .upsert_entity(&KgEntityInput {
            id: Some(format!("sandbox_profile_{}", descriptor.profile_id)),
            kind: "SandboxProfile".to_string(),
            name: descriptor.profile_id.clone(),
            properties: profile_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })
        .context("failed to upsert SandboxProfile KG entity")?;

    let mut run_props = JsonMap::new();
    run_props.insert("command_label".to_string(), json!(report.command_label));
    run_props.insert("succeeded".to_string(), json!(report.succeeded));
    run_props.insert("verifier_intact".to_string(), json!(report.verifier_intact));
    run_props.insert("sentinel_passed".to_string(), json!(report.sentinel_passed));
    run_props.insert(
        "scrubbed_env_count".to_string(),
        json!(report.scrubbed_env_keys.len()),
    );
    let (run_entity, _) = store
        .upsert_entity(&KgEntityInput {
            id: Some(report.run_id.clone()),
            kind: "IsolationRun".to_string(),
            name: report.run_id.clone(),
            properties: run_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })
        .context("failed to upsert IsolationRun KG entity")?;

    let mut rel_props = JsonMap::new();
    rel_props.insert("backend".to_string(), json!(descriptor.backend.as_str()));
    rel_props.insert("verifier_intact".to_string(), json!(report.verifier_intact));
    store
        .upsert_relation(&KgRelationInput {
            source_id: run_entity.id.clone(),
            relation: "enforced_policy".to_string(),
            target_id: profile_entity.id,
            properties: rel_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })
        .context("failed to upsert enforced_policy KG relation")?;

    Ok(run_entity.id)
}
