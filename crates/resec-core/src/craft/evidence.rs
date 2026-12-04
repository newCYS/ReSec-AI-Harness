#![forbid(unsafe_code)]

//! Clean-room boundary guard backed by `resec-perm::PathGuard`, SHA-256 evidence ledger, and
//! study specification validation.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use resec_perm::{CleanRoomPolicy, PathAccess, PathCheck, PathGuard};
use resec_types::craft::{CraftMode, DeepModeOptIn, EvidenceKind, EvidenceRecord, StudySpec};
use sha2::{Digest, Sha256};

const PROHIBITED_SAFETY_TERMS: [&str; 7] = [
    "drm bypass",
    "license bypass",
    "firmware key",
    "console key",
    "decrypt protected",
    "exploit payload",
    "malware",
];

/// Computes the lowercase hex-encoded SHA-256 digest of `input`.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Checks `text` against standing repository safety-scope prohibitions.
///
/// # Errors
///
/// Returns an error naming the prohibited topic if `text` matches a disallowed capability.
pub fn check_safety_scope(text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    for term in PROHIBITED_SAFETY_TERMS {
        if lower.contains(term) {
            return Err(format!("safety scope violation: prohibited topic '{term}'"));
        }
    }
    Ok(())
}

/// Enforces `CleanRoom` / `Deep` filesystem isolation on a reference target via `resec-perm`.
#[derive(Debug, Clone)]
pub struct CraftBoundaryGuard {
    workspace_root: PathBuf,
    reference_target: PathBuf,
    path_guard: PathGuard,
    mode: CraftMode,
    deep_opt_in: Option<DeepModeOptIn>,
    audit_log: Vec<String>,
}

impl CraftBoundaryGuard {
    /// Constructs a guard defaulting to [`CraftMode::CleanRoom`] isolation.
    #[must_use]
    pub fn new_clean_room(
        workspace_root: impl Into<PathBuf>,
        reference_target: impl Into<PathBuf>,
    ) -> Self {
        let workspace_root = workspace_root.into();
        let reference_target = reference_target.into();
        let path_guard = PathGuard::new(&workspace_root)
            .with_clean_room_target(&reference_target, CleanRoomPolicy::CleanRoom);
        Self {
            workspace_root,
            reference_target,
            path_guard,
            mode: CraftMode::CleanRoom,
            deep_opt_in: None,
            audit_log: vec!["initialized mode=clean_room".to_owned()],
        }
    }

    /// Returns the active [`CraftMode`].
    #[must_use]
    pub const fn mode(&self) -> CraftMode {
        self.mode
    }

    /// Returns the logged [`DeepModeOptIn`], if Deep mode was enabled.
    #[must_use]
    pub const fn deep_opt_in(&self) -> Option<&DeepModeOptIn> {
        self.deep_opt_in.as_ref()
    }

    /// Returns chronological boundary and policy audit entries.
    #[must_use]
    pub fn audit_log(&self) -> &[String] {
        &self.audit_log
    }

    /// Enables [`CraftMode::Deep`] (read-only reference inspection, writes/deletes denied) after
    /// validating an explicit, non-empty [`DeepModeOptIn`].
    ///
    /// # Errors
    ///
    /// Returns an error if required opt-in metadata is empty or violates safety scope.
    pub fn enable_deep_mode(&mut self, opt_in: DeepModeOptIn) -> Result<(), String> {
        validate_deep_opt_in(&opt_in)?;
        self.path_guard = PathGuard::new(&self.workspace_root)
            .with_clean_room_target(&self.reference_target, CleanRoomPolicy::Deep);
        self.mode = CraftMode::Deep;
        self.audit_log.push(format!(
            "enabled mode=deep project='{}' authorized_by='{}' at_ms={}",
            opt_in.project_id, opt_in.authorized_by, opt_in.recorded_at_ms
        ));
        self.deep_opt_in = Some(opt_in);
        Ok(())
    }

    /// Evaluates `raw_path` for `access` under the active boundary policy and logs the outcome.
    pub fn check_access(&mut self, raw_path: &str, access: PathAccess) -> PathCheck {
        let outcome = self.path_guard.check(raw_path, access);
        let verdict = match &outcome {
            PathCheck::InsideWorkspace { .. } => "inside_workspace",
            PathCheck::ExternalDirectory { .. } => "external_directory",
            PathCheck::Denied(_) => "denied",
        };
        self.audit_log.push(format!(
            "access={access:?} mode={:?} path='{raw_path}' verdict={verdict}",
            self.mode
        ));
        outcome
    }
}

/// Content-addressed collector of [`EvidenceRecord`] entries scoped to a [`CraftMode`].
#[derive(Debug, Clone)]
pub struct EvidenceLedger {
    mode: CraftMode,
    records: Vec<EvidenceRecord>,
    seen_ids: HashSet<String>,
}

impl EvidenceLedger {
    /// Creates an empty ledger operating under `mode`.
    #[must_use]
    pub fn new(mode: CraftMode) -> Self {
        Self {
            mode,
            records: Vec::new(),
            seen_ids: HashSet::new(),
        }
    }

    /// Records a content-addressed [`EvidenceRecord`].
    ///
    /// # Errors
    ///
    /// Returns an error if fields are blank, `evidence_id` duplicates an existing record, safety
    /// scope is violated, or [`EvidenceKind::DisassemblyNote`] is submitted in [`CraftMode::CleanRoom`].
    pub fn record(
        &mut self,
        evidence_id: impl Into<String>,
        kind: EvidenceKind,
        source_ref: impl Into<String>,
        summary: impl Into<String>,
        observed_facts: Vec<String>,
    ) -> Result<EvidenceRecord, String> {
        let evidence_id = evidence_id.into();
        let source_ref = source_ref.into();
        let summary = summary.into();
        if evidence_id.trim().is_empty()
            || source_ref.trim().is_empty()
            || summary.trim().is_empty()
            || observed_facts.is_empty()
        {
            return Err(
                "evidence_id, source_ref, summary, and observed_facts must be non-empty".to_owned(),
            );
        }
        if self.mode == CraftMode::CleanRoom && kind == EvidenceKind::DisassemblyNote {
            return Err("disassembly_note evidence is forbidden in clean_room mode".to_owned());
        }
        check_safety_scope(&summary)?;
        for fact in &observed_facts {
            check_safety_scope(fact)?;
        }
        if self.seen_ids.contains(&evidence_id) {
            return Err(format!("duplicate evidence_id '{evidence_id}'"));
        }

        let canonical = format!(
            "{kind:?}|{}|{}|{}",
            source_ref.trim(),
            summary.trim(),
            observed_facts.join("\n")
        );
        let record = EvidenceRecord {
            evidence_id: evidence_id.clone(),
            kind,
            source_ref,
            summary,
            observed_facts,
            hash_hex: sha256_hex(&canonical),
            collected_in_mode: self.mode,
        };
        self.seen_ids.insert(evidence_id);
        self.records.push(record.clone());
        Ok(record)
    }

    /// Returns all recorded evidence entries.
    #[must_use]
    pub fn records(&self) -> &[EvidenceRecord] {
        &self.records
    }

    /// Consumes the ledger and yields its recorded entries.
    #[must_use]
    pub fn into_records(self) -> Vec<EvidenceRecord> {
        self.records
    }
}

/// Validates that a [`StudySpec`] is evidence-backed, mode-pure, and safety-compliant.
///
/// # Errors
///
/// Returns an error describing the first missing field, ungrounded requirement, mode violation,
/// malformed hash digest, or safety-scope breach.
pub fn validate_study_spec(spec: &StudySpec) -> Result<(), String> {
    if spec.spec_id.trim().is_empty() || spec.subject_name.trim().is_empty() {
        return Err("spec_id and subject_name must not be empty".to_owned());
    }
    if spec.requirements.is_empty() || spec.evidence.is_empty() {
        return Err("study spec must contain both requirements and evidence".to_owned());
    }
    check_safety_scope(&spec.subject_name)?;

    if spec.mode == CraftMode::Deep {
        let Some(opt_in) = &spec.deep_opt_in else {
            return Err("deep mode study spec requires a logged deep_opt_in".to_owned());
        };
        validate_deep_opt_in(opt_in)?;
    }

    let evidence_by_id = validate_evidence_list(spec)?;
    let mut seen_reqs = HashSet::with_capacity(spec.requirements.len());
    for req in &spec.requirements {
        if req.req_id.trim().is_empty() || !seen_reqs.insert(req.req_id.as_str()) {
            return Err(format!("invalid or duplicate req_id '{}'", req.req_id));
        }
        check_safety_scope(&req.title)?;
        check_safety_scope(&req.description)?;
        check_safety_scope(&req.acceptance_check)?;
        if req.supporting_evidence_ids.is_empty() {
            return Err(format!(
                "requirement '{}' must cite at least one evidence_id",
                req.req_id
            ));
        }
        for ev_id in &req.supporting_evidence_ids {
            if !evidence_by_id.contains_key(ev_id.as_str()) {
                return Err(format!(
                    "requirement '{}' cites unknown evidence_id '{ev_id}'",
                    req.req_id
                ));
            }
        }
    }
    Ok(())
}

fn validate_deep_opt_in(opt_in: &DeepModeOptIn) -> Result<(), String> {
    if opt_in.project_id.trim().is_empty()
        || opt_in.authorized_by.trim().is_empty()
        || opt_in.justification.trim().is_empty()
    {
        return Err(
            "deep_opt_in project_id, authorized_by, and justification are required".to_owned(),
        );
    }
    check_safety_scope(&opt_in.justification)
}

fn validate_evidence_list(spec: &StudySpec) -> Result<HashMap<&str, &EvidenceRecord>, String> {
    let mut by_id = HashMap::with_capacity(spec.evidence.len());
    for ev in &spec.evidence {
        if ev.evidence_id.trim().is_empty() || by_id.insert(ev.evidence_id.as_str(), ev).is_some() {
            return Err(format!(
                "invalid or duplicate evidence_id '{}'",
                ev.evidence_id
            ));
        }
        if ev.hash_hex.len() != 64 || !ev.hash_hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!(
                "evidence '{}' requires a 64-char SHA-256 hex digest",
                ev.evidence_id
            ));
        }
        if spec.mode == CraftMode::CleanRoom
            && (ev.collected_in_mode == CraftMode::Deep || ev.kind == EvidenceKind::DisassemblyNote)
        {
            return Err(format!(
                "clean_room spec cannot include Deep or DisassemblyNote evidence '{}'",
                ev.evidence_id
            ));
        }
        check_safety_scope(&ev.summary)?;
        for fact in &ev.observed_facts {
            check_safety_scope(fact)?;
        }
    }
    Ok(by_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_is_deterministic_64_chars() {
        let a = sha256_hex("craft-evidence");
        let b = sha256_hex("craft-evidence");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
