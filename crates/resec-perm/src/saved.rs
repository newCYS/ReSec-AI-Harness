//! Persistent saved permission grants scoped globally or per project.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::rules::{action_matches, normalize_action, wildcard_match, PermissionRule, Ruleset};

const STORE_SCHEMA_VERSION: u32 = 1;

/// Scope to which a saved permission grant applies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "project_id", rename_all = "snake_case")]
pub enum GrantScope {
    Global,
    Project(String),
}

impl GrantScope {
    /// Construct a project-scoped grant target.
    #[must_use]
    pub fn project(project_id: impl Into<String>) -> Self {
        Self::Project(project_id.into())
    }

    /// Return the project identifier when this grant is project-scoped.
    #[must_use]
    pub fn project_id(&self) -> Option<&str> {
        match self {
            Self::Global => None,
            Self::Project(project_id) => Some(project_id.as_str()),
        }
    }

    /// Return `true` when this grant applies to `project_id`.
    #[must_use]
    pub fn applies_to_project(&self, project_id: &str) -> bool {
        match self {
            Self::Global => true,
            Self::Project(id) => id == project_id,
        }
    }
}

/// Persisted permission grant (`Allow` rule) created from an "Always allow" reply or UI rule edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedGrant {
    pub id: String,
    pub scope: GrantScope,
    pub action: String,
    pub resource: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Semantic or uniqueness overlap between a candidate grant and an existing grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantConflictKind {
    ExactDuplicate,
    CoveredByExisting,
    CoversExisting,
}

/// Conflict detected when evaluating a candidate `(scope, action, resource)` against the store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantConflict {
    pub kind: GrantConflictKind,
    pub existing: SavedGrant,
}

/// Errors returned by [`SavedPermissionStore`] operations.
#[derive(Debug, Error)]
pub enum SavedPermissionError {
    #[error("saved permission grant `{id}` was not found")]
    NotFound { id: String },
    #[error(
        "saved permission `{action}` on `{resource}` conflicts with `{existing_id}` ({kind:?})"
    )]
    Conflict {
        kind: GrantConflictKind,
        existing_id: String,
        action: String,
        resource: String,
    },
    #[error("invalid saved permission input: {0}")]
    InvalidInput(String),
    #[error("saved permission I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("saved permission parse error: {0}")]
    Parse(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedSavedGrants {
    version: u32,
    grants: Vec<SavedGrant>,
}

/// In-memory and optionally JSON-backed store of saved permission grants.
#[derive(Debug, Clone)]
pub struct SavedPermissionStore {
    path: Option<PathBuf>,
    grants: Vec<SavedGrant>,
}

impl Default for SavedPermissionStore {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl SavedPermissionStore {
    /// Create a transient store without disk backing.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            grants: Vec::new(),
        }
    }

    /// Open a JSON-backed store at `path`, creating nothing on disk until the first write.
    ///
    /// # Errors
    /// Returns [`SavedPermissionError::Io`] on unreadable files or
    /// [`SavedPermissionError::Parse`] on malformed JSON or unsupported schema versions.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SavedPermissionError> {
        let path_buf = path.as_ref().to_path_buf();
        let raw = match fs::read_to_string(&path_buf) {
            Ok(content) => content,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    path: Some(path_buf),
                    grants: Vec::new(),
                });
            }
            Err(err) => return Err(SavedPermissionError::Io(err)),
        };

        let parsed: PersistedSavedGrants = serde_json::from_str(&raw)
            .map_err(|err| SavedPermissionError::Parse(err.to_string()))?;
        if parsed.version != STORE_SCHEMA_VERSION {
            return Err(SavedPermissionError::Parse(format!(
                "unsupported saved permission schema version {} (expected {STORE_SCHEMA_VERSION})",
                parsed.version
            )));
        }

        Ok(Self {
            path: Some(path_buf),
            grants: parsed.grants,
        })
    }

    /// Return the backing file path when disk-persisted.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// List all saved grants in insertion order.
    #[must_use]
    pub fn list(&self) -> &[SavedGrant] {
        &self.grants
    }

    /// List all global grants and project grants matching `project_id`.
    #[must_use]
    pub fn list_for_project(&self, project_id: &str) -> Vec<&SavedGrant> {
        self.grants
            .iter()
            .filter(|grant| grant.scope.applies_to_project(project_id))
            .collect()
    }

    /// Fetch a grant by its identifier.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&SavedGrant> {
        self.grants.iter().find(|grant| grant.id == id)
    }

    /// Detect exact duplicates and glob coverage overlaps for a candidate `(scope, action, resource)`.
    #[must_use]
    pub fn detect_conflicts(
        &self,
        scope: &GrantScope,
        action: &str,
        resource: &str,
    ) -> Vec<GrantConflict> {
        let clean_action = normalize_action(action.trim());
        let clean_resource = resource.trim();
        self.grants
            .iter()
            .filter_map(|existing| {
                classify_conflict(existing, scope, clean_action, clean_resource).map(|kind| {
                    GrantConflict {
                        kind,
                        existing: existing.clone(),
                    }
                })
            })
            .collect()
    }

    /// Idempotently add a saved grant for `(scope, action, resource)`.
    ///
    /// If an exact `(scope, normalized_action, resource)` grant already exists, returns it
    /// unchanged without error.
    ///
    /// # Errors
    /// Returns [`SavedPermissionError::InvalidInput`] on empty scope/action/resource fields, or
    /// [`SavedPermissionError::Io`] if disk persistence fails.
    pub fn add(
        &mut self,
        scope: GrantScope,
        action: impl AsRef<str>,
        resource: impl AsRef<str>,
    ) -> Result<SavedGrant, SavedPermissionError> {
        let (clean_scope, clean_action, clean_resource) =
            validate_grant_inputs(scope, action.as_ref(), resource.as_ref())?;

        if let Some(existing) = self.grants.iter().find(|grant| {
            grant.scope == clean_scope
                && normalize_action(&grant.action) == clean_action
                && grant.resource == clean_resource
        }) {
            return Ok(existing.clone());
        }

        let now = now_ms();
        let grant = SavedGrant {
            id: Uuid::new_v4().to_string(),
            scope: clean_scope,
            action: clean_action,
            resource: clean_resource,
            created_at_ms: now,
            updated_at_ms: now,
        };
        self.grants.push(grant.clone());
        if let Err(err) = self.persist() {
            self.grants.pop();
            return Err(err);
        }
        Ok(grant)
    }

    /// Strictly add a saved grant, failing with [`SavedPermissionError::Conflict`] on any exact
    /// duplicate or overlapping wildcard/scope grant.
    ///
    /// # Errors
    /// Returns [`SavedPermissionError::InvalidInput`], [`SavedPermissionError::Conflict`], or
    /// [`SavedPermissionError::Io`].
    pub fn add_strict(
        &mut self,
        scope: GrantScope,
        action: impl AsRef<str>,
        resource: impl AsRef<str>,
    ) -> Result<SavedGrant, SavedPermissionError> {
        let (clean_scope, clean_action, clean_resource) =
            validate_grant_inputs(scope, action.as_ref(), resource.as_ref())?;

        if let Some(first) = self
            .detect_conflicts(&clean_scope, &clean_action, &clean_resource)
            .into_iter()
            .next()
        {
            return Err(SavedPermissionError::Conflict {
                kind: first.kind,
                existing_id: first.existing.id,
                action: clean_action,
                resource: clean_resource,
            });
        }

        self.add(clean_scope, clean_action, clean_resource)
    }

    /// Update an existing grant's scope, action, and resource.
    ///
    /// # Errors
    /// Returns [`SavedPermissionError::NotFound`] if `id` does not exist,
    /// [`SavedPermissionError::InvalidInput`] on empty inputs,
    /// [`SavedPermissionError::Conflict`] if another grant already owns the target
    /// `(scope, normalized_action, resource)`, or [`SavedPermissionError::Io`] on write failure.
    pub fn update(
        &mut self,
        id: &str,
        scope: GrantScope,
        action: impl AsRef<str>,
        resource: impl AsRef<str>,
    ) -> Result<SavedGrant, SavedPermissionError> {
        let (clean_scope, clean_action, clean_resource) =
            validate_grant_inputs(scope, action.as_ref(), resource.as_ref())?;

        let idx = self
            .grants
            .iter()
            .position(|grant| grant.id == id)
            .ok_or_else(|| SavedPermissionError::NotFound { id: id.to_owned() })?;

        if let Some(dup) = self.grants.iter().find(|grant| {
            grant.id != id
                && grant.scope == clean_scope
                && normalize_action(&grant.action) == clean_action
                && grant.resource == clean_resource
        }) {
            return Err(SavedPermissionError::Conflict {
                kind: GrantConflictKind::ExactDuplicate,
                existing_id: dup.id.clone(),
                action: clean_action,
                resource: clean_resource,
            });
        }

        let previous = self.grants[idx].clone();
        let updated = SavedGrant {
            id: previous.id.clone(),
            scope: clean_scope,
            action: clean_action,
            resource: clean_resource,
            created_at_ms: previous.created_at_ms,
            updated_at_ms: now_ms().max(previous.created_at_ms),
        };
        self.grants[idx] = updated.clone();
        if let Err(err) = self.persist() {
            self.grants[idx] = previous;
            return Err(err);
        }
        Ok(updated)
    }

    /// Remove a saved grant by `id`.
    ///
    /// # Errors
    /// Returns [`SavedPermissionError::NotFound`] if `id` is absent or
    /// [`SavedPermissionError::Io`] if persisting the removal fails.
    pub fn remove(&mut self, id: &str) -> Result<SavedGrant, SavedPermissionError> {
        let idx = self
            .grants
            .iter()
            .position(|grant| grant.id == id)
            .ok_or_else(|| SavedPermissionError::NotFound { id: id.to_owned() })?;

        let removed = self.grants.remove(idx);
        if let Err(err) = self.persist() {
            self.grants.insert(idx, removed);
            return Err(err);
        }
        Ok(removed)
    }

    /// Convert applicable grants into an ordered `Ruleset` of `Allow` rules.
    ///
    /// Global grants are emitted first, followed by grants scoped to `project_id` when supplied.
    #[must_use]
    pub fn to_ruleset(&self, project_id: Option<&str>) -> Ruleset {
        let mut ruleset = Ruleset::default();
        for grant in &self.grants {
            if matches!(grant.scope, GrantScope::Global) {
                ruleset.push(PermissionRule::allow(
                    grant.action.clone(),
                    grant.resource.clone(),
                ));
            }
        }
        if let Some(pid) = project_id {
            for grant in &self.grants {
                if let GrantScope::Project(ref grant_pid) = grant.scope {
                    if grant_pid == pid {
                        ruleset.push(PermissionRule::allow(
                            grant.action.clone(),
                            grant.resource.clone(),
                        ));
                    }
                }
            }
        }
        ruleset
    }

    fn persist(&self) -> Result<(), SavedPermissionError> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        let payload = PersistedSavedGrants {
            version: STORE_SCHEMA_VERSION,
            grants: self.grants.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&payload)
            .map_err(|err| SavedPermissionError::Parse(err.to_string()))?;
        write_atomic(path, &bytes)
    }
}

fn validate_grant_inputs(
    scope: GrantScope,
    action: &str,
    resource: &str,
) -> Result<(GrantScope, String, String), SavedPermissionError> {
    let clean_scope = match scope {
        GrantScope::Global => GrantScope::Global,
        GrantScope::Project(pid) => {
            let trimmed = pid.trim();
            if trimmed.is_empty() {
                return Err(SavedPermissionError::InvalidInput(
                    "project_id must not be empty".to_owned(),
                ));
            }
            GrantScope::Project(trimmed.to_owned())
        }
    };

    let trimmed_action = action.trim();
    if trimmed_action.is_empty() {
        return Err(SavedPermissionError::InvalidInput(
            "action must not be empty".to_owned(),
        ));
    }
    let clean_action = normalize_action(trimmed_action).to_owned();

    let trimmed_resource = resource.trim();
    if trimmed_resource.is_empty() {
        return Err(SavedPermissionError::InvalidInput(
            "resource must not be empty".to_owned(),
        ));
    }

    Ok((clean_scope, clean_action, trimmed_resource.to_owned()))
}

fn classify_conflict(
    existing: &SavedGrant,
    scope: &GrantScope,
    norm_action: &str,
    resource: &str,
) -> Option<GrantConflictKind> {
    let existing_action = normalize_action(&existing.action);
    match (&existing.scope, scope) {
        (left, right) if left == right => {
            if existing_action == norm_action && existing.resource == resource {
                Some(GrantConflictKind::ExactDuplicate)
            } else if action_matches(norm_action, existing_action)
                && wildcard_match(resource, &existing.resource)
            {
                Some(GrantConflictKind::CoveredByExisting)
            } else if action_matches(existing_action, norm_action)
                && wildcard_match(&existing.resource, resource)
            {
                Some(GrantConflictKind::CoversExisting)
            } else {
                None
            }
        }
        (GrantScope::Global, GrantScope::Project(_)) => {
            (action_matches(norm_action, existing_action)
                && wildcard_match(resource, &existing.resource))
            .then_some(GrantConflictKind::CoveredByExisting)
        }
        (GrantScope::Project(_), GrantScope::Global) => {
            (action_matches(existing_action, norm_action)
                && wildcard_match(&existing.resource, resource))
            .then_some(GrantConflictKind::CoversExisting)
        }
        _ => None,
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), SavedPermissionError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("saved_permissions.json");
    let tmp_name = format!(".{file_name}.tmp.{}.{}", std::process::id(), Uuid::new_v4());
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(SavedPermissionError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(SavedPermissionError::Io(err));
    }
    Ok(())
}

fn now_ms() -> i64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::rules::{EvaluationLayers, PermissionDecision, PermissionInvocation};

    #[test]
    fn persists_project_and_global_grants_across_reopen() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("permissions").join("saved.json");

        let mut store = SavedPermissionStore::open(&store_path).unwrap();
        assert!(store.list().is_empty());

        let global = store.add(GrantScope::Global, "read", "README.md").unwrap();
        let proj_a = store
            .add(GrantScope::project("proj-a"), "bash", "cargo test *")
            .unwrap();
        let proj_b = store
            .add(GrantScope::project("proj-b"), "write", "src/main.rs")
            .unwrap();

        assert_eq!(proj_a.action, "shell");
        assert!(store_path.exists());

        let reopened = SavedPermissionStore::open(&store_path).unwrap();
        assert_eq!(reopened.list().len(), 3);
        assert_eq!(reopened.get(&global.id), Some(&global));
        assert_eq!(reopened.list_for_project("proj-a").len(), 2);
        assert_eq!(reopened.list_for_project("proj-b").len(), 2);

        let proj_a_rules = reopened.to_ruleset(Some("proj-a"));
        let allow_cargo = PermissionInvocation::new("s1", "shell", vec!["cargo test -p x".into()]);
        assert_eq!(
            proj_a_rules.assert(&allow_cargo),
            PermissionDecision::Allowed
        );

        let deny_proj_b_rule = PermissionInvocation::new("s1", "write", vec!["src/main.rs".into()]);
        assert!(matches!(
            proj_a_rules.assert(&deny_proj_b_rule),
            PermissionDecision::Ask(_)
        ));
        assert_eq!(proj_b.scope, GrantScope::Project("proj-b".to_owned()));

        let global_only = reopened.to_ruleset(None);
        assert!(matches!(
            global_only.assert(&allow_cargo),
            PermissionDecision::Ask(_)
        ));
    }

    #[test]
    fn add_is_idempotent_and_update_detects_unique_conflict() {
        let mut store = SavedPermissionStore::in_memory();

        let first = store
            .add(GrantScope::project("proj-1"), "bash", "git status")
            .unwrap();
        let dup_via_alias = store
            .add(GrantScope::project("proj-1"), "shell", "git status")
            .unwrap();
        assert_eq!(first.id, dup_via_alias.id);
        assert_eq!(store.list().len(), 1);

        let second = store
            .add(GrantScope::project("proj-1"), "shell", "git diff")
            .unwrap();
        assert_ne!(first.id, second.id);
        assert_eq!(store.list().len(), 2);

        let err = store
            .update(
                &second.id,
                GrantScope::project("proj-1"),
                "shell",
                "git status",
            )
            .unwrap_err();
        assert!(matches!(
            err,
            SavedPermissionError::Conflict {
                kind: GrantConflictKind::ExactDuplicate,
                ref existing_id,
                ..
            } if existing_id == &first.id
        ));

        let updated = store
            .update(
                &second.id,
                GrantScope::project("proj-1"),
                "shell",
                "git log *",
            )
            .unwrap();
        assert_eq!(updated.resource, "git log *");
        assert_eq!(store.get(&second.id), Some(&updated));

        let missing = store
            .update("missing-id", GrantScope::Global, "read", "*.md")
            .unwrap_err();
        assert!(matches!(missing, SavedPermissionError::NotFound { .. }));
    }

    #[test]
    fn detects_exact_covered_and_covering_glob_conflicts() {
        let mut store = SavedPermissionStore::in_memory();

        store
            .add(GrantScope::project("repo"), "edit", "src/*")
            .unwrap();
        store
            .add(GrantScope::Global, "shell", "git status")
            .unwrap();

        let exact = store.detect_conflicts(&GrantScope::project("repo"), "edit", "src/*");
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].kind, GrantConflictKind::ExactDuplicate);

        let covered_by_action_group =
            store.detect_conflicts(&GrantScope::project("repo"), "write", "src/lib.rs");
        assert_eq!(covered_by_action_group.len(), 1);
        assert_eq!(
            covered_by_action_group[0].kind,
            GrantConflictKind::CoveredByExisting
        );

        let covered_by_global =
            store.detect_conflicts(&GrantScope::project("repo"), "bash", "git status");
        assert_eq!(covered_by_global.len(), 1);
        assert_eq!(
            covered_by_global[0].kind,
            GrantConflictKind::CoveredByExisting
        );

        let covers_existing = store.detect_conflicts(&GrantScope::Global, "shell", "git *");
        assert_eq!(covers_existing.len(), 1);
        assert_eq!(covers_existing[0].kind, GrantConflictKind::CoversExisting);

        let isolated_project =
            store.detect_conflicts(&GrantScope::project("other-repo"), "write", "src/lib.rs");
        assert!(isolated_project.is_empty());

        let strict_err = store
            .add_strict(GrantScope::project("repo"), "patch", "src/lib.rs")
            .unwrap_err();
        assert!(matches!(
            strict_err,
            SavedPermissionError::Conflict {
                kind: GrantConflictKind::CoveredByExisting,
                ..
            }
        ));
    }

    #[test]
    fn validates_inputs_and_persists_removals() {
        let dir = tempdir().unwrap();
        let store_path = dir.path().join("saved.json");
        let mut store = SavedPermissionStore::open(&store_path).unwrap();

        assert!(matches!(
            store.add(GrantScope::project("  "), "read", "README.md"),
            Err(SavedPermissionError::InvalidInput(_))
        ));
        assert!(matches!(
            store.add(GrantScope::Global, "   ", "README.md"),
            Err(SavedPermissionError::InvalidInput(_))
        ));
        assert!(matches!(
            store.add(GrantScope::Global, "read", "   "),
            Err(SavedPermissionError::InvalidInput(_))
        ));

        let grant = store.add(GrantScope::Global, "read", ".env").unwrap();

        let mut base = Ruleset::default();
        base.push(PermissionRule::deny("read", ".env"));
        let saved = store.to_ruleset(None);
        let inv = PermissionInvocation::new("s1", "read", vec![".env".into()]);
        let layers = EvaluationLayers {
            base: Some(&base),
            saved_allows: Some(&saved),
            ..EvaluationLayers::default()
        };
        assert!(matches!(
            crate::rules::assert_layered(&layers, &inv),
            PermissionDecision::Denied(_)
        ));

        let removed = store.remove(&grant.id).unwrap();
        assert_eq!(removed.id, grant.id);
        assert!(store.list().is_empty());

        let reopened = SavedPermissionStore::open(&store_path).unwrap();
        assert!(reopened.list().is_empty());

        assert!(matches!(
            store.remove(&grant.id),
            Err(SavedPermissionError::NotFound { .. })
        ));
    }
}
