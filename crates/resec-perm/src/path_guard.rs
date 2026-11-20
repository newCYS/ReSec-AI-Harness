//! Workspace boundary enforcement, symlink containment, protected-path locks, and external-dir prompts.

use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use resec_types::platform::home_dir;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::reply_flow::{
    advance_working_dir, attach_never_unasked_metadata, check_never_unasked, command_basename,
    delete_operands, first_non_flag, has_windows_drive, is_cd_command, is_delete_command,
    normalize_git_bash_drive, skip_env_assignments, split_shell_segments, strip_flag_value,
};
use crate::rules::{
    assert_layered, normalize_action, DenyReason, EvaluationLayers, PermissionDecision,
    PermissionInvocation, PermissionRequest,
};
use crate::shell_resources::{
    assert_shell_command, extract_shell_resources, ShellResourceExtraction,
};

/// Coarse filesystem access intent used when evaluating protected roots and clean-room targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathAccess {
    Read,
    Write,
    Delete,
}

impl PathAccess {
    /// Classify a tool action name into [`PathAccess`].
    #[must_use]
    pub fn from_action(action: &str) -> Self {
        match normalize_action(action) {
            "read" | "list" | "glob" | "grep" => Self::Read,
            "delete" | "remove" | "unlink" | "rmdir" => Self::Delete,
            _ => Self::Write,
        }
    }

    /// Return `true` when the access mutates or removes filesystem entries.
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        matches!(self, Self::Write | Self::Delete)
    }
}

/// Isolation policy applied to a registered target directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanRoomPolicy {
    /// Nothing may read or modify files under the protected target directory.
    CleanRoom,
    /// Target sources may be inspected read-only, while writes and deletions remain denied.
    Deep,
}

/// Reason a candidate path left the anchored workspace root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryEscapeKind {
    ExplicitExternal,
    ParentTraversal,
    SymlinkEscape,
}

/// Classification produced by [`PathGuard::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathCheck {
    InsideWorkspace {
        resolved: PathBuf,
    },
    ExternalDirectory {
        resolved: PathBuf,
        external_dir: String,
        escape_kind: BoundaryEscapeKind,
    },
    Denied(DenyReason),
}

/// Guard enforcing workspace containment, protected paths, and clean-room rules.
#[derive(Debug, Clone)]
pub struct PathGuard {
    workspace_root: PathBuf,
    home_dir: Option<PathBuf>,
    read_only_roots: Vec<PathBuf>,
    denied_roots: Vec<PathBuf>,
    clean_room_targets: Vec<(PathBuf, CleanRoomPolicy)>,
}

impl PathGuard {
    /// Construct a [`PathGuard`] anchored at `workspace_root`, seeded with the host home directory.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            home_dir: home_dir(),
            read_only_roots: Vec::new(),
            denied_roots: Vec::new(),
            clean_room_targets: Vec::new(),
        }
    }

    /// Override the home directory used when expanding `~` and checking `~/.ssh`.
    #[must_use]
    pub fn with_home_dir(mut self, home: Option<PathBuf>) -> Self {
        self.home_dir = home;
        self
    }

    /// Register an additional read-only root inside or alongside the workspace.
    #[must_use]
    pub fn with_read_only_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.read_only_roots.push(path.into());
        self
    }

    /// Register a root denied for all access (`Read`, `Write`, and `Delete`).
    #[must_use]
    pub fn with_denied_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.denied_roots.push(path.into());
        self
    }

    /// Register a clean-room / deep-mode policy target directory.
    #[must_use]
    pub fn with_clean_room_target(
        mut self,
        target: impl Into<PathBuf>,
        policy: CleanRoomPolicy,
    ) -> Self {
        self.clean_room_targets.push((target.into(), policy));
        self
    }

    /// Return the configured workspace root path.
    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Evaluate `raw_path` for `access` against protected paths and workspace boundaries.
    #[must_use]
    pub fn check(&self, raw_path: &str, access: PathAccess) -> PathCheck {
        let expanded = expand_user_path_with_home(raw_path, self.home_dir.as_deref());
        let joined_raw = if is_absolute_or_prefixed(&expanded) {
            expanded.clone()
        } else {
            self.workspace_root.join(&expanded)
        };
        let lexical_target = lexical_normalize(&joined_raw);
        let lexical_root = lexical_normalize(&self.workspace_root);

        let resolved_real = real_path(&joined_raw);

        if let Some(reason) =
            self.check_lexical_protected(raw_path, access, &lexical_target, &lexical_root)
        {
            return PathCheck::Denied(reason);
        }

        if resolved_real.is_none() && has_broken_symlink(&joined_raw) {
            return PathCheck::Denied(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from(
                    "path contains unresolvable or dangling symlink inside workspace",
                ),
            });
        }

        if let Some(reason) = self.check_resolved_protected(
            raw_path,
            access,
            &joined_raw,
            &lexical_root,
            resolved_real.as_deref(),
        ) {
            return PathCheck::Denied(reason);
        }

        let lexically_inside = path_inside(&lexical_root, &lexical_target);
        let canonical_root = real_path(&self.workspace_root);

        if lexically_inside {
            if let Some(real) = resolved_real {
                let root_cmp = canonical_root.as_ref().unwrap_or(&lexical_root);
                if path_inside(root_cmp, &real) {
                    return PathCheck::InsideWorkspace { resolved: real };
                }
                return PathCheck::Denied(DenyReason::ProtectedPath {
                    path: raw_path.to_owned(),
                    reason: String::from("symlink resolves outside workspace boundary"),
                });
            }

            if canonical_root.is_some() {
                return PathCheck::Denied(DenyReason::ProtectedPath {
                    path: raw_path.to_owned(),
                    reason: String::from(
                        "path contains unresolvable or dangling symlink inside workspace",
                    ),
                });
            }

            return PathCheck::InsideWorkspace {
                resolved: lexical_target,
            };
        }

        let escape_kind = if is_absolute_or_prefixed(&expanded) {
            BoundaryEscapeKind::ExplicitExternal
        } else {
            BoundaryEscapeKind::ParentTraversal
        };
        let resolved = resolved_real.unwrap_or(lexical_target);
        let external_dir = derive_external_dir(&resolved);
        PathCheck::ExternalDirectory {
            resolved,
            external_dir,
            escape_kind,
        }
    }

    /// Strict workspace check denying any protected violation or external-directory escape.
    ///
    /// # Errors
    /// Returns [`DenyReason::ProtectedPath`] when `raw_path` escapes the workspace or hits a
    /// protected/clean-room rule.
    pub fn check_strict(
        &self,
        raw_path: &str,
        access: PathAccess,
    ) -> Result<PathBuf, Box<DenyReason>> {
        match self.check(raw_path, access) {
            PathCheck::InsideWorkspace { resolved } => Ok(resolved),
            PathCheck::Denied(reason) => Err(Box::new(reason)),
            PathCheck::ExternalDirectory {
                resolved,
                escape_kind,
                ..
            } => Err(Box::new(DenyReason::ProtectedPath {
                path: resolved.display().to_string(),
                reason: format!("path escapes workspace boundary ({escape_kind:?})"),
            })),
        }
    }

    /// Gate a file-oriented `action` on `raw_path` through workspace checks, optional
    /// `external_directory` permission prompts, and underlying action rules.
    #[must_use]
    pub fn assert_access(
        &self,
        layers: &EvaluationLayers<'_>,
        session_id: impl Into<String>,
        agent: Option<String>,
        action: &str,
        raw_path: &str,
    ) -> PermissionDecision {
        let session_str = session_id.into();
        if layers.agent_missing {
            return PermissionDecision::Denied(DenyReason::MissingAgent {
                agent: agent.unwrap_or_default(),
            });
        }

        let access = PathAccess::from_action(action);
        match self.check(raw_path, access) {
            PathCheck::Denied(reason) => PermissionDecision::Denied(reason),
            PathCheck::InsideWorkspace { resolved } => {
                let target = to_forward(&resolved);
                let mut inv = PermissionInvocation::new(session_str, action, vec![target]);
                if let Some(agent_name) = agent {
                    inv = inv.with_agent(agent_name);
                }
                assert_layered(layers, &inv)
            }
            PathCheck::ExternalDirectory {
                resolved,
                external_dir,
                escape_kind,
            } => {
                let target = to_forward(&resolved);
                let ext_glob = format!("{}/*", external_dir.trim_end_matches('/'));
                let mut metadata = Map::new();
                metadata.insert(String::from("external_dir"), Value::String(external_dir));
                if let Ok(kind_val) = serde_json::to_value(escape_kind) {
                    metadata.insert(String::from("escape_kind"), kind_val);
                }
                metadata.insert(String::from("target_path"), Value::String(target.clone()));

                let mut ext_inv = PermissionInvocation::new(
                    session_str.clone(),
                    "external_directory",
                    vec![ext_glob.clone()],
                )
                .with_save_patterns(vec![ext_glob])
                .with_metadata(metadata);
                if let Some(ref agent_name) = agent {
                    ext_inv = ext_inv.with_agent(agent_name.clone());
                }

                match assert_layered(layers, &ext_inv) {
                    PermissionDecision::Denied(reason) => PermissionDecision::Denied(reason),
                    PermissionDecision::Ask(req) => PermissionDecision::Ask(req),
                    PermissionDecision::Allowed => {
                        let mut inner_inv =
                            PermissionInvocation::new(session_str, action, vec![target]);
                        if let Some(agent_name) = agent {
                            inner_inv = inner_inv.with_agent(agent_name);
                        }
                        assert_layered(layers, &inner_inv)
                    }
                }
            }
        }
    }

    /// Evaluate a shell command with [`assert_shell_command`], enforce path/protected/root-wipe
    /// guards on all segments, and convert auto-allowed never-unasked commands into `Ask`.
    #[must_use]
    pub fn assert_shell_guarded(
        &self,
        layers: &EvaluationLayers<'_>,
        session_id: impl Into<String>,
        agent: Option<String>,
        command: &str,
        shell: &str,
        cwd: &Path,
    ) -> PermissionDecision {
        let session_str = session_id.into();
        let base_decision =
            assert_shell_command(layers, &session_str, agent.clone(), command, shell, cwd);
        if matches!(base_decision, PermissionDecision::Denied(_)) {
            return base_decision;
        }

        if let Some(reason) = self.inspect_shell_segments(command, cwd) {
            return PermissionDecision::Denied(reason);
        }

        if let ShellResourceExtraction::Parsed { commands, .. } =
            extract_shell_resources(command, shell, cwd)
        {
            for item in &commands {
                if let Some(reason) = self.inspect_shell_segments(&item.resource, cwd) {
                    return PermissionDecision::Denied(reason);
                }
            }
        }

        let inv = build_shell_invocation(&session_str, agent.clone(), command, shell, cwd);
        let never_hit = check_never_unasked(Some(&self.workspace_root), &inv);

        match (base_decision, never_hit) {
            (PermissionDecision::Ask(mut req), Some(hit)) => {
                attach_never_unasked_metadata(&mut req, &hit);
                PermissionDecision::Ask(req)
            }
            (PermissionDecision::Allowed, Some(hit)) => {
                let mut req = PermissionRequest {
                    id: Uuid::new_v4().to_string(),
                    session_id: session_str,
                    agent,
                    action: String::from("shell"),
                    resources: inv.resources,
                    save_patterns: inv.save_patterns,
                    metadata: inv.metadata,
                    matched_rules: Vec::new(),
                    message: Some(hit.reason.clone()),
                };
                attach_never_unasked_metadata(&mut req, &hit);
                PermissionDecision::Ask(req)
            }
            (other, _) => other,
        }
    }

    fn inspect_shell_segments(&self, command: &str, cwd: &Path) -> Option<DenyReason> {
        let mut current_dir = to_forward(&lexical_normalize(cwd));
        for segment in split_shell_segments(command) {
            let args = skip_env_assignments(&segment);
            let Some((head, rest)) = args.split_first() else {
                continue;
            };
            let cmd = command_basename(head);

            if is_cd_command(&cmd) {
                current_dir = advance_working_dir(Some(&current_dir), first_non_flag(rest));
                if let PathCheck::Denied(reason) = self.check(&current_dir, PathAccess::Read) {
                    return Some(reason);
                }
                continue;
            }

            if is_delete_command(&cmd) {
                for operand in delete_operands(rest) {
                    if let Some(reason) = self.check_delete_operand(operand, &current_dir) {
                        return Some(reason);
                    }
                }
            } else if cmd == "find" && rest.iter().any(|tok| tok == "-delete") {
                let target = first_non_flag(rest).unwrap_or(".");
                if let Some(reason) = self.check_delete_operand(target, &current_dir) {
                    return Some(reason);
                }
            }

            if let Some(reason) = self.check_segment_tokens(head, rest, &cmd, &current_dir) {
                return Some(reason);
            }
        }
        None
    }

    fn check_delete_operand(&self, operand: &str, current_dir: &str) -> Option<DenyReason> {
        if is_filesystem_root(operand) {
            return Some(DenyReason::ProtectedPath {
                path: operand.to_owned(),
                reason: String::from("destructive deletion of filesystem root is denied"),
            });
        }
        let resolved = resolve_against_dir(operand, current_dir, self.home_dir.as_deref());
        match self.check(&resolved, PathAccess::Delete) {
            PathCheck::Denied(reason) => Some(reason),
            _ => None,
        }
    }

    fn check_segment_tokens(
        &self,
        head: &str,
        rest: &[String],
        cmd: &str,
        current_dir: &str,
    ) -> Option<DenyReason> {
        if matches_path_syntax(head) {
            let resolved_head = resolve_against_dir(head, current_dir, self.home_dir.as_deref());
            if let PathCheck::Denied(reason) = self.check(&resolved_head, PathAccess::Read) {
                return Some(reason);
            }
        }

        let mut next_is_redirect_write = false;
        let writes_last_or_dest = matches!(cmd, "cp" | "mv" | "tee" | "touch" | "chmod" | "mkdir");

        for token in rest {
            if token == ">" || token == ">>" {
                next_is_redirect_write = true;
                continue;
            }
            let (raw_arg, is_redir) = if next_is_redirect_write {
                next_is_redirect_write = false;
                (token.as_str(), true)
            } else if let Some(after) = token.strip_prefix(">>").or_else(|| token.strip_prefix('>'))
            {
                (after, !after.is_empty())
            } else {
                (strip_flag_value(token), false)
            };

            if raw_arg.is_empty() || (token.starts_with('-') && !token.contains('=')) {
                continue;
            }

            let access = if is_redir || writes_last_or_dest {
                PathAccess::Write
            } else {
                PathAccess::Read
            };
            let resolved = resolve_against_dir(raw_arg, current_dir, self.home_dir.as_deref());
            if let PathCheck::Denied(reason) = self.check(&resolved, access) {
                return Some(reason);
            }
        }
        None
    }

    fn check_lexical_protected(
        &self,
        raw_path: &str,
        access: PathAccess,
        lexical_target: &Path,
        lexical_root: &Path,
    ) -> Option<DenyReason> {
        if access == PathAccess::Delete
            && (is_filesystem_root(raw_path) || is_filesystem_root(&to_forward(lexical_target)))
        {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("destructive deletion of filesystem root is denied"),
            });
        }

        if has_git_hooks_segment(lexical_target)
            || path_inside(&lexical_root.join(".git").join("hooks"), lexical_target)
        {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("`.git/hooks` is strictly protected against automated access"),
            });
        }

        let in_home_ssh = self
            .home_dir
            .as_ref()
            .is_some_and(|home| path_inside(&home.join(".ssh"), lexical_target));
        if has_ssh_segment(lexical_target) || in_home_ssh {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("`~/.ssh` is strictly protected against automated access"),
            });
        }

        let reference_dir = lexical_root.join("reference");
        if access.is_mutating() && path_inside(&reference_dir, lexical_target) {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("`reference/` is strictly read-only"),
            });
        }

        for denied in &self.denied_roots {
            if path_inside(denied, lexical_target) {
                return Some(DenyReason::ProtectedPath {
                    path: raw_path.to_owned(),
                    reason: format!("path lies under denied root `{}`", to_forward(denied)),
                });
            }
        }

        if access.is_mutating() {
            for ro_root in &self.read_only_roots {
                if path_inside(ro_root, lexical_target) {
                    return Some(DenyReason::ProtectedPath {
                        path: raw_path.to_owned(),
                        reason: format!("path lies under read-only root `{}`", to_forward(ro_root)),
                    });
                }
            }
        }

        for (target, policy) in &self.clean_room_targets {
            let blocked = match policy {
                CleanRoomPolicy::CleanRoom => true,
                CleanRoomPolicy::Deep => access.is_mutating(),
            };
            if blocked && path_inside(target, lexical_target) {
                let label = match policy {
                    CleanRoomPolicy::CleanRoom => "clean-room target forbids inspection or edits",
                    CleanRoomPolicy::Deep => "deep-mode target is read-only",
                };
                return Some(DenyReason::ProtectedPath {
                    path: raw_path.to_owned(),
                    reason: format!("{label} (`{}`)", to_forward(target)),
                });
            }
        }

        None
    }

    fn check_resolved_protected(
        &self,
        raw_path: &str,
        access: PathAccess,
        joined_raw: &Path,
        lexical_root: &Path,
        resolved_real: Option<&Path>,
    ) -> Option<DenyReason> {
        let real = resolved_real?;

        if has_git_hooks_segment(real)
            || may_reach(&lexical_root.join(".git").join("hooks"), joined_raw)
        {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("`.git/hooks` is strictly protected against automated access"),
            });
        }

        let in_home_ssh = self
            .home_dir
            .as_ref()
            .is_some_and(|home| may_reach(&home.join(".ssh"), joined_raw));
        if has_ssh_segment(real) || in_home_ssh {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("`~/.ssh` is strictly protected against automated access"),
            });
        }

        let reference_dir = lexical_root.join("reference");
        if access.is_mutating() && may_reach(&reference_dir, joined_raw) {
            return Some(DenyReason::ProtectedPath {
                path: raw_path.to_owned(),
                reason: String::from("`reference/` is strictly read-only"),
            });
        }

        for denied in &self.denied_roots {
            if may_reach(denied, joined_raw) {
                return Some(DenyReason::ProtectedPath {
                    path: raw_path.to_owned(),
                    reason: format!("path lies under denied root `{}`", to_forward(denied)),
                });
            }
        }

        if access.is_mutating() {
            for ro_root in &self.read_only_roots {
                if may_reach(ro_root, joined_raw) {
                    return Some(DenyReason::ProtectedPath {
                        path: raw_path.to_owned(),
                        reason: format!("path lies under read-only root `{}`", to_forward(ro_root)),
                    });
                }
            }
        }

        for (target, policy) in &self.clean_room_targets {
            let blocked = match policy {
                CleanRoomPolicy::CleanRoom => true,
                CleanRoomPolicy::Deep => access.is_mutating(),
            };
            if blocked && may_reach(target, joined_raw) {
                let label = match policy {
                    CleanRoomPolicy::CleanRoom => "clean-room target forbids inspection or edits",
                    CleanRoomPolicy::Deep => "deep-mode target is read-only",
                };
                return Some(DenyReason::ProtectedPath {
                    path: raw_path.to_owned(),
                    reason: format!("{label} (`{}`)", to_forward(target)),
                });
            }
        }

        None
    }
}

/// Expand leading `@`, Unicode spaces, `~`/`$HOME`/`%USERPROFILE%`, and MSYS `/c/...` drives
/// using the host home directory.
#[must_use]
pub fn expand_user_path(raw: &str) -> PathBuf {
    expand_user_path_with_home(raw, home_dir().as_deref())
}

/// Expand leading `@`, Unicode spaces, `~`/`$HOME`/`%USERPROFILE%`, and MSYS `/c/...` drives
/// using an explicit optional `home` directory.
#[must_use]
pub fn expand_user_path_with_home(raw: &str, home: Option<&Path>) -> PathBuf {
    let stripped = raw.strip_prefix('@').unwrap_or(raw);
    let spaced: String = stripped
        .chars()
        .map(|ch| if is_unicode_space(ch) { ' ' } else { ch })
        .collect();

    let expanded = if let Some(home_path) = home {
        let home_str = normalize_git_bash_drive(&home_path.to_string_lossy().replace('\\', "/"));
        let home_trimmed = home_str.trim_end_matches('/');
        if spaced == "~" || spaced == "$HOME" || spaced == "${HOME}" || spaced == "%USERPROFILE%" {
            home_trimmed.to_owned()
        } else if let Some(rest) = spaced
            .strip_prefix("~/")
            .or_else(|| spaced.strip_prefix("~\\"))
            .or_else(|| spaced.strip_prefix("$HOME/"))
            .or_else(|| spaced.strip_prefix("$HOME\\"))
            .or_else(|| spaced.strip_prefix("${HOME}/"))
            .or_else(|| spaced.strip_prefix("${HOME}\\"))
            .or_else(|| spaced.strip_prefix("%USERPROFILE%/"))
            .or_else(|| spaced.strip_prefix("%USERPROFILE%\\"))
        {
            if rest.is_empty() {
                home_trimmed.to_owned()
            } else {
                format!("{home_trimmed}/{rest}")
            }
        } else {
            spaced
        }
    } else {
        spaced
    };

    let forward = normalize_git_bash_drive(&expanded.replace('\\', "/"));
    PathBuf::from(forward)
}

/// Lexically normalize `.` and `..` components without filesystem access, stripping any Windows
/// verbatim `\\?\` prefix.
#[must_use]
pub fn lexical_normalize(path: &Path) -> PathBuf {
    let cleaned_input = strip_verbatim_prefix(path);
    let mut has_root = false;
    let mut prefix: Option<std::ffi::OsString> = None;
    let mut segments: Vec<std::ffi::OsString> = Vec::new();

    for comp in cleaned_input.components() {
        match comp {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str().to_os_string());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if segments
                    .last()
                    .is_some_and(|seg| seg != std::ffi::OsStr::new(".."))
                {
                    segments.pop();
                } else if !has_root && prefix.is_none() {
                    segments.push(std::ffi::OsString::from(".."));
                }
            }
            Component::Normal(seg) => segments.push(seg.to_os_string()),
        }
    }

    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(std::path::MAIN_SEPARATOR_STR);
    }
    for seg in segments {
        out.push(seg);
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Resolve the deepest existing ancestor via [`fs::canonicalize`] and re-append non-existent
/// trailing segments. Returns `None` on broken/dangling symlinks or unresolvable roots.
#[must_use]
pub fn real_path(path: &Path) -> Option<PathBuf> {
    let mut existing = path;
    let mut missing = Vec::new();
    while existing.symlink_metadata().is_err() {
        missing.push(existing.file_name()?);
        existing = existing.parent()?;
    }
    let canon = fs::canonicalize(existing).ok()?;
    let mut combined = strip_verbatim_prefix(&canon);
    for seg in missing.iter().rev() {
        combined.push(seg);
    }
    Some(lexical_normalize(&combined))
}

/// Return `true` when `candidate` equals `dir` or is lexically beneath `dir` at component
/// boundaries (case-insensitive on Windows or when either path carries a drive prefix).
#[must_use]
pub fn path_inside(dir: &Path, candidate: &Path) -> bool {
    let dir_str = to_forward(&lexical_normalize(dir));
    let cand_str = to_forward(&lexical_normalize(candidate));
    let case_insensitive =
        cfg!(windows) || has_windows_drive(&dir_str) || has_windows_drive(&cand_str);
    let (lhs, rhs) = if case_insensitive {
        (cand_str.to_ascii_lowercase(), dir_str.to_ascii_lowercase())
    } else {
        (cand_str, dir_str)
    };
    let rhs_trimmed = rhs.trim_end_matches('/');
    if rhs_trimmed.is_empty() {
        return lhs.starts_with('/');
    }
    if rhs_trimmed == "." {
        return !is_absolute_or_prefixed(Path::new(&lhs)) && lhs != ".." && !lhs.starts_with("../");
    }
    lhs == rhs_trimmed || lhs.starts_with(&format!("{rhs_trimmed}/"))
}

/// Return `true` when both `dir` and `candidate` resolve via [`real_path`] and `candidate` lies
/// inside `dir`.
#[must_use]
pub fn really_inside(dir: &Path, candidate: &Path) -> bool {
    matches!((real_path(dir), real_path(candidate)), (Some(d), Some(c)) if path_inside(&d, &c))
}

/// Return `true` when `candidate` may reach `dir` either lexically, after symlink resolution, or
/// by traversing an unresolvable/broken symlink inside `candidate`.
#[must_use]
pub fn may_reach(dir: &Path, candidate: &Path) -> bool {
    if path_inside(dir, candidate) {
        return true;
    }
    match real_path(candidate) {
        Some(real) => {
            path_inside(dir, &real) || real_path(dir).is_some_and(|d| path_inside(&d, &real))
        }
        None => has_broken_symlink(candidate),
    }
}

/// Return `true` when `raw_or_normalized` refers to a filesystem root or drive root wildcard.
#[must_use]
pub fn is_filesystem_root(raw_or_normalized: &str) -> bool {
    let trimmed = raw_or_normalized.trim().replace('\\', "/");
    let stripped = trimmed
        .strip_suffix("/*")
        .or_else(|| trimmed.strip_suffix("/."))
        .unwrap_or(&trimmed);
    let norm = normalize_git_bash_drive(stripped);
    if matches!(norm.as_str(), "/" | "//" | "") && !trimmed.is_empty() {
        return true;
    }
    let bytes = norm.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        || bytes.len() == 3 && bytes[0].is_ascii_alphabetic() && &bytes[1..] == b":/"
}

fn is_unicode_space(ch: char) -> bool {
    matches!(ch, '\u{00A0}' | '\u{202F}' | '\u{205F}' | '\u{3000}')
        || ('\u{2000}'..='\u{200A}').contains(&ch)
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        return PathBuf::from(rest);
    }
    if let Some(rest) = s.strip_prefix("//?/UNC/") {
        return PathBuf::from(format!("//{rest}"));
    }
    if let Some(rest) = s.strip_prefix("//?/") {
        return PathBuf::from(rest);
    }
    path.to_path_buf()
}

fn to_forward(path: &Path) -> String {
    let raw = strip_verbatim_prefix(path)
        .to_string_lossy()
        .replace('\\', "/");
    let bytes = raw.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = char::from(bytes[0].to_ascii_lowercase());
        format!("{drive}{}", &raw[1..])
    } else {
        raw
    }
}

fn is_absolute_or_prefixed(path: &Path) -> bool {
    path.is_absolute()
        || path
            .components()
            .next()
            .is_some_and(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
}

fn has_broken_symlink(path: &Path) -> bool {
    let mut cursor = path;
    while cursor.symlink_metadata().is_err() {
        let Some(parent) = cursor.parent() else {
            return false;
        };
        if parent.as_os_str().is_empty() {
            return false;
        }
        cursor = parent;
    }
    fs::canonicalize(cursor).is_err()
}

fn derive_external_dir(resolved: &Path) -> String {
    if resolved.is_dir() {
        return to_forward(resolved);
    }
    resolved
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| to_forward(resolved), to_forward)
}

fn has_git_hooks_segment(path: &Path) -> bool {
    let normals: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    normals
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case(".git") && w[1].eq_ignore_ascii_case("hooks"))
}

fn has_ssh_segment(path: &Path) -> bool {
    path.components().any(|c| match c {
        Component::Normal(s) => s.to_string_lossy().eq_ignore_ascii_case(".ssh"),
        _ => false,
    })
}

fn matches_path_syntax(token: &str) -> bool {
    token.contains(['/', '\\']) || token.starts_with('~') || token.starts_with('.')
}

fn resolve_against_dir(raw: &str, current_dir: &str, home: Option<&Path>) -> String {
    let expanded = expand_user_path_with_home(raw, home);
    if is_absolute_or_prefixed(&expanded) {
        return to_forward(&lexical_normalize(&expanded));
    }
    let joined = Path::new(current_dir).join(&expanded);
    to_forward(&lexical_normalize(&joined))
}

fn build_shell_invocation(
    session_id: &str,
    agent: Option<String>,
    command: &str,
    shell: &str,
    cwd: &Path,
) -> PermissionInvocation {
    let mut resources = Vec::new();
    let mut seen_res = HashSet::new();
    let mut save_patterns = Vec::new();
    let mut seen_save = HashSet::new();
    let mut metadata = Map::new();
    metadata.insert(
        String::from("raw_command"),
        Value::String(command.to_owned()),
    );

    if let ShellResourceExtraction::Parsed {
        commands,
        directories,
    } = extract_shell_resources(command, shell, cwd)
    {
        for item in &commands {
            if seen_res.insert(item.resource.clone()) {
                resources.push(item.resource.clone());
            }
            if let Some(ref stripped) = item.command_without_env {
                if seen_res.insert(stripped.clone()) {
                    resources.push(stripped.clone());
                }
            }
            if seen_save.insert(item.save.clone()) {
                save_patterns.push(item.save.clone());
            }
        }
        if !directories.is_empty() {
            metadata.insert(
                String::from("directories"),
                Value::Array(directories.into_iter().map(Value::String).collect()),
            );
        }
    }

    if resources.is_empty() {
        resources.push(command.to_owned());
    }

    let mut inv = PermissionInvocation::new(session_id, "shell", resources)
        .with_save_patterns(save_patterns)
        .with_metadata(metadata);
    if let Some(agent_name) = agent {
        inv = inv.with_agent(agent_name);
    }
    inv
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::rules::{PermissionRule, Ruleset};

    fn try_symlink_dir(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("unix symlink_dir");
            true
        }
        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_dir(target, link) {
                Ok(()) => true,
                Err(err)
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(1314) =>
                {
                    false
                }
                Err(err) => panic!("unexpected windows symlink_dir error: {err}"),
            }
        }
    }

    fn try_symlink_file(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).expect("unix symlink_file");
            true
        }
        #[cfg(windows)]
        {
            match std::os::windows::fs::symlink_file(target, link) {
                Ok(()) => true,
                Err(err)
                    if err.kind() == std::io::ErrorKind::PermissionDenied
                        || err.raw_os_error() == Some(1314) =>
                {
                    false
                }
                Err(err) => panic!("unexpected windows symlink_file error: {err}"),
            }
        }
    }

    #[test]
    fn enforces_workspace_boundary_and_parent_traversal() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("repo");
        let sibling = dir.path().join("repo2");
        let ext = dir.path().join("external");
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::create_dir_all(&ext).unwrap();

        let guard = PathGuard::new(&proj).with_home_dir(Some(dir.path().join("home")));

        assert!(matches!(
            guard.check("src/lib.rs", PathAccess::Read),
            PathCheck::InsideWorkspace { .. }
        ));
        assert!(guard.check_strict("src/new.rs", PathAccess::Write).is_ok());

        // Traversal via .. fails strict check and reports ParentTraversal.
        assert!(matches!(
            guard.check("../external/notes.md", PathAccess::Read),
            PathCheck::ExternalDirectory {
                escape_kind: BoundaryEscapeKind::ParentTraversal,
                ..
            }
        ));
        assert!(guard
            .check_strict("../external/notes.md", PathAccess::Read)
            .is_err());

        // Sibling directory sharing name prefix `/repo2` must NOT count as inside `/repo`.
        assert!(matches!(
            guard.check(
                &sibling.join("secret.txt").to_string_lossy(),
                PathAccess::Read
            ),
            PathCheck::ExternalDirectory {
                escape_kind: BoundaryEscapeKind::ExplicitExternal,
                ..
            }
        ));

        // Explicit external POSIX/Windows path classification.
        assert!(matches!(
            guard.check(&ext.join("file.txt").to_string_lossy(), PathAccess::Read),
            PathCheck::ExternalDirectory {
                escape_kind: BoundaryEscapeKind::ExplicitExternal,
                ..
            }
        ));

        // Relative normalization must never pop leading `..` segments or accept escaping traversals.
        assert_eq!(
            to_forward(&lexical_normalize(Path::new("../../a"))),
            "../../a"
        );
        assert!(!path_inside(Path::new("a"), Path::new("../../a/b")));
        assert!(path_inside(Path::new("."), Path::new("src/lib.rs")));
        assert!(path_inside(Path::new("."), Path::new(".")));
        assert!(!path_inside(Path::new("."), Path::new("../outside")));

        let dot_guard = PathGuard::new(".");
        assert!(matches!(
            dot_guard.check("src/lib.rs", PathAccess::Read),
            PathCheck::InsideWorkspace { .. }
        ));

        let rel_guard = PathGuard::new("sub/repo");
        assert!(matches!(
            rel_guard.check("../../../../sub/repo/secret", PathAccess::Read),
            PathCheck::ExternalDirectory {
                escape_kind: BoundaryEscapeKind::ParentTraversal,
                ..
            }
        ));
    }

    #[test]
    fn blocks_symlink_and_dangling_symlink_escapes() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("repo");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "topsecret").unwrap();

        let dir_link = proj.join("escape_dir");
        if !try_symlink_dir(&outside, &dir_link) {
            // Unprivileged Windows without Developer Mode: privilege error skips OS symlink test.
            return;
        }

        let guard = PathGuard::new(&proj);
        assert!(matches!(
            guard.check("escape_dir/secret.txt", PathAccess::Read),
            PathCheck::Denied(DenyReason::ProtectedPath { .. })
        ));
        assert!(!really_inside(&proj, &dir_link.join("secret.txt")));

        let dangling = proj.join("dangling_link");
        if try_symlink_file(&outside.join("nonexistent.txt"), &dangling) {
            assert!(matches!(
                guard.check("dangling_link", PathAccess::Read),
                PathCheck::Denied(DenyReason::ProtectedPath { ref reason, .. })
                    if reason.contains("dangling symlink")
            ));
        }
    }

    #[test]
    fn enforces_protected_paths_git_hooks_ssh_and_readonly_reference() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let proj = dir.path().join("repo");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(proj.join(".git").join("hooks")).unwrap();
        fs::create_dir_all(proj.join("reference").join("opencode")).unwrap();
        fs::write(
            proj.join("reference").join("opencode").join("a.ts"),
            "export {};",
        )
        .unwrap();

        let guard = PathGuard::new(&proj).with_home_dir(Some(home.clone()));
        let allow_all = Ruleset::from_rules(vec![PermissionRule::allow("*", "*")]);
        let layers = EvaluationLayers {
            base: Some(&allow_all),
            ..EvaluationLayers::default()
        };

        // `.git/hooks` denied for Read/Write/Delete even under allow("*", "*").
        for (action, path) in [
            ("read", ".git/hooks/pre-commit"),
            ("write", ".git/hooks/pre-commit"),
            ("delete", ".git/hooks/pre-commit"),
            ("read", "~/.ssh/id_rsa"),
            ("write", "~/.ssh/authorized_keys"),
            ("read", &home.join(".ssh/config").to_string_lossy()),
        ] {
            assert!(
                matches!(
                    guard.assert_access(&layers, "s1", None, action, path),
                    PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
                ),
                "expected ProtectedPath denial for {action} {path}"
            );
        }

        // `reference/**` is readable but never writable or deletable.
        assert_eq!(
            guard.assert_access(&layers, "s1", None, "read", "reference/opencode/a.ts"),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            guard.assert_access(&layers, "s1", None, "write", "reference/opencode/a.ts"),
            PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
        ));
        assert!(matches!(
            guard.assert_access(&layers, "s1", None, "delete", "reference/opencode/a.ts"),
            PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
        ));
    }

    #[test]
    fn enforces_clean_room_vs_deep_target_policy() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("repo");
        let clean_target = dir.path().join("targets").join("clean");
        let deep_target = dir.path().join("targets").join("deep");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&clean_target).unwrap();
        fs::create_dir_all(&deep_target).unwrap();

        let guard = PathGuard::new(&proj)
            .with_clean_room_target(&clean_target, CleanRoomPolicy::CleanRoom)
            .with_clean_room_target(&deep_target, CleanRoomPolicy::Deep);

        assert!(matches!(
            guard.check(
                &clean_target.join("bin").to_string_lossy(),
                PathAccess::Read
            ),
            PathCheck::Denied(DenyReason::ProtectedPath { .. })
        ));
        assert!(matches!(
            guard.check(
                &clean_target.join("bin").to_string_lossy(),
                PathAccess::Write
            ),
            PathCheck::Denied(DenyReason::ProtectedPath { .. })
        ));

        assert!(matches!(
            guard.check(
                &deep_target.join("src.rs").to_string_lossy(),
                PathAccess::Read
            ),
            PathCheck::ExternalDirectory { .. }
        ));
        assert!(matches!(
            guard.check(
                &deep_target.join("src.rs").to_string_lossy(),
                PathAccess::Write
            ),
            PathCheck::Denied(DenyReason::ProtectedPath { .. })
        ));
    }

    #[test]
    fn external_directory_prompts_and_respects_underlying_action_rules() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("repo");
        let ext = dir.path().join("ext");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&ext).unwrap();
        fs::write(ext.join("notes.md"), "hello").unwrap();
        fs::write(ext.join(".env"), "SECRET=1").unwrap();

        let guard = PathGuard::new(&proj);

        // `build`-style base (allow `*` `*` except `.env`? Actually empty base asks on external_directory).
        let build_rules = Ruleset::from_rules(vec![PermissionRule::allow("read", "*")]);
        let build_layers = EvaluationLayers {
            base: Some(&build_rules),
            ..EvaluationLayers::default()
        };
        let build_ask = guard.assert_access(&build_layers, "s1", None, "read", "../ext/notes.md");
        assert!(matches!(
            build_ask,
            PermissionDecision::Ask(ref req) if req.action == "external_directory"
        ));

        // `explore`-style ruleset allows `external_directory`, allows `read`, asks `*.env`, denies `write`.
        let explore_rules = Ruleset::from_rules(vec![
            PermissionRule::allow("external_directory", "*"),
            PermissionRule::allow("read", "*"),
            PermissionRule::ask("read", "*.env"),
            PermissionRule::deny("write", "*"),
        ]);
        let explore_layers = EvaluationLayers {
            base: Some(&explore_rules),
            ..EvaluationLayers::default()
        };
        assert_eq!(
            guard.assert_access(&explore_layers, "s1", None, "read", "../ext/notes.md"),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            guard.assert_access(&explore_layers, "s1", None, "read", "../ext/.env"),
            PermissionDecision::Ask(ref req) if req.action == "read"
        ));
        assert!(matches!(
            guard.assert_access(&explore_layers, "s1", None, "write", "../ext/notes.md"),
            PermissionDecision::Denied(DenyReason::RuleDenied { .. })
        ));
    }

    #[test]
    fn assert_shell_guarded_denies_root_wipe_and_asks_publishing_without_weakening_agent_deny() {
        let dir = tempdir().unwrap();
        let home = dir.path().join("home");
        let proj = dir.path().join("repo");
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::create_dir_all(proj.join("reference")).unwrap();

        let guard = PathGuard::new(&proj).with_home_dir(Some(home));
        let allow_all = Ruleset::from_rules(vec![PermissionRule::allow("*", "*")]);
        let permissive_layers = EvaluationLayers {
            base: Some(&allow_all),
            ..EvaluationLayers::default()
        };

        assert_eq!(
            guard.assert_shell_guarded(&permissive_layers, "s1", None, "ls", "/bin/bash", &proj),
            PermissionDecision::Allowed
        );
        assert!(matches!(
            guard.assert_shell_guarded(
                &permissive_layers,
                "s1",
                None,
                "git push",
                "/bin/bash",
                &proj
            ),
            PermissionDecision::Ask(ref req)
                if req.metadata.get("never_unasked_category")
                    == Some(&Value::String(String::from("publishing")))
        ));
        assert!(matches!(
            guard.assert_shell_guarded(
                &permissive_layers,
                "s1",
                None,
                "rm -rf /",
                "/bin/bash",
                &proj
            ),
            PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
        ));
        assert!(matches!(
            guard.assert_shell_guarded(
                &permissive_layers,
                "s1",
                None,
                "cat ~/.ssh/id_rsa",
                "/bin/bash",
                &proj
            ),
            PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
        ));
        assert!(matches!(
            guard.assert_shell_guarded(
                &permissive_layers,
                "s1",
                None,
                "rm -rf reference/foo",
                "/bin/bash",
                &proj
            ),
            PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
        ));

        // Agent `shell * = deny` stays Denied across all shell commands.
        let orch_overlay = Ruleset::from_rules(vec![PermissionRule::deny("shell", "*")]);
        let orch_layers = EvaluationLayers {
            base: Some(&allow_all),
            agent_overlay: Some(&orch_overlay),
            ..EvaluationLayers::default()
        };
        for cmd in ["ls", "git push", "rm -rf /"] {
            assert!(
                matches!(
                    guard.assert_shell_guarded(
                        &orch_layers,
                        "s1",
                        Some(String::from("orchestrator")),
                        cmd,
                        "/bin/bash",
                        &proj,
                    ),
                    PermissionDecision::Denied(DenyReason::RuleDenied { .. })
                ),
                "expected orchestrator RuleDenied for `{cmd}`"
            );
        }
    }
}
