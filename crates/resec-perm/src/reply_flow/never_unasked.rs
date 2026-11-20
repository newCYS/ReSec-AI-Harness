//! Safety classification for operations auto-mode must never silently approve.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use resec_types::platform::home_dir;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rules::{normalize_action, PermissionInvocation};

/// Categories of operations that auto-mode must never silently approve without asking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeverUnaskedCategory {
    DeleteOutsideProject,
    SystemChange,
    Publishing,
    ProtectedPath,
}

/// Explanation emitted when an invocation matches a never-unasked guard rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeverUnaskedHit {
    pub category: NeverUnaskedCategory,
    pub reason: String,
    pub matched_resource: String,
}

/// Evaluate whether `invocation` falls into a category that auto-mode must never silently allow.
#[must_use]
pub fn check_never_unasked(
    workspace_root: Option<&Path>,
    invocation: &PermissionInvocation,
) -> Option<NeverUnaskedHit> {
    let norm_action = normalize_action(&invocation.action);
    let mut candidates = invocation.resources.clone();
    collect_metadata_strings(&invocation.metadata, &mut candidates);

    if let Some(hit) = check_protected_paths(norm_action, &candidates, workspace_root) {
        return Some(hit);
    }

    if let Some(hit) = check_delete_outside_project(norm_action, &candidates, workspace_root) {
        return Some(hit);
    }

    if let Some(hit) = check_system_changes(norm_action, &candidates) {
        return Some(hit);
    }

    check_publishing(norm_action, &candidates)
}

fn collect_metadata_strings(metadata: &serde_json::Map<String, Value>, out: &mut Vec<String>) {
    let mut seen: HashSet<String> = out.iter().cloned().collect();
    for key in ["filepath", "path", "target", "raw_command"] {
        if let Some(Value::String(val)) = metadata.get(key) {
            if seen.insert(val.clone()) {
                out.push(val.clone());
            }
        }
    }
    if let Some(Value::Array(dirs)) = metadata.get("directories") {
        for item in dirs {
            if let Value::String(dir) = item {
                if seen.insert(dir.clone()) {
                    out.push(dir.clone());
                }
            }
        }
    }
}

fn check_protected_paths(
    norm_action: &str,
    candidates: &[String],
    workspace_root: Option<&Path>,
) -> Option<NeverUnaskedHit> {
    let is_shell = norm_action == "shell";
    for candidate in candidates {
        if is_shell {
            for segment in split_shell_segments(candidate) {
                for token in &segment {
                    let arg = strip_flag_value(token);
                    if let Some(label) = match_protected_path(arg, workspace_root) {
                        return Some(NeverUnaskedHit {
                            category: NeverUnaskedCategory::ProtectedPath,
                            reason: format!(
                                "Protected path `{label}` always requires explicit approval"
                            ),
                            matched_resource: token.clone(),
                        });
                    }
                }
            }
        } else if let Some(label) = match_protected_path(candidate, workspace_root) {
            return Some(NeverUnaskedHit {
                category: NeverUnaskedCategory::ProtectedPath,
                reason: format!("Protected path `{label}` always requires explicit approval"),
                matched_resource: candidate.clone(),
            });
        }
    }
    None
}

fn match_protected_path(raw: &str, workspace_root: Option<&Path>) -> Option<&'static str> {
    let expanded = expand_path_home_and_drive(raw);
    let segments: Vec<&str> = expanded
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect();

    if segments
        .windows(2)
        .any(|win| win[0].eq_ignore_ascii_case(".git") && win[1].eq_ignore_ascii_case("hooks"))
    {
        return Some(".git/hooks");
    }

    if segments.iter().any(|seg| seg.eq_ignore_ascii_case(".ssh")) {
        return Some(".ssh");
    }

    if let Some(root) = workspace_root {
        let root_norm = normalize_path_to_forward(root);
        let root_cmp = root_norm.trim_end_matches('/');
        if let Some(rel) = strip_workspace_prefix(&expanded, root_cmp) {
            if rel
                .split('/')
                .find(|seg| !seg.is_empty() && *seg != ".")
                .is_some_and(|first| first == "reference")
            {
                return Some("reference/");
            }
        } else if !is_absolute_or_drive(&expanded) && segments.first().copied() == Some("reference")
        {
            return Some("reference/");
        }
    } else if segments.first().copied() == Some("reference") {
        return Some("reference/");
    }

    None
}

fn check_delete_outside_project(
    norm_action: &str,
    candidates: &[String],
    workspace_root: Option<&Path>,
) -> Option<NeverUnaskedHit> {
    if matches!(norm_action, "delete" | "remove" | "unlink" | "rmdir") {
        for candidate in candidates {
            if !is_path_inside_workspace(candidate, None, workspace_root) {
                return Some(NeverUnaskedHit {
                    category: NeverUnaskedCategory::DeleteOutsideProject,
                    reason: format!(
                        "Deletion target `{candidate}` is outside the project workspace"
                    ),
                    matched_resource: candidate.clone(),
                });
            }
        }
        return None;
    }

    if norm_action != "shell" {
        return None;
    }

    for candidate in candidates {
        let mut current_dir = workspace_root
            .map(|root| lexical_clean_forward(&normalize_path_to_forward(root)))
            .or_else(|| Some(String::from(".")));

        for segment in split_shell_segments(candidate) {
            let args = skip_env_assignments(&segment);
            let Some((head, rest)) = args.split_first() else {
                continue;
            };
            let cmd = command_basename(head);

            if is_cd_command(&cmd) {
                current_dir = Some(advance_working_dir(
                    current_dir.as_deref(),
                    first_non_flag(rest),
                ));
                continue;
            }

            if is_delete_command(&cmd) {
                for operand in delete_operands(rest) {
                    if !is_path_inside_workspace(operand, current_dir.as_deref(), workspace_root) {
                        return Some(NeverUnaskedHit {
                            category: NeverUnaskedCategory::DeleteOutsideProject,
                            reason: format!(
                                "Shell delete target `{operand}` is outside the project workspace"
                            ),
                            matched_resource: operand.to_owned(),
                        });
                    }
                }
            } else if cmd == "find" && rest.iter().any(|tok| tok == "-delete") {
                let target = first_non_flag(rest).unwrap_or(".");
                if !is_path_inside_workspace(target, current_dir.as_deref(), workspace_root) {
                    return Some(NeverUnaskedHit {
                        category: NeverUnaskedCategory::DeleteOutsideProject,
                        reason: format!(
                            "`find -delete` target `{target}` is outside the project workspace"
                        ),
                        matched_resource: target.to_owned(),
                    });
                }
            }
        }
    }

    None
}

fn check_system_changes(norm_action: &str, candidates: &[String]) -> Option<NeverUnaskedHit> {
    let is_shell = norm_action == "shell";
    for candidate in candidates {
        if is_shell {
            for segment in split_shell_segments(candidate) {
                let args = skip_env_assignments(&segment);
                let Some((head, rest)) = args.split_first() else {
                    continue;
                };
                let cmd = command_basename(head);
                if is_system_command(&cmd, rest) {
                    return Some(NeverUnaskedHit {
                        category: NeverUnaskedCategory::SystemChange,
                        reason: format!("System command `{cmd}` always requires confirmation"),
                        matched_resource: candidate.clone(),
                    });
                }
                for token in rest {
                    let arg = strip_flag_value(token);
                    if !token.starts_with('-') || token.contains('=') {
                        if let Some(sys_dir) = match_system_dir(arg) {
                            return Some(NeverUnaskedHit {
                                category: NeverUnaskedCategory::SystemChange,
                                reason: format!("Operation targets system directory `{sys_dir}`"),
                                matched_resource: token.clone(),
                            });
                        }
                    }
                }
            }
        } else if let Some(sys_dir) = match_system_dir(candidate) {
            return Some(NeverUnaskedHit {
                category: NeverUnaskedCategory::SystemChange,
                reason: format!("Operation targets system directory `{sys_dir}`"),
                matched_resource: candidate.clone(),
            });
        }
    }
    None
}

fn check_publishing(norm_action: &str, candidates: &[String]) -> Option<NeverUnaskedHit> {
    if matches!(norm_action, "publish" | "deploy" | "release") {
        let resource = candidates
            .first()
            .cloned()
            .unwrap_or_else(|| norm_action.to_owned());
        return Some(NeverUnaskedHit {
            category: NeverUnaskedCategory::Publishing,
            reason: format!("Publishing action `{norm_action}` always requires confirmation"),
            matched_resource: resource,
        });
    }

    if norm_action != "shell" {
        return None;
    }

    for candidate in candidates {
        for segment in split_shell_segments(candidate) {
            let args = skip_env_assignments(&segment);
            let Some((head, rest)) = args.split_first() else {
                continue;
            };
            let cmd = command_basename(head);
            if let Some(verb) = match_publishing_command(&cmd, rest) {
                return Some(NeverUnaskedHit {
                    category: NeverUnaskedCategory::Publishing,
                    reason: format!("Publishing command `{verb}` always requires confirmation"),
                    matched_resource: candidate.clone(),
                });
            }
        }
    }

    None
}

pub(crate) fn is_cd_command(cmd: &str) -> bool {
    matches!(cmd, "cd" | "pushd" | "set-location" | "sl")
}

pub(crate) fn advance_working_dir(current_dir: Option<&str>, target: Option<&str>) -> String {
    let Some(raw) = target else {
        return home_dir().map_or_else(
            || String::from("~"),
            |path| lexical_clean_forward(&normalize_path_to_forward(&path)),
        );
    };
    let expanded = expand_path_home_and_drive(raw);
    let trimmed = expanded.trim();
    if trimmed.is_empty() || matches_home_env_placeholder(trimmed) {
        return String::from("~");
    }
    if is_absolute_or_drive(trimmed) {
        return lexical_clean_forward(trimmed);
    }
    resolve_relative_against_base(current_dir, trimmed)
}

fn resolve_relative_against_base(base_dir: Option<&str>, rel: &str) -> String {
    match base_dir {
        Some(base) if !base.is_empty() && base != "." => {
            let joined = if base.ends_with('/') {
                format!("{base}{rel}")
            } else {
                format!("{base}/{rel}")
            };
            lexical_clean_forward(&joined)
        }
        _ => lexical_clean_forward(rel),
    }
}

pub(crate) fn is_delete_command(cmd: &str) -> bool {
    matches!(
        cmd,
        "rm" | "rmdir" | "unlink" | "shred" | "srm" | "del" | "erase" | "rd" | "remove-item" | "ri"
    )
}

pub(crate) fn delete_operands(tokens: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut after_double_dash = false;
    for tok in tokens {
        if !after_double_dash && tok == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && tok.starts_with('-') {
            if let Some((_, val)) = tok.split_once('=') {
                if !val.is_empty() {
                    out.push(val);
                }
            }
            continue;
        }
        out.push(tok.as_str());
    }
    out
}

fn is_system_command(cmd: &str, args: &[String]) -> bool {
    if matches!(
        cmd,
        "sudo"
            | "doas"
            | "su"
            | "pkexec"
            | "runas"
            | "systemctl"
            | "launchctl"
            | "service"
            | "shutdown"
            | "reboot"
            | "poweroff"
            | "halt"
            | "sysctl"
            | "iptables"
            | "nft"
            | "ufw"
            | "firewall-cmd"
            | "netsh"
            | "bcdedit"
            | "reg"
            | "regedit"
            | "diskpart"
            | "mkfs"
            | "fdisk"
            | "parted"
            | "mount"
            | "umount"
            | "useradd"
            | "usermod"
            | "userdel"
            | "groupadd"
            | "passwd"
            | "visudo"
            | "crontab"
            | "modprobe"
            | "insmod"
            | "rmmod"
            | "apt"
            | "apt-get"
            | "dpkg"
            | "rpm"
            | "yum"
            | "dnf"
            | "pacman"
            | "zypper"
            | "apk"
            | "winget"
            | "choco"
            | "scoop"
    ) {
        return true;
    }

    match cmd {
        "sc" => args.first().is_some_and(|sub| {
            matches!(
                sub.to_ascii_lowercase().as_str(),
                "create" | "config" | "delete" | "start" | "stop"
            )
        }),
        "brew" => args.first().is_some_and(|sub| {
            matches!(
                sub.to_ascii_lowercase().as_str(),
                "install" | "uninstall" | "upgrade" | "reinstall" | "tap"
            )
        }),
        "net" => args.first().is_some_and(|sub| {
            matches!(
                sub.to_ascii_lowercase().as_str(),
                "user" | "localgroup" | "share" | "start" | "stop"
            )
        }),
        "init" => args
            .first()
            .is_some_and(|sub| matches!(sub.as_str(), "0" | "6")),
        _ => false,
    }
}

fn match_publishing_command(cmd: &str, args: &[String]) -> Option<&'static str> {
    match cmd {
        "git" => (find_git_subcommand(args) == Some("push")).then_some("git push"),
        "cargo" => match first_non_flag(args) {
            Some("publish") => Some("cargo publish"),
            Some("yank") => Some("cargo yank"),
            Some("owner") => Some("cargo owner"),
            _ => None,
        },
        "npm" | "pnpm" | "yarn" | "bun" => match first_non_flag(args) {
            Some("publish") => Some("npm publish"),
            Some("unpublish") => Some("npm unpublish"),
            _ => None,
        },
        "twine" if first_non_flag(args) == Some("upload") => Some("twine upload"),
        "poetry" | "uv" | "flit" | "hatch" if first_non_flag(args) == Some("publish") => {
            Some("python publish")
        }
        "gem" if first_non_flag(args) == Some("push") => Some("gem push"),
        "nuget" if first_non_flag(args) == Some("push") => Some("nuget push"),
        "dotnet"
            if first_non_flag(args) == Some("nuget") && args.iter().any(|tok| tok == "push") =>
        {
            Some("dotnet nuget push")
        }
        "docker" | "podman" | "helm" if first_non_flag(args) == Some("push") => {
            Some("container/chart push")
        }
        "gh" => {
            let non_flags: Vec<&str> = args
                .iter()
                .filter(|tok| !tok.starts_with('-'))
                .map(String::as_str)
                .collect();
            (non_flags.starts_with(&["release", "create"])
                || non_flags.starts_with(&["release", "upload"]))
            .then_some("gh release")
        }
        "vercel" => (args.iter().any(|tok| tok == "--prod")
            || first_non_flag(args) == Some("deploy"))
        .then_some("vercel deploy"),
        "netlify" | "fly" | "flyctl" if first_non_flag(args) == Some("deploy") => {
            Some("cloud deploy")
        }
        "wrangler" if matches!(first_non_flag(args), Some("deploy" | "publish")) => {
            Some("wrangler deploy")
        }
        "terraform" if first_non_flag(args) == Some("apply") => Some("terraform apply"),
        "pulumi" if first_non_flag(args) == Some("up") => Some("pulumi up"),
        _ => None,
    }
}

fn find_git_subcommand(args: &[String]) -> Option<&str> {
    let mut skip_next = false;
    for arg in args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path"
        ) {
            skip_next = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        return Some(arg.as_str());
    }
    None
}

pub(crate) fn first_non_flag(args: &[String]) -> Option<&str> {
    args.iter()
        .find(|tok| !tok.starts_with('-'))
        .map(String::as_str)
}

fn match_system_dir(raw: &str) -> Option<&'static str> {
    let norm = expand_path_home_and_drive(raw);
    let lower = norm.to_ascii_lowercase();

    for env_win in ["%windir%", "%systemroot%", "$env:windir", "$env:systemroot"] {
        if lower == env_win || lower.starts_with(&format!("{env_win}/")) {
            return Some("Windows system directory");
        }
    }

    if lower.starts_with("//./") || lower.starts_with("//?/") {
        return Some("Windows device namespace");
    }

    for (prefix, label) in [
        ("c:/windows", "C:/Windows"),
        ("c:/program files (x86)", "C:/Program Files (x86)"),
        ("c:/program files", "C:/Program Files"),
        ("c:/programdata", "C:/ProgramData"),
    ] {
        if matches_dir_prefix(&lower, prefix) {
            return Some(label);
        }
    }

    if matches_dir_prefix(&lower, "/var")
        && !matches_dir_prefix(&lower, "/var/tmp")
        && !matches_dir_prefix(&lower, "/var/folders")
    {
        return Some("/var");
    }

    for (prefix, label) in [
        ("/etc", "/etc"),
        ("/usr", "/usr"),
        ("/bin", "/bin"),
        ("/sbin", "/sbin"),
        ("/lib64", "/lib64"),
        ("/lib", "/lib"),
        ("/boot", "/boot"),
        ("/sys", "/sys"),
        ("/proc", "/proc"),
        ("/dev", "/dev"),
        ("/root", "/root"),
        ("/system", "/System"),
        ("/library", "/Library"),
    ] {
        if matches_dir_prefix(&lower, prefix) {
            return Some(label);
        }
    }

    None
}

fn matches_dir_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_path_inside_workspace(
    raw: &str,
    current_dir: Option<&str>,
    workspace_root: Option<&Path>,
) -> bool {
    let expanded = expand_path_home_and_drive(raw);
    let trimmed = expanded.trim();
    if trimmed.is_empty() {
        return true;
    }

    if matches_home_env_placeholder(trimmed) {
        return false;
    }

    let Some(root) = workspace_root else {
        let resolved = if is_absolute_or_drive(trimmed) {
            lexical_clean_forward(trimmed)
        } else {
            resolve_relative_against_base(current_dir, trimmed)
        };
        return is_safe_relative_without_root(&resolved);
    };

    let root_norm = lexical_clean_forward(&normalize_path_to_forward(root));
    let effective_base = current_dir.unwrap_or(&root_norm);
    let resolved_str = if is_absolute_or_drive(trimmed) {
        lexical_clean_forward(trimmed)
    } else {
        resolve_relative_against_base(Some(effective_base), trimmed)
    };

    if !normalized_starts_with(&resolved_str, &root_norm) {
        return false;
    }

    // Check symlink traversal on parent directory when both paths exist on disk.
    let target_fs = PathBuf::from(resolved_str.replace('/', std::path::MAIN_SEPARATOR_STR));
    if let (Ok(canon_root), Some(canon_parent)) =
        (fs::canonicalize(root), canonicalize_parent(&target_fs))
    {
        let canon_root_str = normalize_path_to_forward(&canon_root);
        let canon_parent_str = normalize_path_to_forward(&canon_parent);
        if !normalized_starts_with(&canon_parent_str, &canon_root_str) {
            return false;
        }
    }

    true
}

fn is_safe_relative_without_root(norm: &str) -> bool {
    if is_absolute_or_drive(norm) {
        return false;
    }
    let mut depth: isize = 0;
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => depth += 1,
        }
    }
    true
}

fn canonicalize_parent(path: &Path) -> Option<PathBuf> {
    let mut cursor = path.parent()?;
    loop {
        if let Ok(canon) = fs::canonicalize(cursor) {
            return Some(canon);
        }
        cursor = cursor.parent()?;
    }
}

fn expand_path_home_and_drive(raw: &str) -> String {
    let slash = raw.replace('\\', "/");
    let home_replaced = if slash == "~" || slash.starts_with("~/") {
        if let Some(home) = home_dir() {
            let home_str = normalize_path_to_forward(&home);
            let rest = slash.trim_start_matches('~');
            format!("{}{rest}", home_str.trim_end_matches('/'))
        } else {
            slash
        }
    } else {
        slash
    };
    normalize_git_bash_drive(&home_replaced)
}

fn normalize_path_to_forward(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw
        .strip_prefix("//?/")
        .filter(|rest| {
            let bytes = rest.as_bytes();
            bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        })
        .unwrap_or(&raw);
    normalize_git_bash_drive(stripped)
}

pub(crate) fn normalize_git_bash_drive(path: &str) -> String {
    let bytes = path.as_bytes();
    if bytes.len() >= 2
        && bytes[0] == b'/'
        && bytes[1].is_ascii_alphabetic()
        && (bytes.len() == 2 || bytes[2] == b'/')
    {
        let drive = char::from(bytes[1].to_ascii_lowercase());
        let tail = if bytes.len() == 2 { "/" } else { &path[2..] };
        return format!("{drive}:{tail}");
    }
    path.to_owned()
}

fn matches_home_env_placeholder(norm: &str) -> bool {
    let lower = norm.to_ascii_lowercase();
    lower == "~"
        || lower.starts_with("~/")
        || lower.starts_with("$home/")
        || lower == "$home"
        || lower.starts_with("${home}/")
        || lower == "${home}"
        || lower.starts_with("%userprofile%/")
        || lower == "%userprofile%"
        || lower.starts_with("$env:userprofile/")
        || lower == "$env:userprofile"
}

fn is_absolute_or_drive(norm: &str) -> bool {
    norm.starts_with('/') || has_windows_drive(norm)
}

pub(crate) fn has_windows_drive(norm: &str) -> bool {
    let bytes = norm.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn lexical_clean_forward(path: &str) -> String {
    let bytes = path.as_bytes();
    let (prefix, rest) = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        (
            format!("{}:/", char::from(bytes[0].to_ascii_lowercase())),
            path[2..].trim_start_matches('/'),
        )
    } else if path.starts_with("//") {
        (String::from("//"), path.trim_start_matches('/'))
    } else if path.starts_with('/') {
        (String::from("/"), path.trim_start_matches('/'))
    } else {
        (String::new(), path)
    };

    let mut stack: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !stack.is_empty() && stack.last().copied() != Some("..") {
                    stack.pop();
                } else if prefix.is_empty() {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }

    if prefix.is_empty() {
        if stack.is_empty() {
            String::from(".")
        } else {
            stack.join("/")
        }
    } else if stack.is_empty() {
        prefix
    } else {
        format!("{prefix}{}", stack.join("/"))
    }
}

fn strip_workspace_prefix<'a>(path: &'a str, root_trimmed: &str) -> Option<&'a str> {
    if cfg!(windows) || has_windows_drive(root_trimmed) {
        let lower_path = path.to_ascii_lowercase();
        let lower_root = root_trimmed.to_ascii_lowercase();
        if lower_path == lower_root {
            return Some("");
        }
        if lower_path.starts_with(&lower_root)
            && path.as_bytes().get(lower_root.len()) == Some(&b'/')
        {
            return path.get(lower_root.len() + 1..);
        }
        None
    } else if path == root_trimmed {
        Some("")
    } else {
        path.strip_prefix(root_trimmed)
            .and_then(|rest| rest.strip_prefix('/'))
    }
}

fn normalized_starts_with(path: &str, root: &str) -> bool {
    let case_insensitive = cfg!(windows) || has_windows_drive(root);
    let (lhs, rhs) = if case_insensitive {
        (path.to_ascii_lowercase(), root.to_ascii_lowercase())
    } else {
        (path.to_owned(), root.to_owned())
    };
    let rhs_trimmed = rhs.trim_end_matches('/');
    if rhs_trimmed.is_empty() {
        return lhs.starts_with('/');
    }
    lhs == rhs_trimmed || lhs.starts_with(&format!("{rhs_trimmed}/"))
}

pub(crate) fn strip_flag_value(token: &str) -> &str {
    if token.starts_with('-') {
        if let Some((_, val)) = token.split_once('=') {
            return val;
        }
    }
    token
}

pub(crate) fn command_basename(raw: &str) -> String {
    let name = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let lower = name.to_ascii_lowercase();
    for suffix in [".exe", ".cmd", ".bat"] {
        if let Some(stripped) = lower.strip_suffix(suffix) {
            return stripped.to_owned();
        }
    }
    lower
}

pub(crate) fn skip_env_assignments(tokens: &[String]) -> &[String] {
    let mut idx = 0;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        if idx == 0 && tok == "env" {
            idx += 1;
            continue;
        }
        if is_env_assignment(tok) {
            idx += 1;
            continue;
        }
        break;
    }
    &tokens[idx..]
}

fn is_env_assignment(token: &str) -> bool {
    let Some((name, _)) = token.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

/// Quote- and escape-aware tokenizer splitting compound shell lines into command segments.
pub(crate) fn split_shell_segments(input: &str) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut current_tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some('"' | '\\') => {
                            if let Some(escaped) = chars.next() {
                                current.push(escaped);
                            }
                        }
                        _ => current.push('\\'),
                    }
                } else {
                    current.push(ch);
                }
            }
            Some(_) => {}
            None => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    in_token = true;
                    match chars.peek().copied() {
                        Some(' ' | '\t' | '"' | '\'' | ';' | '|' | '&') => {
                            if let Some(escaped) = chars.next() {
                                current.push(escaped);
                            }
                        }
                        _ => current.push('\\'),
                    }
                }
                ' ' | '\t' | '\r' => {
                    if in_token {
                        current_tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                ';' | '\n' => {
                    if in_token {
                        current_tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                    if !current_tokens.is_empty() {
                        segments.push(std::mem::take(&mut current_tokens));
                    }
                }
                '|' | '&' => {
                    if in_token {
                        current_tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                    if chars.peek().copied() == Some(ch) {
                        chars.next();
                    }
                    if !current_tokens.is_empty() {
                        segments.push(std::mem::take(&mut current_tokens));
                    }
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            },
        }
    }

    if in_token {
        current_tokens.push(current);
    }
    if !current_tokens.is_empty() {
        segments.push(current_tokens);
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_unasked_detects_protected_paths_deletes_system_and_publishing() {
        let root = Path::new("/repo");

        // Protected paths: .git/hooks, .ssh, reference/
        let hooks = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "edit", vec![".git/hooks/pre-commit".into()]),
        )
        .unwrap();
        assert_eq!(hooks.category, NeverUnaskedCategory::ProtectedPath);

        let reference = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "write", vec!["reference/opencode/a.ts".into()]),
        )
        .unwrap();
        assert_eq!(reference.category, NeverUnaskedCategory::ProtectedPath);

        let ssh = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "shell", vec!["cat ~/.ssh/id_rsa".into()]),
        )
        .unwrap();
        assert_eq!(ssh.category, NeverUnaskedCategory::ProtectedPath);

        // Delete outside project: cd + rm, quoted MSYS /c/... path, and escaped space path
        let cd_escape = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "shell", vec!["cd ../outside && rm -rf foo".into()]),
        )
        .unwrap();
        assert_eq!(
            cd_escape.category,
            NeverUnaskedCategory::DeleteOutsideProject
        );

        let quoted_msys = check_never_unasked(
            Some(Path::new(r"C:\work\proj")),
            &PermissionInvocation::new(
                "s1",
                "shell",
                vec![r#"rm -rf "/c/outside folder/secret""#.into()],
            ),
        )
        .unwrap();
        assert_eq!(
            quoted_msys.category,
            NeverUnaskedCategory::DeleteOutsideProject
        );

        let escaped = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "shell", vec![r"rm -rf ../outside\ dir/file".into()]),
        )
        .unwrap();
        assert_eq!(escaped.category, NeverUnaskedCategory::DeleteOutsideProject);

        // Safe delete inside workspace returns None (including cd into subdir)
        assert!(check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "shell", vec!["cd target && rm -rf ./tmp".into()]),
        )
        .is_none());

        // System commands & publishing
        let sys = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "shell", vec!["sudo systemctl restart nginx".into()]),
        )
        .unwrap();
        assert_eq!(sys.category, NeverUnaskedCategory::SystemChange);

        let pub_git = check_never_unasked(
            Some(root),
            &PermissionInvocation::new("s1", "shell", vec!["git -C . push origin main".into()]),
        )
        .unwrap();
        assert_eq!(pub_git.category, NeverUnaskedCategory::Publishing);
    }
}
