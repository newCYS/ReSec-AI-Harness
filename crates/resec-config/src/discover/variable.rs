//! JSONC preprocessing (`//`, `/* */`, trailing commas) and `{env:VAR}` /
//! `{file:path}` configuration variable substitution.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::schema::ConfigWarning;

/// Strip JSONC comments (`//` and `/* ... */`) and trailing commas outside string literals.
#[must_use]
pub fn strip_jsonc(raw: &str) -> String {
    let without_comments = strip_comments(raw);
    strip_trailing_commas(&without_comments)
}

fn strip_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_string = false;
    let mut escape = false;

    while let Some(ch) = chars.next() {
        if in_string {
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }

        if ch == '/' {
            match chars.peek().copied() {
                Some('/') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if c == '\n' {
                            out.push('\n');
                            break;
                        }
                        if c == '\r' {
                            out.push('\r');
                        }
                    }
                    continue;
                }
                Some('*') => {
                    chars.next();
                    let mut prev = '\0';
                    for c in chars.by_ref() {
                        if prev == '*' && c == '/' {
                            break;
                        }
                        if c == '\n' || c == '\r' {
                            out.push(c);
                        }
                        prev = c;
                    }
                    continue;
                }
                _ => {}
            }
        }

        out.push(ch);
    }

    out
}

fn strip_trailing_commas(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let mut in_string = false;
    let mut escape = false;

    for (pos, ch) in input.char_indices() {
        let len = ch.len_utf8();
        if pos < idx {
            continue;
        }
        idx = pos + len;

        if in_string {
            out.push(ch);
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }

        if ch == ',' && next_non_ws_byte(bytes, idx).is_some_and(|b| b == b'}' || b == b']') {
            continue;
        }

        out.push(ch);
    }

    out
}

fn next_non_ws_byte(bytes: &[u8], mut pos: usize) -> Option<u8> {
    while let Some(&b) = bytes.get(pos) {
        if !b.is_ascii_whitespace() {
            return Some(b);
        }
        pos += 1;
    }
    None
}

/// Apply `{env:VAR}` and `{file:path}` substitutions to raw config text.
///
/// Mirrors `OpenCode` `ConfigVariable.substitute`: tries raw `{env:VAR}` values first and
/// re-runs with JSON string escaping if raw values break JSON parsing (e.g., Windows paths).
#[must_use]
pub fn substitute_variables(
    text: &str,
    base_dir: &Path,
    home_dir: Option<&Path>,
    env: &BTreeMap<String, String>,
) -> (String, Vec<ConfigWarning>) {
    let raw_env = substitute_env(text, env, false);
    let (candidate, mut warnings) = substitute_files(&raw_env, base_dir, home_dir);

    if text.contains("{env:") && serde_json::from_str::<Value>(&strip_jsonc(&candidate)).is_err() {
        let escaped_env = substitute_env(text, env, true);
        let (escaped_candidate, escaped_warnings) =
            substitute_files(&escaped_env, base_dir, home_dir);
        warnings = escaped_warnings;
        return (escaped_candidate, warnings);
    }

    (candidate, warnings)
}

fn substitute_env(text: &str, env: &BTreeMap<String, String>, escape_json: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;

    while let Some(start) = rest.find("{env:") {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + "{env:".len()..];
        let Some(end) = after_prefix.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let var_name = &after_prefix[..end];
        if var_name.is_empty() || var_name.contains(['\n', '\r', '{']) {
            out.push_str("{env:");
            rest = after_prefix;
            continue;
        }
        let val = env.get(var_name).map(String::as_str).unwrap_or_default();
        if escape_json {
            out.push_str(&json_escape_inner(val));
        } else {
            out.push_str(val);
        }
        rest = &after_prefix[end + 1..];
    }

    out.push_str(rest);
    out
}

fn substitute_files(
    text: &str,
    base_dir: &Path,
    home_dir: Option<&Path>,
) -> (String, Vec<ConfigWarning>) {
    let mut out = String::with_capacity(text.len());
    let mut warnings = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = text[cursor..].find("{file:") {
        let start = cursor + rel_start;
        out.push_str(&text[cursor..start]);

        let after_prefix = &text[start + "{file:".len()..];
        let Some(end) = after_prefix.find('}') else {
            out.push_str(&text[start..]);
            return (out, warnings);
        };
        let token = &text[start..=(start + "{file:".len() + end)];
        let file_ref = &after_prefix[..end];
        let next_cursor = start + token.len();

        let line_start = text[..start].rfind('\n').map_or(0, |i| i + 1);
        if text[line_start..start].trim_start().starts_with("//") {
            out.push_str(token);
            cursor = next_cursor;
            continue;
        }

        if file_ref.trim().is_empty() || file_ref.contains(['\n', '\r', '{']) {
            out.push_str(token);
            cursor = next_cursor;
            continue;
        }

        let resolved = resolve_file_reference(file_ref.trim(), base_dir, home_dir);
        match std::fs::read_to_string(&resolved) {
            Ok(content) => out.push_str(&json_escape_inner(content.trim())),
            Err(err) => {
                tracing::warn!(
                    reference = %token,
                    path = %resolved.display(),
                    error = %err,
                    "config file reference is missing or unreadable"
                );
                warnings.push(ConfigWarning {
                    path: token.to_string(),
                    message: format!(
                        "Config file reference missing or unreadable ({}): {err}",
                        resolved.display()
                    ),
                });
            }
        }

        cursor = next_cursor;
    }

    out.push_str(&text[cursor..]);
    (out, warnings)
}

fn resolve_file_reference(raw_path: &str, base_dir: &Path, home_dir: Option<&Path>) -> PathBuf {
    let expanded = if let Some(rest) = raw_path
        .strip_prefix("~/")
        .or_else(|| raw_path.strip_prefix("~\\"))
    {
        home_dir.map_or_else(|| PathBuf::from(raw_path), |h| h.join(rest))
    } else {
        PathBuf::from(raw_path)
    };

    if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    }
}

fn json_escape_inner(raw: &str) -> String {
    match serde_json::to_string(raw) {
        Ok(quoted) => quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(raw)
            .to_string(),
        Err(_) => raw.to_string(),
    }
}
