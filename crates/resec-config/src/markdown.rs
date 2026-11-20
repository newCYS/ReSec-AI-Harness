//! Markdown + YAML frontmatter parsing, sanitization, round-trip rendering, and
//! directory discovery for agent, command, and skill definitions.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::discover::merge::normalize_agent_json;
use crate::schema::{
    AgentConfig, AgentModeConfig, CommandConfig, ConfigSchemaError, PermissionEffect,
};

const IGNORED_DIRS: &[&str] = &[".git", ".hg", ".svn", "node_modules", "target"];

/// Failure returned when parsing or rendering markdown frontmatter configs.
#[derive(Debug, Error)]
pub enum MarkdownConfigError {
    #[error("Frontmatter must deserialize into a YAML/JSON object")]
    InvalidFrontmatter,
    #[error("Unsupported non-scalar YAML mapping key")]
    UnsupportedYamlKey,
    #[error("YAML parse/serialize error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("JSON conversion/validation error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Schema error: {0}")]
    Schema(#[from] ConfigSchemaError),
    #[error("Failed to read markdown config {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Extracted YAML frontmatter object alongside the remaining markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMarkdown {
    pub frontmatter: Value,
    pub body: String,
}

/// Agent definition loaded from `.resec/agent(s)/*.md` or `.opencode/agent(s)/*.md`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MarkdownAgentDef {
    pub id: String,
    pub config: AgentConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Slash command definition loaded from `.resec/command(s)/*.md` or `.opencode/command(s)/*.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownCommandDef {
    pub name: String,
    pub config: CommandConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Skill definition loaded from `{skill,skills}/**/SKILL.md` or `{skill,skills}/*.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownSkillDef {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autoinvoke: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub metadata: BTreeMap<String, Value>,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

/// Extract YAML frontmatter (`--- ... ---`) and markdown body, retrying with
/// `OpenCode`-compatible unquoted-colon sanitization when initial YAML parsing fails.
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if frontmatter YAML cannot be parsed even after
/// sanitization or is not an object.
pub fn parse_markdown_frontmatter(content: &str) -> Result<ParsedMarkdown, MarkdownConfigError> {
    let Some((raw_yaml, body)) = split_frontmatter(content) else {
        return Ok(ParsedMarkdown {
            frontmatter: Value::Object(Map::new()),
            body: content.to_string(),
        });
    };

    if raw_yaml.trim().is_empty() {
        return Ok(ParsedMarkdown {
            frontmatter: Value::Object(Map::new()),
            body: body.to_string(),
        });
    }

    let yaml_val = match serde_yaml::from_str::<serde_yaml::Value>(raw_yaml) {
        Ok(val) => val,
        Err(first_err) => {
            let sanitized = sanitize_frontmatter_yaml(raw_yaml);
            serde_yaml::from_str::<serde_yaml::Value>(&sanitized).map_err(|_| first_err)?
        }
    };

    let json_val = match yaml_to_json(yaml_val)? {
        Value::Null => Value::Object(Map::new()),
        Value::Object(map) => Value::Object(map),
        _ => return Err(MarkdownConfigError::InvalidFrontmatter),
    };

    Ok(ParsedMarkdown {
        frontmatter: json_val,
        body: body.to_string(),
    })
}

/// Convert unquoted top-level YAML scalar values containing `:` or leading `[...]` / `{...}`
/// tags into block scalars (`key: |-\n  value`), matching `OpenCode` `ConfigMarkdown.sanitize`.
#[must_use]
pub fn sanitize_frontmatter_yaml(frontmatter: &str) -> String {
    let mut out = Vec::new();
    for raw_line in frontmatter.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || line.starts_with(char::is_whitespace) {
            out.push(line.to_string());
            continue;
        }
        if let Some((key, rest)) = split_top_level_kv(line) {
            let val = rest.trim();
            let already_quoted_or_block = val.is_empty()
                || val == ">"
                || val == "|"
                || val.starts_with('|')
                || val.starts_with('>')
                || val.starts_with('"')
                || val.starts_with('\'');
            let needs_block = val.contains(':') || has_leading_bracket_tag(val);
            if !already_quoted_or_block && needs_block {
                out.push(format!("{key}: |-"));
                out.push(format!("  {val}"));
                continue;
            }
        }
        out.push(line.to_string());
    }
    out.join("\n")
}

/// Parse an agent markdown document into [`MarkdownAgentDef`].
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if frontmatter YAML or typed agent fields fail validation.
pub fn parse_agent_markdown(
    id: impl Into<String>,
    content: &str,
    force_primary: bool,
) -> Result<MarkdownAgentDef, MarkdownConfigError> {
    let parsed = parse_markdown_frontmatter(content)?;
    let Value::Object(mut map) = parsed.frontmatter else {
        return Err(MarkdownConfigError::InvalidFrontmatter);
    };

    // Normalize legacy `permissions` -> `permission` if both appear across layers later.
    if let Some(perms) = map.remove("permissions") {
        map.entry(String::from("permission")).or_insert(perms);
    }

    // Join shorthand `model` + `variant` into `model#variant` (`OpenCode` `agent.ts:170-176`).
    let combined_model = match (
        map.get("model").and_then(Value::as_str),
        map.get("variant").and_then(Value::as_str),
    ) {
        (Some(m), Some(v)) if !m.contains('#') && !v.is_empty() && !v.contains('#') => {
            Some(format!("{m}#{v}"))
        }
        _ => None,
    };
    if let Some(joined) = combined_model {
        map.insert(String::from("model"), Value::String(joined));
        map.remove("variant");
    }

    let trimmed_body = parsed.body.trim();
    if !trimmed_body.is_empty() && !map.contains_key("system") && !map.contains_key("prompt") {
        map.insert(
            String::from("system"),
            Value::String(trimmed_body.to_string()),
        );
    }

    normalize_agent_json(&mut map)?;
    let mut config: AgentConfig = serde_json::from_value(Value::Object(map))?;
    if force_primary {
        config.mode = Some(AgentModeConfig::Primary);
    }

    Ok(MarkdownAgentDef {
        id: id.into(),
        config,
        path: None,
    })
}

/// Render [`MarkdownAgentDef`] back into YAML-frontmatter markdown so it round-trips
/// cleanly through [`parse_agent_markdown`].
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if serialization to JSON/YAML fails.
pub fn render_agent_markdown(def: &MarkdownAgentDef) -> Result<String, MarkdownConfigError> {
    let mut config_for_fm = def.config.clone();
    let body = config_for_fm.system.take().unwrap_or_default();
    let json_val = serde_json::to_value(&config_for_fm)?;
    render_frontmatter_and_body(&json_val, &body)
}

/// Parse a slash-command markdown document into [`MarkdownCommandDef`].
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if frontmatter YAML or typed command fields fail validation.
pub fn parse_command_markdown(
    name: impl Into<String>,
    content: &str,
) -> Result<MarkdownCommandDef, MarkdownConfigError> {
    let parsed = parse_markdown_frontmatter(content)?;
    let Value::Object(mut map) = parsed.frontmatter else {
        return Err(MarkdownConfigError::InvalidFrontmatter);
    };

    if !map.contains_key("template") {
        map.insert(
            String::from("template"),
            Value::String(parsed.body.trim().to_string()),
        );
    }

    let mut config: CommandConfig = serde_json::from_value(Value::Object(map))?;
    if config.subagent.is_none() && config.subtask.is_some() {
        config.subagent = config.subtask;
    }

    Ok(MarkdownCommandDef {
        name: name.into(),
        config,
        path: None,
    })
}

/// Render [`MarkdownCommandDef`] back into YAML-frontmatter markdown cleanly.
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if serialization to JSON/YAML fails.
pub fn render_command_markdown(def: &MarkdownCommandDef) -> Result<String, MarkdownConfigError> {
    let mut cfg = def.config.clone();
    let template = std::mem::take(&mut cfg.template);
    let mut json_val = serde_json::to_value(&cfg)?;
    if let Some(obj) = json_val.as_object_mut() {
        obj.remove("template");
    }
    render_frontmatter_and_body(&json_val, &template)
}

/// Parse a skill markdown document into [`MarkdownSkillDef`].
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if frontmatter YAML is malformed or fields fail decoding.
pub fn parse_skill_markdown(
    id: impl Into<String>,
    content: &str,
) -> Result<MarkdownSkillDef, MarkdownConfigError> {
    let id = id.into();
    let parsed = parse_markdown_frontmatter(content)?;
    let Value::Object(map) = parsed.frontmatter else {
        return Err(MarkdownConfigError::InvalidFrontmatter);
    };

    let name = map
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| id.clone(), str::to_string);
    let description = map
        .get("description")
        .and_then(Value::as_str)
        .map(str::to_string);

    let metadata: BTreeMap<String, Value> = map
        .get("metadata")
        .and_then(Value::as_object)
        .map(|obj| obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default();

    let opencode_autoinvoke = metadata
        .get("opencode/autoinvoke")
        .or_else(|| metadata.get("resec/autoinvoke"))
        .and_then(parse_flexible_bool);
    let disable_model = map
        .get("disable-model-invocation")
        .and_then(parse_flexible_bool);
    let autoinvoke = opencode_autoinvoke.or(match disable_model {
        Some(true) => Some(false),
        Some(false) | None => None,
    });

    Ok(MarkdownSkillDef {
        id,
        name,
        description,
        autoinvoke,
        metadata,
        content: parsed.body.trim().to_string(),
        path: None,
    })
}

/// Render [`MarkdownSkillDef`] back into YAML-frontmatter markdown cleanly.
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if serialization to YAML fails.
pub fn render_skill_markdown(def: &MarkdownSkillDef) -> Result<String, MarkdownConfigError> {
    let mut map = Map::new();
    map.insert(String::from("name"), Value::String(def.name.clone()));
    if let Some(ref desc) = def.description {
        map.insert(String::from("description"), Value::String(desc.clone()));
    }

    let mut metadata = def.metadata.clone();
    let has_meta_autoinvoke = metadata
        .get("opencode/autoinvoke")
        .or_else(|| metadata.get("resec/autoinvoke"))
        .is_some();

    match (def.autoinvoke, has_meta_autoinvoke) {
        (Some(false), false) => {
            map.insert(String::from("disable-model-invocation"), Value::Bool(true));
        }
        (Some(true), false) => {
            metadata.insert(String::from("resec/autoinvoke"), Value::Bool(true));
        }
        _ => {}
    }

    if !metadata.is_empty() {
        let meta_obj: Map<String, Value> = metadata.into_iter().collect();
        map.insert(String::from("metadata"), Value::Object(meta_obj));
    }

    render_frontmatter_and_body(&Value::Object(map), &def.content)
}

/// Discover and parse markdown agents under `root/{agent,agents,mode,modes}`.
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if reading or parsing an agent file fails.
pub fn load_agents_from_dir(
    root: &Path,
) -> Result<BTreeMap<String, MarkdownAgentDef>, MarkdownConfigError> {
    let mut out = BTreeMap::new();
    for (dir_name, recursive, force_primary) in [
        ("agent", true, false),
        ("agents", true, false),
        ("mode", false, true),
        ("modes", false, true),
    ] {
        let base = root.join(dir_name);
        if !base.is_dir() {
            continue;
        }
        for file in collect_md_files(&base, recursive) {
            let rel = file.strip_prefix(&base).unwrap_or(&file);
            let id = rel_md_id(rel);
            let raw = fs::read_to_string(&file).map_err(|source| MarkdownConfigError::Io {
                path: file.clone(),
                source,
            })?;
            let mut def = parse_agent_markdown(id.clone(), &raw, force_primary)?;
            def.path = Some(file);
            out.insert(id, def);
        }
    }
    Ok(out)
}

/// Discover and parse slash command markdown files under `root/{command,commands}`.
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if reading or parsing a command file fails.
pub fn load_commands_from_dir(
    root: &Path,
) -> Result<BTreeMap<String, MarkdownCommandDef>, MarkdownConfigError> {
    let mut out = BTreeMap::new();
    for dir_name in ["command", "commands"] {
        let base = root.join(dir_name);
        if !base.is_dir() {
            continue;
        }
        for file in collect_md_files(&base, true) {
            let rel = file.strip_prefix(&base).unwrap_or(&file);
            let name = rel_md_id(rel);
            let raw = fs::read_to_string(&file).map_err(|source| MarkdownConfigError::Io {
                path: file.clone(),
                source,
            })?;
            let mut def = parse_command_markdown(name.clone(), &raw)?;
            def.path = Some(file);
            out.insert(name, def);
        }
    }
    Ok(out)
}

/// Discover and parse markdown skills under `root/{skill,skills}`.
///
/// # Errors
///
/// Returns [`MarkdownConfigError`] if reading or parsing a skill file fails.
pub fn load_skills_from_dir(
    root: &Path,
) -> Result<BTreeMap<String, MarkdownSkillDef>, MarkdownConfigError> {
    let mut out = BTreeMap::new();
    for dir_name in ["skill", "skills"] {
        let base = root.join(dir_name);
        if !base.is_dir() {
            continue;
        }
        for file in collect_md_files(&base, true) {
            let is_direct = file.parent() == Some(base.as_path());
            let file_name = file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default();
            let id = if is_direct && file_name != "SKILL.md" {
                file.file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string()
            } else if file_name == "SKILL.md" {
                file.parent()
                    .and_then(Path::file_name)
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string()
            } else {
                continue;
            };
            if id.is_empty() {
                continue;
            }
            let raw = fs::read_to_string(&file).map_err(|source| MarkdownConfigError::Io {
                path: file.clone(),
                source,
            })?;
            let mut def = parse_skill_markdown(id.clone(), &raw)?;
            def.path = Some(file);
            out.insert(id, def);
        }
    }
    Ok(out)
}

fn split_frontmatter(raw: &str) -> Option<(&str, &str)> {
    let rest = raw
        .strip_prefix("---\n")
        .or_else(|| raw.strip_prefix("---\r\n"))?;

    if let Some(after_empty) = rest.strip_prefix("---\n") {
        return Some(("", after_empty));
    }
    if let Some(after_empty) = rest.strip_prefix("---\r\n") {
        return Some(("", after_empty));
    }
    if rest == "---" {
        return Some(("", ""));
    }

    for (marker, skip) in [
        ("\n---\r\n", 5usize),
        ("\n---\n", 5usize),
        ("\r\n---\r\n", 7usize),
        ("\r\n---\n", 6usize),
    ] {
        if let Some(idx) = rest.find(marker) {
            return Some((&rest[..idx], &rest[idx + skip..]));
        }
    }
    if let Some(idx) = rest.find("\r\n---") {
        if idx + 5 == rest.len() {
            return Some((&rest[..idx], ""));
        }
    }
    if let Some(idx) = rest.find("\n---") {
        if idx + 4 == rest.len() {
            return Some((&rest[..idx], ""));
        }
    }
    None
}

fn split_top_level_kv(line: &str) -> Option<(&str, &str)> {
    let (left, right) = line.split_once(':')?;
    let key = left.trim_end();
    if key.is_empty()
        || !key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        || !key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some((key, right))
}

fn has_leading_bracket_tag(val: &str) -> bool {
    let Some(first) = val.chars().next() else {
        return false;
    };
    let close = match first {
        '[' => ']',
        '{' => '}',
        _ => return false,
    };
    if let Some(idx) = val.find(close) {
        !val[idx + 1..].trim().is_empty()
    } else {
        false
    }
}

fn yaml_to_json(val: serde_yaml::Value) -> Result<Value, MarkdownConfigError> {
    match val {
        serde_yaml::Value::Null => Ok(Value::Null),
        serde_yaml::Value::Bool(b) => Ok(Value::Bool(b)),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(Value::Number(i.into()))
            } else if let Some(u) = n.as_u64() {
                Ok(Value::Number(u.into()))
            } else if let Some(f) = n.as_f64() {
                Ok(serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number))
            } else {
                Ok(Value::Null)
            }
        }
        serde_yaml::Value::String(s) => Ok(Value::String(s)),
        serde_yaml::Value::Sequence(seq) => {
            let mut items = Vec::with_capacity(seq.len());
            for item in seq {
                items.push(yaml_to_json(item)?);
            }
            Ok(Value::Array(items))
        }
        serde_yaml::Value::Mapping(map) => {
            let mut obj = Map::new();
            for (k, v) in map {
                let key = match k {
                    serde_yaml::Value::String(s) => s,
                    serde_yaml::Value::Number(n) => n.to_string(),
                    serde_yaml::Value::Bool(b) => b.to_string(),
                    _ => return Err(MarkdownConfigError::UnsupportedYamlKey),
                };
                obj.insert(key, yaml_to_json(v)?);
            }
            Ok(Value::Object(obj))
        }
        serde_yaml::Value::Tagged(tagged) => yaml_to_json(tagged.value),
    }
}

fn render_frontmatter_and_body(
    frontmatter: &Value,
    body: &str,
) -> Result<String, MarkdownConfigError> {
    let mut yaml = serde_yaml::to_string(frontmatter)?;
    if yaml.trim() == "{}" {
        yaml = String::new();
    }
    let trimmed_yaml = yaml.trim_end_matches(&['\r', '\n'][..]);
    let trimmed_body = body.trim();
    if trimmed_yaml.is_empty() {
        return Ok(if trimmed_body.is_empty() {
            String::new()
        } else {
            format!("{trimmed_body}\n")
        });
    }
    if trimmed_body.is_empty() {
        Ok(format!("---\n{trimmed_yaml}\n---\n"))
    } else {
        Ok(format!("---\n{trimmed_yaml}\n---\n\n{trimmed_body}\n"))
    }
}

fn parse_flexible_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => match n.as_i64() {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ => None,
        },
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Some(true),
            "false" | "no" | "off" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn collect_md_files(base: &Path, recursive: bool) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut queue = VecDeque::from([base.to_path_buf()]);
    while let Some(dir) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if IGNORED_DIRS.contains(&name_str.as_ref()) {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                if recursive {
                    queue.push_back(path);
                }
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

fn rel_md_id(rel: &Path) -> String {
    let raw = rel.to_string_lossy().replace('\\', "/");
    raw.strip_suffix(".md")
        .or_else(|| raw.strip_suffix(".MD"))
        .unwrap_or(&raw)
        .to_string()
}

/// Convert `PermissionEffect` slice compatibility helper exported for markdown callers if needed.
#[allow(dead_code)]
const fn _effect_tag(effect: PermissionEffect) -> &'static str {
    match effect {
        PermissionEffect::Allow => "allow",
        PermissionEffect::Ask => "ask",
        PermissionEffect::Deny => "deny",
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::schema::PermissionEffect;

    fn sentinel_opencode_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("reference")
            .join("sentinel-agents")
            .join("opencode")
    }

    fn write_self_contained_six_agent_fixtures(root: &Path) {
        let agent_dir = root.join("agent");
        fs::create_dir_all(&agent_dir).expect("create agent dir");

        let fixtures = [
            (
                "orchestrator",
                "Primary ReSec workflow coordinator assigning build, test, and documentation tasks to subagents without direct writes or shell execution.",
                "primary",
                "write: false\n  edit: false\n  bash: false\n  task: true",
                "Coordinate requested work cleanly through specialized subagents.",
            ),
            (
                "coding-agent",
                "Implements application features and fixes within the project stack alongside unit and integration tests.",
                "subagent",
                "bash: true\n  read: true\n  write: true\n  edit: true\n  grep: true\n  glob: true\n  task: false",
                "Inspect existing idioms, implement minimal correct code, and verify with tests.",
            ),
            (
                "devops-agent",
                "Maintains CI/CD build, lint, test automation, and dependency hygiene across workspace pipelines.",
                "subagent",
                "bash: true\n  read: true\n  write: true\n  edit: true\n  grep: true\n  glob: true\n  task: false",
                "Keep CI reproducible and surface pipeline or dependency regressions promptly.",
            ),
            (
                "documentation-agent",
                "Maintains concise README, CHANGELOG, and technical API documentation after code changes land.",
                "subagent",
                "bash: false\n  read: true\n  write: true\n  edit: true\n  grep: true\n  glob: true\n  task: false",
                "Document observable behavior and configuration updates accurately.",
            ),
            (
                "infrastructure-agent",
                "Handles container manifests, deployment topology, and environment provisioning within strict access boundaries.",
                "subagent",
                "bash: true\n  read: true\n  write: true\n  edit: true\n  grep: true\n  glob: true\n  task: false",
                "Enforce least privilege and avoid embedding secrets in deployment definitions.",
            ),
            (
                "security-testing",
                "Performs read-only security audits across diffs, configuration, and dependencies without modifying source files.",
                "subagent",
                "bash: true\n  read: true\n  grep: true\n  glob: true\n  write: false\n  edit: false\n  task: false",
                "Review inputs, permissions, auth paths, and dependencies and report concrete findings.",
            ),
        ];

        for (id, desc, mode, tools_yaml, body) in fixtures {
            let content = format!(
                "---\ndescription: {desc}\nmode: {mode}\ntools:\n  {tools_yaml}\n---\n\n{body}\n"
            );
            fs::write(agent_dir.join(format!("{id}.md")), content).expect("write fixture md");
        }
    }

    fn assert_six_agent_dir_round_trip(dir: &Path) {
        let expected = [
            ("coding-agent", AgentModeConfig::Subagent),
            ("devops-agent", AgentModeConfig::Subagent),
            ("documentation-agent", AgentModeConfig::Subagent),
            ("infrastructure-agent", AgentModeConfig::Subagent),
            ("orchestrator", AgentModeConfig::Primary),
            ("security-testing", AgentModeConfig::Subagent),
        ];

        let discovered = load_agents_from_dir(dir).expect("load six agent fixtures");
        assert_eq!(discovered.len(), 6);

        for (id, expected_mode) in expected {
            let loaded = discovered
                .get(id)
                .unwrap_or_else(|| panic!("missing agent fixture '{id}'"));
            assert_eq!(loaded.config.mode, Some(expected_mode));
            assert!(loaded
                .config
                .description
                .as_deref()
                .is_some_and(|s| !s.is_empty()));
            assert!(loaded
                .config
                .system
                .as_deref()
                .is_some_and(|s| !s.is_empty()));
            assert!(!loaded.config.tools.is_empty());

            let raw_path = dir.join("agent").join(format!("{id}.md"));
            let raw_text = fs::read_to_string(raw_path).expect("read agent .md");
            let parsed = parse_agent_markdown(id, &raw_text, false).expect("parse agent .md");
            assert_eq!(parsed.config, loaded.config);

            let rendered = render_agent_markdown(&parsed).expect("render agent md");
            let reparsed = parse_agent_markdown(id, &rendered, false).expect("re-parse rendered");
            assert_eq!(
                reparsed.config, parsed.config,
                "round-trip mismatch for agent fixture '{id}'"
            );
        }
    }

    #[test]
    fn round_trips_all_six_sentinel_opencode_agent_fixtures() {
        let tmp = tempdir().expect("tempdir");
        write_self_contained_six_agent_fixtures(tmp.path());
        assert_six_agent_dir_round_trip(tmp.path());

        let local_ref = sentinel_opencode_dir();
        if local_ref.join("agent").is_dir() {
            assert_six_agent_dir_round_trip(&local_ref);
        }
    }

    #[test]
    fn parses_agent_sanitized_colons_model_variant_and_ordered_permissions() {
        let raw = "---\ndescription: [Guard] Enforce: strict rules\nmode: subagent\nmodel: anthropic/claude-sonnet-4\nvariant: high\ntemperature: 0.2\ntools:\n  shell: true\npermission:\n  shell:\n    rm -rf *: deny\n    git status: allow\n---\n\nAlways verify before editing.\n";

        let def = parse_agent_markdown("audit", raw, false).expect("parse sanitized agent");
        assert_eq!(
            def.config.description.as_deref(),
            Some("[Guard] Enforce: strict rules")
        );
        assert_eq!(
            def.config
                .model
                .as_ref()
                .map(crate::schema::ModelSelection::to_short_string)
                .as_deref(),
            Some("anthropic/claude-sonnet-4#high")
        );
        assert_eq!(def.config.temperature, Some(0.2));
        let rules = def
            .config
            .permission
            .as_ref()
            .expect("agent permission")
            .to_rules();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].resource, "rm -rf *");
        assert_eq!(rules[0].effect, PermissionEffect::Deny);
        assert_eq!(rules[1].resource, "git status");
        assert_eq!(rules[1].effect, PermissionEffect::Allow);

        let rendered = render_agent_markdown(&def).expect("render");
        let reparsed = parse_agent_markdown("audit", &rendered, false).expect("re-parse");
        assert_eq!(reparsed.config, def.config);
    }

    #[test]
    fn loads_and_round_trips_commands_modes_and_skills_from_dir() {
        let tmp = tempdir().expect("tempdir");
        let root = tmp.path();
        fs::create_dir_all(root.join("mode")).expect("mode dir");
        fs::create_dir_all(root.join("commands")).expect("commands dir");
        fs::create_dir_all(root.join("skills").join("sec-audit")).expect("skill dir");

        fs::write(
            root.join("mode").join("plan-mode.md"),
            "---\ndescription: Read-only mode\n---\nPlan safely.\n",
        )
        .expect("write mode");
        fs::write(
            root.join("commands").join("review.md"),
            "---\ndescription: Code review\nagent: security-testing\nsubtask: true\n---\nReview $ARGUMENTS carefully.\n",
        )
        .expect("write command");
        fs::write(
            root.join("skills").join("sec-audit").join("SKILL.md"),
            "---\nname: sec-audit\ndescription: Security audit steps\ndisable-model-invocation: true\n---\nRun audit checklist.\n",
        )
        .expect("write SKILL.md");
        fs::write(
            root.join("skills").join("quick.md"),
            "---\ndescription: Quick check\nmetadata:\n  opencode/autoinvoke: yes\n---\nQuick steps.\n",
        )
        .expect("write quick skill");

        let agents = load_agents_from_dir(root).expect("load mode");
        assert_eq!(
            agents.get("plan-mode").and_then(|a| a.config.mode),
            Some(AgentModeConfig::Primary)
        );

        let commands = load_commands_from_dir(root).expect("load commands");
        let cmd = commands.get("review").expect("review command");
        assert_eq!(cmd.config.subagent, Some(true));
        assert_eq!(cmd.config.template, "Review $ARGUMENTS carefully.");
        let rendered_cmd = render_command_markdown(cmd).expect("render command");
        let reparsed_cmd = parse_command_markdown("review", &rendered_cmd).expect("reparse cmd");
        assert_eq!(reparsed_cmd.config, cmd.config);

        let skills = load_skills_from_dir(root).expect("load skills");
        let sec = skills.get("sec-audit").expect("sec-audit skill");
        assert_eq!(sec.autoinvoke, Some(false));
        let rendered_sec = render_skill_markdown(sec).expect("render sec skill");
        let reparsed_sec =
            parse_skill_markdown("sec-audit", &rendered_sec).expect("reparse sec skill");
        assert_eq!(reparsed_sec.autoinvoke, sec.autoinvoke);
        assert_eq!(reparsed_sec.content, sec.content);

        let quick = skills.get("quick").expect("quick skill");
        assert_eq!(quick.autoinvoke, Some(true));
        let rendered_quick = render_skill_markdown(quick).expect("render quick skill");
        let reparsed_quick =
            parse_skill_markdown("quick", &rendered_quick).expect("reparse quick skill");
        assert_eq!(reparsed_quick.autoinvoke, quick.autoinvoke);
    }
}
