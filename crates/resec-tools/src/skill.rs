//! Skill discovery, YAML frontmatter parsing, companion file sampling, and
//! on-demand `skill` tool execution.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ToolError;
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

/// Maximum subdirectory traversal depth when scanning skill roots (`OpenCode` `SkillScan`).
pub const MAX_SKILL_SCAN_DEPTH: usize = 6;
/// Maximum number of companion files included in `<skill_files>` output.
pub const MAX_SAMPLED_SKILL_FILES: usize = 10;

const IGNORED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "target",
    "dist",
    "build",
];

const SKILL_DESCRIPTION: &str = "\
Load a specialized skill's instructions and resources into the current conversation when the task at hand matches its description.

The skill ID must match an available skill or a skill explicitly referenced by the user.";

/// Parameters accepted by [`SkillTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillParams {
    /// The ID of an available skill or a skill explicitly referenced by the user.
    pub id: String,
}

/// Discovered or registered skill metadata and markdown body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillInfo {
    /// Unique skill identifier.
    pub id: String,
    /// Display name (from frontmatter `name` or fallback to `id`).
    pub name: String,
    /// Optional concise trigger description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Whether automatic invocation by the model is allowed (`None` = default allow).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autoinvoke: Option<bool>,
    /// Source path on disk or virtual `skill://<id>` URI.
    pub path: String,
    /// Markdown instruction body (with YAML frontmatter stripped).
    pub content: String,
}

#[derive(Default)]
struct CatalogInner {
    skills: HashMap<String, SkillInfo>,
    virtual_files: HashMap<String, BTreeMap<String, String>>,
}

/// Thread-safe registry of discovered disk and virtual skills.
#[derive(Clone, Default)]
pub struct SkillCatalog {
    inner: Arc<Mutex<CatalogInner>>,
}

impl std::fmt::Debug for SkillCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let len = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .skills
            .len();
        f.debug_struct("SkillCatalog")
            .field("skill_count", &len)
            .finish()
    }
}

impl SkillCatalog {
    /// Create an empty [`SkillCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace a skill entry and optional virtual companion file map.
    pub fn add(&self, skill: SkillInfo, files: Option<BTreeMap<String, String>>) {
        let id = skill.id.clone();
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.skills.insert(id.clone(), skill);
        match files {
            Some(map) => {
                let filtered: BTreeMap<String, String> =
                    map.into_iter().filter(|(k, _)| k != "SKILL.md").collect();
                if filtered.is_empty() {
                    guard.virtual_files.remove(&id);
                } else {
                    guard.virtual_files.insert(id, filtered);
                }
            }
            None => {
                guard.virtual_files.remove(&id);
            }
        }
    }

    /// Fetch a registered skill by `id`.
    #[must_use]
    pub fn get(&self, id: &str) -> Option<SkillInfo> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .skills
            .get(id)
            .cloned()
    }

    /// Return sorted relative file names registered for a virtual skill, if any.
    #[must_use]
    pub fn virtual_file_names(&self, id: &str) -> Option<Vec<String>> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .virtual_files
            .get(id)
            .map(|m| m.keys().cloned().collect())
    }

    /// Return all registered skills sorted by `id`.
    #[must_use]
    pub fn list(&self) -> Vec<SkillInfo> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut items: Vec<SkillInfo> = guard.skills.values().cloned().collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    /// Scan a single skills root directory up to [`MAX_SKILL_SCAN_DEPTH`] and
    /// register all valid discovered skills.
    #[allow(clippy::must_use_candidate)]
    pub fn discover_root(&self, root: &Path) -> Vec<SkillInfo> {
        let files = scan_skill_root(root);
        let mut loaded = Vec::new();
        for filepath in files {
            let Ok(raw) = fs::read_to_string(&filepath) else {
                continue;
            };
            if let Some(info) = parse_skill_file(root, &filepath, &raw) {
                self.add(info.clone(), None);
                loaded.push(info);
            }
        }
        loaded
    }

    /// Discover workspace and user-level skills from `.claude/skills`,
    /// `.opencode/skills`, and `.resec/skills` (lowest to highest priority so
    /// project `.resec/skills` wins on ID collisions).
    #[allow(clippy::must_use_candidate)]
    pub fn discover_workspace(&self, cwd: &Path, home: Option<&Path>) -> Vec<SkillInfo> {
        let mut roots = Vec::new();
        let subdirs = [".claude/skills", ".opencode/skills", ".resec/skills"];

        if let Some(home_dir) = home {
            for rel in subdirs {
                roots.push(home_dir.join(rel));
            }
        }

        let mut ancestors: Vec<&Path> = cwd.ancestors().collect();
        ancestors.reverse();
        for dir in ancestors {
            if home.is_some_and(|h| h == dir) {
                continue;
            }
            for rel in subdirs {
                roots.push(dir.join(rel));
            }
        }

        let mut loaded = Vec::new();
        for root in roots {
            if root.is_dir() {
                loaded.extend(self.discover_root(&root));
            }
        }
        loaded
    }
}

fn scan_skill_root(root: &Path) -> Vec<PathBuf> {
    if !root.is_dir() {
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut queue = VecDeque::from([(root.to_path_buf(), 0usize)]);

    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };

        let mut child_dirs = Vec::new();
        let mut root_mds = Vec::new();
        let mut skill_md: Option<PathBuf> = None;

        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if name.starts_with('.') || IGNORED_DIRS.contains(&name.as_ref()) {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.is_file() {
                if name == "SKILL.md" {
                    skill_md = Some(path);
                } else if depth == 0 && name.ends_with(".md") {
                    root_mds.push(path);
                }
            } else if meta.is_dir() {
                child_dirs.push(path);
            }
        }

        if let Some(skill_file) = skill_md {
            found.push(skill_file);
            continue;
        }
        found.extend(root_mds);
        if depth < MAX_SKILL_SCAN_DEPTH {
            for sub in child_dirs {
                queue.push_back((sub, depth + 1));
            }
        }
    }

    found.sort();
    found
}

/// Parse a `SKILL.md` or top-level `<id>.md` skill file with YAML frontmatter.
/// Returns `None` if frontmatter delimiters are missing or empty.
#[must_use]
pub fn parse_skill_file(root_dir: &Path, filepath: &Path, raw: &str) -> Option<SkillInfo> {
    let normalized = raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(raw)
        .replace("\r\n", "\n");
    let after_open = normalized.strip_prefix("---\n")?;
    let close_pos = after_open.find("\n---")?;
    let yaml_block = &after_open[..close_pos];
    let after_close = &after_open[close_pos + 4..];
    let body = after_close
        .strip_prefix('\n')
        .unwrap_or(after_close)
        .to_string();

    let fm = parse_frontmatter(yaml_block);
    let is_top_level_named_md =
        filepath.parent() == Some(root_dir) && filepath.file_name() != Some(OsStr::new("SKILL.md"));
    let derived_id = if is_top_level_named_md {
        filepath.file_stem()?.to_string_lossy().into_owned()
    } else {
        filepath
            .parent()?
            .file_name()?
            .to_string_lossy()
            .into_owned()
    };
    if derived_id.is_empty() {
        return None;
    }

    let name = fm.name.unwrap_or_else(|| derived_id.clone());
    let autoinvoke = fm
        .resec_autoinvoke
        .or(fm.opencode_autoinvoke)
        .or_else(|| fm.disable_model_invocation.filter(|&d| d).map(|_| false));

    Some(SkillInfo {
        id: derived_id,
        name,
        description: fm.description,
        autoinvoke,
        path: filepath.to_string_lossy().into_owned(),
        content: body,
    })
}

#[derive(Default)]
struct FrontmatterFields {
    name: Option<String>,
    description: Option<String>,
    disable_model_invocation: Option<bool>,
    opencode_autoinvoke: Option<bool>,
    resec_autoinvoke: Option<bool>,
}

fn parse_frontmatter(yaml: &str) -> FrontmatterFields {
    let mut fields = FrontmatterFields::default();
    let lines: Vec<&str> = yaml.lines().collect();
    let mut i = 0usize;
    let mut in_metadata = false;

    while i < lines.len() {
        let line = lines[i];
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if indent == 0 {
            in_metadata = false;
            if trimmed == "metadata:" {
                in_metadata = true;
                i += 1;
                continue;
            }
            if let Some((key, val_raw)) = trimmed.split_once(':') {
                let key = key.trim();
                let val_trim = val_raw.trim();
                if matches!(val_trim, "|" | ">") && key == "description" {
                    let (block, next_i) = collect_indented_block(&lines, i + 1);
                    if !block.is_empty() {
                        fields.description = Some(block);
                    }
                    i = next_i;
                    continue;
                }
                let val = unquote_yaml_scalar(val_trim);
                match key {
                    "name" if !val.is_empty() => fields.name = Some(val),
                    "description" if !val.is_empty() => fields.description = Some(val),
                    "disable-model-invocation" => {
                        fields.disable_model_invocation = parse_yaml_bool(&val);
                    }
                    _ => {}
                }
            }
        } else if in_metadata {
            if let Some((key_raw, val_raw)) = trimmed.split_once(':') {
                let key = unquote_yaml_scalar(key_raw.trim());
                let val = unquote_yaml_scalar(val_raw.trim());
                match key.as_str() {
                    "opencode/autoinvoke" => fields.opencode_autoinvoke = parse_yaml_bool(&val),
                    "resec/autoinvoke" => fields.resec_autoinvoke = parse_yaml_bool(&val),
                    _ => {}
                }
            }
        }
        i += 1;
    }

    fields
}

fn collect_indented_block(lines: &[&str], start: usize) -> (String, usize) {
    let mut collected = Vec::new();
    let mut i = start;
    while i < lines.len() {
        let line = lines[i];
        if !line.trim().is_empty() && !line.starts_with(' ') && !line.starts_with('\t') {
            break;
        }
        collected.push(line.trim());
        i += 1;
    }
    (collected.join(" ").trim().to_string(), i)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        return raw[1..raw.len() - 1].to_string();
    }
    raw.to_string()
}

fn parse_yaml_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" | "1" => Some(true),
        "false" | "no" | "off" | "0" => Some(false),
        _ => None,
    }
}

/// Format a resolved skill and its sampled companion file list into model-facing
/// `<skill_content>` XML/Markdown and base directory string (`OpenCode` parity).
#[must_use]
pub fn format_skill_output(skill: &SkillInfo, files: &[String]) -> (String, String) {
    let directory = if skill.path.starts_with("skill://") {
        format!("skill://{}", skill.id)
    } else {
        Path::new(&skill.path)
            .parent()
            .map_or_else(String::new, |p| p.to_string_lossy().into_owned())
    };

    let mut lines = vec![
        format!("<skill_content name=\"{}\">", skill.name),
        format!("# Skill: {}", skill.name),
        String::new(),
        skill.content.trim().to_string(),
        String::new(),
        format!("Base directory for this skill: {directory}"),
        String::from(
            "Relative paths in this skill (e.g., scripts/, reference/) are relative to this base directory.",
        ),
        String::from("Note: file list is sampled."),
        String::new(),
        String::from("<skill_files>"),
    ];
    for file in files {
        lines.push(format!("<file>{file}</file>"));
    }
    lines.push(String::from("</skill_files>"));
    lines.push(String::from("</skill_content>"));

    (directory, lines.join("\n"))
}

fn sample_skill_files(skill: &SkillInfo, virtual_files: Option<&[String]>) -> Vec<String> {
    if skill.path.starts_with("skill://") {
        let mut names = virtual_files.unwrap_or(&[]).to_vec();
        names.retain(|f| f != "SKILL.md");
        names.sort();
        names.truncate(MAX_SAMPLED_SKILL_FILES);
        return names
            .into_iter()
            .map(|f| format!("skill://{}/{f}", skill.id))
            .collect();
    }

    let skill_path = Path::new(&skill.path);
    if skill_path.file_name() != Some(OsStr::new("SKILL.md")) {
        return Vec::new();
    }
    let Some(base_dir) = skill_path.parent() else {
        return Vec::new();
    };

    let mut collected = Vec::new();
    let mut queue = VecDeque::from([(base_dir.to_path_buf(), 0usize)]);
    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name_os = entry.file_name();
            let name = name_os.to_string_lossy();
            if IGNORED_DIRS.contains(&name.as_ref()) || name == ".DS_Store" {
                continue;
            }
            let path = entry.path();
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.is_file() {
                if path.file_name() != Some(OsStr::new("SKILL.md")) {
                    collected.push(path.to_string_lossy().into_owned());
                }
            } else if meta.is_dir() && depth < MAX_SKILL_SCAN_DEPTH {
                queue.push_back((path, depth + 1));
            }
        }
    }

    collected.sort();
    collected.truncate(MAX_SAMPLED_SKILL_FILES);
    collected
}

/// On-demand skill loader tool (`skill`).
#[derive(Debug, Clone, Default)]
pub struct SkillTool {
    catalog: SkillCatalog,
    home_dir: Option<PathBuf>,
}

impl SkillTool {
    /// Create a [`SkillTool`] with an empty [`SkillCatalog`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a [`SkillTool`] backed by an existing shared [`SkillCatalog`].
    #[must_use]
    pub const fn with_catalog(catalog: SkillCatalog) -> Self {
        Self {
            catalog,
            home_dir: None,
        }
    }

    /// Override the user home directory inspected during workspace skill discovery.
    #[must_use]
    pub fn with_home_dir(mut self, home: PathBuf) -> Self {
        self.home_dir = Some(home);
        self
    }

    /// Access the underlying [`SkillCatalog`].
    #[must_use]
    pub const fn catalog(&self) -> &SkillCatalog {
        &self.catalog
    }
}

impl Tool for SkillTool {
    fn id(&self) -> &'static str {
        "skill"
    }

    fn description(&self) -> &'static str {
        SKILL_DESCRIPTION
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<SkillParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: SkillParams = serde_json::from_value(args)
                .map_err(|err| ToolError::invalid(format!("Invalid skill arguments: {err}")))?;
            let id = params.id.trim();
            if id.is_empty() {
                return Err(ToolError::invalid("skill id must not be empty"));
            }

            let skill = if let Some(found) = self.catalog.get(id) {
                found
            } else {
                self.catalog
                    .discover_workspace(&ctx.cwd, self.home_dir.as_deref());
                self.catalog
                    .get(id)
                    .ok_or_else(|| ToolError::not_found(format!("Unable to load skill {id}")))?
            };

            let vfiles = self.catalog.virtual_file_names(&skill.id);
            let sampled = sample_skill_files(&skill, vfiles.as_deref());
            let (directory, content) = format_skill_output(&skill, &sampled);

            Ok(
                ToolOutput::text(content.clone()).with_details(serde_json::json!({
                    "name": skill.name,
                    "directory": directory,
                    "content": content,
                })),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use crate::error::ErrorCode;

    use super::*;

    fn test_ctx(cwd: &Path) -> ToolContext {
        ToolContext {
            cwd: cwd.to_path_buf(),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn parse_skill_file_handles_frontmatter_autoinvoke_and_disable_flag() {
        let root = Path::new("/skills");
        let filepath = root.join("security-audit/SKILL.md");
        let raw = "\
---
name: \"Security Audit\"
description: Audit APIs safely
disable-model-invocation: true
metadata:
  opencode/autoinvoke: true
---
Run OWASP checks first.
";
        let info = parse_skill_file(root, &filepath, raw).unwrap();
        assert_eq!(info.id, "security-audit");
        assert_eq!(info.name, "Security Audit");
        assert_eq!(info.description.as_deref(), Some("Audit APIs safely"));
        assert_eq!(info.autoinvoke, Some(true));
        assert_eq!(info.content.trim(), "Run OWASP checks first.");

        let hidden_raw = "---\ndisable-model-invocation: true\n---\nManual only";
        let hidden = parse_skill_file(root, &root.join("manual.md"), hidden_raw).unwrap();
        assert_eq!(hidden.id, "manual");
        assert_eq!(hidden.autoinvoke, Some(false));
    }

    #[tokio::test]
    async fn discovers_workspace_tiers_samples_up_to_10_files_and_handles_virtual_skills() {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let project = tmp.path().join("repo");

        // Claude tier skill overridden by .resec tier in project workspace
        let claude_dir = home.join(".claude/skills/recon");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(
            claude_dir.join("SKILL.md"),
            "---\nname: recon\ndescription: user tier\n---\nOld instructions",
        )
        .unwrap();

        let resec_dir = project.join(".resec/skills/recon");
        fs::create_dir_all(resec_dir.join("scripts")).unwrap();
        fs::write(
            resec_dir.join("SKILL.md"),
            "---\nname: recon\ndescription: project tier\n---\nProject recon steps",
        )
        .unwrap();
        for idx in 0..12 {
            fs::write(
                resec_dir.join(format!("scripts/helper_{idx:02}.py")),
                "print(1)\n",
            )
            .unwrap();
        }

        let tool = SkillTool::new().with_home_dir(home);
        let ctx = test_ctx(&project);

        let out = tool
            .run(&ctx, serde_json::json!({ "id": "recon" }))
            .await
            .unwrap();
        let text = out.first_text().unwrap();
        assert!(text.contains("<skill_content name=\"recon\">"));
        assert!(text.contains("Project recon steps"));
        assert_eq!(text.matches("<file>").count(), 10);
        assert!(!text.contains("SKILL.md</file>"));
        assert_eq!(out.details.as_ref().unwrap()["name"], "recon");

        // Register virtual skill:// entry
        let mut vfiles = BTreeMap::new();
        vfiles.insert("SKILL.md".into(), "ignored".into());
        vfiles.insert("scripts/run.sh".into(), "echo hi".into());
        tool.catalog().add(
            SkillInfo {
                id: "builtin-virt".into(),
                name: "builtin-virt".into(),
                description: None,
                autoinvoke: None,
                path: "skill://builtin-virt".into(),
                content: "Virtual body".into(),
            },
            Some(vfiles),
        );

        let vout = tool
            .run(&ctx, serde_json::json!({ "id": "builtin-virt" }))
            .await
            .unwrap();
        let vtext = vout.first_text().unwrap();
        assert!(vtext.contains("Base directory for this skill: skill://builtin-virt"));
        assert!(vtext.contains("<file>skill://builtin-virt/scripts/run.sh</file>"));

        let missing_err = tool
            .run(&ctx, serde_json::json!({ "id": "no-such-skill" }))
            .await
            .unwrap_err();
        assert_eq!(missing_err.code, ErrorCode::NotFound);

        let cancel_ctx = test_ctx(&project);
        cancel_ctx.cancel.cancel();
        let cancel_err = tool
            .run(&cancel_ctx, serde_json::json!({ "id": "recon" }))
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);
    }
}
