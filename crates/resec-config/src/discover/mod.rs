//! Layered configuration discovery (`managed < global < project < $RESEC_CONFIG < inline env`),
//! `.opencode`/`.resec` compatibility directories, `{env:VAR}` / `{file:path}` substitution,
//! and debounced file watching.

pub mod merge;
pub mod variable;
pub mod watch;

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::{parse_config_value, ConfigSchemaError, ConfigWarning, ResecConfig};

pub use merge::{merge_layer_values, normalize_raw_layer_json, ConfigLayerKind, ConfigLayerSource};
pub use variable::{strip_jsonc, substitute_variables};
pub use watch::{start_config_watcher, ConfigReloadEvent, ConfigWatcherHandle};

/// Recognized config filenames in ascending same-directory precedence.
pub const CONFIG_FILE_NAMES: &[&str] = &[
    "opencode.json",
    "opencode.jsonc",
    "resec.json",
    "resec.jsonc",
];

/// Controls where [`discover_and_load`] searches for configuration sources.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct DiscoveryOptions {
    pub cwd: PathBuf,
    pub home_dir: Option<PathBuf>,
    pub global_config_dir: Option<PathBuf>,
    pub system_config_dir: Option<PathBuf>,
    pub include_system: bool,
    pub include_global: bool,
    pub include_project: bool,
    pub include_claude: bool,
    pub explicit_file: Option<PathBuf>,
    pub inline_content: Option<String>,
    pub env: BTreeMap<String, String>,
}

impl DiscoveryOptions {
    /// Construct deterministic discovery options for `cwd` with empty environment overrides
    /// (suitable for isolated tests).
    #[must_use]
    pub fn new(cwd: impl AsRef<Path>) -> Self {
        Self {
            cwd: cwd.as_ref().to_path_buf(),
            home_dir: None,
            global_config_dir: None,
            system_config_dir: None,
            include_system: true,
            include_global: true,
            include_project: true,
            include_claude: true,
            explicit_file: None,
            inline_content: None,
            env: BTreeMap::new(),
        }
    }

    /// Construct discovery options seeded from the current process environment.
    #[must_use]
    pub fn from_process_env(cwd: impl AsRef<Path>) -> Self {
        let env: BTreeMap<String, String> = std::env::vars().collect();
        let home_dir = env
            .get("HOME")
            .or_else(|| env.get("USERPROFILE"))
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mut opts = Self::new(cwd);
        opts.home_dir = home_dir;
        opts.env = env;
        opts
    }

    /// Override the user home directory (`~`).
    #[must_use]
    pub fn with_home_dir(mut self, home: impl AsRef<Path>) -> Self {
        self.home_dir = Some(home.as_ref().to_path_buf());
        self
    }

    /// Override the global config base directory (defaults to `<home>/.config`).
    #[must_use]
    pub fn with_global_config_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.global_config_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Override the system/managed config root directory.
    #[must_use]
    pub fn with_system_config_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.system_config_dir = Some(dir.as_ref().to_path_buf());
        self.include_system = true;
        self
    }

    /// Enable or disable system/managed discovery.
    #[must_use]
    pub const fn with_include_system(mut self, include: bool) -> Self {
        self.include_system = include;
        self
    }

    /// Enable or disable global (`~/.config/...`, `~/.claude`, `~/.agents`) discovery.
    #[must_use]
    pub const fn with_include_global(mut self, include: bool) -> Self {
        self.include_global = include;
        self
    }

    /// Enable or disable project ancestor walk up to the git root.
    #[must_use]
    pub const fn with_include_project(mut self, include: bool) -> Self {
        self.include_project = include;
        self
    }

    /// Override explicit config file path (`$RESEC_CONFIG` / `$OPENCODE_CONFIG`).
    #[must_use]
    pub fn with_explicit_file(mut self, file: impl AsRef<Path>) -> Self {
        self.explicit_file = Some(file.as_ref().to_path_buf());
        self
    }

    /// Override inline JSON/JSONC config content (`$RESEC_CONFIG_CONTENT`).
    #[must_use]
    pub fn with_inline_content(mut self, content: impl Into<String>) -> Self {
        self.inline_content = Some(content.into());
        self
    }

    /// Set environment variables visible to discovery and `{env:VAR}` substitution.
    #[must_use]
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }
}

/// Discovered `.resec` / `.opencode`, `.claude`, and `.agents` compatibility roots.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DiscoveredRoots {
    pub resec_dirs: Vec<PathBuf>,
    pub claude_dirs: Vec<PathBuf>,
    pub agents_dirs: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_root: Option<PathBuf>,
}

/// Resolved configuration plus provenance layers, compatibility roots, and diagnostics.
#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveredConfig {
    pub config: ResecConfig,
    pub layers: Vec<ConfigLayerSource>,
    pub roots: DiscoveredRoots,
    pub warnings: Vec<ConfigWarning>,
}

struct DiscoveredPaths {
    managed_files: Vec<PathBuf>,
    global_files: Vec<PathBuf>,
    project_files: Vec<PathBuf>,
    explicit_file: Option<PathBuf>,
    watch_paths: Vec<PathBuf>,
    roots: DiscoveredRoots,
}

/// Discover config file candidates, compatibility roots, and watch targets.
#[must_use]
pub fn discover_watch_paths(options: &DiscoveryOptions) -> Vec<PathBuf> {
    discover_paths(options).watch_paths
}

/// Discover, load, substitute `{env:...}` / `{file:...}`, merge, and validate config layers.
///
/// Layer precedence (lowest to highest):
/// `Managed (system)` < `Global (~/.config/{opencode,resec})` < `Project (git root -> cwd)`
/// < `$RESEC_CONFIG` (`$OPENCODE_CONFIG`) < `$RESEC_CONFIG_CONTENT` (`$OPENCODE_CONFIG_CONTENT`).
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if a discovered config source contains invalid JSON or
/// violates typed schema constraints.
pub fn discover_and_load(
    options: &DiscoveryOptions,
) -> Result<DiscoveredConfig, ConfigSchemaError> {
    let paths = discover_paths(options);
    let home = effective_home(options);
    let mut layers = Vec::new();
    let mut warnings = Vec::new();

    for path in &paths.managed_files {
        load_file_layer(
            ConfigLayerKind::Managed,
            path,
            home.as_deref(),
            &options.env,
            &mut layers,
            &mut warnings,
        )?;
    }

    for path in &paths.global_files {
        load_file_layer(
            ConfigLayerKind::Global,
            path,
            home.as_deref(),
            &options.env,
            &mut layers,
            &mut warnings,
        )?;
    }

    for path in &paths.project_files {
        load_file_layer(
            ConfigLayerKind::Project,
            path,
            home.as_deref(),
            &options.env,
            &mut layers,
            &mut warnings,
        )?;
    }

    if let Some(ref explicit) = paths.explicit_file {
        if explicit.is_file() {
            load_file_layer(
                ConfigLayerKind::ExplicitFile,
                explicit,
                home.as_deref(),
                &options.env,
                &mut layers,
                &mut warnings,
            )?;
        } else {
            let msg = format!(
                "Configured config file path does not exist: {}",
                explicit.display()
            );
            tracing::warn!(path = %explicit.display(), "{msg}");
            warnings.push(ConfigWarning {
                path: String::from("$RESEC_CONFIG"),
                message: msg,
            });
        }
    }

    if let Some(inline_text) = effective_inline_content(options) {
        let (substituted, sub_warnings) =
            substitute_variables(&inline_text, &options.cwd, home.as_deref(), &options.env);
        warnings.extend(sub_warnings);
        let stripped = strip_jsonc(&substituted);
        let value: Value = serde_json::from_str(&stripped)?;
        if !value.is_object() {
            return Err(ConfigSchemaError::RootNotObject);
        }
        layers.push(ConfigLayerSource {
            kind: ConfigLayerKind::InlineEnv,
            source: String::from("env:RESEC_CONFIG_CONTENT"),
            path: None,
            value,
        });
    }

    let merged = merge_layer_values(&layers)?;
    let (config, schema_warnings) = parse_config_value(merged)?;
    warnings.extend(schema_warnings);

    Ok(DiscoveredConfig {
        config,
        layers,
        roots: paths.roots,
        warnings,
    })
}

fn load_file_layer(
    kind: ConfigLayerKind,
    path: &Path,
    home: Option<&Path>,
    env: &BTreeMap<String, String>,
    layers: &mut Vec<ConfigLayerSource>,
    warnings: &mut Vec<ConfigWarning>,
) -> Result<(), ConfigSchemaError> {
    let raw = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            let msg = format!("Unreadable config file {}: {err}", path.display());
            tracing::warn!(path = %path.display(), "{msg}");
            warnings.push(ConfigWarning {
                path: path.display().to_string(),
                message: msg,
            });
            return Ok(());
        }
    };

    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let (substituted, sub_warnings) = substitute_variables(&raw, base_dir, home, env);
    warnings.extend(sub_warnings);
    let stripped = strip_jsonc(&substituted);
    let value: Value = serde_json::from_str(&stripped)?;
    if !value.is_object() {
        return Err(ConfigSchemaError::RootNotObject);
    }

    layers.push(ConfigLayerSource {
        kind,
        source: path.display().to_string(),
        path: Some(path.to_path_buf()),
        value,
    });
    Ok(())
}

fn discover_paths(options: &DiscoveryOptions) -> DiscoveredPaths {
    let home = effective_home(options);
    let global_dir = effective_global_dir(options, home.as_deref());
    let mut watch_set: Vec<PathBuf> = Vec::new();
    let mut managed_files = Vec::new();
    let mut global_files = Vec::new();
    let mut project_files = Vec::new();
    let mut roots = DiscoveredRoots::default();
    let mut excluded_dirs: HashSet<PathBuf> = HashSet::new();
    let mut excluded_prefixes: Vec<PathBuf> = Vec::new();

    collect_system_files(
        options,
        &mut managed_files,
        &mut excluded_dirs,
        &mut excluded_prefixes,
        &mut watch_set,
    );

    collect_global_files(
        options,
        home.as_deref(),
        global_dir.as_deref(),
        &mut global_files,
        &mut roots,
        &mut excluded_dirs,
        &mut excluded_prefixes,
        &mut watch_set,
    );

    if options.include_project {
        collect_project_sources(
            options,
            &excluded_dirs,
            &excluded_prefixes,
            &mut project_files,
            &mut roots,
            &mut watch_set,
        );
    }

    let explicit_file = effective_explicit_file(options);
    if let Some(ref f) = explicit_file {
        watch_set.push(f.clone());
    }

    let watch_paths = dedup_paths(watch_set);
    DiscoveredPaths {
        managed_files: dedup_existing_files(managed_files),
        global_files: dedup_existing_files(global_files),
        project_files: dedup_existing_files(project_files),
        explicit_file,
        watch_paths,
        roots,
    }
}

fn collect_system_files(
    options: &DiscoveryOptions,
    managed_files: &mut Vec<PathBuf>,
    excluded_dirs: &mut HashSet<PathBuf>,
    excluded_prefixes: &mut Vec<PathBuf>,
    watch_set: &mut Vec<PathBuf>,
) {
    let sys_dirs: Vec<PathBuf> = if let Some(ref custom) = options.system_config_dir {
        vec![custom.clone()]
    } else {
        default_system_dirs(&options.env)
    };

    for sys in sys_dirs {
        insert_canonical(&sys, excluded_dirs);
        if options.system_config_dir.is_some() {
            excluded_prefixes.push(canonical_or_raw(&sys));
        }
        for sub in ["opencode", "resec"] {
            let sub_dir = sys.join(sub);
            insert_canonical(&sub_dir, excluded_dirs);
            excluded_prefixes.push(canonical_or_raw(&sub_dir));
            if options.include_system {
                append_dir_candidates(&sub_dir, managed_files, watch_set);
            }
        }
        if options.include_system && options.system_config_dir.is_some() {
            append_dir_candidates(&sys, managed_files, watch_set);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_global_files(
    options: &DiscoveryOptions,
    home: Option<&Path>,
    global_dir: Option<&Path>,
    global_files: &mut Vec<PathBuf>,
    roots: &mut DiscoveredRoots,
    excluded_dirs: &mut HashSet<PathBuf>,
    excluded_prefixes: &mut Vec<PathBuf>,
    watch_set: &mut Vec<PathBuf>,
) {
    if let Some(gdir) = global_dir {
        insert_canonical(gdir, excluded_dirs);
        for sub in ["opencode", "resec"] {
            let candidate_dir = gdir.join(sub);
            insert_canonical(&candidate_dir, excluded_dirs);
            excluded_prefixes.push(canonical_or_raw(&candidate_dir));
            if options.include_global {
                append_dir_candidates(&candidate_dir, global_files, watch_set);
                if candidate_dir.is_dir() {
                    roots.resec_dirs.push(candidate_dir);
                }
            }
        }
    }

    if let Some(h) = home {
        for sub in [".opencode", ".resec", ".agents", ".claude"] {
            let dot = h.join(sub);
            insert_canonical(&dot, excluded_dirs);
            excluded_prefixes.push(canonical_or_raw(&dot));
            if !options.include_global {
                continue;
            }
            match sub {
                ".opencode" | ".resec" => {
                    watch_set.push(dot.clone());
                    if dot.is_dir() {
                        roots.resec_dirs.push(dot);
                    }
                }
                ".agents" => {
                    watch_set.push(dot.clone());
                    if dot.is_dir() {
                        roots.agents_dirs.push(dot);
                    }
                }
                ".claude" if options.include_claude => {
                    watch_set.push(dot.clone());
                    if dot.is_dir() {
                        roots.claude_dirs.push(dot);
                    }
                }
                _ => {}
            }
        }
    }
}

fn is_path_excluded(
    path: &Path,
    excluded_dirs: &HashSet<PathBuf>,
    excluded_prefixes: &[PathBuf],
) -> bool {
    let canon = canonical_or_raw(path);
    excluded_dirs.contains(&canon)
        || excluded_prefixes
            .iter()
            .any(|prefix| canon == *prefix || canon.starts_with(prefix))
}

fn collect_project_sources(
    options: &DiscoveryOptions,
    excluded_dirs: &HashSet<PathBuf>,
    excluded_prefixes: &[PathBuf],
    project_files: &mut Vec<PathBuf>,
    roots: &mut DiscoveredRoots,
    watch_set: &mut Vec<PathBuf>,
) {
    let abs_cwd = if options.cwd.is_absolute() {
        options.cwd.clone()
    } else {
        std::env::current_dir().map_or_else(|_| options.cwd.clone(), |cur| cur.join(&options.cwd))
    };

    let mut ancestors = Vec::new();
    for anc in abs_cwd.ancestors() {
        if anc.as_os_str().is_empty() {
            continue;
        }
        ancestors.push(anc.to_path_buf());
        if anc.join(".git").exists() {
            roots.git_root = Some(anc.to_path_buf());
            break;
        }
    }
    ancestors.reverse();

    for dir in ancestors {
        if is_path_excluded(&dir, excluded_dirs, excluded_prefixes) {
            continue;
        }
        for name in ["opencode.json", "opencode.jsonc"] {
            let p = dir.join(name);
            watch_set.push(p.clone());
            project_files.push(p);
        }
        let opencode_dot = dir.join(".opencode");
        if !is_path_excluded(&opencode_dot, excluded_dirs, excluded_prefixes) {
            for name in ["opencode.json", "opencode.jsonc"] {
                let p = opencode_dot.join(name);
                watch_set.push(p.clone());
                project_files.push(p);
            }
            watch_set.push(opencode_dot.clone());
            if opencode_dot.is_dir() {
                roots.resec_dirs.push(opencode_dot);
            }
        }
        for name in ["resec.json", "resec.jsonc"] {
            let p = dir.join(name);
            watch_set.push(p.clone());
            project_files.push(p);
        }
        let resec_dot = dir.join(".resec");
        if !is_path_excluded(&resec_dot, excluded_dirs, excluded_prefixes) {
            for name in ["resec.json", "resec.jsonc"] {
                let p = resec_dot.join(name);
                watch_set.push(p.clone());
                project_files.push(p);
            }
            watch_set.push(resec_dot.clone());
            if resec_dot.is_dir() {
                roots.resec_dirs.push(resec_dot);
            }
        }

        if options.include_claude {
            let cd = dir.join(".claude");
            if !is_path_excluded(&cd, excluded_dirs, excluded_prefixes) {
                watch_set.push(cd.clone());
                if cd.is_dir() {
                    roots.claude_dirs.push(cd);
                }
            }
        }
        let ad = dir.join(".agents");
        if !is_path_excluded(&ad, excluded_dirs, excluded_prefixes) {
            watch_set.push(ad.clone());
            if ad.is_dir() {
                roots.agents_dirs.push(ad);
            }
        }
    }
}

fn append_dir_candidates(dir: &Path, out_files: &mut Vec<PathBuf>, watch_set: &mut Vec<PathBuf>) {
    watch_set.push(dir.to_path_buf());
    for name in CONFIG_FILE_NAMES {
        let p = dir.join(name);
        watch_set.push(p.clone());
        out_files.push(p);
    }
}

fn default_system_dirs(env: &BTreeMap<String, String>) -> Vec<PathBuf> {
    if cfg!(target_os = "macos") {
        vec![PathBuf::from("/Library/Application Support")]
    } else if cfg!(windows) {
        let base = env
            .get("ProgramData")
            .filter(|s| !s.is_empty())
            .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        vec![base]
    } else {
        vec![PathBuf::from("/etc")]
    }
}

fn effective_home(options: &DiscoveryOptions) -> Option<PathBuf> {
    options.home_dir.clone().or_else(|| {
        options
            .env
            .get("HOME")
            .or_else(|| options.env.get("USERPROFILE"))
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    })
}

fn effective_global_dir(options: &DiscoveryOptions, home: Option<&Path>) -> Option<PathBuf> {
    options.global_config_dir.clone().or_else(|| {
        options
            .env
            .get("XDG_CONFIG_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.map(|h| h.join(".config")))
    })
}

fn effective_explicit_file(options: &DiscoveryOptions) -> Option<PathBuf> {
    let raw = options.explicit_file.clone().or_else(|| {
        options
            .env
            .get("RESEC_CONFIG")
            .or_else(|| options.env.get("OPENCODE_CONFIG"))
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    })?;
    Some(if raw.is_absolute() {
        raw
    } else {
        options.cwd.join(raw)
    })
}

fn effective_inline_content(options: &DiscoveryOptions) -> Option<String> {
    options
        .inline_content
        .clone()
        .or_else(|| {
            options
                .env
                .get("RESEC_CONFIG_CONTENT")
                .or_else(|| options.env.get("OPENCODE_CONFIG_CONTENT"))
                .cloned()
        })
        .filter(|s| !s.trim().is_empty())
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn insert_canonical(path: &Path, set: &mut HashSet<PathBuf>) {
    set.insert(path.to_path_buf());
    if let Ok(canon) = std::fs::canonicalize(path) {
        set.insert(canon);
    }
}

fn dedup_existing_files(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for path in paths {
        if !path.is_file() {
            continue;
        }
        let key = canonical_or_raw(&path);
        if seen.insert(key) {
            out.push(path);
        }
    }
    out
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for path in paths {
        if seen.insert(path.clone()) {
            out.push(path);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::Duration;

    use serde_json::json;
    use tempfile::tempdir;

    use super::*;
    use crate::schema::{AutoupdateMode, McpServerConfig, ShareMode};

    #[test]
    fn layered_precedence_merge_order_and_roots() {
        let root = tempdir().expect("tempdir");
        let sys_dir = root.path().join("sys");
        let home_dir = root.path().join("home");
        let global_dir = home_dir.join(".config");
        let outer = root.path().join("outside");
        let repo = outer.join("repo");
        let sub = repo.join("packages").join("app");

        fs::create_dir_all(sys_dir.join("resec")).expect("sys");
        fs::create_dir_all(global_dir.join("resec")).expect("global resec");
        fs::create_dir_all(global_dir.join("opencode")).expect("global opencode");
        fs::create_dir_all(home_dir.join(".claude")).expect("global claude");
        fs::create_dir_all(repo.join(".git")).expect(".git");
        fs::create_dir_all(repo.join(".opencode")).expect(".opencode");
        fs::create_dir_all(sub.join(".resec")).expect(".resec");
        fs::create_dir_all(sub.join(".claude")).expect("project claude");

        // Outside git root: must NOT be discovered.
        fs::write(outer.join("resec.json"), r#"{"theme":"leaked-parent"}"#).expect("outer");

        // Managed (lowest)
        fs::write(
            sys_dir.join("resec").join("resec.json"),
            r#"{"theme":"managed","shell":"/bin/sh","instructions":["MANAGED.md"]}"#,
        )
        .expect("managed");

        // Global: resec.json overrides opencode.json
        fs::write(
            global_dir.join("opencode").join("opencode.json"),
            r#"{"theme":"global-oc","username":"alice"}"#,
        )
        .expect("global oc");
        fs::write(
            global_dir.join("resec").join("resec.json"),
            r#"{"theme":"global-resec","instructions":["GLOBAL.md"]}"#,
        )
        .expect("global resec");

        // Project git root opencode.json -> subdir .resec/resec.json
        fs::write(
            repo.join(".opencode").join("opencode.json"),
            r#"{"theme":"repo-oc","autoupdate":false,"instructions":["REPO.md"]}"#,
        )
        .expect("repo oc");
        fs::write(
            sub.join(".resec").join("resec.jsonc"),
            "{// project sub overrides\n\"theme\": \"sub-resec\", \"mcp\": {\"srv\": {\"type\": \"local\", \"command\": [\"echo\"], \"enabled\": true}}, }",
        )
        .expect("sub resec");

        // $RESEC_CONFIG explicit file
        let explicit = root.path().join("override.json");
        fs::write(
            &explicit,
            r#"{"theme":"explicit-file","instructions":["EXPLICIT.md"]}"#,
        )
        .expect("explicit");

        let mut env = BTreeMap::new();
        env.insert(
            String::from("RESEC_CONFIG"),
            explicit.to_string_lossy().into_owned(),
        );
        env.insert(
            String::from("RESEC_CONFIG_CONTENT"),
            r#"{"theme":"inline-env","share":"auto"}"#.to_string(),
        );

        let opts = DiscoveryOptions::new(&sub)
            .with_home_dir(&home_dir)
            .with_global_config_dir(&global_dir)
            .with_system_config_dir(&sys_dir)
            .with_env(env);

        let discovered = discover_and_load(&opts).expect("discover_and_load");
        assert_eq!(discovered.config.theme.as_deref(), Some("inline-env"));
        assert_eq!(discovered.config.shell.as_deref(), Some("/bin/sh"));
        assert_eq!(discovered.config.username.as_deref(), Some("alice"));
        assert_eq!(discovered.config.autoupdate, Some(AutoupdateMode::Disable));
        // Share disabled enforced (D6) with warning.
        assert_eq!(discovered.config.share, ShareMode::Disabled);
        assert!(discovered.warnings.iter().any(|w| w.path == "$.share"));

        // Concatenated unique instructions in layer order, parent outside .git excluded.
        assert_eq!(
            discovered.config.instructions,
            vec!["MANAGED.md", "GLOBAL.md", "REPO.md", "EXPLICIT.md"]
        );
        assert_eq!(discovered.roots.git_root.as_deref(), Some(repo.as_path()));
        assert!(discovered
            .roots
            .resec_dirs
            .contains(&repo.join(".opencode")));
        assert!(discovered.roots.resec_dirs.contains(&sub.join(".resec")));
        assert!(discovered
            .roots
            .claude_dirs
            .contains(&home_dir.join(".claude")));
        assert!(discovered.roots.claude_dirs.contains(&sub.join(".claude")));

        let srv = discovered
            .config
            .mcp
            .as_ref()
            .and_then(|m| m.servers().get("srv"))
            .expect("mcp srv");
        assert!(matches!(srv, McpServerConfig::Local { .. }));
        assert!(!srv.is_disabled());
    }

    #[test]
    fn substitutes_env_file_windows_paths_and_skips_comments() {
        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("proj");
        fs::create_dir_all(home.join("secrets")).expect("home secrets");
        fs::create_dir_all(project.join("secrets")).expect("proj secrets");
        fs::write(
            project.join("secrets").join("api.txt"),
            "  sk-local-123  \n",
        )
        .expect("local secret");
        fs::write(home.join("secrets").join("home.txt"), "sk-home-456\n").expect("home secret");

        let mut env = BTreeMap::new();
        env.insert(
            String::from("WIN_SHELL"),
            String::from(r"C:\Tools\pwsh.exe"),
        );
        env.insert(String::from("THEME_NAME"), String::from("gruvbox"));

        let raw = r#"{
            // comment referencing {file:secrets/nonexistent_commented.txt} must not warn
            /* block comment */
            "shell": "{env:WIN_SHELL}",
            "theme": "{env:THEME_NAME}",
            "provider": {
                "openai": { "apiKey": "{file:secrets/api.txt}", "name": "{file:~/secrets/home.txt}" },
                "missing": { "apiKey": "{file:secrets/missing.txt}" }
            },
        }"#;

        let (sub_text, warnings) = substitute_variables(raw, &project, Some(&home), &env);
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].path, "{file:secrets/missing.txt}");

        let stripped = strip_jsonc(&sub_text);
        let parsed: Value =
            serde_json::from_str(&stripped).expect("valid JSON after JSONC + env escape");
        assert_eq!(parsed["shell"], json!(r"C:\Tools\pwsh.exe"));
        assert_eq!(parsed["theme"], json!("gruvbox"));
        assert_eq!(
            parsed["provider"]["openai"]["apiKey"],
            json!("sk-local-123")
        );
        assert_eq!(parsed["provider"]["openai"]["name"], json!("sk-home-456"));
        assert_eq!(parsed["provider"]["missing"]["apiKey"], json!(""));
    }

    #[tokio::test]
    async fn watcher_debounces_edits_into_reload_event() {
        let dir = tempdir().expect("tempdir");
        let proj = dir.path().join("proj");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        let cfg_path = proj.join("resec.json");
        fs::write(&cfg_path, r#"{"theme":"v1"}"#).expect("seed resec.json");

        let opts = DiscoveryOptions::new(&proj)
            .with_include_system(false)
            .with_include_global(false);
        let handle =
            start_config_watcher(opts, Duration::from_millis(80), Duration::from_millis(15))
                .expect("start watcher");
        let mut rx = handle.subscribe();

        tokio::time::sleep(Duration::from_millis(30)).await;
        fs::write(&cfg_path, r#"{"theme":"v2"}"#).expect("edit 1");
        tokio::time::sleep(Duration::from_millis(20)).await;
        fs::write(&cfg_path, r#"{"theme":"v3"}"#).expect("edit 2");

        let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("reload event within timeout")
            .expect("broadcast recv ok");
        assert_eq!(ev.config.config.theme.as_deref(), Some("v3"));
        assert!(ev.changed_paths.iter().any(|p| p == &cfg_path));

        handle.shutdown().await;
    }

    #[test]
    fn excludes_global_and_system_dirs_even_when_disabled_in_home_cwd() {
        let dir = tempdir().expect("tempdir");
        let sys_dir = dir.path().join("sys");
        let home = dir.path().join("home");
        let work = home.join("workspace");
        // Put .git at the tempdir root so the ancestor walk crosses `home` cleanly
        // without ascending onto the host filesystem above tempdir.
        fs::create_dir_all(dir.path().join(".git")).expect("tempdir root .git");
        fs::create_dir_all(sys_dir.join("resec")).expect("sys");
        fs::create_dir_all(home.join(".opencode")).expect("home .opencode");
        fs::create_dir_all(home.join(".resec")).expect("home .resec");
        fs::create_dir_all(home.join(".claude")).expect("home .claude");
        fs::create_dir_all(home.join(".agents")).expect("home .agents");
        fs::create_dir_all(home.join(".config").join("resec")).expect("global config");
        fs::create_dir_all(&work).expect("work");

        fs::write(
            home.join(".opencode").join("opencode.json"),
            r#"{"theme":"leaked-home-opencode"}"#,
        )
        .expect("home opencode");
        fs::write(
            home.join(".resec").join("resec.json"),
            r#"{"theme":"leaked-home-resec"}"#,
        )
        .expect("home resec");
        fs::write(
            home.join(".config").join("resec").join("resec.json"),
            r#"{"theme":"leaked-global"}"#,
        )
        .expect("global resec");
        fs::write(
            sys_dir.join("resec").join("resec.json"),
            r#"{"theme":"leaked-sys"}"#,
        )
        .expect("sys resec");

        let opts_in_work = DiscoveryOptions::new(&work)
            .with_home_dir(&home)
            .with_system_config_dir(&sys_dir)
            .with_include_global(false)
            .with_include_system(false);
        let loaded = discover_and_load(&opts_in_work).expect("discover without global");
        assert!(loaded.config.theme.is_none());
        assert!(loaded.roots.resec_dirs.is_empty());
        assert!(loaded.roots.claude_dirs.is_empty());
        assert!(loaded.roots.agents_dirs.is_empty());

        let opts_in_global = DiscoveryOptions::new(home.join(".config").join("resec"))
            .with_home_dir(&home)
            .with_system_config_dir(&sys_dir)
            .with_include_global(false)
            .with_include_system(false);
        let loaded_global_cwd = discover_and_load(&opts_in_global).expect("global cwd skipped");
        assert!(loaded_global_cwd.layers.is_empty());
    }

    #[test]
    fn permission_merge_preserves_scalar_fallback_and_rejects_invalid_mixed_or_array_root() {
        let dir = tempdir().expect("tempdir");
        let sys_dir = dir.path().join("sys");
        let proj = dir.path().join("proj");
        fs::create_dir_all(sys_dir.join("resec")).expect("sys");
        fs::create_dir_all(proj.join(".git")).expect(".git");

        fs::write(
            sys_dir.join("resec").join("resec.json"),
            r#"{
                "permission": { "shell": "deny" },
                "agent": { "sec": { "permissions": { "read": "allow" } } }
            }"#,
        )
        .expect("base layer");
        fs::write(
            proj.join("resec.json"),
            r#"{
                "permission": { "shell": { "git status": "allow" } },
                "agent": { "sec": { "permission": { "edit": "ask" } } }
            }"#,
        )
        .expect("overlay layer");

        let opts = DiscoveryOptions::new(&proj)
            .with_system_config_dir(&sys_dir)
            .with_include_global(false);
        let loaded = discover_and_load(&opts).expect("merge succeeds");
        let rules = loaded
            .config
            .permission
            .expect("merged permission")
            .to_rules();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, "shell");
        assert_eq!(rules[0].resource, "*");
        assert_eq!(rules[0].effect, crate::schema::PermissionEffect::Deny);
        assert_eq!(rules[1].action, "shell");
        assert_eq!(rules[1].resource, "git status");
        assert_eq!(rules[1].effect, crate::schema::PermissionEffect::Allow);

        let sec_rules = loaded
            .config
            .agent
            .get("sec")
            .and_then(|a| a.permission.as_ref())
            .expect("agent sec permission")
            .to_rules();
        assert_eq!(sec_rules.len(), 2);

        // Invalid mixed permission shape must surface error, not swallow it.
        fs::write(
            proj.join("resec.json"),
            r#"{"permission": { "question": { "*": "allow" } }}"#,
        )
        .expect("invalid mixed base/overlay");
        let bad_opts = DiscoveryOptions::new(&proj)
            .with_system_config_dir(&sys_dir)
            .with_include_global(false)
            .with_inline_content(
                r#"{"permission": [{"action":"read","resource":"*","effect":"allow"}]}"#,
            );
        assert!(discover_and_load(&bad_opts).is_err());

        // Non-object root layer must fail cleanly.
        let array_opts = DiscoveryOptions::new(&proj)
            .with_include_system(false)
            .with_include_global(false)
            .with_include_project(false)
            .with_inline_content("[]");
        assert!(matches!(
            discover_and_load(&array_opts),
            Err(ConfigSchemaError::RootNotObject)
        ));
    }
}
