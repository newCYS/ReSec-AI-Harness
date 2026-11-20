//! Provider Base-URL Presets as data (`OpenRouter`, Ollama, LM Studio, `vLLM`, Generic `OpenAI`, etc.).
//!
//! Presets are loaded from the declarative data catalog `presets.json` ("data, not code"),
//! providing default endpoints, environment variable keys, URL normalization rules,
//! and standard headers.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::types::{Model, StreamOptions};

/// A declarative provider preset defining default connection parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderPreset {
    /// Provider identifier (e.g. "openrouter", "ollama", "vllm").
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// The wire API implementation name (e.g. "openai-completions").
    pub api: String,
    /// Default base URL for the provider.
    pub default_base_url: String,
    /// Primary environment variable name for API key authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_var: Option<String>,
    /// Whether an API key is required (e.g. false for local Ollama/LM Studio).
    #[serde(default)]
    pub requires_api_key: bool,
    /// Default headers attached to requests (e.g. `OpenRouter` attribution headers).
    #[serde(default)]
    pub default_headers: HashMap<String, String>,
    /// Suffixes stripped during URL normalization to reach canonical base (e.g. "/v1", "/api").
    #[serde(default)]
    pub strip_path_suffixes: Vec<String>,
    /// Alternative aliases mapping to this preset.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// Optional description of the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl ProviderPreset {
    /// Normalize a user-supplied or default base URL according to the preset's rules.
    #[must_use]
    pub fn normalize_url(&self, raw_url: Option<&str>) -> String {
        let Some(url) = raw_url.map(str::trim).filter(|s| !s.is_empty()) else {
            return self.default_base_url.clone();
        };

        let mut cleaned = url.trim_end_matches('/').to_string();

        // Strip any recognized suffix to reach origin/root
        for suffix in &self.strip_path_suffixes {
            let trimmed_suffix = suffix.trim_end_matches('/');
            if cleaned.ends_with(trimmed_suffix) {
                cleaned = cleaned[..cleaned.len() - trimmed_suffix.len()]
                    .trim_end_matches('/')
                    .to_string();
            }
        }

        // If default base URL specifies a path segment (e.g. /v1, /openai/v1), ensure it
        if let Ok(default_parsed) = url::Url::parse(&self.default_base_url) {
            let default_path = default_parsed.path().trim_end_matches('/');
            if !default_path.is_empty() && !cleaned.ends_with(default_path) {
                return format!("{cleaned}{default_path}");
            }
        }

        cleaned
    }

    /// Apply preset configuration to a [`Model`].
    pub fn apply_to_model(&self, model: &mut Model) {
        model.api.clone_from(&self.api);
        if model.base_url.trim().is_empty() {
            model.base_url.clone_from(&self.default_base_url);
        } else {
            model.base_url = self.normalize_url(Some(&model.base_url));
        }

        if !self.default_headers.is_empty() {
            let headers = model.headers.get_or_insert_with(BTreeMap::new);
            for (k, v) in &self.default_headers {
                headers.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }

    /// Apply preset default headers to [`StreamOptions`].
    pub fn apply_to_options(&self, options: &mut StreamOptions) {
        if !self.default_headers.is_empty() {
            let headers = options.headers.get_or_insert_with(HashMap::new);
            for (k, v) in &self.default_headers {
                headers.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }
}

static PRESETS: OnceLock<Vec<ProviderPreset>> = OnceLock::new();

/// Retrieve all declarative provider presets loaded from `presets.json`.
///
/// # Panics
///
/// Panics if the embedded `presets.json` is not valid JSON.
#[must_use]
pub fn all_presets() -> &'static [ProviderPreset] {
    PRESETS.get_or_init(|| {
        let data = include_str!("presets.json");
        serde_json::from_str(data).expect("Valid presets.json data")
    })
}

/// Find a provider preset by ID or alias (case-insensitive).
#[must_use]
pub fn find_preset(id_or_alias: &str) -> Option<&'static ProviderPreset> {
    let trimmed = id_or_alias.trim();
    all_presets().iter().find(|p| {
        p.id.eq_ignore_ascii_case(trimmed)
            || p.aliases.iter().any(|a| a.eq_ignore_ascii_case(trimmed))
    })
}

/// Resolve the canonical base URL for a given preset ID and optional user-supplied base URL.
#[must_use]
pub fn resolve_preset_base_url(id_or_alias: &str, user_url: Option<&str>) -> Option<String> {
    find_preset(id_or_alias).map(|preset| preset.normalize_url(user_url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_presets_loads_successfully() {
        let presets = all_presets();
        assert!(presets.len() >= 5);
        assert!(presets.iter().any(|p| p.id == "openrouter"));
        assert!(presets.iter().any(|p| p.id == "ollama"));
        assert!(presets.iter().any(|p| p.id == "lmstudio"));
        assert!(presets.iter().any(|p| p.id == "vllm"));
        assert!(presets.iter().any(|p| p.id == "generic-openai"));
    }

    #[test]
    fn test_find_preset_by_id_and_alias() {
        assert_eq!(find_preset("openrouter").unwrap().name, "OpenRouter");
        assert_eq!(find_preset("open-router").unwrap().id, "openrouter");

        assert_eq!(find_preset("ollama").unwrap().name, "Ollama");
        assert_eq!(find_preset("ollama-local").unwrap().id, "ollama");

        assert_eq!(find_preset("lmstudio").unwrap().name, "LM Studio");
        assert_eq!(find_preset("lm-studio").unwrap().id, "lmstudio");

        assert_eq!(find_preset("vllm").unwrap().name, "vLLM");
        assert_eq!(find_preset("vllm-local").unwrap().id, "vllm");

        assert_eq!(
            find_preset("generic-openai").unwrap().name,
            "OpenAI Compatible"
        );
        assert_eq!(
            find_preset("openai-compatible").unwrap().id,
            "generic-openai"
        );
    }

    #[test]
    fn test_openrouter_preset_headers_and_url() {
        let preset = find_preset("openrouter").unwrap();
        assert_eq!(preset.default_base_url, "https://openrouter.ai/api/v1");
        assert_eq!(preset.env_var.as_deref(), Some("OPENROUTER_API_KEY"));
        assert!(preset.requires_api_key);
        assert_eq!(
            preset.default_headers.get("HTTP-Referer").unwrap(),
            "https://resec.ai"
        );
        assert_eq!(preset.default_headers.get("X-Title").unwrap(), "ReSec AI");

        assert_eq!(preset.normalize_url(None), "https://openrouter.ai/api/v1");
        assert_eq!(
            preset.normalize_url(Some("https://openrouter.ai/api/v1")),
            "https://openrouter.ai/api/v1"
        );
    }

    #[test]
    fn test_ollama_url_normalization() {
        let preset = find_preset("ollama").unwrap();
        assert_eq!(preset.default_base_url, "http://127.0.0.1:11434/v1");
        assert!(!preset.requires_api_key);

        // Strips /v1 then adds canonical /v1
        assert_eq!(
            preset.normalize_url(Some("http://localhost:11434")),
            "http://localhost:11434/v1"
        );
        assert_eq!(
            preset.normalize_url(Some("http://127.0.0.1:11434/")),
            "http://127.0.0.1:11434/v1"
        );
        assert_eq!(
            preset.normalize_url(Some("http://localhost:11434/v1")),
            "http://localhost:11434/v1"
        );
        assert_eq!(
            preset.normalize_url(Some("http://localhost:11434/api")),
            "http://localhost:11434/v1"
        );
    }

    #[test]
    fn test_lmstudio_url_normalization() {
        let preset = find_preset("lmstudio").unwrap();
        assert_eq!(preset.default_base_url, "http://127.0.0.1:1234/v1");
        assert!(!preset.requires_api_key);

        assert_eq!(
            preset.normalize_url(Some("http://localhost:1234")),
            "http://localhost:1234/v1"
        );
        assert_eq!(
            preset.normalize_url(Some("http://127.0.0.1:1234/api/v1")),
            "http://127.0.0.1:1234/v1"
        );
        assert_eq!(
            preset.normalize_url(Some("http://127.0.0.1:1234/v1")),
            "http://127.0.0.1:1234/v1"
        );
    }

    #[test]
    fn test_vllm_url_normalization() {
        let preset = find_preset("vllm").unwrap();
        assert_eq!(preset.default_base_url, "http://127.0.0.1:8000/v1");
        assert!(!preset.requires_api_key);

        assert_eq!(
            preset.normalize_url(Some("http://192.168.1.50:8000")),
            "http://192.168.1.50:8000/v1"
        );
        assert_eq!(
            preset.normalize_url(Some("http://192.168.1.50:8000/v1")),
            "http://192.168.1.50:8000/v1"
        );
    }

    #[test]
    fn test_apply_preset_to_model_and_options() {
        let preset = find_preset("openrouter").unwrap();
        let mut model = Model {
            id: "meta-llama/llama-3.3-70b-instruct".into(),
            name: "Llama 3.3 70B".into(),
            api: String::new(),
            provider: "openrouter".into(),
            base_url: String::new(),
            reasoning: false,
            thinking_level_map: None,
            input: vec![crate::types::ModelInput::Text],
            cost: crate::types::zero_model_cost(),
            context_window: 131_072,
            max_tokens: 8192,
            max_tokens_explicit: false,
            featured: None,
            headers: None,
            compat: None,
        };

        preset.apply_to_model(&mut model);
        assert_eq!(model.api, "openai-completions");
        assert_eq!(model.base_url, "https://openrouter.ai/api/v1");
        assert_eq!(
            model.headers.as_ref().unwrap().get("HTTP-Referer").unwrap(),
            "https://resec.ai"
        );

        let mut options = StreamOptions::default();
        preset.apply_to_options(&mut options);
        assert_eq!(
            options.headers.as_ref().unwrap().get("X-Title").unwrap(),
            "ReSec AI"
        );
    }
}
