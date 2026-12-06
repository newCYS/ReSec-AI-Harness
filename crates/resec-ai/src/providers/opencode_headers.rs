//! Request headers required by `OpenCode` Zen (`opencode`) and `OpenCode` Go
//! (`opencode-go`) endpoints for sticky prompt-cache routing and agent attribution.

use crate::types::Model;

/// Returns whether the target model routes through an `OpenCode` Zen / Go endpoint.
pub(crate) fn is_opencode_model(model: &Model) -> bool {
    model.provider == "opencode"
        || model.provider == "opencode-go"
        || model.base_url.contains("opencode.ai")
}

/// Injects `x-opencode-session`, `x-opencode-request`, and a `User-Agent` when routing
/// through `OpenCode` Zen / Go without overriding caller-supplied values.
pub(crate) fn apply_opencode_headers(
    model: &Model,
    session_id: Option<&str>,
    headers: &mut Vec<(String, String)>,
) {
    if !is_opencode_model(model) {
        return;
    }
    let effective_session = session_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map_or_else(
            || {
                format!(
                    "resec-ses-{:016x}{:016x}",
                    rand::random::<u64>(),
                    rand::random::<u64>()
                )
            },
            ToString::to_string,
        );
    if !has_header(headers, "x-opencode-session") {
        headers.push(("x-opencode-session".into(), effective_session));
    }
    if !has_header(headers, "x-opencode-request") {
        let request_id = format!(
            "resec-req-{:016x}{:016x}",
            rand::random::<u64>(),
            rand::random::<u64>()
        );
        headers.push(("x-opencode-request".into(), request_id));
    }
    if !has_header(headers, "user-agent") {
        headers.push((
            "User-Agent".into(),
            format!("resec-ai/{}", env!("CARGO_PKG_VERSION")),
        ));
    }
}

fn has_header(headers: &[(String, String)], name: &str) -> bool {
    headers
        .iter()
        .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::{apply_opencode_headers, is_opencode_model};
    use crate::types::{zero_model_cost, Model, ModelInput};

    fn sample_model(provider: &str, base_url: &str) -> Model {
        Model {
            id: "deepseek-v4-flash".into(),
            name: "DeepSeek V4 Flash".into(),
            api: "openai-completions".into(),
            provider: provider.into(),
            base_url: base_url.into(),
            reasoning: true,
            thinking_level_map: None,
            input: vec![ModelInput::Text],
            cost: zero_model_cost(),
            context_window: 128_000,
            max_tokens: 16_384,
            max_tokens_explicit: false,
            featured: None,
            headers: None,
            compat: None,
        }
    }

    fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    #[test]
    fn injects_opencode_headers_for_zen_go_and_custom_opencode_url() {
        for (provider, base_url) in [
            ("opencode", "https://opencode.ai/zen/v1"),
            ("opencode-go", "https://opencode.ai/zen/go/v1"),
            ("custom-proxy", "https://opencode.ai/zen/v1"),
        ] {
            let model = sample_model(provider, base_url);
            assert!(is_opencode_model(&model));
            let mut headers = Vec::new();
            apply_opencode_headers(&model, Some("sess-abc-123"), &mut headers);
            assert_eq!(header(&headers, "x-opencode-session"), Some("sess-abc-123"));
            let req = header(&headers, "x-opencode-request").expect("x-opencode-request present");
            assert!(req.starts_with("resec-req-"), "unexpected req id: {req}");
            let ua = header(&headers, "user-agent").expect("User-Agent present");
            assert!(ua.starts_with("resec-ai/"), "unexpected user-agent: {ua}");
        }
    }

    #[test]
    fn generates_fallback_session_header_when_session_id_missing_or_blank() {
        let model = sample_model("opencode-go", "https://opencode.ai/zen/go/v1");
        for missing in [None, Some(""), Some("   ")] {
            let mut headers = Vec::new();
            apply_opencode_headers(&model, missing, &mut headers);
            let session =
                header(&headers, "x-opencode-session").expect("fallback x-opencode-session");
            assert!(
                session.starts_with("resec-ses-"),
                "unexpected session: {session}"
            );
        }
    }

    #[test]
    fn leaves_non_opencode_providers_untouched() {
        for (provider, base_url) in [
            ("openai", "https://api.openai.com/v1"),
            ("anthropic", "https://api.anthropic.com"),
            ("google", "https://generativelanguage.googleapis.com/v1beta"),
            ("prime-inference", "https://api.pinference.ai/api/v1"),
        ] {
            let model = sample_model(provider, base_url);
            assert!(!is_opencode_model(&model));
            let mut headers = Vec::new();
            apply_opencode_headers(&model, Some("sess-1"), &mut headers);
            assert!(
                headers.is_empty(),
                "unexpected headers for {provider}: {headers:?}"
            );
        }
    }

    #[test]
    fn preserves_caller_supplied_session_and_user_agent_without_duplication() {
        let model = sample_model("opencode", "https://opencode.ai/zen/v1");
        let mut headers = vec![
            ("X-OpenCode-Session".into(), "caller-session".into()),
            ("User-Agent".into(), "custom-agent/2.0".into()),
        ];
        apply_opencode_headers(&model, Some("override-ignored"), &mut headers);
        assert_eq!(
            header(&headers, "x-opencode-session"),
            Some("caller-session")
        );
        assert_eq!(header(&headers, "user-agent"), Some("custom-agent/2.0"));
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-opencode-session"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
                .count(),
            1
        );
    }
}
