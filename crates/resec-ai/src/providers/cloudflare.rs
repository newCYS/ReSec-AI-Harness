//! Cloudflare Workers AI and AI Gateway base URL template resolution.

/// Resolve `{CLOUDFLARE_ACCOUNT_ID}` and `{CLOUDFLARE_GATEWAY_ID}` placeholders in a
/// provider base URL from environment variables.
pub(crate) fn resolve_cloudflare_base_url(base_url: &str) -> Result<String, String> {
    let account_id = std::env::var("CLOUDFLARE_ACCOUNT_ID").ok();
    let gateway_id = std::env::var("CLOUDFLARE_GATEWAY_ID").ok();
    resolve_cloudflare_base_url_with(base_url, account_id.as_deref(), gateway_id.as_deref())
}

pub(crate) fn resolve_cloudflare_base_url_with(
    base_url: &str,
    account_id: Option<&str>,
    gateway_id: Option<&str>,
) -> Result<String, String> {
    let mut resolved = base_url.to_string();
    if resolved.contains("{CLOUDFLARE_ACCOUNT_ID}") {
        let value = account_id
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "Cloudflare base URL requires CLOUDFLARE_ACCOUNT_ID to be set.".to_string()
            })?;
        resolved = resolved.replace("{CLOUDFLARE_ACCOUNT_ID}", value);
    }
    if resolved.contains("{CLOUDFLARE_GATEWAY_ID}") {
        let value = gateway_id
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                "Cloudflare AI Gateway base URL requires CLOUDFLARE_GATEWAY_ID to be set."
                    .to_string()
            })?;
        resolved = resolved.replace("{CLOUDFLARE_GATEWAY_ID}", value);
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_workers_ai_account_placeholder() {
        let url = resolve_cloudflare_base_url_with(
            "https://api.cloudflare.com/client/v4/accounts/{CLOUDFLARE_ACCOUNT_ID}/ai/v1",
            Some("acct-123"),
            None,
        )
        .unwrap();
        assert_eq!(
            url,
            "https://api.cloudflare.com/client/v4/accounts/acct-123/ai/v1"
        );
    }

    #[test]
    fn resolves_ai_gateway_placeholders() {
        let url = resolve_cloudflare_base_url_with(
            "https://gateway.ai.cloudflare.com/v1/{CLOUDFLARE_ACCOUNT_ID}/{CLOUDFLARE_GATEWAY_ID}/anthropic",
            Some("acct-123"),
            Some("gw-456"),
        )
        .unwrap();
        assert_eq!(
            url,
            "https://gateway.ai.cloudflare.com/v1/acct-123/gw-456/anthropic"
        );
    }

    #[test]
    fn errors_when_required_cloudflare_env_is_missing() {
        let missing_acct = resolve_cloudflare_base_url_with(
            "https://api.cloudflare.com/client/v4/accounts/{CLOUDFLARE_ACCOUNT_ID}/ai/v1",
            None,
            None,
        )
        .unwrap_err();
        assert!(missing_acct.contains("CLOUDFLARE_ACCOUNT_ID"));

        let missing_gw = resolve_cloudflare_base_url_with(
            "https://gateway.ai.cloudflare.com/v1/{CLOUDFLARE_ACCOUNT_ID}/{CLOUDFLARE_GATEWAY_ID}/openai",
            Some("acct-123"),
            Some("   "),
        )
        .unwrap_err();
        assert!(missing_gw.contains("CLOUDFLARE_GATEWAY_ID"));
    }

    #[test]
    fn non_cloudflare_urls_pass_through() {
        let url =
            resolve_cloudflare_base_url_with("https://api.openai.com/v1", None, None).unwrap();
        assert_eq!(url, "https://api.openai.com/v1");
    }
}
