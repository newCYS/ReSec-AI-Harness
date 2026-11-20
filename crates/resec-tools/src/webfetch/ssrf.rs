//! SSRF validation and HTTP/HTTPS URL checks for [`super::WebFetchTool`].

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use tokio::net::lookup_host;
use url::{Host, Url};

use crate::error::{ErrorCode, ToolError};

/// Policy governing SSRF and network-boundary checks during `webfetch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct SsrfPolicy {
    /// Allow requests targeting link-local (`169.254.0.0/16`, `fe80::/10`) and
    /// cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`,
    /// `metadata.google.internal`, etc.) destinations. Defaults to `false`.
    pub allow_link_local: bool,
    /// Block loopback addresses (`127.0.0.0/8`, `::1`, `localhost`). Defaults to `false`
    /// so local servers and unit tests work out of the box unless locked down.
    pub block_loopback: bool,
    /// Block RFC 1918 / CGNAT / RFC 4193 private network addresses. Defaults to `false`.
    pub block_private: bool,
    /// Perform forward DNS resolution before connecting and reject domains that
    /// resolve to any blocked IP range. Defaults to `true`.
    pub dns_check: bool,
}

impl SsrfPolicy {
    /// Default policy: blocks link-local, unspecified, multicast, and cloud
    /// metadata hosts/IPs with DNS checking enabled, while allowing loopback.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            allow_link_local: false,
            block_loopback: false,
            block_private: false,
            dns_check: true,
        }
    }
}

/// Cloud metadata hostnames always blocked unless `allow_link_local` is true.
const METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
];

/// Strip any `#fragment`, validate that `raw_url` uses `http://` or `https://`,
/// and ensure no embedded userinfo credentials are present.
///
/// # Errors
///
/// Returns [`ToolError::invalid`] if the URL fails to parse, uses a non-HTTP
/// scheme, lacks a host, or includes username/password credentials.
pub fn assert_http_url(raw_url: &str) -> Result<Url, ToolError> {
    let without_fragment = raw_url.split('#').next().unwrap_or(raw_url).trim();
    if let Some((_, rest)) = without_fragment.split_once("://") {
        let authority = rest.split(['/', '?']).next().unwrap_or(rest);
        if authority.contains('@') {
            return Err(ToolError::invalid("URL must not include credentials"));
        }
    }

    let mut parsed = Url::parse(without_fragment)
        .map_err(|_| ToolError::invalid("URL must use http:// or https://"))?;

    match parsed.scheme() {
        "http" | "https" => {}
        _ => return Err(ToolError::invalid("URL must use http:// or https://")),
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ToolError::invalid("URL must not include credentials"));
    }

    if parsed.host_str().is_none() {
        return Err(ToolError::invalid("URL must include a valid host"));
    }

    parsed.set_fragment(None);
    Ok(parsed)
}

/// Returns `true` if `host` matches a known cloud metadata hostname (case-insensitive,
/// ignoring a trailing DNS root dot).
#[must_use]
pub fn is_blocked_metadata_host(host: &str) -> bool {
    let normalized = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    METADATA_HOSTS
        .iter()
        .any(|&blocked| normalized == blocked || normalized.ends_with(&format!(".{blocked}")))
}

/// Check whether `ip` is blocked under `policy`, returning a human-readable
/// reason if blocked.
#[must_use]
pub fn is_blocked_ssrf_ip(ip: IpAddr, policy: &SsrfPolicy) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => blocked_ipv4_reason(v4, *policy),
        IpAddr::V6(v6) => blocked_ipv6_reason(v6, *policy),
    }
}

fn blocked_ipv4_reason(v4: Ipv4Addr, policy: SsrfPolicy) -> Option<&'static str> {
    let octets = v4.octets();

    if policy.block_loopback && v4.is_loopback() {
        return Some("loopback address (127.0.0.0/8)");
    }

    if !policy.allow_link_local {
        if v4.is_link_local() {
            return Some("link-local / cloud metadata address (169.254.0.0/16)");
        }
        // Alibaba Cloud metadata endpoint sits in CGNAT space.
        if v4 == Ipv4Addr::new(100, 100, 100, 200) {
            return Some("cloud metadata address (100.100.100.200)");
        }
        // 0.0.0.0/8 ("this host on this network") routes to localhost on Linux.
        if octets[0] == 0 {
            return Some("unspecified network address (0.0.0.0/8)");
        }
        if v4.is_multicast() || v4.is_broadcast() {
            return Some("multicast or broadcast address");
        }
    }

    if policy.block_private {
        if v4.is_private() {
            return Some("private network address (RFC 1918)");
        }
        // Shared Address Space / CGNAT 100.64.0.0/10
        if octets[0] == 100 && (64..=127).contains(&octets[1]) {
            return Some("shared carrier-grade NAT address (100.64.0.0/10)");
        }
    }

    None
}

fn blocked_ipv6_reason(v6: Ipv6Addr, policy: SsrfPolicy) -> Option<&'static str> {
    if v6.is_loopback() {
        return policy.block_loopback.then_some("loopback address (::1)");
    }

    if v6.is_unspecified() {
        return (!policy.allow_link_local).then_some("unspecified IPv6 address (::)");
    }

    // Handle IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
    // addresses after ruling out `::` and `::1`.
    if let Some(mapped) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return blocked_ipv4_reason(mapped, policy);
    }

    let segments = v6.segments();

    if !policy.allow_link_local {
        // fe80::/10 link-local unicast
        if (segments[0] & 0xffc0) == 0xfe80 {
            return Some("IPv6 link-local address (fe80::/10)");
        }
        // AWS EC2 IPv6 IMDS endpoint fd00:ec2::254
        let aws_v6_imds = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
        if v6 == aws_v6_imds {
            return Some("AWS IPv6 metadata address (fd00:ec2::254)");
        }
        if v6.is_multicast() {
            return Some("IPv6 multicast address");
        }
    }

    if policy.block_private {
        // Unique Local Addresses fc00::/7
        if (segments[0] & 0xfe00) == 0xfc00 {
            return Some("IPv6 unique-local address (fc00::/7)");
        }
    }

    None
}

/// Validate a parsed HTTP(S) `url` against `policy`, checking literal IPv4/IPv6
/// hosts, metadata hostnames, and (when `policy.dns_check` is true) DNS results.
///
/// # Errors
///
/// Returns [`ToolError::no_permission`] if the target host or any resolved IP is
/// disallowed by `policy`.
pub async fn check_ssrf_url(url: &Url, policy: &SsrfPolicy) -> Result<(), ToolError> {
    let Some(host) = url.host() else {
        return Err(ToolError::invalid("URL must include a valid host"));
    };

    match host {
        Host::Ipv4(v4) => {
            if let Some(reason) = is_blocked_ssrf_ip(IpAddr::V4(v4), policy) {
                return Err(ToolError::no_permission(format!(
                    "Blocked request to {reason}: {v4}"
                )));
            }
        }
        Host::Ipv6(v6) => {
            if let Some(reason) = is_blocked_ssrf_ip(IpAddr::V6(v6), policy) {
                return Err(ToolError::no_permission(format!(
                    "Blocked request to {reason}: [{v6}]"
                )));
            }
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if policy.block_loopback && (lower == "localhost" || lower.ends_with(".localhost")) {
                return Err(ToolError::no_permission(format!(
                    "Blocked request to loopback host: {domain}"
                )));
            }
            if !policy.allow_link_local && is_blocked_metadata_host(domain) {
                return Err(ToolError::no_permission(format!(
                    "Blocked request to cloud metadata host: {domain}"
                )));
            }
            if policy.dns_check {
                let port = url.port_or_known_default().unwrap_or(80);
                let addrs = lookup_host((domain, port)).await.map_err(|err| {
                    ToolError::new(
                        ErrorCode::ProgramFailed,
                        format!("DNS resolution failed for {domain}: {err}"),
                    )
                })?;
                for addr in addrs {
                    if let Some(reason) = is_blocked_ssrf_ip(addr.ip(), policy) {
                        return Err(ToolError::no_permission(format!(
                            "Blocked request resolving {domain} to {reason} ({})",
                            addr.ip()
                        )));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Marker error returned by [`SsrfDnsResolver`] when DNS resolution produces a
/// destination forbidden by [`SsrfPolicy`].
#[derive(Debug, Clone)]
pub struct SsrfBlockedError(pub String);

impl fmt::Display for SsrfBlockedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsrfBlockedError {}

/// Connect-time [`reqwest::dns::Resolve`] validator enforcing [`SsrfPolicy`]
/// on resolved socket addresses to eliminate DNS-rebinding TOCTOU gaps.
#[derive(Debug, Clone, Copy)]
pub struct SsrfDnsResolver {
    policy: SsrfPolicy,
}

impl SsrfDnsResolver {
    /// Create a connect-time DNS resolver enforcing `policy`.
    #[must_use]
    pub const fn new(policy: SsrfPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SsrfDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        let policy = self.policy;
        Box::pin(async move {
            let trimmed = host.trim_matches(['[', ']']).trim_end_matches('.');
            let lower = trimmed.to_ascii_lowercase();
            if policy.block_loopback && (lower == "localhost" || lower.ends_with(".localhost")) {
                return Err(Box::new(SsrfBlockedError(format!(
                    "Blocked request to loopback host: {host}"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            if !policy.allow_link_local && is_blocked_metadata_host(&host) {
                return Err(Box::new(SsrfBlockedError(format!(
                    "Blocked request to cloud metadata host: {host}"
                )))
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let resolved: Vec<SocketAddr> = lookup_host((host.as_str(), 0)).await?.collect();
            if resolved.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("No addresses resolved for {host}"),
                )));
            }
            for addr in &resolved {
                if let Some(reason) = is_blocked_ssrf_ip(addr.ip(), &policy) {
                    return Err(Box::new(SsrfBlockedError(format!(
                        "Blocked request resolving {host} to {reason} ({})",
                        addr.ip()
                    )))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }

            Ok(Box::new(resolved.into_iter()) as Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assert_http_url_validates_scheme_creds_and_fragment() {
        let ok = assert_http_url("https://example.com/path?a=1#frag").unwrap();
        assert_eq!(ok.as_str(), "https://example.com/path?a=1");

        let http_ok = assert_http_url("http://127.0.0.1:8080/test#top").unwrap();
        assert_eq!(http_ok.as_str(), "http://127.0.0.1:8080/test");

        let bad_scheme = assert_http_url("ftp://example.com/file").unwrap_err();
        assert!(bad_scheme.to_string().contains("http:// or https://"));

        let file_scheme = assert_http_url("file:///etc/passwd").unwrap_err();
        assert!(file_scheme.to_string().contains("http:// or https://"));

        let user_only = assert_http_url("https://alice@example.com/").unwrap_err();
        assert!(user_only.to_string().contains("credentials"));

        let user_pass = assert_http_url("https://alice:secret@example.com/").unwrap_err();
        assert!(user_pass.to_string().contains("credentials"));

        let bare_at = assert_http_url("https://@example.com/").unwrap_err();
        assert!(bare_at.to_string().contains("credentials"));
    }

    #[tokio::test]
    async fn blocks_link_local_and_metadata_ips_and_hosts_by_default() {
        let policy = SsrfPolicy::new();

        for blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "http://169.254.0.1/",
            "http://2852039166/latest/meta-data/",
            "http://0xa9fea9fe/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://0.0.0.0:8080/",
            "http://[::]/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://metadata.google.internal./computeMetadata/v1/",
            "http://instance-data/latest/meta-data/",
        ] {
            let parsed = assert_http_url(blocked).unwrap();
            let err = check_ssrf_url(&parsed, &policy).await.unwrap_err();
            assert_eq!(err.code, crate::error::ErrorCode::NoPermission, "{blocked}");
        }
    }

    #[tokio::test]
    async fn allows_link_local_when_opted_in() {
        let policy = SsrfPolicy {
            allow_link_local: true,
            dns_check: false,
            ..SsrfPolicy::new()
        };
        let parsed = assert_http_url("http://169.254.169.254/latest/meta-data/").unwrap();
        check_ssrf_url(&parsed, &policy).await.unwrap();
    }

    #[tokio::test]
    async fn loopback_allowed_by_default_and_blocked_when_configured() {
        let default_policy = SsrfPolicy {
            dns_check: false,
            ..SsrfPolicy::new()
        };
        for local in [
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "http://localhost:3000/",
        ] {
            let parsed = assert_http_url(local).unwrap();
            check_ssrf_url(&parsed, &default_policy).await.unwrap();
        }

        let strict_policy = SsrfPolicy {
            block_loopback: true,
            block_private: true,
            dns_check: false,
            ..SsrfPolicy::new()
        };
        for blocked in [
            "http://127.0.0.1:8080/",
            "http://[::1]:8080/",
            "http://localhost:3000/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://[fc00::1]/",
        ] {
            let parsed = assert_http_url(blocked).unwrap();
            let err = check_ssrf_url(&parsed, &strict_policy).await.unwrap_err();
            assert_eq!(err.code, crate::error::ErrorCode::NoPermission, "{blocked}");
        }
    }

    #[tokio::test]
    async fn dns_resolver_blocks_metadata_hosts_and_enforces_loopback_policy() {
        use std::str::FromStr as _;

        let resolver = SsrfDnsResolver::new(SsrfPolicy::new());
        let meta = Name::from_str("metadata.google.internal").unwrap();
        let meta_err = resolver.resolve(meta).await.err().unwrap();
        assert!(meta_err.downcast_ref::<SsrfBlockedError>().is_some());

        let strict_resolver = SsrfDnsResolver::new(SsrfPolicy {
            block_loopback: true,
            ..SsrfPolicy::new()
        });
        let local = Name::from_str("localhost").unwrap();
        let local_err = strict_resolver.resolve(local).await.err().unwrap();
        assert!(local_err.downcast_ref::<SsrfBlockedError>().is_some());

        let allowed_local = Name::from_str("localhost").unwrap();
        let addrs: Vec<_> = resolver.resolve(allowed_local).await.unwrap().collect();
        assert!(!addrs.is_empty());
    }
}
