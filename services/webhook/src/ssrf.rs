//! SSRF protection for outbound webhook target URLs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;
use url::{Host, Url};

/// Errors returned when validating an outbound webhook target URL against SSRF rules.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    /// `allow_private_targets` was enabled in `prod`.
    #[error("allow_private_targets=true is forbidden when env=prod")]
    PrivateTargetsForbiddenInProd,

    /// URL failed syntactic parsing.
    #[error("invalid webhook URL: {0}")]
    InvalidUrl(String),

    /// Scheme is not `http` or `https`.
    #[error("unsupported webhook URL scheme '{0}' (expected http or https)")]
    UnsupportedScheme(String),

    /// URL lacks a host component.
    #[error("webhook URL missing host")]
    MissingHost,

    /// URL embeds credentials in userinfo.
    #[error("webhook URL must not include userinfo credentials")]
    UserInfoForbidden,

    /// Target host or resolved IP falls into a blocked internal/metadata range.
    #[error("webhook target '{0}' is blocked by SSRF policy")]
    BlockedTarget(String),
}

/// Validate `raw_url` syntactically and against SSRF host/IP restrictions.
///
/// Rejects `allow_private_targets == true` unconditionally when `env == "prod"`.
pub fn validate_target_url(
    raw_url: &str,
    env: &str,
    allow_private_targets: bool,
) -> Result<Url, SsrfError> {
    if env.trim().eq_ignore_ascii_case("prod") && allow_private_targets {
        return Err(SsrfError::PrivateTargetsForbiddenInProd);
    }

    let url = Url::parse(raw_url).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
    match url.scheme() {
        "http" | "https" => {}
        other => return Err(SsrfError::UnsupportedScheme(other.to_owned())),
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfError::UserInfoForbidden);
    }

    let host = url.host().ok_or(SsrfError::MissingHost)?;
    if allow_private_targets {
        return Ok(url);
    }

    match host {
        Host::Ipv4(ip) => {
            if is_forbidden_ipv4(ip) {
                return Err(SsrfError::BlockedTarget(ip.to_string()));
            }
        }
        Host::Ipv6(ip) => {
            if is_forbidden_ipv6(ip) {
                return Err(SsrfError::BlockedTarget(ip.to_string()));
            }
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if is_forbidden_domain(&lower) {
                return Err(SsrfError::BlockedTarget(domain.to_owned()));
            }
        }
    }

    Ok(url)
}

/// Resolve `url`'s host via DNS (when it is a domain name) and ensure no resolved address
/// belongs to a blocked private/loopback/link-local/ULA range.
pub async fn validate_resolved_addrs(
    url: &Url,
    allow_private_targets: bool,
) -> Result<(), SsrfError> {
    if allow_private_targets {
        return Ok(());
    }
    let Some(Host::Domain(domain)) = url.host() else {
        return Ok(());
    };
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((domain, port))
        .await
        .map_err(|e| SsrfError::InvalidUrl(format!("DNS lookup failed: {e}")))?;
    for addr in addrs {
        if is_forbidden_ip(addr.ip()) {
            return Err(SsrfError::BlockedTarget(addr.ip().to_string()));
        }
    }
    Ok(())
}

/// Return `true` if `ip` is loopback, private, link-local, ULA, multicast, unspecified, or reserved.
#[must_use]
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_domain(lower: &str) -> bool {
    lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower == "metadata"
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64;
    let is_benchmark = oct[0] == 198 && (oct[1] == 18 || oct[1] == 19);
    let is_reserved_future = oct[0] >= 240;

    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || is_cgnat
        || is_benchmark
        || is_reserved_future
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped_v4);
    }
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_metadata_loopback_private_and_ula_in_prod() {
        let blocked = [
            "http://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:8080/hook",
            "https://10.0.0.1/hook",
            "https://172.16.0.5/hook",
            "https://192.168.1.10/hook",
            "https://100.64.0.1/hook",
            "https://0.0.0.0/hook",
            "https://[::1]/hook",
            "https://[fc00::1]/hook",
            "https://[fd12:3456:789a::1]/hook",
            "https://[fe80::1]/hook",
            "https://[::ffff:169.254.169.254]/hook",
            "https://localhost/hook",
            "https://api.localhost/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "file:///etc/passwd",
        ];

        for raw in blocked {
            assert!(
                validate_target_url(raw, "prod", false).is_err(),
                "expected {raw} to be blocked in prod"
            );
        }
    }

    #[test]
    fn rejects_allow_private_targets_in_prod_even_for_public_urls() {
        let err =
            validate_target_url("https://webhooks.example.com/ekyc", "prod", true).unwrap_err();
        assert_eq!(err, SsrfError::PrivateTargetsForbiddenInProd);
    }

    #[test]
    fn allows_public_https_and_http_urls() {
        assert!(validate_target_url("https://webhooks.example.com/ekyc", "prod", false).is_ok());
        assert!(validate_target_url("http://93.184.216.34/hook", "prod", false).is_ok());
        assert!(validate_target_url("http://127.0.0.1:8081/hook", "dev", true).is_ok());
    }
}
