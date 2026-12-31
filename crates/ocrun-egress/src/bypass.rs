//! Domain-scoped direct-bypass pattern normalization and host matching.

use std::net::{Ipv4Addr, Ipv6Addr};

/// A normalized, deduplicated, sorted set of direct-bypass host patterns.
///
/// Each entry is either:
/// - an exact lowercase host or IP literal (e.g., `api.bypassed.sh`, `127.0.0.1`, `::1`), or
/// - a subdomain suffix starting with `.` (e.g., `.bypassed.sh`), matching both the apex
///   (`bypassed.sh`) and any subdomain (`a.bypassed.sh`, `a.b.bypassed.sh`), while never matching
///   partial-label lookalikes (`evil-bypassed.sh`, `notbypassed.sh`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BypassList {
    patterns: Vec<String>,
}

impl BypassList {
    /// Normalizes and validates every input pattern, deduplicating and sorting the result.
    pub fn from_patterns<I, S>(raw: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut patterns = Vec::new();
        for item in raw {
            patterns.push(normalize_bypass_pattern(item.as_ref())?);
        }
        patterns.sort();
        patterns.dedup();
        Ok(Self { patterns })
    }

    /// Normalizes patterns best-effort, dropping invalid entries, then deduplicating and sorting.
    pub fn from_normalized(raw: Vec<String>) -> Self {
        let mut patterns: Vec<String> = raw
            .into_iter()
            .filter_map(|item| normalize_bypass_pattern(&item).ok())
            .collect();
        patterns.sort();
        patterns.dedup();
        Self { patterns }
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Returns `true` when `raw_host` matches any configured exact host or subdomain suffix.
    pub fn matches_host(&self, raw_host: &str) -> bool {
        let Some(host) = normalize_target_host(raw_host) else {
            return false;
        };
        self.matches_normalized(&host)
    }

    pub fn routes_directly(&self, raw_host: &str, opencode_only: bool) -> bool {
        let Some(host) = normalize_target_host(raw_host) else {
            return opencode_only;
        };
        self.matches_normalized(&host)
            || (opencode_only
                && host != "opencode.ai"
                && !host.ends_with(".opencode.ai")
                && !matches!(
                    host.as_str(),
                    "www.cloudflare.com" | "1.1.1.1" | "2606:4700:4700::1111"
                ))
    }

    fn matches_normalized(&self, host: &str) -> bool {
        self.patterns.iter().any(|pattern| {
            if let Some(suffix) = pattern.strip_prefix('.') {
                host == suffix || host.ends_with(pattern)
            } else {
                host == pattern
            }
        })
    }
}

/// Normalizes a runtime request target host for bypass matching (strips IPv6 brackets, lowercases
/// ASCII, and removes a single trailing FQDN dot).
pub fn normalize_target_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(trimmed);
    let lower = unbracketed.to_ascii_lowercase();
    let stripped = lower.strip_suffix('.').unwrap_or(&lower);
    if stripped.is_empty() || stripped.contains('.') && stripped.ends_with('.') {
        return None;
    }
    Some(
        stripped
            .parse::<Ipv6Addr>()
            .map_or_else(|_| stripped.to_owned(), |ip| ip.to_string()),
    )
}

/// Normalizes and strictly validates a user-supplied direct-bypass pattern.
///
/// Accepts exact hosts (`api.bypassed.sh`), subdomain wildcards (`*.bypassed.sh` -> `.bypassed.sh`),
/// suffix patterns (`.bypassed.sh`), bare IPv4/IPv6 literals (with or without brackets), and
/// `http://` / `https://` URLs without credentials (extracting only the host portion).
pub fn normalize_bypass_pattern(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("bypass pattern cannot be empty".into());
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("bypass pattern cannot contain whitespace or control characters".into());
    }

    let host_part = if let Some(rest) = strip_http_scheme(trimmed) {
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.contains('?') || authority.contains('#') {
            return Err("bypass URL cannot contain query strings or fragments in host".into());
        }
        if authority.contains('@') {
            return Err("bypass URL cannot contain credentials".into());
        }
        authority
    } else if trimmed.contains("://") {
        return Err("only http:// or https:// URLs are supported for bypass patterns".into());
    } else {
        if trimmed.contains('@')
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
        {
            return Err("bypass pattern cannot contain '@', '/', '?', or '#'".into());
        }
        trimmed
    };

    if host_part.is_empty() {
        return Err("bypass pattern host cannot be empty".into());
    }

    let lower = host_part.to_ascii_lowercase();
    let no_fqdn_dot = lower.strip_suffix('.').unwrap_or(&lower);
    if no_fqdn_dot.is_empty() || no_fqdn_dot == "*" || no_fqdn_dot == "." {
        return Err("bypass pattern cannot be empty, '*', or '.'".into());
    }
    if no_fqdn_dot.ends_with('.') {
        return Err("bypass pattern cannot end with repeated dots".into());
    }
    if no_fqdn_dot.contains("..") {
        return Err("bypass pattern cannot contain '..'".into());
    }

    if let Some(rest) = no_fqdn_dot.strip_prefix("*.") {
        validate_dns_host(rest)?;
        return Ok(format!(".{rest}"));
    }
    if no_fqdn_dot.contains('*') {
        return Err("wildcard '*' is only allowed as a leading '*.' prefix".into());
    }
    if let Some(rest) = no_fqdn_dot.strip_prefix('.') {
        validate_dns_host(rest)?;
        return Ok(format!(".{rest}"));
    }

    if let Some(inner) = no_fqdn_dot
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        return inner
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| format!("invalid IPv6 bypass literal '{raw}'"));
    }
    if no_fqdn_dot.contains(':') {
        return no_fqdn_dot
            .parse::<Ipv6Addr>()
            .map(|ip| ip.to_string())
            .map_err(|_| format!("bypass pattern cannot include a port ('{raw}')"));
    }
    if no_fqdn_dot.starts_with('-') {
        return Err("bypass pattern cannot start with '-'".into());
    }
    if no_fqdn_dot.parse::<Ipv4Addr>().is_ok() {
        return Ok(no_fqdn_dot.to_owned());
    }

    validate_dns_host(no_fqdn_dot)?;
    Ok(no_fqdn_dot.to_owned())
}

fn strip_http_scheme(input: &str) -> Option<&str> {
    if input.len() >= 7 && input[..7].eq_ignore_ascii_case("http://") {
        Some(&input[7..])
    } else if input.len() >= 8 && input[..8].eq_ignore_ascii_case("https://") {
        Some(&input[8..])
    } else {
        None
    }
}

fn validate_dns_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err("bypass hostname cannot be empty".into());
    }
    if host.len() > 253 {
        return Err("bypass hostname exceeds 253 characters".into());
    }
    if host.starts_with('.') || host.ends_with('.') || host.starts_with('-') {
        return Err(format!("invalid bypass hostname '{host}'"));
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Err(format!(
            "wildcard suffix cannot target an IPv4 address ('{host}')"
        ));
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("invalid DNS label in bypass hostname '{host}'"));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(format!("invalid DNS label in bypass hostname '{host}'"));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(format!(
                "bypass hostname contains invalid characters ('{host}')"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opencode_scope_routes_only_provider_and_trace_hosts_unless_bypassed() {
        let list = BypassList::default();
        for host in [
            "opencode.ai",
            "API.Opencode.AI.",
            "a.b.opencode.ai",
            "www.cloudflare.com",
            "1.1.1.1",
            "[2606:4700:4700::1111]",
            "2606:4700:4700:0:0:0:0:1111",
        ] {
            assert!(!list.routes_directly(host, true), "{host}");
        }
        for host in [
            "notopencode.ai",
            "opencode.ai.test",
            "api.openai.com",
            "chatgpt.com",
            "bypassed.sh",
            "mcp.example",
            "registry.npmjs.org",
            "api.cloudflare.com",
        ] {
            assert!(list.routes_directly(host, true), "{host}");
            assert!(!list.routes_directly(host, false), "{host}");
        }
        let list = BypassList::from_patterns([".opencode.ai", "1.1.1.1"]).unwrap();
        for scoped in [true, false] {
            assert!(list.routes_directly("api.opencode.ai", scoped));
            assert!(list.routes_directly("1.1.1.1", scoped));
        }
    }

    #[test]
    fn normalize_bypass_pattern_accepts_valid_and_rejects_invalid() {
        assert_eq!(
            normalize_bypass_pattern("  API.Bypassed.SH. ").unwrap(),
            "api.bypassed.sh"
        );
        assert_eq!(
            normalize_bypass_pattern("*.BYPASSED.SH.").unwrap(),
            ".bypassed.sh"
        );
        assert_eq!(
            normalize_bypass_pattern(".bypassed.sh").unwrap(),
            ".bypassed.sh"
        );
        assert_eq!(
            normalize_bypass_pattern("https://api.bypassed.sh/v1/chat").unwrap(),
            "api.bypassed.sh"
        );
        assert_eq!(
            normalize_bypass_pattern("http://localhost/").unwrap(),
            "localhost"
        );
        assert_eq!(normalize_bypass_pattern("127.0.0.1").unwrap(), "127.0.0.1");
        assert_eq!(normalize_bypass_pattern("[::1]").unwrap(), "::1");
        assert_eq!(
            normalize_bypass_pattern("2001:DB8::1").unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            normalize_bypass_pattern("https://[2001:DB8::1]/path").unwrap(),
            "2001:db8::1"
        );

        for bad in [
            "",
            "   ",
            "*",
            ".",
            "..",
            "a..b.sh",
            "example.com..",
            "foo*bar.sh",
            "api.bypassed.sh:443",
            "https://api.bypassed.sh:443/v1",
            "https://user:pass@api.bypassed.sh/",
            "ftp://api.bypassed.sh/",
            "api.bypassed.sh/path",
            "api.bypassed.sh?a=1",
            "api.bypassed.sh#frag",
            "bad host.sh",
            "bad\nhost.sh",
            "-leading.sh",
            "*.bad-.sh",
            "*.127.0.0.1",
            "*.::1",
            "bad_underscore.sh",
        ] {
            assert!(
                normalize_bypass_pattern(bad).is_err(),
                "expected reject for {bad:?}"
            );
        }
    }

    #[test]
    fn bypass_list_matches_exact_suffix_apex_nested_and_rejects_lookalikes() {
        let list = BypassList::from_patterns([
            "api.exact.sh",
            "*.BYPASSED.SH.",
            ".bypassed.sh",
            "localhost",
            "[::1]",
        ])
        .unwrap();
        assert_eq!(
            list.patterns(),
            &[".bypassed.sh", "::1", "api.exact.sh", "localhost"]
        );

        assert!(list.matches_host("api.exact.sh"));
        assert!(list.matches_host("API.EXACT.SH."));
        assert!(!list.matches_host("sub.api.exact.sh"));

        assert!(list.matches_host("bypassed.sh"));
        assert!(list.matches_host("a.bypassed.sh"));
        assert!(list.matches_host("a.b.bypassed.sh"));
        assert!(list.matches_host("A.B.BYPASSED.SH."));
        assert!(!list.matches_host("evil-bypassed.sh"));
        assert!(!list.matches_host("notbypassed.sh"));

        assert!(list.matches_host("LOCALHOST"));
        assert!(list.matches_host("[::1]"));
        assert!(list.matches_host("::1"));
        assert!(!list.matches_host("127.0.0.1"));
        assert!(!list.matches_host(""));
    }
}
