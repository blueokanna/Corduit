//! Domain-rule pattern matching, on the string side.
//!
//! Plain `fake-ip-filter` suffixes match the domain and all its subdomains.
//!
//! | Written | Means |
//! |---|---|
//! | `+.example.com` | `example.com` and its subdomains |
//! | `*.example.com` | the same thing, in the glob spelling |
//! | `.example.com` | the same, in the leading-dot spelling |
//! | `example.com` | the same, written bare |
//!
//! Bare suffixes retain Corduit's `fake-ip-filter` semantics. RecurseX
//! [`recurse_x::pattern::DomainPattern`] treats bare names as exact in
//! `hosts` and `nameserver-policy`. TUN uses the parsed wire name for those
//! matches and for embedded wildcard labels.

/// Shared by fake-IP exclusions and DNS upstream selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum DomainSelector<'a> {
    RuleSet(&'a str),
    GeoSite(&'a str),
}

impl<'a> DomainSelector<'a> {
    pub(crate) fn parse(entry: &'a str) -> Result<Option<Self>, &'static str> {
        let Some((kind, name)) = entry.trim().split_once(':') else {
            return Ok(None);
        };
        let name = name.trim();
        let rule = match kind {
            "rule-set" => Self::RuleSet(name),
            "geosite" => Self::GeoSite(name),
            _ => return Ok(None),
        };
        if name.is_empty() || name.len() > 255 || name.chars().any(char::is_control) {
            return Err("invalid rule-set or geosite name");
        }
        Ok(Some(rule))
    }
}

/// Keep the same order for equally specific RecurseX pins in both resolvers.
pub(crate) fn host_key(pattern: &str) -> String {
    pattern.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Whole-host patterns are distinct from bare Fake-IP suffixes and from
/// RecurseX label wildcards. Keep that distinction in exported profiles.
pub(crate) const HOST_GLOB: &str = "host-glob:";
pub(crate) const MAX_HOST_GLOBS: usize = 128;
/// A DNS policy can contain many names sharing one resolver group. An
/// explicit ordinal preserves first-match order through unordered maps.
pub(crate) const MAX_ORDERED_DNS: usize = 256;

/// Return the native key for a whole-name pattern when it has an equivalent
/// RecurseX spelling. Keep embedded globs in a separate namespace.
pub(crate) fn dns_policy_key(pattern: &str) -> String {
    if !pattern.contains(['*', '?']) {
        pattern.to_owned()
    } else if let Some(base) = pattern.strip_prefix("*.")
        && !base.contains(['*', '?'])
    {
        format!("*.*.{base}")
    } else {
        format!("{HOST_GLOB}{pattern}")
    }
}

pub(crate) fn ordered_dns_selector(value: &str) -> Result<Option<(u16, String)>, &'static str> {
    let Some(entry) = value.trim().strip_prefix(HOST_GLOB) else {
        return Ok(None);
    };
    let (index, pattern) = entry.split_once(':').ok_or("missing DNS policy ordinal")?;
    let index = index
        .parse::<u16>()
        .ok()
        .filter(|&n| n > 0 && index.bytes().all(|c| c.is_ascii_digit()))
        .ok_or("invalid DNS policy ordinal")?;
    Ok(Some((index, dns_policy_pattern(pattern)?)))
}

pub(crate) fn dns_policy_pattern(value: &str) -> Result<String, &'static str> {
    let pattern = dns_glob(value)?;
    if !pattern.bytes().any(|c| c.is_ascii_alphanumeric())
        || pattern
            .trim_start_matches("*.")
            .parse::<std::net::IpAddr>()
            .is_ok()
    {
        return Err("expected a specific DNS pattern");
    }
    Ok(pattern)
}

pub(crate) fn filter_glob(entry: &str, count: &mut usize) -> Result<Option<String>, &'static str> {
    let Some(pattern) = entry.trim().strip_prefix(HOST_GLOB) else {
        return Ok(None);
    };
    if *count >= MAX_HOST_GLOBS {
        return Err("too many whole-host patterns");
    }
    *count += 1;
    dns_glob(pattern).map(Some)
}

pub(crate) fn host_glob(pattern: &str) -> Result<String, &'static str> {
    if pattern.contains('_') {
        return Err("invalid whole-host pattern");
    }
    dns_glob(pattern)
}

/// DNS service labels such as `_msdcs` are legal in DNS queries. Keep
/// these out of the separate HTTP authority and system proxy grammars.
pub(crate) fn dns_glob(pattern: &str) -> Result<String, &'static str> {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);
    if pattern.len() > 253
        || pattern.contains("**")
        || pattern.matches(['*', '?']).count() > 16
        || pattern.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*' | b'?'))
        })
    {
        return Err("invalid whole-host pattern");
    }
    Ok(pattern.to_ascii_lowercase())
}

/// Match canonical ASCII names without backtracking. A star can cross label
/// boundaries, while a question mark consumes one non-separator character.
pub(crate) fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern.contains('?') {
        let matches = |p: &[u8], s: &[u8]| {
            p.iter()
                .zip(s)
                .all(|(&p, &s)| p == s || p == b'?' && s != b'.')
        };
        let mut parts = pattern.as_bytes().split(|&b| b == b'*').peekable();
        let mut rest = host.as_bytes();
        let mut first = true;
        while let Some(part) = parts.next() {
            let Some(limit) = rest.len().checked_sub(part.len()) else {
                return false;
            };
            let offset = if first {
                0
            } else if parts.peek().is_none() {
                limit
            } else {
                let Some(i) = (0..=limit).find(|&i| matches(part, &rest[i..])) else {
                    return false;
                };
                i
            };
            if !matches(part, &rest[offset..]) {
                return false;
            }
            rest = &rest[offset + part.len()..];
            first = false;
        }
        return rest.is_empty();
    }
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == host;
    };
    let Some(host) = host.strip_prefix(start) else {
        return false;
    };
    let mut parts = rest.split('*');
    let suffix = parts.next_back().unwrap();
    let Some(mut middle) = host.strip_suffix(suffix) else {
        return false;
    };
    for part in parts {
        let Some((_, tail)) = middle.split_once(part) else {
            return false;
        };
        middle = tail;
    }
    true
}

/// Normalize a simple `fake-ip-filter` entry to its bare suffix.
///
/// `"+.Example.COM."` and `"*.example.com"` and `".example.com"` all become
/// `"example.com"`, which is what [`suffix_matches`] compares against.
///
/// The prefix comes off **before** the trailing dot is trimmed, so a key that
/// is nothing but punctuation (`"+."`, `"*."`, `"."`) normalizes to the empty
/// string. Trimming first would leave `"+"`, which is not empty and would
/// therefore be installed as a rule that can never match — a rule that silently
/// does nothing is worse than one that normalizes away.
pub fn normalize_suffix(key: &str) -> String {
    let key = key.trim().to_ascii_lowercase();
    let key = key
        .strip_prefix("+.")
        .or_else(|| key.strip_prefix("*."))
        .unwrap_or(key.as_str());
    key.strip_prefix('.')
        .unwrap_or(key)
        .trim_end_matches('.')
        .to_string()
}

/// Label-boundary suffix match.
///
/// `example.com` matches `example.com` and `a.example.com`, never
/// `notexample.com` — the boundary test is what makes the difference between a
/// domain rule and a substring search, and it is the reason this cannot be
/// `str::ends_with`. An empty suffix matches everything, which is how "no rule"
/// is spelled.
///
/// DNS names are case-insensitive (RFC 4343), and a query arrives on the wire
/// with whatever case the sender chose, so the comparison folds ASCII case and
/// ignores one trailing root dot. Case happens to be the only knob an attacker
/// has here; getting it wrong would skip the `fake-ip-filter` and hand out a
/// fake address for a local name.
pub fn suffix_matches(host: &str, suffix: &str) -> bool {
    if suffix.is_empty() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.eq_ignore_ascii_case(suffix) {
        return true;
    }
    if host.len() > suffix.len() {
        let boundary = host.len() - suffix.len();
        if host.as_bytes()[boundary - 1] == b'.' && host[boundary..].eq_ignore_ascii_case(suffix) {
            return true;
        }
    }
    false
}

pub(crate) const LOCAL_HOSTNAME_SUFFIXES: [&str; 5] =
    ["localhost", "lan", "local", "localdomain", "home.arpa"];

pub(crate) const LOOPBACK: [std::net::IpAddr; 2] = [
    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
];

/// RFC 6761 reserves the entire subtree, including labels with DNS escapes.
pub(crate) fn is_localhost(name: &recurse_x::Name) -> bool {
    name.last_label() == Some(b"localhost")
}

pub(crate) fn localhost_addresses(host: &str) -> Option<[std::net::IpAddr; 2]> {
    if !host.contains('\\') && !suffix_matches(host, "localhost") {
        return None;
    }
    recurse_x::Name::from_ascii(host)
        .is_ok_and(|name| is_localhost(&name))
        .then_some(LOOPBACK)
}

/// Hostnames reserved for local use, including single-label machine names.
pub(crate) fn is_local_hostname(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let local = if host.contains('.') {
        any_suffix_matches(host, LOCAL_HOSTNAME_SUFFIXES)
    } else {
        // Some system resolvers accept bare integers or hex as IPv4 literals.
        host.bytes().any(|byte| byte.is_ascii_alphabetic())
            && !host
                .strip_prefix("0x")
                .or_else(|| host.strip_prefix("0X"))
                .is_some_and(|digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()))
    };
    local && is_hostname(host)
}

/// Check DNS hostname syntax after removing an optional trailing root dot.
pub(crate) fn is_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Whether `host` matches any of `suffixes`, each already normalized.
pub fn any_suffix_matches<'s>(host: &str, suffixes: impl IntoIterator<Item = &'s str>) -> bool {
    suffixes
        .into_iter()
        .any(|suffix| suffix_matches(host, suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_domain_rule_spelling_normalizes_to_the_bare_suffix() {
        assert_eq!(normalize_suffix("+.example.com"), "example.com");
        assert_eq!(normalize_suffix("*.example.com"), "example.com");
        assert_eq!(normalize_suffix(".example.com"), "example.com");
        assert_eq!(normalize_suffix("EXAMPLE.com."), "example.com");
        assert_eq!(normalize_suffix("example.com"), "example.com");
        assert_eq!(normalize_suffix(""), "");
        assert_eq!(normalize_suffix("+."), "");
    }

    #[test]
    fn matching_respects_label_boundaries() {
        assert!(suffix_matches("example.com", "example.com"));
        assert!(suffix_matches("a.example.com", "example.com"));
        assert!(suffix_matches("a.b.example.com", "example.com"));
        assert!(!suffix_matches("notexample.com", "example.com"));
        assert!(!suffix_matches("example.com.evil.org", "example.com"));
        assert!(suffix_matches("anything.test", ""));
    }

    /// A suffix longer than the host cannot contain it, and the length
    /// subtraction that finds the boundary must not be reached.
    #[test]
    fn a_longer_suffix_never_matches() {
        assert!(!suffix_matches("x.com", "example.com"));
        assert!(!suffix_matches("", "example.com"));
    }

    #[test]
    fn matching_folds_ascii_case_and_the_root_dot() {
        assert!(suffix_matches("ROUTER.LAN", "lan"));
        assert!(suffix_matches("Router.Lan", "lan"));
        assert!(suffix_matches("router.lan.", "lan"));
        assert!(suffix_matches("LAN", "lan"));
        assert!(suffix_matches("Example.COM", "example.com"));
        assert!(!suffix_matches("lanx", "lan"));
        assert!(!suffix_matches("a.lanx", "lan"));
    }

    #[test]
    fn any_suffix_matches_is_the_quantified_form() {
        let suffixes = ["lan".to_string(), "arpa".to_string()];
        assert!(any_suffix_matches(
            "host.lan",
            suffixes.iter().map(String::as_str)
        ));
        assert!(any_suffix_matches(
            "1.0.0.127.in-addr.arpa",
            suffixes.iter().map(String::as_str)
        ));
        assert!(!any_suffix_matches(
            "example.com",
            suffixes.iter().map(String::as_str)
        ));
        assert!(!any_suffix_matches("example.com", std::iter::empty()));
    }
}
