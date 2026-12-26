//! Local QX search redirects. Only known read-only search forms have a
//! serializer. Never interpolate an untrusted capture into a command or JSON.
use super::Substitution;
use crate::engine::resources::unescape;

const JD: &str = r#"openapp.jdmobile://virtual?params={"des":"productList","keyWord":"$1","from":"search","category":"jump"}"#;
const TAOBAO: &str = "taobao://s.taobao.com?q=$1";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AppSearch {
    Jd,
    Taobao,
}

impl AppSearch {
    pub(super) fn parse(template: &str) -> Option<Self> {
        match template {
            JD => Some(Self::Jd),
            TAOBAO => Some(Self::Taobao),
            _ => None,
        }
    }

    pub(super) fn scheme(self) -> &'static str {
        match self {
            Self::Jd => "openapp.jdmobile",
            Self::Taobao => "taobao",
        }
    }

    /// The full URL must match and only a single query value may leave the
    /// proxy. Re-encode it so it cannot supply an additional parameter.
    pub(crate) fn location(self, sub: &Substitution, url: &str) -> Option<String> {
        if url.len() > 8192 || !url.starts_with("https://") {
            return None;
        }
        let (_, query) = url.split_once('?')?;
        let value = query.strip_prefix("q=")?.split('&').next()?;
        let captures = sub.pattern.captures(url)?;
        let term = captures.get(1)?;
        // Restrict the capture to the full search term in the first query
        // field. In particular a greedy pattern must not pick up a later
        // parameter or silently drop a character to satisfy a trailing `.+`.
        let (prefix, suffix) = match self {
            Self::Jd => ("jd+", "+jd"),
            Self::Taobao => ("tb+", "+tb"),
        };
        let start = url.len() - query.len() + 2;
        let end = start + value.len();
        if captures.get(0)?.range() != (0..url.len())
            || !((value.starts_with(prefix) && term.range() == (start + prefix.len()..end))
                || (value.ends_with(suffix) && term.range() == (start..end - suffix.len())))
            || term.is_empty()
            || term.len() > 4096
            || term.as_str().contains(['&', '#', '\\'])
        {
            return None;
        }
        let term = unescape(&term.as_str().replace('+', " ")).ok()?;
        // Avoid ambiguous nested URL decoding by platform scheme handlers.
        if term.trim().is_empty() || term.contains(char::is_control) || term.contains('%') {
            return None;
        }
        let (prefix, value) = match self {
            Self::Jd => {
                let quoted = nextjson::to_string(&term).ok()?;
                let (prefix, template) = JD.split_once('=')?;
                (prefix, template.replace(r#""$1""#, &quoted))
            }
            Self::Taobao => (TAOBAO.split_once('=')?.0, term),
        };
        let mut location = format!("{prefix}=");
        const HEX: &[u8] = b"0123456789ABCDEF";
        for byte in value.bytes() {
            if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                location.push(byte as char);
            } else {
                location.push('%');
                location.push(HEX[(byte >> 4) as usize] as char);
                location.push(HEX[(byte & 15) as usize] as char);
            }
            if location.len() > 8192 {
                return None;
            }
        }
        Some(location)
    }
}
