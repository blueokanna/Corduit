//! Validate static group inputs before the runtime allocates health and selection state.
use super::OutboundConfig;
use crate::common::http_probe::HttpProbe;
use crate::engine::error::{Error, Result};
use std::time::Duration;

pub(in crate::engine) const MAX_GROUP_DEPTH: usize = 32;
pub(crate) const MAX_URLS: usize = 8;
pub(crate) const DEFAULT_TEST_URL: &str = "http://www.gstatic.com/generate_204";
pub(crate) const DEFAULT_TEST_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct ProbeTarget {
    pub url: String,
    pub host: String,
    pub port: u16,
}

pub(crate) fn probe_targets(
    config: &OutboundConfig,
    url: &str,
    timeout: Duration,
) -> Result<Vec<ProbeTarget>> {
    let urls = if config.options.contains_key("urls") {
        config.group_list("urls")?
    } else {
        if config
            .options
            .get("url")
            .is_some_and(|v| v.as_str().is_none())
        {
            return Err(Error::config(
                "Smart requires a string 'url' or an array 'urls'",
            ));
        }
        vec![url.to_owned()]
    };
    if !(1..=MAX_URLS).contains(&urls.len()) {
        return Err(Error::config(format!(
            "Smart group '{}' requires 1..={MAX_URLS} probe URLs",
            config.tag
        )));
    }
    let mut probes: Vec<ProbeTarget> = Vec::new();
    for url in urls {
        if probes.iter().any(|probe| probe.url == url) {
            continue;
        }
        let parsed = HttpProbe::new(&url, timeout)?.url;
        if !matches!(parsed.scheme.as_str(), "http" | "https") {
            return Err(Error::config("Smart probes require HTTP or HTTPS"));
        }

        probes.push(ProbeTarget {
            url,
            host: parsed.host,
            port: parsed.port,
        });
    }
    Ok(probes)
}

pub(crate) fn check_relay_members(members: &[String]) -> Result<()> {
    if !(2..=8).contains(&members.len())
        || members
            .iter()
            .enumerate()
            .any(|(i, m)| members[..i].contains(m))
    {
        return Err(Error::config(
            "A TCP relay requires 2 to 8 distinct proxy hops",
        ));
    }
    Ok(())
}
