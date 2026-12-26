//! Static-only view of the HTTP module compiler for a single reviewed origin.
use super::{canonical_host, forward};
use crate::engine::{
    Config,
    error::{Error, Result},
    http_module::{self, Builder},
};

#[derive(Default, Debug, nextjson::NsonSerialize)]
pub struct HttpModuleReport {
    pub accepted: Vec<usize>,
    pub skipped_sections: Vec<usize>,
    pub skipped_rules: Vec<usize>,
}

pub struct HttpModule {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) plan: http_module::HttpModule,
    report: HttpModuleReport,
}

impl HttpModule {
    /// Even extraction must honor all hostname restrictions, including exclusions.
    pub fn compile(text: &str, host: &str, port: u16, extract: bool) -> Result<Self> {
        let host = canonical_host(host).ok_or_else(|| Error::config("Invalid HTTP module host"))?;
        if port == 0 || text.len() > Config::MAX_PROFILE_BYTES || text.contains('\0') {
            return Err(Error::config("Invalid HTTP module input"));
        }
        let text = http_module::strip_preamble_notes(text)?;
        let mut origin = forward::routing_url(true, &host, port, "/").unwrap();
        origin.pop();
        let mut report = HttpModuleReport::default();
        let mut builder = Builder::default();
        let mut section = String::new();
        for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let n = i + 1;
            let line = raw.trim();
            if line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//") {
                continue;
            }
            if report.accepted.len() + report.skipped_rules.len() + report.skipped_sections.len()
                >= 2048
            {
                return Err(Error::config("HTTP module compilation budget exceeded"));
            }
            if let Some(name) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = name.trim().to_ascii_lowercase();
                if !Builder::section(&section)
                    || matches!(section.as_str(), "script" | "body rewrite")
                {
                    if !extract {
                        return Err(Error::config(format!(
                            "Unsupported HTTP section at line {n}"
                        )));
                    }
                    report.skipped_sections.push(n);
                    section = "skip".into();
                }
                continue;
            }
            if section == "skip" {
                continue;
            }
            if section == "mitm"
                || line
                    .split_once('=')
                    .is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("hostname"))
            {
                let scope = if matches!(section.as_str(), "" | "rewrite_local") {
                    section.as_str()
                } else {
                    "mitm"
                };
                builder.push(scope, line, n)?;
                continue;
            }
            match builder.push_static(&section, line, n, &origin) {
                Ok(()) => report.accepted.push(n),
                Err(_) if extract => report.skipped_rules.push(n),
                Err(e) => return Err(e),
            }
        }
        let plan = builder
            .finish()?
            .ok_or_else(|| Error::config("No compatible HTTP module rules"))?;
        if !plan.permits(&host, port) {
            return Err(Error::config("Host outside HTTP module scope"));
        }
        Ok(Self {
            host,
            port,
            plan,
            report,
        })
    }

    pub fn report(&self) -> &HttpModuleReport {
        &self.report
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }
}
