//! Explicit corrections for malformed declarations in exported modules.
//! No replacement text, script code or additional host scope comes from the option.
use crate::engine::http_module;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleRepair {
    /// Remove the duplicated initial `h` from a QX script's HTTPS identifier.
    QxScriptHttps,
    /// Close the final quoted query argument of a named Surge cron declaration.
    CronArgumentQuote,
    /// Restore missing separators in a three-capture numeric query redirect.
    QxRedirect,
    /// Explicitly choose object pruning for a malformed recursive jq filter.
    JqPruneObjectValues,
}

impl ModuleRepair {
    pub(super) fn apply(self, section: &str, line: &str) -> Option<String> {
        if line.len() > 65536 || line.contains(char::is_control) {
            return None;
        }
        let qx = matches!(section, "" | "rewrite_local");
        match self {
            Self::QxScriptHttps if qx => {
                let (pattern, action) = line.split_once(" url ")?;
                let (op, path) = action.split_once(" hhttps://")?;
                if !matches!(
                    op,
                    "script-request-body"
                        | "script-response-body"
                        | "script-request-header"
                        | "script-response-header"
                ) || pattern.contains(char::is_whitespace)
                    || path.contains(char::is_whitespace)
                {
                    return None;
                }
                Some(format!("{pattern} url {op} https://{path}"))
            }
            Self::CronArgumentQuote if section == "script" => {
                let (_, arg) = line.rsplit_once(",argument=\"")?;
                if arg.len() > 4096
                    || arg.contains([',', '"', '\\', '\''])
                    || !arg.split('&').all(|pair| {
                        pair.split_once('=').is_some_and(|(key, _)| {
                            !key.is_empty()
                                && key
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                        })
                    })
                {
                    return None;
                }
                let fixed = format!("{line}\"");
                let fields = http_module::module_fields(fixed.split_once('=')?.1.trim(), true)?;
                if fields.get("type") != Some(&"cron") || fields.get("argument") != Some(&arg) {
                    return None;
                }
                Some(fixed)
            }
            Self::QxRedirect if qx => {
                let pattern = line.strip_suffix("-302$1$3")?;
                http_module::numeric_query_redirect(pattern)
                    .then(|| format!("{pattern} url 302 $1$3"))
            }
            Self::JqPruneObjectValues if section == "body rewrite" => repair_object_filter(line),
            _ => None,
        }
    }
}

// Fixing `.end` alone would compare a boolean to the list of names and
// retain every item. Require a separate opt-in for the intended predicate.
fn repair_object_filter(line: &str) -> Option<String> {
    let (pattern, program) = line.strip_prefix("http-response-jq ")?.split_once(" '")?;
    if pattern.contains(char::is_whitespace) || pattern.is_empty() {
        return None;
    }
    let names = program.strip_prefix("def namesToRemove:")?.strip_suffix(
        r#";def removeParentIfNameMatches:if type=="object"then with_entries(select(.value|(type=="object"and .name as $name|$name|IN(namesToRemove[])|not)))|map_values(removeParentIfNameMatches)else .end;removeParentIfNameMatches'"#,
    )?;
    if names.len() > 4096 || names.contains('\'') {
        return None;
    }
    let names: Vec<String> = nextjson::from_str(names).ok()?;
    if !(1..=8).contains(&names.len())
        || names.iter().any(|s| {
            s.is_empty() || s.len() > 256 || s.contains(char::is_control) || s.contains('\'')
        })
    {
        return None;
    }
    let list = nextjson::to_string(&names).ok()?;
    let values = list.strip_prefix('[')?.strip_suffix(']')?;
    Some(format!(
        r#"http-response-jq {pattern} 'def prune: if type=="object" then with_entries(select(.value | ((type=="object" and (.name | IN({values}))) | not))) | map_values(prune) else . end; prune'"#
    ))
}
