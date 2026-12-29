//! Rule documents share one typed row conversion. Explicit formats never fall
//! back to module detection and recoverable rows never mask invalid neighbours.
use super::*;
use nextjson::formats::{Hjson, Json5, decode_with};

impl ProfileEdits {
    pub fn parse_rules(input: &str, format: &str, target: Option<&str>) -> Result<Self> {
        if input.len() > Config::MAX_PROFILE_BYTES || input.contains('\0') {
            return Err(invalid("rules", "invalid or oversized document"));
        }
        if let Some(target) = target {
            check_target(target, "target")?;
        }
        let input = input.strip_prefix('\u{feff}').unwrap_or(input);
        let mut batch = Self::default();
        match format.to_ascii_lowercase().as_str() {
            "ndjson" | "jsonl" => {
                for (i, line) in input.lines().enumerate() {
                    if line.trim().is_empty() {
                        continue;
                    }
                    let row = codec::json(line).map_err(|_| {
                        invalid(&format!("line {}", i + 1), "invalid JSON or duplicate key")
                    })?;
                    batch.row(row, target, i)?;
                }
            }
            "csv" => batch.csv(input, target)?,
            kind => {
                let doc = match kind {
                    "json" => codec::json(input)?,
                    "yaml" | "yml" => yaml::decode(input)?,
                    "toml" => codec::toml(input)?,
                    "json5" => {
                        decode_with::<CheckedValue, _>(input.as_bytes(), Json5)
                            .map_err(|_| invalid("rules", "invalid JSON5 or duplicate key"))?
                            .0
                    }
                    "hjson" => {
                        decode_with::<CheckedValue, _>(input.as_bytes(), Hjson)
                            .map_err(|_| invalid("rules", "invalid Hjson or duplicate key"))?
                            .0
                    }
                    _ => return Err(invalid("rule_format", "unknown format")),
                };
                batch.document(doc, target)?;
            }
        }
        if batch.rules.is_empty() {
            return Err(invalid("rules", "empty rule list"));
        }
        Ok(batch)
    }

    pub(super) fn document(&mut self, doc: Value, target: Option<&str>) -> Result<()> {
        let rows = match doc {
            Value::Object(mut map) if map.len() == 1 => {
                map.remove("rules").or_else(|| map.remove("payload"))
            }
            v @ Value::Array(_) => Some(v),
            _ => None,
        };
        let Some(Value::Array(rows)) = rows else {
            return Err(invalid("rules", "expected an array, rules or payload"));
        };
        if rows.len() > MAX_RULES {
            return Err(invalid("rules", "too many entries"));
        }
        self.rules.reserve(rows.len());
        for (i, row) in rows.into_iter().enumerate() {
            self.row(row, target, i)?;
        }
        Ok(())
    }

    fn row(&mut self, row: Value, target: Option<&str>, i: usize) -> Result<()> {
        let path = format!("rules[{i}]");
        let rule = match row {
            Value::String(s) => {
                let (line, adapted) = route::normalize(s.trim());
                if adapted {
                    self.report.adapted_rules.push(i + 1);
                }
                parse_line(&line, target, &path)?
            }
            Value::Object(ref fields) if fields.contains_key("match") => {
                rules::action(row, &path, &Map::new())?
            }
            _ => rules::native(row, &path)?,
        };
        self.push(rule)
    }

    // Rule values exclude line breaks. Parse at most one bounded record at a
    // time and reject embedded delimiters that could change the action column.
    fn csv(&mut self, input: &str, target: Option<&str>) -> Result<()> {
        let mut header = None;
        for (i, line) in input.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let path = format!("line {}", i + 1);
            if line.len() > 65536 || line.contains('\r') {
                return Err(invalid(&path, "invalid CSV record"));
            }
            let rows: Vec<Vec<String>> = decode_with(line.as_bytes(), nextjson::formats::Csv)
                .map_err(|_| invalid(&path, "invalid CSV quoting"))?;
            let [fields] = rows.as_slice() else {
                return Err(invalid(&path, "expected one CSV record"));
            };
            let fields: Vec<_> = fields.iter().map(|s| s.trim()).collect();
            if header.is_none() {
                header = Some(match fields.as_slice() {
                    ["type", "payload", "outbound"] | ["type", "payload", "target"] => 3,
                    ["match", "action", "outbound"] => 4,
                    ["rule"] => 1,
                    ["type", "payload"] => 2,
                    _ => 0,
                });
                if header != Some(0) {
                    continue;
                }
            }
            let rule = match (header.unwrap(), fields.as_slice()) {
                (4, [predicate, action, outbound]) => {
                    let mut obj = Map::new();
                    obj.insert("match".into(), Value::from(*predicate));
                    obj.insert("action".into(), Value::from(*action));
                    if !outbound.is_empty() {
                        obj.insert("outbound".into(), Value::from(*outbound));
                    }
                    rules::action(Value::Object(obj), &path, &Map::new())?
                }
                (1 | 0, [line]) => parse_line(line, target, &path)?,
                (0, ["MATCH", name]) => {
                    check_target(name, &path)?;
                    rules::condition("MATCH", name, &path, 0, &Map::new())?
                }
                (2 | 0, [kind, payload]) | (3 | 0, [kind, payload, _]) => {
                    let name = fields
                        .get(2)
                        .copied()
                        .or(target)
                        .ok_or_else(|| invalid(&path, "missing target"))?;
                    check_target(name, &path)?;
                    if kind.contains(',') {
                        return Err(invalid(&path, "invalid rule type"));
                    }
                    let predicate = if kind.eq_ignore_ascii_case("match") && payload.is_empty() {
                        "MATCH".to_owned()
                    } else {
                        format!("{kind},{payload}")
                    };
                    rules::condition(&predicate, name, &path, 0, &Map::new())?
                }
                _ => return Err(invalid(&path, "wrong CSV column count")),
            };
            self.push(rule)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_files_route_domains_and_processes_in_source_order() {
        for (ext, text) in [
            (
                "json",
                r#"["DOMAIN,a.test,REJECT","PROCESS-NAME,game.exe,DIRECT"]"#,
            ),
            (
                "yaml",
                "rules:\n  - DOMAIN,a.test,REJECT\n  - PROCESS-NAME,game.exe,DIRECT",
            ),
            (
                "toml",
                "rules = ['DOMAIN,a.test,REJECT', 'PROCESS-NAME,game.exe,DIRECT']",
            ),
            (
                "ndjson",
                "\"DOMAIN,a.test,REJECT\"\n{\"match\":\"PROCESS-NAME,game.exe\",\"action\":\"direct\"}",
            ),
            (
                "csv",
                "match,action,outbound\r\n\"DOMAIN,a.test\",reject,\r\n\"PROCESS-NAME,game.exe\",direct,\r\n",
            ),
            (
                "CSV",
                "type,payload,outbound\nDOMAIN,a.test,REJECT\nPROCESS-NAME,game.exe,DIRECT",
            ),
            (
                "json5",
                "{rules: [/*site*/'DOMAIN,a.test,REJECT', 'PROCESS-NAME,game.exe,DIRECT',],}",
            ),
            (
                "hjson",
                "{\n rules: [\n #site\n \"DOMAIN,a.test,REJECT\"\n \"PROCESS-NAME,game.exe,DIRECT\"\n ]\n}",
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(format!("rules.{ext}"));
            std::fs::write(&path, text).unwrap();
            let edits =
                ProfileEdits::from_file(path, None, false).unwrap_or_else(|e| panic!("{ext}: {e}"));
            let base = Config::import_yaml("rules: ['MATCH,REJECT']").unwrap();
            let (profile, report) = edits.apply(base).unwrap();
            assert_eq!(report.rules, 2);
            assert_eq!(profile.config.rules[0].payload, "a.test");
            assert_eq!(profile.config.rules[1].rule_type, RuleType::ProcessName);
            assert_eq!(profile.config.rules[1].outbound, "DIRECT");
        }
    }

    #[test]
    fn rule_files_application_presets_only_route_explicit_domains_and_processes() {
        use crate::engine::routing::RouteRequest;
        let mut edits = ProfileEdits::default();
        for &(id, _, _) in presets::APPLICATIONS {
            edits.rule_preset(id, "REJECT").unwrap();
        }
        let base = Config::import_yaml("rules: ['MATCH,DIRECT']").unwrap();
        let (profile, _) = edits.apply(base).unwrap();
        assert!(profile.rule_providers.is_empty());
        let engine = crate::engine::Corduit::new(profile.config).unwrap();
        let router = engine.proxy_manager().router();
        for &(id, domains, apps) in presets::APPLICATIONS {
            for domain in domains {
                let subdomain = format!("cdn.{domain}");
                let req = RouteRequest {
                    domain: Some(&subdomain),
                    ..Default::default()
                };
                assert_eq!(router.route(&req).outbound, "REJECT", "{id} {domain}");
            }
            for app in apps {
                let req = RouteRequest {
                    domain: Some("unrelated.test"),
                    process_name: Some(app),
                    ..Default::default()
                };
                assert_eq!(router.route(&req).outbound, "REJECT", "{id} {app}");
            }
        }
        assert_eq!(
            router
                .route(&RouteRequest {
                    domain: Some("notairlane.cloud"),
                    ..Default::default()
                })
                .outbound,
            "DIRECT"
        );
    }

    #[test]
    fn rule_files_reject_ambiguous_or_partial_documents() {
        for (ext, text) in [
            ("json5", "{rules:[],rules:['MATCH,DIRECT']}"),
            ("ndjson", "\"MATCH,DIRECT\"\n{bad}"),
            ("csv", "type,payload,outbound\nDOMAIN,a.test,REJECT,extra"),
            ("csv", "DOMAIN,a.test,\"REJECT"),
            ("json", "['MATCH,DIRECT']"),
            ("hjson", "[]"),
        ] {
            assert!(
                ProfileEdits::parse_rules(text, ext, None).is_err(),
                "{ext} {text}"
            );
        }
    }
}
