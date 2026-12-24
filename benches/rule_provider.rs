mod support;

use corduit::engine::Config;
use corduit::engine::config::{RuleConfig, RuleType};
use corduit::engine::routing::{RouteRequest, Router};
use corduit::engine::rule_provider::{
    RuleMatchInput, RuleProvider, RuleProviderBehavior, RuleProviderConfig, RuleProviderType,
};
use std::fs::File;
use std::hint::black_box;
use std::io::{BufWriter, Write};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|arg| arg == "--inline-domains") {
        return inline_domains();
    }
    let count =
        std::env::var("CORDUIT_BENCH_RULES").map_or(Ok(300_000), |value| value.parse::<usize>())?;
    assert!((1..=1_000_000).contains(&count));
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let path =
        std::env::temp_dir().join(format!("corduit-rules-{}-{nonce}.txt", std::process::id()));
    let input = TemporaryFile(path);
    let mut writer = BufWriter::new(
        File::options()
            .write(true)
            .create_new(true)
            .open(&input.0)?,
    );
    for index in 0..count {
        writeln!(writer, "+.site-{index:07}.rules.test")?;
    }
    writer.flush()?;
    drop(writer);

    let provider = RuleProvider::new(RuleProviderConfig {
        name: "benchmark".into(),
        provider_type: RuleProviderType::File,
        format: None,
        behavior: RuleProviderBehavior::Domain,
        url: None,
        path: Some(
            input
                .0
                .to_str()
                .ok_or("benchmark path is not UTF-8")?
                .into(),
        ),
        interval: 0,
    });
    let start = Instant::now();
    provider.load()?;
    let load = start.elapsed();
    let hit = format!("www.site-{:07}.rules.test", count - 1);
    let inputs = [hit.as_str(), "unlisted.rules.test"];
    let lookups = 100_000;
    let start = Instant::now();
    let mut hits = 0;
    for index in 0..lookups {
        hits += usize::from(black_box(&provider).matches(&RuleMatchInput {
            domain: Some(black_box(inputs[index % inputs.len()])),
            ..Default::default()
        }));
    }
    let lookup = start.elapsed();
    assert_eq!(hits, lookups / 2);
    println!(
        "rules={count} load_ms={:.3} lookups={lookups} hits={hits} lookup_ms={:.3}",
        load.as_secs_f64() * 1000.0,
        lookup.as_secs_f64() * 1000.0
    );
    #[cfg(windows)]
    println!("peak_working_set_bytes={}", support::peak_working_set()?);
    Ok(())
}

fn inline_domains() -> Result<(), Box<dyn std::error::Error>> {
    for (count, lookups) in [(1, 100_000), (8, 100_000), (100_000, 1000)] {
        let mut rules: Vec<_> = (0..count)
            .map(|index| {
                let (rule_type, payload) = if index % 2 == 0 {
                    (RuleType::DomainSuffix, "rules.test")
                } else {
                    (RuleType::Domain, "www.rules.test")
                };
                RuleConfig {
                    rule_type,
                    payload: payload.into(),
                    outbound: "DIRECT".into(),
                    ..Default::default()
                }
            })
            .collect();
        rules.push(RuleConfig {
            rule_type: RuleType::Match,
            outbound: "DIRECT".into(),
            ..Default::default()
        });
        let router = Router::new(Arc::new(parking_lot::RwLock::new(Config {
            rules,
            ..Default::default()
        })))?;
        let request = RouteRequest {
            domain: Some("www.rules.test"),
            ..Default::default()
        };
        let start = Instant::now();
        for _ in 0..lookups {
            let result = router.route(black_box(&request));
            assert_eq!(result.rule_index, Some(0));
            assert_eq!(result.outbound, "DIRECT");
        }
        println!(
            "inline_domains={count} lookups={lookups} lookup_ms={:.3}",
            start.elapsed().as_secs_f64() * 1000.0
        );
    }
    Ok(())
}

struct TemporaryFile(std::path::PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
