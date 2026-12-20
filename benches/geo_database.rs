//! Compare two independent MMDB loads with two live readers using the same path.
//! Run each mode in a fresh process so Windows reports a separate high-water mark.

mod support;

use corduit::engine::geoip::GeoIpDatabase;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(path) = std::env::var_os("CORDUIT_MMDB_FILE").map(PathBuf::from) else {
        eprintln!("Set CORDUIT_MMDB_FILE to a Country.mmdb to run this benchmark.");
        return Ok(());
    };
    let mode = std::env::var("CORDUIT_GEO_BENCH").unwrap_or_else(|_| "shared".into());
    let open = || -> Result<_, Box<dyn std::error::Error>> {
        Ok(match mode.as_str() {
            "independent" => GeoIpDatabase::load_from_bytes(std::fs::read(&path)?)?,
            "shared" => GeoIpDatabase::load_from_file(&path)?,
            _ => return Err("CORDUIT_GEO_BENCH must be independent or shared".into()),
        })
    };
    let start = Instant::now();
    let first = open()?;
    let second = open()?;
    let load = start.elapsed();
    assert!(first.has_mmdb() && second.has_mmdb());
    let mut answers = Vec::new();
    for ip in ["223.5.5.5", "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
        let ip = ip.parse()?;
        let result = first.lookup_country(ip);
        assert_eq!(result, second.lookup_country(ip));
        answers.push(result.map_or_else(|| "missing".into(), |code| code.to_string()));
    }
    assert_eq!(answers[0], "CN");
    println!(
        "mode={mode} load_ns={} answers={}",
        load.as_nanos(),
        answers.join(",")
    );
    #[cfg(windows)]
    println!("peak_working_set_bytes={}", support::peak_working_set()?);
    black_box((&first, &second));
    Ok(())
}
