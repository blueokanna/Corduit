//! On-demand interface sampling. No background timer and no implicit access from WASM.
use super::{Error, Instant, Result, TaskRegistry, Value};
use std::collections::BTreeMap;

type Counters = BTreeMap<String, [u64; 2]>;

fn invalid() -> Error {
    Error::config("Invalid or unavailable interface counters")
}

fn add(rows: &mut Counters, name: &str, incoming: u64, outgoing: u64) -> Result<()> {
    if matches!(name, "lo" | "lo0") {
        return Ok(());
    }
    if name.trim().is_empty()
        || name.len() > 256
        || name.contains(char::is_control)
        || rows.len() >= 64
        || rows.insert(name.to_owned(), [incoming, outgoing]).is_some()
    {
        return Err(invalid());
    }
    Ok(())
}

fn supplied(value: &Value) -> Result<Counters> {
    let mut rows = Counters::new();
    for (name, row) in value.as_object().ok_or_else(invalid)?.iter() {
        if row.as_object().is_none_or(|v| v.len() != 2) {
            return Err(invalid());
        }
        add(
            &mut rows,
            name,
            row.get("in")
                .and_then(crate::common::json_map::exact_u64)
                .ok_or_else(invalid)?,
            row.get("out")
                .and_then(crate::common::json_map::exact_u64)
                .ok_or_else(invalid)?,
        )?;
    }
    Ok(rows)
}

#[derive(Default)]
pub(super) struct Sampler {
    // OS counters and counters provided by platform APIs can have different epochs.
    native: BTreeMap<String, Sample>,
    host: BTreeMap<String, Sample>,
}

struct Sample {
    since: Instant,
    base: [u64; 2],
    bytes: [u64; 2],
    rate: [u64; 2],
    peak: [u64; 2],
}

impl Sample {
    fn new(now: Instant, bytes: [u64; 2]) -> Self {
        Self {
            since: now,
            bytes,
            base: bytes,
            rate: [0; 2],
            peak: [0; 2],
        }
    }

    fn update(&mut self, now: Instant, bytes: [u64; 2]) {
        if bytes[0] < self.bytes[0] || bytes[1] < self.bytes[1] {
            *self = Self::new(now, bytes);
            return;
        }
        self.bytes = bytes;
        let elapsed = now.saturating_duration_since(self.since).as_nanos();
        // Coalesce closely spaced UI refreshes without losing transferred bytes.
        if elapsed >= 250_000_000 {
            for (i, total) in bytes.into_iter().enumerate() {
                let per_second = u128::from(total - self.base[i]) * 1_000_000_000 / elapsed;
                self.rate[i] = u64::try_from(per_second).unwrap_or(u64::MAX);
                self.peak[i] = self.peak[i].max(self.rate[i]);
            }
            self.base = bytes;
            self.since = now;
        }
    }
}

impl Sampler {
    fn context(&mut self, rows: Counters, native: bool, now: Instant) -> Result<Value> {
        let samples = if native {
            &mut self.native
        } else {
            &mut self.host
        };
        samples.retain(|name, _| rows.contains_key(name));
        if rows.is_empty() {
            return Err(invalid());
        }
        let mut output = nextjson::Map::new();
        for (name, bytes) in rows {
            let sample = samples
                .entry(name.clone())
                .or_insert_with(|| Sample::new(now, bytes));
            sample.update(now, bytes);
            output.insert(
                name,
                nextjson::json!({
                    "in":bytes[0], "out":bytes[1],
                    "inCurrentSpeed":sample.rate[0], "outCurrentSpeed":sample.rate[1],
                    "inMaxSpeed":sample.peak[0], "outMaxSpeed":sample.peak[1]
                }),
            );
        }
        let mut context = nextjson::Map::new();
        context.insert("interface".into(), Value::Object(output));
        Ok(Value::Object(context))
    }
}

impl TaskRegistry {
    /// Return a `context` for the traffic guest. An optional map of interface names
    /// to cumulative `in` and `out` bytes supports restricted platform sandboxes.
    pub fn sample_interfaces(&self, counters: Option<&Value>) -> Result<Value> {
        let mut sampler = self
            .interfaces
            .try_lock()
            .ok_or_else(|| Error::config("Interface sample busy"))?;
        let rows = match counters {
            Some(input) => supplied(input)?,
            None => system()?,
        };
        sampler.context(rows, counters.is_none(), Instant::now())
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn system() -> Result<Counters> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open("/proc/net/dev")
        .map_err(|_| invalid())?
        .take(65537)
        .read_to_string(&mut text)
        .map_err(|_| invalid())?;
    parse_proc(&text)
}

#[cfg(any(test, target_os = "linux", target_os = "android"))]
fn parse_proc(text: &str) -> Result<Counters> {
    if text.len() > 65536 {
        return Err(invalid());
    }
    let mut rows = Counters::new();
    for line in text.lines().skip(2) {
        let (name, values) = line.rsplit_once(':').ok_or_else(invalid)?;
        let mut values = values.split_ascii_whitespace();
        let incoming = values
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        let outgoing = values
            .nth(7)
            .and_then(|s| s.parse().ok())
            .ok_or_else(invalid)?;
        if values.count() != 7 {
            return Err(invalid());
        }
        add(&mut rows, name.trim(), incoming, outgoing)?;
    }
    Ok(rows)
}

#[cfg(windows)]
fn system() -> Result<Counters> {
    use windows::Win32::NetworkManagement::{IpHelper as ip, Ndis};
    struct Table(*mut ip::MIB_IF_TABLE2);
    impl Drop for Table {
        fn drop(&mut self) {
            // SAFETY: the successful query transferred ownership to this guard.
            unsafe { ip::FreeMibTable(self.0.cast()) };
        }
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: raw points to a writable out parameter and is checked before use.
    unsafe { ip::GetIfTable2(&mut raw) }
        .ok()
        .map_err(|_| invalid())?;
    if raw.is_null() {
        return Err(invalid());
    }
    let table = Table(raw);
    let count = unsafe { (*table.0).NumEntries } as usize;
    if count > isize::MAX as usize / size_of::<ip::MIB_IF_ROW2>() {
        return Err(invalid());
    }
    // SAFETY: the OS allocates NumEntries initialized rows in this variable-sized table.
    let entries = unsafe {
        let base = std::ptr::addr_of!((*table.0).Table).cast::<ip::MIB_IF_ROW2>();
        std::slice::from_raw_parts(base, count)
    };
    let mut rows = Counters::new();
    for row in entries {
        if row.Type == ip::IF_TYPE_SOFTWARE_LOOPBACK || row.OperStatus != Ndis::IfOperStatusUp {
            continue;
        }
        let end = row.Alias.iter().position(|c| *c == 0).ok_or_else(invalid)?;
        let name = String::from_utf16(&row.Alias[..end]).map_err(|_| invalid())?;
        add(&mut rows, &name, row.InOctets, row.OutOctets)?;
    }
    Ok(rows)
}

#[cfg(target_vendor = "apple")]
#[path = "interfaces/apple.rs"]
mod apple;
#[cfg(target_vendor = "apple")]
use apple::system;

#[cfg(not(any(
    windows,
    target_vendor = "apple",
    target_os = "linux",
    target_os = "android"
)))]
fn system() -> Result<Counters> {
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rates_reset_on_disappearance_or_counter_restart_and_keep_separate_sources() {
        let mut sampler = Sampler::default();
        let t = Instant::now();
        let mut sample = |ms, native, a, b| {
            let rows = Counters::from([("en0".into(), [a, b])]);
            sampler
                .context(rows, native, t + Duration::from_millis(ms))
                .unwrap()["interface"]["en0"]
                .clone()
        };
        assert_eq!(sample(0, true, 5, 10)["inCurrentSpeed"].as_u64(), Some(0));
        assert_eq!(sample(100, true, 50, 60)["out"].as_u64(), Some(60));
        assert_eq!(
            sample(500, true, 105, 210)["outCurrentSpeed"].as_u64(),
            Some(400)
        );
        assert_eq!(
            sample(1000, false, 9999, 9999)["outMaxSpeed"].as_u64(),
            Some(0)
        );
        let slower = sample(1500, true, 106, 211);
        assert_eq!(slower["inMaxSpeed"].as_u64(), Some(200));
        assert_eq!(slower["inCurrentSpeed"].as_u64(), Some(1));
        assert_eq!(sample(1700, true, 0, 5)["outMaxSpeed"].as_u64(), Some(0));
        assert!(sampler.context(Counters::new(), true, t).is_err());
        assert!(sampler.native.is_empty());
        assert_eq!(sampler.host.len(), 1);
    }

    #[test]
    fn linux_interface_columns_and_host_counters_are_checked() {
        let data = "header\ncolumns\n wlan0: 998877665544 1 2 3 4 5 6 7 125 9 10 11 12 13 14 15\n lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        let rows = parse_proc(data).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows["wlan0"], [998877665544, 125]);
        assert!(parse_proc(&data.replace(" 15\n", "\n")).is_err());
        assert!(supplied(&nextjson::json!({"en0":{"in":-1,"out":22}})).is_err());
        assert!(supplied(&nextjson::json!({"en0":{"in":1,"sent":22}})).is_err());
        assert!(supplied(&nextjson::json!({"en0":{"received":1,"out":22}})).is_err());
        assert!(supplied(&nextjson::json!({"en0":{"in":1,"out":22,"rate":42}})).is_err());
    }
}
