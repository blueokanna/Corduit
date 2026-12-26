//! Network panels consume explicit host measurements. The guest cannot dial,
//! fetch subscription URLs, read the device clock, or change DNS state.
#[path = "../../../src/common/clock/civil.rs"]
mod civil;
mod panels;
use nextjson::{Map, Value};
use std::cell::RefCell;
use std::collections::BTreeMap;

thread_local! {
    static DOCUMENT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: u32) -> u32 {
    if len > 65536 {
        return u32::MAX;
    }
    DOCUMENT.with_borrow_mut(|bytes| {
        bytes.resize(len as usize, 0);
        bytes.as_mut_ptr() as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn transform(ptr: u32, len: u32) -> u64 {
    DOCUMENT.with_borrow_mut(|bytes| {
        if bytes.as_ptr() as u32 != ptr || bytes.len() != len as usize {
            return 0;
        }
        let Some(output) = render(bytes) else {
            return 0;
        };
        *bytes = output;
        ((bytes.as_ptr() as u32 as u64) << 32) | bytes.len() as u64
    })
}

fn quantity(mut n: f64, rate: bool) -> Option<String> {
    if !(0.0..=2.0 * u64::MAX as f64).contains(&n) {
        return None;
    }
    let suffix = if rate { "/s" } else { "" };
    if n == 0.0 {
        return Some(format!("0B{suffix}"));
    }
    for unit in ["B", "KB", "MB", "GB", "TB", "PB", "EB"] {
        if n < 1024.0 {
            // toFixed(2) rounds exact halfway cases upwards for positive values.
            let cents = (n * 100.0).round() as u64;
            return Some(format!("{}.{:02} {unit}{suffix}", cents / 100, cents % 100));
        }
        n /= 1024.0;
    }
    None
}

fn decode(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut result = Vec::with_capacity(value.len());
    while let Some(byte) = bytes.next() {
        result.push(if byte == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            (hi * 16 + lo) as u8
        } else {
            byte
        });
    }
    String::from_utf8(result).ok()
}

fn count(value: &Value) -> Option<u64> {
    u64::try_from(value.as_u128()?).ok()
}

fn render(input: &[u8]) -> Option<Vec<u8>> {
    let doc = nextjson::from_slice::<Value>(input).ok()?;
    let input = doc.get("input")?;
    let trigger = doc.get("trigger")?.as_str()?;
    if count(doc.get("version")?)? != 1
        || input.get("purpose")?.as_str()? != "panel"
        || !matches!(trigger, "button" | "auto-interval")
    {
        return None;
    }
    let mut args = BTreeMap::new();
    for pair in doc
        .get("argument")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .split('&')
    {
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        args.insert(name, decode(value)?);
    }
    let ctx = doc.get("context")?;
    let panel = match doc.get("script_path")?.as_str()? {
        "https://raw.githubusercontent.com/VirgilClyne/Cloudflare/main/js/1.1.1.1.panel.js" => {
            panels::warp(ctx, input.get("initial")?)?
        }
        "https://raw.githubusercontent.com/fishingworld/something/main/PanelScripts/trafficstatistics.js" => {
            traffic(&doc, &args)?
        }
        "https://raw.githubusercontent.com/Rabbit-Spec/Surge/Master/Module/Panel/Sub-info/Moore/Sub-info.js" => {
            panels::subscription(ctx, &args)?
        }
        "https://raw.githubusercontent.com/getsomecat/GetSomeCats/Surge/script/ConnectivityTest.js" => {
            panels::connectivity(ctx)?
        }
        "https://raw.githubusercontent.com/getsomecat/GetSomeCats/Surge/modules/Panel/Net_Speed/Net_Speed.js" => {
            panels::speed(ctx, &args)?
        }
        "https://raw.githubusercontent.com/Rabbit-Spec/Surge/Master/Module/Panel/Flush-DNS/Moore/Flush-DNS.js" => {
            panels::dns(ctx, &args, trigger == "button")?
        }
        _ => return None,
    };
    nextjson::to_vec(&Value::Object(panel)).ok()
}

type Args<'a> = BTreeMap<&'a str, String>;

fn traffic(doc: &Value, args: &Args<'_>) -> Option<Map> {
    let interfaces = doc.get("context")?.get("interface")?.as_object()?;
    if interfaces.len() > 64 {
        return None;
    }
    let usable = || {
        interfaces
            .iter()
            .filter(|(name, _)| !matches!(*name, "lo0" | "lo"))
    };
    let first = usable().next()?;
    let previous = doc.get("state").and_then(Value::as_str);
    let current = usable()
        .position(|(name, _)| Some(name) == previous)
        .unwrap_or(0);
    let (name, data) = match doc.get("trigger")?.as_str()? {
        "button" => usable().nth(current + 1).unwrap_or(first),
        "auto-interval" => usable().nth(current)?,
        _ => return None,
    };
    let label = match name {
        "en0" | "wlan0" => "WiFi",
        n if n.starts_with("pdp_ip") || n.starts_with("rmnet") => "Cellular",
        n => n,
    };
    let mut panel = Map::new();
    panel.insert("state".into(), Value::String(name.into()));
    panel.insert("title".into(), Value::String(format!("流量统计 | {label}")));
    let mut rows = Vec::with_capacity(3);
    for (title, up, down, rate) in [
        ("流量", "out", "in", false),
        ("速度", "outCurrentSpeed", "inCurrentSpeed", true),
        ("峰值", "outMaxSpeed", "inMaxSpeed", true),
    ] {
        let upload = quantity(count(data.get(up)?)? as f64, rate)?;
        let download = quantity(count(data.get(down)?)? as f64, rate)?;
        rows.push(format!("{title} ➟ {upload} | {download}"));
    }
    panel.insert("content".into(), Value::String(rows.join("\n")));
    panels::appearance(&mut panel, args, "icon", "color");
    Some(panel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_measurements_return_no_result_without_panicking() {
        let empty = nextjson::json!({});
        let args = Args::new();
        assert!(render(b"{}").is_none());
        assert_eq!(count(&Value::from(1.25)), None);
        assert_eq!(count(&Value::from(u64::MAX)), Some(u64::MAX));
        assert!(traffic(&empty, &args).is_none());
        assert!(panels::subscription(&empty, &args).is_none());
        assert!(panels::speed(&empty, &args).is_none());
        assert!(panels::connectivity(&empty).is_none());
        assert!(panels::dns(&empty, &args, true).is_none());
        assert!(panels::warp(&nextjson::json!({"ipv4":{}}), &empty).is_none());
        let trace =
            nextjson::json!({"ipv4":{"ip":"192.0.2.1","loc":"US","colo":"LAX","warp":"on"}});
        let panel = panels::warp(&trace, &empty).unwrap();
        assert_eq!(
            panel.get("icon").and_then(Value::as_str),
            Some("lock.icloud.fill")
        );
        let servers = vec!["same.test"; 33];
        assert!(
            panels::dns(
                &nextjson::json!({"latency_ms":1,"servers":servers}),
                &args,
                false
            )
            .is_none()
        );
    }
}
