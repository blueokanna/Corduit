use super::{Args, Map, Value, civil::civil_from_days, count, quantity};

fn warp_size(bytes: u64) -> String {
    if bytes == 0 {
        return "0 B".into();
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 {
        value /= 1024.0;
        unit += 1;
    }
    let places = match value as u32 {
        0..=9 => 3,
        10..=99 => 2,
        100..=999 => 1,
        _ => 0,
    };
    let scale = [1.0, 10.0, 100.0, 1000.0][places];
    value = (value * scale).round() / scale;
    let places = match value as u32 {
        0..=9 => 3,
        10..=99 => 2,
        100..=999 => 1,
        _ => 0,
    };
    format!(
        "{value:.places$} {}",
        ["B", "KB", "MB", "GB", "TB", "PB", "EB"][unit]
    )
}

pub(super) fn warp(ctx: &Value, initial: &Value) -> Option<Map> {
    let mut ips = ["获取失败"; 2];
    let mut selected = None;
    for (i, name) in ["ipv4", "ipv6"].into_iter().enumerate() {
        let Some(trace) = ctx.get(name).filter(|v| !v.is_null()) else {
            continue;
        };
        let ip = trace.get("ip")?.as_str()?;
        if ip.parse::<std::net::IpAddr>().ok()?.is_ipv6() != (i == 1) {
            return None;
        }
        let loc = trace.get("loc")?.as_str()?;
        let colo = trace.get("colo")?.as_str()?;
        if loc.len() != 2
            || colo.len() != 3
            || !loc
                .bytes()
                .chain(colo.bytes())
                .all(|c| c.is_ascii_uppercase())
        {
            return None;
        }
        let level = match trace.get("warp")?.as_str()? {
            "off" => "OFF | 关闭",
            "on" => "ON | 开启",
            "plus" => "PLUS | 增强",
            _ => return None,
        };
        ips[i] = ip;
        selected.get_or_insert((loc, colo, level));
    }
    let (loc, colo, level) = selected?;
    let mut text = format!(
        "IPv4: {}\nIPv6: {}\n托管中心: {loc} | {colo}\n隐私保护: {level}",
        ips[0], ips[1]
    );
    // Account metadata is optional. No registration token or private key is needed.
    if let Some(account) = ctx.get("account") {
        let (kind, limited) = match account.get("account_type")?.as_str()? {
            "limited" => ("LIMITED | 有限版", true),
            "free" => ("FREE | 免费版", true),
            "team" => ("TEAM | 团队版", false),
            "plus" => ("PLUS | WARP+", false),
            "unlimited" => ("UNLIMITED | 无限版", false),
            _ => return None,
        };
        text.push_str(&format!("\n账户类型: {kind}\n流量信息: "));
        if limited {
            let total = count(account.get("premium_data")?)?;
            let left = count(account.get("quota")?)?;
            text.push_str(&format!(
                "已用 | 剩余 | 总计\n{} | {} | {}",
                warp_size(total.checked_sub(left)?),
                warp_size(left),
                warp_size(total)
            ));
        } else {
            text.push_str("♾️ | 无限");
        }
    }
    let mut out = panel(
        initial
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("☁ 𝙒𝘼𝙍𝙋 𝙄𝙣𝙛𝙤"),
        text,
    );
    for (key, default) in [("icon", "lock.icloud.fill"), ("icon-color", "#f48220")] {
        out.insert(
            key.into(),
            Value::String(
                initial
                    .get(key)
                    .and_then(Value::as_str)
                    .unwrap_or(default)
                    .into(),
            ),
        );
    }
    Some(out)
}

fn option<'a>(args: &'a Args<'_>, name: &str, default: &'a str) -> &'a str {
    args.get(name)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
        .unwrap_or(default)
}

fn panel(title: &str, content: String) -> Map {
    let mut out = Map::new();
    out.insert("title".into(), Value::String(title.into()));
    out.insert("content".into(), Value::String(content));
    out
}

pub(super) fn appearance(out: &mut Map, args: &Args<'_>, icon: &str, color: &str) {
    for (key, name) in [("icon", icon), ("icon-color", color)] {
        if let Some(value) = args.get(name).filter(|s| !s.is_empty()) {
            out.insert(key.into(), Value::String(value.clone()));
        }
    }
}

// The offset belongs to the measurement. A delayed refresh must still show
// the time of the measurement, including across a change in local timezone.
fn local(ctx: &Value) -> Option<(i64, i64)> {
    let seconds = i64::try_from(ctx.get("unix_seconds")?.as_i128()?).ok()?;
    let offset = i64::try_from(ctx.get("offset_minutes")?.as_i128()?).ok()?;
    if !(0..=253_402_300_799).contains(&seconds) || !(-840..=840).contains(&offset) {
        return None;
    }
    Some((seconds + offset * 60, offset * 60))
}

fn month_length(year: i64, month: u32) -> Option<u32> {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => Some(29),
        2 => Some(28),
        4 | 6 | 9 | 11 => Some(30),
        1..=12 => Some(31),
        _ => None,
    }
}

fn expiration(raw: &str, offset: i64) -> Option<(i64, u32, u32)> {
    if raw.len() == 10 && raw.as_bytes()[4] == b'-' && raw.as_bytes()[7] == b'-' {
        let year = raw.get(..4)?.parse().ok()?;
        let month = raw.get(5..7)?.parse().ok()?;
        let day = raw.get(8..)?.parse().ok()?;
        if !(1..=9999).contains(&year) || !(1..=month_length(year, month)?).contains(&day) {
            return None;
        }
        return Some((year, month, day));
    }
    let seconds = raw.parse::<i64>().ok()?;
    (0..=253_402_300_799)
        .contains(&seconds)
        .then(|| civil_from_days((seconds + offset).div_euclid(86400)))
}

pub(super) fn subscription(ctx: &Value, args: &Args<'_>) -> Option<Map> {
    let (now, offset) = local(ctx)?;
    let header = ctx.get("subscription_userinfo")?.as_str()?;
    if header.len() > 4096 || header.contains(['\r', '\n']) {
        return None;
    }
    let mut fields = std::collections::BTreeMap::new();
    for field in header.split(';').map(str::trim).filter(|v| !v.is_empty()) {
        let (key, value) = field.split_once('=')?;
        if fields.insert(key.trim(), value.trim()).is_some() {
            return None;
        }
    }
    let bytes = |key: &str| {
        let n = fields.get(key)?.parse::<f64>().ok()?;
        (0.0..=u64::MAX as f64).contains(&n).then_some(n)
    };
    let used = quantity(bytes("download")? + bytes("upload")?, false)?;
    let total = quantity(bytes("total")?, false)?;
    let mut lines = vec![format!("用量：{used} | {total}")];
    if let Ok(reset @ 1..=31) = option(args, "reset_day", "").parse::<u32>() {
        let (year, month, day) = civil_from_days(now.div_euclid(86400));
        let days = if reset > day {
            0
        } else {
            month_length(year, month)?
        };
        lines.push(format!("重置：剩余{}天", days + reset - day));
    }
    let expire = option(
        args,
        "expire",
        fields.get("expire").copied().unwrap_or_default(),
    );
    if !matches!(expire, "" | "0" | "false") {
        let (year, month, day) = expiration(expire, offset)?;
        lines.push(format!("到期：{year}年{month}月{day}日"));
    }
    let title = option(args, "title", "Subscription");
    let time = now.rem_euclid(86400);
    let mut out = panel(
        &format!("{title} | {:02}:{:02}", time / 3600, time / 60 % 60),
        lines.join("\n"),
    );
    out.insert("icon".into(), "airplane.circle".into());
    out.insert("icon-color".into(), "#007aff".into());
    appearance(&mut out, args, "icon", "color");
    Some(out)
}

pub(super) fn connectivity(ctx: &Value) -> Option<Map> {
    let timings = ctx.get("latency_ms")?.as_object()?;
    let mut rows = Vec::with_capacity(5);
    for name in ["Baidu", "Bilibili", "Github", "Google", "Youtube"] {
        let ms = count(timings.get(name)?)?;
        rows.push(format!("{name}\u{a0}\u{a0}\u{a0}\t: {ms} ms"));
    }
    let mut out = panel("Network Connectivity Test", rows.join("\n"));
    out.insert("icon".into(), "timer".into());
    out.insert("icon-color".into(), "#FF5A9AF9".into());
    Some(out)
}

pub(super) fn speed(ctx: &Value, args: &Args<'_>) -> Option<Map> {
    let (now, _) = local(ctx)?;
    let time = now.rem_euclid(86400);
    let elapsed = count(ctx.get("elapsed_ms")?)?;
    let ping = count(ctx.get("latency_ms")?)?;
    let mb = option(args, "mb", "1").parse::<u64>().ok()?;
    if !(1..=4).contains(&mb) || count(ctx.get("bytes")?)? != mb << 20 || elapsed == 0 {
        return None;
    }
    let speed = (mb * 8000 + elapsed / 2) / elapsed;
    let rate = ((mb * 10000 + elapsed / 2) / elapsed) as f64 / 10.0;
    let seconds = (elapsed / 10 + u64::from(elapsed % 10 >= 5)) as f64 / 100.0;
    let content = format!(
        "下行速率: {speed} Mbps [{rate} MB/s]\n测试耗时: {seconds}s\n网络延迟: {ping} ms\n执行时间: {:02}:{:02}:{:02}",
        time / 3600,
        time / 60 % 60,
        time % 60
    );
    let mut out = panel(option(args, "title", "NetSpeed"), content);
    let icon = match speed {
        0..=80 => "iconslow",
        81..=120 => "iconmid",
        _ => "iconfast",
    };
    let color = match ping {
        0..=150 => "colorlow",
        151..=300 => "colormid",
        _ => "colorhigh",
    };
    appearance(&mut out, args, icon, color);
    appearance(&mut out, args, "icon", "icon-color");
    Some(out)
}

pub(super) fn dns(ctx: &Value, args: &Args<'_>, refresh: bool) -> Option<Map> {
    // A button press is only complete once the host has confirmed the flush.
    if refresh && ctx.get("flushed")?.as_bool() != Some(true) {
        return None;
    }
    let delay = count(ctx.get("latency_ms")?)?;
    let mut content = format!("DNS延迟: {delay}ms");
    if option(args, "server", "true") != "false" {
        let mut servers = Vec::new();
        for value in ctx.get("servers")?.as_array().filter(|v| v.len() <= 32)? {
            let server = value.as_str()?;
            if server.is_empty() || server.len() > 256 || server.contains(char::is_control) {
                return None;
            }
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        if !servers.is_empty() {
            content.push_str("\nserver:\n");
            content.push_str(&servers.join("\n"));
        }
    }
    let mut out = panel(option(args, "title", "Flush DNS"), content);
    appearance(&mut out, args, "icon", "color");
    Some(out)
}
