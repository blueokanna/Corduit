//! QX 267. Apply the text substitutions only to complete JSON values. This
//! avoids turning a numeric 10 into 00 or cutting through an escaped quote.
use super::{APPLET, BUS, Editor, Response, versioned};
use nextjson::de::Mark;
use std::borrow::Cow;
use std::collections::BTreeSet;

fn posts_host(host: &str) -> bool {
    // The URL expression accepts arbitrary domains. Intersect it with the
    // archived hostname list even when the guest is invoked independently.
    matches!(
        host,
        "api.blibee.com"
            | "ucmp.sf-express.com"
            | "www.bbkj.work"
            | "wx.wxqqurl.cn"
            | "wp3.lobdol.cn"
            | "awg.enmonster.com"
            | "mp.weixin.qq.com"
            | "wx.mygolbs.com"
            | "jabi.coding.net"
            | "api.bspapp.com"
            | "3dd0be8a-54fe-43ff-a0e7-f670c4f20432.bspapp.com"
            | "g.syshhc.top"
            | "c.jxjt888.top"
            | "www.laoguikeji.cn"
            | "qj.bpojie.com"
            | "m.xgjyouhui.com"
            | "www.freeheikeji.cn"
            | "xcx.xianbaow.com"
            | "hkj178.com"
            | "a.jxjt888.top"
            | "lysl2020.com"
            | "www.i3zh.com"
            | "iosoi.cn"
            | "jt.jxjt888.top"
            | "gjsx.vip"
            | "d.syshhc.top"
            | "gz.gongzijx.com"
            | "tvapp.guilaile.cn"
            | "www.benbenfx.xyz"
            | "4thdimension.top"
            | "tan.ipnas.ltd"
    ) || [".tslt.xyz", ".smkj33.top", ".ddly666.top"]
        .iter()
        .any(|suffix| {
            host.strip_suffix(suffix).is_some_and(|prefix| {
                prefix.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && label.split('-').all(|part| {
                            !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric())
                        })
                })
            })
        })
}

fn posts(path: &str) -> Option<()> {
    let (namespace, route) = path.strip_prefix("/wp-json/")?.split_once('/')?;
    if namespace.is_empty()
        || !namespace
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    let route = route.strip_prefix("mp/").unwrap_or(route);
    let (version, tail) = route.split_once('/')?;
    if !versioned(version, "v", "") {
        return None;
    }
    match tail {
        "posts" | "posts/" => Some(()),
        _ => {
            let id = tail.strip_prefix("posts/")?;
            let id = id.strip_suffix('/').unwrap_or(id);
            (!id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())).then_some(())
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Bus,
    Digit,
    Letter,
    Flag,
    Identifier,
    Video,
    Other,
}

fn action(key: &str, bus: bool) -> Action {
    if bus {
        return if key.ends_with("Ad") || key.ends_with("Ad_ab") {
            Action::Bus
        } else {
            Action::Other
        };
    }
    match key {
        "excitationAd" => Action::Digit,
        // The second pattern in the source uses a single backslash in a
        // JS string. Its RegExp therefore sees a literal d, unlike the first.
        _ if key.ends_with("Ad") => Action::Letter,
        "ad" => Action::Flag,
        _ if key.ends_with("_ad") => Action::Flag,
        _ if key.ends_with("AdId") || key.ends_with("adid") => Action::Identifier,
        _ if key.ends_with("fr_videp_if") => Action::Video,
        _ => Action::Other,
    }
}

fn escape_len(raw: &[u8]) -> Option<usize> {
    fn code(raw: &[u8]) -> Option<u16> {
        let digits = raw.strip_prefix(br"\u")?.first_chunk::<4>()?;
        digits.iter().try_fold(0u16, |n, &digit| {
            Some((n << 4) | char::from(digit).to_digit(16)? as u16)
        })
    }
    Some(match raw.get(1)? {
        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => 2,
        b'u' => match code(raw)? {
            0xd800..=0xdbff if (0xdc00..=0xdfff).contains(&code(&raw[6..])?) => 12,
            0xd800..=0xdfff => return None,
            _ => 6,
        },
        _ => return None,
    })
}

const HIGH: u64 = 0x8080_8080_8080_8080;
const ONES: u64 = 0x0101_0101_0101_0101;

// Eight consecutive three-byte UTF-8 characters occupy exactly three words.
// Gather the eight leading bytes into separate lanes. E1..EC covers common
// CJK text and punctuation without the special E0 and ED second-byte rules.
// The first out-of-range lane sets a high bit before any borrow can propagate.
fn three_byte_run(bytes: &[u8; 24]) -> bool {
    const A: u64 = 0x00ff_0000_ff00_00ff;
    const B: u64 = A << 8;
    const C: u64 = A << 16;
    let ([a, b, c], _) = bytes.as_chunks::<8>() else {
        unreachable!()
    };
    let [a, b, c] = [*a, *b, *c].map(u64::from_le_bytes);
    let lead = (a & A) | (b & B) | (c & C);
    let bounds = lead.wrapping_sub(ONES * 0xe1) | (ONES * 0xec).wrapping_sub(lead);
    let tail = ((a ^ HIGH) & !A) | ((b ^ HIGH) & !B) | ((c ^ HIGH) & !C);
    (bounds & HIGH) | (tail & (ONES * 0xc0)) == 0
}

// Locate the first literal `adunit` and validate the entire quoted value,
// including any discarded suffix. Resume the word scan after each escape or
// UTF-8 character. A marker cannot begin in the hex digits of `\u00ad`.
fn string_span(raw: &[u8]) -> Option<(usize, Option<usize>)> {
    let mut at = 1;
    let mut unit = None;
    while let Some(bytes) = raw.get(at..) {
        if let Some(chunk) = bytes.first_chunk::<10>() {
            let word = u64::from_le_bytes(*chunk.first_chunk()?);
            let third = u64::from_le_bytes(*chunk.last_chunk()?);
            let equal = |byte: u8| (word ^ (ONES * u64::from(byte))).wrapping_sub(ONES);
            let candidate = (word ^ (ONES * b'a' as u64)) | (third ^ (ONES * b'u' as u64));
            // A borrow may mark a later lane. Only use the first high bit.
            let flags = (word
                | word.wrapping_sub(ONES * 32)
                | equal(b'"')
                | equal(b'\\')
                | candidate.wrapping_sub(ONES))
                & HIGH;
            if flags == 0 {
                at += 8;
                continue;
            }
            at += (flags.trailing_zeros() / 8) as usize;
        }
        match *raw.get(at)? {
            b'"' => return Some((at + 1, unit)),
            b'\\' => at += escape_len(&raw[at..])?,
            0..=31 | 128..=193 | 245..=255 => return None,
            byte @ 194..=244 => {
                let start = at;
                while raw[at..].first_chunk().is_some_and(three_byte_run) {
                    at += 24;
                }
                if at != start {
                    continue;
                }
                let end = at + byte.leading_ones() as usize;
                std::str::from_utf8(raw.get(at..end)?).ok()?;
                at = end;
            }
            b'a' if unit.is_none() && raw[at..].starts_with(b"adunit") => {
                unit = Some(at);
                at += 6;
            }
            _ => at += 1,
        }
    }
    None
}

fn scalar(doc: &mut Editor<'_>, bus: bool, action: Action) -> Option<()> {
    let start = doc.pos();
    let mut at = start;
    while matches!(doc.input.get(at), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        at += 1;
    }
    let (range, unit) = if doc.input.get(at) == Some(&b'"') {
        let (length, unit) = string_span(&doc.input[at..])?;
        let end = at + length;
        doc.json.restore(Mark::new(end, doc.json.save().depth()));
        (at..end, if bus { None } else { unit })
    } else {
        (doc.span()?, None)
    };
    let raw = &doc.input[range.clone()];
    if start == range.start {
        let replacement: Option<&'static [u8]> = match (action, raw) {
            (Action::Bus, b"1") => Some(b"0"),
            (Action::Digit, [b'"', b'0'..=b'9', b'"'])
            | (Action::Letter | Action::Digit, b"\"d\"") => Some(br#""0""#),
            (Action::Flag, b"true") => Some(b"false"),
            (Action::Identifier, [b'"', ..]) => Some(br#""""#),
            (Action::Video, [b'"', b'1', ..]) => {
                doc.write(start + 1..start + 2, Cow::Borrowed(b"0"))?;
                None
            }
            _ => None,
        };
        if let Some(bytes) = replacement {
            return doc.write(range, Cow::Borrowed(bytes));
        }
    }
    if let Some(at) = unit {
        doc.write(range.start + at..range.end - 1, Cow::Borrowed(b""))?;
    }
    Some(())
}

fn visit(doc: &mut Editor<'_>, bus: bool, field: Action, root: bool) -> Option<()> {
    match doc.token()? {
        b'[' => {
            doc.array(|doc, _| {
                visit(doc, bus, Action::Other, false)?;
                Some(true)
            })?;
        }
        b'{' => {
            let mut seen = BTreeSet::new();
            doc.json.begin_object().ok()?;
            while let Some(key) = doc.json.object_key().ok()? {
                let check_status = root
                    && matches!(
                        key.as_ref(),
                        "ok" | "success" | "error" | "errcode" | "error_code" | "code"
                    );
                let mut field = action(&key, bus);
                let compact =
                    doc.input[..doc.pos()].ends_with(b"\":") && matches!(key, Cow::Borrowed(_));
                if check_status {
                    let valid = match key.as_ref() {
                        "ok" | "success" => doc.raw()? == b"true",
                        "error" => !doc.truthy()?,
                        _ => matches!(doc.raw()?, b"0" | b"200" | b"\"0\"" | b"\"200\""),
                    };
                    if !valid || !seen.insert(key) {
                        return None;
                    }
                } else {
                    if field != Action::Other && !seen.insert(key) {
                        return None;
                    }
                    if !compact {
                        field = Action::Other;
                    }
                    visit(doc, bus, field, false)?;
                }
                if !doc.json.object_entry_sep().ok()? {
                    break;
                }
            }
            doc.json.end_object().ok()?;
        }
        _ if root => return None,
        _ => scalar(doc, bus, field)?,
    }
    Some(())
}

pub(super) fn response(script: &str, host: &str, path: &str, body: &[u8]) -> Option<Response> {
    let bus = match script {
        BUS if host == "wx.mygolbs.com" && path == "/WxBusServer/ApiData.do" => true,
        APPLET if posts_host(host) => {
            posts(path)?;
            false
        }
        _ => return None,
    };
    let mut doc = Editor::new(body);
    visit(&mut doc, bus, Action::Other, true)?;
    doc.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reference(raw: &[u8]) -> Option<(usize, Option<usize>)> {
        let mut decoder = nextjson::Decoder::new(raw);
        decoder.string().ok()?;
        let size = decoder.save().pos();
        let mut at = 1;
        while at + 6 < size {
            match raw[at] {
                b'\\' => at += if raw[at + 1] == b'u' { 6 } else { 2 },
                b'a' if raw[at..].starts_with(b"adunit") => return Some((size, Some(at))),
                _ => at += 1,
            }
        }
        Some((size, None))
    }

    #[test]
    fn strings_check_every_lane_and_match_across_word_boundaries() {
        for pad in 0..24 {
            let mut raw = format!("\"{}adunit-one-adunit-two\",0", "x".repeat(pad)).into_bytes();
            for at in 1..raw.len() - 2 {
                let saved = raw[at];
                for byte in 0..=255 {
                    raw[at] = byte;
                    assert_eq!(string_span(&raw), reference(&raw), "{pad} {at} {byte}");
                }
                raw[at] = saved;
            }
        }
    }

    #[test]
    fn validates_all_three_byte_lanes_before_advancing() {
        let mut run: [u8; 24] = *"汉字、中文标点。".as_bytes().first_chunk().unwrap();
        assert!(three_byte_run(&run));
        for at in 0..24 {
            let saved = run[at];
            for byte in 0..=255 {
                run[at] = byte;
                let expected = if at % 3 == 0 {
                    (0xe1..=0xec).contains(&byte)
                } else {
                    (0x80..=0xbf).contains(&byte)
                };
                assert_eq!(three_byte_run(&run), expected, "{at} {byte}");
                let mut input = Vec::from(b"\"".as_slice());
                input.extend_from_slice(&run);
                input.extend_from_slice(b"adunit-1\"");
                assert_eq!(string_span(&input), reference(&input));
            }
            run[at] = saved;
        }
    }

    #[test]
    fn validates_escapes_and_utf8_even_after_a_marker() {
        for text in [
            r#"\"\\\/\b\f\n\r\t"#,
            r"\u00adunit",
            r"\ud83d\ude04",
            "汉é🙂",
            r"\uD800",
            r"\uDC00",
            r"\ud800\u0000",
            r"\u0g12",
            r"\x00",
        ] {
            let mut raw = format!("\"{text}adunit-{text}\",null").into_bytes();
            assert_eq!(string_span(&raw), reference(&raw));
            for at in 1..raw.len() {
                assert_eq!(string_span(&raw[..at]), reference(&raw[..at]));
                let saved = raw[at];
                for byte in [0, b'"', b'\\', b'a', 0x80, 0xbf, 0xc0, 0xe0, 0xf4, 0xff] {
                    raw[at] = byte;
                    assert_eq!(string_span(&raw), reference(&raw), "{text:?} {at} {byte}");
                }
                raw[at] = saved;
            }
        }
    }
}
