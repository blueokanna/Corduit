//! HTTP transforms for archived Surge, Loon and QX declarations. The guest
//! has no imports. Both bytes and optional session data come from the host.
mod amap;
mod app2smile;
mod document;
mod qx;
#[cfg(test)]
mod tests;
mod tieba;
mod weread;
mod xhs;
mod xianyu;
mod xiaocan;

use nextjson::{DecodeConfig, Decoder, Map, NsonDeserialize, Value};
use std::cell::RefCell;

const AMAP: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Amap/AmapPure.v7.js";
const AMDC: &str = "https://raw.githubusercontent.com/ddgksf2013/Scripts/refs/heads/master/amdc.js";
const XHS: &str =
    "https://github.com/fmz200/wool_scripts/raw/main/Scripts/xiaohongshu/xiaohongshu.js";
const MAX_BODY: usize = 1 << 20;
const MAX_STATE: usize = 128 << 10;

thread_local! {
    static DOCUMENT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: u32) -> u32 {
    if len > 8 << 20 {
        return u32::MAX;
    }
    DOCUMENT.with_borrow_mut(|bytes| {
        bytes.resize(len as usize, 0);
        bytes.as_mut_ptr() as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn transform(ptr: u32, len: u32) -> u64 {
    invoke(ptr, len, |bytes| {
        *bytes = run(bytes)?;
        Some(())
    })
}

/// The host writes metadata and the UTF-8 body into a single allocation.
/// Lengths are independent so embedded NULs in the body are preserved.
#[unsafe(no_mangle)]
pub extern "C" fn transform_http_text_v1(ptr: u32, metadata: u32, body: u32) -> u64 {
    let Some(len) = metadata.checked_add(body) else {
        return 0;
    };
    invoke(ptr, len, |bytes| write_text(bytes, metadata as usize))
}

#[unsafe(no_mangle)]
pub extern "C" fn transform_http_binary_v1(ptr: u32, metadata: u32, body: u32) -> u64 {
    let Some(len) = metadata.checked_add(body) else {
        return 0;
    };
    invoke(ptr, len, |bytes| write_binary(bytes, metadata as usize))
}

fn write_binary(bytes: &mut Vec<u8>, metadata: usize) -> Option<()> {
    let (header, body) = bytes.split_at_mut_checked(metadata)?;
    let input = decode(header)?;
    if body.len() > MAX_BODY || input.get("body").is_some() || input.get("body_base64").is_some() {
        return None;
    }
    if amdc(&input) == Some(true) {
        bytes.clear();
        bytes.extend_from_slice(b"\x01ddgksf2013");
    } else if let Some(size) = tieba::binary(&input, body) {
        bytes.copy_within(metadata..metadata + size, 1);
        bytes[0] = 1;
        bytes.truncate(1 + size);
    } else {
        // A malformed suffix can invalidate earlier edits. The host retains
        // the original bytes and only consumes the buffer for operation 1.
        bytes[0] = 0;
        bytes.truncate(1);
    }
    Some(())
}

// QX AMDC V1.0.11. The host checks the literal alternatives in the sole
// User-Agent header. The dispatch response may contain arbitrary binary data.
fn amdc(input: &Value) -> Option<bool> {
    Some(
        input.field("script_path").as_str()? == AMDC
            && input.field("phase").as_str()? == "response"
            && input.field("qx_user_agent_match").as_bool()?
            && (200..300).contains(&input.field("status").as_i128()?)
            && (1..=65535).contains(&input.field("port").as_i128()?)
            && (input.field("host").as_str()? == "amdc.m.taobao.com"
                || input.field("path").as_str()? == "/amdc/mobileDispatch"),
    )
}

fn invoke(ptr: u32, len: u32, process: impl FnOnce(&mut Vec<u8>) -> Option<()>) -> u64 {
    DOCUMENT.with_borrow_mut(|bytes| {
        if bytes.as_ptr() as u32 != ptr || bytes.len() != len as usize {
            return 0;
        }
        if process(bytes).is_none() {
            return 0;
        }
        ((bytes.as_ptr() as u32 as u64) << 32) | bytes.len() as u64
    })
}

fn decode(bytes: &[u8]) -> Option<Value> {
    let mut decoder = Decoder::with_config(bytes, DecodeConfig::new().max_depth(48));
    let value = Value::nextdecode(&mut decoder).ok()?;
    decoder.end().ok()?;
    Some(value)
}

// Indexing a missing key in nextjson panics. Upstream fields are optional
// and individual entries can have a different schema from their siblings.
trait Field {
    fn field(&self, key: &str) -> &Value;
}

impl Field for Value {
    fn field(&self, key: &str) -> &Value {
        self.get(key).unwrap_or(&Value::Null)
    }
}

fn at<'a>(mut value: &'a mut Value, keys: &[&str]) -> Option<&'a mut Value> {
    for key in keys {
        value = value.get_mut(key)?;
    }
    Some(value)
}

fn rows<'a>(value: &'a mut Value, keys: &[&str]) -> Option<&'a mut Vec<Value>> {
    at(value, keys)?.as_array_mut()
}

fn truthy(v: &Value) -> bool {
    !v.is_null() && v.as_bool() != Some(false) && v.as_f64() != Some(0.0) && v.as_str() != Some("")
}

#[derive(Default)]
struct Changes {
    body: Option<Vec<u8>>,
    state: Option<String>,
}

enum Response {
    #[cfg(feature = "html")]
    Redirect(String),
    Replace(Changes),
    Compact(document::Deletions),
    Splices(document::editor::Splices),
    Patch(document::Patch),
}

impl Changes {
    fn save(&mut self, text: &str) {
        self.state = Some(if text.len() <= MAX_STATE {
            text.to_owned()
        } else {
            String::new()
        });
    }
}

fn run(bytes: &[u8]) -> Option<Vec<u8>> {
    let input = decode(bytes)?;
    if input.field("phase").as_str() == Some("request") {
        if input.field("port").as_u128()? != 443 {
            return None;
        }
        return match input.field("script_path").as_str()? {
            AMAP if input.field("host").as_str()? == "m5.amap.com" => {
                amap::splash(input.field("path").as_str()?)
            }
            xiaocan::GATE => xiaocan::gate(&input),
            qx::RAIL => qx::rail_request(&input),
            xianyu::SCRIPT | xianyu::SCRIPT_V9 => xianyu::settings(&input),
            _ => None,
        };
    }
    let body = input.get("body")?.as_str()?.as_bytes();
    let out = match filter(&input, body)? {
        #[cfg(feature = "html")]
        Response::Redirect(location) => return redirect(location),
        Response::Replace(out) => out,
        Response::Splices(edits) => Changes {
            body: Some(edits.render(body, &[])),
            state: None,
        },
        Response::Patch(patch) => Changes {
            body: Some(patch.render(body)),
            state: None,
        },
        Response::Compact(feed) => {
            let mut bytes = body.to_vec();
            feed.compact(&mut bytes, 0, 0);
            Changes {
                body: Some(bytes),
                state: None,
            }
        }
    };
    encode(out, false)
}

fn json_reply(status: u16, body: &str) -> Option<Vec<u8>> {
    nextjson::to_vec(&nextjson::json!({"action":"respond", "status":status, "content_type":"application/json", "body":body})).ok()
}

#[cfg(feature = "html")]
fn redirect(location: String) -> Option<Vec<u8>> {
    nextjson::to_vec(&nextjson::json!({"action":"redirect", "location":location})).ok()
}

fn write_text(bytes: &mut Vec<u8>, metadata: usize) -> Option<()> {
    const FORWARD: &[u8] = b"{\"action\":\"forward\"}\0";
    let (header, body) = bytes.split_at_checked(metadata)?;
    let input = decode(header)?;
    if input.get("body").is_some() || input.get("body_base64").is_some() {
        return None;
    }
    match filter(&input, body)? {
        #[cfg(feature = "html")]
        Response::Redirect(location) => *bytes = redirect(location)?,
        Response::Replace(out) => *bytes = encode(out, true)?,
        Response::Splices(edits) => edits.write(bytes, metadata, FORWARD),
        Response::Patch(patch) => patch.write(bytes, metadata, FORWARD),
        Response::Compact(feed) => {
            if metadata < FORWARD.len() {
                return None;
            }
            feed.compact(bytes, metadata, FORWARD.len());
            bytes[..FORWARD.len()].copy_from_slice(FORWARD);
        }
    }
    Some(())
}

fn filter(input: &Value, body: &[u8]) -> Option<Response> {
    if body.len() > MAX_BODY {
        return None;
    }
    if input.get("phase")?.as_str()? != "response" || input.get("port")?.as_u128()? != 443 {
        return None;
    }
    let host = input.get("host")?.as_str()?;
    let path = input.get("path")?.as_str()?;
    let mut out = Changes::default();
    let state = input.get("state");
    match (input.get("script_path")?.as_str()?, host) {
        // qx-0 declares this upload analyzer in the response phase. Preserve
        // the origin response without treating it as a placement request.
        (qx::RAIL, "ad.12306.cn") => (),
        (
            script @ (qx::AMAP
            | qx::WECHAT
            | qx::WEIXIN110
            | qx::WECHAT_ARTICLE
            | qx::PEOPLE_NEWS
            | qx::DOUBAN
            | qx::ZHIHU
            | qx::AMAP_LEGACY
            | qx::CAIXIN
            | qx::FLY
            | qx::JD
            | qx::STARTUP
            | qx::SF
            | qx::STAY
            | qx::COOLAPK
            | qx::REDBOOK
            | qx::WEIBO
            | qx::WEIBO_MAIN
            | qx::WEIBO_LAUNCH
            | qx::WEIBO_INFO
            | qx::WEIBO_TOPIC
            | qx::CAINIAO
            | qx::BING
            | qx::BILIBILI_CC
            | qx::CHELAILE
            | qx::REDDIT
            | qx::CAIYUN
            | qx::KEEP
            | qx::SMZDM
            | qx::XIMALAYA
            | qx::BUS
            | qx::APPLET),
            _,
        ) => {
            if let Some(response) = qx::response(script, host, path, input, body) {
                return Some(response);
            }
        }
        (tieba::JSON, "tiebac.baidu.com") => {
            out.body = tieba::text(path, input, body);
        }
        (weread::SCRIPT, "i.weread.qq.com") => {
            out.body = weread::response(path, input, body);
        }
        (script @ (app2smile::ADS | app2smile::NEWS | app2smile::QIDIAN), _) => {
            if let Some(response) = app2smile::response(script, host, path, input, body) {
                return Some(response);
            }
        }
        (xianyu::SCRIPT | xianyu::SCRIPT_V9, "acs.m.goofish.com" | "g-acs.m.goofish.com") => {
            out.body = xianyu::response(input, path, body);
        }
        (id @ (xiaocan::CORE | xiaocan::CORE_V14), "gw.xiaocantech.com") if path == "/rpc" => {
            out.body = xiaocan::response(input, body, id == xiaocan::CORE_V14);
        }
        (AMAP, "ai.amap.com") if path == "/v1/ai_rec/home_qs" => {
            amap::stream(std::str::from_utf8(body).ok()?, state, &mut out)
        }
        (AMAP, "m5.amap.com" | "m5-zb.amap.com") => {
            if let Some(mut json) = decode(body)
                && amap::edit(path, &mut json)
            {
                out.body = Some(nextjson::to_vec(&json).ok()?);
            }
        }
        (XHS, "edith.xiaohongshu.com" | "rec.xiaohongshu.com" | "www.xiaohongshu.com") => {
            return xhs::response(host, path, input.get("has_query")?.as_bool()?, body, state);
        }
        _ => return None,
    }
    Some(Response::Replace(out))
}

fn encode(mut out: Changes, separate_text: bool) -> Option<Vec<u8>> {
    if out.body.as_ref().is_some_and(|s| s.len() > MAX_BODY) {
        return None;
    }
    let mut reply = Map::new();
    reply.insert("action".into(), "forward".into());
    if !separate_text && let Some(body) = out.body.take() {
        reply.insert("body".into(), String::from_utf8(body).ok()?.into());
    }
    if let Some(data) = out.state {
        reply.insert("state".into(), data.into());
    }
    let mut bytes = nextjson::to_vec(&Value::Object(reply)).ok()?;
    if let Some(body) = out.body {
        bytes.reserve_exact(1 + body.len());
        bytes.push(0);
        bytes.extend_from_slice(&body);
    }
    Some(bytes)
}
