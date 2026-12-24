//! A named routing predicate. The host provides one fresh instance per call.
use nextjson::Value;
use std::cell::RefCell;

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[unsafe(no_mangle)]
pub extern "C" fn alloc(len: u32) -> u32 {
    if len > 65536 {
        return u32::MAX;
    }
    INPUT.with_borrow_mut(|bytes| {
        bytes.resize(len as usize, 0);
        bytes.as_mut_ptr() as u32
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn matches_json(ptr: u32, len: u32) -> i32 {
    INPUT.with_borrow(|bytes| {
        if bytes.as_ptr() as u32 != ptr || bytes.len() != len as usize {
            return 0;
        }
        i32::from(matches_request(bytes))
    })
}

fn matches_request(bytes: &[u8]) -> bool {
    let Ok(doc) = nextjson::from_slice::<Value>(bytes) else {
        return false;
    };
    doc["version"].as_u64() == Some(1)
        && matches!(doc["method"].as_str(), Some("GET" | "HEAD"))
        && doc["url"]
            .as_str()
            .is_some_and(|url| url.starts_with("https://example.org/assets/"))
        && doc["user_agent"]
            .as_str()
            .is_some_and(|ua| ua.starts_with("Demo/"))
}
