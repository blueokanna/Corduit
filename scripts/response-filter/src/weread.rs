//! Operations selected by the archived WeRead Surge declaration (sg-230).
use super::{Value, decode};
use nextjson::json;

pub(super) const SCRIPT: &str =
    "https://raw.githubusercontent.com/Maasea/sgmodule/master/Script/WeRead/weread.js";

pub(super) fn response(path: &str, input: &Value, body: &[u8]) -> Option<Vec<u8>> {
    if !(200..300).contains(&input.get("status")?.as_u128()?) {
        return None;
    }
    let reply = match path {
        "/book/readingstat" | "/book/readingStat" => {
            let mut counts = json!({
                "friendFinishReadingCount":0, "friendReadingCount":0,
                "friendNotFollowingCount":0, "recommendUsers":[], "isReading":0,
                "readingCount":0, "finishReadingCount":0, "todayReadingCount":0
            });
            let fields = counts.as_object_mut()?;
            if path == "/book/readingstat" {
                fields.insert("markedStatus".into(), 1.into());
                fields.insert("readingUsers".into(), json!([]));
            } else {
                fields.insert("mixReadingUsers".into(), json!([]));
            }
            counts
        }
        "/book/chapterReview" => json!({"synckey":0, "shareCount":0}),
        "/groups/readerEntrance" => {
            let now = u64::try_from(input.get("unix_seconds")?.as_u128()?).ok()?;
            json!({"synckey":now, "hasGroup":0})
        }
        "/review/list" => json!({"refUsers":[], "hasMore":0, "totalCount":0,
            "removed":[], "columns":[], "atUsers":[], "reviews":[]}),
        "/user/profile" | "/mobileSync" => {
            let mut data = decode(body)?;
            let fields = data.as_object_mut()?;
            let counters = if path == "/user/profile" {
                fields.insert("exchangeMsg".into(), "".into());
                &["showMedal", "showReview", "canExchangeDay"][..]
            } else {
                fields.insert("discover".into(), false.into());
                &[
                    "discoverFeed",
                    "browseUpdate",
                    "notifCount",
                    "storyfeed",
                    "storyfeedUpdated",
                    "readingExchange",
                    "friendReviewUpdate",
                ][..]
            };
            for &key in counters {
                fields.insert(key.into(), 0.into());
            }
            data
        }
        _ => return None,
    };
    nextjson::to_vec(&reply).ok()
}
