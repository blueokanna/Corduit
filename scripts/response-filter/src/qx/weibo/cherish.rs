//! qx-98, zmqcherish v0515.1 with the built-in defaults. Do not borrow
//! qx-286's broader ad predicates, search layout or launch timing rules.
use super::{Editor, Field, Page, Value, equals, nested, profile, replace_if_set};
use crate::qx::{WEIBO_LAUNCH, WEIBO_MAIN};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Route {
    Timeline,
    Cards,
    Trending,
    Search,
    Finder,
    Messages,
    Comments,
    Home,
    Extend,
    Php,
    Lua,
}

pub(super) fn select(script: &str, host: &str, path: &str, input: &Value) -> Option<Page> {
    let route = match (script, host) {
        (WEIBO_LAUNCH, "sdkapp.uve.weibo.com" | "wbapp.uve.weibo.com") => match path {
            "/interface/sdk/sdkad.php" => Route::Php,
            "/wbapplua/wbpullad.lua" => Route::Lua,
            _ => return None,
        },
        (WEIBO_MAIN, "api.weibo.cn" | "mapi.weibo.com") => match path.strip_prefix("/2/")? {
            "statuses/friends/timeline"
            | "statuses/unread_friends_timeline"
            | "statuses/unread_hot_timeline"
            | "groups/timeline" => Route::Timeline,
            "cardlist" | "video/community_tab" => Route::Cards,
            "page" if input.field("has_query").as_bool()? => Route::Trending,
            "searchall" | "search/container_timeline" | "search/container_discover" => {
                Route::Search
            }
            "search/finder" => Route::Finder,
            "messageflow" => Route::Messages,
            "comments/build_comments" => Route::Comments,
            "profile/me" => Route::Home,
            "statuses/extend" => Route::Extend,
            "!/live/media_homelist" => return Some(Page::Live),
            "video/remind_info" => return Some(Page::Remind),
            "checkin/show" => return Some(Page::Checkin),
            _ => return None,
        },
        _ => return None,
    };
    Some(Page::Cherish(route))
}

fn ad(doc: &mut Editor<'_>) -> Option<bool> {
    if doc.token()? != b'{' {
        return doc.skip().map(|_| false);
    }
    let mut promoted = false;
    doc.object(&["mblogtypename", "promotion"], |doc, key| {
        promoted |= match key {
            "promotion" => nested(doc, &["type"], "ad")?,
            _ => equals(doc, &["广告", "热推"])?,
        };
        Some(())
    })?;
    Some(promoted)
}

fn cards(doc: &mut Editor<'_>, mut pinned: bool) -> Option<()> {
    doc.array(|row, _| {
        let (mut grouped, mut post, mut promoted) = (false, false, false);
        row.object(&["card_group", "card_type", "mblog"], |doc, key| {
            match key {
                "mblog" => promoted = ad(doc)?,
                "card_type" => post = matches!(doc.json_number()?, Some(9 | 165)),
                _ if doc.token()? == b'[' => {
                    grouped = doc.array(|row, _| {
                        let mut omit = false;
                        row.object(&["card_type", "itemid"], |doc, key| {
                            omit |= match key {
                                "itemid" if pinned && doc.token()? == b'"' => {
                                    doc.string()?.contains("t:51")
                                }
                                "itemid" => return doc.skip(),
                                _ if doc.token()? == b'"' => equals(doc, &["118"])?,
                                _ => doc.json_number()? == Some(118),
                            };
                            Some(())
                        })?;
                        Some(!omit)
                    })? != 0;
                }
                _ => doc.skip()?,
            }
            Some(())
        })?;
        // removePage runs after removeCards. Only the first surviving card
        // has its pinned entries removed, even when earlier posts were ads.
        let keep = grouped || !post || !promoted;
        pinned &= !keep;
        Some(keep)
    })?;
    Some(())
}

fn search(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|row, _| {
        let (mut feed, mut promoted) = (false, false);
        row.object(&["data", "category"], |doc, key| {
            if key == "data" {
                promoted = ad(doc)?;
            } else {
                feed = equals(doc, &["feed"])?;
            }
            Some(())
        })?;
        Some(!feed || !promoted)
    })?;
    Some(())
}

fn finder(doc: &mut Editor<'_>) -> Option<()> {
    doc.member("channels", |doc| {
        doc.array(|row, _| {
            row.object(&["payload"], |doc, _| {
                if doc.token()? != b'{' {
                    return doc.skip();
                }
                doc.object(&["items"], |doc, _| search(doc))?;
                Some(())
            })?;
            Some(true)
        })?;
        Some(())
    })
}

fn home(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|row, _| {
        let mark = row.json.save();
        let mut id = None;
        let mut grid = false;
        row.object(&["itemId", "type"], |doc, key| {
            if key == "type" {
                grid = equals(doc, &["grid"])?;
            } else {
                id = Some(doc.string()?);
            }
            Some(())
        })?;
        match id.as_deref()? {
            "profileme_mine" => {
                row.json.restore(mark);
                profile::mine(row, false)?;
                Some(true)
            }
            "100505_-_newcreator" => Some(grid),
            "mine_attent_title"
            | "100505_-_meattent_pic"
            | "100505_-_newusertask"
            | "100505_-_vipkaitong"
            | "100505_-_hongbao2022"
            | "100505_-_adphoto"
            | "100505_-_hongrenjie2022"
            | "100505_-_weibonight2023"
            | "100505_-_advideo" => Some(false),
            id => Some(
                !id.match_indices("100505_-_meattent_-_").any(|(i, prefix)| {
                    id.as_bytes()
                        .get(i + prefix.len())
                        .is_some_and(u8::is_ascii_digit)
                }),
            ),
        }
    })?;
    Some(())
}

impl Route {
    pub(super) fn edit(self, doc: &mut Editor<'_>, key: &str, payload: &mut bool) -> Option<bool> {
        let keep = match (self, key) {
            (Self::Timeline, "ad" | "advertises" | "trends") => !doc.truthy()?,
            (Self::Timeline, "statuses") => {
                doc.array(|doc, _| Some(!ad(doc)?))?;
                true
            }
            (Self::Cards | Self::Trending, "cards") => {
                cards(doc, self == Self::Trending).map(|_| true)?
            }
            (Self::Search, "items") => search(doc).map(|_| true)?,
            (Self::Finder, "channelInfo") => finder(doc).map(|_| true)?,
            (Self::Messages, "messages") => {
                doc.array(|row, _| {
                    let mut keep = true;
                    row.object(&["msg_card"], |doc, _| {
                        if doc.token()? != b'{' {
                            return doc.skip();
                        }
                        doc.object(&["ad_tag"], |doc, _| {
                            keep = !doc.truthy()?;
                            Some(())
                        })?;
                        Some(())
                    })?;
                    Some(keep)
                })?;
                true
            }
            (Self::Comments, "datas") => {
                doc.array(|row, _| {
                    let mut keep = true;
                    row.object(&["adType"], |doc, _| {
                        keep = !equals(doc, &["广告", "推荐", "热推"])?;
                        Some(())
                    })?;
                    Some(keep)
                })?;
                true
            }
            (Self::Home, "items") => home(doc).map(|_| true)?,
            (Self::Extend, "trend") if doc.token()? == b'{' => profile::trend(doc)?,
            (Self::Extend, "follow_data" | "page_alerts" | "head_cards") => {
                replace_if_set(doc, b"null").map(|_| true)?
            }
            (Self::Extend, "custom_action_list") if doc.token()? == b'[' => {
                profile::menus(doc).map(|_| true)?
            }
            (Self::Php, "ads") => replace_if_set(doc, b"[]").map(|_| true)?,
            (Self::Php, "background_delay_display_time") => {
                replace_if_set(doc, b"86400000").map(|_| true)?
            }
            (Self::Php, "show_push_splash_ad") => replace_if_set(doc, b"false").map(|_| true)?,
            (Self::Lua, "cached_ad") => doc
                .member("ads", |doc| replace_if_set(doc, b"[]"))
                .map(|_| true)?,
            _ => return doc.skip().map(|_| true),
        };
        *payload = true;
        Some(keep)
    }
}
