//! QX Amap. Both spellings of the script URL appear in the catalog, with
//! different host lists and endpoint sets. Neither uses AmapPure session data.
use super::{AMAP, AMAP_LEGACY, Editor, Response};

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Splash,
    Home,
    Profile,
    Words,
    Messages,
    Notices,
    Resources,
    Settings,
    Nearby,
}

impl Page {
    fn select(script: &str, host: &str, path: &str) -> Option<Self> {
        let permitted = match script {
            AMAP => matches!(
                host,
                "m5.amap.com"
                    | "m5-zb.amap.com"
                    | "center.amap.com"
                    | "amap-aos-info-nogw.amap.com"
                    | "ai.amap.com"
            ),
            AMAP_LEGACY => {
                host.len() <= 253
                    && host.strip_suffix(".amap.com")?.split('.').all(|label| {
                        (1..=63).contains(&label.len())
                            && !label.starts_with('-')
                            && !label.ends_with('-')
                            && label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
            }
            _ => false,
        };
        if !permitted {
            return None;
        }
        Some(match path.strip_prefix("/ws/")? {
            "valueadded/alimama/splash_screen" => Self::Splash,
            "faas/amap-navigation/main-page"
            | "faas/amap-navigation/main-page-assets"
            | "faas/amap-navigation/main-page-aiqs" => Self::Home,
            "shield/dsp/profile/index/nodefaas" | "shield/dsp/profile/index/nodefaasv3" => {
                Self::Profile
            }
            "shield/search/new_hotword" => Self::Words,
            "msgbox/pull" => Self::Messages,
            _ if script == AMAP_LEGACY => return None,
            "message/notice/list" => Self::Notices,
            "promotion-web/resource" | "promotion-web/resource/home" => Self::Resources,
            "shield/frogserver/aocs/updatable" => Self::Settings,
            "shield/search/nearbyrec_smart" => Self::Nearby,
            _ => return None,
        })
    }
}

fn splash(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let seen = doc.object(&["set", "creative"], |doc, key| match key {
            "set" => doc.member("setting", |doc| doc.assign(["display_time"], ["0"])),
            _ => {
                let count = doc.array(|doc, i| {
                    if i == 0 {
                        doc.assign(["start_time", "end_time"], ["2240150400"; 2])?;
                    } else {
                        doc.skip()?;
                    }
                    Some(true)
                })?;
                (count != 0).then_some(())
            }
        })?;
        (seen == 3).then_some(true)
    })?;
    Some(())
}

fn cards(doc: &mut Editor<'_>, page: Page) -> Option<()> {
    doc.values(|doc| {
        let mut keep = false;
        doc.object(&["dataType"], |doc, _| {
            keep = matches!(
                (page, doc.string()?.as_ref()),
                (Page::Home, "LoginCard" | "FrequentLocation")
                    | (Page::Profile, "MyOrderCard" | "GdRecommendCard")
            );
            Some(())
        })?;
        Some(keep)
    })
}

fn clear(doc: &mut Editor<'_>) -> Option<()> {
    match doc.token()? {
        b'[' | b'{' => doc.replace("[]"),
        _ => doc.skip(),
    }
}

fn pull(doc: &mut Editor<'_>) -> Option<()> {
    if doc.token()? == b'{' {
        doc.object(&["msgs"], |doc, _| clear(doc))?;
        Some(())
    } else {
        doc.skip()
    }
}

fn data(doc: &mut Editor<'_>, page: Page) -> Option<()> {
    const OMIT: [&str; 5] = [
        "coupon",
        "scene",
        "activity",
        "commodity_rec",
        "operation_activity",
    ];
    const SETTINGS: [&str; 6] = [
        "gd_notch_logo",
        "home_business_position_config",
        "his_input_tip",
        "operation_layer",
        "aiNative",
        "ai_",
    ];
    doc.retain_fields(|doc, key| {
        match (page, key) {
            (Page::Splash, "ad") => splash(doc)?,
            (Page::Home | Page::Profile, "cardList") => cards(doc, page)?,
            (Page::Home, "pull3") => pull(doc)?,
            (Page::Home, "business_position" | "mapBizList")
            | (Page::Resources, "icon" | "banner" | "tips" | "popup" | "bubble" | "other")
            | (Page::Notices, "noticeList")
            | (Page::Words, "header_hotword") => clear(doc)?,
            (Page::Profile, "tipData") => return doc.skip().map(|_| false),
            (Page::Settings, _) if SETTINGS.iter().any(|s| key.starts_with(s)) => {
                doc.replace(r#"{"status":1,"version":"","value":""}"#)?;
            }
            (Page::Nearby, "modules") => {
                doc.array(|doc, _| {
                    if doc.token()? == b'"' {
                        Some(!OMIT.contains(&doc.string()?.as_ref()))
                    } else {
                        doc.skip().map(|_| true)
                    }
                })?;
            }
            (Page::Nearby, _) if OMIT.contains(&key) => return doc.skip().map(|_| false),
            _ => doc.skip()?,
        }
        Some(true)
    })
}

pub(super) fn response(script: &str, host: &str, path: &str, body: &[u8]) -> Option<Response> {
    let page = Page::select(script, host, path)?;
    let mut doc = Editor::new(body);
    doc.object(
        &[
            "data", "msgs", "pull3", "success", "result", "error", "code", "infocode",
        ],
        |doc, key| match key {
            "data" if page != Page::Messages => data(doc, page),
            "msgs" if page == Page::Messages => clear(doc),
            "pull3" if page == Page::Messages => pull(doc),
            "success" | "result" => {
                matches!(doc.raw()?, b"true" | b"\"true\"" | b"1" | b"\"1\"").then_some(())
            }
            "error" => (!doc.truthy()?).then_some(()),
            "code" | "infocode" => matches!(
                doc.raw()?,
                b"1" | b"\"1\"" | b"10000" | b"\"10000\"" | b"200" | b"\"200\""
            )
            .then_some(()),
            _ => doc.skip(),
        },
    )?;
    doc.finish()
}
