//! smzdm_json V1.0.6. Each operation is scoped to its declared service.
use super::{Editor, Response, data, versioned};

fn schedule(doc: &mut Editor<'_>) -> Option<()> {
    doc.assign(
        [
            "start_date",
            "end_date",
            "unix_start_date",
            "unix_end_date",
            "is_show_ad",
        ],
        [
            r#""2030-12-24 00:00:00""#,
            r#""2030-12-24 23:59:59""#,
            r#""1924272000""#,
            r#""1924358399""#,
            r#""0""#,
        ],
    )
}

fn rows(doc: &mut Editor<'_>, name: &str) -> Option<()> {
    let key = match name {
        "banner" => "tag",
        "banner_v2" => "cell_type",
        "big_banner" => "logo_title",
        "search" => "article_tag",
        "list" => "zz_content",
        _ => "ad_banner_id",
    };
    doc.array(|row, _| {
        let mut keep = name != "banner_v2";
        row.object(&[key], |doc, _| {
            if name == "list" {
                doc.object(&["model_type"], |doc, _| {
                    keep = doc.string()? != "ads";
                    Some(())
                })?;
                return Some(());
            }
            keep = match name {
                "rows" => {
                    doc.skip()?;
                    false
                }
                "baike" => doc.raw()? == b"\"\"",
                "banner_v2" if doc.token()? == b'"' => doc.string()? == "21028",
                _ if doc.token()? == b'"' => doc.string()? != "广告",
                _ => {
                    doc.skip()?;
                    name != "banner_v2"
                }
            };
            Some(())
        })?;
        Some(keep)
    })?;
    Some(())
}

fn content(doc: &mut Editor<'_>, kind: &str) -> Option<()> {
    match kind {
        "banner" | "list" => rows(doc, kind),
        "circular_banner" => doc.member("circular_banner_option", |doc| {
            doc.assign(
                ["background", "color_card", "img"],
                [r#""1""#, r##""#ffffff""##, r#""""#],
            )
        }),
        _ => doc.skip(),
    }
}

fn components(doc: &mut Editor<'_>) -> Option<()> {
    doc.array(|doc, _| {
        let (mut kind, mut earlier) = (None, None);
        doc.object(&["zz_type", "zz_content"], |doc, key| {
            if key == "zz_type" {
                kind = Some(doc.string()?);
            } else if let Some(kind) = kind.as_deref() {
                content(doc, kind)?;
            } else {
                // Some responses put the payload before its discriminator.
                earlier = Some(doc.json.save());
                doc.skip()?;
            }
            Some(())
        })?;
        if let (Some(mark), Some(kind @ ("banner" | "list" | "circular_banner"))) =
            (earlier, kind.as_deref())
        {
            let after = doc.json.save();
            doc.json.restore(mark);
            content(doc, kind)?;
            doc.json.restore(after);
        }
        Some(!matches!(kind.as_deref(), Some("top_banner" | "hongbao")))
    })?;
    Some(())
}

pub(super) fn response(host: &str, path: &str, body: &[u8]) -> Option<Response> {
    let mut doc = Editor::new(body);
    let edit: fn(&mut Editor<'_>) -> Option<()> = match (host, path) {
        ("app-api.smzdm.com", "/util/loading") => |doc| {
            doc.array(|doc, _| {
                schedule(doc)?;
                Some(true)
            })?;
            Some(())
        },
        _ if host
            .strip_suffix(".zdmimg.com")
            .is_some_and(|s| !s.is_empty())
            && versioned(path, "/cpm/api/v", "/advert_distribution/get_all_advertise") =>
        {
            schedule
        }
        ("homepage-api.smzdm.com", "/v3/home") => |doc| doc.member("component", components),
        ("haojia-api.smzdm.com", "/home/list") => |doc| {
            doc.object(&["banner_v2", "rows"], rows)?;
            Some(())
        },
        ("haojia.m.smzdm.com", "/detail_modul/article_releated_modul") => {
            |doc| doc.assign(["lanmu_qikan"], ["{}"])
        }
        ("s-api.smzdm.com", "/sou/search_default_keyword") => |doc| {
            if doc.token()? != b'{' {
                return None;
            }
            doc.replace(r#"{"home":[{"keyword":"","show_search_word":"","source":"发现"}]}"#)
        },
        ("s-api.smzdm.com", "/sou/filter/tags/hot_tags") => |doc| doc.assign(["hongbao"], ["{}"]),
        ("s-api.smzdm.com", "/sou/list_v10") => |doc| doc.member("rows", |doc| rows(doc, "search")),
        ("baike-api.smzdm.com", "/home_v3/list") => {
            |doc| doc.member("rows", |doc| rows(doc, "baike"))
        }
        ("zhiyou.m.smzdm.com", "/user/vip/ajax_get_banner") => {
            |doc| doc.member("big_banner", |doc| rows(doc, "big_banner"))
        }
        _ => return None,
    };
    data(&mut doc, edit)?;
    doc.finish()
}
