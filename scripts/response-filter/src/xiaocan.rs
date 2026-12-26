//! XiaocanPure v13 and v14. The host authorizes method names and individual
//! header tests. Login errors and unidentified calls pass through.
mod placement;
use super::{Field, Value, decode, rows};

pub(super) const CORE: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v13.js";
pub(super) const CORE_V14: &str =
    "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.v14.js";
pub(super) const GATE: &str = "https://raw.githubusercontent.com/Hey-sayiwanna/Surge-Modules/main/Xiaocan/XiaocanPure.Gate.v13.js";

pub(super) fn gate(input: &Value) -> Option<Vec<u8>> {
    let path = input.field("path").as_str()?;
    let body = match input.field("host").as_str()? {
        "tm.sigmob.cn" | "c.tobidad.cn" | "c.etoolads.cn" if path.starts_with("/strategy/") => {
            r#"{"code":20001,"status_code":20001,"ret":102006,"reason":162,"msg":"no ad","desc":"no ad","data":null}"#
        }
        "api-access.pangolin-sdk-toutiao.com"
        | "api-access.pangolin-sdk-toutiao-b.com"
        | "api-access.pangolin-sdk-toutiao1.com"
            if path.starts_with("/api/ad/union/mediation/exchange/")
                || path.starts_with("/api/ad/union/sdk/get_ads/") =>
        {
            r#"{"request_id":"00000000-0000-0000-0000-000000000000","status_code":20001,"reason":233,"desc":"no ad"}"#
        }
        _ => return None,
    };
    super::json_reply(200, body)
}

pub(super) fn response(input: &Value, bytes: &[u8], v14: bool) -> Option<Vec<u8>> {
    let operation = Operation::select(input)?;
    if bytes.len() > 524288 || !(200..300).contains(&input.field("status").as_u128()?) {
        return None;
    }
    let mut doc = decode(bytes)?;
    doc.as_object()?;
    if let Some(code) = doc.field("status").get("code")
        && code.as_i128() != Some(0)
        && code.as_str() != Some("0")
    {
        return None;
    }
    let argument = input.field("argument").as_str().unwrap_or_default();
    if !edit(operation, &mut doc, argument, v14) {
        return None;
    }
    nextjson::to_vec(&doc)
        .ok()
        .filter(|out| out.len() <= 524288)
}

fn clear(doc: &mut Value, key: &str) -> bool {
    if let Some(list) = rows(doc, &[key]).filter(|v| !v.is_empty()) {
        list.clear();
        return true;
    }
    false
}

fn disable(doc: &mut Value, keys: &[&str]) -> bool {
    let mut changed = false;
    for key in keys {
        if let Some(value) = doc.get_mut(key).filter(|v| v.as_bool() == Some(true)) {
            *value = false.into();
            changed = true;
        }
    }
    changed
}

fn nullify(doc: &mut Value, keys: &[&str]) -> bool {
    let mut changed = false;
    for key in keys {
        if let Some(value) = doc.get_mut(key).filter(|v| !v.is_null()) {
            *value = Value::Null;
            changed = true;
        }
    }
    changed
}

fn set(doc: &mut Value, key: &str, value: Value) -> bool {
    if let Some(map) = doc.as_object_mut()
        && map.get(key) != Some(&value)
    {
        map.insert(key.into(), value);
        return true;
    }
    false
}

fn ad_group(group: &Value) -> bool {
    let Some(name) = group.field("name").as_str() else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    [
        "tobid", "gromore", "pangle", "csj", "sigmob", "splash", "open_ad", "adn",
    ]
    .iter()
    .any(|term| lower.contains(term))
}

enum Operation {
    Placement,
    Group,
    Tracking,
    Ad,
    Clear(&'static str),
    Index,
    Invitation,
    FreeOrderInvitation,
    SignInDays,
    Points,
    Badge,
    Vip,
    Coupon,
    Popup { activity: bool },
    Challenge,
    Share,
    Marketing,
}

impl Operation {
    // Most traffic on /rpc is unrelated. Dispatch before parsing even a
    // single body field so a dense unrelated response cannot exhaust fuel.
    fn select(input: &Value) -> Option<Self> {
        Some(match input.field("rpc_method").as_str()? {
            "PlacementMatchService.BatchMatchPlacement" => Self::Placement,
            "ExperimentService.CheckUserInGroup" => Self::Group,
            "ExperimentService.IndexTracking" => Self::Tracking,
            "AdMobileService.MatchPlacement" => Self::Ad,
            "NudgeMarketingApiService.GetActivities" => Self::Clear("items"),
            "NudgeMarketingApiService.GetIndexTabActivity" => Self::Index,
            "TaskCenterMobile.IsInvited" => Self::Invitation,
            "SilkwormFreeOrderClient.UserBeenInvited"
                if input
                    .field("rpc_user_agent_prefix")
                    .as_str()?
                    .eq_ignore_ascii_case("XC;") =>
            {
                Self::FreeOrderInvitation
            }
            "VipRightsService.UserSignInDays"
                if input.field("rpc_env_empty").as_bool() == Some(true) =>
            {
                Self::SignInDays
            }
            "ActivityTaskMobileService.WaitClaimedPoints" => Self::Points,
            "FusionService.GetHomeWidgets" => Self::Clear("widgets"),
            "SilkwormVipAchievements.GetBadgeOverview" => Self::Badge,
            "SilkwormVipMobile.VipPopup" => Self::Vip,
            "SilkwormVipMobile.RebornCouponPopup" => Self::Coupon,
            "NewUserMobileService.IsShowActiveVipPopup"
            | "NewUserMobileService.IsShowOrderAwardPopup"
            | "NewUserMobileService.NewMemberPopup" => Self::Popup { activity: false },
            "NewUserMobileService.IsNewUserAndShowPopup" => Self::Popup { activity: true },
            "ChallengeService.MAChallengePopUp" => Self::Challenge,
            "SilkwormShareSupportService.CheckActivityEligibility" => Self::Share,
            "SilkwormMobileMarketingService.GetUserMarketingInfoV2" => Self::Marketing,
            "SilkwormFreeOrderClient.RollingInfo" => Self::Clear("list"),
            "NewUserMobileService.GetFullRewardBanner"
            | "VipRightsService.TencentVipUsersBanner"
            | "VipRightsService.SignInUsersBanner"
            | "VipRightsService.FreeOrderUsersBanner" => Self::Clear("users"),
            _ => return None,
        })
    }
}

fn edit(operation: Operation, doc: &mut Value, argument: &str, v14: bool) -> bool {
    let mut changed = false;
    let options = || placement::Options::parse(argument, v14);
    match operation {
        Operation::Placement => return placement::edit(doc, options),
        Operation::Group => {
            let group = doc.field("group");
            let id = group.field("id").as_i128();
            if (ad_group(group)
                || matches!(id, Some(476 | 580))
                || (id == Some(480) && v14 && options().skip_launch))
                && let Some(map) = doc.as_object_mut()
            {
                changed = map.remove("group").is_some();
            }
        }
        Operation::Tracking => {
            let skip_launch = v14 && options().skip_launch;
            for item in rows(doc, &["items"]).into_iter().flatten() {
                let Some(exp) = item.get_mut("experiment") else {
                    continue;
                };
                let group = exp.field("group");
                let id = exp.field("experiment_id");
                if group.is_object()
                    && (matches!(id.as_i128(), Some(181 | 226))
                        || matches!(id.as_str(), Some("181" | "226"))
                        || (skip_launch
                            && (id.as_i128() == Some(182) || id.as_str() == Some("182")))
                        || ad_group(group))
                    && let Some(map) = exp.as_object_mut()
                {
                    changed |= map.remove("group").is_some();
                }
            }
        }
        Operation::Ad => {
            let Some(data) = doc.get_mut("data") else {
                return false;
            };
            changed |= set(data, "ad_open", 0.into());
            changed |= clear(data, "ad_type");
            changed |= clear(data, "ad_source");
            for key in [
                "ios_ad_id",
                "ios_slot_id",
                "android_ad_id",
                "android_slot_id",
                "harmony_ad_id",
                "harmony_slot_id",
                "ad_photo",
            ] {
                if data.field(key).is_string() {
                    changed |= set(data, key, "".into());
                }
            }
        }
        Operation::Clear(key) => return clear(doc, key),
        Operation::Index => {
            changed |= clear(doc, "items");
            changed |= nullify(doc, &["item", "activity", "data"]);
        }
        Operation::Invitation => {
            return disable(doc, &["is_invited", "has_stock", "has_ongoing"]);
        }
        Operation::FreeOrderInvitation => return disable(doc, &["is_invited", "is_participate"]),
        Operation::SignInDays => {
            return doc.field("is_today_signed").as_bool() == Some(false)
                && set(doc, "is_today_signed", true.into());
        }
        Operation::Points => {
            let Some(data) = doc.get_mut("data") else {
                return false;
            };
            if data
                .field("unreceived_point")
                .as_i128()
                .is_some_and(|n| n != 0)
            {
                changed |= set(data, "unreceived_point", 0.into());
            }
            changed |= nullify(data, &["task_detail"]);
        }
        Operation::Badge => {
            if !doc.field("notice").is_null()
                && let Some(map) = doc.as_object_mut()
            {
                changed = map.remove("notice").is_some();
            }
        }
        Operation::Vip => {
            for item in rows(doc, &["list"]).into_iter().flatten() {
                changed |= set(item, "is_showed", true.into());
            }
        }
        Operation::Coupon => {
            if let Some(data) = doc.get_mut("data") {
                changed |= set(data, "is_showed", true.into());
            }
        }
        Operation::Popup { activity } => {
            changed |= disable(doc, &["show", "target_show"]);
            if activity && let Some(data) = doc.get_mut("activity") {
                changed |= disable(data, &["show"]);
            }
        }
        Operation::Challenge => {
            if let Some(data) = doc.get_mut("data")
                && (!data.field("pop_up").is_null() || !data.field("vip_pop_up").is_null())
            {
                changed |= set(data, "pop_up", Value::Null);
                changed |= set(data, "vip_pop_up", Value::Null);
            }
        }
        Operation::Share => {
            return disable(
                doc,
                &[
                    "show_red_packet_guide",
                    "show_red_packet_rain_popup",
                    "show_free_lottery_popup",
                    "show_home_guide_v2",
                ],
            );
        }
        Operation::Marketing => {
            changed |= disable(
                doc,
                &[
                    "if_force_screen",
                    "if_celebrate",
                    "if_page_gift",
                    "show_vip_gift_tip",
                ],
            );
            if doc
                .field("user_force_screen_list")
                .as_array()
                .is_some_and(|v| !v.is_empty())
            {
                changed |= nullify(doc, &["user_force_screen_list"]);
            }
            if let Some(data) = doc.get_mut("show_free_lottery") {
                changed |= disable(data, &["if_show"]);
            }
            if let Some(data) = doc.get_mut("user_marketing") {
                changed |= disable(
                    data,
                    &["if_in_app_review", "if_show_course", "if_order_show_course"],
                );
            }
        }
    }
    changed
}
