//! Display metadata shared by node and policy-group configuration.
use super::OutboundConfig;
use nextjson::{Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterialSymbolFamily {
    Outlined,
    Rounded,
    Sharp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaterialIcon<'a> {
    pub name: &'a str,
    pub family: MaterialSymbolFamily,
    pub fill: bool,
    pub weight: u16,
    pub grade: i16,
    pub optical_size: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconMetadata<'a> {
    Material(MaterialIcon<'a>),
    Https(&'a str),
}

impl OutboundConfig {
    /// Return the symbol reference or HTTPS address used by hosts that only
    /// need the icon source.
    pub fn icon(&self) -> Option<&str> {
        match self.options.get("icon")? {
            Value::String(source) => Some(source),
            Value::Object(fields) => fields.get("source")?.as_str(),
            _ => None,
        }
    }

    /// Parse presentation metadata without fetching the icon or loading fonts.
    pub fn icon_metadata(&self) -> Option<IconMetadata<'_>> {
        let value = self.options.get("icon")?;
        let source = self.icon()?;
        let fields = value.as_object();
        if let Some(name) = source.strip_prefix("material:") {
            return material(name, fields).map(IconMetadata::Material);
        }
        (fields.is_none()
            && source.len() <= 2048
            && source.starts_with("https://")
            && !source.contains(['?', '#'])
            && crate::common::http::parse_url(source).is_ok_and(|url| url.scheme == "https"))
        .then_some(IconMetadata::Https(source))
    }

    pub(super) fn valid_icon(&self) -> bool {
        !self.options.contains_key("icon") || self.icon_metadata().is_some()
    }
}

fn material<'a>(name: &'a str, fields: Option<&Map>) -> Option<MaterialIcon<'a>> {
    if !(1..=64).contains(&name.len())
        || name.split('_').any(|part| {
            part.is_empty()
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
    {
        return None;
    }
    if fields.is_some_and(|fields| {
        fields.keys().any(|key| {
            !matches!(
                key,
                "source" | "family" | "fill" | "weight" | "grade" | "optical-size"
            )
        })
    }) {
        return None;
    }

    let get = |key| fields.and_then(|fields| fields.get(key));
    let family = match get("family").map_or(Some("rounded"), Value::as_str)? {
        "outlined" => MaterialSymbolFamily::Outlined,
        "rounded" => MaterialSymbolFamily::Rounded,
        "sharp" => MaterialSymbolFamily::Sharp,
        _ => return None,
    };
    let fill = get("fill").map_or(Some(false), Value::as_bool)?;
    let weight = get("weight").map_or(Some(400), crate::common::json_map::exact_i64)?;
    let grade = get("grade").map_or(Some(0), crate::common::json_map::exact_i64)?;
    let optical_size = get("optical-size").map_or(Some(24), crate::common::json_map::exact_i64)?;
    if !(100..=700).contains(&weight)
        || !(-25..=200).contains(&grade)
        || !(20..=48).contains(&optical_size)
    {
        return None;
    }
    Some(MaterialIcon {
        name,
        family,
        fill,
        weight: weight as u16,
        grade: grade as i16,
        optical_size: optical_size as u16,
    })
}
