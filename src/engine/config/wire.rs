//! Codec views keep the public hash tables and flattened JSON layout stable.
use super::{InboundConfig, InboundType, OutboundConfig, OutboundType, default_bind_address};
use crate::common::json_map::{CheckedValue, MapRef};
use nextjson::{FormatEncoder, Map, NsonDeserialize, NsonSchema, NsonSerialize, TypeSchema, Value};

impl InboundConfig {
    pub(crate) const RESERVED_FIELDS: [&'static str; 4] = ["type", "tag", "listen", "port"];

    pub(super) fn validate_options(&self) -> nextjson::Result<()> {
        if Self::RESERVED_FIELDS
            .iter()
            .any(|key| self.options.contains_key(*key))
        {
            return Err(nextjson::Error::custom(
                "inbound options contain a reserved field",
            ));
        }
        if matches!(self.inbound_type, InboundType::Tproxy | InboundType::Redir) {
            if self.options.keys().any(|field| field != "udp") {
                return Err(nextjson::Error::custom(
                    "unsupported transparent inbound option",
                ));
            }
            self.transparent_udp()?;
        }
        Ok(())
    }

    pub(crate) fn transparent_udp(&self) -> nextjson::Result<bool> {
        match self.options.get("udp") {
            None | Some(Value::Bool(false)) => Ok(false),
            Some(Value::Bool(true)) if self.inbound_type == InboundType::Tproxy => Ok(true),
            Some(Value::Bool(true)) => Err(nextjson::Error::custom(
                "REDIRECT is TCP-only, use TPROXY for transparent UDP",
            )),
            _ => Err(nextjson::Error::custom(
                "transparent inbound udp must be a boolean",
            )),
        }
    }
}

impl OutboundConfig {
    pub(crate) const RESERVED_FIELDS: [&'static str; 4] = ["type", "tag", "server", "port"];

    // A transport-bearing name is only valid on a complete node. Treating it
    // as a plain OutboundType alias would lose the choice on serialization.
    const NAIVE_QUIC: &'static str = "naive+quic";

    pub(super) fn node_kind(name: &str) -> Option<OutboundType> {
        match name {
            Self::NAIVE_QUIC => Some(OutboundType::Naive),
            _ => OutboundType::parse(name),
        }
    }

    pub(crate) fn decode_type(
        name: &str,
        options: &mut std::collections::HashMap<String, Value>,
    ) -> nextjson::Result<OutboundType> {
        let kind = Self::node_kind(name).ok_or_else(|| {
            nextjson::Error::custom(format!("invalid OutboundType value: {name}"))
        })?;
        if name == Self::NAIVE_QUIC {
            if options
                .get("quic")
                .is_some_and(|v| v.as_bool() != Some(true))
                || options
                    .get("alpn")
                    .is_some_and(|v| super::proxy_options::NaiveOptions::quic_alpn(v) != Some(true))
            {
                return Err(nextjson::Error::custom("naive+quic requires HTTP/3"));
            }
            options.insert("quic".into(), Value::Bool(true));
        }
        Ok(kind)
    }

    pub(super) fn validate_options(&self) -> nextjson::Result<()> {
        if Self::RESERVED_FIELDS
            .iter()
            .any(|key| self.options.contains_key(*key))
        {
            return Err(nextjson::Error::custom(
                "outbound options contain a reserved field",
            ));
        }
        if !self.valid_icon() {
            return Err(nextjson::Error::custom("invalid outbound icon"));
        }
        if let Some(disabled) = self.options.get("disable-udp")
            && (!self.outbound_type.is_group() || !disabled.is_bool())
        {
            return Err(nextjson::Error::custom(
                "disable-udp requires a boolean on a policy group",
            ));
        }
        if let Some(passive) = self.options.get("passive")
            && (self.outbound_type != OutboundType::Fallback || !passive.is_bool())
        {
            return Err(nextjson::Error::custom(
                "passive requires a boolean on a fallback group",
            ));
        }
        Ok(())
    }
}

fn required<T: for<'de> NsonDeserialize<'de>>(
    fields: &mut Map,
    key: &'static str,
) -> nextjson::Result<T> {
    nextjson::from_value(
        fields
            .remove(key)
            .ok_or_else(|| nextjson::Error::missing_field(key))?,
    )
}

impl TryFrom<CheckedValue> for InboundConfig {
    type Error = nextjson::Error;

    fn try_from(value: CheckedValue) -> nextjson::Result<Self> {
        let mut fields = value.into_object()?;
        Ok(Self {
            inbound_type: required(&mut fields, "type")?,
            tag: required(&mut fields, "tag")?,
            listen: fields
                .remove("listen")
                .map(nextjson::from_value)
                .transpose()?
                .unwrap_or_else(default_bind_address),
            port: required(&mut fields, "port")?,
            options: fields.into_iter().collect(),
        })
    }
}

impl TryFrom<CheckedValue> for OutboundConfig {
    type Error = nextjson::Error;

    fn try_from(value: CheckedValue) -> nextjson::Result<Self> {
        let mut fields = value.into_object()?;
        let name: String = required(&mut fields, "type")?;
        let tag = required(&mut fields, "tag")?;
        let mut server: Option<String> =
            nextjson::from_value(fields.remove("server").unwrap_or(Value::Null))?;
        if let Some(host) = &mut server
            && crate::common::socket::bracketed_ipv6(host).is_some()
        {
            host.pop();
            host.remove(0);
        }
        let port = nextjson::from_value(fields.remove("port").unwrap_or(Value::Null))?;
        let mut options = fields.into_iter().collect();
        Ok(Self {
            outbound_type: Self::decode_type(&name, &mut options)?,
            tag,
            server,
            port,
            options,
        })
    }
}

#[derive(NsonSerialize)]
struct InboundRef<'a> {
    #[njson(rename = "type")]
    inbound_type: &'a InboundType,
    tag: &'a str,
    #[njson(default)]
    listen: &'a str,
    port: u16,
    #[njson(flatten)]
    options: MapRef<'a, Value>,
}
#[derive(NsonSerialize)]
struct OutboundRef<'a> {
    #[njson(rename = "type")]
    outbound_type: &'a OutboundType,
    tag: &'a str,
    server: Option<&'a str>,
    port: Option<u16>,
    #[njson(flatten)]
    options: MapRef<'a, Value>,
}
impl NsonSchema for InboundConfig {
    const SCHEMA: TypeSchema = {
        const SCHEMA: nextjson::StructSchema = match InboundRef::SCHEMA {
            TypeSchema::Struct(schema) => nextjson::StructSchema {
                name: "InboundConfig",
                ..*schema
            },
            _ => panic!("Inbound codec must have a struct schema"),
        };
        TypeSchema::Struct(&SCHEMA)
    };
}
impl NsonSerialize for InboundConfig {
    fn nextencode<E: FormatEncoder>(&self, encoder: &mut E) -> Result<(), E::Error> {
        self.validate_options()?;
        InboundRef {
            inbound_type: &self.inbound_type,
            tag: &self.tag,
            listen: &self.listen,
            port: self.port,
            options: MapRef(&self.options),
        }
        .nextencode(encoder)
    }
}
impl NsonSchema for OutboundConfig {
    const SCHEMA: TypeSchema = {
        const SCHEMA: nextjson::StructSchema = match OutboundRef::SCHEMA {
            TypeSchema::Struct(schema) => nextjson::StructSchema {
                name: "OutboundConfig",
                ..*schema
            },
            _ => panic!("Outbound codec must have a struct schema"),
        };
        TypeSchema::Struct(&SCHEMA)
    };
}
impl NsonSerialize for OutboundConfig {
    fn nextencode<E: FormatEncoder>(&self, encoder: &mut E) -> Result<(), E::Error> {
        self.validate_options()?;
        OutboundRef {
            outbound_type: &self.outbound_type,
            tag: &self.tag,
            server: self.server.as_deref(),
            port: self.port,
            options: MapRef(&self.options),
        }
        .nextencode(encoder)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[derive(NsonSerialize)]
    struct Inbound {
        #[njson(rename = "type")]
        inbound_type: InboundType,
        tag: String,
        #[njson(default = "default_bind_address")]
        listen: String,
        port: u16,
        #[njson(flatten)]
        options: BTreeMap<String, Value>,
    }

    #[derive(NsonSerialize)]
    struct Outbound {
        #[njson(rename = "type")]
        outbound_type: OutboundType,
        tag: String,
        server: Option<String>,
        port: Option<u16>,
        #[njson(flatten)]
        options: BTreeMap<String, Value>,
    }

    #[test]
    fn public_schemas_preserve_codec_metadata() {
        for (public, wire, name) in [
            (InboundConfig::SCHEMA, Inbound::SCHEMA, "InboundConfig"),
            (OutboundConfig::SCHEMA, Outbound::SCHEMA, "OutboundConfig"),
        ] {
            let (TypeSchema::Struct(public), TypeSchema::Struct(wire)) = (public, wire) else {
                panic!("config and codec schemas must describe structs");
            };
            assert_eq!(public.name, name);
            assert_eq!(public.fields, wire.fields);
            assert_eq!(public.transparent, wire.transparent);
            assert_eq!(public.max_depth, wire.max_depth);
            assert_eq!(public.deny_unknown_fields, wire.deny_unknown_fields);
            let options = public.fields.iter().find(|f| f.name == "options").unwrap();
            assert!(options.flattened);
            assert!(matches!(options.ty, TypeSchema::Map(_)));
        }
    }

    #[test]
    fn flattened_options_survive_roundtrip_without_changing_wire_keys() {
        let raw = r#"{"type":"socks5","tag":"node","server":"example.com","port":1080,"username":"u","password":"p","nested":{"list":[1,true,null]}}"#;
        let decoded: OutboundConfig = nextjson::from_str(raw).unwrap();
        assert_eq!(decoded.options["username"].as_str(), Some("u"));
        let encoded = nextjson::to_string(&decoded).unwrap();
        assert_eq!(
            nextjson::from_str::<BTreeMap<String, Value>>(raw).unwrap(),
            nextjson::from_str::<BTreeMap<String, Value>>(&encoded).unwrap()
        );
        let again: OutboundConfig = nextjson::from_str(&encoded).unwrap();
        assert_eq!(decoded.options, again.options);
        assert!(!again.options.contains_key("type"));
    }
    #[test]
    fn json_options_keep_literal_quotes_and_reject_duplicate_keys() {
        let raw =
            r#"{"type":"direct","tag":"node","\"tag\"":"literal","nested":[{"key":1},{"key":2}]}"#;
        let decoded: OutboundConfig = nextjson::from_str(raw).unwrap();
        assert_eq!(decoded.tag, "node");
        assert_eq!(decoded.options["\"tag\""].as_str(), Some("literal"));
        let encoded = nextjson::to_string(&decoded).unwrap();
        let again: OutboundConfig = nextjson::from_str(&encoded).unwrap();
        assert_eq!(again.options, decoded.options);

        for invalid in [
            r#"{"type":"direct","tag":"a","t\u0061g":"b"}"#,
            r#"{"type":"direct","tag":"a","port":null,"port":80}"#,
            r#"{"type":"direct","tag":"a","tls":true,"tls":false}"#,
            r#"{"type":"direct","tag":"a","nested":[{"key":1,"key":2}]}"#,
        ] {
            assert!(
                nextjson::from_str::<OutboundConfig>(invalid).is_err(),
                "{invalid}"
            );
        }
        let inbound = r#"{"type":"mixed","tag":"in","port":80,"port":81}"#;
        assert!(nextjson::from_str::<InboundConfig>(inbound).is_err());
    }

    #[test]
    fn inbound_defaults_and_invalid_fields_match_existing_contract() {
        let decoded: InboundConfig =
            nextjson::from_str(r#"{"type":"mixed","tag":"local","port":7890,"sniff":true}"#)
                .unwrap();
        assert_eq!(decoded.listen, default_bind_address());
        assert_eq!(decoded.options["sniff"].as_bool(), Some(true));
        let encoded = nextjson::to_string(&decoded).unwrap();
        let again: InboundConfig = nextjson::from_str(&encoded).unwrap();
        assert_eq!(decoded.options, again.options);
        assert!(
            nextjson::from_str::<InboundConfig>(r#"{"type":"mixed","tag":"local","port":70000}"#)
                .is_err()
        );
        assert!(nextjson::from_str::<InboundConfig>(r#"{"type":"mixed","tag":"local"}"#).is_err());
    }
    #[test]
    fn options_cannot_override_routing_identity_on_serialization() {
        let outbound: OutboundConfig =
            nextjson::from_str(r#"{"type":"direct","tag":"safe"}"#).unwrap();
        for key in ["type", "tag", "server", "port"] {
            let mut config = outbound.clone();
            config.options.insert(key.into(), Value::Null);
            assert!(nextjson::to_string(&config).is_err(), "reserved key: {key}");
            assert!(config.validate_options().is_err());
        }
        let inbound: InboundConfig =
            nextjson::from_str(r#"{"type":"mixed","tag":"safe","port":7890}"#).unwrap();
        for key in ["type", "tag", "listen", "port"] {
            let mut config = inbound.clone();
            config.options.insert(key.into(), Value::Null);
            assert!(nextjson::to_string(&config).is_err(), "reserved key: {key}");
            assert!(config.validate_options().is_err());
        }
    }
}
