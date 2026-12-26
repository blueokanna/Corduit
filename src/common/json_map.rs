//! Deterministic map encoding and duplicate-key checks at the codec boundary.
use nextjson::{
    DecodeSlot, FormatDecoder, FormatEncoder, Map, NsonDeserialize, NsonSchema, NsonSerialize,
    Token, TypeSchema, Value,
};
use std::collections::HashMap;

// The 64-bit accessors on dynamic nextjson values truncate fractions. Match
// the integer checks in the typed decoder, including for RustBinary floats.
pub(crate) fn exact_u64(value: &Value) -> Option<u64> {
    u64::try_from(value.as_number()?.as_u128()?).ok()
}

pub(crate) fn exact_i64(value: &Value) -> Option<i64> {
    i64::try_from(value.as_number()?.as_i128()?).ok()
}

pub(crate) struct MapRef<'a, V>(pub &'a HashMap<String, V>);

impl<V: NsonSerialize> NsonSchema for MapRef<'_, V> {
    const SCHEMA: TypeSchema = TypeSchema::Map(&V::SCHEMA);
}
impl<V: NsonSerialize> NsonSerialize for MapRef<'_, V> {
    fn nextencode<E: FormatEncoder>(&self, encoder: &mut E) -> Result<(), E::Error> {
        let mut entries: Vec<_> = self.0.iter().collect();
        entries.sort_unstable_by(|a, b| a.0.cmp(b.0));
        encoder.begin_object_len(entries.len())?;
        for (key, value) in entries {
            encoder.map_key(key)?;
            value.nextencode(encoder)?;
        }
        encoder.end_object()
    }
}

pub(crate) fn serialize<V: NsonSerialize, E: FormatEncoder>(
    map: &HashMap<String, V>,
    encoder: &mut E,
) -> Result<(), E::Error> {
    MapRef(map).nextencode(encoder)
}

pub(crate) fn deserialize<'de, V: NsonDeserialize<'de>, D: FormatDecoder<'de>>(
    decoder: &mut D,
) -> Result<HashMap<String, V>, D::Error> {
    let mut map = HashMap::new();
    decoder.begin_object()?;
    while let Some(key) = decoder.map_key::<String>()? {
        if map.insert(key, V::nextdecode(decoder)?).is_some() {
            return Err(nextjson::Error::custom("duplicate map key").into());
        }
        if !decoder.object_entry_sep()? {
            break;
        }
    }
    decoder.end_object()?;
    Ok(map)
}

/// A dynamic value whose object keys are unique after unescaping. The default
/// Value decoder overwrites earlier entries before the caller can check them.
pub(crate) struct CheckedValue(pub Value);

impl CheckedValue {
    pub(crate) fn into_object(self) -> nextjson::Result<Map> {
        self.0
            .into_object()
            .ok_or_else(|| nextjson::Error::custom("expected an object"))
    }
}

impl<'de> NsonDeserialize<'de> for CheckedValue {
    fn nextdecode_into<D: FormatDecoder<'de>>(
        decoder: &mut D,
        out: &mut DecodeSlot<Self>,
    ) -> Result<(), D::Error> {
        out.write(Self(decode_value(decoder)?));
        Ok(())
    }
}

fn decode_value<'de, D: FormatDecoder<'de>>(decoder: &mut D) -> Result<Value, D::Error> {
    match decoder.peek_token()? {
        Token::BeginObject => {
            let mut map = Map::new();
            decoder.begin_object()?;
            while let Some(key) = decoder.object_key()? {
                if map
                    .insert(key.into_owned(), decode_value(decoder)?)
                    .is_some()
                {
                    return Err(nextjson::Error::custom("duplicate object key").into());
                }
                if !decoder.object_entry_sep()? {
                    break;
                }
            }
            decoder.end_object()?;
            Ok(Value::Object(map))
        }
        Token::BeginArray => deserialize_values(decoder).map(Value::Array),
        Token::Str(_) => Ok(Value::String(decoder.string()?.into_owned())),
        _ => Value::nextdecode(decoder),
    }
}

pub(crate) fn deserialize_values<'de, D: FormatDecoder<'de>>(
    decoder: &mut D,
) -> Result<Vec<Value>, D::Error> {
    let mut values = Vec::new();
    decoder.begin_array()?;
    while decoder.array_has_more()? {
        values.push(decode_value(decoder)?);
        if !decoder.array_entry_sep()? {
            break;
        }
    }
    decoder.end_array()?;
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, NsonSerialize, NsonDeserialize)]
    struct Fixture {
        #[njson(default, with = "super")]
        values: HashMap<String, Vec<String>>,
    }

    #[test]
    fn map_roundtrip_defaults_and_stable_encoding() {
        let fixture = Fixture {
            values: HashMap::from([
                ("z".into(), vec!["quote\"".into(), "\n".into()]),
                ("a".into(), vec!["resolver".into()]),
            ]),
        };
        let encoded = nextjson::to_string(&fixture).unwrap();
        assert_eq!(
            encoded,
            r#"{"values":{"a":["resolver"],"z":["quote\"","\n"]}}"#
        );
        assert_eq!(nextjson::from_str::<Fixture>(&encoded).unwrap(), fixture);
        assert!(
            nextjson::from_str::<Fixture>("{}")
                .unwrap()
                .values
                .is_empty()
        );
        assert!(nextjson::from_str::<Fixture>(r#"{"values":{"a":12}}"#).is_err());
    }
}
