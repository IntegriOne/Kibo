//! Strict manifest parser for the v1 `kibo:ui/number-panel@1` contract.
//!
//! The parser rejects duplicate keys at every level, unknown fields, wrong
//! types and trailing data. Errors name the offending field path where it can
//! be determined during validation.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::collections::HashSet;
use std::fmt;

pub const MAX_MANIFEST_BYTES: usize = 16 * 1024;
pub const NUMBER_PANEL_API: &str = "kibo:ui/number-panel@1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub format: u32,
    pub api: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub permissions: Vec<String>,
    pub tab: Tab,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tab {
    pub id: String,
    pub title: String,
    pub label: String,
    pub actions: Vec<Action>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub event: u8,
    pub label: String,
}

impl Manifest {
    /// Parse and validate a manifest from raw bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.is_empty() {
            return Err("manifest.json: file is empty".into());
        }
        if bytes.len() > MAX_MANIFEST_BYTES {
            return Err(format!(
                "manifest.json exceeds {} KiB",
                MAX_MANIFEST_BYTES / 1024
            ));
        }
        let mut de = serde_json::Deserializer::from_slice(bytes);
        let json = Json::deserialize(&mut de).map_err(|e| format!("manifest.json: {e}"))?;
        de.end()
            .map_err(|e| format!("manifest.json: trailing data: {e}"))?;
        validate_manifest(&json)
    }
}

fn validate_manifest(value: &Json) -> Result<Manifest, String> {
    let entries = object(value, "")?;
    allowed_fields(entries, "", &[
        "format",
        "api",
        "id",
        "name",
        "version",
        "permissions",
        "tab",
    ])?;
    let format = integer(get(entries, "", "format")?, "format")?;
    if format != 1 {
        return Err(format!("format: unsupported manifest format {format}; expected 1"));
    }
    let api = string(get(entries, "", "api")?, "api")?;
    if api != NUMBER_PANEL_API {
        return Err(format!(
            "api: unsupported API `{api}`; this Kibo build supports `{NUMBER_PANEL_API}`"
        ));
    }
    let id = string(get(entries, "", "id")?, "id")?;
    let Some(slug) = id.strip_prefix("local.") else {
        return Err("id: must start with `local.`".into());
    };
    if !valid_slug(slug) {
        return Err("id: must be `local.` followed by a slug like `counter`".into());
    }
    let name = text(get(entries, "", "name")?, "name")?;
    let version = string(get(entries, "", "version")?, "version")?;
    validate_version(version)?;
    match get(entries, "", "permissions")? {
        Json::Array(items) if items.is_empty() => {}
        Json::Array(_) => {
            return Err("permissions: v1 requires an empty permissions array".into());
        }
        _ => return Err("permissions: expected an array".into()),
    }
    let tab_value = get(entries, "", "tab")?;
    let tab = validate_tab(tab_value)?;
    Ok(Manifest {
        format: format as u32,
        api: api.to_string(),
        id: id.to_string(),
        name,
        version: version.to_string(),
        permissions: Vec::new(),
        tab,
    })
}

fn validate_tab(value: &Json) -> Result<Tab, String> {
    let entries = object(value, "tab")?;
    allowed_fields(entries, "tab", &["id", "title", "label", "actions"])?;
    let id = string(get(entries, "tab", "id")?, "tab.id")?;
    if !valid_slug(id) {
        return Err("tab.id: must be a lowercase slug like `reviews`".into());
    }
    let title = text(get(entries, "tab", "title")?, "tab.title")?;
    let label = text(get(entries, "tab", "label")?, "tab.label")?;
    let Json::Array(items) = get(entries, "tab", "actions")? else {
        return Err("tab.actions: expected an array".into());
    };
    if !(1..=4).contains(&items.len()) {
        return Err("tab.actions: expected between 1 and 4 actions".into());
    }
    let mut events = HashSet::new();
    let mut actions = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let path = format!("tab.actions[{i}]");
        let fields = object(item, &path)?;
        allowed_fields(fields, &path, &["event", "label"])?;
        let event_path = format!("{path}.event");
        let event = integer(get(fields, &path, "event")?, &event_path)?;
        if !(1..=255).contains(&event) {
            return Err(format!("{event_path}: must be between 1 and 255"));
        }
        let event = event as u8;
        if !events.insert(event) {
            return Err(format!("{event_path}: duplicate event {event}"));
        }
        let label = text(
            get(fields, &path, "label")?,
            &format!("{path}.label"),
        )?;
        actions.push(Action { event, label });
    }
    Ok(Tab {
        id: id.to_string(),
        title,
        label,
        actions,
    })
}

fn valid_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 40
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn validate_version(version: &str) -> Result<(), String> {
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() != 3 {
        return Err("version: expected three decimal parts like `1.0.0`".into());
    }
    for part in parts {
        if part.is_empty()
            || !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
        {
            return Err(format!(
                "version: `{version}` must use decimal parts without leading zeros"
            ));
        }
        part.parse::<u32>()
            .map_err(|_| format!("version: `{part}` does not fit in u32"))?;
    }
    Ok(())
}

fn forbidden_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        )
}

fn text(value: &Json, path: &str) -> Result<String, String> {
    let raw = string(value, path)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{path}: text must not be empty"));
    }
    if trimmed.len() > 48 {
        return Err(format!("{path}: text exceeds 48 bytes"));
    }
    if trimmed.chars().any(forbidden_text_char) {
        return Err(format!(
            "{path}: control, line separator and direction characters are not allowed"
        ));
    }
    Ok(trimmed.to_string())
}

fn object<'a>(value: &'a Json, path: &str) -> Result<&'a [(String, Json)], String> {
    match value {
        Json::Object(entries) => Ok(entries),
        _ if path.is_empty() => Err("manifest: expected a JSON object".into()),
        _ => Err(format!("{path}: expected an object")),
    }
}

fn allowed_fields(
    entries: &[(String, Json)],
    path: &str,
    allowed: &[&str],
) -> Result<(), String> {
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            let computed = join(path, key);
            return Err(format!("{computed}: unknown field"));
        }
    }
    Ok(())
}

fn get<'a>(
    entries: &'a [(String, Json)],
    path: &str,
    key: &str,
) -> Result<&'a Json, String> {
    entries
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or_else(|| format!("{}: missing field", join(path, key)))
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn string<'a>(value: &'a Json, path: &str) -> Result<&'a str, String> {
    match value {
        Json::String(s) => Ok(s),
        _ => Err(format!("{path}: expected a string")),
    }
}

fn integer(value: &Json, path: &str) -> Result<i64, String> {
    match value {
        Json::Number(Num::I(n)) => Ok(*n),
        Json::Number(Num::U(n)) if *n <= i64::MAX as u64 => Ok(*n as i64),
        Json::Number(Num::U(_)) => Err(format!("{path}: integer is out of range")),
        _ => Err(format!("{path}: expected an integer")),
    }
}

#[allow(dead_code)]
#[derive(Debug)]
enum Num {
    I(i64),
    U(u64),
    F(f64),
}

#[allow(dead_code)]
#[derive(Debug)]
enum Json {
    Null,
    Bool(bool),
    Number(Num),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct JsonVisitor;
        impl<'de> Visitor<'de> for JsonVisitor {
            type Value = Json;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value")
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Json::Null)
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(Json::Null)
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(Json::Bool(value))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(Json::Number(Num::I(value)))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(Json::Number(Num::U(value)))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Self::Value, E> {
                Ok(Json::Number(Num::F(value)))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(Json::String(value.to_string()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Self::Value, E> {
                Ok(Json::String(value))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<Json>()? {
                    items.push(item);
                }
                Ok(Json::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                let mut seen = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate key `{key}`")));
                    }
                    let value = map.next_value::<Json>()?;
                    entries.push((key, value));
                }
                Ok(Json::Object(entries))
            }
        }
        deserializer.deserialize_any(JsonVisitor)
    }
}

/// Kept for tests and callers that only have a byte slice.
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, String> {
    Manifest::parse(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> serde_json::Value {
        json!({
            "format": 1,
            "api": NUMBER_PANEL_API,
            "id": "local.counter",
            "name": "Review Counter",
            "version": "1.0.0",
            "permissions": [],
            "tab": {
                "id": "reviews",
                "title": "Reviews",
                "label": "Items reviewed",
                "actions": [
                    { "event": 1, "label": "Add one" },
                    { "event": 2, "label": "Undo one" },
                    { "event": 3, "label": "Reset" }
                ]
            }
        })
    }

    fn parse(value: &serde_json::Value) -> Result<Manifest, String> {
        Manifest::parse(&serde_json::to_vec(value).unwrap())
    }

    #[test]
    fn parses_the_review_counter_example() {
        let bytes = include_bytes!("../../examples/extensions/review-counter/manifest.json");
+        let lf_len = bytes.iter().filter(|&&b| b != b'\r').count();
+        assert_eq!(lf_len, 388);
         let manifest = Manifest::parse(bytes).unwrap();
        assert_eq!(manifest.id, "local.counter");
        assert_eq!(manifest.api, NUMBER_PANEL_API);
        assert_eq!(manifest.version, "1.0.0");
        assert_eq!(manifest.tab.id, "reviews");
        assert_eq!(manifest.tab.title, "Reviews");
        assert_eq!(manifest.tab.actions.len(), 3);
        assert_eq!(manifest.tab.actions[0].event, 1);
        assert_eq!(manifest.tab.actions[2].label, "Reset");
    }

    #[test]
    fn rejects_duplicate_keys_at_every_level_and_trailing_data() {
        let mut value = sample();
        value["extra"] = json!(true);
        assert!(parse(&value).unwrap_err().contains("extra: unknown field"));

        let raw = serde_json::to_string(&sample()).unwrap();
        let dup_top = raw.replacen("\"format\":1", "\"format\":1,\"format\":1", 1);
        assert!(Manifest::parse(dup_top.as_bytes())
            .unwrap_err()
            .contains("duplicate key `format`"));
        let dup_tab = raw.replacen(
            "\"title\":\"Reviews\"",
            "\"title\":\"Reviews\",\"title\":\"Other\"",
            1,
        );
        assert!(Manifest::parse(dup_tab.as_bytes())
            .unwrap_err()
            .contains("duplicate key `title`"));
        let dup_action = raw.replacen(
            "\"event\":1",
            "\"event\":1,\"event\":2",
            1,
        );
        assert!(Manifest::parse(dup_action.as_bytes())
            .unwrap_err()
            .contains("duplicate key `event`"));
        assert!(Manifest::parse(format!("{raw} {{}}").as_bytes())
            .unwrap_err()
            .contains("trailing data"));
    }

    #[test]
    fn rejects_schema_id_version_text_permissions_and_actions() {
        let cases: Vec<(&str, Box<dyn Fn(&mut serde_json::Value)>)> = vec![
            ("format", Box::new(|v| v["format"] = json!(2))),
            ("api", Box::new(|v| v["api"] = json!("kibo:ui/other@1"))),
            ("id", Box::new(|v| v["id"] = json!("counter"))),
            ("id", Box::new(|v| v["id"] = json!("local.Counter"))),
            ("name", Box::new(|v| v["name"] = json!("   "))),
            ("name", Box::new(|v| v["name"] = json!("Review\u{202e}Counter"))),
            ("name", Box::new(|v| v["name"] = json!("x".repeat(49)))),
            ("version", Box::new(|v| v["version"] = json!("1.0"))),
            ("version", Box::new(|v| v["version"] = json!("01.0.0"))),
            ("version", Box::new(|v| v["version"] = json!("1.0.0-beta"))),
            ("permissions", Box::new(|v| v["permissions"] = json!(["network"]))),
            ("tab.id", Box::new(|v| v["tab"]["id"] = json!("-bad"))),
            ("tab.title", Box::new(|v| v["tab"]["title"] = json!("two\nlines"))),
            ("tab.actions", Box::new(|v| v["tab"]["actions"] = json!([]))),
            ("tab.actions", Box::new(|v| {
                v["tab"]["actions"] = json!([
                    {"event": 1, "label": "a"},
                    {"event": 1, "label": "b"}
                ]);
            })),
            ("tab.actions[1].event", Box::new(|v| {
                v["tab"]["actions"][1]["event"] = json!(0);
            })),
            ("tab.actions[1].event", Box::new(|v| {
                v["tab"]["actions"][1]["event"] = json!(256);
            })),
            ("tab.actions[0].label", Box::new(|v| {
                v["tab"]["actions"][0]["label"] = json!("\u{2028}");
            })),
            ("tab.actions", Box::new(|v| {
                v["tab"]["actions"] = json!([
                    {"event": 1, "label": "a"},
                    {"event": 2, "label": "b"},
                    {"event": 3, "label": "c"},
                    {"event": 4, "label": "d"},
                    {"event": 5, "label": "e"}
                ]);
            })),
        ];
        for (needle, change) in cases {
            let mut value = sample();
            change(&mut value);
            let err = parse(&value).unwrap_err();
            assert!(err.contains(needle), "expected {needle:?} in {err:?}");
        }
        // Missing field and wrong type.
        let mut value = sample();
        value.as_object_mut().unwrap().remove("tab");
        assert!(parse(&value).unwrap_err().contains("tab: missing field"));
        let mut value = sample();
        value["format"] = json!("1");
        assert!(parse(&value).unwrap_err().contains("format: expected an integer"));
    }
}
