//! Local OpenAPI, Swagger and WSDL definition import from ApiDefinitionPanel.
use super::api_details_panel::{ApiDetailsPanel, Endpoint};
use crate::core::{Result, bytes, read_local, save_local_with};
use indexmap::IndexMap;
use quick_xml::{Reader, XmlVersion, events::Event};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Value, value::RawValue};
use std::{collections::HashSet, fmt, marker::PhantomData, path::Path};
use url::Url;

pub const MAX_DEFINITION_BYTES: usize = 64 * 1024 * 1024;
const VERBS: [&str; 8] = [
    "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE",
];

struct OrderedMap<V>(IndexMap<String, V>);

impl<'de, V: Deserialize<'de>> Deserialize<'de> for OrderedMap<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct OrderedVisitor<V>(PhantomData<V>);

        impl<'de, V: Deserialize<'de>> Visitor<'de> for OrderedVisitor<V> {
            type Value = OrderedMap<V>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = IndexMap::with_capacity(map.size_hint().unwrap_or(0));
                while let Some((key, value)) = map.next_entry()? {
                    values.insert(key, value);
                }
                Ok(OrderedMap(values))
            }
        }

        deserializer.deserialize_map(OrderedVisitor(PhantomData))
    }
}

fn origin(source: &str) -> String {
    Url::parse(source.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.has_host())
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_default()
}

fn expand_server_url(server: &Value, source: &str) -> String {
    let Some(raw_url) = server.get("url").and_then(Value::as_str) else {
        return String::new();
    };
    let mut expanded = raw_url.trim().to_owned();
    if let Some(vars) = server.get("variables").and_then(Value::as_object) {
        for (name, spec) in vars {
            if let Some(default) = spec.get("default").and_then(Value::as_str) {
                let token = format!("{{{name}}}");
                expanded = expanded.replace(&token, default);
            }
        }
    }
    if expanded.starts_with('/') {
        let orig = origin(source);
        if !orig.is_empty() {
            return format!("{orig}{expanded}");
        }
    }
    expanded
}

fn json_definition(text: &str, source: &str) -> Result<ApiDetailsPanel> {
    let OrderedMap(root_entries): OrderedMap<Box<RawValue>> = serde_json::from_str(text)?;
    let parse_field = |key: &str| -> Option<Value> {
        root_entries
            .get(key)
            .and_then(|raw| serde_json::from_str(raw.get()).ok())
    };

    let mut base = parse_field("servers")
        .and_then(|servers| servers.as_array().and_then(|arr| arr.first().cloned()))
        .map(|server| expand_server_url(&server, source))
        .unwrap_or_default();

    if base.is_empty() {
        let host = parse_field("host")
            .and_then(|v| v.as_str().map(str::trim).map(str::to_owned))
            .filter(|h| !h.is_empty());
        if let Some(host) = host {
            let scheme = parse_field("schemes")
                .and_then(|s| {
                    s.as_array().and_then(|arr| {
                        arr.iter()
                            .find_map(Value::as_str)
                            .map(str::trim)
                            .filter(|v| !v.is_empty())
                            .map(str::to_ascii_lowercase)
                    })
                })
                .unwrap_or_else(|| "https".to_owned());
            let raw_prefix = parse_field("basePath")
                .and_then(|v| v.as_str().map(str::trim).map(str::to_owned))
                .unwrap_or_default();
            let prefix = if raw_prefix.is_empty() || raw_prefix == "/" {
                String::new()
            } else if raw_prefix.starts_with('/') {
                raw_prefix
            } else {
                format!("/{raw_prefix}")
            };
            base = format!("{scheme}://{host}{prefix}");
        } else {
            base = origin(source);
        }
    }

    let has_openapi = parse_field("openapi").is_some_and(|v| v.is_string());
    let has_swagger = parse_field("swagger").is_some_and(|v| v.is_string());
    let ordered_paths: Option<OrderedMap<Box<RawValue>>> = match root_entries.get("paths") {
        Some(raw) => serde_json::from_str(raw.get()).ok(),
        None => None,
    };

    if ordered_paths.is_none() && !has_openapi && !has_swagger {
        return Err("Expected an OpenAPI or Swagger document.".into());
    }

    let mut endpoints = Vec::new();
    if let Some(OrderedMap(paths)) = ordered_paths {
        for (path, raw_item) in paths {
            let Ok(OrderedMap(operations)) =
                serde_json::from_str::<OrderedMap<Box<RawValue>>>(raw_item.get())
            else {
                continue;
            };
            for (name, raw_op) in operations {
                let method = name.to_ascii_uppercase();
                if !VERBS.contains(&method.as_str()) {
                    continue;
                }
                let op_val: Option<Value> = serde_json::from_str(raw_op.get()).ok();
                let summary = op_val
                    .as_ref()
                    .and_then(|op| op.get("summary"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                endpoints.push(Endpoint {
                    method,
                    path: path.clone(),
                    summary,
                });
            }
        }
    }

    Ok(ApiDetailsPanel {
        source: source.to_owned(),
        base,
        endpoints,
    })
}

fn wsdl_definition(text: &str, source: &str) -> Result<ApiDetailsPanel> {
    let mut reader = Reader::from_str(text);
    let mut xml_version = XmlVersion::default();
    let mut base = String::new();
    let mut endpoints = Vec::new();
    let mut seen = HashSet::new();
    let mut depth = 0usize;
    let mut has_root = false;
    loop {
        let event = reader.read_event()?;
        match &event {
            Event::Decl(decl) => match decl.version().ok().as_deref() {
                Some("1.1") => xml_version = XmlVersion::Explicit1_1,
                Some("1.0") => xml_version = XmlVersion::Explicit1_0,
                _ => {}
            },
            Event::Start(node) | Event::Empty(node) => {
                let name = node.local_name();
                if depth == 0 {
                    if has_root || !matches!(name.as_ref(), "definitions" | "description") {
                        return Err("Expected a WSDL definitions or description element.".into());
                    }
                    has_root = true;
                }
                if matches!(&event, Event::Start(_)) {
                    depth += 1;
                }
                for attr in node.attributes() {
                    let attr = attr?;
                    match (name.as_ref(), attr.key.local_name().as_ref()) {
                        ("operation", "name") => {
                            let operation = attr
                                .normalized_value(xml_version)?
                                .trim()
                                .to_owned();
                            if !operation.is_empty() && seen.insert(operation.clone()) {
                                endpoints.push(Endpoint {
                                    method: "POST".into(),
                                    path: String::new(),
                                    summary: operation,
                                });
                            }
                        }
                        ("address", "location") | ("endpoint", "address")
                            if base.is_empty() =>
                        {
                            base = attr
                                .normalized_value(xml_version)?
                                .trim()
                                .to_owned();
                        }
                        _ => {}
                    }
                }
            }
            Event::End(_) => {
                if depth == 0 {
                    return Err("Unexpected WSDL closing element.".into());
                }
                depth -= 1;
            }
            Event::DocType(_) => {
                return Err("Document type declarations are not supported in WSDL imports.".into());
            }
            Event::Text(value) if depth == 0 && !value.as_ref().trim_ascii().is_empty() => {
                return Err("Unexpected text outside the WSDL document.".into());
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if !has_root || depth != 0 {
        return Err("Incomplete WSDL document.".into());
    }
    if base.is_empty() {
        base = origin(source);
    }
    Ok(ApiDetailsPanel {
        source: source.into(),
        base,
        endpoints,
    })
}

/// Parse only the supplied text. External references and imports stay unresolved.
pub fn parse(text: &str, source: &str) -> Result<ApiDetailsPanel> {
    if text.len() > MAX_DEFINITION_BYTES {
        return Err("Definition exceeds 64 MiB.".into());
    }
    let text = text.trim_start_matches('\u{feff}').trim();
    match text.as_bytes().first() {
        Some(b'{') => json_definition(text, source),
        Some(b'<') => wsdl_definition(text, source),
        _ => Err("Expected OpenAPI or Swagger JSON, or a WSDL document.".into()),
    }
}

fn decode_definition_bytes(data: &[u8]) -> Result<std::borrow::Cow<'_, str>> {
    if let Some((encoding, bom_len)) = encoding_rs::Encoding::for_bom(data) {
        let (decoded, _, had_errors) = encoding.decode(&data[bom_len..]);
        if had_errors {
            return Err(format!(
                "Invalid {} byte sequence in API definition.",
                encoding.name()
            )
            .into());
        }
        return Ok(decoded);
    }
    match std::str::from_utf8(data) {
        Ok(utf8) => Ok(std::borrow::Cow::Borrowed(utf8)),
        Err(_) if data.trim_ascii_start().starts_with(b"<") => {
            // Legacy SOAP/WSDL definitions sometimes use ISO-8859-1.
            Ok(std::borrow::Cow::Owned(bytes::latin1(data)))
        }
        Err(err) => Err(err.into()),
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct DefinitionSnapshot<T> {
    version: u8,
    details: T,
}

#[derive(Clone, Debug, Default)]
pub struct ApiDefinitionPanel {
    current: Option<ApiDetailsPanel>,
    error: Option<String>,
    changed: bool,
}

impl ApiDefinitionPanel {
    pub fn details(&self) -> Option<&ApiDetailsPanel> {
        self.current.as_ref()
    }

    pub fn apply_details(&mut self, details: ApiDetailsPanel) {
        self.current = Some(details);
        self.changed = true;
        self.error = None;
    }

    pub fn endpoints(&self) -> &[Endpoint] {
        self.details().map_or(&[], |d| d.endpoints.as_slice())
    }

    pub fn base_url(&self) -> &str {
        self.details().map_or("", |d| d.base.as_str())
    }

    pub fn set_base_url(&mut self, base: impl AsRef<str>) -> bool {
        let Some(details) = &mut self.current else {
            return false;
        };
        let next = base.as_ref().trim();
        if details.base == next {
            return false;
        }
        details.base = next.to_owned();
        self.changed = true;
        self.error = None;
        true
    }

    pub fn source(&self) -> &str {
        self.details().map_or("", |d| d.source.as_str())
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    pub fn clear_error(&mut self) {
        self.error = None;
    }

    pub fn clear(&mut self) {
        if self.current.take().is_some() {
            self.changed = true;
        }
        self.error = None;
    }

    /// Status line matching `ApiDefinitionPanel` status label.
    pub fn status_summary(&self) -> String {
        let Some(details) = &self.current else {
            return self.error.clone().unwrap_or_default();
        };
        let mut status = format!(
            "{} endpoint(s) found in {}",
            details.endpoints.len(),
            details.source
        );
        if !details.base.is_empty() {
            status.push_str("  (base ");
            status.push_str(&details.base);
            status.push(')');
        }
        status
    }

    /// Derive normalized seed URLs for each parsed operation relative to `base_url()`.
    pub fn seed_urls(&self) -> Vec<String> {
        let Some(details) = &self.current else {
            return Vec::new();
        };
        let base = if details.base.is_empty() {
            origin(&details.source)
        } else {
            details.base.clone()
        };
        if base.is_empty() {
            return Vec::new();
        }
        let base_trimmed = base.trim_end_matches('/');
        let mut out = Vec::new();
        for ep in &details.endpoints {
            let path = if ep.path.starts_with('/') {
                ep.path.clone()
            } else {
                format!("/{}", ep.path)
            };
            let full = format!("{base_trimmed}{path}");
            if !out.contains(&full) {
                out.push(full);
            }
        }
        if out.is_empty() {
            out.push(base);
        }
        out
    }

    pub fn load_str(&mut self, source: &str, text: &str) -> Result<()> {
        match parse(text, source) {
            Ok(replacement) => {
                self.current = Some(replacement);
                self.changed = true;
                self.error = None;
                Ok(())
            }
            Err(err) => {
                self.error = Some(err.to_string());
                Err(err)
            }
        }
    }

    pub fn load_bytes(&mut self, source: &str, data: &[u8]) -> Result<()> {
        if data.len() > MAX_DEFINITION_BYTES {
            let msg = "Definition exceeds 64 MiB.";
            self.error = Some(msg.into());
            return Err(msg.into());
        }
        let text = match decode_definition_bytes(data) {
            Ok(decoded) => decoded,
            Err(err) => {
                self.error = Some(err.to_string());
                return Err(err);
            }
        };
        self.load_str(source, &text)
    }

    pub fn load_file(&mut self, path: &Path) -> Result<()> {
        let name = match path.file_name() {
            Some(file_name) => file_name.to_string_lossy().into_owned(),
            None => {
                let msg = "Missing definition filename.";
                self.error = Some(msg.into());
                return Err(msg.into());
            }
        };
        let bytes = match read_local(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                self.error = Some(err.to_string());
                return Err(err);
            }
        };
        self.load_bytes(&name, &bytes)
    }

    /// Saves the parsed definition as a versioned local JSON snapshot.
    ///
    /// # Errors
    /// Fails if the snapshot cannot be serialized or written within the file limit.
    pub fn save_snapshot(&self, path: &Path) -> Result<()> {
        save_local_with(path, |out| {
            serde_json::to_writer(
                out,
                &DefinitionSnapshot {
                    version: 1,
                    details: &self.current,
                },
            )?;
            Ok(())
        })
    }

    /// Restores parsed endpoints and metadata without reopening the original source.
    ///
    /// # Errors
    /// Fails for unreadable, oversized, malformed, or unsupported snapshots;
    /// the currently loaded definition remains intact.
    pub fn load_snapshot(&mut self, path: &Path) -> Result<()> {
        fn read_snapshot(path: &Path) -> Result<Option<ApiDetailsPanel>> {
            let snapshot: DefinitionSnapshot<Option<ApiDetailsPanel>> =
                serde_json::from_slice(&read_local(path)?)?;
            if snapshot.version != 1 {
                return Err("unsupported API definition snapshot version".into());
            }
            if snapshot.details.as_ref().is_some_and(|details| {
                details
                    .endpoints
                    .iter()
                    .any(|e| !VERBS.contains(&e.method.as_str()))
            }) {
                return Err("invalid endpoint method in API definition snapshot".into());
            }
            Ok(snapshot.details)
        }

        match read_snapshot(path) {
            Ok(details) => {
                self.changed |= self.current != details;
                self.current = details;
                self.error = None;
                Ok(())
            }
            Err(error) => {
                self.error = Some(error.to_string());
                Err(error)
            }
        }
    }

    /// Equivalent to the change callback. Only a successful replacement emits it.
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_local_snapshot_without_source_file_and_rejects_unknown_version() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("service.json");
        let snapshot = dir.path().join("definition.snapshot.json");
        std::fs::write(
            &source,
            r#"{"openapi":"3.0.0","paths":{"/animals":{"get":{"summary":"List"}}}}"#,
        )
        .unwrap();
        let mut original = ApiDefinitionPanel::default();
        original.load_file(&source).unwrap();
        original.set_base_url("https://animals.example/v2");
        original.save_snapshot(&snapshot).unwrap();
        std::fs::remove_file(&source).unwrap();

        let mut restored = ApiDefinitionPanel::default();
        restored.load_snapshot(&snapshot).unwrap();
        assert_eq!(restored.details(), original.details());
        assert!(restored.take_changed());
        std::fs::write(&snapshot, r#"{"version":2,"details":null}"#).unwrap();
        assert!(restored.load_snapshot(&snapshot).is_err());
        assert_eq!(restored.details(), original.details());
        assert!(restored.error().is_some());
        assert!(!restored.take_changed());
    }

    #[test]
    fn imports_openapi_swagger_and_wsdl_and_preserves_prior_on_failure() {
        let mut panel = ApiDefinitionPanel::default();
        let openapi = br#"{"openapi":"3.0.0","servers":[{"url":"https://api.example/v1"}],"paths":{"/users":{"get":{"summary":"List"}}}}"#;
        panel.load_bytes("openapi.json", openapi).unwrap();
        assert_eq!(panel.base_url(), "https://api.example/v1");
        assert_eq!(panel.endpoints().len(), 1);
        assert_eq!(panel.seed_urls(), vec!["https://api.example/v1/users"]);
        assert_eq!(panel.error(), None);
        assert_eq!(
            panel.status_summary(),
            "1 endpoint(s) found in openapi.json  (base https://api.example/v1)"
        );
        assert!(panel.take_changed());

        // Failed import must preserve prior endpoints and base_url while recording error
        assert!(panel.load_bytes("broken.json", b"{not valid json").is_err());
        assert!(panel.error().is_some());
        assert_eq!(panel.base_url(), "https://api.example/v1");
        assert_eq!(panel.endpoints().len(), 1);
        assert!(!panel.take_changed());

        let swagger = br#"{"swagger":"2.0","host":"legacy.example","basePath":"api","schemes":["HTTP"],"paths":{"/items":{"post":{"summary":"Create"}}}}"#;
        panel.load_bytes("swagger.json", swagger).unwrap();
        assert_eq!(panel.error(), None);
        assert_eq!(panel.base_url(), "http://legacy.example/api");
        assert_eq!(panel.endpoints()[0].method, "POST");

        // Latin-1 WSDL fallback
        let mut wsdl = b"<definitions><operation name=\"Ping\"/><operation name=\"Pong\"/><address location=\"https://soap.example/svc\"/></definitions>".to_vec();
        wsdl.splice(13..13, b"<!-- \xe9 -->".iter().copied());
        panel.load_bytes("svc.wsdl", &wsdl).unwrap();
        assert_eq!(panel.base_url(), "https://soap.example/svc");
        assert_eq!(panel.endpoints().len(), 2);
        assert_eq!(panel.endpoints()[0].summary, "Ping");
        assert_eq!(panel.endpoints()[1].summary, "Pong");
    }

    #[test]
    fn preserves_json_document_order_and_expands_server_variables() {
        let openapi = br#"{
            "openapi": "3.1.0",
            "servers": [{
                "url": "https://{region}.api.example:{port}/v2",
                "variables": {
                    "region": {"default": "eu"},
                    "port": {"default": "8443"}
                }
            }],
            "paths": {
                "/zebra": {
                    "parameters": [{"name": "trace", "in": "header"}],
                    "post": {"summary": "Create zebra"},
                    "get": {"summary": "Read zebra"}
                },
                "/alpha": {
                    "delete": {"summary": "Delete alpha"},
                    "put": {"summary": "Replace alpha"}
                }
            }
        }"#;
        let parsed = parse(std::str::from_utf8(openapi).unwrap(), "spec.json").unwrap();
        assert_eq!(parsed.base, "https://eu.api.example:8443/v2");
        let pairs: Vec<(&str, &str)> = parsed
            .endpoints
            .iter()
            .map(|e| (e.method.as_str(), e.path.as_str()))
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("POST", "/zebra"),
                ("GET", "/zebra"),
                ("DELETE", "/alpha"),
                ("PUT", "/alpha"),
            ]
        );
    }

    #[test]
    fn resolves_relative_server_against_origin_and_loads_local_fixture_files() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("service.wsdl");
        let wsdl_2 = br#"<?xml version="1.0" encoding="UTF-8"?>
            <wsdl2:description xmlns:wsdl2="http://www.w3.org/ns/wsdl">
                <wsdl2:interface name="Billing">
                    <wsdl2:operation name="CreateInvoice"/>
                    <wsdl2:operation name="GetInvoice"/>
                    <wsdl2:operation name="CreateInvoice"/>
                </wsdl2:interface>
                <wsdl2:service name="BillingService">
                    <wsdl2:endpoint name="BillingPort" address="https://billing.example/ws"/>
                </wsdl2:service>
            </wsdl2:description>"#;
        std::fs::write(&file_path, wsdl_2).unwrap();

        let mut panel = ApiDefinitionPanel::default();
        panel.load_file(&file_path).unwrap();
        assert_eq!(panel.source(), "service.wsdl");
        assert_eq!(panel.base_url(), "https://billing.example/ws");
        assert_eq!(panel.endpoints().len(), 2);
        assert_eq!(panel.endpoints()[0].summary, "CreateInvoice");
        assert_eq!(panel.endpoints()[1].summary, "GetInvoice");
        assert!(panel.set_base_url("https://override.example/soap"));
        assert!(!panel.set_base_url("https://override.example/soap"));
        assert_eq!(panel.seed_urls(), vec!["https://override.example/soap/"]);

        // Relative OpenAPI server URL with HTTP source URL
        let rel = parse(
            r#"{"openapi":"3.0.0","servers":[{"url":"/v1"}],"paths":{"items":{"get":{}}}}"#,
            "https://gateway.example:9443/docs/openapi.json",
        )
        .unwrap();
        assert_eq!(rel.base, "https://gateway.example:9443/v1");

        // Reject XXE / DOCTYPE declarations in WSDL
        let xxe = r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><definitions/>"#;
        assert!(parse(xxe, "evil.wsdl").is_err());

        // UTF-16 LE BOM JSON support
        let utf16_src =
            "{\"openapi\":\"3.0.0\",\"paths\":{\"/ok\":{\"get\":{\"summary\":\"UTF16\"}}}}";
        let mut utf16_bytes = vec![0xFF, 0xFE];
        for unit in utf16_src.encode_utf16() {
            utf16_bytes.extend_from_slice(&unit.to_le_bytes());
        }
        panel.load_bytes("utf16.json", &utf16_bytes).unwrap();
        assert_eq!(panel.endpoints().len(), 1);
        assert_eq!(panel.endpoints()[0].summary, "UTF16");
    }
}
