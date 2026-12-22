//! Deserialization allowlists and resource bounds from core.ProjectObjectFilter.
//! Binary ObjectInputStream parsing lives in the archive importer; this module retains
//! the exact allowlists, legacy `opentrap.` package mapping, and size/depth guards.

use serde_json::Value;
use std::{borrow::Cow, io};

pub const SNAPSHOT_MAX_DEPTH: usize = 32;
pub const SNAPSHOT_MAX_REFS: usize = 2_000_000;
pub const SNAPSHOT_MAX_BYTES: usize = 512 * 1024 * 1024;
pub const SNAPSHOT_MAX_ARRAY: usize = 64 * 1024 * 1024;

pub const ENTRY_MAX_DEPTH: usize = 16;
pub const ENTRY_MAX_REFS: usize = 1024;
pub const INDEX_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const INDEX_MAX_ARRAY: usize = 16 * 1024 * 1024;

pub const WS_MAX_DEPTH: usize = 8;
pub const WS_MAX_REFS: usize = 256;

/// Per-tool serialized state cap so a single tool cannot exhaust `SNAPSHOT_MAX_BYTES`.
pub const TOOL_STATE_MAX_BYTES: usize = 16 * 1024 * 1024;

const OLD_PACKAGE: &str = "opentrap.";
const PACKAGE: &str = "opensuite.";

pub const ENTRY_INDEX_ALLOWED: &[&str] = &[
    "java.lang.String",
    "java.util.Date",
    "opensuite.core.LogEntry",
    "opensuite.core.HttpService",
    "opensuite.core.HttpMessage",
];

pub const WS_INDEX_ALLOWED: &[&str] = &[
    "java.lang.String",
    "java.lang.Enum",
    "opensuite.core.WebSocketMessage",
    "opensuite.core.WebSocketMessage$Direction",
    "opensuite.core.WebSocketMessage$Op",
];

pub const SNAPSHOT_ALLOWED: &[&str] = &[
    // Core JDK value and collection types present in session-state graphs.
    "java.lang.Object",
    "java.lang.String",
    "java.lang.Number",
    "java.lang.Integer",
    "java.lang.Long",
    "java.lang.Boolean",
    "java.lang.Double",
    "java.lang.Float",
    "java.lang.Short",
    "java.lang.Byte",
    "java.lang.Character",
    "java.lang.Enum",
    "java.util.ArrayList",
    "java.util.LinkedList",
    "java.util.Arrays$ArrayList",
    "java.util.HashMap",
    "java.util.LinkedHashMap",
    "java.util.HashSet",
    "java.util.LinkedHashSet",
    "java.util.Collections$EmptyList",
    "java.util.Collections$EmptySet",
    "java.util.Collections$EmptyMap",
    "java.util.Collections$SingletonList",
    "java.util.Collections$SingletonSet",
    "java.util.Collections$SingletonMap",
    "java.util.Collections$UnmodifiableList",
    "java.util.Collections$UnmodifiableRandomAccessList",
    "java.util.Collections$UnmodifiableSet",
    "java.util.Collections$UnmodifiableMap",
    "java.util.CollSer",
    "java.util.ImmutableCollections$List12",
    "java.util.ImmutableCollections$ListN",
    "java.util.Map$Entry",
    "java.util.concurrent.CopyOnWriteArrayList",
    // Legacy domain classes and enums serialized by StateIO.sessionStateBytes.
    "opensuite.core.HttpMessage",
    "opensuite.core.HttpService",
    "opensuite.core.Scope",
    "opensuite.core.Scope$Rule",
    "opensuite.core.Issue",
    "opensuite.core.Issue$Severity",
    "opensuite.core.Issue$Confidence",
    "opensuite.core.Issue$Dedupe",
    "opensuite.core.ScanTask$Snapshot",
    "opensuite.core.ScanTask$Type",
    "opensuite.session.SessionManager$State",
    "opensuite.session.CookieJar",
    "opensuite.session.Cookie",
    "opensuite.session.SessionRule",
    "opensuite.session.SessionRule$Trigger",
    "opensuite.session.Macro",
    "opensuite.session.Macro$Item",
    "opensuite.session.Extraction",
    "opensuite.session.Extraction$From",
    "opensuite.organizer.OrganizerItem",
    "opensuite.proxy.HistoryFilter",
    "opensuite.proxy.ProxyTool$ProxyState",
    "opensuite.ui.CustomColumnState",
    "opensuite.ui.CustomColumnState$Def",
    "opensuite.repeater.RepeaterTool$TabState",
    "opensuite.repeater.RepeaterTool$GroupState",
    "opensuite.repeater.RepeaterTool$Snapshot",
    "opensuite.repeater.WebSocketTab$FrameState",
];

pub const ARCHIVE_EXTRA_ALLOWED: &[&str] = &["java.util.Date", "opensuite.core.LogEntry"];

/// Resource caps enforced per legacy deserialization site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilterBounds {
    pub max_depth: usize,
    pub max_refs: usize,
    pub max_bytes: usize,
    pub max_array: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterSite {
    EntryIndex,
    WsIndex,
    Snapshot,
    Archive,
}

impl FilterSite {
    pub const fn bounds(self) -> FilterBounds {
        match self {
            Self::EntryIndex => FilterBounds {
                max_depth: ENTRY_MAX_DEPTH,
                max_refs: ENTRY_MAX_REFS,
                max_bytes: INDEX_MAX_BYTES,
                max_array: INDEX_MAX_ARRAY,
            },
            Self::WsIndex => FilterBounds {
                max_depth: WS_MAX_DEPTH,
                max_refs: WS_MAX_REFS,
                max_bytes: INDEX_MAX_BYTES,
                max_array: INDEX_MAX_ARRAY,
            },
            Self::Snapshot | Self::Archive => FilterBounds {
                max_depth: SNAPSHOT_MAX_DEPTH,
                max_refs: SNAPSHOT_MAX_REFS,
                max_bytes: SNAPSHOT_MAX_BYTES,
                max_array: SNAPSHOT_MAX_ARRAY,
            },
        }
    }

    /// Validates a class descriptor name after legacy `opentrap.` remapping and array stripping.
    pub fn allows_class(self, descriptor: &str) -> bool {
        let renamed = rename_legacy_class(descriptor);
        let element = strip_array_prefix(renamed.as_ref());
        if element.len() <= 1 {
            // Only genuine JVM primitive descriptors (`B`, `C`, `D`, `F`, `I`, `J`, `S`, `Z`) are allowed.
            return matches!(element, "B" | "C" | "D" | "F" | "I" | "J" | "S" | "Z");
        }
        match self {
            Self::EntryIndex => ENTRY_INDEX_ALLOWED.contains(&element),
            Self::WsIndex => WS_INDEX_ALLOWED.contains(&element),
            Self::Snapshot => SNAPSHOT_ALLOWED.contains(&element),
            Self::Archive => {
                SNAPSHOT_ALLOWED.contains(&element) || ARCHIVE_EXTRA_ALLOWED.contains(&element)
            }
        }
    }

    pub fn within_bounds(
        self,
        depth: usize,
        refs: usize,
        stream_bytes: usize,
        array_len: usize,
    ) -> bool {
        let b = self.bounds();
        depth <= b.max_depth
            && refs <= b.max_refs
            && stream_bytes <= b.max_bytes
            && array_len <= b.max_array
    }
}

/// Rewrites archived `opentrap.*` package names (including arrays like `[Lopentrap.x.Y;`) to `opensuite.*`.
pub fn rename_legacy_class(descriptor: &str) -> Cow<'_, str> {
    let trimmed = descriptor.trim();
    let brackets = trimmed.bytes().take_while(|&b| b == b'[').count();
    let at = if brackets > 0 && trimmed.as_bytes().get(brackets) == Some(&b'L') {
        brackets + 1
    } else {
        brackets
    };
    if let Some(rest) = trimmed.get(at..)
        && let Some(tail) = rest.strip_prefix(OLD_PACKAGE)
    {
        let mut mapped = String::with_capacity(trimmed.len() + 1);
        mapped.push_str(&trimmed[..at]);
        mapped.push_str(PACKAGE);
        mapped.push_str(tail);
        return Cow::Owned(mapped);
    }
    Cow::Borrowed(trimmed)
}

fn strip_array_prefix(name: &str) -> &str {
    let stripped = name.trim_start_matches('[');
    stripped
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(stripped)
}

pub fn snapshot_allows(class_name: &str) -> bool {
    FilterSite::Snapshot.allows_class(class_name)
}

/// Clones and validates a JSON tool state against snapshot depth and per-tool byte bounds.
pub fn copy_for_snapshot(state: &Value) -> io::Result<Option<Value>> {
    if state.is_null() {
        return Ok(None);
    }
    let depth = json_depth(state, 0, SNAPSHOT_MAX_DEPTH + 1);
    if depth > SNAPSHOT_MAX_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tool state exceeds max snapshot depth of {SNAPSHOT_MAX_DEPTH}"),
        ));
    }
    let bytes =
        serde_json::to_vec(state).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    if bytes.len() > TOOL_STATE_MAX_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "a tool's saved state is larger than {} MB",
                TOOL_STATE_MAX_BYTES / (1024 * 1024)
            ),
        ));
    }
    let decoded: Value = serde_json::from_slice(&bytes)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    Ok(Some(decoded))
}

fn json_depth(value: &Value, current: usize, limit: usize) -> usize {
    if current >= limit {
        return current;
    }
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| json_depth(item, current + 1, limit))
            .max()
            .unwrap_or(current + 1),
        Value::Object(map) => map
            .values()
            .map(|item| json_depth(item, current + 1, limit))
            .max()
            .unwrap_or(current + 1),
        _ => current + 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn snapshot_allowlist_permits_domain_types_and_remaps_legacy_packages() {
        assert!(snapshot_allows("opensuite.core.Scope"));
        assert!(snapshot_allows("opensuite.core.Scope$Rule"));
        assert!(snapshot_allows("opentrap.core.HttpService"));
        assert!(snapshot_allows("[Lopentrap.core.HttpService;"));
        assert!(FilterSite::EntryIndex.allows_class("opensuite.core.LogEntry"));
        assert!(FilterSite::Archive.allows_class("opensuite.core.LogEntry"));
        assert!(!FilterSite::Snapshot.allows_class("opensuite.core.LogEntry"));
        assert!(!FilterSite::WsIndex.allows_class("opensuite.core.LogEntry"));

        // Unlisted classes, legacy package smuggling of unlisted classes, and bogus 1-char names fail.
        assert!(!snapshot_allows("opensuite.core.ResourcePool"));
        assert!(!snapshot_allows("opentrap.core.ResourcePool"));
        assert!(!snapshot_allows("java.lang.Runtime"));
        assert!(!snapshot_allows("X"));
        assert!(!snapshot_allows(""));
        assert!(FilterSite::Snapshot.allows_class("[B"));
    }

    #[test]
    fn copy_for_snapshot_enforces_depth_and_size_bounds() {
        assert_eq!(copy_for_snapshot(&Value::Null).unwrap(), None);
        assert_eq!(
            copy_for_snapshot(&json!(["a", "b"])).unwrap(),
            Some(json!(["a", "b"]))
        );

        let mut deep = json!("leaf");
        for _ in 0..40 {
            deep = json!([deep]);
        }
        assert!(copy_for_snapshot(&deep).is_err());

        let too_big = json!({ "blob": "x".repeat(TOOL_STATE_MAX_BYTES + 1) });
        assert!(copy_for_snapshot(&too_big).is_err());
        assert!(FilterSite::EntryIndex.within_bounds(
            ENTRY_MAX_DEPTH,
            ENTRY_MAX_REFS,
            INDEX_MAX_BYTES,
            INDEX_MAX_ARRAY
        ));
        assert!(!FilterSite::EntryIndex.within_bounds(ENTRY_MAX_DEPTH + 1, 1, 1, 1));
    }
}
