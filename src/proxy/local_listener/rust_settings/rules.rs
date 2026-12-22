//! Data-only import for MatchReplacePanel.rulesFile. Never deserialize serialized objects.
use crate::{
    Result,
    engine::scan_config::Properties,
    proxy::match_replace_rule::{MatchReplaceRule, MatchRules, TYPES, WS_TYPES},
};

const PREFIX: &str = "opensuite.rules.";

fn required(fields: &mut Properties, key: &str) -> Result<String> {
    fields
        .remove(key)
        .ok_or_else(|| format!("Missing {key}.").into())
}

fn flag(fields: &mut Properties, key: &str) -> Result<bool> {
    required(fields, key)?
        .parse()
        .map_err(|_| format!("Invalid flag for {key}.").into())
}

fn list(
    fields: &mut Properties,
    section: &str,
    types: &[&str],
) -> Result<(Vec<MatchReplaceRule>, bool)> {
    let prefix = format!("{PREFIX}{section}.");
    let scoped = flag(fields, &format!("{prefix}inScope"))?;
    let count = required(fields, &format!("{prefix}count"))?.parse::<usize>()?;
    // Each row has exactly seven fields. Never reserve from an unchecked count.
    if count > fields.len() / 7 {
        return Err(format!("Incomplete {section} rule list.").into());
    }
    let mut rules = Vec::with_capacity(count);
    for index in 0..count {
        let key = |name: &str| format!("{prefix}{index}.{name}");
        let rule_type = required(fields, &key("type"))?;
        if !types.contains(&rule_type.as_str()) {
            return Err(format!("Unknown {section} rule type at row {}.", index + 1).into());
        }
        rules.push(MatchReplaceRule {
            rule_type,
            enabled: flag(fields, &key("enabled"))?,
            literal: flag(fields, &key("literal"))?,
            name: required(fields, &key("name"))?,
            match_expr: required(fields, &key("match"))?,
            replace: required(fields, &key("replace"))?,
            comment: required(fields, &key("comment"))?,
        });
    }
    Ok((rules, scoped))
}

pub(super) fn take(fields: &mut Properties) -> Result<Option<MatchRules>> {
    if !fields.keys().any(|key| key.starts_with(PREFIX)) {
        return Ok(None);
    }
    if required(fields, "opensuite.rules.version")? != "1" {
        return Err("Unsupported Proxy rule export version.".into());
    }
    let (http, http_in_scope) = list(fields, "http", TYPES)?;
    let (websocket, websocket_in_scope) = list(fields, "websocket", WS_TYPES)?;
    if fields.keys().any(|key| key.starts_with(PREFIX)) {
        return Err("The file contains unexpected rule fields or rows.".into());
    }
    Ok(Some(MatchRules {
        http,
        websocket,
        http_in_scope,
        websocket_in_scope,
    }))
}
