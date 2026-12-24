//! Persistent provider configuration (non-secret JSON + encrypted vault key).
//!
//! Stores non-secret metadata in `~/.kibo/agents/providers/config.json` and
//! seals API keys with [`kibo::agents::vault::save_provider_secret`]
//! (`ChaCha20-Poly1305` under owner-only `vault.key`), so plaintext keys never
//! touch disk.

use super::home::Home;
use kibo::{
    agents::{Profile, Provider, providers::Format, vault},
    core::private_files,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

fn default_stream() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct StoredProviderEntry {
    pub url: String,
    pub format: String,
    pub model: String,
    pub context: String,
    pub output: String,
    pub temperature: String,
    pub reasoning_effort: Option<kibo::agents::orchestrator::ReasoningEffort>,
    #[serde(default = "default_stream")]
    pub stream: bool,
    /// Encrypted via `kibo::agents::vault` (`kibo-vault-v1:...`). Never plaintext.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub sealed_key: String,
    /// Optional custom CLI executable path for subscription CLI providers.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cli_path: String,
    /// Optional user-friendly label for saved Custom endpoints (e.g. "Provider A").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
}

impl Default for StoredProviderEntry {
    fn default() -> Self {
        Self {
            url: String::new(),
            format: String::new(),
            model: String::new(),
            context: String::new(),
            output: String::new(),
            temperature: String::new(),
            reasoning_effort: None,
            stream: true,
            sealed_key: String::new(),
            cli_path: String::new(),
            label: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct ProviderConfigFile {
    pub active_provider: String,
    /// Stable storage key isolating multiple `Provider::Custom` endpoints.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub active_key: String,
    pub providers: BTreeMap<String, StoredProviderEntry>,
}

pub(super) fn config_path(home: &Home) -> PathBuf {
    home.agents.join("providers").join("config.json")
}

fn vault_dir(home: &Home) -> PathBuf {
    home.agents.join("providers")
}

fn provider_key(provider: Provider) -> &'static str {
    match provider {
        Provider::OpenAI => "openai",
        Provider::Anthropic => "anthropic",
        Provider::Glm => "glm",
        Provider::DeepSeek => "deepseek",
        Provider::Custom => "custom",
        Provider::Codex => "codex",
        Provider::Claude => "claude",
    }
}

fn parse_provider(raw: &str) -> Option<Provider> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "openai" => Some(Provider::OpenAI),
        "anthropic" => Some(Provider::Anthropic),
        "glm" => Some(Provider::Glm),
        "deepseek" => Some(Provider::DeepSeek),
        "custom" => Some(Provider::Custom),
        "codex" => Some(Provider::Codex),
        "claude" => Some(Provider::Claude),
        _ => None,
    }
}

fn format_key(format: Format) -> &'static str {
    match format {
        Format::Chat => "chat",
        Format::Messages => "messages",
        Format::Responses => "responses",
    }
}

fn parse_format(raw: &str, fallback: Format) -> Format {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chat" => Format::Chat,
        "messages" => Format::Messages,
        "responses" => Format::Responses,
        _ => fallback,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavedCustomEndpoint {
    pub key: String,
    pub label: String,
    pub url: String,
}

impl SavedCustomEndpoint {
    pub fn display_label(&self) -> String {
        if !self.label.trim().is_empty() {
            return self.label.trim().to_owned();
        }
        url::Url::parse(&self.url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| self.url.clone())
    }
}

impl std::fmt::Display for SavedCustomEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = self.display_label();
        if name == self.url {
            f.write_str(&self.url)
        } else {
            write!(f, "{name} · {}", self.url)
        }
    }
}

pub(super) fn entry_key(provider: Provider, url: &str) -> String {
    kibo::agents::orchestrator::storage_key(provider, url)
}

pub(super) fn save_active_profile(
    home: &Home,
    profile: &Profile,
    cli_path: &str,
) -> Result<(), String> {
    let dir = vault_dir(home);
    let path = config_path(home);
    // Read and validate BEFORE creating/hardening directories so a corrupt or
    // unreadable config file is never overwritten or re-permissioned.
    let mut cfg = read_config_file(&path)?.unwrap_or_default();
    private_files::ensure_directory(&dir).map_err(|e| format!("create providers dir: {e}"))?;
    let pkey = entry_key(profile.provider, &profile.url);
    let existing_label = cfg
        .providers
        .get(&pkey)
        .map(|e| e.label.clone())
        .unwrap_or_default();
    let sealed_key = if profile.key.is_empty() {
        String::new()
    } else {
        vault::save_provider_secret(&dir, profile.key.as_str())?
    };
    cfg.active_provider = provider_key(profile.provider).to_owned();
    cfg.active_key = pkey.clone();
    cfg.providers.insert(
        pkey,
        StoredProviderEntry {
            url: profile.url.clone(),
            format: format_key(profile.format).to_owned(),
            model: profile.model.clone(),
            context: profile.context.clone(),
            output: profile.output.clone(),
            temperature: profile.temperature.clone(),
            reasoning_effort: profile.reasoning_effort,
            stream: profile.stream,
            sealed_key,
            cli_path: cli_path.trim().to_owned(),
            label: existing_label,
        },
    );
    let bytes = serde_json::to_vec_pretty(&cfg).map_err(|e| e.to_string())?;
    private_files::write_bytes(&path, &bytes)
        .map_err(|e| format!("write providers config: {e}"))?;
    Ok(())
}

fn hydrate_entry(
    home: &Home,
    provider: Provider,
    entry: Option<&StoredProviderEntry>,
) -> (Profile, bool, String) {
    let mut profile = provider.profile();
    let mut has_saved_key = false;
    let mut cli_path = String::new();
    if let Some(entry) = entry {
        if !entry.url.trim().is_empty() {
            profile.url = entry.url.clone();
        }
        profile.format = parse_format(&entry.format, profile.format);
        if !entry.model.trim().is_empty() {
            profile.model = entry.model.clone();
        }
        if !entry.context.trim().is_empty() {
            profile.context = entry.context.clone();
        }
        if !entry.output.trim().is_empty() {
            profile.output = entry.output.clone();
        }
        profile.temperature = entry.temperature.clone();
        profile.reasoning_effort = entry.reasoning_effort;
        profile.stream = entry.stream;
        cli_path = entry.cli_path.clone();
        if !entry.sealed_key.is_empty()
            && vault::is_sealed(&entry.sealed_key)
            && let Ok(key) = vault::load_provider_secret(&vault_dir(home), &entry.sealed_key)
            && !key.is_empty()
        {
            has_saved_key = true;
            profile.key = key;
        }
    }
    if !has_saved_key && let Some(env_key) = env_fallback_key(provider) {
        profile.key = env_key;
        has_saved_key = true;
    }
    (profile, has_saved_key, cli_path)
}

pub(super) fn load_active_profile(home: &Home) -> Result<Option<(Profile, bool, String)>, String> {
    let path = config_path(home);
    let Some(cfg) = read_config_file(&path)? else {
        return Ok(None);
    };
    let Some(provider) = parse_provider(&cfg.active_provider) else {
        return Ok(None);
    };
    let entry = (!cfg.active_key.is_empty())
        .then(|| cfg.providers.get(&cfg.active_key))
        .flatten()
        .or_else(|| cfg.providers.get(provider_key(provider)));
    Ok(Some(hydrate_entry(home, provider, entry)))
}

/// A Custom session can only inherit credentials from its original endpoint.
/// Old sessions without an endpoint identity must be reconnected explicitly.
pub(super) fn profile_for_resume(
    home: &Home,
    provider: Provider,
    key: Option<&str>,
    current: &Profile,
    current_path: &str,
) -> (Profile, String) {
    let matches = |profile: &Profile| {
        profile.provider == provider
            && (provider != Provider::Custom
                || key.is_some_and(|k| {
                    k.starts_with("custom:") && k == entry_key(provider, &profile.url)
                }))
    };
    if matches(current) && !current.key.is_empty() {
        return (current.clone(), current_path.to_owned());
    }
    let saved = if provider == Provider::Custom {
        let Some(key) = key.filter(|k| k.starts_with("custom:")) else {
            return (provider.profile(), String::new());
        };
        load_profile_for_endpoint(home, provider, key)
    } else {
        load_profile_for(home, provider)
    };
    // On a missing or unreadable profile leave the chat readable for manual reconnect.
    if let Ok(Some((profile, _, path))) = saved
        && matches(&profile)
    {
        (profile, path)
    } else if matches(current) {
        (current.clone(), current_path.to_owned())
    } else {
        (provider.profile(), String::new())
    }
}

/// Loads saved settings and encrypted key (or env fallback) for a specific provider,
/// returning `Ok(None)` if neither a saved entry nor an env key exists.
pub(super) fn load_profile_for(
    home: &Home,
    provider: Provider,
) -> Result<Option<(Profile, bool, String)>, String> {
    let path = config_path(home);
    let cfg = read_config_file(&path)?;
    let entry = cfg
        .as_ref()
        .and_then(|c| c.providers.get(provider_key(provider)));
    if entry.is_none() && env_fallback_key(provider).is_none() {
        return Ok(None);
    }
    Ok(Some(hydrate_entry(home, provider, entry)))
}

/// Accepts an endpoint or its stored identity. Never use another Custom profile.
pub(super) fn load_profile_for_endpoint(
    home: &Home,
    provider: Provider,
    url: &str,
) -> Result<Option<(Profile, bool, String)>, String> {
    let path = config_path(home);
    let cfg = read_config_file(&path)?;
    let key = entry_key(provider, url);
    let entry = cfg
        .as_ref()
        .and_then(|c| c.providers.get(&key))
        .or_else(|| {
            if provider == Provider::Custom {
                None
            } else {
                cfg.as_ref()
                    .and_then(|c| c.providers.get(provider_key(provider)))
            }
        });
    if entry.is_none() && env_fallback_key(provider).is_none() {
        return Ok(None);
    }
    Ok(Some(hydrate_entry(home, provider, entry)))
}

/// Lists all saved `Provider::Custom` endpoints (with non-empty URLs), sorted by display label.
pub(super) fn list_custom_endpoints(home: &Home) -> Vec<SavedCustomEndpoint> {
    let path = config_path(home);
    let Ok(Some(cfg)) = read_config_file(&path) else {
        return Vec::new();
    };
    let mut out: Vec<SavedCustomEndpoint> = cfg
        .providers
        .into_iter()
        .filter(|(k, e)| (k == "custom" || k.starts_with("custom:")) && !e.url.trim().is_empty())
        .map(|(key, e)| SavedCustomEndpoint {
            key,
            label: e.label,
            url: e.url,
        })
        .collect();
    out.sort_by(|a, b| {
        a.display_label()
            .to_ascii_lowercase()
            .cmp(&b.display_label().to_ascii_lowercase())
            .then_with(|| a.url.cmp(&b.url))
    });
    out
}

/// Updates the optional friendly label for a saved `Provider::Custom` endpoint.
pub(super) fn save_custom_label(home: &Home, url: &str, label: &str) -> Result<(), String> {
    if url.trim().is_empty() {
        return Ok(());
    }
    let path = config_path(home);
    let Some(mut cfg) = read_config_file(&path)? else {
        return Ok(());
    };
    let pkey = entry_key(Provider::Custom, url);
    if let Some(entry) = cfg.providers.get_mut(&pkey) {
        entry.label = label.trim().to_owned();
        let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        private_files::write_bytes(&path, json.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Removes a saved `Provider::Custom` endpoint from `config.json`.
pub(super) fn delete_custom_endpoint(home: &Home, url: &str) -> Result<(), String> {
    if url.trim().is_empty() {
        return Ok(());
    }
    let path = config_path(home);
    let Some(mut cfg) = read_config_file(&path)? else {
        return Ok(());
    };
    let pkey = entry_key(Provider::Custom, url);
    if cfg.providers.remove(&pkey).is_some() {
        if cfg.active_key == pkey {
            cfg.active_key.clear();
        }
        let json = serde_json::to_string_pretty(&cfg).map_err(|e| e.to_string())?;
        private_files::write_bytes(&path, json.as_bytes()).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn env_fallback_key(provider: Provider) -> Option<Zeroizing<String>> {
    let var = match provider {
        Provider::OpenAI => "OPENAI_API_KEY",
        Provider::Anthropic => "ANTHROPIC_API_KEY",
        Provider::DeepSeek => "DEEPSEEK_API_KEY",
        Provider::Glm => "ZAI_API_KEY",
        _ => return None,
    };
    let val = std::env::var(var).ok()?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(Zeroizing::new(trimmed.to_owned()))
    }
}

fn read_config_file(path: &Path) -> Result<Option<ProviderConfigFile>, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let parsed = serde_json::from_slice::<ProviderConfigFile>(&bytes)
                .map_err(|e| format!("parse providers config: {e}"))?;
            Ok(Some(parsed))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read providers config: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_config_roundtrips_without_plaintext_api_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().to_path_buf(), None);
        let mut prof = Provider::OpenAI.profile();
        prof.model = "gpt-test".into();
        prof.url = "https://api.example.test/v1".into();
        prof.key = Zeroizing::new("sk-live-secret-should-never-appear".into());
        prof.stream = false;
        prof.reasoning_effort = Some(kibo::agents::orchestrator::ReasoningEffort::High);

        save_active_profile(&home, &prof, "").unwrap();
        let raw = fs::read_to_string(config_path(&home)).unwrap();
        assert!(!raw.contains("sk-live-secret-should-never-appear"));
        assert!(raw.contains("kibo-vault-v1:"));

        let (loaded, has_key, cli_path) = load_active_profile(&home).unwrap().unwrap();
        assert!(has_key);
        assert!(cli_path.is_empty());
        assert_eq!(loaded.provider, Provider::OpenAI);
        assert_eq!(loaded.model, "gpt-test");
        assert_eq!(loaded.url, "https://api.example.test/v1");
        assert_eq!(loaded.key.as_str(), "sk-live-secret-should-never-appear");
        assert!(!loaded.stream);
        assert_eq!(loaded.reasoning_effort, prof.reasoning_effort);
    }

    #[test]
    fn load_profile_for_switches_between_saved_providers_and_handles_corrupt_vault_gracefully() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().to_path_buf(), None);

        let mut openai = Provider::OpenAI.profile();
        openai.model = "gpt-5-mini".into();
        openai.key = Zeroizing::new("sk-openai-111111111111".into());
        save_active_profile(&home, &openai, "").unwrap();

        let mut anth = Provider::Anthropic.profile();
        anth.model = "claude-sonnet-4".into();
        anth.key = Zeroizing::new("sk-ant-222222222222".into());
        save_active_profile(&home, &anth, "").unwrap();

        // Active is Anthropic, but OpenAI remains retrievable via load_profile_for.
        let (active, ok, _) = load_active_profile(&home).unwrap().unwrap();
        assert!(ok);
        assert_eq!(active.provider, Provider::Anthropic);
        assert_eq!(active.model, "claude-sonnet-4");

        let (oa, oa_ok, _) = load_profile_for(&home, Provider::OpenAI).unwrap().unwrap();
        assert!(oa_ok);
        assert_eq!(oa.provider, Provider::OpenAI);
        assert_eq!(oa.model, "gpt-5-mini");
        assert_eq!(oa.key.as_str(), "sk-openai-111111111111");

        // Corrupting vault material must NOT discard non-secret metadata.
        fs::write(vault_dir(&home).join("vault.key"), [0xAAu8; 32]).unwrap();
        let cfg_path = config_path(&home);
        let raw_cfg = fs::read_to_string(&cfg_path).unwrap();
        let mut cfg_val: serde_json::Value = serde_json::from_str(&raw_cfg).unwrap();
        if let Some(obj) = cfg_val["providers"]["anthropic"].as_object_mut() {
            obj.insert(
                "sealed_key".into(),
                serde_json::json!("kibo-vault-v1:Y29ycnVwdC1jaXBoZXJ0ZXh0"),
            );
        }
        fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();
        let (degraded, degraded_key, _) = load_active_profile(&home).unwrap().unwrap();
        assert_eq!(degraded.provider, Provider::Anthropic);
        assert_eq!(degraded.model, "claude-sonnet-4");
        // Key fails decrypt cleanly instead of failing the whole load.
        assert!(!degraded_key || degraded.key.as_str() != "sk-ant-222222222222");
    }

    #[test]
    fn omitted_stream_field_defaults_to_true_and_cli_path_persists() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().to_path_buf(), None);
        let codex = Provider::Codex.profile();
        save_active_profile(&home, &codex, "/usr/local/bin/codex").unwrap();
        let (loaded, _, cli_path) = load_active_profile(&home).unwrap().unwrap();
        assert_eq!(loaded.provider, Provider::Codex);
        assert_eq!(cli_path, "/usr/local/bin/codex");

        // Hand-edited JSON omitting `stream` defaults to true.
        let manual =
            r#"{"active_provider":"openai","providers":{"openai":{"model":"gpt-manual"}}}"#;
        fs::write(config_path(&home), manual).unwrap();
        let (p, _, _) = load_active_profile(&home).unwrap().unwrap();
        assert_eq!(p.model, "gpt-manual");
        assert!(p.stream);
    }

    #[test]
    fn corrupt_config_is_never_overwritten_and_custom_endpoints_stay_isolated() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::new(dir.path().to_path_buf(), None);
        let path = config_path(&home);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let corrupt = b"{not valid json!!!";
        fs::write(&path, corrupt).unwrap();

        let mut custom_a = Provider::Custom.profile();
        custom_a.url = "https://endpoint-a.example/v1/chat/completions".into();
        custom_a.model = "model-a".into();
        custom_a.key = Zeroizing::new("key-alpha-111111".into());

        // Saving or loading against a corrupt config must error and leave bytes untouched.
        assert!(save_active_profile(&home, &custom_a, "").is_err());
        assert!(load_active_profile(&home).is_err());
        assert!(load_profile_for(&home, Provider::Custom).is_err());
        assert!(load_profile_for_endpoint(&home, Provider::Custom, &custom_a.url).is_err());
        assert_eq!(fs::read(&path).unwrap(), corrupt);

        // Fresh config: two distinct Custom URLs must remain isolated.
        fs::remove_file(&path).unwrap();
        let mut custom_b = Provider::Custom.profile();
        custom_b.url = "https://endpoint-b.example/v1/chat/completions".into();
        custom_b.model = "model-b".into();
        custom_b.key = Zeroizing::new("key-beta-222222".into());

        save_active_profile(&home, &custom_a, "").unwrap();
        save_active_profile(&home, &custom_b, "").unwrap();

        let (loaded_a, ok_a, _) = load_profile_for_endpoint(&home, Provider::Custom, &custom_a.url)
            .unwrap()
            .unwrap();
        let (loaded_b, ok_b, _) = load_profile_for_endpoint(&home, Provider::Custom, &custom_b.url)
            .unwrap()
            .unwrap();
        assert!(ok_a && ok_b);
        assert_eq!(loaded_a.model, "model-a");
        assert_eq!(loaded_a.key.as_str(), "key-alpha-111111");
        assert_eq!(loaded_b.model, "model-b");
        assert_eq!(loaded_b.key.as_str(), "key-beta-222222");
        assert!(
            load_profile_for_endpoint(&home, Provider::Custom, "https://unknown.example/v1")
                .unwrap()
                .is_none()
        );

        save_custom_label(&home, &custom_a.url, "Provider B").unwrap();
        save_custom_label(&home, &custom_b.url, "Provider A").unwrap();
        let list = list_custom_endpoints(&home);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].display_label(), "Provider A");
        assert_eq!(list[1].display_label(), "Provider B");

        delete_custom_endpoint(&home, &custom_a.url).unwrap();
        let remaining = list_custom_endpoints(&home);
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].url, custom_b.url);
    }
}
