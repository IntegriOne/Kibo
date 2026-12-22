//! A settings-backed scope from core.StoredScope.
//! Keep a snapshot alive while the settings listener publishes a replacement.
use super::{
    Result,
    scope_rules::Scope,
    settings::{Listener, Settings},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::sync::{Arc, RwLock};

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_RULES: usize = 100_000;
const FORMAT: &str = "rust-scope-v1:";

#[derive(Default)]
struct State {
    scope: Arc<Scope>,
    saved: String,
    error: Option<String>,
}

pub struct StoredScope {
    settings: Arc<Settings>,
    key: String,
    state: Arc<RwLock<State>>,
    listener: Listener,
}

fn validate(scope: &Scope) -> Result<()> {
    if scope.include.len() > MAX_RULES || scope.exclude.len() > MAX_RULES {
        return Err("scope exceeds the rule limit".into());
    }
    Ok(())
}
fn decode(text: &str) -> Result<Scope> {
    if text.is_empty() {
        return Ok(Scope::default());
    }
    let data = text
        .strip_prefix(FORMAT)
        .ok_or("unknown scope format, original setting retained")?;
    if data.len() > MAX_BYTES.div_ceil(3) * 4 {
        return Err("encoded scope too large".into());
    }
    let raw = STANDARD.decode(data)?;
    if raw.len() > MAX_BYTES {
        return Err("scope exceeds 16 MiB".into());
    }
    let scope = serde_json::from_slice(&raw)?;
    validate(&scope)?;
    Ok(scope)
}

fn reload(settings: &Settings, key: &str, state: &RwLock<State>) {
    let mut current = state.write().unwrap_or_else(|e| e.into_inner());
    let value = settings.get(key, "");
    if value == current.saved {
        return;
    }
    let (scope, error) = match decode(&value) {
        Ok(rules) => (rules, None),
        Err(e) => (Scope::default(), Some(e.to_string())),
    };
    *current = State {
        scope: Arc::new(scope),
        saved: value,
        error,
    };
}

impl StoredScope {
    pub fn new(settings: Arc<Settings>, key: impl Into<String>) -> Self {
        let key = key.into();
        let state = Arc::new(RwLock::new(State::default()));
        let listener: Listener = {
            let tracked = key.clone();
            let source = Arc::downgrade(&settings);
            let state = Arc::clone(&state);
            Arc::new(move |changed| {
                if changed == tracked {
                    if let Some(settings) = source.upgrade() {
                        reload(&settings, &tracked, &state);
                    }
                }
            })
        };
        settings.add_listener(Arc::clone(&listener));
        reload(&settings, &key, &state);
        Self {
            settings,
            key,
            state,
            listener,
        }
    }
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn scope(&self) -> Arc<Scope> {
        Arc::clone(&self.state.read().unwrap_or_else(|e| e.into_inner()).scope)
    }
    pub fn load_error(&self) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .error
            .clone()
    }
    pub fn save(&self, scope: &Scope) -> Result<()> {
        validate(scope)?;
        let value = if scope.include.is_empty() && scope.exclude.is_empty() {
            String::new()
        } else {
            let raw = serde_json::to_vec(scope)?;
            if raw.len() > MAX_BYTES {
                return Err("scope exceeds 16 MiB".into());
            }
            format!("{FORMAT}{}", STANDARD.encode(raw))
        };
        {
            let current = self.state.read().unwrap_or_else(|e| e.into_inner());
            if current.saved == value {
                return Ok(());
            }
            if current.error.is_some() && !current.saved.starts_with(FORMAT) {
                return Err("migrate the existing scope before overwriting it".into());
            }
        }
        if value.is_empty() {
            self.settings.remove(&self.key)
        } else {
            self.settings.set(&self.key, &value)
        }
    }
}
impl Drop for StoredScope {
    fn drop(&mut self) {
        self.settings.remove_listener(&self.listener);
    }
}
