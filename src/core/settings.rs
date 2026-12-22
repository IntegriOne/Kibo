//! Typed project settings and preference notifications from core.Settings.
use super::{Result, read_local, save_local};
use std::{
    collections::BTreeMap,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

pub const NODE: &str = "opensuite.v1";
pub type Values = BTreeMap<String, String>;
pub type Listener = Arc<dyn Fn(&str) + Send + Sync>;

/// Share a preference store across sessions or provide a fresh memory store.
#[derive(Clone, Default)]
pub struct Preferences {
    file: Option<PathBuf>,
    values: Arc<Mutex<Values>>,
}

impl Preferences {
    pub fn open(dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join(format!("{NODE}.json"));
        let values = match read_local(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e)
                if e.downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                Values::new()
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            file: Some(path),
            values: Arc::new(Mutex::new(values)),
        })
    }
    fn update(&self, key: &str, value: Option<&str>) -> Result<()> {
        let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(v) = value {
            values.insert(key.into(), v.into());
        } else {
            values.remove(key);
        }
        if let Some(path) = &self.file {
            save_local(path, &serde_json::to_vec(&*values)?)?;
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Settings {
    values: Mutex<Values>,
    prefs: Preferences,
    listeners: Mutex<Vec<Listener>>,
}

impl Settings {
    pub fn new(prefs: Preferences) -> Self {
        Self {
            prefs,
            ..Default::default()
        }
    }
    pub fn get(&self, key: &str, default: &str) -> String {
        let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(value) = values.get(key) {
            return value.clone();
        }
        let prefs = self.prefs.values.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(value) = prefs.get(key) {
            values.insert(key.into(), value.clone());
            return value.clone();
        }
        default.into()
    }
    fn update(&self, key: &str, value: Option<&str>) -> Result<()> {
        let result = {
            let mut values = self.values.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(v) = value {
                values.insert(key.into(), v.into());
            } else {
                values.remove(key);
            }
            self.prefs.update(key, value)
        };
        // Drop every lock before invoking listeners, including listeners that read settings.
        let listeners = self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for listener in listeners {
            listener(key);
        }
        result
    }
    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        self.update(key, Some(value))
    }
    pub fn remove(&self, key: &str) -> Result<()> {
        self.update(key, None)
    }
    pub fn get_bool(&self, key: &str, default: bool) -> bool {
        self.get(key, if default { "true" } else { "false" })
            .eq_ignore_ascii_case("true")
    }
    pub fn get_int(&self, key: &str, default: i32) -> i32 {
        self.get(key, "").parse().unwrap_or(default)
    }
    pub fn set_bool(&self, key: &str, value: bool) -> Result<()> {
        self.set(key, if value { "true" } else { "false" })
    }
    pub fn set_int(&self, key: &str, value: i32) -> Result<()> {
        self.set(key, &value.to_string())
    }
    pub fn keys(&self) -> Vec<String> {
        let mut keys: Vec<_> = self.snapshot().into_keys().collect();
        let prefs = self.prefs.values.lock().unwrap_or_else(|e| e.into_inner());
        keys.extend(prefs.keys().cloned());
        keys.sort();
        keys.dedup();
        keys
    }
    pub fn snapshot(&self) -> Values {
        self.values
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
    pub fn restore(&self, values: &Values) -> Result<()> {
        for (key, value) in values {
            self.set(key, value)?;
        }
        Ok(())
    }
    pub fn add_listener(&self, listener: Listener) {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(listener);
    }
    pub fn remove_listener(&self, listener: &Listener) {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|l| !Arc::ptr_eq(l, listener));
    }
}
