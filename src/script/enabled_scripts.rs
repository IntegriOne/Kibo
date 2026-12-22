//! Local source-specific script preferences from script.EnabledScripts.
//! This store must be installation-local and excluded from project restores.
use super::{script_kind::ScriptKind, script_library::rust_hash};
use crate::core::{Result, settings::Settings};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

pub fn key(kind: ScriptKind) -> String {
    format!("ext.scripts.{}.enabled", kind.dir())
}
pub(crate) fn pin(source: &str) -> String {
    hex::encode(&Sha256::digest(source.as_bytes())[..16])
}

pub struct EnabledScripts<'a> {
    user: &'a Settings,
    key: String,
}

impl<'a> EnabledScripts<'a> {
    pub fn new(user: &'a Settings, kind: ScriptKind) -> Self {
        Self {
            user,
            key: key(kind),
        }
    }
    pub fn stamp(&self) -> i32 {
        rust_hash(&self.user.get(&self.key, ""))
    }
    fn read(&self) -> Vec<(String, String)> {
        self.user
            .get(&self.key, "")
            .lines()
            .filter_map(|line| {
                let (name, value) = line.rsplit_once('\t')?;
                (!name.is_empty()).then(|| (name.into(), value.into()))
            })
            .collect()
    }
    fn write(&self, values: &[(String, String)]) -> Result<()> {
        let mut text = String::new();
        for (name, hash) in values {
            if name.is_empty() || name.contains(['\n', '\r']) {
                return Err("invalid script name".into());
            }
            text.push_str(name);
            text.push('\t');
            text.push_str(hash);
            text.push('\n');
        }
        self.user.set(&self.key, &text)
    }
    pub fn is_enabled(&self, name: &str, source: &str) -> bool {
        let hash = pin(source);
        self.read()
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .is_some_and(|(_, value)| value == &hash)
    }
    pub fn enable(&mut self, name: &str, source: &str) -> Result<()> {
        let mut values = self.read();
        if let Some((_, hash)) = values.iter_mut().rev().find(|(n, _)| n == name) {
            *hash = pin(source);
        } else {
            values.push((name.into(), pin(source)));
        }
        self.write(&values)
    }
    pub fn disable(&mut self, name: &str) -> Result<()> {
        self.retain(|n| n != name)
    }
    fn retain(&self, keep: impl Fn(&str) -> bool) -> Result<()> {
        let mut values = self.read();
        let count = values.len();
        values.retain(|(name, _)| keep(name));
        if values.len() != count {
            self.write(&values)?;
        }
        Ok(())
    }
    pub fn repin(&mut self, name: &str, source: &str) -> Result<()> {
        let mut values = self.read();
        if let Some((_, hash)) = values.iter_mut().rev().find(|(n, _)| n == name) {
            *hash = pin(source);
            self.write(&values)?;
        }
        Ok(())
    }
    pub fn prune(&mut self, existing: &HashSet<String>) -> Result<()> {
        self.retain(|name| existing.contains(name))
    }
}
