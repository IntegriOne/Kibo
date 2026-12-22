//! Project columns and typed, per-row results from ui.CustomColumnModel.
use super::{
    column_rows::ColumnRows,
    custom_column_state::{CustomColumnState, Def},
};
use crate::{
    core::{Result, settings::Settings},
    script::{
        api::utilities::Utilities,
        column_run::{self, Outcome},
        table_column_fn::TableColumnFn,
    },
};
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};

pub trait BaseTable: ColumnRows {
    fn row_count(&self) -> usize;
    fn column_count(&self) -> usize;
    fn column_name(&self, column: usize) -> Option<&str>;
    fn column_type(&self, column: usize) -> CellType;
    fn value(&self, row: usize, column: usize) -> Option<Value>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellType {
    Any,
    Boolean,
    Number,
    Text,
    Array,
    Object,
}
impl From<&Value> for CellType {
    fn from(value: &Value) -> Self {
        match value {
            Value::Null => Self::Any,
            Value::Bool(_) => Self::Boolean,
            Value::Number(_) => Self::Number,
            Value::String(_) => Self::Text,
            Value::Array(_) => Self::Array,
            Value::Object(_) => Self::Object,
        }
    }
}
struct Extra<K> {
    def: Def,
    function: Option<Arc<dyn TableColumnFn>>,
    cache: HashMap<K, Value>,
}

pub struct CustomColumnModel<T: BaseTable> {
    base: T,
    extras: Vec<Extra<T::Key>>,
    utilities: Utilities,
}
impl<T: BaseTable> CustomColumnModel<T> {
    pub fn new(base: T) -> Self {
        Self {
            base,
            extras: Vec::new(),
            utilities: Utilities::new(|_| {}),
        }
    }
    pub fn base(&self) -> &T {
        &self.base
    }
    pub fn into_base(self) -> T {
        self.base
    }
    pub fn row_count(&self) -> usize {
        self.base.row_count()
    }
    pub fn column_count(&self) -> usize {
        self.base.column_count() + self.extras.len()
    }
    pub fn column_name(&self, index: usize) -> Option<&str> {
        if index < self.base.column_count() {
            return self.base.column_name(index);
        }
        Some(&self.extras.get(index - self.base.column_count())?.def.name)
    }
    pub fn definitions(&self) -> CustomColumnState {
        CustomColumnState::new(self.extras.iter().map(|x| x.def.clone()).collect())
    }
    pub fn runnable_definitions(&self) -> CustomColumnState {
        CustomColumnState::new(
            self.extras
                .iter()
                .filter(|x| x.function.is_some())
                .map(|x| x.def.clone())
                .collect(),
        )
    }
    pub fn pin_runnable(&self, local: &Settings) -> Result<()> {
        self.runnable_definitions().pin(local)
    }
    pub fn add(&mut self, def: Def, function: Option<Arc<dyn TableColumnFn>>) -> usize {
        let index = self.column_count();
        self.extras.push(Extra {
            def,
            function,
            cache: HashMap::new(),
        });
        index
    }
    pub fn add_inactive(&mut self, def: Def) -> usize {
        self.add(def, None)
    }
    pub fn clear(&mut self) {
        self.extras.clear();
    }
    /// Use the pre-removal key for deletions. A bulk update invalidates all entries.
    pub fn invalidate(&mut self, key: Option<&T::Key>) {
        for extra in &mut self.extras {
            match key {
                Some(k) => {
                    extra.cache.remove(k);
                }
                None => extra.cache.clear(),
            }
        }
    }
    pub fn update_row<R>(&mut self, row: usize, update: impl FnOnce(&mut T) -> R) -> R {
        let key = self.base.key(row);
        let result = update(&mut self.base);
        self.invalidate(key.as_ref());
        if let Some(current) = self.base.key(row) {
            self.invalidate(Some(&current));
        }
        result
    }
    pub fn update_all<R>(&mut self, update: impl FnOnce(&mut T) -> R) -> R {
        self.invalidate(None);
        update(&mut self.base)
    }
    pub fn column_type(&mut self, column: usize) -> CellType {
        if column < self.base.column_count() {
            return self.base.column_type(column);
        }
        for row in 0..self.row_count() {
            if let Some(value) = self.value(row, column).filter(|v| !v.is_null()) {
                return CellType::from(&value);
            }
        }
        CellType::Any
    }
    pub fn value(&mut self, row: usize, column: usize) -> Option<Value> {
        if row >= self.row_count() {
            return None;
        }
        let n = self.base.column_count();
        if column < n {
            return self.base.value(row, column);
        }
        let extra = self.extras.get_mut(column - n)?;
        let Some(function) = &extra.function else {
            return Some(Value::from(
                "script not run (project from another installation)",
            ));
        };
        let Some(key) = self.base.key(row) else {
            return Some(Value::from(""));
        };
        if let Some(v) = extra.cache.get(&key) {
            return Some(v.clone());
        }
        let value = match self.base.message(row) {
            None => Value::from(""),
            Some(message) => {
                match column_run::value(function.clone(), message, self.utilities.clone()) {
                    Outcome::Timeout => Value::String(format!(
                        "script timed out ({} s)",
                        column_run::limit_seconds()
                    )),
                    Outcome::Done(Err(e)) if e.is_empty() => Value::from("script error"),
                    Outcome::Done(Err(e)) => Value::String(format!("script error: {e}")),
                    Outcome::Done(Ok(Value::Null)) => Value::from(""),
                    Outcome::Done(Ok(value)) => value,
                }
            }
        };
        extra.cache.insert(key, value.clone());
        Some(value)
    }
}
