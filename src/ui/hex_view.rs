//! Sixteen-byte hex grid, offset gutter and ASCII projection from ui.HexView.

const BYTES: usize = 16;

struct Editing {
    index: usize,
    value: String,
}
pub struct HexView {
    data: Vec<u8>,
    editable: bool,
    selected: Option<(usize, usize)>,
    editing: Option<Editing>,
}
impl HexView {
    pub fn new(editable: bool) -> Self {
        Self {
            data: Vec::new(),
            editable,
            selected: None,
            editing: None,
        }
    }
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.data = data;
        self.selected = None;
        self.editing = None;
    }
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    pub fn set_editable(&mut self, editable: bool) {
        if !editable {
            self.editing = None;
        }
        self.editable = editable;
    }
    pub fn row_count(&self) -> usize {
        self.data.len().div_ceil(BYTES)
    }
    pub fn ascii(&self, row: usize) -> String {
        let start = row.saturating_mul(BYTES);
        self.data
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take(BYTES)
            .map(|&b| {
                if matches!(b, 32..=126) {
                    char::from(b)
                } else {
                    '.'
                }
            })
            .collect()
    }
    pub fn set_value(&mut self, index: usize, value: &str) -> bool {
        if !self.editable {
            return false;
        }
        let Some(byte) = self.data.get_mut(index) else {
            return false;
        };
        let Ok(parsed) = i32::from_str_radix(value.trim(), 16) else {
            return false;
        };
        let changed = *byte != parsed as u8;
        *byte = parsed as u8;
        changed
    }
    pub fn finish_edit(&mut self) -> bool {
        self.editing
            .take()
            .is_some_and(|e| self.set_value(e.index, &e.value))
    }
}
