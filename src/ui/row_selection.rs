//! Selection tracking by stable item identity from ui.RowSelection.
pub struct RowSelection<K> {
    last: Option<K>,
}
impl<K> Default for RowSelection<K> {
    fn default() -> Self {
        Self { last: None }
    }
}
impl<K: Eq> RowSelection<K> {
    pub fn selected(&self) -> Option<&K> {
        self.last.as_ref()
    }
    /// Supply the current view-to-model permutation. A vanished view row or an
    /// intermediate deselection during sorting must not clear the viewer.
    pub fn watch(
        &mut self,
        selected: Option<usize>,
        adjusting: bool,
        view: &[usize],
        item: impl FnOnce(usize) -> Option<K>,
        changed: impl FnOnce(Option<&K>),
    ) {
        let next = match selected {
            Some(i) => {
                let Some(&row) = view.get(i) else {
                    return;
                };
                item(row)
            }
            None if adjusting => return,
            None => None,
        };
        if next != self.last {
            self.last = next;
            changed(self.last.as_ref());
        }
    }
}
