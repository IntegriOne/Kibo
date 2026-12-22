//! Compiler diagnostics keyed to source lines from script.Compiled.
#[derive(Clone, Debug)]
pub struct Compiled<T> {
    pub class_name: String,
    pub result: Result<T, Vec<String>>,
}
impl<T> Compiled<T> {
    pub fn is_ok(&self) -> bool {
        self.result.is_ok()
    }
    pub fn errors(&self) -> &[String] {
        match &self.result {
            Ok(_) => &[],
            Err(messages) => messages,
        }
    }
}
