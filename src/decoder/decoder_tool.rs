//! The saved Decoder recipe contains operations and explicit edits, never cached results.
use super::{
    LIMIT,
    transforms::{Kind, Transforms, loose_hex, spaced_hex},
};
use crate::core::bytes;
use serde::{Deserialize, Serialize};

/// Maximum number of transformations in a project.
pub const MAX_OPERATIONS: usize = 16;
/// Conservative inline budget for interactive editors.
pub const INLINE_BYTES: usize = 32 * 1024;
const TRANSFORMS: Transforms = Transforms { limit: LIMIT };

/// One conversion selected in a source panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Operation {
    /// Which list of codecs the name belongs to.
    pub kind: Kind,
    /// A canonical name from [`Kind::items`].
    pub name: &'static str,
}

impl<'de> Deserialize<'de> for Operation {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Saved {
            kind: Kind,
            name: String,
        }
        let Saved { kind, name } = Saved::deserialize(d)?;
        let name = kind
            .find_op(&name)
            .ok_or_else(|| serde::de::Error::custom("Unknown Decoder operation"))?;
        Ok(Self { kind, name })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Step {
    op: Operation,
    // None chooses a view once, when this result is first computed.
    hex: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edited: Option<String>,
}

/// Ordered operations, output views and optional manually edited results.
#[derive(Clone, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Step>")]
pub struct DecoderTool(Vec<Step>);

impl TryFrom<Vec<Step>> for DecoderTool {
    type Error = &'static str;
    fn try_from(steps: Vec<Step>) -> Result<Self, Self::Error> {
        if steps.len() > MAX_OPERATIONS {
            return Err("Decoder supports up to 16 operations");
        }
        Ok(Self(steps))
    }
}

/// A computed panel. Errors describe its outgoing operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stage {
    /// Original bytes irrespective of the display mode.
    pub bytes: Vec<u8>,
    /// Whether the editor displays spaced hexadecimal.
    pub hex: bool,
    /// Empty on success.
    pub error: String,
}

/// Parse the editor as Latin-1 or loose hex.
pub fn parse(text: &str, hex: bool) -> Vec<u8> {
    if hex {
        loose_hex(text)
    } else {
        bytes::bytes(text)
    }
}

/// Render bytes without UTF-8 replacement.
pub fn format(data: &[u8], hex: bool) -> String {
    if hex {
        spaced_hex(data)
    } else {
        bytes::latin1(data)
    }
}

impl DecoderTool {
    /// Number of operations, excluding the initial panel.
    pub fn len(&self) -> usize {
        self.0.len()
    }
    /// Whether the recipe has no operations.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Return the transformation applied to source panel i.
    pub fn operation(&self, i: usize) -> Option<Operation> {
        self.0.get(i).map(|s| s.op)
    }
    /// Replace an operation in place or append at the last panel.
    ///
    /// # Errors
    /// Rejects gaps, unknown operations and insertions beyond the limit.
    pub fn apply(&mut self, i: usize, op: Operation) -> Result<(), &'static str> {
        if i < self.len() {
            if op.kind.find_op(op.name).is_none() {
                return Err("Unknown Decoder operation");
            }
            self.0[i].op = op;
            self.invalidate_after(i);
            Ok(())
        } else {
            self.insert(i, op)
        }
    }
    /// Insert before the existing operation and retain the remaining steps.
    ///
    /// # Errors
    /// Rejects gaps, unknown operations and insertions beyond the limit.
    pub fn insert(&mut self, i: usize, op: Operation) -> Result<(), &'static str> {
        if op.kind.find_op(op.name).is_none() {
            return Err("Unknown Decoder operation");
        }
        if self.len() >= MAX_OPERATIONS {
            return Err("Remove a step first (limit 16)");
        }
        if i > self.len() {
            return Err("Invalid Decoder stage");
        }
        self.invalidate_after(i);
        self.0.insert(
            i,
            Step {
                op,
                hex: None,
                edited: None,
            },
        );
        Ok(())
    }
    /// Remove an operation and its output. Returns false for missing operations.
    pub fn remove(&mut self, i: usize) -> bool {
        if i >= self.len() {
            return false;
        }
        self.0.remove(i);
        self.invalidate_after(i);
        true
    }
    /// Remember the output view. The project stores the input view separately.
    pub fn change_view(&mut self, panel: usize, hex: bool) {
        if let Some(step) = panel.checked_sub(1).and_then(|i| self.0.get_mut(i)) {
            step.hex = Some(hex);
        }
    }
    /// An edit supersedes this result until an upstream change regenerates it.
    pub fn edit(&mut self, panel: usize, data: &[u8]) {
        if let Some(step) = panel.checked_sub(1).and_then(|i| self.0.get_mut(i)) {
            step.edited = Some(bytes::latin1(data));
        }
        self.invalidate_after(panel);
    }
    /// Whether the result currently contains a manual edit.
    pub fn is_edited(&self, panel: usize) -> bool {
        panel
            .checked_sub(1)
            .and_then(|i| self.0.get(i))
            .is_some_and(|s| s.edited.is_some())
    }
    fn invalidate_after(&mut self, i: usize) {
        for step in self.0.iter_mut().skip(i) {
            step.edited = None;
        }
    }
    /// Detect and apply a single layer using the legacy codec precedence.
    ///
    /// # Errors
    /// Returns an error for oversized or unrecognized input or an invalid step.
    pub fn smart_decode(&mut self, i: usize, data: &[u8]) -> Result<(), String> {
        self.resolve_layer(i, data).map(drop)
    }

    fn resolve_layer(&mut self, i: usize, data: &[u8]) -> Result<Vec<u8>, String> {
        let (codec, decoded) = TRANSFORMS
            .detect(data)
            .map_err(|error| error.to_string())?
            .ok_or("No encoding recognized")?;
        self.apply(
            i,
            Operation {
                kind: Kind::Decode,
                name: codec.name(),
            },
        )?;
        Ok(decoded)
    }

    /// Detect once and reuse the decoded bytes, including for compressed streams.
    /// The boolean records whether the recipe changed successfully.
    pub fn evaluate_smart(&mut self, from: usize, data: Vec<u8>, hex: bool) -> (Vec<Stage>, bool) {
        match self.resolve_layer(from, &data) {
            Ok(decoded) => (self.cascade(from, data, hex, Some(decoded)), true),
            Err(error) => {
                let mut panels = self.evaluate(from, data, hex);
                if let Some(first) = panels.first_mut() {
                    first.error = error;
                }
                (panels, false)
            }
        }
    }

    /// Budget even a short input for successive expanding encoders. Compressed
    /// streams have no useful bound based on their input size.
    pub fn needs_worker(&self, from: usize, mut size: usize) -> bool {
        for step in self.0.iter().skip(from) {
            if matches!(
                step.op.name,
                "gzip" | "deflate" | "raw deflate" | "brotli" | "lz4" | "lzw"
            ) {
                return true;
            }
            if step.op.kind == Kind::Encode {
                let factor = match step.op.name {
                    "plain" | "rot13" | "rot47" | "reverse" => 1,
                    "base64" | "base64 (no pad)" | "base64url" | "base32" | "base32hex"
                    | "base58" | "ascii85" | "ascii hex" => 2,
                    "url" | "hex" | "quoted-printable" | "powershell b64" => 3,
                    "octal" | "decimal" | "hex escape" | "sql char" => 4,
                    "unicode escape"
                    | "unicode all"
                    | "json string"
                    | "url key"
                    | "url all"
                    | "url key (Unicode)"
                    | "url all (Unicode)"
                    | "html decimal"
                    | "html hex" => 6,
                    "url double" => 9,
                    _ => 9,
                };
                size = size.saturating_mul(factor);
            }
            size = size.max(step.edited.as_ref().map_or(0, String::len));
            if size > INLINE_BYTES {
                return true;
            }
        }
        false
    }

    /// The first returned panel is the source. A malformed layer passes its
    /// original bytes onward, and reports the error on its source.
    pub fn evaluate(&mut self, from: usize, data: Vec<u8>, hex: bool) -> Vec<Stage> {
        self.cascade(from, data, hex, None)
    }

    fn cascade(
        &mut self,
        from: usize,
        data: Vec<u8>,
        hex: bool,
        mut first: Option<Vec<u8>>,
    ) -> Vec<Stage> {
        let mut panels = Vec::with_capacity(self.len().saturating_sub(from) + 1);
        let mut current = Stage {
            bytes: data,
            hex,
            error: String::new(),
        };
        for step in self.0.iter_mut().skip(from) {
            if current.bytes.len() > LIMIT {
                current.error = "Input exceeds 4 MiB".into();
                break;
            }
            let result = first
                .take()
                .map_or_else(
                    || TRANSFORMS.apply(step.op.kind, step.op.name, &current.bytes),
                    Ok,
                )
                .map_err(|e| e.to_string())
                .and_then(|out| {
                    if out.len() <= LIMIT {
                        Ok(out)
                    } else {
                        Err("Output exceeds 4 MiB".into())
                    }
                });
            let mut data = result.unwrap_or_else(|error| {
                current.error = error;
                current.bytes.clone()
            });
            if let Some(edit) = &step.edited {
                data = bytes::bytes(edit);
            }
            let hex = *step
                .hex
                .get_or_insert_with(|| !bytes::is_printable_text(&data, data.len()));
            panels.push(current);
            current = Stage {
                bytes: data,
                hex,
                error: String::new(),
            };
        }
        panels.push(current);
        panels
    }
}
