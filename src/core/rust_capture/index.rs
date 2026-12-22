//! Data-only reader for the two index records written by StateIO.openV7.
//! Only scalar fields, strings, HttpService, Date and the two frame enums
//! are accepted. No legacy class loading, callbacks or session deserialization.
use super::Result;
use std::collections::HashMap;
use std::rc::Rc;

pub(super) const HTTP: &str = "opensuite.core.LogEntry";
pub(super) const WS: &str = "opensuite.core.WebSocketMessage";

#[derive(Default)]
pub(super) struct Index<'a> {
    numbers: HashMap<&'a str, i64>,
    strings: HashMap<&'a str, Rc<str>>,
}

impl Index<'_> {
    pub fn text(&self, key: &str) -> &str {
        self.strings.get(key).map_or("", AsRef::as_ref)
    }

    pub fn number(&self, key: &str) -> Result<i64> {
        self.numbers
            .get(key)
            .copied()
            .ok_or_else(|| format!("Missing legacy index field {key}").into())
    }

    pub fn flag(&self, key: &str) -> bool {
        self.numbers.get(key) == Some(&1)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    // ObjectOutputStream assigns handles to descriptors, instances and strings
    // in wire order. Only strings and the shared Enum superclass need reuse.
    handles: Vec<Option<Rc<str>>>,
    enum_base: Option<usize>,
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (bytes, tail) = self
            .bytes
            .split_at_checked(len)
            .ok_or("Truncated legacy index")?;
        self.bytes = tail;
        Ok(bytes)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into()?)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.fixed::<1>()?[0])
    }

    fn expect(&mut self, token: &[u8]) -> Result<()> {
        if self.take(token.len())? != token {
            return Err("Unexpected legacy index token".into());
        }
        Ok(())
    }

    fn name(&mut self) -> Result<&'a str> {
        let len = u16::from_be_bytes(self.fixed()?);
        Ok(std::str::from_utf8(self.take(len.into())?)?)
    }

    fn reference(&mut self) -> Result<usize> {
        let id = u32::from_be_bytes(self.fixed()?);
        Ok(id.checked_sub(0x7e0000).ok_or("Invalid legacy handle")? as usize)
    }

    fn string(&mut self, tag: u8) -> Result<Rc<str>> {
        let len = match tag {
            0x71 => {
                let id = self.reference()?;
                return self
                    .handles
                    .get(id)
                    .and_then(Clone::clone)
                    .ok_or_else(|| "Invalid string reference".into());
            }
            0x74 => usize::from(u16::from_be_bytes(self.fixed()?)),
            0x7c => usize::try_from(u64::from_be_bytes(self.fixed()?))?,
            _ => return Err("Expected legacy string".into()),
        };
        let value = modified_utf(self.take(len)?)?;
        self.handles.push(Some(value.clone()));
        Ok(value)
    }

    fn descriptor(&mut self, class: &str, flags: u8) -> Result<Vec<(u8, &'a str)>> {
        self.expect(&[0x72])?;
        if self.name()? != class {
            return Err(format!("Expected legacy class {class}").into());
        }
        self.take(8)?; // serialVersionUID
        self.handles.push(None);
        self.expect(&[flags])?;
        let count = u16::from_be_bytes(self.fixed()?);
        if count > 96 {
            return Err("Oversized legacy field list".into());
        }
        let mut fields = Vec::with_capacity(count.into());
        for _ in 0..count {
            let tag = self.byte()?;
            let name = self.name()?;
            if matches!(tag, b'L' | b'[') {
                let kind = self.byte()?;
                self.string(kind)?;
            }
            fields.push((tag, name));
        }
        self.expect(&[0x78])?;
        Ok(fields)
    }

    fn frame_enum(&mut self, name: &str) -> Result<Rc<str>> {
        let class = match name {
            "op" => "opensuite.core.WebSocketMessage$Op",
            "direction" => "opensuite.core.WebSocketMessage$Direction",
            _ => return Err("Unknown WebSocket enum".into()),
        };
        if !self.descriptor(class, 0x12)?.is_empty() {
            return Err("Unexpected enum fields".into());
        }
        if self.bytes.first() == Some(&0x71) {
            self.take(1)?;
            if Some(self.reference()?) != self.enum_base {
                return Err("Invalid enum descriptor".into());
            }
        } else {
            self.enum_base = Some(self.handles.len());
            if !self.descriptor("java.lang.Enum", 0x12)?.is_empty() {
                return Err("Unexpected enum base fields".into());
            }
            self.expect(&[0x70])?;
        }
        self.handles.push(None);
        let tag = self.byte()?;
        self.string(tag)
    }

    fn fields(&mut self, class: &str, index: &mut Index<'a>) -> Result<()> {
        let fields = self.descriptor(class, 2)?;
        self.expect(&[0x70])?;
        self.handles.push(None);
        for (tag, name) in fields {
            let number = match tag {
                b'Z' => i64::from(self.byte()?),
                b'I' => i64::from(i32::from_be_bytes(self.fixed()?)),
                b'J' => i64::from_be_bytes(self.fixed()?),
                b'L' | b'[' => match self.byte()? {
                    0x70 => continue,
                    0x73 if class == HTTP && name == "service" => {
                        self.fields("opensuite.core.HttpService", index)?;
                        continue;
                    }
                    0x73 if class == HTTP && name == "time" => {
                        if !self.descriptor("java.util.Date", 3)?.is_empty() {
                            return Err("Unexpected Date fields".into());
                        }
                        self.handles.push(None);
                        self.expect(&[0x70, 0x77, 8])?;
                        let millis = i64::from_be_bytes(self.fixed()?);
                        self.expect(&[0x78])?;
                        millis
                    }
                    0x7e if class == WS => {
                        index.strings.insert(name, self.frame_enum(name)?);
                        continue;
                    }
                    kind => {
                        index.strings.insert(name, self.string(kind)?);
                        continue;
                    }
                },
                _ => return Err("Unsupported legacy index field".into()),
            };
            index.numbers.insert(name, number);
        }
        Ok(())
    }
}

pub(super) fn parse<'a>(bytes: &'a [u8], class: &str) -> Result<Index<'a>> {
    let mut reader = Reader {
        bytes,
        handles: Vec::new(),
        enum_base: None,
    };
    reader.expect(&[0xac, 0xed, 0, 5, 0x73])?;
    let mut index = Index::default();
    reader.fields(class, &mut index)?;
    if !reader.bytes.is_empty() {
        return Err("Unexpected data after legacy index".into());
    }
    Ok(index)
}

fn modified_utf(bytes: &[u8]) -> Result<Rc<str>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return Ok(text.into());
    }
    // Modified UTF-8 encodes NUL as C0 80 and supplementary characters as surrogate pairs.
    let mut units = Vec::new();
    let mut bytes = bytes.iter().copied();
    while let Some(first) = bytes.next() {
        let (mut unit, count) = match first {
            1..=127 => (u16::from(first), 0),
            0xc0..=0xdf => (u16::from(first & 31), 1),
            0xe0..=0xef => (u16::from(first & 15), 2),
            _ => return Err("Invalid legacy string".into()),
        };
        for _ in 0..count {
            let next = bytes
                .next()
                .filter(|b| b & 0xc0 == 0x80)
                .ok_or("Invalid legacy string")?;
            unit = (unit << 6) | u16::from(next & 63);
        }
        if (count == 1 && (1..128).contains(&unit)) || (count == 2 && unit < 2048) {
            return Err("Overlong legacy character".into());
        }
        units.push(unit);
    }
    Ok(String::from_utf16(&units)?.into())
}
