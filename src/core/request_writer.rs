//! Byte output contract from core.RequestWriter.
use std::io::{self, Write};

pub trait RequestWriter {
    fn write(&self, out: &mut dyn Write, request: &[u8]) -> io::Result<()>;
}

impl<F> RequestWriter for F
where
    F: Fn(&mut dyn Write, &[u8]) -> io::Result<()>,
{
    fn write(&self, out: &mut dyn Write, request: &[u8]) -> io::Result<()> {
        self(out, request)
    }
}

/// Preserve the original bytes, including embedded NULs and line endings.
pub fn write_all(out: &mut dyn Write, request: &[u8]) -> io::Result<()> {
    out.write_all(request)
}
