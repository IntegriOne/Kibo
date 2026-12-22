//! Carry the previous product name forward before settings are opened.
use super::settings::{NODE, Values};
use std::{collections::BTreeMap, fs, io, path::Path};

const OLD: &str = "opentrap";

#[derive(Default, Clone)]
pub struct Node {
    pub values: Values,
    pub children: BTreeMap<String, Node>,
}
impl Node {
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.children.is_empty()
    }
}

/// Keep child nodes distinct even if a key contains a slash. The platform
/// adapter must not create nodes as a side effect of reading.
pub trait UserPreferences {
    fn read(&self, name: &str) -> io::Result<Option<Node>>;
    /// Flush the full tree only if the target is still empty.
    fn store_if_empty(&mut self, name: &str, tree: &Node) -> io::Result<bool>;
}

pub fn copy_preferences(from: &Node, to: &mut Node) -> bool {
    if !to.is_empty() {
        return false;
    }
    to.clone_from(from);
    true
}

fn migrate_preferences(root: &mut impl UserPreferences) -> io::Result<bool> {
    let Some(old) = root.read(&format!("{OLD}.v1"))? else {
        return Ok(false);
    };
    let mut target = root.read(NODE)?.unwrap_or_default();
    if !copy_preferences(&old, &mut target) {
        return Ok(false);
    }
    root.store_if_empty(NODE, &target)
}

pub struct Outcome {
    pub folder: io::Result<bool>,
    pub preferences: io::Result<bool>,
}

pub fn run(home: &Path, root: &mut impl UserPreferences) -> Outcome {
    // A failed move should not prevent the independent preference copy.
    Outcome {
        folder: move_folder(&home.join(format!(".{OLD}")), &home.join(".kibo")),
        preferences: migrate_preferences(root),
    }
}

pub fn move_folder(from: &Path, to: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(from) {
        Ok(m) if !m.is_dir() || m.is_symlink() => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
        Ok(_) => {}
    }
    match fs::symlink_metadata(to) {
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    match rename_exclusive(from, to) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are live, NUL-terminated strings for the duration of the call.
    let status = unsafe {
        #[cfg(target_os = "linux")]
        {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        }
        #[cfg(target_os = "macos")]
        {
            libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL)
        }
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileW;
    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut value: Vec<_> = path.as_os_str().encode_wide().collect();
        if value.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        value.push(0);
        Ok(value)
    }
    let (from, to) = (wide(from)?, wide(to)?);
    // SAFETY: MoveFileW borrows these terminated buffers and never replaces an existing target.
    if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn rename_exclusive(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
