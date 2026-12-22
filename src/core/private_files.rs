//! Private state files from core.PrivateFiles.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};

fn check(meta: &fs::Metadata, directory: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "private path is a reparse point",
            ));
        }
    }
    if meta.is_symlink()
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unexpected type for private path",
        ));
    }
    Ok(())
}

pub fn ensure_directory(dir: &Path) -> io::Result<()> {
    let path = std::path::absolute(dir)?;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = builder;
        builder.mode(0o700);
        builder
    };
    match builder.create(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    restrict_directory(&path)
}
pub fn restrict_directory(path: &Path) -> io::Result<()> {
    restrict(path, true)
}
pub fn restrict_file(path: &Path) -> io::Result<()> {
    restrict(path, false)
}
fn restrict(path: &Path, directory: bool) -> io::Result<()> {
    check(&fs::symlink_metadata(path)?, directory)?;
    let file = platform::open_existing(path)?;
    check(&file.metadata()?, directory)?;
    platform::protect(&file, directory)
}

pub fn create_owner_only_file(path: &Path) -> io::Result<()> {
    write_bytes(path, &[])
}
pub fn write_bytes(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    check(&fs::symlink_metadata(dir)?, true)?;
    match fs::symlink_metadata(path) {
        Ok(m) => check(&m, false)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Protect the open handle before writing. Only replace the old file after
    // every write has succeeded, including the final flush.
    let mut temp = tempfile::Builder::new()
        .prefix(".private-")
        .make_in(dir, platform::create)?;
    platform::protect(temp.as_file(), false)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(unix)]
mod platform {
    use super::*;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    pub(super) fn create(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    pub(super) fn open_existing(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
    }
    pub(super) fn protect(file: &File, directory: bool) -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(if directory {
            0o700
        } else {
            0o600
        }))
    }
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{GENERIC_WRITE, LocalFree},
        Security::{
            Authorization::{
                EXPLICIT_ACCESS_W, GetSecurityInfo, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW,
                SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN, TRUSTEE_W,
            },
            DACL_SECURITY_INFORMATION, NO_INHERITANCE, OWNER_SECURITY_INFORMATION,
            PROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{
            FILE_ALL_ACCESS, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_SHARE_DELETE, READ_CONTROL, WRITE_DAC,
        },
    };
    pub(super) fn create(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(FILE_SHARE_DELETE)
            .access_mode(GENERIC_WRITE | WRITE_DAC | READ_CONTROL)
            .open(path)
    }
    pub(super) fn open_existing(path: &Path) -> io::Result<File> {
        OpenOptions::new()
            .read(true)
            .access_mode(READ_CONTROL | WRITE_DAC)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }
    fn status(code: u32) -> io::Result<()> {
        if code == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(code as i32))
        }
    }
    pub(super) fn protect(file: &File, _directory: bool) -> io::Result<()> {
        let handle = file.as_raw_handle();
        let mut owner = null_mut();
        let mut descriptor = null_mut();
        let mut acl = null_mut();
        // SAFETY: the borrowed file stays open. GetSecurityInfo lends the owner
        // SID from its returned descriptor, kept alive until the ACL is built.
        // Both allocations use LocalFree and are released once after use.
        unsafe {
            status(GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            ))?;
            if owner.is_null() {
                LocalFree(descriptor);
                return Err(io::Error::other("private file has no owner"));
            }
            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: SET_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W {
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_UNKNOWN,
                    ptstrName: owner.cast(),
                    ..Default::default()
                },
            };
            let result = SetEntriesInAclW(1, &entry, null(), &mut acl);
            LocalFree(descriptor);
            status(result)?;
            if acl.is_null() {
                return Err(io::Error::other("empty private file ACL"));
            }
            let result = SetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl,
                null(),
            );
            LocalFree(acl.cast());
            status(result)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn private_directory_and_atomic_write_preserve_content_and_reject_invalid_targets() {
        // Arrange
        let root = tempdir().unwrap();
        let private_dir = root.path().join("vault");
        let secret = private_dir.join("secret.bin");

        // Act & Assert: create restricted dir and write owner-only file
        ensure_directory(&private_dir).unwrap();
        assert!(private_dir.is_dir());

        create_owner_only_file(&secret).unwrap();
        assert_eq!(fs::read(&secret).unwrap(), b"");

        write_bytes(&secret, b"top-secret-key").unwrap();
        assert_eq!(fs::read(&secret).unwrap(), b"top-secret-key");

        // Attempting to write onto a directory fails safely without removing the directory.
        let as_dir = private_dir.join("dir_target");
        fs::create_dir(&as_dir).unwrap();
        assert!(write_bytes(&as_dir, b"bad").is_err());
        assert!(as_dir.is_dir());
    }
}
