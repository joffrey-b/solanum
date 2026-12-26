//! What tells one file or folder from another, whatever its name: the device and
//! the inode on Unix; on Windows the volume and the file ID (`FILE_ID_INFO`,
//! 128-bit IDs, which ReFS needs, or, where a file system does not answer that,
//! `BY_HANDLE_FILE_INFORMATION`'s 32-bit volume serial and 64-bit index). One
//! file asked twice may come out of different calls only if one of them failed
//! in between; the two then differ, and the file counts as another one.
//!
//! Used by the files in a remote desktop's clipboard (D-014) and by the folder
//! mirror.

use std::fs::File;
#[cfg(windows)]
use std::path::Path;

#[cfg(unix)]
pub(crate) type FileId = (u64, u64);
#[cfg(windows)]
pub(crate) type FileId = (u64, [u8; 16]);

/// The identity of an open file.
#[cfg(unix)]
pub(crate) fn of(file: &File) -> std::io::Result<FileId> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    Ok((meta.dev(), meta.ino()))
}

/// A file or folder open for its attributes alone: what a link at `path` leads to.
#[cfg(windows)]
pub(crate) fn handle(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// Without it a folder cannot be opened.
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new().access_mode(0).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path)
}

#[cfg(windows)]
pub(crate) use windows_id::of;

#[cfg(windows)]
mod windows_id {
    use core::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct FileIdInfo {
        volume_serial_number: u64,
        file_id: [u8; 16],
    }

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ByHandleFileInformation {
        attributes: u32,
        creation: FileTime,
        last_access: FileTime,
        last_write: FileTime,
        volume_serial_number: u32,
        size_high: u32,
        size_low: u32,
        links: u32,
        index_high: u32,
        index_low: u32,
    }

    /// `FILE_INFO_BY_HANDLE_CLASS::FileIdInfo`.
    const FILE_ID_INFO_CLASS: i32 = 18;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandleEx(file: *mut c_void, class: i32, info: *mut c_void, size: u32) -> i32;
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInformation) -> i32;
    }

    pub(crate) fn of(file: &File) -> std::io::Result<super::FileId> {
        let handle = file.as_raw_handle();
        let mut info = FileIdInfo { volume_serial_number: 0, file_id: [0; 16] };
        // SAFETY: `handle` stays open while `file` lives; `info` is a
        // FILE_ID_INFO and the size given is its own.
        let done = unsafe {
            GetFileInformationByHandleEx(handle, FILE_ID_INFO_CLASS, (&mut info as *mut FileIdInfo).cast(), std::mem::size_of::<FileIdInfo>() as u32)
        };
        if done != 0 {
            return Ok((info.volume_serial_number, info.file_id));
        }
        let mut info = ByHandleFileInformation::default();
        // SAFETY: as above, with a BY_HANDLE_FILE_INFORMATION.
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut id = [0u8; 16];
        id[..4].copy_from_slice(&info.index_low.to_le_bytes());
        id[4..8].copy_from_slice(&info.index_high.to_le_bytes());
        Ok((u64::from(info.volume_serial_number), id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Files and folders keep their identity under another name; another one
    /// under the same name has another.
    #[test]
    fn an_identity_goes_with_the_file_not_with_its_name() {
        let dir = std::env::temp_dir().join(format!("solanum-file-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("folder")).unwrap();
        std::fs::write(dir.join("file"), b"x").unwrap();
        let id = |name: &str| {
            let path = dir.join(name);
            #[cfg(unix)]
            let handle = File::open;
            of(&handle(&path).unwrap()).unwrap()
        };
        for name in ["folder", "file"] {
            let first = id(name);
            assert_eq!(id(name), first, "{name}");
            std::fs::rename(dir.join(name), dir.join("moved")).unwrap();
            if name == "folder" {
                std::fs::create_dir(dir.join(name)).unwrap();
            } else {
                std::fs::write(dir.join(name), b"x").unwrap();
                assert_eq!(of(&File::open(dir.join(name)).unwrap()).unwrap(), id(name));
            }
            assert_eq!(id("moved"), first, "{name}");
            assert_ne!(id(name), first, "{name}");
            let moved = dir.join("moved");
            if name == "folder" { std::fs::remove_dir(moved).unwrap() } else { std::fs::remove_file(moved).unwrap() }
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
