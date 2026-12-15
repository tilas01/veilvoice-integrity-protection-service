// SPDX-License-Identifier: GPL-3.0-or-later
//! Files only their owner can read, and that nothing can run.
//!
//! Everything VeilVoice IPS writes is sealed already, so these permissions are
//! a second layer rather than the protection: they keep other accounts from
//! reading even the sealed bytes, and they make sure no file here carries an
//! execute bit, which matters most for the quarantine.
//!
//! On Windows the folders these files live in are given their access list
//! when the service is installed, so there is nothing to set per file here.
//!
//! # In plain words
//!
//! VeilVoice IPS's own files can be opened only by the account that made
//! them, and none of them can be started as a program.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

/// Owner read and write, nothing else, and never execute.
#[cfg(unix)]
const MODE: u32 = 0o600;

#[cfg(unix)]
fn options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.mode(MODE);
    options
}

/// On Windows the folder's access list does the work, so these are plain.
#[cfg(not(unix))]
fn options() -> OpenOptions {
    OpenOptions::new()
}

/// Put `bytes` at `path` as a whole new file, so a crash leaves either the
/// old file or the new one and never part of either.
///
/// The bytes go to a new file beside `path` with a random name. It is
/// created only if nothing has that name yet, so nothing already there, a
/// link included, is ever written through. It is flushed and renamed over
/// `path`, and on Unix the folder is flushed too, so the rename itself
/// survives a power cut. A link at `path` is replaced, never followed.
///
/// One writer at a time: two at once would each succeed, and the last
/// rename would win. An error from flushing the folder comes after the
/// rename, so the new file may already be in place when it is reported.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let folder = folder_of(path);
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no file name to write"))?;
    let mut tag = [0u8; 8];
    getrandom::getrandom(&mut tag)
        .map_err(|_| io::Error::other("the system gave no random numbers"))?;
    let mut temp = OsString::from(".");
    temp.push(name);
    temp.push(".");
    for b in tag {
        temp.push(format!("{b:02x}"));
    }
    temp.push(".part");
    let temp = folder.join(temp);

    let mut file = options().write(true).create_new(true).open(&temp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = written.and_then(|()| std::fs::rename(&temp, path)) {
        // Only ever a file this call made, since it was created new.
        let _ = std::fs::remove_file(&temp);
        return Err(e);
    }
    sync_folder(folder)
}

/// The folder that holds `path`: the current one for a bare name.
fn folder_of(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Flush `folder`, so a rename inside it reaches the disk. On Unix only:
/// Windows has no way to open a folder for this through the standard library,
/// so there the rename reaches the disk when the file system next commits.
fn sync_folder(folder: &Path) -> io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(folder)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = folder;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names in `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// No file written here can be run, and on Unix only its owner can read
    /// it, whatever the file it replaces allowed.
    #[test]
    fn written_files_are_private_and_not_runnable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sealed");
        std::fs::write(&path, b"old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        replace(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    /// A link where a sealed file belongs is replaced by the file, and the
    /// file it pointed at is left as it was.
    #[cfg(unix)]
    #[test]
    fn a_link_is_never_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, b"untouched").unwrap();
        let link = dir.path().join("sealed");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        replace(&link, b"new").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert!(!std::fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(std::fs::read(&link).unwrap(), b"new");
    }

    /// The file is never written in place: a second name for the old file
    /// still holds the old bytes afterwards.
    #[test]
    fn the_old_file_is_never_written_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sealed");
        std::fs::write(&path, b"old").unwrap();
        let snapshot = dir.path().join("snapshot");
        std::fs::hard_link(&path, &snapshot).unwrap();
        replace(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&snapshot).unwrap(), b"old");
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    /// Nothing is left beside the file once it is written.
    #[test]
    fn no_temporary_file_is_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sealed");
        replace(&path, b"one").unwrap();
        replace(&path, b"two").unwrap();
        assert_eq!(names(dir.path()), ["sealed"]);
    }

    /// A bare name is written in the current folder, which is the one
    /// flushed after the rename.
    #[test]
    fn the_folder_of_a_bare_name_is_the_current_one() {
        assert_eq!(folder_of(Path::new("log")), Path::new("."));
        assert_eq!(folder_of(Path::new("a/log")), Path::new("a"));
        assert!(sync_folder(folder_of(Path::new("log"))).is_ok());
    }

    /// A folder that is not there is an error, not a file somewhere else.
    #[test]
    fn a_missing_folder_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(replace(&dir.path().join("gone").join("sealed"), b"x").is_err());
        assert!(names(dir.path()).is_empty());
    }
}
