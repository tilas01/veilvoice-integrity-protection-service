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

use std::fs::{File, OpenOptions};
use std::io::Write;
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

/// Make sure a file that already existed carries the same permissions as a
/// new one would, since the mode given at creation is not applied to it.
fn tighten(file: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(MODE))?;
    }
    #[cfg(not(unix))]
    let _ = file;
    Ok(())
}

/// Write `bytes` as the whole of `path`, flushed to the disk.
pub fn write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = options()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    tighten(&file)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Open `path` to add to its end, creating it if it is not there.
pub fn append(path: &Path) -> std::io::Result<File> {
    let file = options().create(true).append(true).open(path)?;
    tighten(&file)?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No file written here can be run, and on Unix only its owner can read
    /// it, whatever it was before.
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
        write(&path, b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
