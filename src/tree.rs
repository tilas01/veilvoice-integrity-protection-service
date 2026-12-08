// SPDX-License-Identifier: GPL-3.0-or-later
//! Measuring a folder: every file by SHA-256, and the folder as one hash.
//!
//! VeilVoice IPS watches two things at once. Each file has its own hash, so a
//! change says which file. The folder has a hash over every file's name, size
//! and hash in sorted order, so a file added, removed or renamed anywhere in
//! it changes one value that is cheap to compare.
//!
//! Symbolic links are recorded as links and never followed. Following one
//! would let something inside the folder point the service, which runs as an
//! administrator, at any file on the machine.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::Error;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// One file as measured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measured {
    /// Its size in bytes.
    pub size: u64,
    /// Its SHA-256, in lower-case hexadecimal. For a link, the hash of the
    /// path it points to.
    pub digest: String,
}

/// A folder as measured, keyed by the path inside it with `/` separators.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    files: BTreeMap<String, Measured>,
}

/// One difference between two measurements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// The file is new.
    Added(String),
    /// The file has gone.
    Removed(String),
    /// The file's contents changed.
    Modified {
        /// Which file.
        path: String,
        /// What it measured before.
        before: Measured,
        /// What it measures now.
        after: Measured,
    },
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The SHA-256 of a file, read in pieces so a large recording never has to fit
/// in memory.
pub fn digest_file(path: &Path) -> Result<Measured, Error> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        hasher.update(&buf[..n]);
    }
    Ok(Measured {
        size,
        digest: hex(&hasher.finalize()),
    })
}

fn relative(root: &Path, path: &Path) -> Result<String, Error> {
    let inside = path.strip_prefix(root).map_err(|_| {
        Error::Malformed(format!("{} is outside {}", path.display(), root.display()))
    })?;
    let parts: Vec<String> = inside
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Measured>) -> Result<(), Error> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    entries.sort();
    for path in entries {
        let kind = std::fs::symlink_metadata(&path)?.file_type();
        if kind.is_symlink() {
            let target = std::fs::read_link(&path)?;
            let text = target.to_string_lossy();
            out.insert(
                relative(root, &path)?,
                Measured {
                    size: 0,
                    digest: hex(&Sha256::digest(format!("link:{text}").as_bytes())),
                },
            );
        } else if kind.is_dir() {
            walk(root, &path, out)?;
        } else if kind.is_file() {
            out.insert(relative(root, &path)?, digest_file(&path)?);
        }
    }
    Ok(())
}

impl Tree {
    /// Measure every file under `root`.
    pub fn of(root: &Path) -> Result<Self, Error> {
        let mut files = BTreeMap::new();
        walk(root, root, &mut files)?;
        Ok(Tree { files })
    }

    /// How many files it holds.
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Whether it holds none.
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// One file, by its path inside the folder.
    pub fn get(&self, path: &str) -> Option<&Measured> {
        self.files.get(path)
    }

    /// The folder's own hash: SHA-256 over every file's path, size and hash,
    /// one line each, in sorted order.
    pub fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        for (path, m) in &self.files {
            hasher.update(format!("{}  {}  {}\n", m.digest, m.size, path).as_bytes());
        }
        hex(&hasher.finalize())
    }

    /// What changed from `self` to `now`, in path order.
    pub fn changes(&self, now: &Tree) -> Vec<Change> {
        let mut out = Vec::new();
        for (path, before) in &self.files {
            match now.files.get(path) {
                None => out.push(Change::Removed(path.clone())),
                Some(after) if after != before => out.push(Change::Modified {
                    path: path.clone(),
                    before: before.clone(),
                    after: after.clone(),
                }),
                Some(_) => {}
            }
        }
        for path in now.files.keys() {
            if !self.files.contains_key(path) {
                out.push(Change::Added(path.clone()));
            }
        }
        out.sort_by(|a, b| path_of(a).cmp(path_of(b)));
        out
    }
}

fn path_of(change: &Change) -> &str {
    match change {
        Change::Added(p) | Change::Removed(p) => p,
        Change::Modified { path, .. } => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unchanged_folder_has_the_same_hash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"one").unwrap();
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/b"), b"two").unwrap();
        let first = Tree::of(dir.path()).unwrap();
        let second = Tree::of(dir.path()).unwrap();
        assert_eq!(first.len(), 2);
        assert_eq!(first.digest(), second.digest());
        assert!(first.changes(&second).is_empty());
    }

    #[test]
    fn every_kind_of_change_is_named() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("kept"), b"same").unwrap();
        std::fs::write(dir.path().join("edited"), b"before").unwrap();
        std::fs::write(dir.path().join("gone"), b"x").unwrap();
        let before = Tree::of(dir.path()).unwrap();
        std::fs::write(dir.path().join("edited"), b"after!").unwrap();
        std::fs::remove_file(dir.path().join("gone")).unwrap();
        std::fs::write(dir.path().join("new"), b"y").unwrap();
        let after = Tree::of(dir.path()).unwrap();
        assert_ne!(before.digest(), after.digest());
        let changes = before.changes(&after);
        assert_eq!(changes.len(), 3);
        assert!(matches!(&changes[0], Change::Modified { path, .. } if path == "edited"));
        assert_eq!(changes[1], Change::Removed("gone".into()));
        assert_eq!(changes[2], Change::Added("new".into()));
    }

    /// A rename changes nothing in any file's contents, and the folder hash
    /// still catches it.
    #[test]
    fn a_rename_changes_the_folder_hash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a"), b"one").unwrap();
        let before = Tree::of(dir.path()).unwrap();
        std::fs::rename(dir.path().join("a"), dir.path().join("b")).unwrap();
        let after = Tree::of(dir.path()).unwrap();
        assert_ne!(before.digest(), after.digest());
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_recorded_and_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"not yours").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        let tree = Tree::of(dir.path()).unwrap();
        assert_eq!(tree.len(), 1);
        assert!(tree.get("link/secret").is_none());
    }
}
