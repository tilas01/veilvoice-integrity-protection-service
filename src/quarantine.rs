// SPDX-License-Identifier: GPL-3.0-or-later
//! Quarantine: a program taken out of where it can run, kept, and sealed.
//!
//! # What isolating means here
//!
//! A file in quarantine is not deleted. Its bytes are sealed with
//! XChaCha20-Poly1305 under the quarantine key and written to the quarantine
//! folder, and only once that copy has been read back and found whole is the
//! original removed. What is kept cannot run: it is ciphertext, so there is no
//! program in it for the operating system to load, and the file carries no
//! execute permission either. Nothing here decides whether a file is harmful,
//! changes a byte of it or tries to clean it.
//!
//! Sealing is the strongest form of "kept but harmless" there is. A renamed
//! file or a cleared execute bit can be undone by anything with access to the
//! folder; ciphertext cannot be run by anything that does not hold the key,
//! and the key is sealed under the app lock and the tamper password by the
//! service, not kept beside the files. The cipher is the RustCrypto
//! `chacha20poly1305` crate, the same one VeilVoice and this library's log use.
//! Nothing here is new cryptography.
//!
//! # Form
//!
//! One file per item, named by a random identifier: `<32 hex digits>.vvq`. It
//! holds `VVIPSQ1\n`, a 24-byte random nonce and the sealed contents. The
//! magic and the identifier are the associated data, so a file renamed to
//! another item's name, or one item's contents moved into another's file, no
//! longer opens.
//!
//! Inside, length-prefixed fields: where the file was, whether that path was
//! kept exactly, its SHA-256, when it was isolated, its permissions, why, and
//! the bytes themselves.
//!
//! # What asks for what
//!
//! Isolating needs the key only. Restoring a file and discarding it for good
//! need the key too, and the front ends ask for the app lock and then the
//! tamper password before they call either, because both undo the protection.
//!
//! # In plain words
//!
//! When VeilVoice IPS quarantines a program, it locks it away in an encrypted
//! file where it cannot run. You can put it back, or remove it for good,
//! after entering your passwords.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::log::Key;
use crate::Error;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::XNonce;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const MAGIC: &[u8] = b"VVIPSQ1\n";
const NONCE_LEN: usize = 24;
const ID_LEN: usize = 16;
const EXTENSION: &str = "vvq";
/// The largest file that is quarantined whole, in memory. Anything bigger is
/// refused rather than read halfway; no program worth worrying about is this
/// size, and a refusal is logged where a half-made copy would not be.
pub const LARGEST: u64 = 2 * 1024 * 1024 * 1024;

/// One quarantined file, as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    /// The identifier, which is also the quarantine file's name.
    pub id: String,
    /// Where the file was.
    pub path: PathBuf,
    /// Whether `path` is exactly the original. False when the original path
    /// was not valid Unicode and is shown approximately; such an item is
    /// restored only to a place somebody names.
    pub exact: bool,
    /// Lowercase hex SHA-256 of the file.
    pub digest: String,
    /// Its size in bytes.
    pub size: u64,
    /// When it was isolated, seconds since 1970 UTC.
    pub time: u64,
    /// Its permissions on Unix, `0` elsewhere.
    pub mode: u32,
    /// Why, in the words the detection used.
    pub reason: String,
}

/// What [`isolate`] did.
#[derive(Debug)]
pub struct Isolated {
    /// The item now in quarantine.
    pub item: Item,
    /// Whether the original was removed. False when the operating system
    /// refused, usually because the program is still running: the sealed copy
    /// is kept, and the caller stops the program and calls
    /// [`remove_original`].
    pub original_removed: bool,
}

/// Whether two descriptions are of the same file on the disk.
#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Windows gives no file number through the standard library without unsafe
/// code, so there the size and the change time have to agree instead.
#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Read lower-case hex, the only form [`hex`] writes. Anything else, a sign
/// or upper case included, is refused, so one item has exactly one name.
fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2)
        || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn aad(id: &[u8]) -> Vec<u8> {
    let mut aad = MAGIC.to_vec();
    aad.extend_from_slice(id);
    aad
}

fn put(out: &mut Vec<u8>, field: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(field.len())
        .map_err(|_| Error::Malformed("a quarantine field is too long".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

fn take<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let bad = || Error::Malformed("a quarantine item is cut short".into());
    if rest.len() < 4 {
        return Err(bad());
    }
    let (len, tail) = rest.split_at(4);
    let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
    if tail.len() < len {
        return Err(bad());
    }
    let (field, tail) = tail.split_at(len);
    *rest = tail;
    Ok(field)
}

fn text(field: &[u8]) -> Result<String, Error> {
    String::from_utf8(field.to_vec())
        .map_err(|_| Error::Malformed("a quarantine field is not text".into()))
}

fn number(field: &[u8]) -> Result<u64, Error> {
    text(field)?
        .parse()
        .map_err(|_| Error::Malformed("a quarantine field is not a number".into()))
}

#[cfg(unix)]
fn mode_of(meta: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn mode_of(_: &std::fs::Metadata) -> u32 {
    0
}

/// Where item `id` is kept under `dir`.
pub fn path_of(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.{EXTENSION}"))
}

/// Seal `path` into quarantine under `dir`, then remove the original.
///
/// The sealed copy is written beside its final name, flushed, renamed into
/// place and read back before the original is touched, so a crash part of the
/// way through leaves the original where it was, or both copies, and never
/// neither.
pub fn isolate(
    dir: &Path,
    key: &Key,
    path: &Path,
    reason: &str,
    now: u64,
) -> Result<Isolated, Error> {
    let (meta, bytes) = read_whole(path)?;
    let digest = hex(&Sha256::digest(&bytes));
    let shown = path.to_string_lossy().into_owned();
    let exact = path.to_str().is_some();
    let mode = mode_of(&meta);

    let mut id = [0u8; ID_LEN];
    getrandom::getrandom(&mut id).map_err(|_| Error::Random)?;
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;

    let mut plain = Vec::with_capacity(bytes.len() + 256);
    put(&mut plain, shown.as_bytes())?;
    put(&mut plain, if exact { b"1" } else { b"0" })?;
    put(&mut plain, digest.as_bytes())?;
    put(&mut plain, now.to_string().as_bytes())?;
    put(&mut plain, mode.to_string().as_bytes())?;
    put(&mut plain, reason.as_bytes())?;
    put(&mut plain, &bytes)?;
    let sealed = key
        .cipher()
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad(&id),
            },
        )
        .map_err(|_| Error::Sealed)?;
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);

    std::fs::create_dir_all(dir)?;
    let id = hex(&id);
    let target = path_of(dir, &id);
    crate::private::replace(&target, &out)?;

    // Read back and opened before the original goes: a copy that does not
    // open is not a copy.
    let (item, kept) = open(dir, key, &id)?;
    if item.digest != digest || kept != bytes {
        return Err(Error::Malformed(
            "the quarantined copy did not read back whole".into(),
        ));
    }
    let original_removed = remove_original(path, &item).is_ok();
    Ok(Isolated {
        item,
        original_removed,
    })
}

/// Remove the original of `item` at `path`, once the program holding it has
/// stopped. Refuses if what is there now is not what was quarantined.
pub fn remove_original(path: &Path, item: &Item) -> Result<(), Error> {
    let (meta, now) = read_whole(path)?;
    if hex(&Sha256::digest(&now)) != item.digest {
        return Err(Error::Malformed(
            "the file there now is not the one that was quarantined".into(),
        ));
    }
    // Looked at once more just before it goes, so a file swapped in while it
    // was being read is not removed. Removing goes by name, so this narrows
    // the gap rather than closing it; removing a link never touches what it
    // points at.
    let again = std::fs::symlink_metadata(path)?;
    if !again.is_file() || !same_file(&meta, &again) {
        return Err(Error::Malformed(
            "the file changed while it was being checked".into(),
        ));
    }
    std::fs::remove_file(path)?;
    Ok(())
}

/// Read the whole of the ordinary file at `path`, with what was checked about
/// it. The file is opened once and only that handle is read, after checking
/// it is the file that was looked at, so a link or another file swapped in
/// after the check is never read.
fn read_whole(path: &Path) -> Result<(std::fs::Metadata, Vec<u8>), Error> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(Error::Malformed(
            "only an ordinary file can be quarantined".into(),
        ));
    }
    let mut file = open_here(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() || is_reparse(&opened) || !same_file(&meta, &opened) {
        return Err(Error::Malformed(
            "the file changed while it was being read".into(),
        ));
    }
    let too_large = || Error::Malformed("the file is larger than quarantine takes".into());
    if opened.len() > LARGEST {
        return Err(too_large());
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(&mut file, LARGEST + 1), &mut bytes)?;
    if bytes.len() as u64 > LARGEST {
        return Err(too_large());
    }
    Ok((meta, bytes))
}

/// Open `path` itself for reading. On Windows a link or other reparse point
/// is opened as itself rather than followed, so it fails the ordinary-file
/// check after. On Unix the check against what was looked at does that job.
///
/// A named pipe swapped in between the look and the open would make the open
/// wait; opening without waiting needs the platform's own flag values, so
/// that is left until the service runs where others can write.
#[cfg(windows)]
fn open_here(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// FILE_FLAG_OPEN_REPARSE_POINT
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(OPEN_REPARSE_POINT)
        .open(path)
}

/// Whether Windows marks the file as a reparse point. A placeholder that a
/// sync or deduplication service stands in for the real file is one, and
/// reading it would read the stand-in, so it is refused like a link.
#[cfg(windows)]
fn is_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    /// FILE_ATTRIBUTE_REPARSE_POINT
    const REPARSE_POINT: u32 = 0x400;
    meta.file_attributes() & REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_reparse(_: &std::fs::Metadata) -> bool {
    false
}

#[cfg(not(windows))]
fn open_here(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// Open item `id`: its description and its bytes.
fn open(dir: &Path, key: &Key, id: &str) -> Result<(Item, Vec<u8>), Error> {
    let raw_id = unhex(id)
        .filter(|raw| raw.len() == ID_LEN)
        .ok_or_else(|| Error::Malformed("not a quarantine identifier".into()))?;
    let bytes = std::fs::read(path_of(dir, id))?;
    let rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| Error::Malformed("not a VeilVoice IPS quarantine file".into()))?;
    if rest.len() < NONCE_LEN {
        return Err(Error::Malformed("a quarantine file is cut short".into()));
    }
    let (nonce, sealed) = rest.split_at(NONCE_LEN);
    let plain = key
        .cipher()
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &aad(&raw_id),
            },
        )
        .map_err(|_| Error::Sealed)?;
    let mut rest = plain.as_slice();
    let path = PathBuf::from(text(take(&mut rest)?)?);
    let exact = take(&mut rest)? == b"1";
    let digest = text(take(&mut rest)?)?;
    let time = number(take(&mut rest)?)?;
    let mode = u32::try_from(number(take(&mut rest)?)?)
        .map_err(|_| Error::Malformed("a quarantine mode is out of range".into()))?;
    let reason = text(take(&mut rest)?)?;
    let contents = take(&mut rest)?.to_vec();
    if hex(&Sha256::digest(&contents)) != digest {
        return Err(Error::Malformed(
            "a quarantined file does not match its own digest".into(),
        ));
    }
    let item = Item {
        id: id.to_string(),
        path,
        exact,
        digest,
        size: contents.len() as u64,
        time,
        mode,
        reason,
    };
    Ok((item, contents))
}

/// Every item in quarantine under `dir`, oldest first. An item that will not
/// open is an error, never skipped: a quarantine that quietly hid one of its
/// own files would be worse than one that says it cannot read it.
pub fn list(dir: &Path, key: &Key) -> Result<Vec<Item>, Error> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    let mut items = Vec::new();
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some(EXTENSION) {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        items.push(open(dir, key, id)?.0);
    }
    items.sort_by(|a, b| a.time.cmp(&b.time).then_with(|| a.id.cmp(&b.id)));
    Ok(items)
}

/// Put item `id` back, at its original path or at `to`, and take it out of
/// quarantine. Refuses to write over anything already there.
pub fn restore(dir: &Path, key: &Key, id: &str, to: Option<&Path>) -> Result<PathBuf, Error> {
    let (item, contents) = open(dir, key, id)?;
    let target = match to {
        Some(to) => to.to_path_buf(),
        None if item.exact => item.path.clone(),
        None => {
            return Err(Error::Malformed(
                "the original path was not kept exactly; name where it should go".into(),
            ))
        }
    };
    {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)?;
        file.write_all(&contents)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(item.mode))?;
        }
    }
    std::fs::remove_file(path_of(dir, id))?;
    Ok(target)
}

/// Remove item `id` from quarantine for good. Opened first, so only somebody
/// holding the key can do it, and an identifier that names nothing is an
/// error rather than a silent success.
pub fn discard(dir: &Path, key: &Key, id: &str) -> Result<Item, Error> {
    let (item, _) = open(dir, key, id)?;
    std::fs::remove_file(path_of(dir, id))?;
    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(dir: &Path) -> PathBuf {
        let path = dir.join("logger");
        std::fs::write(&path, b"\x7fELF pretend program").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    /// The original goes, the sealed copy holds none of its bytes in the
    /// clear and cannot be run, and the list describes it.
    #[test]
    fn isolating_seals_and_removes() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let path = program(home.path());
        let done = isolate(&dir, &key, &path, "reads the keyboard", 7).unwrap();
        assert!(done.original_removed);
        assert!(!path.exists());
        let sealed = std::fs::read(path_of(&dir, &done.item.id)).unwrap();
        assert!(!sealed.windows(4).any(|w| w == b"\x7fELF"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path_of(&dir, &done.item.id))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o111, 0, "a quarantined file can be run");
        }
        let items = list(&dir, &key).unwrap();
        assert_eq!(items, vec![done.item.clone()]);
        assert_eq!(items[0].reason, "reads the keyboard");
        assert_eq!(items[0].path, path);
    }

    /// Restoring puts back the same bytes and permissions, and refuses to
    /// write over a file already there.
    #[test]
    fn restoring_puts_it_back_whole() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let path = program(home.path());
        let id = isolate(&dir, &key, &path, "why", 1).unwrap().item.id;
        std::fs::write(&path, b"something new").unwrap();
        assert!(restore(&dir, &key, &id, None).is_err());
        std::fs::remove_file(&path).unwrap();
        assert_eq!(restore(&dir, &key, &id, None).unwrap(), path);
        assert_eq!(std::fs::read(&path).unwrap(), b"\x7fELF pretend program");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
        assert!(list(&dir, &key).unwrap().is_empty());
    }

    /// The wrong key opens nothing and discards nothing.
    #[test]
    fn the_wrong_key_opens_nothing() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let other = Key::generate().unwrap();
        let id = isolate(&dir, &key, &program(home.path()), "why", 1)
            .unwrap()
            .item
            .id;
        assert!(matches!(list(&dir, &other), Err(Error::Sealed)));
        assert!(discard(&dir, &other, &id).is_err());
        assert!(path_of(&dir, &id).exists());
        discard(&dir, &key, &id).unwrap();
        assert!(!path_of(&dir, &id).exists());
    }

    /// An item renamed to another's name no longer opens, because the name is
    /// sealed with it.
    #[test]
    fn a_renamed_item_does_not_open() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let id = isolate(&dir, &key, &program(home.path()), "why", 1)
            .unwrap()
            .item
            .id;
        let other = "00".repeat(ID_LEN);
        std::fs::rename(path_of(&dir, &id), path_of(&dir, &other)).unwrap();
        assert!(matches!(list(&dir, &key), Err(Error::Sealed)));
    }

    /// The original is removed only when it is still the file that was
    /// quarantined.
    #[test]
    fn a_replaced_original_is_not_removed() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let path = program(home.path());
        let item = isolate(&dir, &key, &path, "why", 1).unwrap().item;
        std::fs::write(&path, b"a different file").unwrap();
        assert!(remove_original(&path, &item).is_err());
        assert!(path.exists());
    }

    /// A folder or a link is not quarantined, so nothing outside the file
    /// named is followed or moved.
    #[test]
    fn only_ordinary_files_are_taken() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        assert!(isolate(&dir, &key, home.path(), "why", 1).is_err());
        #[cfg(unix)]
        {
            let link = home.path().join("link");
            std::os::unix::fs::symlink(program(home.path()), &link).unwrap();
            assert!(isolate(&dir, &key, &link, "why", 1).is_err());
            assert!(list(&dir, &key).unwrap().is_empty());
        }
    }

    /// Removing the original never follows a link: a link put where the
    /// original was, pointing at a copy with the same bytes, is refused and
    /// both are left alone.
    #[cfg(unix)]
    #[test]
    fn removing_the_original_refuses_a_link() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let path = program(home.path());
        let copy = home.path().join("copy");
        std::fs::copy(&path, &copy).unwrap();
        let item = isolate(&dir, &key, &path, "why", 1).unwrap().item;
        assert!(!path.exists());
        std::os::unix::fs::symlink(&copy, &path).unwrap();
        assert!(remove_original(&path, &item).is_err());
        assert!(std::fs::symlink_metadata(&path).is_ok());
        assert!(copy.exists());
    }

    /// The same file is the same file, and two files that differ in size are
    /// not, on every system.
    #[test]
    fn the_same_file_is_recognised() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, b"one").unwrap();
        std::fs::write(&b, b"three").unwrap();
        let meta = |p: &Path| std::fs::symlink_metadata(p).unwrap();
        assert!(same_file(&meta(&a), &meta(&a)));
        assert!(!same_file(&meta(&a), &meta(&b)));
    }

    /// Sealing leaves only the item in quarantine, with nothing half made
    /// beside it.
    #[test]
    fn isolating_leaves_only_the_item() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("quarantine");
        let key = Key::generate().unwrap();
        let id = isolate(&dir, &key, &program(home.path()), "why", 1)
            .unwrap()
            .item
            .id;
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            names,
            [std::ffi::OsString::from(format!("{id}.{EXTENSION}"))]
        );
    }

    /// An item has exactly one name: a sign, upper case or any other
    /// spelling of the same bytes is refused.
    #[test]
    fn identifiers_are_read_one_way_only() {
        assert_eq!(unhex("0fa1"), Some(vec![0x0f, 0xa1]));
        assert_eq!(unhex("+fa1"), None);
        assert_eq!(unhex("0FA1"), None);
        assert_eq!(unhex("0fa"), None);
        assert_eq!(unhex("0g"), None);
    }

    /// A file larger than quarantine takes is refused before anything is
    /// sealed, and is left where it was.
    #[test]
    fn a_file_too_large_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big");
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(LARGEST + 1).unwrap();
        drop(file);
        let key = Key::generate().unwrap();
        let store = dir.path().join("quarantine");
        assert!(isolate(&store, &key, &path, "test", 0).is_err());
        assert!(path.exists());
        assert!(list(&store, &key).unwrap().is_empty());
    }
}
