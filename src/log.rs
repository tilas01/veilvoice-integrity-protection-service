// SPDX-License-Identifier: GPL-3.0-or-later
//! The encrypted log of everything VeilVoice IPS found and did.
//!
//! # Form
//!
//! A file starting with `VVIPSLOG1\n`, then one record per entry: a four-byte
//! big-endian length, a 24-byte random nonce, and the entry sealed with
//! XChaCha20-Poly1305. Nothing is ever written in the clear, including the
//! time and the kind of entry.
//!
//! Each record is sealed with its position in the file as associated data, so
//! a record moved, copied or dropped from the middle no longer opens and the
//! reader reports it. A log cut short at the end cannot be told apart from one
//! that simply stopped, which is why the service also keeps a count of entries
//! in its signed state.
//!
//! # The key
//!
//! Held in [`Key`], which wipes itself when dropped. Where it comes from (a
//! key sealed for the service, opened with the app lock) is the service's
//! business, not this file's.
//!
//! # In plain words
//!
//! VeilVoice IPS writes down everything it finds and every repair it makes,
//! in a file only it and you can read.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::Error;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use std::path::Path;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAGIC: &[u8] = b"VVIPSLOG1\n";

/// What the operating system's notification says when there is an alert.
///
/// Nothing more, on purpose. A notification is shown on a locked screen and
/// to whoever is sitting at the machine, so the detail waits until somebody
/// has unlocked VeilVoice IPS.
pub const NOTICE: &str = "VeilVoice has an important alert. Unlock VeilVoice IPS to read it.";
const NONCE_LEN: usize = 24;
/// No one entry is anywhere near this; a length beyond it is damage.
const LONGEST_RECORD: usize = 1 << 20;

/// A 256-bit key for the log or the quarantine. Wiped from memory when
/// dropped.
///
/// The service keeps a different one for each, so the key that reads the
/// history cannot open a quarantined program and the other way round.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; 32]);

impl Key {
    /// A new random key from the operating system.
    pub fn generate() -> Result<Self, Error> {
        let mut k = [0u8; 32];
        getrandom::getrandom(&mut k).map_err(|_| Error::Random)?;
        Ok(Key(k))
    }

    /// A key from bytes the caller already holds. The caller's copy is wiped.
    pub fn from_bytes(bytes: &mut [u8; 32]) -> Self {
        let key = Key(*bytes);
        bytes.zeroize();
        key
    }

    pub(crate) fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&self.0).into())
    }
}

/// What an entry is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Something changed that VeilVoice did not change.
    Alert,
    /// VeilVoice IPS put something back.
    Repair,
    /// VeilVoice was unlocked, or an unlock was refused.
    Unlock,
    /// The service started, stopped, or was found stopped.
    Service,
    /// A decision somebody made: accepting a change, removing a program.
    Decision,
    /// A program that looks like it is recording keys, the pointer or the
    /// screen, with how certain the finding is.
    Detection,
    /// A file moved into quarantine, or taken back out.
    Quarantine,
    /// A program stopped by VeilVoice IPS, by hand or automatically.
    Kill,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Alert => "alert",
            Kind::Repair => "repair",
            Kind::Unlock => "unlock",
            Kind::Service => "service",
            Kind::Decision => "decision",
            Kind::Detection => "detection",
            Kind::Quarantine => "quarantine",
            Kind::Kill => "kill",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        Some(match word {
            "alert" => Kind::Alert,
            "repair" => Kind::Repair,
            "unlock" => Kind::Unlock,
            "service" => Kind::Service,
            "decision" => Kind::Decision,
            "detection" => Kind::Detection,
            "quarantine" => Kind::Quarantine,
            "kill" => Kind::Kill,
            _ => return None,
        })
    }
}

/// One entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Seconds since 1970, UTC.
    pub time: u64,
    /// What it is about.
    pub kind: Kind,
    /// What happened, in words.
    pub text: String,
}

impl Entry {
    fn to_bytes(&self) -> Vec<u8> {
        format!("{}\t{}\t{}", self.time, self.kind.word(), self.text).into_bytes()
    }

    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| Error::Malformed("an entry is not text".into()))?;
        let mut parts = text.splitn(3, '\t');
        let bad = || Error::Malformed("an entry is not time, kind and text".into());
        let time = parts.next().and_then(|t| t.parse().ok()).ok_or_else(bad)?;
        let kind = parts.next().and_then(Kind::parse).ok_or_else(bad)?;
        let text = parts.next().ok_or_else(bad)?.to_string();
        Ok(Entry { time, kind, text })
    }
}

fn seal(key: &Key, index: u64, entry: &Entry) -> Result<Vec<u8>, Error> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
    let mut plain = entry.to_bytes();
    let aad = index.to_be_bytes();
    let sealed = key
        .cipher()
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Sealed);
    plain.zeroize();
    let sealed = sealed?;
    let len = u32::try_from(NONCE_LEN + sealed.len())
        .map_err(|_| Error::Malformed("an entry is too long".into()))?;
    let mut out = len.to_be_bytes().to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Every entry in the log at `path`, oldest first. A log that is not there
/// is empty. A record that will not open is an error, never skipped.
pub fn read(path: &Path, key: &Key) -> Result<Vec<Entry>, Error> {
    match raw(path)? {
        Some(bytes) => entries(&bytes, key),
        None => Ok(Vec::new()),
    }
}

/// The log's bytes as they are on the disk, or `None` if there is no log.
fn raw(path: &Path) -> Result<Option<Vec<u8>>, Error> {
    match std::fs::read(path) {
        Ok(b) => Ok(Some(b)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Open every record in `bytes`, oldest first.
fn entries(bytes: &[u8], key: &Key) -> Result<Vec<Entry>, Error> {
    let mut rest = bytes
        .strip_prefix(MAGIC)
        .ok_or_else(|| Error::Malformed("not a VeilVoice IPS log".into()))?;
    let cipher = key.cipher();
    let mut out = Vec::new();
    let mut index = 0u64;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(Error::Malformed("a record is cut short".into()));
        }
        let (len, tail) = rest.split_at(4);
        let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
        if !(NONCE_LEN..=LONGEST_RECORD).contains(&len) || tail.len() < len {
            return Err(Error::Malformed("a record is cut short or too long".into()));
        }
        let (record, tail) = tail.split_at(len);
        let (nonce, sealed) = record.split_at(NONCE_LEN);
        let aad = index.to_be_bytes();
        let mut plain = cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Sealed)?;
        let entry = Entry::parse(&plain);
        plain.zeroize();
        out.push(entry?);
        index += 1;
        rest = tail;
    }
    Ok(out)
}

/// Add `entry` to the end of the log at `path`, starting the log if there is
/// none.
///
/// The new log is written beside the old one and renamed over it, so a crash
/// part of the way through leaves the old log whole rather than a log with a
/// record cut short, which nothing could read or add to again.
pub fn append(path: &Path, key: &Key, entry: &Entry) -> Result<(), Error> {
    // The position is the count of what is there, so the existing log is read
    // first. That also refuses to add to a log that has been tampered with.
    let mut out = raw(path)?.unwrap_or_else(|| MAGIC.to_vec());
    let index = entries(&out, key)?.len() as u64;
    out.extend_from_slice(&seal(key, index, entry)?);
    crate::private::replace(path, &out)?;
    Ok(())
}

/// Keep only the entries newer than `keep_days` days before `now`, rewriting
/// the log in place. Returns how many were dropped.
pub fn prune(path: &Path, key: &Key, keep_days: u64, now: u64) -> Result<usize, Error> {
    let entries = read(path, key)?;
    let cutoff = now.saturating_sub(keep_days.saturating_mul(86_400));
    let kept: Vec<&Entry> = entries.iter().filter(|e| e.time >= cutoff).collect();
    let dropped = entries.len() - kept.len();
    if dropped == 0 {
        return Ok(0);
    }
    rewrite(path, key, &kept)?;
    Ok(dropped)
}

/// Empty the history, leaving one entry that says when and how much.
///
/// The only way an entry is removed other than by age. Asking for it is the
/// front end's business, and both front ends ask for the app lock and then the
/// tamper password before they call this; what this function adds is that the
/// log opens with `key` first, so a damaged or swapped log is reported rather
/// than quietly replaced, and that the clearing is itself written down.
pub fn clear(path: &Path, key: &Key, now: u64) -> Result<usize, Error> {
    let removed = read(path, key)?.len();
    let note = Entry {
        time: now,
        kind: Kind::Decision,
        text: format!(
            "The history was cleared, removing {removed} entr{}.",
            if removed == 1 { "y" } else { "ies" }
        ),
    };
    rewrite(path, key, &[&note])?;
    Ok(removed)
}

/// Write `entries` as the whole log, through a new file and a rename, so a
/// crash leaves either the old log or the new one.
fn rewrite(path: &Path, key: &Key, entries: &[&Entry]) -> Result<(), Error> {
    let mut out = MAGIC.to_vec();
    for (index, entry) in entries.iter().enumerate() {
        out.extend_from_slice(&seal(key, index as u64, entry)?);
    }
    crate::private::replace(path, &out)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(time: u64, text: &str) -> Entry {
        Entry {
            time,
            kind: Kind::Alert,
            text: text.into(),
        }
    }

    #[test]
    fn entries_come_back_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        append(&path, &key, &entry(1, "first")).unwrap();
        append(&path, &key, &entry(2, "second\twith a tab")).unwrap();
        let back = read(&path, &key).unwrap();
        assert_eq!(
            back,
            vec![entry(1, "first"), entry(2, "second\twith a tab")]
        );
    }

    #[test]
    fn nothing_is_written_in_the_clear() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        append(&path, &key, &entry(1, "settings.conf was changed")).unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(8).any(|w| w == b"settings"));
        assert!(!raw.windows(5).any(|w| w == b"alert"));
    }

    #[test]
    fn another_key_cannot_read_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        append(&path, &Key::generate().unwrap(), &entry(1, "x")).unwrap();
        assert!(matches!(
            read(&path, &Key::generate().unwrap()),
            Err(Error::Sealed)
        ));
    }

    /// Records sealed at one position do not open at another, so dropping one
    /// from the middle is caught.
    #[test]
    fn a_record_dropped_from_the_middle_is_caught() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        for t in 0..3 {
            append(&path, &key, &entry(t, "e")).unwrap();
        }
        let raw = std::fs::read(&path).unwrap();
        let body = &raw[MAGIC.len()..];
        let first = 4 + u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        let mut cut = MAGIC.to_vec();
        cut.extend_from_slice(&body[first..]);
        std::fs::write(&path, cut).unwrap();
        assert!(matches!(read(&path, &key), Err(Error::Sealed)));
        assert!(append(&path, &key, &entry(9, "more")).is_err());
    }

    #[test]
    fn pruning_keeps_only_recent_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        let day = 86_400;
        append(&path, &key, &entry(0, "old")).unwrap();
        append(&path, &key, &entry(40 * day, "recent")).unwrap();
        assert_eq!(prune(&path, &key, 30, 41 * day).unwrap(), 1);
        assert_eq!(read(&path, &key).unwrap(), vec![entry(40 * day, "recent")]);
        append(&path, &key, &entry(42 * day, "after")).unwrap();
        assert_eq!(read(&path, &key).unwrap().len(), 2);
    }

    /// Clearing leaves one entry saying so, and refuses a log the key does
    /// not open.
    #[test]
    fn clearing_is_written_down() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        append(&path, &key, &entry(1, "first")).unwrap();
        append(&path, &key, &entry(2, "second")).unwrap();
        assert!(clear(&path, &Key::generate().unwrap(), 9).is_err());
        assert_eq!(clear(&path, &key, 9).unwrap(), 2);
        let back = read(&path, &key).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].kind, Kind::Decision);
        assert!(back[0].text.contains("removing 2 entries"));
    }

    /// Every kind survives the trip through the file.
    #[test]
    fn every_kind_reads_back() {
        for kind in [
            Kind::Alert,
            Kind::Repair,
            Kind::Unlock,
            Kind::Service,
            Kind::Decision,
            Kind::Detection,
            Kind::Quarantine,
            Kind::Kill,
        ] {
            assert_eq!(Kind::parse(kind.word()), Some(kind));
        }
    }

    /// A crash while adding leaves the log readable: the half-written copy
    /// is beside the log, never in its place, and the next entry goes in.
    #[test]
    fn an_interrupted_append_leaves_the_log_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        append(&path, &key, &entry(1, "first")).unwrap();
        // What a crash part of the way through the next append leaves.
        std::fs::write(dir.path().join(".log.0123456789abcdef.part"), b"VVIPS").unwrap();
        assert_eq!(read(&path, &key).unwrap().len(), 1);
        append(&path, &key, &entry(2, "second")).unwrap();
        let texts: Vec<String> = read(&path, &key)
            .unwrap()
            .into_iter()
            .map(|e| e.text)
            .collect();
        assert_eq!(texts, ["first", "second"]);
    }

    /// A link left where the log used to write its working copy neither
    /// stops an append nor sends it elsewhere: the working copy has a fresh
    /// name each time, and only a file that was not there before is opened.
    #[cfg(unix)]
    #[test]
    fn a_planted_link_does_not_redirect_an_append() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        let outside = dir.path().join("outside");
        std::fs::write(&outside, b"untouched").unwrap();
        std::os::unix::fs::symlink(&outside, path.with_extension("append")).unwrap();
        append(&path, &key, &entry(1, "first")).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"untouched");
        assert_eq!(read(&path, &key).unwrap(), vec![entry(1, "first")]);
    }

    /// Adding to the log never writes the live file in place: a second name
    /// for the log taken before an append still reads as the old log.
    #[test]
    fn an_append_never_writes_the_live_log_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        let key = Key::generate().unwrap();
        append(&path, &key, &entry(1, "first")).unwrap();
        let snapshot = dir.path().join("snapshot");
        std::fs::hard_link(&path, &snapshot).unwrap();
        append(&path, &key, &entry(2, "second")).unwrap();
        assert_eq!(read(&snapshot, &key).unwrap(), vec![entry(1, "first")]);
        assert_eq!(read(&path, &key).unwrap().len(), 2);
    }
}
