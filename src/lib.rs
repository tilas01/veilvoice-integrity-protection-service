// SPDX-License-Identifier: GPL-3.0-or-later
//! What VeilVoice IPS decides, shared by its service, window and command line.
//!
//! Nothing in this library talks to a service manager, draws a window or reads
//! the command line. It measures folders ([`tree`]), keeps the encrypted log
//! ([`log`]), says which program and which of its parents touched something
//! ([`lineage`]), and makes the codes a person types to confirm something that
//! cannot be undone ([`code`]). Keeping those here means the three front ends
//! cannot disagree about any of them.
//!
//! # In plain words
//!
//! This is the part of VeilVoice IPS that checks your files and remembers what
//! happened. The rest is how it shows you.

// Repeated in every file, deliberately. The package already forbids unsafe
// code; this line is a redundant second guard, so a file copied into another
// crate keeps the rule with it.
#![forbid(unsafe_code)]

pub mod capture;
pub mod code;
pub mod lineage;
pub mod log;
mod private;
pub mod quarantine;
pub mod screen;
pub mod settings;
pub mod status;
pub mod tree;

/// Everything that can go wrong here, in words a log can carry.
#[derive(Debug)]
pub enum Error {
    /// Reading or writing a file failed.
    Io(std::io::Error),
    /// The operating system's random source failed, so nothing secret can be
    /// made. Never worked around.
    Random,
    /// A log entry or a quarantined file would not open with the key: changed, damaged or sealed by
    /// something else.
    Sealed,
    /// A file was not in the form this library writes.
    Malformed(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Random => f.write_str("the operating system's random source failed"),
            Error::Sealed => f.write_str(
                "sealed data would not open: it was changed, damaged or sealed by something else",
            ),
            Error::Malformed(why) => write!(f, "not in the expected form: {why}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
