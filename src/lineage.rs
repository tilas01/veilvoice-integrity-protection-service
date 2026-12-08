// SPDX-License-Identifier: GPL-3.0-or-later
//! Which program did it, and what started that program.
//!
//! When the operating system names the process behind a change, VeilVoice IPS
//! walks its parents up to the first process the system itself started, so
//! an alert can say "python3, started by bash, started by sshd" rather than
//! only the last link.
//!
//! The walk stops at a loop, at a parent that has already exited, or after
//! [`DEEPEST`] steps. A parent that has exited is said to have exited; it is
//! never guessed.
//!
//! On Linux the chain is read from `/proc` with the standard library alone,
//! so this file needs no `unsafe` and no extra dependency. Windows and macOS
//! report nothing yet: their service ports bring their own way of asking, and
//! until then [`describe`] says the system does not say, rather than
//! claiming the process had exited.
//!
//! A process id can be reused once its process exits. The chain is read in
//! one pass, straight after the change is seen, which keeps that window
//! short; it cannot close it entirely, and the alert says the chain is what
//! the system reported at the time.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use std::path::PathBuf;

/// The most parents followed before stopping.
pub const DEEPEST: usize = 32;

/// Whether this system can name a process's parents yet.
pub const SUPPORTED: bool = cfg!(target_os = "linux");

/// One process in the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Its process id.
    pub pid: u32,
    /// Its name as the system reports it.
    pub name: String,
    /// The file it was started from, where the system will say.
    pub exe: Option<PathBuf>,
}

/// The chain from `pid` up, the process itself first. Empty when `pid` is
/// not running, or on a system that cannot say yet (see [`SUPPORTED`]).
pub fn of(pid: u32) -> Vec<Link> {
    let mut chain: Vec<Link> = Vec::new();
    let mut next = Some(pid);
    while let Some(pid) = next {
        if chain.len() >= DEEPEST || chain.iter().any(|l| l.pid == pid) {
            break;
        }
        let Some((link, parent)) = read(pid) else {
            break;
        };
        chain.push(link);
        next = parent;
    }
    chain
}

/// One process and its parent's id, or `None` when it is not running.
#[cfg(target_os = "linux")]
fn read(pid: u32) -> Option<(Link, Option<u32>)> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    let stat = std::fs::read_to_string(base.join("stat")).ok()?;
    let (name, parent) = parse_stat(&stat)?;
    let exe = std::fs::read_link(base.join("exe")).ok();
    Some((Link { pid, name, exe }, parent))
}

#[cfg(not(target_os = "linux"))]
fn read(_pid: u32) -> Option<(Link, Option<u32>)> {
    None
}

/// The name and parent id from a `/proc/<pid>/stat` line.
///
/// The name sits in brackets and may itself hold spaces and brackets, so it
/// runs to the last `)`. The parent id is the second field after it; 0 means
/// the process has no parent the chain can follow.
// Only Linux reads `/proc`; the tests still run this parser everywhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_stat(stat: &str) -> Option<(String, Option<u32>)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let mut rest = stat.get(close + 1..)?.split_whitespace();
    let _state = rest.next()?;
    let parent: u32 = rest.next()?.parse().ok()?;
    Some((name, (parent != 0).then_some(parent)))
}

/// The chain in one line, the process first: `python3 (4121) < bash (4100)`.
pub fn describe(chain: &[Link]) -> String {
    if chain.is_empty() {
        return if SUPPORTED {
            "not known: the process had already exited".into()
        } else {
            "not known: this system does not say yet".into()
        };
    }
    chain
        .iter()
        .map(|l| format!("{} ({})", l.name, l.pid))
        .collect::<Vec<_>>()
        .join(" < ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn this_process_is_first_in_its_own_chain() {
        let chain = of(std::process::id());
        assert!(!chain.is_empty());
        assert_eq!(chain[0].pid, std::process::id());
        assert!(chain.len() <= DEEPEST);
        // The test runner was started by something, so the chain goes up.
        assert!(chain.len() >= 2);
    }

    #[test]
    fn a_process_that_is_not_running_says_so() {
        assert!(of(u32::MAX - 1).is_empty());
        assert!(describe(&[]).starts_with("not known"));
    }

    #[test]
    fn an_unsupported_system_never_claims_the_process_exited() {
        let said = describe(&[]);
        assert_eq!(said.contains("exited"), SUPPORTED);
    }

    #[test]
    fn a_name_with_spaces_and_brackets_is_read_whole() {
        let stat = "4121 (my (odd) prog) S 4100 4121 4100 0 -1";
        assert_eq!(
            parse_stat(stat),
            Some(("my (odd) prog".to_string(), Some(4100)))
        );
    }

    #[test]
    fn the_first_process_has_no_parent_to_follow() {
        assert_eq!(
            parse_stat("1 (systemd) S 0 1 1 0 -1"),
            Some(("systemd".to_string(), None))
        );
    }

    #[test]
    fn a_damaged_stat_line_is_refused() {
        assert_eq!(parse_stat(""), None);
        assert_eq!(parse_stat("12 (name"), None);
        assert_eq!(parse_stat("12 (name) S notanumber"), None);
    }

    #[test]
    fn the_description_reads_from_the_process_up() {
        let chain = [
            Link {
                pid: 2,
                name: "python3".into(),
                exe: None,
            },
            Link {
                pid: 1,
                name: "bash".into(),
                exe: None,
            },
        ];
        assert_eq!(describe(&chain), "python3 (2) < bash (1)");
    }
}
