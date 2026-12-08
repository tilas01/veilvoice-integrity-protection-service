// SPDX-License-Identifier: GPL-3.0-or-later
//! Programs that look like they are recording the keyboard, the pointer or
//! the screen.
//!
//! # What this can and cannot say
//!
//! Recording input or the screen is something ordinary programs do: the
//! display server reads every key because that is its job, screen readers and
//! remappers read the keyboard, and meeting software captures the screen. No
//! test tells a keylogger from those with certainty, so every [`Finding`]
//! carries a certainty from 0 to 100 and the evidence behind it, and the
//! person decides. Automatic action is the service's business, off by
//! default, and only ever above a threshold somebody chose.
//!
//! # The evidence
//!
//! * **Holding an input device** (Linux): a process with
//!   `/dev/input/event*` open, read from `/proc/<pid>/fd`, with the device's
//!   own description from `/sys/class/input` saying whether it is a keyboard
//!   or a pointer. Only the display server and a few system services have any
//!   reason to.
//! * **The canary** ([`Canary`]): VeilVoice IPS types a random string into its
//!   own hidden test window and watches what every process writes to disk.
//!   Finding that string, or its letters spaced out the way loggers write
//!   them, in a file is as close to proof as this gets.
//! * **Timing** ([`timing_certainty`]): an encrypting logger hides the
//!   string, but it still writes when keys are pressed. Writes that follow the
//!   canary's bursts of typing and not the quiet between them are counted
//!   against how often the process writes anyway.
//!
//! Screen capture and the Windows and macOS sources are separate collectors
//! that produce the same [`Finding`]s.
//!
//! # In plain words
//!
//! VeilVoice IPS looks for programs that might be recording what you type,
//! where you move the mouse or what is on your screen, says how sure it is,
//! and shows you why.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::Error;
use std::path::PathBuf;

/// What a program may be recording.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sense {
    /// Keys.
    Keyboard,
    /// Pointer movement and clicks.
    Pointer,
    /// The screen or one window.
    Screen,
}

impl Sense {
    /// The word used in alerts.
    pub fn word(self) -> &'static str {
        match self {
            Sense::Keyboard => "the keyboard",
            Sense::Pointer => "the pointer",
            Sense::Screen => "the screen",
        }
    }
}

/// One piece of evidence, in a form the alert can describe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Holds this input device open.
    HoldsDevice {
        /// The device node.
        node: PathBuf,
        /// What the device calls itself.
        name: String,
    },
    /// It is the display server or a system input service, which has to read
    /// input to do its job.
    ExpectedReader,
    /// The canary string was found in a file it wrote.
    CanaryWritten {
        /// The file.
        file: PathBuf,
    },
    /// Its writes followed the canary's typing.
    WritesFollowInput {
        /// The timing certainty, 0 to 100.
        certainty: u8,
    },
    /// It is receiving a video stream of the screen or a window.
    ReadsScreen {
        /// What the source calls itself.
        source: String,
        /// Whether the stream was granted through the desktop's screen-sharing
        /// prompt, which means somebody at the machine said yes to it.
        through_portal: bool,
    },
}

impl Evidence {
    /// One line for the alert.
    pub fn describe(&self) -> String {
        match self {
            Evidence::HoldsDevice { node, name } => {
                format!("has the input device {} ({name}) open", node.display())
            }
            Evidence::ExpectedReader => {
                "is the display server or a system input service, which reads input by design"
                    .into()
            }
            Evidence::CanaryWritten { file } => format!(
                "wrote the test keystrokes VeilVoice IPS typed into {}",
                file.display()
            ),
            Evidence::WritesFollowInput { certainty } => format!(
                "wrote to disk in time with the test keystrokes ({certainty}% certain this is not chance)"
            ),
            Evidence::ReadsScreen {
                source,
                through_portal: true,
            } => format!(
                "is receiving the screen ({source}), shared through the desktop's own prompt"
            ),
            Evidence::ReadsScreen {
                source,
                through_portal: false,
            } => format!("is receiving the screen ({source}) without the desktop's prompt"),
        }
    }
}

/// A program that may be recording input or the screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Its process identifier.
    pub pid: u32,
    /// Its name.
    pub name: String,
    /// What it may be recording.
    pub sense: Sense,
    /// Why it is listed.
    pub evidence: Vec<Evidence>,
}

impl Finding {
    /// How certain it is that this program is recording `sense` without being
    /// the system's own reader of it, from 0 to 100.
    pub fn certainty(&self) -> u8 {
        let mut certainty = 0u8;
        let mut expected = false;
        for evidence in &self.evidence {
            let this = match evidence {
                Evidence::CanaryWritten { .. } => 99,
                Evidence::WritesFollowInput { certainty } => (*certainty).min(90),
                Evidence::HoldsDevice { .. } => 60,
                // Shared through the prompt: somebody agreed, so this is a
                // reminder that it is still going rather than an accusation.
                Evidence::ReadsScreen {
                    through_portal: true,
                    ..
                } => 30,
                Evidence::ReadsScreen {
                    through_portal: false,
                    ..
                } => 70,
                Evidence::ExpectedReader => {
                    expected = true;
                    0
                }
            };
            certainty = certainty.max(this);
        }
        // The display server holding the keyboard is not evidence of anything;
        // the display server writing the canary to a file still is.
        if expected && certainty < 99 {
            certainty = certainty.min(5);
        }
        certainty
    }
}

/// The random string typed during the test.
///
/// Lower-case letters only, so it can be typed on any keyboard layout VeilVoice
/// IPS can drive and written down by any logger, and long enough that finding
/// it by chance in a file is out of the question.
#[derive(Clone, Debug)]
pub struct Canary {
    letters: Vec<u8>,
}

/// How many letters the canary has.
pub const CANARY_LEN: usize = 32;

/// The most bytes allowed between two letters for them still to count as the
/// canary written out with separators, such as `[a][b]` or one key per line.
///
/// Eight keeps the chance of a false match in a large file of random text
/// below one in ten million: each letter has to be found within eight bytes of
/// the last, thirty-one times in a row.
pub const MOST_BETWEEN: usize = 8;

impl Canary {
    /// A new canary from the operating system's random source.
    pub fn generate() -> Result<Self, Error> {
        let mut letters = Vec::with_capacity(CANARY_LEN);
        while letters.len() < CANARY_LEN {
            let mut byte = [0u8; 1];
            getrandom::getrandom(&mut byte).map_err(|_| Error::Random)?;
            // 26 * 9 = 234: values at or above it are rejected so every
            // letter is equally likely.
            if byte[0] < 234 {
                letters.push(b'a' + byte[0] % 26);
            }
        }
        Ok(Self { letters })
    }

    /// A canary with known letters, for tests.
    #[cfg(test)]
    fn from_letters(letters: &str) -> Self {
        Self {
            letters: letters.as_bytes().to_vec(),
        }
    }

    /// The letters to type.
    pub fn text(&self) -> &str {
        std::str::from_utf8(&self.letters).unwrap_or_default()
    }

    /// Whether `bytes` holds the canary: as it was typed, in either case, as
    /// UTF-16, or with up to [`MOST_BETWEEN`] bytes between each letter.
    pub fn found_in(&self, bytes: &[u8]) -> bool {
        let lower: Vec<u8> = bytes.iter().map(u8::to_ascii_lowercase).collect();
        self.spaced_in(&lower)
    }

    /// The letters in order, each within [`MOST_BETWEEN`] bytes of the one
    /// before. Covers plain text (no bytes between), UTF-16 (one) and loggers
    /// that wrap or separate each key.
    ///
    /// Every place each letter could be is carried forward rather than only
    /// the first, because a separator can hold the next letter too: in
    /// `[KEY_k]` the `k` of `KEY` comes before the key itself. The work is one
    /// pass over the bytes per letter, whatever the input.
    fn spaced_in(&self, bytes: &[u8]) -> bool {
        let Some((&first, rest)) = self.letters.split_first() else {
            return false;
        };
        let mut reach: Vec<usize> = bytes
            .iter()
            .enumerate()
            .filter(|(_, &b)| b == first)
            .map(|(at, _)| at)
            .collect();
        for &letter in rest {
            let mut next = Vec::new();
            // `reach` is in order, so the latest place at or before each byte
            // is found by walking it alongside.
            let mut behind = 0;
            for (at, &b) in bytes.iter().enumerate() {
                while behind < reach.len() && reach[behind] < at {
                    behind += 1;
                }
                if b != letter || behind == 0 {
                    continue;
                }
                let previous = reach[behind - 1];
                if at - previous <= MOST_BETWEEN + 1 {
                    next.push(at);
                }
            }
            if next.is_empty() {
                return false;
            }
            reach = next;
        }
        true
    }
}

/// A span of time, in seconds from any fixed start.
pub type Span = (f64, f64);

/// How far a process's writes followed the canary's typing rather than
/// chance, from 0 to 100.
///
/// `typing` are the spans the canary was being typed in, each followed by
/// `after` seconds in which a logger's write would land; `quiet` are spans of
/// the same length with no typing; `writes` are the times the process wrote.
/// The answer is the share of typing spans with a write in them, less the
/// share of quiet spans with one, so a process that writes all the time scores
/// nothing and one that writes only after typing scores close to 100.
pub fn timing_certainty(typing: &[Span], quiet: &[Span], after: f64, writes: &[f64]) -> u8 {
    if typing.is_empty() || quiet.is_empty() {
        return 0;
    }
    let hit = |&(start, end): &Span| writes.iter().any(|&w| w >= start && w <= end + after);
    let share =
        |spans: &[Span]| spans.iter().filter(|s| hit(s)).count() as f64 / spans.len() as f64;
    let score = (share(typing) - share(quiet)).max(0.0);
    (score * 100.0).round().clamp(0.0, 100.0) as u8
}

/// Programs whose reading input is their job: display servers, compositors
/// and the system's own input services.
///
/// Matched on the process name. A program can call itself anything, so being
/// on this list lowers the certainty of holding a device and nothing else: the
/// canary still catches one of these writing keys to a file.
pub const EXPECTED_READERS: &[&str] = &[
    "Xorg",
    "X",
    "Xwayland",
    "gnome-shell",
    "mutter",
    "kwin_wayland",
    "kwin_x11",
    "sway",
    "weston",
    "Hyprland",
    "wayfire",
    "labwc",
    "river",
    "niri",
    "cosmic-comp",
    "systemd-logind",
    "acpid",
    "thermald",
    "upowerd",
    "iio-sensor-proxy",
];

/// What a Linux input device can do, read from its event capability masks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceKind {
    /// It has letter keys.
    pub keyboard: bool,
    /// It reports relative or absolute pointer movement.
    pub pointer: bool,
}

/// Whether bit `bit` is set in a capability mask as the kernel prints it:
/// hexadecimal words separated by spaces, most significant first.
fn mask_has(mask: &str, bit: usize) -> bool {
    let words: Vec<&str> = mask.split_whitespace().collect();
    // The kernel prints words of the platform's `long`. Every platform
    // VeilVoice IPS supports on Linux is 64-bit.
    let word_bits = 64;
    let index = bit / word_bits;
    let Some(word) = words
        .len()
        .checked_sub(1 + index)
        .and_then(|i| words.get(i))
    else {
        return false;
    };
    u64::from_str_radix(word, 16).is_ok_and(|value| value & (1u64 << (bit % word_bits)) != 0)
}

impl DeviceKind {
    /// From the `ev`, `key`, `rel` and `abs` masks.
    pub fn from_masks(ev: &str, key: &str, rel: &str, abs: &str) -> Self {
        const EV_KEY: usize = 1;
        const EV_REL: usize = 2;
        const EV_ABS: usize = 3;
        const KEY_A: usize = 30;
        const KEY_Z: usize = 44;
        const REL_X: usize = 0;
        const ABS_X: usize = 0;
        Self {
            keyboard: mask_has(ev, EV_KEY) && mask_has(key, KEY_A) && mask_has(key, KEY_Z),
            pointer: (mask_has(ev, EV_REL) && mask_has(rel, REL_X))
                || (mask_has(ev, EV_ABS) && mask_has(abs, ABS_X)),
        }
    }
}

/// Every process holding a keyboard or pointer device open, on Linux.
///
/// Reads `/proc` and `/sys` only. Run as an ordinary user it sees that user's
/// own processes; the service, running as root, sees every process.
#[cfg(target_os = "linux")]
pub fn input_holders() -> Vec<Finding> {
    use std::collections::BTreeMap;
    use std::path::Path;

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }

    let mut kinds: BTreeMap<PathBuf, (DeviceKind, String)> = BTreeMap::new();
    let mut kind_of = |node: &Path| -> Option<(DeviceKind, String)> {
        if let Some(found) = kinds.get(node) {
            return Some(found.clone());
        }
        let event = node.file_name()?.to_str()?;
        let caps = Path::new("/sys/class/input").join(event).join("device");
        let kind = DeviceKind::from_masks(
            &read(&caps.join("capabilities/ev")),
            &read(&caps.join("capabilities/key")),
            &read(&caps.join("capabilities/rel")),
            &read(&caps.join("capabilities/abs")),
        );
        let name = read(&caps.join("name"));
        kinds.insert(node.to_path_buf(), (kind, name.clone()));
        Some((kind, name))
    };

    let mut found: BTreeMap<(u32, Sense), Finding> = BTreeMap::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    for proc in procs.flatten() {
        let Some(pid) = proc
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(fds) = std::fs::read_dir(proc.path().join("fd")) else {
            continue;
        };
        let name = read(&proc.path().join("comm"));
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else {
                continue;
            };
            if !target.starts_with("/dev/input")
                || !target
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("event"))
            {
                continue;
            }
            let Some((kind, device)) = kind_of(&target) else {
                continue;
            };
            let senses = [
                (kind.keyboard, Sense::Keyboard),
                (kind.pointer, Sense::Pointer),
            ];
            for (yes, sense) in senses {
                if !yes {
                    continue;
                }
                let finding = found.entry((pid, sense)).or_insert_with(|| Finding {
                    pid,
                    name: name.clone(),
                    sense,
                    evidence: if EXPECTED_READERS.contains(&name.as_str()) {
                        vec![Evidence::ExpectedReader]
                    } else {
                        Vec::new()
                    },
                });
                let evidence = Evidence::HoldsDevice {
                    node: target.clone(),
                    name: device.clone(),
                };
                if !finding.evidence.contains(&evidence) {
                    finding.evidence.push(evidence);
                }
            }
        }
    }
    found.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The canary is found typed plainly, in capitals, as UTF-16 and with one
    /// key per bracket, and not in text that merely shares its letters.
    #[test]
    fn the_canary_is_found_however_it_is_written() {
        let canary = Canary::from_letters("qzjxkvwpmbfhgytrcdlsnaeiouqzjxkv");
        let text = canary.text().to_string();
        assert!(canary.found_in(text.as_bytes()));
        assert!(canary.found_in(text.to_uppercase().as_bytes()));
        let wide: Vec<u8> = text.bytes().flat_map(|b| [b, 0]).collect();
        assert!(canary.found_in(&wide));
        let bracketed: String = text.chars().map(|c| format!("[KEY_{c}]")).collect();
        assert!(canary.found_in(bracketed.as_bytes()));
        let per_line: String = text.chars().map(|c| format!("{c}\n")).collect();
        assert!(canary.found_in(per_line.as_bytes()));
        let sorted = {
            let mut letters = text.into_bytes();
            letters.sort_unstable();
            letters
        };
        assert!(!canary.found_in(&sorted));
        assert!(!canary.found_in(b""));
    }

    /// Letters spread further apart than the limit are not the canary.
    #[test]
    fn letters_too_far_apart_are_not_the_canary() {
        let canary = Canary::from_letters("abc");
        assert!(canary.found_in(b"a........b........c"));
        assert!(!canary.found_in(b"a.........b.........c"));
    }

    /// A generated canary has the full length and only lower-case letters,
    /// and two are not the same.
    #[test]
    fn a_generated_canary_is_letters() {
        let one = Canary::generate().unwrap();
        let two = Canary::generate().unwrap();
        assert_eq!(one.text().len(), CANARY_LEN);
        assert!(one.text().bytes().all(|b| b.is_ascii_lowercase()));
        assert_ne!(one.text(), two.text());
    }

    /// Writes after every burst and never in the quiet score high; writes all
    /// the time score nothing; no writes score nothing.
    #[test]
    fn timing_tells_a_logger_from_a_busy_program() {
        let typing: Vec<Span> = (0..10)
            .map(|i| (i as f64 * 10.0, i as f64 * 10.0 + 1.0))
            .collect();
        let quiet: Vec<Span> = (0..10)
            .map(|i| (i as f64 * 10.0 + 5.0, i as f64 * 10.0 + 6.0))
            .collect();
        let logger: Vec<f64> = typing.iter().map(|(_, end)| end + 0.5).collect();
        assert_eq!(timing_certainty(&typing, &quiet, 1.0, &logger), 100);
        let busy: Vec<f64> = (0..1000).map(|i| i as f64 * 0.1).collect();
        assert_eq!(timing_certainty(&typing, &quiet, 1.0, &busy), 0);
        assert_eq!(timing_certainty(&typing, &quiet, 1.0, &[]), 0);
        assert_eq!(timing_certainty(&[], &quiet, 1.0, &logger), 0);
    }

    /// The display server holding the keyboard is barely a finding; the same
    /// process writing the canary is a certain one; an unknown program holding
    /// the keyboard is a likely one.
    #[test]
    fn certainty_weighs_the_evidence() {
        let device = Evidence::HoldsDevice {
            node: "/dev/input/event3".into(),
            name: "keyboard".into(),
        };
        let mut finding = Finding {
            pid: 1,
            name: "Xorg".into(),
            sense: Sense::Keyboard,
            evidence: vec![Evidence::ExpectedReader, device.clone()],
        };
        assert!(finding.certainty() <= 5);
        finding.evidence.push(Evidence::CanaryWritten {
            file: "/tmp/keys".into(),
        });
        assert_eq!(finding.certainty(), 99);
        let unknown = Finding {
            pid: 2,
            name: "helper".into(),
            sense: Sense::Keyboard,
            evidence: vec![device],
        };
        assert_eq!(unknown.certainty(), 60);
    }

    /// Capability masks as the kernel prints them: a keyboard, a mouse and a
    /// touchpad.
    #[test]
    fn devices_are_told_apart_by_their_masks() {
        let keyboard = DeviceKind::from_masks(
            "120013",
            "1000000000007 ff9f207ac14057ff febeffdfffefffff fffffffffffffffe",
            "0",
            "0",
        );
        assert_eq!(
            keyboard,
            DeviceKind {
                keyboard: true,
                pointer: false
            }
        );
        let mouse = DeviceKind::from_masks("17", "70000 0 0 0 0", "903", "0");
        assert_eq!(
            mouse,
            DeviceKind {
                keyboard: false,
                pointer: true
            }
        );
        let touchpad = DeviceKind::from_masks("b", "e520 10000 0 0 0 0", "0", "660800011000003");
        assert!(touchpad.pointer && !touchpad.keyboard);
        assert!(!mask_has("", 0));
    }

    /// Run where the test has a `/proc`, which every Linux runner has: the
    /// scan finishes and every finding names a sense it found a device for.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_linux_scan_runs() {
        for finding in input_holders() {
            assert!(finding
                .evidence
                .iter()
                .any(|e| matches!(e, Evidence::HoldsDevice { .. })));
        }
    }
}
