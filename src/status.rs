// SPDX-License-Identifier: GPL-3.0-or-later
//! What `veilvoice-ips status --plain` prints, for VeilVoice to show.
//!
//! # Why a plain text form
//!
//! VeilVoice shows the IPS settings in its own Settings, read only, with a
//! button that opens the IPS window. VeilVoice cannot depend on this package,
//! because this package will depend on VeilVoice's own crates (see
//! `docs/DESIGN.md`), so the two agree on a small
//! text form instead, and each side has a test that holds it to it:
//!
//! ```text
//! VVIPSSTATUS1
//! installed<TAB>yes
//! running<TAB>no
//! version<TAB>0.1.0
//! setting<TAB>History kept for<TAB>90 days
//! ```
//!
//! Lines VeilVoice does not know are ignored, so a newer IPS can say more
//! without an older VeilVoice refusing what it says. Settings are label and
//! value, already in words, so VeilVoice shows them as they are and never
//! changes one: changing IPS settings happens in IPS, behind its own lock.
//!
//! # In plain words
//!
//! This is how VeilVoice finds out whether VeilVoice IPS is installed and
//! running, and what it is set to.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

/// The first line, naming the form.
pub const MAGIC: &str = "VVIPSSTATUS1";

/// What IPS says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// Whether the service is installed on this machine.
    pub installed: bool,
    /// Whether it is running now.
    pub running: bool,
    /// This program's version.
    pub version: String,
    /// Each setting as a label and a value, in words.
    pub settings: Vec<(String, String)>,
}

/// Replace anything that would break the line form.
fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn yes(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

impl Status {
    /// The plain text form.
    pub fn to_plain(&self) -> String {
        let mut out = format!(
            "{MAGIC}\ninstalled\t{}\nrunning\t{}\nversion\t{}\n",
            yes(self.installed),
            yes(self.running),
            clean(&self.version)
        );
        for (label, value) in &self.settings {
            out.push_str(&format!("setting\t{}\t{}\n", clean(label), clean(value)));
        }
        out
    }

    /// Read the plain text form back. `None` when it is not this form.
    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()?.trim_end() != MAGIC {
            return None;
        }
        let mut status = Status {
            installed: false,
            running: false,
            version: String::new(),
            settings: Vec::new(),
        };
        for line in lines {
            let mut parts = line.split('\t');
            match (parts.next(), parts.next(), parts.next()) {
                (Some("installed"), Some(value), None) => status.installed = value == "yes",
                (Some("running"), Some(value), None) => status.running = value == "yes",
                (Some("version"), Some(value), None) => status.version = value.to_string(),
                (Some("setting"), Some(label), Some(value)) => {
                    status.settings.push((label.to_string(), value.to_string()))
                }
                _ => {}
            }
        }
        Some(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The form VeilVoice's own test holds it to, byte for byte.
    pub const SAMPLE: &str = "VVIPSSTATUS1\ninstalled\tyes\nrunning\tno\nversion\t0.1.0\nsetting\tHistory kept for\t90 days\n";

    #[test]
    fn the_form_is_the_one_veilvoice_reads() {
        let status = Status {
            installed: true,
            running: false,
            version: "0.1.0".into(),
            settings: vec![("History kept for".into(), "90 days".into())],
        };
        assert_eq!(status.to_plain(), SAMPLE);
        assert_eq!(Status::parse(SAMPLE), Some(status));
    }

    /// A tab or a line break in a value cannot invent a line.
    #[test]
    fn a_value_cannot_invent_a_line() {
        let status = Status {
            installed: false,
            running: false,
            version: "1\nrunning\tyes".into(),
            settings: vec![("a\tb".into(), "c\nd".into())],
        };
        let back = Status::parse(&status.to_plain()).unwrap();
        assert!(!back.running);
        assert_eq!(back.settings, vec![("a b".into(), "c d".into())]);
    }

    /// Something else entirely is not a status, and unknown lines are skipped.
    #[test]
    fn other_text_is_refused_and_new_lines_skipped() {
        assert_eq!(Status::parse("hello"), None);
        let later = format!("{SAMPLE}newthing\tvalue\n");
        assert_eq!(Status::parse(&later).unwrap().settings.len(), 1);
    }
}
