// SPDX-License-Identifier: GPL-3.0-or-later
//! The settings VeilVoice IPS keeps, shared by its window and its command line.
//!
//! Roadmap item 13 asks for every setting the window shows to be reachable from
//! the command line too. Holding them in one typed value here, with one list of
//! keys, one set of bounds and one text form, means the two front ends cannot
//! drift apart: a setting the window gains is a setting `status` prints and
//! the parser accepts, or a test fails.
//!
//! This module does not read or write files. Where the settings are stored is
//! the service's business, and what the service stores is sealed; the text form
//! here is what goes inside the seal, never what sits on disk.
//!
//! # In plain words
//!
//! This is the list of things you can change in VeilVoice IPS, what each one
//! starts as, and the limits on each.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::Error;

/// The first line of the text form, naming it.
pub const MAGIC: &str = "VVIPSSETTINGS1";

/// The fewest and most days of history that may be kept.
pub const HISTORY_DAYS: (u16, u16) = (1, 3650);

/// The smallest and largest font size the window may use, in points.
pub const FONT_SIZE: (u8, u8) = (10, 32);

/// When protection is on (roadmap item 30).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// Always on.
    Always,
    /// Switched on and off by hand.
    ByHand,
    /// Only while VeilVoice is running.
    WhileVeilVoiceRuns,
}

impl Protection {
    const ALL: [Protection; 3] = [
        Protection::Always,
        Protection::ByHand,
        Protection::WhileVeilVoiceRuns,
    ];

    fn key(self) -> &'static str {
        match self {
            Protection::Always => "always",
            Protection::ByHand => "by-hand",
            Protection::WhileVeilVoiceRuns => "while-veilvoice-runs",
        }
    }

    fn words(self) -> &'static str {
        match self {
            Protection::Always => "always on",
            Protection::ByHand => "switched on and off by hand",
            Protection::WhileVeilVoiceRuns => "only while VeilVoice runs",
        }
    }
}

/// Every setting, with the value it starts with in [`Settings::default`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// How many days of history the encrypted log keeps.
    pub history_days: u16,
    /// Watch for programs recording the keyboard and pointer.
    pub watch_input: bool,
    /// Stop and quarantine a program automatically. Off by default, and never
    /// applied to system programs.
    pub auto_quarantine: bool,
    /// Check for new releases of VeilVoice and IPS. Nothing is installed
    /// without confirmation.
    pub check_updates: bool,
    /// Show the tray icon.
    pub show_in_tray: bool,
    /// When protection is on.
    pub protection: Protection,
    /// The colour scheme's id, as the palette files name it.
    pub theme: String,
    /// The window's font size, in points.
    pub font_size: u8,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            history_days: 90,
            watch_input: true,
            auto_quarantine: false,
            check_updates: true,
            show_in_tray: true,
            protection: Protection::Always,
            theme: "dusk".to_string(),
            font_size: 14,
        }
    }
}

fn on_off(value: bool) -> &'static str {
    if value {
        "on"
    } else {
        "off"
    }
}

fn parse_on_off(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(format!("{key} is {value:?}, and needs to be on or off")),
    }
}

/// Read a number the one way the settings write it: digits only, with no
/// sign and no leading zero, so every value has exactly one spelling. A
/// number too large for `T` is refused with the bounds `low` to `high`.
fn parse_number<T>(key: &str, value: &str, (low, high): (T, T)) -> Result<T, String>
where
    T: std::str::FromStr + PartialOrd + std::fmt::Display,
{
    let digits = !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit());
    let one_spelling = value == "0" || !value.starts_with('0');
    if !digits || !one_spelling {
        return Err(format!(
            "{key} is {value:?}, and needs a whole number in digits"
        ));
    }
    match value.parse::<T>() {
        Ok(n) if low <= n && n <= high => Ok(n),
        // Digits only, so the value is safe to show as it is.
        _ => Err(format!(
            "{key} is {value}, and needs to be from {low} to {high}"
        )),
    }
}

/// Whether a theme id is one that a palette file could carry.
///
/// The same rule the palette loader keeps: lower-case letters, digits and
/// hyphens, starting with a letter, at most 40 characters.
fn valid_theme(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 40
        && id.starts_with(|c: char| c.is_ascii_lowercase())
        && id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

impl Settings {
    /// Every key in the text form, in the order it is written.
    pub const KEYS: [&'static str; 8] = [
        "history-days",
        "watch-input",
        "auto-quarantine",
        "check-updates",
        "show-in-tray",
        "protection",
        "theme",
        "font-size",
    ];

    /// Each setting as a label and a value in words, as `status` prints them
    /// and VeilVoice shows them.
    pub fn labels(&self) -> Vec<(String, String)> {
        [
            ("History kept for", format!("{} days", self.history_days)),
            (
                "Watch for keyboard and pointer recording",
                on_off(self.watch_input).to_string(),
            ),
            (
                "Stop and quarantine automatically",
                on_off(self.auto_quarantine).to_string(),
            ),
            ("Check for updates", on_off(self.check_updates).to_string()),
            ("Show in the tray", on_off(self.show_in_tray).to_string()),
            ("Protection", self.protection.words().to_string()),
            ("Colour scheme", self.theme.clone()),
            ("Font size", format!("{} pt", self.font_size)),
        ]
        .into_iter()
        .map(|(label, value)| (label.to_string(), value))
        .collect()
    }

    /// The text form: the magic line, then one `key = value` line per setting.
    pub fn to_text(&self) -> String {
        let values = [
            self.history_days.to_string(),
            on_off(self.watch_input).to_string(),
            on_off(self.auto_quarantine).to_string(),
            on_off(self.check_updates).to_string(),
            on_off(self.show_in_tray).to_string(),
            self.protection.key().to_string(),
            self.theme.clone(),
            self.font_size.to_string(),
        ];
        let mut out = format!("{MAGIC}\n");
        for (key, value) in Self::KEYS.iter().zip(values) {
            out.push_str(&format!("{key} = {value}\n"));
        }
        out
    }

    /// Read the text form.
    ///
    /// A key that is missing keeps its default, so an older file still opens
    /// after a setting is added. A key that is unknown, repeated or out of
    /// bounds is refused, and every problem is named at once rather than the
    /// first alone, because a settings file that is silently half applied is
    /// worse than one that is refused.
    pub fn from_text(text: &str) -> Result<Settings, Error> {
        let mut lines = text.lines();
        if lines.next().map(str::trim) != Some(MAGIC) {
            return Err(Error::Malformed(format!(
                "the settings do not start with {MAGIC}"
            )));
        }
        let mut settings = Settings::default();
        let mut seen: Vec<&str> = Vec::new();
        let mut problems = Vec::new();
        for line in lines {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                problems.push(format!("{line:?} has no ="));
                continue;
            };
            let (key, value) = (key.trim(), value.trim());
            let Some(&known) = Self::KEYS.iter().find(|k| **k == key) else {
                problems.push(format!("{key:?} is not a setting"));
                continue;
            };
            if seen.contains(&known) {
                problems.push(format!("{key} is set twice"));
                continue;
            }
            seen.push(known);
            if let Err(problem) = settings.set(known, value) {
                problems.push(problem);
            }
        }
        if problems.is_empty() {
            Ok(settings)
        } else {
            Err(Error::Malformed(problems.join("; ")))
        }
    }

    /// Change one setting by its key, as the command line and the window both
    /// do, keeping every bound.
    pub fn set(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "history-days" => {
                self.history_days = parse_number(key, value, HISTORY_DAYS)?;
            }
            "watch-input" => self.watch_input = parse_on_off(key, value)?,
            "auto-quarantine" => self.auto_quarantine = parse_on_off(key, value)?,
            "check-updates" => self.check_updates = parse_on_off(key, value)?,
            "show-in-tray" => self.show_in_tray = parse_on_off(key, value)?,
            "protection" => {
                self.protection = Protection::ALL
                    .into_iter()
                    .find(|p| p.key() == value)
                    .ok_or_else(|| {
                        format!(
                            "protection is {value:?}, and needs to be always, by-hand or while-veilvoice-runs"
                        )
                    })?;
            }
            "theme" => {
                if !valid_theme(value) {
                    return Err(format!(
                        "theme is {value:?}, and needs lower-case letters, digits and hyphens"
                    ));
                }
                self.theme = value.to_string();
            }
            "font-size" => {
                self.font_size = parse_number(key, value, FONT_SIZE)?;
            }
            _ => return Err(format!("{key:?} is not a setting")),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_defaults_survive_the_text_form() {
        let settings = Settings::default();
        assert_eq!(Settings::from_text(&settings.to_text()).unwrap(), settings);
    }

    #[test]
    fn a_changed_value_survives_the_text_form() {
        let mut settings = Settings::default();
        settings.set("history-days", "30").unwrap();
        settings.set("protection", "by-hand").unwrap();
        settings.set("theme", "ink").unwrap();
        settings.set("font-size", "18").unwrap();
        assert_eq!(Settings::from_text(&settings.to_text()).unwrap(), settings);
    }

    #[test]
    fn every_key_is_written_and_every_written_key_can_be_set() {
        let text = Settings::default().to_text();
        for key in Settings::KEYS {
            assert!(
                text.contains(&format!("\n{key} = ")),
                "{key} was not written"
            );
        }
        let defaults = Settings::default().to_text();
        for line in defaults.lines().skip(1) {
            let (key, value) = line.split_once(" = ").unwrap();
            Settings::default().set(key, value).unwrap();
        }
    }

    #[test]
    fn there_is_a_label_for_every_key() {
        assert_eq!(Settings::default().labels().len(), Settings::KEYS.len());
    }

    #[test]
    fn the_first_five_labels_are_the_ones_status_has_always_printed() {
        // VeilVoice reads these labels from `status --plain`; changing one is a
        // change to what VeilVoice shows, so it has to be deliberate.
        let labels = Settings::default().labels();
        let expected = [
            ("History kept for", "90 days"),
            ("Watch for keyboard and pointer recording", "on"),
            ("Stop and quarantine automatically", "off"),
            ("Check for updates", "on"),
            ("Show in the tray", "on"),
        ];
        for (i, (label, value)) in expected.iter().enumerate() {
            assert_eq!(labels[i], (label.to_string(), value.to_string()));
        }
    }

    #[test]
    fn automatic_quarantine_starts_off() {
        assert!(!Settings::default().auto_quarantine);
    }

    #[test]
    fn a_missing_key_keeps_its_default() {
        let settings = Settings::from_text(&format!("{MAGIC}\nfont-size = 20\n")).unwrap();
        assert_eq!(settings.font_size, 20);
        assert_eq!(settings.history_days, 90);
    }

    #[test]
    fn out_of_bounds_values_are_refused() {
        let mut settings = Settings::default();
        for (key, value) in [
            ("history-days", "0"),
            ("history-days", "3651"),
            ("history-days", "ninety"),
            ("font-size", "9"),
            ("font-size", "33"),
            ("watch-input", "yes"),
            ("protection", "sometimes"),
            ("theme", "Tokyo Night"),
            ("theme", "../x"),
            ("theme", ""),
        ] {
            assert!(
                settings.set(key, value).is_err(),
                "{key} = {value} was accepted"
            );
        }
        assert_eq!(settings, Settings::default());
    }

    #[test]
    fn every_problem_is_named_at_once() {
        let text = format!("{MAGIC}\nfont-size = 99\ncolour = red\nwatch-input = on\nwatch-input = off\nnonsense\n");
        let Err(Error::Malformed(why)) = Settings::from_text(&text) else {
            panic!("bad settings were accepted");
        };
        for part in ["font-size", "colour", "set twice", "no ="] {
            assert!(why.contains(part), "{part} not named in: {why}");
        }
    }

    #[test]
    fn text_without_the_magic_line_is_refused() {
        assert!(Settings::from_text("font-size = 14\n").is_err());
        assert!(Settings::from_text("").is_err());
    }

    /// A number has one spelling: a sign, a leading zero, spaces inside or
    /// anything but digits is refused.
    #[test]
    fn numbers_are_read_one_way_only() {
        let mut settings = Settings::default();
        for bad in ["+30", "030", "-1", "3 0", "30.0", "", "0x1e", "thirty"] {
            assert!(settings.set("history-days", bad).is_err(), "{bad:?}");
            assert!(settings.set("font-size", bad).is_err(), "{bad:?}");
        }
        settings.set("history-days", "30").unwrap();
        settings.set("font-size", "18").unwrap();
        assert_eq!((settings.history_days, settings.font_size), (30, 18));
        // Too large for the type is a matter of bounds, not of spelling.
        let why = settings.set("history-days", "70000").unwrap_err();
        assert!(why.contains("needs to be from"), "{why}");
        let why = settings.set("font-size", "300").unwrap_err();
        assert!(why.contains("needs to be from"), "{why}");
    }

    /// A value is quoted with its control characters escaped, so a settings
    /// file cannot write terminal escapes into a message.
    #[test]
    fn messages_escape_what_they_quote() {
        let mut settings = Settings::default();
        let why = settings.set("theme", "a\u{1b}[31mb").unwrap_err();
        assert!(!why.contains('\u{1b}'), "{why}");
        assert!(why.contains("\\u{1b}"), "{why}");
        let text = format!("{MAGIC}\n\u{1b}[2J = 1\n");
        let Err(Error::Malformed(why)) = Settings::from_text(&text) else {
            panic!("an unknown key was accepted");
        };
        assert!(!why.contains('\u{1b}'), "{why}");
    }

    /// Dusk is the default colour scheme in every VeilVoice program.
    #[test]
    fn dusk_is_the_default_scheme() {
        assert_eq!(Settings::default().theme, "dusk");
    }
}
