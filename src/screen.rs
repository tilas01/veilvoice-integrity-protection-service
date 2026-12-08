// SPDX-License-Identifier: GPL-3.0-or-later
//! Programs receiving the screen on Linux, read from PipeWire.
//!
//! # Where the answer comes from
//!
//! On a Wayland desktop a program cannot read the screen by itself. It asks
//! the desktop's screen-sharing portal, the person says yes in a prompt, and
//! the desktop hands the program a PipeWire video stream. So the streams are
//! the evidence: `pw-dump` lists every PipeWire object as JSON, and a program
//! with a video input stream linked to a video source that is not a camera is
//! receiving the screen or a window.
//!
//! A source counts as a camera when PipeWire says it came from a camera
//! device (`device.api` of `v4l2` or `libcamera`, or a node name starting with
//! `v4l2_` or `libcamera_`). Everything else that produces video is treated as
//! a screen, which errs on the side of listing something.
//!
//! On X11 any program can read the screen without asking anybody, and nothing
//! outside the X server can see it happen. The alert says so in those words
//! rather than reporting silence as safety.
//!
//! `pw-dump` is started as a program rather than spoken to directly, so no
//! file here needs a binding to PipeWire's C library or `unsafe`.
//!
//! **Not yet checked on a real desktop.** The property names are PipeWire's
//! own (`media.class`, `application.process.id`, and the
//! `pipewire.access.portal.*` keys its portal module sets on the clients it
//! lets in), and the tests use a dump written to match them. Whether a
//! portal's mark reaches the stream's node on every desktop, or only its
//! client, is the part a real GNOME and KDE session has to confirm before the
//! roadmap row is marked done.
//!
//! # In plain words
//!
//! VeilVoice IPS lists the programs that are being shown your screen, and says
//! whether you agreed to it in the desktop's sharing prompt.

// A redundant second guard; the package forbids unsafe code already.
#![forbid(unsafe_code)]

use crate::capture::{Evidence, Finding, Sense};
use serde_json::Value;
use std::collections::BTreeMap;

/// What X11 cannot tell anybody, said wherever the screen check is shown.
pub const X11_LIMIT: &str = "On an X11 session any program can read the screen without asking, \
     and nothing outside the X server can see it. VeilVoice IPS can only check screen sharing on Wayland.";

fn props(object: &Value) -> Option<&serde_json::Map<String, Value>> {
    object.get("info")?.get("props")?.as_object()
}

fn text<'a>(props: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    props.get(key)?.as_str()
}

fn number(props: &serde_json::Map<String, Value>, key: &str) -> Option<u32> {
    match props.get(key)? {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn is_camera(props: &serde_json::Map<String, Value>) -> bool {
    let api = text(props, "device.api").unwrap_or_default();
    let name = text(props, "node.name").unwrap_or_default();
    matches!(api, "v4l2" | "libcamera")
        || name.starts_with("v4l2_")
        || name.starts_with("libcamera_")
}

/// Programs receiving the screen, from what `pw-dump` printed.
pub fn from_dump(dump: &str) -> Result<Vec<Finding>, crate::Error> {
    let objects: Vec<Value> = serde_json::from_str(dump)
        .map_err(|_| crate::Error::Malformed("pw-dump did not print a list".into()))?;

    let mut screens: BTreeMap<u64, String> = BTreeMap::new();
    let mut readers: BTreeMap<u64, (u32, String, bool)> = BTreeMap::new();
    let mut links: Vec<(u64, u64)> = Vec::new();
    for object in &objects {
        let Some(id) = object.get("id").and_then(Value::as_u64) else {
            continue;
        };
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if kind.ends_with(":Link") {
            let info = object.get("info");
            let output = info
                .and_then(|i| i.get("output-node-id"))
                .and_then(Value::as_u64);
            let input = info
                .and_then(|i| i.get("input-node-id"))
                .and_then(Value::as_u64);
            if let (Some(output), Some(input)) = (output, input) {
                links.push((output, input));
            }
            continue;
        }
        if !kind.ends_with(":Node") {
            continue;
        }
        let Some(props) = props(object) else {
            continue;
        };
        match text(props, "media.class") {
            Some("Video/Source") if !is_camera(props) => {
                let name = text(props, "node.description")
                    .or_else(|| text(props, "node.name"))
                    .unwrap_or("a screen or window")
                    .to_string();
                screens.insert(id, name);
            }
            Some("Stream/Input/Video") => {
                let Some(pid) = number(props, "application.process.id") else {
                    continue;
                };
                let name = text(props, "application.name")
                    .or_else(|| text(props, "application.process.binary"))
                    .unwrap_or("a program")
                    .to_string();
                // The portal marks the streams it hands out; a stream it did
                // not hand out reached the screen some other way.
                let portal = text(props, "pipewire.access.portal.app_id").is_some()
                    || text(props, "pipewire.access").is_some_and(|a| a == "portal");
                readers.insert(id, (pid, name, portal));
            }
            _ => {}
        }
    }

    let mut found: BTreeMap<u32, Finding> = BTreeMap::new();
    for (output, input) in links {
        let (Some(source), Some((pid, name, portal))) = (screens.get(&output), readers.get(&input))
        else {
            continue;
        };
        let finding = found.entry(*pid).or_insert_with(|| Finding {
            pid: *pid,
            name: name.clone(),
            sense: Sense::Screen,
            evidence: Vec::new(),
        });
        let evidence = Evidence::ReadsScreen {
            source: source.clone(),
            through_portal: *portal,
        };
        if !finding.evidence.contains(&evidence) {
            finding.evidence.push(evidence);
        }
    }
    Ok(found.into_values().collect())
}

/// Programs receiving the screen now, on Linux. `None` when PipeWire is not
/// there to ask, which on an X11 session is the usual answer: see
/// [`X11_LIMIT`].
#[cfg(target_os = "linux")]
pub fn readers() -> Option<Vec<Finding>> {
    let output = std::process::Command::new("pw-dump").output().ok()?;
    if !output.status.success() {
        return None;
    }
    from_dump(&String::from_utf8_lossy(&output.stdout)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A screen source, a camera, a meeting program on the screen through the
    /// portal, a recorder on the screen without it, and a video call on the
    /// camera, linked the way PipeWire links them.
    const DUMP: &str = r#"[
      {"id": 40, "type": "PipeWire:Interface:Node", "info": {"props": {
        "media.class": "Video/Source", "node.name": "gnome-shell-screencast",
        "node.description": "Screen 1"}}},
      {"id": 41, "type": "PipeWire:Interface:Node", "info": {"props": {
        "media.class": "Video/Source", "node.name": "v4l2_input.pci-0000_00_14.0",
        "device.api": "v4l2"}}},
      {"id": 50, "type": "PipeWire:Interface:Node", "info": {"props": {
        "media.class": "Stream/Input/Video", "application.name": "Meeting",
        "application.process.id": 1200, "pipewire.access.portal.app_id": "org.example.Meeting"}}},
      {"id": 51, "type": "PipeWire:Interface:Node", "info": {"props": {
        "media.class": "Stream/Input/Video", "application.name": "recorder",
        "application.process.id": "1300"}}},
      {"id": 52, "type": "PipeWire:Interface:Node", "info": {"props": {
        "media.class": "Stream/Input/Video", "application.name": "Call",
        "application.process.id": 1400}}},
      {"id": 60, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "input-node-id": 50}},
      {"id": 61, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 40, "input-node-id": 51}},
      {"id": 62, "type": "PipeWire:Interface:Link", "info": {"output-node-id": 41, "input-node-id": 52}}
    ]"#;

    #[test]
    fn screen_readers_are_found_and_cameras_are_not() {
        let found = from_dump(DUMP).unwrap();
        let pids: Vec<u32> = found.iter().map(|f| f.pid).collect();
        assert_eq!(pids, vec![1200, 1300]);
        assert!(found.iter().all(|f| f.sense == Sense::Screen));
    }

    /// Sharing the person agreed to is a low certainty; sharing that went
    /// round the prompt is a high one.
    #[test]
    fn the_prompt_lowers_the_certainty() {
        let found = from_dump(DUMP).unwrap();
        let meeting = found.iter().find(|f| f.pid == 1200).unwrap();
        let recorder = found.iter().find(|f| f.pid == 1300).unwrap();
        assert_eq!(meeting.certainty(), 30);
        assert_eq!(recorder.certainty(), 70);
        assert!(meeting.evidence[0].describe().contains("Screen 1"));
    }

    /// Output that is not a PipeWire dump is an error, and an empty dump finds
    /// nothing.
    #[test]
    fn other_output_is_refused() {
        assert!(from_dump("not json").is_err());
        assert!(from_dump("[]").unwrap().is_empty());
    }
}
