<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Changelog

Every change that reaches a release, newest first, in the same form as
VeilVoice's changelog. Each release has its date, and each change sits under
the heading for what kind of change it is.

## Unreleased

### New features

- **The shared core.** One library decides everything the service, its window
  and its command line need to agree on:
  - measuring a folder, one SHA-256 per file and one hash for the whole
    folder, so a rename is caught as well as an edit;
  - the encrypted log, where every entry is sealed with XChaCha20-Poly1305
    and an entry moved or dropped from the middle is caught;
  - the chain of processes behind a change, from the program up to the first
    one the system started, read on Linux from `/proc` with no extra
    dependency;
  - confirmation codes of 14 to 20 letters and digits from the operating
    system's random source.
- **Quarantine.** A program is sealed with XChaCha20-Poly1305 into a file
  that cannot run, read back whole before the original is removed, and put
  back or discarded only with the key. A copy renamed to another's name no
  longer opens.
- **Clearing the history is written down.** Clearing leaves one entry saying
  when and how many entries went, and a history the key does not open is
  refused rather than replaced.
- **Programs that may be recording you.** On Linux, programs holding the
  keyboard or pointer open, a random test string looked for in what programs
  write, writes timed against the test typing, and programs receiving the
  screen through PipeWire. Each finding says how certain it is and why.
- **A first command line**: `veilvoice-ips hash`, `lineage`, `code` and
  `status`, which VeilVoice reads to show IPS in its own settings.
- **Its own icon and banner.** A pixel-art eye in VeilVoice's style, still and
  animated: it looks round, sweeps the floor with a red beam and blinks now
  and then. The banner is 1280 by 640 for GitHub, also at double size and as
  SVG.
- **A wiki made from these documents.** Every page of the GitHub wiki is
  one document here with its links rewritten for the wiki, written by
  `tools/docs/wiki.py`, and CI fails if the two ever disagree.

### Security

- Every Rust file forbids unsafe code on its own as well as through the
  package, and CI fails a file that does not.
- CI builds the release twice and fails if the two binaries differ.
- CI fails if any file still points at the website's old GitHub Pages
  address. Links use https://veilvoice.dev/.
