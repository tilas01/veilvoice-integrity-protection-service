<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

<div align="center">
  <a href="https://veilvoice.dev/ips"><img src="https://github.com/tilas01/veilvoice-integrity-protection-service/raw/main/assets/icon-animated.gif" width="128" height="128" alt="VeilVoice IPS icon"></a>
  <h1>VeilVoice IPS</h1>
  <p><strong>The optional integrity protection service for VeilVoice.</strong></p>
  <p><a href="https://veilvoice.dev/ips">veilvoice.dev/ips</a></p>
</div>

[![VeilVoice IPS: the integrity protection service](assets/banner.gif)](https://veilvoice.dev/)

VeilVoice IPS watches VeilVoice's own files, puts back anything changed
without your passphrase, and tells you at the next unlock. It is written in
Rust, built reproducibly and signed with the VeilVoice GPG key.

It is off by default and does not ship with VeilVoice. It is an official
companion app. Once VeilVoice's side is finished, you will install it from
VeilVoice's settings or with `veilvoice ips install`, which checks its GPG
signature and SHA-256 hash first, then shows what it does and asks you to
confirm twice. Neither is in a VeilVoice release yet.

## Contents

- [What it does](#what-it-does)
- [What it cannot do](#what-it-cannot-do)
- [Where it stands](#where-it-stands)
- [Building it](#building-it)
- [Verifying a release](#verifying-a-release)
- [Part of VeilVoice](#part-of-veilvoice)
- [Legal notice](#legal-notice)
- [Licence and credits](#licence-and-credits)

## What it does

This is what I am building it to do. [Where it stands](#where-it-stands) says
which parts work today.

- **Watches** every file VeilVoice keeps, one SHA-256 per file and one hash
  per folder, so a file that is changed, removed, added or renamed is caught.
- **Knows what VeilVoice changed.** VeilVoice signs a list of its own files
  after every change it makes, with a key that only opens with your app lock.
  Anything not in a list signed by that key is treated as tampering.
- **Puts things back** from encrypted copies only it can read, without
  showing anything at the time, so whoever made the change is not told it was
  noticed.
- **Names the program** that did it, and every parent that started that
  program, where the operating system can tell. It says whether the change
  looks like a person at the keyboard or a program, and says that this is a
  judgement.
- **Reports at your next unlock**, in VeilVoice's window and at its command
  line, step by step, with the full before and after and a plain
  recommendation for what to do next.
- **Keeps an encrypted log** of everything it found and did, kept for as long
  as you choose.
- **Keeps VeilVoice up to date.** When installed it checks for new
  releases of VeilVoice and of itself, verifies them, and tells you at the
  next unlock. It also tells you if a folder you pointed VeilVoice at holds an
  older version. Nothing is installed without your confirmation.
- **Stays running.** The operating system restarts it, and a second watchdog
  service restarts it too. Both name themselves as VeilVoice IPS.

The full design is in [`docs/DESIGN.md`](docs/DESIGN.md).

## What it cannot do

Said plainly, because a security tool that overstates itself is worse than
none:

- **It cannot stop an administrator.** Anyone with administrator or root
  access can stop it, remove it, or start the computer from another system and
  change the disk. What it can do is notice afterwards and tell you.
- **On Windows it cannot block every program without a kernel driver**, which
  needs a certificate this project cannot get. It uses a broker instead: your
  VeilVoice files are readable only by the service, and VeilVoice reaches them
  through it. That blocks other programs running as you, not an administrator.
- **On macOS it detects and repairs, and blocks only programs running as
  you.** The files it guards
  carry the system-immutable flag, which only root can clear, so programs
  running as you cannot change them. It cannot name the program that tried
  or stop root: that needs Apple's Endpoint Security, which needs a paid
  Apple Developer membership (99 US dollars a year) and an entitlement Apple
  must grant.
- **It cannot prove a key press came from a real keyboard.** It reports remote
  sessions it can see and says it cannot see the rest.

## Where it stands

It is early. The shared core is built and tested: measuring folders, the
encrypted log, the encrypted quarantine, the chain of parent processes on
Linux, the confirmation codes the uninstall asks for, and the Linux checks for
programs holding the keyboard or pointer open. The service, the tray icon and
its window are next, Linux first, then Windows, then macOS. Malware and
rootkit checks, and the check that only real VeilVoice programs may talk to
it, are planned. [`ROADMAP.md`](ROADMAP.md) has the order and says what is
done.

## Building it

```sh
git clone https://github.com/tilas01/veilvoice-integrity-protection-service
cd veilvoice-integrity-protection-service
cargo build --release --locked
./target/release/veilvoice-ips --help
```

The compiler version is pinned in `rust-toolchain.toml`, which `rustup`
follows on its own. CI builds the release binary twice in two folders and
fails if the two differ.

Before I push, `python3 tools/precheck.py` runs the CI steps here in the same
order, and exits non-zero if any of them failed. It leaves two to CI: the
double build above, and the scan of `Cargo.lock` against the OSV vulnerability
database. CI fails if the test or rules job gains a step the script does not
run, or if its last job, `ci passed`, stops waiting for any of the others.

## Verifying a release

There is no IPS release yet. These are the steps for the first one and every
one after it.

VeilVoice IPS is signed with the same GPG key as VeilVoice,
`8101FB3BB28D02FB239E0CDF9CC1C7E7A9B5833A`. A copy of the public key is in
[`shared-assets/veilvoice-signing-key.asc`](shared-assets/veilvoice-signing-key.asc),
the same file VeilVoice publishes. Every commit and tag here is signed with
it too. [`SECURITY.md`](SECURITY.md) has the two commands that check a
download.

## Part of VeilVoice

[![VeilVoice](https://raw.githubusercontent.com/tilas01/veilvoice/main/shared-assets/banner.gif)](https://veilvoice.dev/)

This repository is the source code of VeilVoice IPS, which exists only to
protect the official VeilVoice command line and window. It does nothing on
its own.

- [VeilVoice](https://github.com/tilas01/veilvoice): the program itself, which
  removes the voiceprint from a recording and keeps the words.
- [veilvoice-website](https://github.com/tilas01/veilvoice-website): the
  source of [veilvoice.dev](https://veilvoice.dev/), with the wiki and the
  documentation for all three.

Questions go to maintainer@veilvoice.dev. Security problems go through
[`SECURITY.md`](SECURITY.md) instead.

## Legal notice

By installing, running or keeping VeilVoice IPS installed you agree to its
[legal notice](LEGAL.md). In short: it comes with no warranty, it runs with
administrator rights, it cannot stop an administrator, and it cannot be
uninstalled without both of your passphrases. The same notice is shown before
it installs, and has to be accepted there.

## Licence and credits

Copyright (C) 2026 tilas01. VeilVoice IPS is free software under the GNU
General Public License, version 3 or (at your option) any later version, the
same as VeilVoice. The full text is in [`LICENSE`](LICENSE).

**Written and maintained by tilas01**, who holds the copyright and is the
sole author for licensing purposes. The design, every decision about what this
program does and refuses to do, and much of the code are theirs directly.

Some of the code and the documentation were drafted with the help of
**Claude Code**, Anthropic's coding assistant, working to that direction.
The code goes through the same human audit rounds as VeilVoice's, and CI
builds and tests every change on Linux, Windows and macOS before it lands.
