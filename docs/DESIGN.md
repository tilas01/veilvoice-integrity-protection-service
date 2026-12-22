<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# VeilVoice IPS: design

How VeilVoice IPS works, and how VeilVoice works with it. Decisions are
marked as decided; most were taken on 17 November 2026, and the later ones say
when. [`ROADMAP.md`](../ROADMAP.md) says what is built so far.

## Names

- Repository: `veilvoice-integrity-protection-service`.
- Everywhere else (tray, menus, window titles, the service's display name,
  logs, docs): **VeilVoice IPS**.
- Binaries: `veilvoice-ips` (the service and its command line), `veilvoice-ips-gui`
  (its own window), `veilvoice-ips-tray` (the per-user tray icon).
- Service names: `veilvoice-ips` (systemd, Windows SCM, launchd label
  `dev.veilvoice.ips`), with a second unit `veilvoice-ips-watchdog`.

## The three levels of protection

| Level | Needs admin | Off by default | What it gives |
|---|---|---|---|
| 1. Built in, at unlock | no | on by default | The record of VeilVoice's own files, checked at launch and at every unlock in the CLI and GUI. Alerts at unlock. Built and tested. |
| 2. Built in, in the tray | no | yes | VeilVoice keeps running in the tray after the window closes, starts at login if asked, and keeps checking in the background. It runs as you, so anything running as an administrator can get past it, and the settings page says exactly that. |
| 3. VeilVoice IPS | yes | yes, not installed | A system service, started at boot, independent of VeilVoice. Restores files, blocks access where the OS allows, watches VeilVoice's own processes, keeps encrypted logs, and reports at the next unlock. |

Level 2 always shows itself: a tray icon on Windows and Linux, a menu bar item
on macOS. It never runs hidden. Quitting VeilVoice from the tray does not stop
VeilVoice IPS.

## What VeilVoice IPS does

### Watching

- Every file in VeilVoice's settings folder, the administrator copy of the
  lock, recordings in the vaults, the integrity record and the installed
  VeilVoice binaries, each by SHA-256, plus a hash over each folder (names,
  sizes, hashes, sorted) so a file added or renamed anywhere is caught.
- What it may accept is decided by one thing only: the **signed list** that
  VeilVoice writes after each of its own changes, signed with this
  installation's Ed25519 and ML-DSA-65 key. That key is sealed under the app
  lock (being built on the VeilVoice side, and not yet on its main branch). IPS
  copies the public half when it is installed and trusts nothing else. A
  change that is not in a list signed by that key is unauthorised.
- The app itself is checked the same way `veilvoice verify` checks a release:
  hash against the signed release manifest, GPG signature against the
  VeilVoice key. A binary that fails is reported and, with repair switched on,
  put back from the protected copy.
- VeilVoice's own running processes are watched for signs of tampering (see
  the platform table): an unexpected library loaded into them, a debugger
  attached, an executable mapping that is not the signed binary, a parent
  that is not what launched VeilVoice.

### Talking only to VeilVoice (decided, 4 December 2026)

IPS answers only real VeilVoice programs. When a program connects, IPS asks
the operating system which file it was started from, hashes that file and
checks the hash against the release list signed with the VeilVoice key. The
two then prove to each other that they hold a key kept in the system's own
keystore. Both checks must pass. A real VeilVoice must never be turned away by
mistake, so a mismatch is checked again and explained before anything is
refused, and an update that changes the hash brings its own signed list.

### Beyond VeilVoice's own files (planned)

The banner and the roadmap name the wider checks: remote access tools, and
malware watched for around the clock with where it sits (a service, a driver,
a rootkit or a process). Programs reading memory with administrator or kernel
rights, an alert when Windows driver protection (PatchGuard or driver
signature enforcement) is switched off, common Windows rootkit checks and
matching known rootkits by signature from public documentation are planned
too, and their plan is confirmed with tilas01 before any of it is built.

### Who did it

For every unauthorised change it records the process id, the executable path
and its hash, the user, the parent chain up to the root (for example
`explorer.exe` then `powershell.exe` then `python.exe`), and the time.

It also says whether it looks like **a program** or **a person at the
keyboard**. This is a judgement, and the alert says so. A change made through
a file manager or a text editor with keyboard and mouse activity in that
session at that moment reads as manual. A change made by a script, a service
or a process with no input reads as a program. A change made while a remote
desktop session is active is reported as such. It cannot prove that a key
press came from a physical keyboard rather than a remote tool that injects
input, and it will never claim to.

### Programs found in startup (decided)

When the program behind a change starts itself with the system, the report
says so and names where: the service, the scheduled task, the registry key,
the systemd unit or the launch agent, with its full path. It is removed only
if you say so, in a confirmation box that shows exactly what will be removed.
Nothing is deleted or stopped on a guess.

### Repairing, silently

- Files are restored from **protected copies**: encrypted under a key held by
  the service, in a folder only SYSTEM or root can read.
- Nothing is shown at the time. The person who made the change is not told
  that it was noticed. Everything goes into the encrypted log, and VeilVoice
  shows it at the **next unlock**, in both the GUI and the CLI.
- At that unlock VeilVoice also locks itself if it was unlocked, wipes what
  it holds in memory, and opens the report.

### The report at unlock

A task list, one line per step, each with a spinner while it runs and a tick
when done, and a dropdown of the verbose log for that step that opens while
it runs and closes when it finishes. In order:

1. What was found: every file, its before and after hash, size and time, the
   number of files that no longer match, and the full diff for text files.
2. Who did it, and whether it looks manual or a program.
3. A question first: "Did you change these files yourself?" If yes, it explains
   that changing VeilVoice's files by hand always triggers VeilVoice IPS, and
   offers to accept the current state (reseal), which needs the passphrase.
4. What was repaired, and whether each repair worked.
5. If it looks malicious: a plain recommendation to scan with an antivirus and
   a second-opinion scanner, without naming any, because the right choice
   changes over time. It says plainly that anyone with administrator access,
   physical access, or a working exploit can change any file on a computer.
   Once malware is confirmed, it advises resetting the computer and changing
   every login.
6. The full report, then the remediation report.

The CLI shows the same steps as lines with a status word, and the log path.
In a terminal with no desktop (a Linux TTY), the CLI prints the alerts and the
path to the IPS log, because nothing else can show them.

### Logs

- Every alert, repair and decision, plus every unlock of VeilVoice, and every
  failed attempt to get past the tray's lock (an unlock that passed the app
  lock but failed UAC or sudo).
- Encrypted at rest (XChaCha20-Poly1305 under a key sealed for the service),
  never written in plain text.
- Retention chosen by the user: 7, 30, 90 (the default) or 365 days, or kept
  until cleared by hand. Clearing needs the app lock, and the tamper password
  once one is set, and leaves one entry saying when and how much was cleared.
- The operating system's own notification says only "VeilVoice has an
  important alert"; the detail is shown after unlocking.
- VeilVoice keeps its own encrypted log of unlocks and alerts even without IPS.
  IPS holds all of those plus its own.
- Readable from the IPS window, the IPS CLI (`veilvoice-ips log`), and the
  VeilVoice IPS tab when IPS is installed.

### The tray icon and its own window

- "VeilVoice IPS" in the tray, shown by default. Can be hidden in settings.
- Nothing works from the tray menu until VeilVoice is unlocked and then UAC
  (Windows), the admin prompt (macOS) or polkit/sudo (Linux) is accepted.
  That includes About and Exit.
- IPS has its own window and its own CLI with every setting VeilVoice shows,
  so it can be managed even with VeilVoice uninstalled or only the CLI
  installed. Every setting change needs the app lock.

### Installing

- From VeilVoice Settings (green install button) or `veilvoice ips install`.
  Portable copies refuse and say why.
- Before anything: the installer checks the IPS release's SHA-256 against the
  signed manifest and its GPG signature against the VeilVoice key. A failure
  stops the install.
- It explains what IPS does, that it runs as administrator at every boot, and
  what it cannot do. Two confirmations.
- It asks for both passwords (app lock and at-rest encryption) and says that
  **uninstalling will not be possible without both**. Two confirmations.
- On Windows it offers to make a system restore point first, and explains why
  it may not want one: someone who can restore the system can roll it back to
  before IPS. It asks the user to name the restore point, so there is no fixed
  name to look for. The advice: install IPS before recording or storing
  anything.
- The OS's own prompt (UAC, macOS admin, polkit or sudo) is the last step.

### Uninstalling and turning off

- Red uninstall button, or `veilvoice ips uninstall`.
- Needs VeilVoice unlocked, the app lock passphrase, the at-rest encryption
  passphrase, the OS admin prompt, and a randomly generated confirmation code
  of 14 to 20 letters and digits typed back. The code is shown on screen and
  comes from the OS random source.
- There is no exclusion list. Protection can be always on, switched on and
  off by hand, or on only while VeilVoice runs (roadmap item 30). Changing
  the mode or pausing IPS uses the same steps as uninstalling.

### Staying alive

- The OS restarts it: systemd `Restart=always`, Windows SCM failure actions,
  launchd `KeepAlive`.
- A second service, `veilvoice-ips-watchdog`, restarts the first, and the
  first restarts the watchdog. Each one names itself plainly as part of
  VeilVoice IPS. Neither pretends to be another program.
- The tray notices when the service is gone and logs it.
- A heartbeat in the signed state: if IPS was stopped, VeilVoice says so at
  the next unlock, with the time it stopped.

## What cannot be done, plainly

- **No process can be made unkillable by an administrator.** An administrator
  or root can stop the service, delete it, or boot another system and edit the
  disk. What IPS can do is make that noisy: it restarts itself, and its
  absence is reported at the next unlock. On Windows a service can be marked
  as protected (PPL) only with a Microsoft-signed early-launch antimalware
  driver, which this project cannot get.
- **Blocking writes by every other program** needs the kernel on Windows
  (a minifilter driver, which needs an EV certificate and Microsoft
  attestation). Without one, Windows gets the broker described below, which
  does block programs running as you, and narrowed permissions, but not an
  administrator.
- **Watching every system call, including indirect ones, on Windows** needs
  the Microsoft-Windows-Threat-Intelligence event feed, which only protected
  antimalware services receive. IPS uses the feeds any administrator can read
  (process start and parent, library loads, file activity) and says which it
  has.
- **Proving input came from a real keyboard** is not possible from user mode.
  IPS reports remote sessions it can see and says it cannot see the rest.
- **Detecting a hollowed process in general** is antivirus work. IPS checks
  VeilVoice's own processes only: whether the running image matches the
  signed binary where the OS lets it read that, and which libraries are
  loaded.
- **macOS**: the proper file-event and blocking API (Endpoint Security) needs
  a paid Apple Developer account and an entitlement Apple must grant. Without
  it, IPS on macOS is a launchd daemon, running as root, that watches with
  FSEvents and hashes and restores files. It blocks partly: the sealed
  records, the recordings and the hash record carry the system-immutable flag
  (`schg`), which only root can set or clear, so programs running as you
  cannot write them. VeilVoice's own writes go through the daemon, which
  clears the flag, writes and sets it again. The flag is set with the system's
  own `chflags` program rather than a system call, so no file needs `unsafe`.
  It cannot name the program that tried, and it cannot stop root, which can
  clear the flag. The settings page explains that naming the program and
  blocking everything need a paid Apple Developer membership, 99 US dollars a
  year, and an entitlement Apple must grant (decided).

## Platform table

| | Linux | Windows | macOS |
|---|---|---|---|
| Runs as | systemd service, root | Windows service, LocalSystem | launchd daemon, root |
| See every file change at once | fanotify | ETW file events + USN journal | FSEvents |
| Name the program and its parents | fanotify pid, `/proc` | ETW Kernel-Process | `proc_pidpath` |
| Block other programs | yes: fanotify permission events, deny unless the caller is a verified VeilVoice binary | broker: files SYSTEM-only, VeilVoice reads and writes through IPS over a named pipe that checks the caller | partly: the system-immutable flag (`schg`) on sealed records, recordings and the hash record stops programs running as you; it cannot name who tried |
| Hold files open against writes | not needed | yes, `share_mode` | no |
| Watch VeilVoice's processes | `/proc/<pid>/maps`, `TracerPid`, `LD_PRELOAD`, fanotify on `/proc/<pid>/mem` opens | ETW library loads into VeilVoice, remote thread start | `proc_pidinfo`, limited |
| Restore files | yes | yes | yes |
| Stops root or an administrator | no | no | no |

All three on x86_64 and aarch64, matching the targets VeilVoice already ships.

## Further ideas

1. **The broker on Windows (decided).** Since IPS is its own app, the broker
   is no large extra: VeilVoice talks to IPS over a named pipe, IPS checks the
   caller as described under "Talking only to VeilVoice", and only then reads
   or writes. This is the only way to really block other programs running as
   you on Windows without a driver.
2. **Signed requests only.** Every request from VeilVoice to IPS is signed
   with the installation key, so a program that copies VeilVoice's pipe
   protocol still cannot ask for anything.
3. **Canary files.** Decoy files in the settings folder that VeilVoice never
   reads. Any open of one is a certain sign of something looking around, with
   no false alarms from VeilVoice itself.
4. **Boot-time check.** IPS checks everything before any user logs in, so a
   change made by booting another system is caught at the first boot after.
5. **Shared lock across front ends.** Quitting VeilVoice from any window or
   CLI locks every running copy and prints "Locking VeilVoice".

## VeilVoice side

- **Two passwords, mandatory and different.** First launch of the GUI or CLI
  asks for the app lock passphrase and then the at-rest encryption passphrase,
  and asks again at the next launch if either was skipped. The same
  passphrase for both is refused with an explanation: one leaked secret would
  then open both. Each can be typed or generated from the OS random source.
- **Portable stays,** marked insecure in red, with nothing to watch because it
  keeps everything in memory except encrypted recordings and hashes. It still
  needs its passwords.
- **Settings sync between the CLI and GUI.** Both read the one settings file.
  A running copy notices a change by its hash and reloads it. Policies are
  changed only from the CLI's interactive mode, never from the GUI, which is
  deliberate and stays that way.
- **Lock everywhere.** A lock signal file in the settings folder. Every
  running copy watches it and locks when it changes. Something that writes
  it can only force a lock, which is harmless.
- **VeilVoice IPS tab.** Shown in the GUI when IPS is installed, with a
  setting to move it into Settings instead. Hidden when IPS is not installed.
- **About** says which protection is active: built in, tray, or IPS.

## Building and releasing IPS

- Rust, `#![forbid(unsafe_code)]` in every file and only crates with safe
  APIs, including on Windows (decided), the same lint, audit and test
  rules as VeilVoice. Secrets in `veilvoice_crypto::Secret` (page-locked,
  wiped). No secret in the source.
- It depends on `veilvoice-crypto` and `veilvoice-guard` as git dependencies
  on `tilas01/veilvoice`, pinned to a release tag, so the record, the signer
  and the unlock are the same code as VeilVoice. Neither crate is published on
  crates.io, and a tag rather than a branch keeps every build reproducible.
- Reproducible builds, checked by building twice in CI and comparing hashes.
  Releases signed with the VeilVoice GPG key from repository secrets.
- The same documents and tooling as VeilVoice: README with banner, CHANGELOG
  in the same style, SECURITY, CONTRIBUTING, ROADMAP, docs generated by Python,
  Dependabot, CodeQL, an OSV vulnerability scan, OpenSSF Scorecard, a wiki,
  and links to both other repositories.

## Order of work

1. VeilVoice side: finish the signed list, two mandatory passwords, settings
   sync and lock everywhere, IPS tab placeholder, docs.
2. IPS repository base: one package with a library and a program, CI, docs
   and the banner.
3. IPS on Linux: fanotify watch and block, restore, encrypted log, tray, CLI.
4. IPS on Windows: service, ETW, broker, held files, tray.
5. IPS window, install and uninstall flows in VeilVoice.
6. macOS: detect and restore.
