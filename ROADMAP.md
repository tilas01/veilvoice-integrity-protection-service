<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Roadmap

Statuses are the same four VeilVoice uses: **done**, **next**, **planned** and
**blocked**. Numbers stay with their item, so a commit or an issue can name
one; a new item takes the next free number.

| # | Item | Status | Notes |
|---|---|---|---|
| 1 | Shared core: folder hashes, encrypted log, process lineage, confirmation codes | done | The library in `src/` |
| 2 | Encrypted quarantine: a program kept where it cannot run, restored or discarded only with the key | done | Front ends ask for the app lock and the tamper password first |
| 3 | Clearing the history leaves one entry saying when and how much | done | The only removal other than by age |
| 4 | Status that VeilVoice shows read only, with a button to open IPS | done | `veilvoice-ips status --plain` |
| 5 | Keyboard and pointer recording on Linux: device holders, the canary string, timing | done | Each finding has a certainty; nothing is acted on automatically yet |
| 6 | Screen sharing on Linux from PipeWire, with whether the desktop's prompt allowed it | next | Checked against a dump; a real GNOME and KDE session still to confirm. X11 cannot be checked |
| 7 | Keyboard, pointer and screen recording on Windows | planned | Safe-API crates only, so global hooks are inferred rather than listed |
| 8 | Stop a program and quarantine it, by hand or above a chosen certainty | planned | Off by default; never system programs |
| 9 | Read VeilVoice's signed list with the installation's public key | next | Uses `veilvoice-guard` once it is published with the signed list |
| 10 | Linux service: fanotify watch and block, restore from protected copies | next | systemd unit with `Restart=always` |
| 11 | Watchdog service, restarting the service and restarted by it | next | Names itself as VeilVoice IPS |
| 12 | Tray icon, locked until VeilVoice is unlocked and the OS admin prompt is accepted | planned | `ksni` on Linux, `tray-icon` on Windows |
| 13 | VeilVoice IPS window with every setting VeilVoice shows | planned | Same settings from its command line |
| 14 | Tokyo Night as the default theme in dark and light, with the font, font size and setup changeable | planned | Same choices in the window and the command line |
| 15 | Live monitor of what IPS sees, like `tail -f`, in the window and as `veilvoice-ips watch` | planned | Shown only after unlock |
| 16 | Windows service, ETW, the broker over a named pipe, held files | planned | Safe-API crates only |
| 17 | Report at unlock: task list, before and after, who did it, remediation report | planned | Shown by VeilVoice |
| 18 | Startup programs found during tampering: shown with their location, removed only after confirmation | planned | Never removed without asking |
| 19 | Install and uninstall from VeilVoice, with both passwords, the OS prompt and a confirmation code | planned | Portable copies of VeilVoice cannot install it |
| 20 | Optional Windows restore point, named by the user, before install | planned | |
| 21 | macOS launchd daemon: detect, restore and the system-immutable flag | planned | Stops programs running as you; cannot name who tried or stop root |
| 22 | macOS Endpoint Security: block | blocked | Needs a paid Apple Developer membership and an entitlement from Apple |
| 23 | Windows kernel minifilter: block everything | blocked | Needs an EV certificate and Microsoft attestation |
| 24 | Update checks for VeilVoice and IPS, verified by signature and hash, reported at unlock; a scheduled task on Windows | planned | Never installs without confirmation |
| 25 | Old version found in a chosen folder: alert to update | planned | |
| 26 | Legal notice shown and accepted before install | planned | Text in `LEGAL.md` |
| 27 | Signed, reproducible releases for x86_64 and aarch64 | planned | Same signing key as VeilVoice |
| 28 | ML-DSA-65 release signature beside GPG, with SHA-256 sums still published | planned | Checked by `veilvoice-verify`; tutorials gain one optional step |
| 29 | Only real VeilVoice programs may talk to IPS: the connecting program's file hashed and checked against a release list signed with the VeilVoice key, plus a handshake with a key kept in the system keystore | planned | tilas01's choice. A real VeilVoice must never be refused by mistake, so a mismatch is checked twice and explained before anything is blocked |
| 30 | Protection modes: always on, switched on and off by hand, or only while VeilVoice runs | planned | |
| 31 | A deletion attempt on a guarded file is refused where the system allows, put back where it does not, and logged with the program's name and path, with an alert | planned | An administrator can still get past it; it is then noticed and reported |
| 32 | Live watch on VeilVoice's own memory for another program reading or changing it | planned | Linux first, through `/proc` |
| 33 | Remote access tools: found, named and shown with where they run from | planned | |
| 34 | Malware watch around the clock, saying where it is: a service, a driver, a rootkit or a process | planned | The alert advises resetting the computer and changing every login once malware is confirmed |
| 35 | Programs reading memory with administrator or kernel rights | planned | Plan to confirm with tilas01 before it is built |
| 36 | Alert when Windows driver protection is switched off: PatchGuard, or driver signature enforcement (DSE) | planned | Plan to confirm with tilas01 before it is built |
| 37 | Common Windows rootkit checks | planned | Plan to confirm with tilas01 before it is built |
| 38 | Matching the most common rootkits by signature, from public documentation | planned | Plan to confirm with tilas01 before it is built |
| 39 | The eye icon in the window: looks round and scans, blinks at random natural intervals, shuts when the service is off and opens when it is back | planned | Still when logo animation is switched off in the settings |
| 40 | Memory protection while VeilVoice runs, if you switch it on: VeilVoice registers with IPS at unlock, and IPS checks that no other program opens its memory and that the code it has loaded still matches the signed release | planned | Uses each system's own way of checking. Builds on 32, and says plainly what it cannot see, such as a reader with kernel rights |
| 41 | Locked memory, confirmed: VeilVoice reports how much of its sensitive memory the system really kept out of the swap file, and IPS alerts if locking was refused or later dropped | planned | |
| 42 | Alerts that stay until you unlock, each with its full details in the log | planned | |
