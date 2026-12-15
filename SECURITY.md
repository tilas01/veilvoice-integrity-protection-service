<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Security

VeilVoice IPS runs as an administrator, so a flaw in it matters more than a
flaw in most programs. Please report one privately.

## Reporting

Use GitHub's private vulnerability reporting on this repository (Security,
then Report a vulnerability), or email maintainer@veilvoice.dev. Please do
not open a public issue for it.

Say what you found, how to reproduce it, and which version. You will hear
back, and the fix will name you in the changelog if you would like it to.

## What is in scope

- Anything that lets a program get past VeilVoice IPS without being noticed.
- Anything that lets a program use VeilVoice IPS to read, write or run
  something it could not otherwise.
- Anything that makes VeilVoice IPS accept a change that is not in a list
  signed by the installation's key.
- A release whose hash or signature does not match what this repository
  publishes.

## What is not a flaw

The limits written in the README: an administrator can always stop it,
Windows blocking is the broker rather than a kernel driver, and macOS
blocks only programs running as you. A way round those is expected; a way
round them that goes unnoticed is a flaw.

## Verifying a release

There is no IPS release yet. Every release, from the first, will be signed
with the VeilVoice key, `8101FB3BB28D02FB239E0CDF9CC1C7E7A9B5833A` (a copy is
in `shared-assets/veilvoice-signing-key.asc`), and will list the SHA-256 of
every file. Check both before installing:

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
```
