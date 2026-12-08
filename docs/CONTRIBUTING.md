<!-- SPDX-License-Identifier: GPL-3.0-or-later -->

# Contributing

The rules are the same as VeilVoice's, because this program protects it.

- **No unsafe code, anywhere.** Every `.rs` file starts with its licence line
  and carries `#![forbid(unsafe_code)]` on top of the package lint.
  `tools/check_rules.py` fails CI otherwise. A dependency that needs `unsafe`
  internally is fine; a file here that uses it is not.
- **Secrets are wiped.** Keys live in types that zero themselves on drop, and
  nothing secret is ever written in the clear, logged, or put in the source.
- **Every behaviour change has a test**, and every Rust change passes
  `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings`
  and `cargo test` before it is pushed.
- **Honest limits.** A message, a document or a comment never claims more
  protection than the code gives. Where something cannot be done on a
  platform, it says so.
- **British spelling**, plain sentences, and comments that say why rather
  than what.
- **One branch.** Work is committed to `main`, signed, and releases are cut
  from it.
