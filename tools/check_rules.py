#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail if a Rust file breaks a rule this project keeps in every file.

Every .rs file carries its own `#![forbid(unsafe_code)]`, on top of the
package lint, and an SPDX licence line. Checked rather than remembered, so a
new file that forgets either fails CI the day it is added.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    problems = []
    for path in sorted(ROOT.rglob("*.rs")):
        if "target" in path.relative_to(ROOT).parts:
            continue
        text = path.read_text(encoding="utf-8")
        name = path.relative_to(ROOT)
        if "#![forbid(unsafe_code)]" not in text:
            problems.append(f"{name}: no #![forbid(unsafe_code)]")
        if not text.startswith("// SPDX-License-Identifier: GPL-3.0-or-later"):
            problems.append(f"{name}: no SPDX licence line at the top")
    for problem in problems:
        print(problem)
    if problems:
        return 1
    print("every Rust file forbids unsafe code and carries its licence line")
    return 0


if __name__ == "__main__":
    sys.exit(main())
