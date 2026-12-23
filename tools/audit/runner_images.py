#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail when a workflow asks for a runner label that moves.

`ubuntu-latest`, `windows-latest` and `macos-latest` change which system they
mean whenever GitHub decides, so a build can change under me with no commit of
mine. A release built that way can also stop starting on older systems. Every
workflow names its image instead, and I move to a newer one on purpose.

    python3 runner_images.py              check the workflows in this repository
    python3 runner_images.py --self-test  check the check itself
"""

from __future__ import annotations

import re
import subprocess
import sys
import tempfile
from pathlib import Path

MOVING = re.compile(r"\b(?:ubuntu|windows|macos)-latest(?:-[a-z0-9]+)?\b", re.IGNORECASE)
COMMENT = re.compile(r"(?:^|(?<=\s))#.*$")


def moving_labels(workflows: Path) -> list[str]:
    """Each moving label outside a comment, as `file:line: label`."""
    found = []
    for path in sorted([*workflows.glob("*.yml"), *workflows.glob("*.yaml")]):
        lines = path.read_text(encoding="utf-8").splitlines()
        for number, line in enumerate(lines, start=1):
            for match in MOVING.finditer(COMMENT.sub("", line)):
                found.append(f"{path.name}:{number}: {match.group(0)}")
    return found


def self_test() -> int:
    cases = {
        "runs-on: ubuntu-latest": ["ubuntu-latest"],
        "os: [windows-latest, macos-latest]": ["windows-latest", "macos-latest"],
        "  - os: macOS-latest-large": ["macOS-latest-large"],
        "runs-on: ubuntu-26.04  # was ubuntu-latest": [],
        "# runs-on: windows-latest": [],
        "runs-on: windows-2025": [],
        "key: cache-latest": [],
    }
    failed = []
    with tempfile.TemporaryDirectory() as folder:
        workflow = Path(folder, "ci.yml")
        for text, expected in cases.items():
            workflow.write_text(text + "\n", encoding="utf-8")
            got = [entry.rsplit(" ", 1)[1] for entry in moving_labels(Path(folder))]
            if got != expected:
                failed.append(f"{text!r}: expected {expected}, got {got}")
    for line in failed:
        print(line, file=sys.stderr)
    print("self-test failed" if failed else f"self-test: {len(cases)} cases passed")
    return 1 if failed else 0


def main(arguments: list[str]) -> int:
    if arguments == ["--self-test"]:
        return self_test()
    if arguments:
        print("usage: runner_images.py [--self-test]", file=sys.stderr)
        return 2
    root = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True
    ).stdout.strip()
    workflows = Path(root, ".github", "workflows")
    if not workflows.is_dir():
        print(f"no workflows found in {workflows}", file=sys.stderr)
        return 1
    found = moving_labels(workflows)
    if found:
        print("These workflows ask for a runner label that moves. Name the image instead:", file=sys.stderr)
        for entry in found:
            print(f"  .github/workflows/{entry}", file=sys.stderr)
        return 1
    print("every workflow names its runner image")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
