#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run what CI runs, here, before a push.

Every step of the ci workflow that can run on one machine, in the same order,
stopping at nothing: each step's result is printed, and the exit code is 1 if
any of them failed. cargo deny runs only if it is installed, and says so if it
is not. The reproducible build is left to CI, because it builds twice, and so
is the OSV scan, because it asks an online database.

    python3 tools/precheck.py           # every step
    python3 tools/precheck.py --list    # the steps, without running them
    python3 tools/precheck.py --drift   # fail if ci.yml runs a step not here,
                                        # or its ci-passed gate misses a job
    python3 tools/precheck.py --self-test   # check the ci.yml reader itself

To run it before every push, as a git hook:

    printf '#!/bin/sh\\nexec python3 tools/precheck.py\\n' > .git/hooks/pre-push
    chmod +x .git/hooks/pre-push
"""

import os
import shutil
import subprocess
import sys
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent

STEPS = [
    ("formatting", ["cargo", "fmt", "--all", "--check"]),
    ("lints", ["cargo", "clippy", "--all-targets", "--locked", "--", "-D", "warnings"]),
    ("tests", ["cargo", "test", "--locked"]),
    ("every file forbids unsafe code", [sys.executable, "tools/check_rules.py"]),
    ("no old website address (self-test)", [sys.executable, "tools/audit/old_address.py", "--self-test"]),
    ("no old website address", [sys.executable, "tools/audit/old_address.py"]),
    ("the wiki reader (self-test)", [sys.executable, "tools/docs/wiki.py", "--self-test"]),
    ("the wiki matches the documents", [sys.executable, "tools/docs/wiki.py", "--check"]),
    ("the wiki publisher (self-test)", [sys.executable, "tools/docs/publish_wiki.py", "--self-test"]),
    ("the link reader (self-test)", [sys.executable, "tools/audit/md_links.py", "--self-test"]),
    ("every link between the Markdown files leads somewhere", [sys.executable, "tools/audit/md_links.py"]),
    ("the runner label check (self-test)", [sys.executable, "tools/audit/runner_images.py", "--self-test"]),
    ("every workflow names its runner image", [sys.executable, "tools/audit/runner_images.py"]),
    ("the ci.yml reader (self-test)", [sys.executable, "tools/precheck.py", "--self-test"]),
    ("this list matches ci.yml", [sys.executable, "tools/precheck.py", "--drift"]),
    ("licences and advisories", ["cargo", "deny", "check"]),
]


def available(command: list) -> bool:
    if command[:2] != ["cargo", "deny"]:
        return True
    return shutil.which("cargo-deny") is not None


JOBS = ("test", "rules")  # deny is the last step here; reproducible and osv stay in CI
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
BLOCK_STYLES = ("|", "|-", "|+", ">", ">-", ">+")
TIMEOUT = 1800  # seconds: a hung step fails instead of stopping the check


def key_of(stripped: str) -> str:
    """A mapping key line without a trailing comment, as in `test:  # note`."""
    return stripped.split(" #", 1)[0].rstrip()


def ci_commands(text=None, jobs=JOBS, seen=None) -> list:
    """Every command the named jobs of the ci workflow run, one a line.

    Each job name in `jobs` that gives at least one command is added to
    `seen`, when a set is passed, so a caller can tell a job that was renamed
    or could not be read from one with nothing to compare.

    A literal block (run: |) gives one command a line; a folded block
    (run: >) is one command. Blank and comment lines inside a block do not end
    it: only a line indented no deeper than the run key does.
    """
    if text is None:
        text = WORKFLOW.read_text(encoding="utf-8")
    found = []
    section = job = None
    block_indent, folded, parts = None, False, []
    for line in text.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if block_indent is not None:
            if not stripped or stripped.startswith("#"):
                continue
            if indent > block_indent:
                (parts if folded else found).append(stripped)
                if seen is not None:
                    seen.add(job)
                continue
            if folded and parts:
                found.append(" ".join(parts))
            block_indent, folded, parts = None, False, []
        if not stripped or stripped.startswith("#"):
            continue
        if indent == 0:
            section, job = stripped.split(":", 1)[0], None
            continue
        if section == "jobs" and indent == 2:
            key = key_of(stripped)
            job = key[:-1] if key.endswith(":") else None
            continue
        if job not in jobs:
            continue
        key = stripped[2:].lstrip() if stripped.startswith("- ") else stripped
        if key.startswith("run:"):
            value = key[len("run:"):].strip()
            if value in BLOCK_STYLES:
                # The block is everything indented deeper than the run key
                # itself, which sits two further in than a "- " before it.
                key_indent = indent + (len(stripped) - len(key))
                block_indent, folded = key_indent, value.startswith(">")
            elif value:
                found.append(value)
                if seen is not None:
                    seen.add(job)
    if folded and parts:
        found.append(" ".join(parts))
    return found


SAMPLE = """\
on:
  test:
    run: not a job
jobs:
  test:
    steps:
      - run: one
      - name: two lines
        run: |
          first

          # a comment inside the block
          second
      - run: >-
          folded
          into one
        env:
          KEY: value
      - run: last
  deny:  # a comment after the key

    steps:
      - run: not this job
  rules:
    steps:
      - name: rules
        run: |+
          rule
      - run: >
          folded at
          the very end
"""


def self_test() -> list:
    """What the ci.yml reader gets wrong on a sample, if anything."""
    want = ["one", "first", "second", "folded into one", "last", "rule", "folded at the very end"]
    got = ci_commands(SAMPLE)
    problems = [] if got == want else [f"read {got}, expected {want}"]
    if ci_commands(SAMPLE, jobs=("deny",)) != ["not this job"]:
        problems.append("a job with a comment after its name was not read as that job")
    seen = set()
    ci_commands("jobs:\n  tests:\n    steps:\n      - run: x\n", seen=seen)
    if not missing_jobs(seen):
        problems.append("a renamed job was not noticed")
    seen = set()
    ci_commands("jobs:\n  test:\n    steps:\n      - uses: x\n  rules:\n    steps:\n      - run: |\n          y\n", seen=seen)
    if missing_jobs(seen) != ["test"]:
        problems.append("a job with no command was counted, or a block was not")
    gate = "jobs:\n  a:\n    steps: []\n  b:  # note\n    steps: []\n  ci-passed:\n    if: always()\n    needs: [a, b]\n"
    if gate_problems(gate):
        problems.append(f"a gate that waits for every job was faulted: {gate_problems(gate)}")
    if gate_problems(gate.replace("[a, b]", "[a]")) != ["the ci-passed job does not wait for b"]:
        problems.append("a job the gate does not wait for was not noticed")
    if gate_problems(gate.replace("[a, b]", "[a, b, c]")) != ["the ci-passed job waits for c, which ci.yml does not have"]:
        problems.append("a gate waiting for a job that is not there was not noticed")
    if gate_problems(gate.replace("[a, b]", "\n      - a\n      - b")) != ["the ci-passed job's needs is not a list on one line"]:
        problems.append("a needs list over several lines was read as waiting for nothing")
    if gate_problems(gate.replace("    if: always()\n", "")) != ["the ci-passed job does not run when another job fails (if: always())"]:
        problems.append("a gate that is skipped when a job fails was not noticed")
    if gate_problems(gate.replace("  b:  # note\n", "  b:\n    continue-on-error: true\n")) != ["the b job uses continue-on-error, so it can fail and still pass the gate"]:
        problems.append("a job that hides its own failure was not noticed")
    if gate_problems(gate.replace("  b:  # note\n", "  c: {steps: []}\n  b:\n")) != ["a job this script cannot read: c: {steps: []}"]:
        problems.append("a job written on one line was not noticed")
    return problems


GATE = "ci-passed"


def gate_problems(text=None) -> list:
    """What is wrong with the gate job, if anything.

    Branch protection requires only the gate, so a job it does not wait for
    could fail without stopping a merge, and a gate without `if: always()` is
    skipped, not failed, when another job fails. GitHub counts a failure under
    continue-on-error as a success, so nothing may use it. `needs` is read as
    one list on one line, the way ci.yml writes it.
    """
    if text is None:
        text = WORKFLOW.read_text(encoding="utf-8")
    jobs, needs, always, hidden = [], None, False, []
    section = job = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            section, job = stripped.split(":", 1)[0], None
            continue
        key = key_of(stripped)
        if section == "jobs" and indent == 2:
            job = key[:-1] if key.endswith(":") else None
            if job:
                jobs.append(job)
            else:
                hidden.append(f"a job this script cannot read: {key}")
            continue
        if section == "jobs" and key.removeprefix("- ").startswith("continue-on-error:"):
            hidden.append(f"the {job} job uses continue-on-error, so it can fail and still pass the gate")
        if job == GATE and indent == 4:
            if key.startswith("needs:"):
                value = key[len("needs:"):].strip()
                if not (value.startswith("[") and value.endswith("]")):
                    return [f"the {GATE} job's needs is not a list on one line"]
                needs = [name.strip() for name in value.strip("[]").split(",") if name.strip()]
            elif key.replace(" ", "") in ("if:always()", "if:${{always()}}"):
                always = True
    if GATE not in jobs:
        return [f"ci.yml has no {GATE} job"]
    others = [name for name in jobs if name != GATE]
    needs = needs or []
    problems = hidden + [f"the {GATE} job does not wait for {name}" for name in others if name not in needs]
    problems += [f"the {GATE} job waits for {name}, which ci.yml does not have"
                 for name in needs if name not in others]
    if not always:
        problems.append(f"the {GATE} job does not run when another job fails (if: always())")
    return problems


def missing_jobs(seen) -> list:
    """The jobs this script follows that gave no command at all."""
    return [job for job in JOBS if job not in seen]


def drift() -> list:
    """The commands those two jobs run that this script does not, and any of
    the two jobs that gave no command at all, since an empty read would
    otherwise look like a match."""
    here = {" ".join(c).replace(sys.executable, "python3") for _, c in STEPS}
    seen = set()
    commands = ci_commands(seen=seen)
    problems = [f"no command read from the {job} job" for job in missing_jobs(seen)]
    problems += gate_problems()
    return problems + [f"ci.yml runs this and tools/precheck.py does not: {c}"
                       for c in commands if c not in here]


def main(args: list) -> int:
    if args == ["--drift"]:
        missing = drift()
        for problem in missing:
            print(problem)
        if not missing:
            print("tools/precheck.py runs every step of the test and rules jobs,")
            print("and the ci-passed job waits for every other job")
        return 1 if missing else 0
    if args == ["--self-test"]:
        problems = self_test()
        for problem in problems:
            print(f"the ci.yml reader is wrong: {problem}")
        if not problems:
            print("the ci.yml reader reads every block style")
        return 1 if problems else 0
    if args == ["--list"]:
        for name, command in STEPS:
            print(f"{name}: {' '.join(command)}")
        return 0
    if args:
        print("usage: python3 tools/precheck.py [--list | --drift | --self-test]", file=sys.stderr)
        return 2
    env = dict(os.environ, RUSTFLAGS="-D warnings")
    failed = []
    for name, command in STEPS:
        if not available(command):
            print(f"  {name:<40} skipped: cargo-deny is not installed")
            continue
        try:
            result = subprocess.run(
                command, cwd=ROOT, env=env, capture_output=True, text=True, timeout=TIMEOUT
            )
        except subprocess.TimeoutExpired:
            failed.append(name)
            print(f"  {name:<40} FAILED (no answer after {TIMEOUT} s)")
            continue
        if result.returncode == 0:
            print(f"  {name:<40} ok")
        else:
            failed.append(name)
            print(f"  {name:<40} FAILED")
            print("\n".join("      " + line for line in (result.stdout + result.stderr).strip().splitlines()[-20:]))
    if failed:
        print(f"{len(failed)} step(s) failed: {', '.join(failed)}")
        return 1
    print("every step passed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
