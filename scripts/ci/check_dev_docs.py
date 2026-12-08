#!/usr/bin/env python3
"""Keep the developer docs the size and shape a session can read.

CLAUDE.md is loaded into every Claude Code session whole; it grew to 154 KB (a paragraph per spec)
before its areas moved to `.claude/rules/<area>.md`, which load only when a file their `paths:` name is
read. This check holds the split:

  - CLAUDE.md stays under its budget (lines and bytes): what every session needs, nothing per spec;
  - each `.claude/rules/*.md` starts with a `paths:` list, every pattern of which matches a file (a
    pattern that matches nothing never loads its rules; one inside a submodule is not checked - the lint
    job does not check submodules out), and stays under the size Claude Code reads
    whole for an on-demand file (40,000 characters at a 200K context);
  - the spec index in specs/README.md is what the specs say (scripts/spec_index.py --check).
"""
import glob
import os
import re
import subprocess
import sys

ROOT_MAX_LINES = 300
ROOT_MAX_BYTES = 24 * 1024
RULE_MAX_CHARS = 36_000

errors = []

# a submodule is not checked out in the lint job: a pattern inside one is not required to match there
SUBMODULES = []
if os.path.exists(".gitmodules"):
    with open(".gitmodules", encoding="utf-8") as f:
        SUBMODULES = re.findall(r"^\s*path\s*=\s*(\S+)", f.read(), re.M)


def in_submodule(pattern):
    return any(pattern == s or pattern.startswith(s + "/") for s in SUBMODULES)


with open("CLAUDE.md", encoding="utf-8") as f:
    root = f.read()
if root.count("\n") > ROOT_MAX_LINES or len(root.encode()) > ROOT_MAX_BYTES:
    errors.append(
        f"CLAUDE.md: {root.count(chr(10))} lines / {len(root.encode())} bytes, over {ROOT_MAX_LINES} / "
        f"{ROOT_MAX_BYTES} - an area's detail belongs in .claude/rules/<area>.md"
    )

rules = sorted(glob.glob(".claude/rules/**/*.md", recursive=True))
if not rules:
    errors.append(".claude/rules/: no rules files")
for path in rules:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    head = re.match(r"---\npaths:\n((?:  - \"[^\"]+\"\n)+)---\n", text)
    if not head:
        errors.append(f"{path}: does not start with a `paths:` list of quoted patterns")
        continue
    for pattern in re.findall(r'"([^"]+)"', head.group(1)):
        if not glob.glob(pattern, recursive=True) and not in_submodule(pattern):
            errors.append(f"{path}: the pattern {pattern} matches no file")
    if len(text) > RULE_MAX_CHARS:
        errors.append(f"{path}: {len(text)} characters, over {RULE_MAX_CHARS} - split the area")
    name = os.path.basename(path)
    if f"(.claude/rules/{name})" not in root:
        errors.append(f"{path}: not in CLAUDE.md's table of areas")

index = subprocess.run([sys.executable, "scripts/spec_index.py", "--check"], capture_output=True, text=True)
if index.returncode != 0:
    errors.append(index.stderr.strip() or "specs/README.md: the index is stale")

for error in errors:
    print(error, file=sys.stderr)
sys.exit(1 if errors else 0)
