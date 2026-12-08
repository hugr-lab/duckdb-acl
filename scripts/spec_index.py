#!/usr/bin/env python3
"""Render the spec index in specs/README.md from the specs themselves.

Each specs/NNN-slug/spec.md starts with `# Spec NNN: <title>` and carries a `- **Status**: ...` line in its
header. The index is the table between the `<!-- spec-index:begin -->` and `<!-- spec-index:end -->`
markers of specs/README.md: one row per spec - its number (a link), its title and the first words of its
status (implemented / accepted / superseded by NNN / in progress / draft).

    scripts/spec_index.py           rewrite the table in place
    scripts/spec_index.py --check   exit 1 if the table is not what the specs say (CI, a pre-commit)
"""

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "specs", "README.md")
BEGIN = "<!-- spec-index:begin -->"
END = "<!-- spec-index:end -->"


def short_status(text):
    text = text.strip().strip("*").strip()
    lowered = text.lower()
    superseded = re.match(r"superseded by (?:spec )?(\d+)", lowered)
    if superseded:
        return "superseded by " + superseded.group(1)
    for word in ("implemented", "accepted", "in progress", "draft", "proposed"):
        if lowered.startswith(word):
            return word
    return re.split(r"[(;,—]", text)[0].strip() or "?"


def read_spec(path):
    with open(path, encoding="utf-8") as f:
        lines = f.read().split("\n")
    head = re.match(r"# Spec (\d+[a-z]?): (.*)", lines[0])
    if not head:
        raise SystemExit(f"{path}: the first line is not '# Spec NNN: <title>'")
    status = "?"
    for line in lines[:20]:
        found = re.match(r"\s*-?\s*\*\*Status\*\*:?\s*(.*)", line)
        if found:
            status = short_status(found.group(1))
            break
    title = head.group(2).strip().replace("|", "\\|")
    return head.group(1), title, status


def render():
    rows = ["| Spec | Title | Status |", "| --- | --- | --- |"]
    for path in sorted(glob.glob(os.path.join(ROOT, "specs", "[0-9]*", "spec.md"))):
        number, title, status = read_spec(path)
        folder = os.path.basename(os.path.dirname(path))
        rows.append(f"| [{number}]({folder}/spec.md) | {title} | {status} |")
    return "\n".join(rows)


def main():
    with open(README, encoding="utf-8") as f:
        text = f.read()
    if BEGIN not in text or END not in text:
        raise SystemExit(f"{README}: the markers {BEGIN} / {END} are missing")
    before, rest = text.split(BEGIN, 1)
    _, after = rest.split(END, 1)
    updated = f"{before}{BEGIN}\n{render()}\n{END}{after}"
    if "--check" in sys.argv[1:]:
        if updated != text:
            print("specs/README.md: the index is stale - run scripts/spec_index.py", file=sys.stderr)
            return 1
        return 0
    if updated != text:
        with open(README, "w", encoding="utf-8") as f:
            f.write(updated)
    return 0


if __name__ == "__main__":
    sys.exit(main())
