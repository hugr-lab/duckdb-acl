#!/usr/bin/env python3
"""Fail on a forward declaration whose kind is not its definition's (`class X;` for a `struct X`).

MSVC decorates a symbol with the class-key it FIRST sees in a translation unit (warning C4099 is the
tell): a header saying `class PolicyStore;` ahead of `struct PolicyStore {` makes every function
taking a `shared_ptr<PolicyStore>` link as a different symbol in the files that saw the forward
declaration first. clang and gcc do not care, so it builds and passes on Linux and macOS and fails to
link on Windows (MSVC) only - which runs in the distribution build on main, after the merge (spec 076
in 2026-09, spec 222 in 2026-12). The rule is mechanical, so a machine enforces it.

The definitions are read from our sources, duckdb-ext-common and duckdb's headers; a name defined
with both keys (two namespaces) accepts either.
"""
import glob
import re
import sys

# `struct Outer::Inner {` defines Inner, not Outer: a name followed by `::` (or `<...>::`) is no definition of it
DEFINITION = re.compile(
    r"^\s*(?:template\s*<[^>]*>\s*)?(class|struct)\s+(?:DUCKDB_API\s+)?(\w+)\b(?!\s*(?:<[^;{]*>)?\s*::)[^;()]*\{")
FORWARD = re.compile(r"^\s*(class|struct)\s+(\w+)\s*;")


def sources(*patterns):
    paths = []
    for pattern in patterns:
        paths += glob.glob(pattern, recursive=True)
    return sorted(set(paths))


ours = sources("src/**/*.cpp", "src/**/*.hpp", "test/cpp/**/*.cpp", "test/cpp/**/*.hpp")
theirs = sources("duckdb-ext-common/**/*.hpp", "duckdb-ext-common/**/*.cpp", "duckdb/src/include/**/*.hpp")
if not any(p.startswith("duckdb/") for p in theirs) or not any(p.startswith("duckdb-ext-common/") for p in theirs):
    print("check_forward_decls: the duckdb and duckdb-ext-common submodules are not checked out - "
          "without their definitions a `class DBConfig;` passes unseen")
    sys.exit(1)
kinds = {}
for path in ours + theirs:
    for line in open(path, encoding="utf-8", errors="replace"):
        match = DEFINITION.match(line.split("//", 1)[0])
        if match:
            kinds.setdefault(match.group(2), set()).add(match.group(1))

bad = []
for path in ours:
    for number, line in enumerate(open(path, encoding="utf-8"), 1):
        match = FORWARD.match(line.split("//", 1)[0])
        if not match:
            continue
        kind, name = match.groups()
        defined = kinds.get(name)
        if defined and kind not in defined:
            bad.append(f"{path}:{number}: `{kind} {name};` but {name} is defined as `{'/'.join(sorted(defined))}`")

if bad:
    print("\n".join(bad))
    print("A forward declaration repeats its definition's class-key: MSVC mangles with the first one it sees, "
          "and the link fails on Windows (MSVC) only.")
    sys.exit(1)
print("forward declarations: every one repeats its definition's class-key")
