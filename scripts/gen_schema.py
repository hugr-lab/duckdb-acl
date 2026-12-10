#!/usr/bin/env python3
"""Render schema/policy_schema.sql into what else needs it (spec 034).

The .sql file is the source of truth. This writes:

  src/acl_schema_sql.hpp           every statement the extension runs, placeholders intact - beside
                                   its one consumer (acl_policy_catalog.cpp), not in include/: a
                                   generated DDL is not the module's API
  schema/acl_schema.sql            the schema as it stands, names resolved - apply this to a fresh
                                   database and the extension will use what it finds
  src/acl_function_seed.hpp        the shipped function categories (spec 072) as C++ data, for the
                                   in-memory store; the schema seeds the same rows
and refreshes the seed region of a migration step that carries one (schema/migrations/v14.sql).
The migration steps (schema/migrations/v<n>.sql) are written by hand alongside a schema change; this
script never generates them. schema/migrations/README.md holds the contract, and `make schema-check`
proves a migrated catalog has the shape of a fresh one.

Both come from one file, so a hand-applied schema and the extension's own cannot drift apart.

Only the duckdb dialect is rendered. Translating to another one is left to whoever applies it, or
to a later step through a real translator (sqlglot and friends) - the schema is plain SQL, and a
hand-rolled per-dialect renderer is a second thing to keep correct for no gain. Where a target
genuinely differs the source file says so: `ACL_KEY_TEXT` marks the columns that carry an index,
which SQL Server needs bounded (spec 033).

Run `make schema` after editing the source; `make schema-check` fails when the outputs are stale.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOURCE = os.path.join(ROOT, "schema", "policy_schema.sql")
HEADER = os.path.join(ROOT, "src", "acl_schema_sql.hpp")
APPLIABLE = os.path.join(ROOT, "schema", "acl_schema.sql")


def read_statements(path):
    """The source file as (section, comments, sql) triples, in order.

    A `;` at end of line ends a statement; `-- @section <name>` starts a section. `schema` is the
    tables as they are now, `migrations` only what an older catalog is missing - which is why a
    hand-applied schema needs the first section and none of the second.
    """
    statements = []
    comments = []
    buffer = ""
    section = "schema"
    seen_sql = False
    for line in open(path):
        stripped = line.strip()
        if not stripped:
            # a blank line ends the file's own header block; comments before the first statement
            # describe the file, not the statement that happens to follow
            if not seen_sql:
                comments = []
            continue
        if stripped.startswith("-- @section "):
            section = stripped[len("-- @section ") :].strip()
            comments = []
            continue
        if stripped.startswith("-- @seed "):
            # a marker the seed statements are generated in place of (spec 072)
            statements.append((section, comments, "@seed " + stripped[len("-- @seed ") :].strip()))
            comments = []
            seen_sql = True
            continue
        if stripped.startswith("--"):
            if not buffer:
                comments.append(stripped[2:].strip())
            continue
        seen_sql = True
        buffer += (" " if buffer else "") + stripped
        if buffer.endswith(";"):
            statements.append((section, comments, buffer[:-1]))
            comments = []
            buffer = ""
    if buffer:
        raise SystemExit("gen_schema: unterminated statement: " + buffer[:60])
    return statements


SEED_DIR = os.path.join(ROOT, "schema", "function_categories")
SEED_CHUNK = 150  # rows per INSERT: a C++ string literal stays well under MSVC's 16 KB per piece


def sql_literal(text):
    return "'" + text.replace("'", "''") + "'"


def read_seed():
    """The shipped function categories (spec 072) as (categories, members, auto) from
    schema/function_categories/: categories.txt is `name<TAB>auto|grant<TAB>comment`, <name>.txt one
    member per line as `[database.schema.]name [TABLE]` (default system.main, default kind scalar)."""
    categories = []
    members = []
    auto = []
    for line in open(os.path.join(SEED_DIR, "categories.txt")):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 3 or parts[1] not in ("auto", "grant"):
            raise SystemExit("gen_schema: bad categories.txt line: " + line)
        name, mode, comment = parts
        categories.append((name, comment))
        if mode == "auto":
            auto.append(name)
        seen = set()
        for member in open(os.path.join(SEED_DIR, name + ".txt")):
            member = member.strip()
            if not member or member.startswith("#"):
                continue
            # a name with spaces (an operator such as IS DISTINCT FROM) is written double-quoted
            quoted = re.match(r'^"([^"]+)"(\s+TABLE)?$', member, re.IGNORECASE)
            if quoted:
                words = [quoted.group(1)] + (["TABLE"] if quoted.group(2) else [])
            else:
                words = member.split()
            kind = "scalar"
            if len(words) == 2 and words[1].upper() == "TABLE":
                kind = "table"
            elif len(words) != 1:
                raise SystemExit("gen_schema: bad member in %s.txt: %s" % (name, member))
            path = words[0].split(".") if not quoted else [words[0]]
            if len(path) == 1:
                database, schema, fname = "system", "main", path[0]
            elif len(path) == 3:
                database, schema, fname = path
            else:
                raise SystemExit("gen_schema: a member is bare or database.schema.name: " + member)
            key = (database, schema, fname.lower(), kind)
            if key in seen:
                raise SystemExit("gen_schema: %s.txt lists %s twice" % (name, member))
            seen.add(key)
            members.append((name,) + key)
    return categories, members, auto


def seed_statements():
    """The seed as statements, placeholders intact: guarded by the `function_seed` stamp in meta so a
    re-run of the schema over a seeded catalog inserts nothing (what the operator removed stays
    removed), and stamped last."""
    categories, members, auto = read_seed()
    guard = [("sql", " WHERE NOT EXISTS (SELECT 1 FROM "), ("table", "meta"), ("sql", " WHERE \"key\" = 'function_seed')")]
    out = []

    def insert(table, columns, rows):
        for start in range(0, len(rows), SEED_CHUNK):
            values = ", ".join("(" + ", ".join(cells) + ")" for cells in rows[start : start + SEED_CHUNK])
            named = ", ".join('"%s"' % c for c in columns)
            # the columns named: a column a later step appends (function_grants.context, spec 207) takes its default
            out.append(
                [("sql", "INSERT INTO "), ("table", table)]
                + [("sql", "(%s) SELECT * FROM (VALUES %s) AS v(%s)" % (named, values, named))]
                + guard
            )

    insert("function_categories", ("category", "comment", "builtin"),
           [(sql_literal(n), sql_literal(c), "true") for n, c in categories])
    insert("function_category_members", ("category", "database", "schema", "name", "kind"),
           [tuple(sql_literal(x) for x in m) for m in members])
    insert("function_grants", ("role", "category", "database", "schema", "name", "kind", "allowed"),
           [("''", sql_literal(n), "''", "''", "''", "''", "true") for n in auto])
    out.append([("sql", "INSERT INTO "), ("table", "meta"), ("sql", " SELECT 'function_seed', '1'")] + guard)
    return out


def expand_seed(statements):
    """Replace the `@seed` marker with the generated statements, keeping its section and comments."""
    expanded = []
    for section, comments, sql in statements:
        if sql.startswith("@seed "):
            if sql != "@seed function_categories":
                raise SystemExit("gen_schema: unknown seed marker: " + sql)
            for index, generated in enumerate(seed_statements()):
                expanded.append((section, comments if index == 0 else [], generated))
            continue
        expanded.append((section, comments, parts_of(sql)))
    return expanded


def schema_version(statements):
    """The version the schema stamps into `meta` - the one statement that says what this shape is."""
    for _, _, parts in statements:
        found = re.search(r"'schema_version', '(\d+)'", marked(parts))
        if found:
            return int(found.group(1))
    raise SystemExit("gen_schema: the schema does not stamp a schema_version")


def cpp_literal(text):
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


# spec 196: a statement is carried as parts - SQL as written, the schema, a table (by name), the key-column type - so
# the extension joins them for the catalog it initialises and searches no text. The hand-written statements (the
# source file, the migration steps) mark them with `<schema>`, `<table>` and ACL_KEY_TEXT; this is their one reader.
PLACEHOLDER = re.compile(r"(<[a-z_]+>|ACL_KEY_TEXT)")


def parts_of(sql):
    """A hand-written statement's text as its parts."""
    parts = []
    for piece in PLACEHOLDER.split(sql):
        if not piece:
            continue
        if piece == "ACL_KEY_TEXT":
            parts.append(("key", ""))
        elif PLACEHOLDER.fullmatch(piece):
            name = piece[1:-1]
            parts.append(("schema", "") if name == "schema" else ("table", name))
        else:
            parts.append(("sql", piece))
    return parts


def render(parts, schema, table, key):
    """The parts as one text: `schema` / `table(name)` / `key` say how each placeholder part is spelled."""
    return "".join(
        text if kind == "sql" else schema if kind == "schema" else table(text) if kind == "table" else key
        for kind, text in parts
    )


def marked(parts):
    """The parts as the hand-written statements mark them - what the checks below read."""
    return render(parts, "<schema>", lambda name: "<%s>" % name, "ACL_KEY_TEXT")


def resolved(parts):
    """The parts as a hand-applied file spells them: the schema `acl` of whatever database the file is run
    against, a key column plain VARCHAR."""
    return render(parts, "acl", lambda name: 'acl."%s"' % name, "VARCHAR")


def cpp_parts(name, parts):
    kinds = {"sql": "SQL", "schema": "SCHEMA", "table": "TABLE", "key": "KEY_TYPE"}
    return "static const AclSchemaPart %s[] = {%s};" % (
        name,
        ", ".join("{AclSchemaPart::Kind::%s, %s}" % (kinds[kind], cpp_literal(text)) for kind, text in parts),
    )


def key_columns(sql):
    """A step's CREATE TABLE as the extension applies it: its primary-key columns written as ACL_KEY_TEXT,
    which the runner turns into the key type the catalog's kind needs (spec 033 - SQL Server cannot index
    NVARCHAR(MAX)). The step files stay plain VARCHAR, so an operator applies them by hand as they are."""
    match = re.match(r'(CREATE TABLE (?:IF NOT EXISTS )?<[a-z_]+>\()(.*), PRIMARY KEY \(([^)]*)\)\)$', sql)
    if not match:
        return sql
    keys = [k.strip() for k in match.group(3).split(",")]
    columns = match.group(2)
    for key in keys:
        columns = re.sub(r'(%s) VARCHAR\b' % re.escape(key), r"\1 ACL_KEY_TEXT", columns)
    return match.group(1) + columns + ", PRIMARY KEY (" + match.group(3) + "))"


def read_migrations():
    """spec 094: every step of schema/migrations/ as (version, min_reader, statements), the names
    turned back into placeholders (`acl."meta"` -> `<meta>`) so the extension applies a step to
    whatever database and schema holds the catalog. `-- min_reader: <n>` in a step's header is the
    oldest build that may still read a catalog the step produced - declared by the step's author,
    because only the author knows whether an older build ignoring the step can admit more."""
    steps = []
    for name in sorted(os.listdir(MIGRATIONS), key=lambda n: int(n[1:-4]) if re.match(r"v\d+\.sql$", n) else -1):
        match = re.match(r"v(\d+)\.sql$", name)
        if not match:
            continue
        version = int(match.group(1))
        path = os.path.join(MIGRATIONS, name)
        text = open(path).read()
        declared = re.search(r"^-- min_reader: (\d+)", text, re.MULTILINE)
        if not declared:
            raise SystemExit("gen_schema: %s declares no `-- min_reader: <n>` (spec 094)" % name)
        min_reader = int(declared.group(1))
        if min_reader > version:
            raise SystemExit("gen_schema: %s declares min_reader %d above its own version" % (name, min_reader))
        body = []
        for _, _, sql in read_statements(path):
            body.append(parts_of(key_columns(re.sub(r'acl\."([a-z_]+)"', r"<\1>", sql))))
        steps.append((version, min_reader, body))
    return steps


def write_header(statements):
    out = [
        "// Generated by scripts/gen_schema.py from schema/policy_schema.sql - do not edit.",
        "// Edit the .sql file and run `make schema` (spec 034).",
        "",
        "#pragma once",
        "",
        "#include <cstdint>",
        "",
        "namespace duckdb {",
        "namespace acl {",
        "",
        "//! spec 196: one part of a statement - SQL as written, or what the catalog being initialised names: its",
        "//! schema, a table of it (`text` the table's name), the key-column type its kind needs (spec 033)",
        "struct AclSchemaPart {",
        "\tenum class Kind : uint8_t { SQL, SCHEMA, TABLE, KEY_TYPE };",
        "\tKind kind;",
        "\tconst char *text;",
        "};",
        "",
        "//! A statement: its parts, in order",
        "struct AclSchemaStatement {",
        "\tconst AclSchemaPart *parts;",
        "\tint count;",
        "};",
        "",
        # A DDL statement does not wrap: reflowing it would only make the generated file disagree with
        # the .sql it came from, so the formatter is told to leave the tables alone rather than the
        # column limit relaxed for the whole file.
        "// clang-format off",
    ]
    for index, (_, _, parts) in enumerate(statements):
        out.append(cpp_parts("ACL_SCHEMA_SQL_%d" % index, parts))
    out.append("//! The managed schema, in the order it must be applied.")
    out.append("static const AclSchemaStatement ACL_SCHEMA_SQL[] = {")
    for index, (_, _, parts) in enumerate(statements):
        out.append("    {ACL_SCHEMA_SQL_%d, %d}," % (index, len(parts)))
    version = schema_version(statements)
    out += [
        "};",
        "// clang-format on",
        "",
        "//! The version this schema is. A catalog carries its own in `meta`, and a build refuses one",
        "//! that does not match: the migration contract rests on the two being comparable (spec 034).",
        "static constexpr int ACL_SCHEMA_VERSION = %d;" % version,]
    steps = read_migrations()
    current = [m for v, m, _ in steps if v == version]
    min_reader = current[0] if current else version
    declared = re.search(r"'min_reader_version', '(\d+)'", "\n".join(marked(parts) for _, _, parts in statements))
    if not declared or int(declared.group(1)) != min_reader:
        raise SystemExit("gen_schema: policy_schema.sql stamps min_reader_version %s, the latest step declares %d"
                         % (declared.group(1) if declared else "nothing", min_reader))
    out += [
        "//! spec 094: the oldest build that may read a catalog of this version - it serves from it and",
        "//! refuses every write. What the latest step in schema/migrations/ declares.",
        "static constexpr int ACL_SCHEMA_MIN_READER = %d;" % min_reader,
        "",
        "//! spec 094: the migration steps, embedded, so a node of this build can take an older catalog to",
        "//! its own version (acl_migrate_catalog). Parts as in ACL_SCHEMA_SQL.",
        "struct AclSchemaStep {",
        "\tint version;",
        "\tint min_reader;",
        "\tconst AclSchemaStatement *statements;",
        "\tint count;",
        "};",
        "// clang-format off",
    ]
    for v, m, body in steps:
        for index, parts in enumerate(body):
            out.append(cpp_parts("ACL_SCHEMA_STEP_%d_%d" % (v, index), parts))
        out.append("static const AclSchemaStatement ACL_SCHEMA_STEP_%d[] = {" % v)
        for index, parts in enumerate(body):
            out.append("    {ACL_SCHEMA_STEP_%d_%d, %d}," % (v, index, len(parts)))
        out.append("};")
    out.append("static const AclSchemaStep ACL_SCHEMA_STEPS[] = {")
    for v, m, body in steps:
        out.append("    {%d, %d, ACL_SCHEMA_STEP_%d, %d}," % (v, m, v, len(body)))
    out += ["};", "// clang-format on"]
    out += [
        "",
        "} // namespace acl",
        "} // namespace duckdb",
        "",
    ]
    open(HEADER, "w").write("\n".join(out))


def write_appliable(statements):
    lines = [
        "-- duckdb-acl policy schema (spec 006), generated from schema/policy_schema.sql.",
        "-- Do not edit: run `make schema` after changing the source (spec 034).",
        "--",
        "-- duckdb dialect, ready to run as it stands: it creates the schema `acl` in the database you",
        "-- run it against, which is what `acl_use_db('<db>', 'acl', true)` would have created. Pass the",
        "-- same schema name to acl_use_db afterwards, with init disabled, and the extension will use it.",
        "--",
        "-- It is the schema as it stands - the migrations the extension also carries are for catalogs",
        "-- an older version created, and a schema applied from here needs none of them.",
        "--",
        "-- For another engine, translate it - the SQL is plain, and a translator (sqlglot and friends)",
        "-- handles it. Two things a target may need changing:",
        "--   * a key column (VARCHAR below, ACL_KEY_TEXT in the source) is indexed, so SQL Server needs",
        "--     it bounded - NVARCHAR(255) rather than NVARCHAR(MAX), which cannot carry an index;",
        "--   * `IF NOT EXISTS` on CREATE TABLE / ADD COLUMN is not universal - T-SQL guards instead.",
        "",
    ]
    for section, comments, parts in statements:
        for comment in comments:
            lines.append("-- " + comment)
        lines.append(resolved(parts) + ";")
        lines.append("")
    open(APPLIABLE, "w").write("\n".join(lines))


MIGRATIONS = os.path.join(ROOT, "schema", "migrations")
SEED_HEADER = os.path.join(ROOT, "src", "acl_function_seed.hpp")


def write_seed_header():
    """The seed as C++ data (spec 072): what the in-memory store starts from, and what a function-driver
    source without the category slots falls back to - the same rows the schema seeds."""
    categories, members, auto = read_seed()
    auto_set = set(auto)
    out = [
        "// Generated by scripts/gen_schema.py from schema/function_categories/ - do not edit.",
        "// Edit the category files and run `make schema` (spec 072).",
        "",
        "#pragma once",
        "",
        "namespace duckdb {",
        "namespace acl {",
        "",
        "//! One shipped category: its name, comment, and whether every role holds it from the start",
        "struct FunctionSeedCategory {",
        "\tconst char *name;",
        "\tconst char *comment;",
        "\tbool auto_granted;",
        "};",
        "",
        "//! One shipped member: category, then the key (database, schema, name, kind)",
        "struct FunctionSeedMember {",
        "\tconst char *category;",
        "\tconst char *database;",
        "\tconst char *schema;",
        "\tconst char *name;",
        "\tconst char *kind;",
        "};",
        "",
        "// clang-format off",
        "static const FunctionSeedCategory ACL_FUNCTION_SEED_CATEGORIES[] = {",
    ]
    for name, comment in categories:
        out.append("    {%s, %s, %s}," % (cpp_literal(name), cpp_literal(comment), "true" if name in auto_set else "false"))
    out += ["};", "", "static const FunctionSeedMember ACL_FUNCTION_SEED_MEMBERS[] = {"]
    for category, database, schema, fname, kind in members:
        out.append("    {%s, %s, %s, %s, %s}," % tuple(cpp_literal(x) for x in (category, database, schema, fname, kind)))
    out += ["};", "// clang-format on", "", "} // namespace acl", "} // namespace duckdb", ""]
    open(SEED_HEADER, "w").write("\n".join(out))


def refresh_migration_seed(statements):
    """A migration step that carries the seed marks the region `-- @seed-begin` ... `-- @seed-end`;
    the region is rewritten with the current seed, names resolved, so the step a v13 catalog takes
    and a fresh v14 catalog end up with the same rows (spec 072)."""
    for name in sorted(os.listdir(MIGRATIONS)):
        path = os.path.join(MIGRATIONS, name)
        if not name.endswith(".sql"):
            continue
        text = open(path).read()
        begin = text.find("-- @seed-begin\n")
        end = text.find("-- @seed-end")
        if begin < 0 or end < 0:
            continue
        body = "\n".join(resolved(parts) + ";" for parts in seed_statements())
        open(path, "w").write(text[: begin + len("-- @seed-begin\n")] + body + "\n" + text[end:])


def main():
    statements = expand_seed(read_statements(SOURCE))
    # the seed region of a step first: the header embeds the steps as they are on disk, so a seed change took a
    # second `make schema` to reach it (spec 185, found by CI's schema-check)
    refresh_migration_seed(statements)
    write_header(statements)
    write_appliable(statements)
    write_seed_header()
    print("gen_schema: %d statements -> acl_schema_sql.hpp + acl_schema.sql (+ acl_function_seed.hpp)" % len(statements))


if __name__ == "__main__":
    sys.exit(main())
