# Spec 224: a listing costs its page

- **Status**: draft
- **Date**: 2026-12-19
- **Author**: the owner's ask (a service walks a user's catalog of 200,000 objects with ordinary statements: "the LIMIT
  must cut where it can"), Claude
- **Builds on**: specs 119 (metadata at scale: `ListingScope`, the per-source readers), 121 (a tool's tree within
  budget: 250-500 ms an expansion), 147 (a big virtual catalog), 203 / 205 (the chunks; a listing judges by the
  resolver's rule), 223 (a service's pool acting for its users - the reason the walks now come from agents);
  acl-clients spec 018

## Summary

A service (the MCP server for agents) walks a user's catalog with ordinary statements, one level at a time: the
schemas of a catalog, the tables of a schema, with `ORDER BY name LIMIT 100` and a name bound for the next page. Today
the node computes the whole narrowed scope and cuts the page off at the end, so a level costs what the scope holds,
not what the page holds; and a scope that names only a catalog costs more than no scope at all. This spec makes a
level cost its page: A - no physical key is a literal of the listing's SQL any more, and `duckdb_functions()` takes a
scope at all; B - a simple level statement is answered by a lazy producer in name order, which its LIMIT stops (duckdb
pulls a table function a chunk at a time).

## Problem

Measured 2026-12-19 on 83ba6e2 (`test/bench/limit_scale*.py`, warm median, one CLI process, ms):

| a live alias schema over N tables (one source, 1 role) | 1,000 | 10,000 | 50,000 |
| --- | --- | --- | --- |
| the schema's tables, whole | 32 | 30 | 101 |
| the same, `ORDER BY table_name LIMIT 100` | 33 | 30 | 96 |

| 20,000 virtual tables in 10 schemas, 100 roles in the policy | 1 role | 100 roles |
| --- | --- | --- |
| `information_schema.tables`, no WHERE | 58 | 57 |
| the same, `ORDER BY table_name LIMIT 100` | 49 | 52 |
| `WHERE table_catalog = 'c' LIMIT 100` | **220** | **222** |
| `… AND table_name LIKE '%123%' LIMIT 100` | **210** | **221** |
| one schema (2,000) | 74 | 65 |
| the same, `ORDER BY table_name LIMIT 100` | 75 | 62 |
| a table's columns / the catalog's schemas | 41 / 39 | 38 / 37 |

| 200,000 virtual tables in 10 schemas (20,000 each), 100 roles in the policy | 1 role | 100 roles (first) |
| --- | --- | --- |
| `information_schema.tables`, no WHERE | 408 | 359 (1,399) |
| the same, `ORDER BY table_name LIMIT 100` | 343 | 333 (1,399) |
| `WHERE table_catalog = 'c' LIMIT 100` | **2,423** (RSS +2.5 GiB) | **2,239** (2,685) |
| `… AND table_name LIKE '%123%' LIMIT 100` | **2,233** | **2,132** (2,664) |
| one schema (20,000) | 317 | 336 (528) |
| the same, `ORDER BY table_name LIMIT 100` | 351 | 315 (521) |
| a table's columns | 81 | 81 (269) |
| the catalog's 10 schemas (`schemata`) | 219 | 217 (1,336) |

Spec 121's budget is 250-500 ms an expansion: at 200,000 a catalog scope is five times over it and holds 2.5 GiB more,
a schema of 20,000 sits at its edge whatever the LIMIT, and ten schema names cost 0.2 s (1.3 s cold) because the
schemata surface is the DISTINCT of every object's schema.

1. **A LIMIT saves nothing.** The producers (`acl_principal_objects`, `acl_principal_aliases`, the physical readers)
   emit the scope whole and unordered - `acl_principal_objects` walks every name of the policy (an `unordered_map`)
   even when narrowed - and the generated SQL joins, filters and unions it before the statement's own ORDER BY / LIMIT
   run on top. Linear past 10,000: a schema of 20,000 or a catalog of 200,000 is over spec 121's budget.
2. **A catalog scope costs four times no scope.** With ANY scope a relation's physical object is read by its own key
   (`MetadataListingSql`: `add_key(narrowed ? parts : {db, schema})`), and the keys are spliced into the SQL as a
   list of literals - 20,000 of them, for a scope that names only the catalog, in the sources list and again in the
   unread list. Without a scope a relation's schema is read once.

## Design

### A. No physical key is a literal of the listing's SQL

The keys stay what spec 119 §2 makes them - a relation's object when the scope narrows, else its schema; a live
alias's schema, or the tables the scope names - but the SQL no longer carries them. `CatalogBackend::ListingSourceKeys
(scope)` computes them (the same policy reads `MetadataListingSql` made) and keeps them in the object cache per version
and scope (`acl_listing_keys`); the listing's SQL calls the readers with the scope and a part -
`acl_physical_tables / _columns / _unread(catalogs, schemas, tables, 'sources' | 'aliases' | 'declared')`, an overload
beside the keys form - and each reader's bind asks the backend. The scope is a handful of names; the keys can be
200,000. Reading a narrowed schema by its objects stays (a virtual schema of 300 relations over a physical schema of
200,000 tables reads 300); what goes is the text: parsed and bound once per statement, 200,000 literals were the
seconds and the gigabytes. The alias schemas' tags (`acl_physical_schemas`) keep their literal list - one key a live
alias.

### A2. `duckdb_functions()` takes a scope

No scope reached the functions listing (`ScopeOf` mapped no column for it): a principal's `duckdb_functions()` was
(a) duckdb's own rows filtered by every key the gate admits and (b) every virtual function a call of the principal
reaches, built as rows on each listing whatever the WHERE asked - so `acl_metadata_max_rows` refused a schema's
functions in a big catalog. Now its `database_name` / `schema_name` (a path, as displayed) / `function_name` narrow it as
they narrow the relations (`ScopeOf`, the first constant `=` / `IN` / exact LIKE each): (a)'s keys outside the scope are
left out of the listing's key list (a scope naming a virtual catalog keeps none), and (b)'s rows are built only inside
it - `acl_principal_function_rows(roles, quack, columns, catalogs, schemas, names)`, an overload beside the unscoped
form, judged by `InScope` (a schema takes its descendants, a superset the WHERE above cuts). The callable set itself is
still built whole once per role set and version (spec 147's `acl_callable`, its TTL): a warm listing costs the scope, a
role set's first costs the catalog - a scoped build of it is B's.

### B. A simple level statement is answered by a lazy producer, and its LIMIT stops it

A duckdb table function is pulled: it fills one chunk per call and is called again only while its consumer wants more.
A streaming LIMIT stops wanting once it has its rows - so a producer that computes a chunk only when asked for it costs
the page, with no count passed to it. Two things stand between that and today's listing, and B removes both for one
shape of statement:

- **The listing's SQL is blocking**: MATERIALIZED CTEs, hash joins, DISTINCT and the union of parts read their inputs
  whole. For the shape below the listing is ONE lazy producer per surface that does in C++ what that SQL does - judges
  every row by the resolver's rule (`SchemaCaps`, `CapsJudge`, the caps `'{}'` hidden), drops what the listing drops (a
  relation whose physical object is missing unless its source is unread - `LookupPhysical`, one `GetEntry`; a live
  alias's table under `alias_rows` and the relation-shadowing rule), merges the parts (relations, views, live aliases'
  tables, the platform's objects, the session's temps) in name order - and the SQL above it is a projection.
- **`ORDER BY name LIMIT k` is a Top-N**, which reads everything to choose k. The producer emits in the surface's name
  order (catalog, schema, name as displayed, byte order - what duckdb's ORDER BY gives), single-threaded, so the
  rewriter drops an ORDER BY that order already satisfies and the LIMIT streams. Under `preserve_insertion_order =
  false` (an operator's setting) the ORDER BY stays and the statement takes today's path.

**Which statements.** The rewriter sees the enclosing SELECT's modifiers where it sees its WHERE
(`RewriteSelectNode`: `listing_where`). The lazy producer answers only a statement of exactly this shape - anything
else keeps today's path, so B is only ever an optimisation of an answer that stays the same:

- one surface in FROM - `information_schema.schemata` / `.tables`, `duckdb_schemas()`, `duckdb_tables()`,
  `duckdb_views()`, `duckdb_functions()` (the columns surfaces multiply rows per table - later);
- a WHERE of conjuncts the scope consumes exactly (catalog / schema / name `=` or `IN`), plus at most one name bound
  (`table_name > '<constant>'`, where the producer starts) and one name prefix (`starts_with(table_name, '<constant>')`
  / `LIKE '<constant>%'`, where it starts and stops);
- no GROUP BY, HAVING, aggregate, window, QUALIFY, DISTINCT; no set operation around it;
- an ORDER BY that is absent or exactly the surface's name order, ascending;
- a LIMIT (and OFFSET) that is a constant.

**Schemas walk schemas.** `schemata` / `duckdb_schemas()` are today the DISTINCT of every visible object's schema (and
its ancestors): ten schema names over 200,000 objects cost 0.2 s. The lazy producer walks the schemas themselves in
name order - a schema is shown when the scope's chunks give it a live alias, a function, or ONE visible object under
it (the walk of a schema stops at the first) - so a schema level costs its schemas, not their objects.

**How it walks.** The scope's names come from the names chunk (spec 203), sorted once per version and kept beside it
(weighed in the pool, as every listing cache is); a live alias's from its source's catalog (`Scan` - a scanner may load
its catalog whole; what is saved is acl's work per table after it), sorted per statement. A chunk is duckdb's (2,048
rows): a page of 100 costs one chunk's names judged. Nothing of the page - the bound, the LIMIT - is part of a cache
key or of the SQL text the template cache keeps.

**Guard.** `acl_metadata_max_rows` wraps today's listing with a window (`count(*) OVER ()`), itself blocking: the lazy
producer counts the rows it emits and refuses past the limit instead, so the guard still bounds what a statement
computes - now the page, not the scope.

## Enforcement & security

B changes which rows are computed, never which rows are visible: every row the producer gives is judged by the same
rule as today's listing (the same chunks, `SchemaCaps`, `CapsJudge`), and the outer SQL still applies the statement's
whole WHERE. A statement outside the shape
takes today's path. The bound and the prefix are constants the grammar read (never a parameter: a `$1` keeps the old
path); nothing is added to the client's parameters.

## Testing

- **Parity** (`test/sql/acl_listing_page.test`): for each surface of the shape, every page (`LIMIT` 1, 7, 100;
  bounds at the first, middle, last name; prefixes; names with a dot, a quote, mixed case, a nested schema) equals the
  same rows cut from today's whole listing - over virtual relations, views, a live alias, temps, an object whose
  physical table was dropped, an unread source, a role that sees part of a schema.
- **The page is what is computed** (B's regression test - it fails without the change): with
  `acl_metadata_max_rows = 3000` and a schema of 10,000 tables, `… ORDER BY table_name LIMIT 100` is refused today (the
  guard counts the scope) and answers after B (one chunk of 2,048 computed); the same for a schema's functions.
- **The functions' scope** (A2's regression test, `test/sql/acl_listing_functions_scope.test`): 80 virtual functions
  in two schemas, `acl_metadata_max_rows = 50`: a schema's 40 answer (refused without A2 - every admitted builtin and all
  80 were counted), a function by name, a builtin by name; the catalog's 80 and the unscoped listing still refused; the
  scoped rows equal the unscoped ones.
- **No key in the SQL** (A's regression test, `test/cpp/test_acl_listing_keys.cpp`): a catalog scope over 300
  relations - its listing's SQL names no relation's key, the backend gives the readers all 300; a table scope reads that
  table; the rows of every scope are the listing's. It fails with the keys spliced back.
- **Shapes that keep the old path**: a join, a GROUP BY, an OR, a `$1` limit, an ORDER BY on another column - same
  rows as before, and refused under the small `acl_metadata_max_rows` exactly as before.
- **Bench**: `test/bench/limit_scale.py` / `limit_scale_virtual.py` (in the repo with this spec) at 20,000 and 200,000,
  before and after, recorded in As built; Flight, under `x-acl-act-as`, as acl-clients' pool sends it.

## Alternatives considered

- **A count passed into today's producers, the drops left in the SQL above**: a page could come back short while more
  rows exist - a client paging by "fewer than asked means the end" stops early. Wrong answers, refused. With the drops
  in the producer a count is not needed at all: the LIMIT stops the pull (the owner's point, 2026-12-19).
- **Streaming today's listing SQL as it is**: its CTEs, joins, DISTINCT and unions are blocking by nature; the shape B
  answers is the one a level walk sends, and the rest keeps the SQL it has.
- **An API of our own for navigation** (functions answering a page): the owner preferred ordinary statements - every
  tool already speaks them, and the node keeps one listing rule.

## Open questions

- The columns surfaces: a page of whole tables (their columns all) under `ORDER BY table_name, ordinal_position` - a
  later step, if a measurement asks.
