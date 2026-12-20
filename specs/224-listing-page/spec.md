# Spec 224: a listing costs its page

- **Status**: implemented - A, A2 (PR #401); B for `information_schema.tables` (PR #402; the schemas level, the other
  surfaces and `duckdb_functions()` later, each measured first); C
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
scope at all; B - a simple level statement's page is walked in name order on the policy's chunks, the walk stopping at
the page, and the listing builds only those names' rows.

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
(scope)` computes them (the same policy reads `MetadataListingSql` made) and keeps them in the object cache per version,
objects' generation and scope (`acl_listing_keys`: a targeted write of a relation or a catalog - spec 220 - keeps the
epoch and moves the generation; a role's write never changes a key); the listing's SQL calls the readers with the scope and a part -
`acl_physical_tables / _columns / _unread(catalogs, schemas, tables, 'sources' | 'aliases' | 'declared')`, an overload
beside the keys form - and each reader's bind asks the backend. The scope is a handful of names; the keys can be
200,000. Reading a narrowed schema by its objects stays (a virtual schema of 300 relations over a physical schema of
200,000 tables reads 300); what goes is the text: parsed and bound once per statement, 200,000 literals were the
seconds and the gigabytes. And a physical schema that more than 50,000 relations of the scope read is read as a schema
(`LISTING_OBJECT_KEYS_MAX`): one lookup costs about three scanned entries (measured: 200,000 lookups 0.98 s, a scan of
200,000 0.30 s), so a catalog scope over a big source scans it, a schema of 20,000 still looks its objects up. The alias schemas' tags (`acl_physical_schemas`) keep their literal list - one key a live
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

### B. A simple level statement's page is walked on the chunks, and the walk stops at the page

A listing's visible objects are judged today by `acl_principal_objects`: every name of the version visited (an
unordered map), each judged for the role set (`SchemaCaps`, `CapsJudge` on the role chunks), the result kept per role
set and scope - so a role set's first listing at a version pays the scope, and a LIMIT saves nothing. The role chunks
already make the judgment cheap and shared (specs 203 / 205 / 220: a role's chunk per role and generation, composed per
role set when asked); what is missing is ORDER. B reuses that approach (the owner's point, 2026-12-19):

- **The names in order, per schema**: a schema's relations sorted by the names a listing displays (catalog, schema,
  name - byte order, duckdb's ORDER BY on VARCHAR), kept in the object cache per schema and its generation (a write in
  another schema keeps it, spec 220's targeted changes) and shared by every role set.
- **Phase 1, the walk** (C++, when the listing's producers run): from the statement's start - its schema, its name
  bound (`table_name > '<constant>'`) or prefix - the sorted names are visited in order, each judged by the same rule
  on the role set's chunks (the judgment `BuildListingObjectRows` makes, taken out of its loop) and by the drop the
  listing makes (a relation whose physical object is missing and whose source is readable is not listed; a view always
  is), until `limit + offset` names are listed. That is the early stop: a page costs its names plus the invisible ones
  skipped. It runs at execution, not at rewrite (the review of the first build): the rewriter hands the producers the
  page's request - its constants - and the first producer to run walks it, once an execution, in the statement's own
  transaction; so a prepared statement (duckdb does not bind it again) walks again at each execution, and the drop is
  judged in the snapshot the listing's reader reads.
- **Phase 2, the rows**: the producers that narrow by tables (`acl_principal_objects`, the readers' sources and
  declared lists) narrow by exactly those names, and today's listing SQL builds their rows with everything the listing
  carries (the physical facts, the marks, the comment); the statement's own WHERE, ORDER BY and LIMIT stay above it. The
  answer is today's: the relations' true first rows are among the walked names, and a row the walk did not name sorts
  after them.

**Which statements.** The rewriter sees the enclosing SELECT's modifiers where it sees its WHERE
(`RewriteSelectNode`: `listing_where`). The walk answers only a statement of exactly this shape - anything else keeps
today's path:

- one surface in FROM: `information_schema.tables` (the schemas level, the other surfaces and `duckdb_functions()`
  later - each measured first);
- a WHERE of exactly one virtual catalog, at most one schema, plus at most one name bound and one `LIKE '<p>%'` prefix,
  every conjunct of it understood (never a function by its name: a virtual `starts_with` of the session's catalog takes
  a bare call first);
- a select list of columns (no aggregate, no window), no GROUP BY, HAVING, QUALIFY, DISTINCT;
- an ORDER BY of the surface's order over the columns the WHERE does not fix, ascending (without one any rows answer,
  and the whole listing's natural order stays the answer);
- a constant LIMIT (and OFFSET);
- no live alias in the scope (an alias's tables are its source's names, read by its `Scan` - today's path, measured
  inside the budget), no `default_collation` on the node (the order would not be byte order).

### C. A scope that names its tables' schema and name finds them by name

B left a new page paying for every relation of the version twice: `ListingSourceKeys` asks the store for the scope's
physical objects with a query that folds the parent and the leaf of every relation's name, and
`BuildListingObjectRows` visits every name of the index to keep the scope's. A table's columns - a tool's most common
expansion - pays the same. When the scope names a schema and a name (a catalog too, or not), the relations are the
names index's own keys - the schema's key and the name's part, a flat name for `main` - so both look them up instead:
the producers' rows visit those relations, and the keys come from their object chunks (the resolver's, kept per
object in the object cache - weighed into the buffer pool, evicted as any chunk). A page narrows its scope to the schemas its names sit in as well (a catalog-wide page names no schema), so
every page is such a scope. Any other scope, or chunks read past the adopted version, keeps the store's query
(`acl.policy.cache_loads{listing_keys}` counts it).

A schema's descendants are not looked up: the scope's schema narrows the surfaces that show a relation under its own
schema (`ScopeOf`), so a nested `a.b.t` never answers `table_schema = 'a'`; the unnamed scopes keep them (a schemata
listing shows a schema that only holds a nested one).

## Enforcement & security

B changes which rows are computed, never which rows are visible: every name the walk takes is judged by the same rule
as today's listing (the same chunks, `SchemaCaps`, `CapsJudge`), its rows are today's listing's, and the statement's
whole WHERE still applies above them. A statement outside the shape
takes today's path. The bound and the prefix are constants the grammar read (never a parameter: a `$1` keeps the old
path); nothing is added to the client's parameters.

## Testing

- **Parity** (`test/sql/acl_listing_page.test`): for each surface of the shape, every page (`LIMIT` 1, 7, 100;
  bounds at the first, middle, last name; prefixes; names with a dot, a quote, mixed case, a nested schema) equals the
  same rows cut from today's whole listing - over virtual relations, views, a live alias, temps, an object whose
  physical table was dropped, an unread source, a role that sees part of a schema.
- **The page is what is computed** (B's regression test - it fails without the change): with
  `acl_metadata_max_rows = 1000` and a schema of 5,000 tables, `… ORDER BY table_name LIMIT 100` is refused today (the
  guard counts the scope) and answers after B (the listing narrowed to the page's 100 names).
- **The functions' scope** (A2's regression test, `test/sql/acl_listing_functions_scope.test`): 80 virtual functions
  in two schemas, `acl_metadata_max_rows = 50`: a schema's 40 answer (refused without A2 - every admitted builtin and all
  80 were counted), a function by name, a builtin by name; the catalog's 80 and the unscoped listing still refused; the
  scoped rows equal the unscoped ones.
- **No key in the SQL** (A's regression test, `test/cpp/test_acl_listing_keys.cpp`): a catalog scope over 300
  relations - its listing's SQL names no relation's key, the backend gives the readers all 300; a table scope reads that
  table; the rows of every scope are the listing's. It fails with the keys spliced back.
- **A write after a listing** (the same file): a relation created after a catalog-scoped listing is listed by the next
  one and its key read, a dropped one is not - a targeted write keeps the epoch, so a key kept per epoch alone served the
  old keys (it fails without the objects' generation in the key).
- **A named scope** (C's regression test, `test/sql/acl_listing_named.test`): a table's columns named by schema and
  name asks the store nothing (`cache_loads{listing_keys}` - it fails with the lookup off), a schema alone asks; the
  rows equal the listing narrowed by nothing - a flat name in main, a dot, a quote, mixed case, a nested schema beside a
  one-part schema holding a dot, a descendant of the same name, two catalogs, duckdb's surfaces, a declared list whose
  source lost a column, a relation created and dropped in between. B's page parity runs through it.
- **Shapes that keep the old path**: a join, a GROUP BY, an OR, a `$1` limit, an ORDER BY on another column - same
  rows as before, and refused under the small `acl_metadata_max_rows` exactly as before.
- **Bench**: `test/bench/limit_scale.py` / `limit_scale_virtual.py` (in the repo with this spec) at 20,000 and 200,000,
  before and after, recorded in As built; Flight, under `x-acl-act-as`, as acl-clients' pool sends it.

## Alternatives considered

- **A count passed into today's producers, the drops left in the SQL above**: a page could come back short while more
  rows exist - a client paging by "fewer than asked means the end" stops early. Wrong answers, refused.
- **A lazy producer of whole rows that duckdb's LIMIT stops pulling** (the first draft): the rows would be built in C++
  - the physical facts, the marks, the four parts of the tables surface - a second copy of the listing to keep in
  parity. The walk stops the same way, on names, and the listing builds the page's rows as it does every other's.
- **An API of our own for navigation** (functions answering a page): the owner preferred ordinary statements - every
  tool already speaks them, and the node keeps one listing rule.

## Open questions

- The columns surfaces: a page of whole tables (their columns all) under `ORDER BY table_name, ordinal_position` - a
  later step, if a measurement asks.
- A suffix LIKE under the guard (`… AND table_name LIKE '%1'` answering no row instead of the refusal), seen while
  testing B: it was A's keys kept per epoch alone (fixed before #401 merged - the objects' generation in the key); on
  dcc183e every form tried (`'%1'`, `'a%1'`, `'%a%'`) is refused as it should be.

## As built (A, A2 - 2026-12-19)

200,000 virtual tables in 10 schemas over one physical schema of 200,000, 100 roles in the policy, a principal of one
role, warm median ms (`limit_scale_virtual.py`, on top of 2b5f477):

| | before | after A, A2 |
| --- | --- | --- |
| `information_schema.tables`, no WHERE | 408 | 360 |
| `WHERE table_catalog = 'c' LIMIT 100` | 2,423 (+2.5 GiB) | 359 |
| `… AND table_name LIKE '%123%' LIMIT 100` | 2,233 | 318 |
| one schema (20,000) | 317 | 117 |
| the same, `ORDER BY table_name LIMIT 100` | 351 | 110 |
| a table's columns | 81 | 31 |
| the catalog's schemas | 219 | 113 |

Every level is inside spec 121's budget at 200,000; a LIMIT still saves nothing (B), and a role set's first listing at a
version still pays its scope (100 roles: 1.4 s cold).

## As built (B - 2026-12-20)

For `information_schema.tables`, as designed, with these choices:

- **The shape** (`AclRewriter::ListingPageOf`, read off the SelectNode before its FROM is rewritten): the surface alone in
  FROM (no column aliases, AT or sample); a WHERE whose every conjunct is one `table_catalog = '<c>'` (not `system`,
  `temp`, `platform`), at most one `table_schema = '<s>'`, one `table_name > / >= '<x>'` (or the mirror) and one
  `table_name LIKE '<p>%'` (no other wildcard; duckdb's LIKE has no default escape), string constants as written - no
  function by its name (`starts_with`: a virtual scalar of the session's catalog takes the bare call first); a select
  list of the surface's columns under their own names (an ORDER BY reads a select alias first) or a plain star; no
  GROUP BY, HAVING, QUALIFY, DISTINCT, sample or CTE; an ORDER BY that, after the columns the WHERE fixes, is exactly
  the open ones in the surface's order, ascending (`ORDER_DEFAULT` only under an ascending `default_order`), NULLS
  unwritten; a constant LIMIT [OFFSET]; `default_collation` empty. Anything else is today's path - a statement without
  an ORDER BY too (any rows answer it; the whole listing's natural order stays the answer).
- **Phase 1 runs when the listing runs, not at rewrite** (the review of the first build: a prepared statement is not
  bound again, so names decided at rewrite - or at bind - answered a stale or short page after a policy write; and a
  probe on a connection of its own confirmed a physical table the client's open transaction could not see, a short
  page). The rewrite narrows the scope by the catalog and schema (a superset: what shapes the SQL there - the declared
  and unread parts - reads them) and hands `ListingScope::page` to the producers that narrow by tables -
  `acl_principal_objects` and the readers `acl_physical_tables / _columns / _unread`, each a `page` overload (a
  VARCHAR[] of the page's constants and the roles, `CatalogBackend::ListingPageArg`). The first of them to initialize
  walks it (`ResolveListingPage`, acl_platform_sources.cpp) after reading the store's version, as a listing's build
  does; `ListingPageCache` (a `ClientContextState` cleared at QueryBegin / QueryEnd, its lock held across the walk -
  duckdb initializes sources in parallel) gives every producer of the execution the same names.
- **The order, per schema.** The owner's ask (targeted invalidation, spec 220): one schema's relations in the
  listing's order (`NameOrderOf`, `acl_name_order`) - the shown catalog, schema and name computed by the listing's own
  SQL fragments (`KeyUnquoteSql`, `KeyDisplaySql`, `KeyLeafSql`), sorted by bytes; only a view or a relation over three
  physical parts (what the listing can show) - kept per epoch and `SchemaGeneration(c, s)` (`catalog_generations[c]` +
  `schema_generations[(c, s)]`, the latter bumped by an `object` change of a name in s); a catalog's schemas likewise
  (`SchemaOrderOf`, `acl_schema_order`, `CatalogObjectsGeneration`). A write in one schema reloads that schema's order
  alone; a grant reloads none (visibility is judged per execution on the role chunks); a full flush is a new epoch.
  Nothing is kept per role set.
- **The judgment** is one code: `ListingJudge` (acl_policy_chunks.cpp) is what `BuildListingObjectRows` judges each
  name by and what the walk asks of each name it visits.
- **The drop** is mirrored by `ProbeListedRelations`: the reader's lookup (`GetEntry` of the three parts) in the
  statement's transaction and through its `PhysicalReadCache` (a source that fails there is failed for the readers
  too - they skip it as the probe found it), the listing's exact join on the stored parts, an unread or detached source
  listed, a hidden database not. A name the probe cannot confirm (missing, a stored phys that is no key) is taken into
  the page but never counted. Probed in batches of the names that could make the count, then - when that came back
  short - twice what is missing, at most 256 (a schema whose physical tables are mostly gone costs a few probes).
- **The page's names** narrow the producers' tables (an empty page to `''`, a name no relation has); the guard, temps
  and the statement's WHERE / ORDER BY / LIMIT stay. A page past `LISTING_PAGE_MAX` (1,000) names, and a live alias in
  the scope (`NameOrder::alias`, `SchemaOrder::alias` - its tables are a source's), narrow nothing more: the catalog and
  schema, the whole listing's (page by the name, not by a deep OFFSET).

Measured (`limit_scale_virtual.py`, 200,000 virtual tables in 10 schemas over one physical schema, 100 roles in the
policy; warm = the same statement again in the process, ms; the before column is A's):

| | before | after B, 1 role | after B, 100 roles |
| --- | --- | --- | --- |
| one schema, `ORDER BY table_name LIMIT 100` | 110 | 22 (first 463) | 23 (first 574) |
| the next page (`AND table_name > '…'`) | ~110 (the schema's) | 21 (first 459) | 23 (first 555) |
| the catalog, `ORDER BY table_schema, table_name LIMIT 100` | ~360 (the catalog's) | 18 (first 338) | 20 (first 438) |
| `WHERE table_catalog = 'c' LIMIT 100` (no ORDER BY: today's path) | 359 | 381 | 353 |

Paging one schema in one process (1 and 100 roles alike): the first page 420 ms (its schema's order built, the
unpaged scope's keys read at rewrite), every next page by the name bound ~160 ms, the first page again 21 ms; a
catalog-wide page past a bound 280 ms. Of a new page's time the walk is under a millisecond; the rest is phase 2's
per-scope work each new page pays - `ListingSourceKeys` (~120 ms: A's relations scan with its `KeyParentSql` /
`KeyLeafSql` filters over all 200,000 rows) and `BuildListingObjectRows` (~40 ms: it visits every name of the version,
whatever the scope's tables). Both are the next step: a scope that names tables can find its relations through the
names index instead of a scan.

Tests: `acl_listing_page.test` - a page of 5,000 relations under `acl_metadata_max_rows` 1000 answers (refused
without B), and a page of the parity catalog under 10; every page (LIMIT 1, 7, 100, OFFSET; bounds at the first, a
middle, the last name and past it; prefixes; names with a dot, a quote, mixed case; a nested schema and a one-part
schema holding a dot; a view; a dropped physical table; a detached source; an expansion; a role seeing part of a
schema) equals the same rows of the whole listing (EXCEPT ALL both ways); sixteen shapes keep the whole listing
(refused under the bound) - no ORDER BY, `starts_with` among them; a virtual `starts_with` of the MAIN catalog answers
with its macro's rows; a live alias in the scope keeps the whole listing; the next page after a create, a rename, a
drop, an object grant and its revoke, a catalog grant's caps; a write in one schema reloads no other schema's order, a
grant none (`acl.policy.cache_loads{listing_order}`). `test_acl_listing_page.cpp` - a prepared page executed after a
create shows the new relation and after a drop is still full; a page inside an open transaction, after another
connection created a relation's physical table, equals the whole listing's answer in that transaction and is full.
Mutations each fail them: B off, the judgment skipped, every probe confirmed, the order keyed by the objects'
generation, no schema bump, `starts_with` read as a prefix, no ORDER BY walked, the probe on a connection of its own,
the page kept across executions.

## As built (C - 2026-12-20)

`CatalogBackend::NamedRelations` (the scope's relations from `NameIndex::relations` by key, the catalog optional) and
`NamedRelationKeys` (their sources and declared lists from `ObjectChunks`, at the adopted version; false sends
`ListingSourceKeys` to the store's query, counted as `listing_keys`); `BuildListingObjectRows` visits the named
relations alone; `WalkListingPage` / `ListingPageNames` answer the page's schemas too, and `ResolveListingPage` narrows
the producers' schemas to them.

Measured on the same 200,000 virtual tables (`limit_scale_virtual.py`'s catalog, one process, ms, 1 role / 100 roles;
before = B's build for the pages, A's for the columns - B does not touch them):

| | before | after C |
| --- | --- | --- |
| the next page of one schema (`AND table_name > '…'`, each a new page) | 154-176 | 36-43 |
| the first page of a schema | 420 / 511 | 316 / 389 |
| a catalog-wide page past a bound | 281 / 285 | 245 / 253 |
| a table's columns, each a new table (`table_schema` and `table_name`, with or without `table_catalog`) | 103-125 | 35-38 |

What a first page still pays is its unpaged scope's keys, read at rewrite (the catalog's or the schema's - one store
query each, kept per scope and the objects' generation), and the schema's order.
