---
paths:
  - "src/acl_metadata_listing.cpp"
  - "src/acl_platform_sources.cpp"
  - "src/acl_introspection.cpp"
  - "src/include/acl_introspection.hpp"
  - "test/sql/**/acl_listing_*.test"
  - "test/sql/**/acl_metadata*.test"
  - "test/sql/**/acl_show_*.test"
  - "test/sql/**/acl_tool_metadata.test"
  - "test/sql/**/acl_tree_budget.test"
  - "test/sql/**/acl_catalog_scale.test"
  - "test/sql/**/acl_column_comments.test"
  - "test/sql/**/acl_physical_tags_ducklake.test"
  - "test/sql/**/acl_introspection.test"
  - "test/cpp/test_acl_physical_tags.cpp"
  - "test/cpp/test_acl_listing_keys.cpp"
  - "test/cpp/test_acl_listing_page.cpp"
  - "test/bench/metadata_scale.py"
  - "test/bench/catalog_scale.py"
---

# Metadata listings: what a principal's catalog surfaces answer

`information_schema`, `duckdb_*`, `SHOW`, `DESCRIBE` and the tool surfaces under a principal: `MetadataListingSql`, the
physical readers, scale limits, unread sources, listing / read parity, a big catalog.

**Spec 115 — metadata for tools**: GetSqlInfo carries quoting/terms/catalog-at-start/keywords/
`SQL_TRANSACTIONS_SUPPORTED`; every Arrow field the door describes carries `ARROW:FLIGHT:SQL:TYPE_NAME`
(`WithTypeNames`); GetXdbcTypeInfo answers the system types. A virtual function of ANY held catalog is callable
qualified (`c.f`, `c.a.b.f`, `c.main.f`; `AclRewriter::ResolveVirtualFunction` - the rewriter used to drop the
qualifier), a short name under `USE` is read in the session's catalog first; bare = MAIN only. `duckdb_functions()`
lists every held catalog's (schema path, `TABLE(…)` result type), `acl_function_columns([c[, s[, f]]])` their
params/columns/return; `duckdb_schemas` gives `parent_schema` and functions-only schemas.

**Spec 119 — metadata at scale** (measured first: specs/119's tables): a listing reads the physical facts only of the
sources it answers about - `acl_physical_tables / _columns(keys)` (acl_platform_sources.cpp: duckdb_tables / _views /
_columns' rows of the named `<db>.<schema>[.<object>]`, each read directly, a failing source left out) inlined where
`MetadataListingSql` used to join duckdb's node-wide `information_schema` (as subqueries, never CTEs - a CTE under
correlated subqueries is materialized and the planner blew up); the keys come from the policy (relations' phys, aliases'
phys_path), narrowed by `ListingScope` - the constant `=` / `IN` / wildcard-free `LIKE` conjuncts on catalog / schema /
name of the WHERE above the surface (`AclRewriter::ScopeOf`, `listing_where` set in RewriteSelectNode before the FROM is
rewritten; the WHERE stays as written); the broken-list mark (`physcols`) only over relations that declare a list; the
admin's `platform.attached` read narrowed the same way; the Flight catalog RPCs write their filters as quoted literals
(`acl_catalog_rpc.cpp` Bind). `acl_metadata_max_rows` (1,000,000 - a quack client loads a catalog whole; 0 = unlimited;
SESSION-default scope, the validator refuses a session raise, a RESET's default passes) wraps each substituted surface:
a constant `LIMIT node+1`, then `least(session, node)` judged where it runs, above it `error()` - refused, never cut
(duckdb segfaulted on a LIMIT with a subquery). A narrowed listing is parsed outside the template cache. Bench:
`test/bench/metadata_scale.py`.

**Spec 136 — a listing says which source it could not read**: the readers share a per-statement `PhysicalReadCache` (a
`ClientContextState`, cleared at QueryBegin/End, its lock held across a reader's init - duckdb inits sources in
parallel; `acl_platform_attached[_columns]` too): a `<db>.<schema>` that threw is read by no other reader of the
statement, and a database that failed before it answered anything is not tried for its other schemas (a down source's
timeout once). `acl_physical_unread(keys)` (probes only) answers `(database_name, schema_name, error_class)` - the
exception's type (`SourceFailureClass`), never its text; `not attached` for a missing database (marked, never counted
nor audited - absence, e.g. a group's source); an interrupt, FATAL-like and INTERNAL are rethrown. Only the mark's
surfaces (tables, SHOW TABLES, duckdb_tables/_views; duckdb_schemas over alias keys) get a non-empty `unread` CTE,
joined into `relations_marked`: the comment becomes `acl: source <db> could not be read (<class>)[; comment]`
(`UnreadSourceMark[Sql]`, acl_platform.hpp - before spec 039's broken mark; the `<db>` only when a role's caps admit
`select`, spec 035), and the tables surface's join to `itables` is a LEFT JOIN kept for an unread object (`BASE TABLE`;
it used to VANISH, so Flight GetTables lists it again); `duckdb_tables` keeps spec 065's no-columns rule; an alias
schema over it and the admin's `platform.attached.<alias>` node (SourcesInit's row) carry the mark in `duckdb_schemas`.
Audit `policy`/`source_unreadable` (`PolicyStore::AuditSourceUnreadable`: once per source + class a minute on a steady
clock, its own rate bucket `:listing`), counter `acl.listing.sources_unreadable{class}` at every failed read. A DuckLake
scan in sqllogictest needs `require parquet` (its `GetScanFunctionById` calls a null bind otherwise - DuckLake's
SIGSEGV).

**Spec 144 — a listing says what the read returns**: a live alias's columns follow the read's two levels (the catalog
grant's list, the role's object grant on `alias.table` as a joined `aoc` column - `alias_visible`, only when the
principal holds such lists, read in C++: `catalog_lists` / `alias_object_lists`; spec 145: of the roles whose caps chain
admits `select`, else - write-only - of every role), and an object a relation names under the alias path is the
relation's (since spec 158 a mask keeps its column's type - spec 144's path typing is gone); positions close up per
object where a list narrowed; a separators-only list narrows nothing; `KeepItemNames` leaves an item with an expanding
star (`* LIKE`, `COLUMNS()` inside an expression; not `count(t.*)`) to duckdb. Test `acl_listing_read_parity.test`.

**Spec 147 — a big virtual catalog** (built; PR 2, 2026-12-08: a catalog grant's RLS probed 200 relations a bind
(`CatalogPredicateChecked`, a chunk that does not bind judged one by one), a physical name looked up in duckdb's catalog
(`LookupPhysical`, never `duckdb_tables()`), the name fold `acl_key_fold` - a pure, CONSISTENT extension scalar -
instead of `translate` in `KeyFoldSql`, and the Flight door's catalog answers sliced to 2 MiB / a chunk's rows
(`StreamOf`); `test/bench/door_catalog.py` measures the doors' catalog) (bench `test/bench/catalog_scale.py`: 10,000 tables /
views / table functions, 1,000 roles; build its catalog grants BEFORE the objects - each RLS grant probes every
relation). The read side: `KnownRoles` cached per policy version (`known_roles_cache`; a gateway statement asked per
claimed role); the functions listing - `ResolveFunctions` (spec 205: `ResolveFunctionsFromChunks`,
`FunctionPolicyFrom` = ResolveFunction's per-row step, never written to the per-name cache), rows from `acl_principal_function_rows(roles,
quack_door, columns)` (never set, 2,048 a chunk, oids by `Hash<string_t>` as `OidOf` writes them), `NarrowedColumns`
from `TablePolicy::granted_items` (no DESCRIBE but for a mask that reads a column, once per shape), `callable_cache` per
role set + version, `VisibleFunctions` grouped before its per-function reads; the relation listings - spec 205's
producers. Test `acl_catalog_scale.test`.

**Spec 205 — a listing judges by the resolver's rule** (step 4): what a principal sees and with which caps comes from
the role chunks and the names chunk of the version the listing is built at (`AdoptedScope().version`), never a caps
chain in SQL. Two producers (acl_platform_sources.cpp; `acl_*`, so the never set - only generated listing SQL calls
them): `acl_principal_objects(roles, catalogs, schemas, tables, version, functions)` (`ListingObjectRows` →
vcat, vname, kind, bare, reads, inserts, cat_columns, obj_columns; `prel` relations, `pfun` functions) and
`acl_principal_aliases(roles, catalogs, schemas, version)` (`ListingAliasRows`: per live alias and role the chain a
name under it reads - `SchemaCaps` of `path.x`, the longest prefix -, and per object grant directly under an alias that
no relation names its own; `palias`; a table under an alias is judged per role by its object row where one names it,
else the alias row - `alias_rows`, for its listing, `is_insertable_into` and columns), each `MATERIALIZED`, only the
objects in the listing's scope (`ListingScope`: catalogs folded, a schema as a prefix with its descendants, a table by
`KeyFold(QuotePart(leaf))`; duckdb_schemas' `schema_name` is a leaf and narrows nothing) and only the principal's roles
- the cost follows those, not the policy's roles. `ListingObjectRows` is kept per version, role set, scope and kind
(`acl_listing_objects`). Shown unless the caps text is `'{}'` (`SqlTrim`, a
`{"select": false}` grant is listed and refused on read - the owner's rule); reads / inserts / holds by `EffectiveCaps`
(`CapsJudge`, memoized per caps text; `GrantsByCatalog` a role's catalog grants by a map). Spec 213 B: a version that
moves under a listing refuses nothing - the producers read the chunks of the version adopted when they run (whatever
version the SQL names), chunks read past it are read again in one snapshot (`ListingInSnapshot`, never kept; refused
only by a store showing writes inside its transaction three times), and the objects' facts the SQL reads are as they
stand (a fact is the object's, never a grant's); the build still reads the store's version first (`Recheck` +
`EnsureFresh` in `MetadataListingSql` / `CallableFunctions`). Test `acl_policy_version_writes.test`,
`test_acl_policy_version_writes.cpp` (a prepared listing past a write). `SHOW
SCHEMAS` / `SHOW TABLES` take `MainCatalog` (two MAIN catalogs: none current, no bare name). `stated_lists`,
`catalog_lists` / `alias_object_lists` from the same chunks. The renumbering window is the columns surfaces' only;
duckdb_tables / _views count and describe columns by one aggregation (`tcols`). Test `acl_listing_one_rule.test`; bench
`door_catalog.py` (numbers in the spec).

**Spec 241 — thousands of names are two lists**: `ObjectChunks` reads more than `NAMED_MAX` (64) keys by `vcat IN` and
`vname IN`, never by an OR of pairs (the optimizer recurses over it, quadratically: minutes, or a stack overflow); the
extra pairs are dropped. `ObjectTags` names at most 256 objects, else its schemas. Tests: `test_acl_listing_keys`,
`test_acl_physical_tags`.

**Spec 224 — a listing costs its page** (A, A2, C built; B for `information_schema.tables`): no physical key
is a literal of a listing's SQL - `CatalogBackend::ListingSourceKeys(roles, scope)` computes spec 119's keys (what of the
sources the roles see, spec 260; an alias's schema or the scope's tables; the declared lists) and keeps them per version, objects' generation (a targeted
object / catalog write, spec 220), role set and scope (`acl_listing_keys`); the SQL calls `acl_physical_tables / _columns / _unread(catalogs, schemas,
tables, 'sources' | 'aliases' | 'declared' [/views | /tables])` (an overload beside the keys form; `acl_physical_schemas` keeps its literal
list, one key an alias) - 200,000 literals were 2.4 s and 2.5 GiB a catalog-scoped listing; a physical schema more than
`LISTING_OBJECT_KEYS_MAX` (50,000) relations of the scope read is read as a schema (a lookup costs ~3 scanned entries). `duckdb_functions()` takes
a scope (`ScopeOf`: `database_name` / `schema_name` / `function_name`): the admitted builtins' keys outside it are left
out (`InScope`, acl_principal_functions.cpp), the virtual rows built only inside it
(`acl_principal_function_rows(…, catalogs, schemas, names)`); the callable set is still built whole per role set
(`acl_callable`). B - a level statement's page is walked: `AclRewriter::ListingPageOf` (before the SelectNode's FROM
is rewritten) takes only `information_schema.tables` alone in FROM under a WHERE of one `table_catalog = '<c>'` (not
system / temp / platform), at most one `table_schema = '<s>'`, one `table_name >` / `>=` and one `LIKE '<p>%'` (string
constants; anything else - an OR, a function such as `starts_with` (a virtual one may shadow it), `$1`, a cast - keeps
the whole listing), a select list of its columns under their own names or a plain star, no GROUP BY / HAVING / QUALIFY /
DISTINCT / sample / CTE, an ORDER BY of the surface's order over the columns the WHERE leaves open, ascending (none: the
whole listing's), a constant LIMIT [OFFSET], no `default_collation`. The rewrite narrows the scope by the catalog and
schema and hands `ListingScope::page` to the producers that narrow by tables (`acl_principal_objects`'s and the readers'
`page` overloads, `CatalogBackend::ListingPageArg` - a VARCHAR[] of the constants and the roles): the first to run walks
it (`ResolveListingPage`, acl_platform_sources.cpp: once an execution - `ListingPageCache`, a `ClientContextState`
cleared at QueryBegin / QueryEnd, its lock held across the walk; the store's version read first, as a listing's build
does; a prepared statement is not bound again, so it walks at each execution) and each narrows its tables to the names.
`CatalogBackend::WalkListingPage` visits, from the bound and the prefix, a schema's relations in the listing's order
(`NameOrderOf`, `acl_name_order`: the shown catalog / schema / name computed by the listing's own SQL fragments, byte
order - only a view or a relation over three physical parts; key epoch + `SchemaGeneration(c, s)`) across the catalog's
schemas when none is named (`SchemaOrderOf`, `acl_schema_order`, `CatalogObjectsGeneration`), judges each by
`ListingJudge` (the one code `BuildListingObjectRows` judges by) and mirrors the drop by `ProbeListedRelations` (the
reader's lookup and exact join in the statement's transaction, through its `PhysicalReadCache`: a failure is the
readers' too; an unread or detached source is listed; a name it cannot confirm is taken, never counted; probed in
batches - twice what is missing, at most 256) until LIMIT + OFFSET count (an empty page narrows to `''`), narrowing the
schemas to the ones its names sit in. Whole listing:
a live alias in the scope, more than `LISTING_PAGE_MAX` (1,000) names. Nothing is kept per role set - a grant moves no
order. Tests `test_acl_listing_keys.cpp`, `acl_listing_functions_scope.test`, `acl_listing_page.test` (a page of 5,000
under `acl_metadata_max_rows` 1000; parity with the whole listing; the shapes kept, a shadowing `starts_with`; the next
page after each write, `listing_order` loads per schema), `test_acl_listing_page.cpp` (a prepared page across writes; a
page in an open transaction); bench `test/bench/limit_scale*.py`. C - a scope naming a schema and a name (a page, a
table's columns; the catalog optional) finds its relations by key in `NameIndex::relations`
(`CatalogBackend::NamedRelations`: the schema's key and the name's part, a flat name for `main`; no descendant - the
surfaces that narrow by name show a relation under its own schema): `BuildListingObjectRows` visits those alone and
`ListingSourceKeys` takes their sources from `ObjectChunks` (`NamedRelationKeys`, at the adopted version); any other
scope, or a chunk read past that version, takes them from the listing's facts (spec 260, `cache_loads{listing_keys}`). Test
`acl_listing_named.test`.

**Spec 260 — a listing reads what the role sees**: `ListingSourceKeys` takes the seen objects (`ListingObjectRows`) and
the relations' facts (`RelationFactReads`: the first group of `ListingFactsParts`, so the statement's own read is the same
entry); a physical schema of which more than a third of the named relations are seen is read whole, else object by object;
of a listing narrowed to `BY_NAME_MAX` relations or fewer each is looked up. No query of its own over the policy's
relations: a folded name has no index. `PhysicalState` writes the readers' rows into vectors: `NewRow`, a value per
asked column, `Keep` when the key is read whole, `Drop` when its source failed; a failure to hold the rows (`Failed`) is
raised, never a source "not read". SQL per row stays free of regular expressions for a key without a quote
(`acl_name_path.hpp`). Tests `test_acl_listing_keys`, `acl_listing_memory.test`.

**Spec 243 — a listing reads each source part once**: a join of the listing reads the part of the sources it can meet -
the objects' own rows `sources`, a declared list's source columns `declared`, a live alias's tables `aliases` - never
`sources` for each; `duckdb_views()` / `duckdb_tables()` take the columns of views / of tables alone (`PhysicalBind::Only`,
the part's `/views`, `/tables`); a reader makes only the values the plan asks for (`PhysicalRows` over `column_ids`:
its `switch` is `PhysicalBindFn`'s column order - change them together).

**Spec 249 — a listing reads the role's own**: its SQL names the policy's per-object tables only as
`acl_listing_facts(part, roles, catalogs, schemas, tables, version[, page])` (`ListingFactsParts`,
`acl_platform_sources.cpp`): the shown objects (`ListingObjects`, taken when it runs) are named in the store's query
(`CatalogBackend::ListingFacts`; past `BY_NAME_MAX` 1000 names, their catalogs whole), each group of parts read once a
statement (`ListingFactsCache`) - a join against `prel` is no filter a scanner sends. A new column or table a listing
needs is a line of `ListingFactsParts`, never `Tbl(…)` in the SQL (the keys / references surfaces and the comments of
catalogs and schemas still read theirs whole). The physical readers take the roles (`…, part, roles[, page]`) and resolve
`ListingSourceKeys(roles, scope)` when they run: the sources of the catalogs held, never another's. `VisibleFunctions`
reads by name too. Tests `acl_listing_own_catalogs.test`, `test_acl_policy_version_writes.cpp` (a later grant).
The rows are kept an object at a time (`acl_object_facts`, key with its `NameGeneration`; the store is asked for the
missing ones, `LoadOnce`), whole catalogs' as one entry (`acl_listing_facts`, `CatalogsSig`).
What the cache answers (`ListingObjects`) is a `shared_ptr` it may let go of at any moment: keep it in a variable while
its rows are walked, never `for (… : *ListingObjects(…))` (`test_acl_listing_rows_held.cpp`).
**A listing is planned once**: where the client is in no transaction of its own, `BuildMetadataSubquery` writes
`acl_listing(surface, roles, catalogs, schemas, tables)`, which runs `MetadataListingSql` with `scope.of_run` (roles and
scope `NULL`, version -1) prepared on a connection of `ListingPool` (`acl_listing_run.hpp`); the producers take roles and
scope from that connection's `ListingRun` (`OfRun`) and share the asking statement's `PhysicalReadCache`
(`ReadCacheOf`). A new producer must take both forms, and nothing else that differs per principal may be a constant of
the SQL (it is only slower: the text is the key). The pool is never held by the store (a connection holds the database):
by `ListingUser` on client connections and by the Flight door's sessions. `PolicyStore::ListingShared` says what stays planned by
the statement: a page, the functions, a share of the platform catalog. Setting `acl_listing_connections`. Tests
`acl_listing_prepared.test`, `test_acl_listing_pool.cpp`.

**Spec 268 — `acl_object`**: the tables and columns bodies carry the name an object is stored under beside the two parts
shown (`main.x` is stored so or bare); facts and grants join on it (`o.stored_name`, `listed_name(row)`), and every surface
excludes it.
