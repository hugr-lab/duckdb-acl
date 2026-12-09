# Spec 205: one rule - the grant chain in C++ only

- **Status**: accepted (the owner, 2026-12-09); steps 1, 2 and 4 (with 4e) implemented
- **Date**: 2026-12-09
- **Author**: hugr lab (the owner, 2026-12-09, on keeping spec 203's comparison: "so why do we need two rules?")

## Summary

What a role may do with an object - the object grant's caps, else the longest schema grant's, else the catalog
grant's; the MAIN reading; each role's RLS, column list and masks - is written twice today: in C++ over spec 203's
chunks (the resolver of a table-mode policy) and in SQL (`CapsExpr`, `SchemaCapsExpr`, `GrantsCte`,
`GrantPolicyExprs`, `FunctionVisibleExpr`), which everything else still uses. Two writings of one rule drift apart
silently; spec 203 keeps a CI job comparing them. This spec moves every remaining user of the SQL rule onto the C++
one, in steps, and then deletes the SQL rule and the comparison.

## Problem

After spec 203 the SQL rule is used by:

| user | where | what it decides |
|---|---|---|
| the resolver's fallback | `ResolveTable`'s `InSnapshot` (`RelationRowsFromSql`, `AliasRowsFromSql`, `GrantVersionRowsFromSql`, `WriteValueRowsFromSql`), `FunctionRowsFromChunks`' fallback | a resolution whose chunk was read past the adopted version |
| the driver (spec 008) | the same builders over its callbacks (`RelationsSource`, `ObjectCapsSource`, …) | every resolution of a function-mode policy |
| a role set's catalog reads | `HeldCatalogs` / `MainCatalog` / `PrincipalMainCap` (`by_sql`: the fallback and the comparison), `PrincipalCatalogsWithCap`, `PrincipalCapsLevels` | which catalogs, the MAIN one, a MAIN capability, `lineage`, the levels a listing keeps |
| a principal's DDL | `DdlTarget`, `HeldSchema` (spec 113) | the schema a CREATE / DROP / USE lands in, its caps, `INTO`, `VIRTUAL ONLY` |
| the listings | `acl_metadata_listing.cpp` (`MetadataListingSql`, `VisibleFunctions`; `CapsExpr` / `GrantsCte` / `FunctionVisibleExpr` / `SchemaCapsExpr`) | what `information_schema`, `duckdb_*`, `SHOW`, the doors' catalogs show |
| the bulk function verdicts | `ResolveFunctions` (spec 147) | the callable functions a listing shows |
| `platform.effective_rights` | `GrantDecisions` | an operator's view of one role's decisions |

A change to the grant model - a new caps level, a new grant field, another MAIN rule - must be made in both; made in
one, nothing fails at once: a role's answer differs in the window before a version is adopted, a driver deployment
enforces another rule than a table store, a listing shows what the read refuses or hides what it allows.

## Design

One rule: the composition spec 203 wrote (`RowCaps`, `SchemaCaps`, `AppendGrantPolicy`, `UniqueMain`, the readings in
`RelationRowsFromChunks` / `FunctionRowsFromChunks` / `AliasRowsFromChunks`), over chunks. Every user above reads it;
what differs is only where the chunks come from.

### Step 1 - the resolver's fallback reads chunks too

When a chunk is read past the adopted version, the resolution reads the chunks it needs in ONE snapshot (`InSnapshot`;
`ReadSnapshot` inside it is the same transaction), at that snapshot's version, and does not keep them (they are not the
adopted version's); the node is asked to adopt (`checked_once = false`). A store whose transaction is no snapshot (READ
COMMITTED - SQL Server's default: the version read before and after differs) is read again, up to three times; then the
statement is refused (`acl: the policy changed while it was read - run the statement again`; fail closed, counted as a
source error). The catalog-level
reads' fallback is the same. `RelationRowsFromSql`, `AliasRowsFromSql`, `GrantVersionRowsFromSql`,
`WriteValueRowsFromSql` and the `by_sql` lambdas are then used by nothing but the comparison.

As built: `ChunkScope` (the epoch, the version, `cached`, `consistent`) is what every loader reads through;
`AdoptedScope` takes the epoch and the version together once a resolution; `ChunkRows(build)` makes the rows from the
adopted version's chunks, and when a loader read a chunk past it, `Recheck` (the next resolution reads the version)
and the rows again from one snapshot (`InSnapshot`, `cached = false`: no entry read, none kept), up to three times,
then `acl: the policy changed while it was read - run the statement again` (`SOURCE_ERROR`). `ResolveTable`,
`ResolveFunction` and `RoleSetChunks` (the catalog reads) answer through it; in table mode no decision reads the SQL
rule any more (`RelationRowsFromSql`, `AliasRowsFromSql`, `FunctionRowsFromSql`, `GrantVersionRowsFromSql`,
`WriteValueRowsFromSql`, the `by_sql` lambdas: the comparison's reference). Not tested by a store: the retries and the
refusal are tested by a store whose `policy_version` moves on every read (a view over a sequence:
`acl_policy_chunks.test`) - what a READ COMMITTED store shows while writes land. An answer made from a snapshot is not
kept in `acl_objects` / `acl_functions` (`PolicyRows::from_snapshot`: a version the node has not adopted); the versions
and the write values read only the rows' chunks - a resolution that would read them by SQL is refused.

### Step 2 - the driver composes in C++

A function-mode resolution gathers transient chunks from the callbacks - the roles' grants from `role_catalogs`
(`Grants`, cached per role as now), the candidates and their rows from `relations` / `relation_columns` /
`functions` / `schema_aliases` with the written names (the pushdown the contract has), the object grants from
`object_caps` (the caps term as `nullif(trim(caps), '')` in the select over the slot) - and runs the same composition.
The driver states no schema level, no RLS / column lists on grants, no versions, no write values, no type facts: the
transient chunks carry exactly the NULLs `GrantPolicyExprs` gives in function mode today (`cchk` / `ochk` false, the
object columns NULL - not the struct a LEFT JOIN gives). Nothing is cached beyond what is cached today (a driver
answers per call). The contract of the callbacks does not change.

As built: `DriverReadsFor(principal, name, kind)` - the grants (`Grants`, a role as the driver spelled it; the rows'
roles, by bytes, are the roles the rows name), the object grants (`object_caps`, once, with the relation's written
names), the relations with their columns (one query over `relations` and `relation_columns`) or the functions of the
kind; the aliases (`schema_aliases`) only when no relation answers (`DriverAliases`, `NameIndex::aliases_read`) - so
`object_caps` is called once a resolution (it was twice when no relation answered) and `schema_aliases` only on such a
miss. `RoleChunk::driver` gives an absent object grant the driver's NULLs; each object grant row a driver answers for
one object is a row (`ObjectGrants`, as the SQL's join - a table store has one, its key). `Grants` keeps a driver's
rows only for the version they were asked at (a version adopted meanwhile cleared the cache: asked again). An alias
that names no physical schema (a driver's NULL, an empty path) is refused where it is read, in both modes - joined to
an empty prefix the tail alone bound through the connection's search path.
`ChunkScope::driver` makes the loaders answer from them, and `ResolveTable` / `ResolveFunction` compose a driver's rows
with the table store's code; the catalog reads take the driver's grants too (`RoleSetChunks`). The comparison now
covers the driver: its tests (`acl_functions_driver.test`, `acl_quoted_names_driver.test` - the alias through the
callback included) run under `ACL_RESOLVER_COMPARE=1` with no difference; `acl_policy_chunks_driver.test` adds an
`object_caps` callback - an object grant adding a capability, a blank one that is no term, two rows for one object
uniting - and an alias answered without a physical schema; it fails when the alias's path is not checked or one object
grant row is taken (both checked).

### Steps 1-2, measured (2026-12-09)

Before (main 70832cd) and after, the same machine:

| | before | after |
|---|---|---|
| a driver: a new (role, name) resolved (`test/bench/driver_resolve.py`, 200 relations, 50 roles, 2,000 statements) | 9.30 ms | 7.10 ms |
| a table store: 8,000 distinct tables, 1 role (`catalog_scale.py`'s memory section) | 5.07 ms | 4.89 ms |
| the same under `memory_limit = 600MB` | 4.73 ms | 4.50 ms |
| 1,000 / 2,000 distinct role sets, one table | 2.70 / 1.66 ms | 2.63 / 1.63 ms |

No regression; a driver's resolution is cheaper (its rows composed, not planned).

### Step 3 - DDL targets and `effective_rights`

- `DdlTarget` / `HeldSchema`: the names chunk holds every schema (vcat, path, its length, phys_path, origin), the role
  chunk every schema grant field the DDL reads (caps, `into`, `virtual_only`); the target is chosen in C++ by the
  readings the SQL uses today (qualified, then the MAIN reading, the longest path).
- `GrantDecisions`: one role's chunk - `RowCaps` / `SchemaCaps` per asked name, with which level decided (`object` /
  `schema` / `catalog`), the deciding schema row (path, `inherited` - a column the role chunk gains) and the policy
  columns, as `platform.effective_rights` shows them; `main` over that role's own grants. Its object set (relations
  with their `form`, every schema) from the names chunk, which gains `form` - one version with the decisions.

### Step 4 - the listings (built)

The listings (table mode only - they refuse a driver) evaluated the rule in SQL per (object, role) and per role in about
twenty places of `MetadataListingSql` / `VisibleFunctions` (mapped 2026-12-09: the relations' `visible` / `objects` /
`may_read` / `object_insertable`, the functions' `fschemas` / `vfunctions` / `vis`, the column lists `gcolumns_all` …
`glists` / `gfcolumns` and the constant `keeps` / `stated_lists` read when the listing is built, the alias surfaces'
`aliases` / `alias_caps_vary` / `alias_readers` / the alias column leg, `SHOW SCHEMAS` / `SHOW TABLES`' current
catalog), and `ResolveFunctions` gave the callable functions' verdicts by a query per 256 keys. They read the chunks
now; the listing SQL keeps its shape otherwise:

- **`acl_principal_objects(roles, catalogs, schemas, tables, version, functions)`** (`ListingObjectRows`): one row per
  object of the listing's scope some role of the principal is shown - vcat, vname, kind, `bare` (the MAIN reading of a
  flat name), `reads`, `inserts`, and the column texts (the catalog grant's, the object grant's test) of the rows that
  read, else of every shown row (spec 145). The listing's `prel` (relations) and `pfun` (functions), materialized;
  `objects`' visibility, `may_read`, `object_insertable`, `glists`, `fschemas`, `vfunctions`, `gfcolumns` and
  `VisibleFunctions`' `vis` read them. The tests stay text, read in C++ by `ReadColumnTest` as before (`stated_lists`),
  now from the same version's role chunks.
- **`acl_principal_aliases(roles, catalogs, schemas, version)`** (`ListingAliasRows`): the tables under a live alias are
  the source's, known only at execution, so it answers two row kinds - per (alias, role) the chain a name under the
  alias reads (`SchemaCaps` of `path.x`: the longest schema prefix, the resolver's reading; the listing read the
  schema grant at the alias's exact path), and per object grant on a name directly under an alias that no relation
  names, that grant's own chain. A table under an alias is judged per role as its read is - the role's object row on
  it where one names it, else the alias row (`alias_rows`: whether it is listed, `is_insertable_into`, its columns -
  the rows that read, else every shown row, as a relation's); `aliases` holds an alias some row shows. The five
  build-time queries for the alias leg's flags and readers are gone.
- **`SHOW SCHEMAS` / `SHOW TABLES`**: `MainCatalog` (the chunks') instead of `g.is_main` - with two MAIN catalogs no
  schema is current and no bare name is listed, as the resolver reads it.
- **`ResolveFunctions`**: `ResolveFunctionsFromChunks` - `ResolveFunction`'s qualified reading over the role chunks;
  the function rows by `FunctionChunks`, kept per version (many asked - a listing's - in one read of the kind).
- `acl_principal_objects`' rows are kept per version, role set, scope and kind (`acl_listing_objects`, weighed into
  the pool): a listing reads several surfaces, a tool lists again.
- `GrantsCte`, the SQL caps chain and `PrincipalCapsLevels` / `FunctionVisibleExpr` are no longer in any listing.

Visibility stays the rule the listings had: a row is shown unless its caps text is `'{}'` (`SqlTrim`, Unicode spaces
too); a `{"select": false}` grant is listed and refused on read (the owner, 2026-12-09: "it is right to show it in the
listing if there is no select, but refuse the attempt to read"). `reads` / `inserts` are `EffectiveCaps`' (the
resolver's) - `alias_holds`' `:\s*true` match is gone.

The divergences removed, each a case of `acl_listing_one_rule.test` that fails before: with two MAIN catalogs `SHOW
TABLES` listed bare names the resolver refuses and `SHOW SCHEMAS` marked both current; an alias under a parent schema's
`'{}'` was listed though its read is refused (the exact-path reading); a table under a live alias followed the alias's
chain alone - an object grant of `'{}'` on it left it listed, one with `select` under a `'{}'` alias left it hidden.

**One version**: the producers answer at the version the listing is built at (`AdoptedScope().version`); `vcheck`
compares the stored `policy_version` with it inside the statement (`error()`: "the policy changed while the listing was
built - run it again"), so the facts the statement reads (the relations' rows, columns, comments, keys, references, the
physical sources) are that version's where its scans are one snapshot, and a listing over a store whose version moved
is refused, never mixed (the test's case: a store that never reads one version). The build reads the store's version
first (`Recheck` before `EnsureFresh`, in `MetadataListingSql` and `CallableFunctions`; one read of `meta` a listing):
taking the adopted one, a node behind another node's write refused every listing until its next version check, and
running it again did not help (the review's finding; the test's case: a version moved inside the check interval). A
prepared listing re-executed past a write is refused - duckdb binds it again from the rewritten statement, which
carries the version - with "prepare it again": a prepared statement executes as decided (spec 152's known limit).

The second review found spec 143's description key (`RoleSetKey`, the Flight door's Arrow schema comments) joining
roles with a separator - one role spelled `a<US>b` and the role set {a, b} were one key, as `RoleSig` was before spec
147; each role is length-prefixed now (`test_acl_pool_cache.cpp`, failing before) - and `VisibleFunctions` reading the
producer's rows through a range-for over the temporary that held them (C++17 ends its life before the loop: a set the
cache did not keep was read after it was freed).

**Cost**: the objects in the listing's scope (`ListingScope`: catalogs folded, a schema as a prefix with its
descendants, a table by its folded leaf; duckdb_schemas' `schema_name` is a nested schema's leaf, so it narrows
nothing - `acl_tool_metadata.test`) x the principal's own roles, in C++ - one key per object, the caps judged once per
distinct text (`CapsJudge`), a role's catalog grants by a map (`GrantsByCatalog`), a key's part count without parsing
a key with no quoted part (`NamePath::KeySize`); nothing the policy's other roles hold is read. The listing SQL itself (4d): the column renumbering (spec 144's window over every column row) is the
columns surfaces' only - duckdb_tables / _views, the expanded SHOW TABLES, keys and references never show a position;
duckdb_tables / _views count and describe a table's columns by one aggregation (`tcols`) joined once, not three
correlated subqueries a table.

Batched, never per object (the owner, 2026-12-09: "it may slow things down a lot - perhaps request chunks for several
objects at once"):

what a role set sees and with which caps comes from the role chunks and the names chunk alone - one read a role, one
a version, no object's chunk; the function rows a batch at a time. An object's facts (its columns, comments, keys)
stay the statement's reads: measured, the producers cost 1 - 7 ms of a full listing at one role (20,000 relations;
kept, 1 ms) and the facts the rest (duckdb_tables at one role, 291 ms of CPU: the 110,000 physical columns and the fold
over them), so a per-version chunk of the facts (80,000 - 220,000 column rows) was not built.

Expected to be faster, not only as fast (the owner: "it may also speed things up, the SQL there is complex"; and "the
time of the listings on big catalogs - what all this was started for"): what a listing costs grows with the roles -
the listing SQL's joins per role, its caps chain correlated per row, the planning of a large text. A visibility
answered from hash lookups over the chunks does not grow with the roles that way. The baseline, `door_catalog.py` on
main 70832cd (catalog_scale's catalog: 10,000 tables, 10,000 views, 10,000 table functions, 1,000 roles; the
principal holding 1 / 10 / 100 of them):

| | no acl | 1 role | 10 roles | 100 roles |
|---|---|---|---|---|
| quack: ATTACH (the catalog a client loads) | 526 ms | 1,267 ms | 1,329 ms | 2,857 ms |
| Flight: catalogs (1 row) | | 41 ms | 61 ms | 324 ms |
| Flight: schemas (100 rows) | | 77 ms | 128 ms | 682 ms |
| Flight: tables (20,000 rows) | | 275 ms | 354 ms | 1,450 ms |
| Flight: columns, all (220,000 rows) | | 4,968 ms | 5,063 ms | 7,665 ms |
| Flight: one schema's tables (200 rows) | | 215 ms | 242 ms | 1,156 ms |
| Flight: one schema's columns (2,200 rows) | | 446 ms | 577 ms | 2,531 ms |
| Flight: one table's schema (11 rows) | | 234 ms | 316 ms | 1,409 ms |

(`metadata_scale.py`, 200 sources x 150 tables, one role: 16 - 63 ms a listing - small catalogs are not the problem.)
Step 4 is accepted when these fall - for the ordinary principal first (the owner: "a user does not hold 100 roles at
once in ordinary conditions, so it must be faster" - one to a few roles): at one role, one table's schema costs 234 ms
today, of which ~42 ms is parsing and planning the listing's SQL text and the rest computing the whole catalog's
visibility and column lists (20,000 relations, 110,000 column rows) for a query that asked for one table. And no
listing's cost may depend on how many roles the policy holds (the owner: "it must not depend on the number of roles -
all of them, not a given user's") - only on the objects in the query's scope and the principal's own roles: the role
chunks are the principal's roles', the names and objects hold no role (the owner: "out of 100 roles a user has 3, or out
of 1,000 the same 3"). Measured on the bench's catalog with 100 roles and with 1,000.

### Step 4, measured (2026-12-09)

`door_catalog.py` on the bench's catalog (as the baseline), the build at each step; a busy machine (load 10 - 40), so
differences under ~10% are noise - the one-role A/B below alternates the two builds to settle those:

| | 1 role: before / after | 10 roles: before / after | 100 roles: before / after |
|---|---|---|---|
| quack: ATTACH | 1,267 / 1,214 ms | 1,329 / 1,232 ms | 2,857 / 1,370 ms |
| Flight: catalogs | 46 / 35 ms | 62 / 38 ms | 297 / 40 ms |
| Flight: schemas | 79 / 65 ms | 126 / 69 ms | 627 / 70 ms |
| Flight: tables (20,000 rows) | 279 / 254 ms | 357 / 257 ms | 1,593 / 264 ms |
| Flight: columns, all (220,000 rows) | 5,084 / 5,175 ms | 5,080 / 5,222 ms | 7,790 / 5,314 ms |
| Flight: one schema's tables | 194 / 145 ms | 243 / 140 ms | 1,372 / 148 ms |
| Flight: one schema's columns | 453 / 321 ms | 614 / 402 ms | 2,344 / 327 ms |
| Flight: one table's schema | 238 / 123 ms | 324 / 122 ms | 1,428 / 126 ms |

The Flight calls run after the quack client's ATTACH on the same node: an unscoped listing's producer rows are the ones
the ATTACH kept (`acl_listing_objects`, the same version and role set) - a principal's second listing; the cold cost of
many roles is the ATTACH line (100 roles: +156 ms over one, from +1,590 ms). A narrowed listing (one schema, one table)
builds its own, at any role count.

One role, the two builds alternated (the base: main with steps 1-2), first / again, two runs each:

| | base | step 4 |
|---|---|---|
| ATTACH | 1,312, 1,291 ms | 1,219, 1,187 ms |
| catalogs | 42 / 39 ms | 35 / 33 ms |
| schemas | 76 / 77 ms | 65 / 65 ms |
| tables | 272 / 272 ms | 255 / 251 ms |
| columns, all | 5,045 - 5,252 ms | 5,094 - 5,202 ms |
| one schema's tables | 188 / 193 ms | 144 / 139 ms |
| one schema's columns | 468 / 482 ms | 316 / 310 ms |
| one table's schema | 241 / 249 ms | 123 / 120 ms |

No listing is slower; the whole catalog's columns are the facts' (the 220,000 physical columns), unchanged. Before the
producers were kept and their per-object costs cut, the unscoped listings at one role were 5 - 30 ms slower than the base
(the producers built 30,000 rows a listing) - kept, a second listing reads them in 1 ms.

The policy's other roles cost nothing - a principal of 3 roles, the same objects under a policy of 100 roles and of
1,000 (`catalog_scale.py --roles 100`):

| 3 roles | of 100 | of 1,000 |
|---|---|---|
| quack: ATTACH | 1,244 ms | 1,218 ms |
| Flight: catalogs / schemas / tables | 40 / 67 / 263 ms | 38 / 69 / 258 ms |
| Flight: columns, all | 5,182 ms | 5,171 ms |
| Flight: one schema's tables / columns | 145 / 316 ms | 144 / 321 ms |
| Flight: one table's schema | 126 ms | 123 ms |

### Step 4e - statements at once: one load per key, none waiting for another's (built)

The owner, 2026-12-09, on step 4: "it would be good to check it under parallel reads, of the same tables too, and
parallel listings from different users with the same and with different roles. The point here is single flight, and
that queries for different tables / roles do not block each other." Nothing did single flight: a role's chunk, the
names, an object's or a function's chunk, a listing's rows, a role set's callable functions were loaded by every
statement that found them not kept - sixteen reads of one table on a cold cache read the role chunk 16 times and the
names 6 (`test_acl_single_flight.cpp`, before). Nothing blocked either: each policy read takes a connection of its own,
the backend's lock is held for a lookup.

`CatalogBackend::SingleFlight` (the instance's, a member): a flight per key, the map's lock held only to look one up.
`KeptOnce` (one key - the names, `acl_listing_objects`, `acl_callable`): the first asker of a key nothing keeps loads it,
an asker meanwhile waits for that load and takes what it kept; `LoadOnce` (a batch - role, object, function chunks):
the keys this caller claims are read in one read, its claims finished before it waits for the keys others are loading -
no caller holds a key while it waits, so no two wait for each other; a key the other's load did not keep (another
version, a failure, the pool evicted it) is loaded by the waiter itself. A snapshot's read (`ChunkScope::cached` false)
keeps nothing and waits for nothing. The loads are counted: `acl.policy.cache_loads{kind}` (role, names, object,
function, listing, callable - keys read from the store, sets built from them).

`test_acl_single_flight.cpp`: sixteen reads of one table, sixteen listings (information_schema.tables,
duckdb_functions), sixteen mixed (different tables and listings by role sets `r1`, `r2`, `r1,r2`, `r3`) at once load
exactly what the same statements load one after another, each answering what it answers alone; a role whose chunk takes
~400 ms to load holds no other role's read (it ends in ~40 ms), and a second statement of the slow role waits for that
load instead of loading again. With the flights off it fails (16 role loads for one, 15 callable builds for one).

On the bench's catalog (`door_catalog.py --clients 8 --roles 3`): eight quack clients ATTACHing at once take ~3.4 s each
(one alone: 1.3 s; one after another: ~12 s) with the same three roles and with three roles of their own alike - what
they share is the CPU: each ATTACH lists the 220,000 physical columns (the facts, not kept - step 4's measure).

### Step 5 - the SQL rule goes

`CapsExpr`, `SchemaCapsExpr`, `GrantsCte`, `GrantPolicyExprs`, `FunctionVisibleExpr`, `FunctionRowColumns`,
`RelationRowsFromSql`, `FunctionRowsFromSql`, `AliasRowsFromSql`, `GrantVersionRowsFromSql`, `WriteValueRowsFromSql`,
`ACL_RESOLVER_COMPARE` and its CI step are deleted (`ResolveFunctions`' query, `PrincipalCapsLevels` and
`FunctionVisibleExpr` went with step 4); spec 203's comparison section is marked
superseded here.

Each step keeps the comparison until its own users are off the SQL rule, and lands with its tests; the order is the
table above's minus the listings, then the listings (measured), then the deletion.

## Enforcement & security

The rule is the one already enforced for every table-mode resolution since spec 203 (its CI comparison ran the whole
suite and the integration scenarios with no difference). Each step's answers are one version's (spec 203's snapshot
rule): the fallback reads one snapshot; a listing takes its object set and its visibility from the same version. A
store that cannot give a consistent read three times refuses the statement rather than mix versions. The driver keeps
its own contract: what its callbacks answer is the policy.

## Testing

- Each step runs the suite and the integration scenarios under `ACL_RESOLVER_COMPARE=1` while its SQL user still exists
  (CI); the last step removes the job.
- Step 1: the fallback reads a consistent snapshot (spec 203's two snapshot tests stay green); a READ COMMITTED store
  whose version moves during the read is retried, then refused (a C++ test with a store that bumps the version between
  the reads).
- Step 2: `acl_functions_driver.test`, `acl_quoted_names_driver.test` and the driver's integration scenarios unchanged;
  the driver's NULLs (no schema level, no grant policy) pinned.
- Step 3: `platform_effective_rights.test`, the DDL tests (`acl_ddl_records.test`, the schema-grant tests) unchanged.
- Step 4: the listing tests (`acl_listing_read_parity.test`, `acl_catalog_scale.test`, `acl_listing_unread_source.test`,
  the doors' catalog tests) unchanged; `acl_listing_one_rule.test` - the divergences above and a listing over a store
  that never reads one version refused, each failing before; `door_catalog.py` before and after, and a principal of 3
  roles over a policy of 100 and of 1,000 roles.

## Alternatives considered

- **Keep both and the comparison** (spec 203's phase 4 as closed): the drift is caught, but every change to the grant
  model is still written twice.
- **The rule in SQL only** (revert the chunks): spec 203's 14 ms per new role set and the memory outside the pool come
  back.
- **A C++ scalar for the listings' caps** (`acl_caps(role, vcat, vname)` called per row inside today's listing SQL):
  one rule, but the listing's object set would stay a live read beside a chunk answer - the mix spec 203's phase 3
  review found.

## Follow-ups

- The driver could cache like a table store if its contract gave a version per answer; not needed for one rule.
