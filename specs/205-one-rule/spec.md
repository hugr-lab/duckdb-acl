# Spec 205: one rule - the grant chain in C++ only

- **Status**: accepted (the owner, 2026-12-09); steps 1 and 2 implemented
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

### Step 4 - the listings

The listings (table mode only - they refuse a driver) evaluate the rule in SQL per (object, role) and per role in about
twenty places of `MetadataListingSql` / `VisibleFunctions` (mapped 2026-12-09: the relations' `visible` / `objects` /
`may_read` / `object_insertable`, the functions' `fschemas` / `vfunctions` / `vis`, the column lists `gcolumns_all` …
`glists` / `gfcolumns` and the constant `keeps` / `stated_lists` read when the listing is built, the alias surfaces'
`aliases` / `alias_caps_vary` / `alias_readers` / the alias column leg, `SHOW SCHEMAS` / `SHOW TABLES`' current
catalog), and `ResolveFunctions` gives the callable functions' verdicts. They become table functions over the chunks,
joined where `GrantsCte` / `CapsExpr` are today - the listing SQL keeps its shape otherwise:

- **`acl_principal_objects`** (the role set, the listing's scope): one row per object some role sees - vcat, vname,
  kind, `reads`, `inserts`, `bare` (the MAIN reading of a flat name), the version. Visibility is `RowCaps` judged by
  `EffectiveCaps` (the resolver's), not the text `trim(caps) <> '{}'`. Replaces `objects`, `may_read`,
  `object_insertable`, `fschemas`, `vfunctions`, `VisibleFunctions`' `vis`, the listing's `GrantsCte` and
  `PrincipalCapsLevels`.
- **`acl_principal_lists`**: per visible object, the distinct (catalog list blank?, object column test) pairs of the
  rows that read, else of every visible row (spec 145) - the test emitted parsed (`ReadColumnTest`; one that does not
  parse keeps nothing - fail closed). Replaces `gcolumns_all` … `glists`, `gfcolumns`, `stated_lists` and `keeps` (a
  `list_contains` on the names), and with them the gap between the listing's build and its execution.
- **`acl_principal_alias_grants`**: the tables under a live alias are the source's, known only at execution, so the
  chain is finished per (table, role) in SQL from two row kinds - the alias's (its schema term is constant across its
  tables: the longest prefix of a leaf is the alias's row) and each object grant under an alias no relation names (its
  own `RowCaps`). Replaces `aliases`, `alias_caps_vary`, `alias_readers`, the alias `may_read` / insertable and the
  alias column leg.
- **`SHOW SCHEMAS` / `SHOW TABLES`' current catalog**: `MainCatalog` (the chunks') instead of `g.is_main` - with two
  MAIN catalogs none is current, as the resolver reads it (a change: today they mark both).
- **`ResolveFunctions`**: the verdicts from the chunks (the names chunk says a function exists; its row from the
  functions' chunks a batch at a time), `FunctionPolicyFrom` as today.

The divergences this removes, each a test that fails today: a `{"select": false}` caps is listed though it holds
nothing (the text test); `SHOW TABLES` lists a bare name the resolver refuses (two MAIN catalogs); an alias's
visibility reads the schema grant at its exact path where the resolver reads the longest prefix (they agree only while
spec 015 writes the inherited rows); `alias_holds` matches `:\s*true` where the rest judges `EffectiveCaps`.

**One version**: the producers answer at the adopted version and say which; the facts a listing shows (relations' rows,
columns, comments, keys, references, the physical sources) are still read by the statement. The statement compares the
stored `policy_version` with the producers' (`error()` on a difference, as a listing refuses past its row limit), so a
listing is one version where the statement's scans are one snapshot (a duckdb file; Postgres' REPEATABLE READ) and, on
a READ COMMITTED store, no worse than today's scans. The alternative - the facts as a per-version chunk too (80,000 -
220,000 column rows on the bench's catalog) - is measured before it is chosen.

**Cost**: a principal's listing judges objects x its roles (30,000 x 100 = 3M pairs on the bench) - in C++ with one key
per object, the caps judged once per distinct caps text, a role's catalog grants by a map, never an allocation per
pair; the producers' rows are at most the objects (plus the lists).

Batched, never per object (the owner, 2026-12-09: "it may slow things down a lot - perhaps request chunks for several
objects at once"):

- what a role set sees and with which caps comes from the role chunks and the names chunk alone - one read a role, one
  a version, no object's chunk;
- an object's facts (its columns, comments, type facts) only for the surfaces that show them, read in batches - one
  query per batch of objects, in one snapshot with the version check (as spec 147 reads functions, 256 keys a query);
  the batch size measured;
- accepted only when no listing is slower than today on `metadata_scale.py`, `door_catalog.py` and `catalog_scale.py`
  (30,000 objects, 1,000 roles).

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
chunks are the principal's roles', the names and objects hold no role. Measured on the bench's catalog with 1,000
roles and with 10,000.

### Step 5 - the SQL rule goes

`CapsExpr`, `SchemaCapsExpr`, `GrantsCte`, `GrantPolicyExprs`, `FunctionVisibleExpr`, `FunctionRowColumns`,
`RelationRowsFromSql`, `FunctionRowsFromSql`, `AliasRowsFromSql`, `GrantVersionRowsFromSql`, `WriteValueRowsFromSql`,
`ResolveFunctions`' query, `ACL_RESOLVER_COMPARE` and its CI step are deleted; spec 203's comparison section is marked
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
- Step 4: the listing tests (`acl_listing_read_parity.test`, `acl_catalog_scale.test`, the doors' catalog tests)
  unchanged but for the four divergences above (each a test that fails before); a listing straddling a write refuses
  rather than mix (a new test); the benches (`metadata_scale.py`, `door_catalog.py`, `catalog_scale.py`) before and
  after - no listing slower, the per-role growth measured.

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
