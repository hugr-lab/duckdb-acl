# Spec 220: a management write says what it touched - a role, an object, a catalog, the functions

- **Status**: implemented
- **Date**: 2026-12-14
- **Author**: the owner (relayed from the hugr-platform load test, its spec 028: "сброс кеша сделать более точным если
  возможно"; then: roles, functions and schemas targeted too), Claude
- **Builds on**: spec 189 / 203 (acl's caches in the object cache, keyed by the version's epoch), 213 (a version's
  change log; an object's change drops only what its name shaped), 219 (a write takes its version row first)

## Problem

Spec 213 made a principal's DDL records targeted; every management write still declared nothing, so each was "anything
changed" and every node dropped every cache (a new epoch). The load test's catalog administrator - about 9 writes a
cycle (`CREATE VIRTUAL CATALOG`, 2 x `CREATE VIRTUAL TABLE`, `GRANT TABLE … RLS`, `GRANT TABLE … MASK`, `GRANT CATALOG`,
`REVOKE CATALOG`, `DROP VIRTUAL CATALOG … CASCADE`), 10 cycles in 5 minutes - took the `users` nodes' cache loads to
1,763 and 2,757 (30-60 without it) and the mean decision time to 2.0-2.6 ms (0.2-0.6 ms), though none of those writes
touched what the users read.

## Design

### What a write says

A writer whose effect is bounded declares it (`CatalogBackend::PolicyChange`, written to `policy_changes` with the
version it made - spec 213 C); one that is unsure declares nothing, the full flush. The kinds:

| kind (`vcat`, `name`) | meaning |
| --- | --- |
| `object` (c, n) | a relation's own rows (spec 213) |
| `role` (c or '', r) | a role's own rows: its grants, claims, comment, bundles, point grants, scripts, group bindings |
| `catalog` (c, '') | anything in catalog c: its row, a schema, a refresh of all its objects |
| `function` (c, f or '') | a virtual function's rows ('' = any of c's) |
| `function_grants` ('', r or '') | the function model - a role's function grants (r), or categories / every role's grants ('') |
| `source` (db, schema.table) | a source's metadata (spec 214) |

| write | declares |
| --- | --- |
| `CREATE VIRTUAL CATALOG c` | `catalog` c |
| `CREATE` / `ALTER VIRTUAL TABLE`/`VIEW c.n`, a relation's key, its or its column's comment, `ANALYZE VIRTUAL TABLE c.n` | `object` c.n (ANALYZE: + the roles whose grants it judged again) |
| `ANALYZE VIRTUAL CATALOG c` | `catalog` c + those roles |
| `DROP VIRTUAL TABLE c.n` | `object` c.n + the roles whose grants on it go (a reference going: anything) |
| `DROP VIRTUAL CATALOG c [CASCADE]` | `catalog` c, `function` c '' (when it holds one), the roles holding a grant on it (a reference: anything) |
| `GRANT` / `REVOKE CATALOG`, `ALTER GRANT`, `GRANT` / `REVOKE TABLE`/`VIEW`/`OBJECT` | `role` r |
| `GRANT` / `REVOKE SCHEMA` | `role` r; the inherited rows re-materialized after it: the roles they leave or reach (none: no write) |
| `CREATE` / `ALTER` / `DROP VIRTUAL SCHEMA` (alias, expansion), `REFRESH` | `catalog` c and `function` c '' (an alias may reach functions; a drop: + the roles whose grants go; a reference: anything) |
| a schema's comment | `catalog` c |
| `CREATE ROLE`, `SET CLAIMS`, a role's comment, `GRANT` / `REVOKE ADMIN`, point grants on `platform`, a role's or a grant's script, `GRANT` / `REVOKE RESOURCE GROUP` | `role` r |
| `DROP ROLE r` | `role` r - anything when a mapping names it (the identity model) |
| a virtual function's create / alter / drop / key / comment | `function` c.f (a drop: + the roles whose grants on the name go; a reference: anything) |
| `GRANT` / `DENY` / `REVOKE FUNCTION … TO ROLE r` | `function_grants` r (to every role: '') |
| a function category's create / drop / members / comment | `function_grants` '' |

Still the full flush (nothing declared): mappings, issuers and clients, native users, a resource group's own rows and
script, catalog comments, references, source bindings, a role's or catalog's drop past 1000 roles.

### What a node drops

`ReadChanges` accepts these kinds (a `role` naming a role, `catalog` / `function` naming a catalog, `object` both);
anything else is the full flush - an older build, which knows none of the new kinds, flushes (fail closed). Generations
only grow within an epoch; a full flush (a new epoch) clears them all.

| kind | the node counts up | in the keys of |
| --- | --- | --- |
| `object` c.n | (c, leaf) - `catalog_name_generations`; the objects' | that name's entries in c; names index, listings |
| `catalog` c | c - `catalog_generations`; the objects' | every name of c's; names index, listings |
| `role` r | r - `role_generations` | r's chunk, `acl_known_role`, `acl_role_claims`; every role set holding r (`RoleSig`): `acl_objects`, `acl_functions`, `acl_rights`, `acl_callable`, `acl_description`, `acl_listing_objects`, `acl_session_scripts` |
| `function` | the functions' (`functions_generation`); the objects' | `acl_functions`, `acl_callable`, `acl_function_chunk`; names index, listings |
| `function_grants` | the function model read again; r's generation, or ('') the functions' | the model's decisions (keyed by the model), as above |
| `source` | the leaf's, in every catalog (`name_generations`) | spec 214 |

**A name's generation**: an object chunk and a description carry their own catalog's; a written name's resolution
(`acl_objects`) carries the name's generation in every catalog the role set's reading can answer in - `ReadingCatalogs`:
the catalogs its roles hold a catalog, schema or object grant on (a relation answers only in a held catalog -
`RelationRowsFromChunks`' JOIN grants - and an alias the same) and the name's first part; kept per `RoleSig`
(`held_catalogs`, ≤ 4096), read past the adopted version: the answer is computed and not kept. So `dyn3.orders` no
longer moves a reader's `sales.orders`; a name reached through a live alias answers in the alias's catalog, a principal's
view reads its names by their canonical keys (`catalog.path`, spec 169) - both in the set.

### Keys taken before the read

A chunk read at the scope's version was kept under a key computed after the read (`key_of` at `Keep`): a change
adopted between the two gave the name a new generation, and the old version's chunk was kept under it - answering the
old grants (or the old object, spec 213's own case) as the new. Each key is now taken once, before anything is read (the
role chunks', the objects', the functions', `KnownRoles`', `LoadRoleClaims`'); an answer read before a change is kept,
at worst, under the generation it was read at.

## Enforcement & security

What a change shapes is read again at the next statement after the version is adopted; a stale grant, revoke, mask,
claim, bundle, function grant, schema grant or "unknown role" is the failure this must not have - the tests read each at
once. A writer that cannot bound its effect declares nothing (the full flush), and a node that cannot read a row flushes.
The change log is written in the write's own transaction (spec 213 C) with the version row taken first (spec 219). Raw
SQL into the policy tables must bump `policy_version` itself (a version with no row: the full flush) - a write of acl's
no longer stands in for it.

## Testing

- `acl_policy_changes_targeted.test`: each write's rows; a grant to one role re-reads that role's chunk only; an object's
  change leaves every role chunk; another catalog's same leaf reloads nothing of a reader's; grant / mask / revoke /
  DESCRIBE / `information_schema.tables` answered at once; a role known only by its catalog grant; a relation and a
  catalog dropped with their grants; a relation under a live alias's path; another catalog's principal view; roles
  (creation reloads nobody's chunk; claims, bundle, drop answered at once; a mapped role's drop: anything); functions (a
  virtual function, a function grant to one role - nobody else's chunk -, a category and its grant, its drop); schemas
  (an alias created and dropped, a schema grant with no inherited rows - one version, an ancestor's grant reaching a
  nested expansion - two versions, both the role's); ANALYZE of a table and of a catalog; another node's `role` row read
  targeted, an unknown kind and a role row naming no role flushed.
- Adjusted: `acl_policy_changes.test` (a grant writes its role's row), `acl_role_union_audit.test` (a union is
  recomputed when a role of the set changes), `acl_source_cache_reset.test` (the watermark at the next version),
  `test_acl_view_as.cpp` (raw rows bump the version themselves).
- A local measure (the same build; a reader on `sales` while an administrator cycles the load test's writes on
  `dyn<i>`, 10 cycles, 6 reads after each write; "before" = a full flush after each write):

  | | role | object | names | listing | wall |
  | --- | --- | --- | --- | --- | --- |
  | full flush (before) | 160 | 400 | 80 | 80 | 5.2 s |
  | spec 220 | 0 | 0 | 40 | 40 | 2.6 s |

  What is left is the names index and the listings - one read each per object or catalog created or dropped (both
  span the catalogs).

## Alternatives considered

- **Per domain epochs** (identity, functions, policy): a grant would still re-read every role set's chunks and objects.
- **A schema's generation per path**: a live alias reads names nobody lists, so a schema's change is its catalog's.
- **The names index and the listings per catalog**: the index spans every catalog (one read); a listing's key could
  carry its catalogs' generations as `acl_objects` does - the next step if they show in the load.
