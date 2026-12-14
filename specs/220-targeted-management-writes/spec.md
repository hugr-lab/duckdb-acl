# Spec 220: a management write says what it touched - a role's grants, an object, a catalog

- **Status**: implemented
- **Date**: 2026-12-14
- **Author**: the owner (relayed from the hugr-platform load test, its spec 028: "сброс кеша сделать более точным если
  возможно"), Claude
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
version it made - spec 213 C); one that is unsure declares nothing, the full flush. New kinds beside `object` and
`source`:

- **`role`** (`name` the role, `vcat` the catalog it is on - for reading): the role's grant rows changed - its chunk,
  whether it is known (a role is known by a catalog grant too), every role set holding it.
- **`catalog`** (`vcat`, `name` ''): the catalog's own row - the names index and the listings.

| write | declares |
| --- | --- |
| `CREATE VIRTUAL CATALOG c` | `catalog` c |
| `CREATE` / `ALTER VIRTUAL TABLE`/`VIEW c.n`, a relation's key, `COMMENT ON` a relation / its column | `object` c.n |
| `GRANT` / `REVOKE CATALOG`, `ALTER GRANT`, `GRANT TABLE`/`VIEW`/`OBJECT` (its catalog grant ensured), `REVOKE TABLE` | `role` r |
| `DROP VIRTUAL TABLE c.n` | `object` c.n + `role` per role whose grant on it goes (a reference going: anything) |
| `DROP VIRTUAL CATALOG c [CASCADE]` | `object` per relation, `role` per role with a grant on c, `catalog` c - anything when c holds a function, a schema, a schema's dropped mark or a reference, or past 1000 names |

Everything else stays the full flush: roles (create, claims, drop), mappings, issuers and clients, users, resource
groups and their bindings, scripts, function categories / grants / virtual functions, schemas (aliases, expansions -
an alias reads names nobody lists; schema grants re-materialize every role's inherited caps), admin bundles, platform
grants, catalog comments, references, source bindings.

### What a node drops

`ReadChanges` accepts `role` (a role named) and `catalog` (a catalog named); anything else unreadable is the full flush
(an older build, which knows neither, flushes - fail closed). `EnsureFresh`: `role` → `role_generations[role]++`;
`catalog` → `objects_generation++`; `object` → its name's generation **in its catalog** (below) and
`objects_generation++`; `source` (spec 214) as before, the leaf's generation in every catalog.

**A role's generation is part of every key its grants shape**: its chunk (`acl_role_chunk`), whether it is known
(`acl_known_role`), and - through `RoleSig` / `RoleSetSig` (each role length-prefixed, `@<generation>` where it has
one) - every role set's: `acl_objects`, `acl_functions`, `acl_rights`, `acl_callable`, `acl_description` (it took its
own copy of the role set's key, now RoleSig's) and `acl_listing_objects`. A version that changed one role's grants is
read again by the role sets holding it, and by nobody else; the names index, the objects' chunks, the function model,
the identity model and every other role's chunk stay. Generations only grow within an epoch; a full flush (a new epoch)
clears them.

### A name's generation is its catalog's

Spec 213 counted an object's change by its folded leaf across catalogs (a written name in any catalog, schema or USE
ends in it), so `dyn3.orders` moved every reader's `sales.orders` - in the load, the readers' busiest names. Now an
object's change is counted by (its catalog folded, its leaf) (`catalog_name_generations`); a source's (spec 214) still
by the leaf alone (`name_generations`: a physical table reaches every catalog over it). A key carries the leaf's
generation plus the name's in each catalog it can answer in:

- an object's chunk (`acl_object_chunk`) and a description (`acl_description`): its own catalog;
- a written name's resolution (`acl_objects`): every catalog the role set's reading can answer in -
  `ReadingCatalogs`: the catalogs its roles hold a catalog, schema or object grant on (a relation answers only in a
  held catalog - `RelationRowsFromChunks`' JOIN grants - and an alias the same) and the name's first part. They come
  from the role chunks, kept per `RoleSig` (`held_catalogs`, bounded at 4096 role sets; the key carries the roles'
  generations, so a grant that changes them is a new entry); read past the adopted version, the answer is computed and
  not kept.

A name reached through a live schema alias answers in the alias's catalog (a held one), a principal's view reads its
names by their canonical keys (`catalog.path`, spec 169) - both in the set.

### Keys taken before the read

A chunk read at the scope's version was kept under a key computed after the read (`key_of` at `Keep`): a change
adopted between the two gave the name a new generation, and the old version's chunk was kept under it - answering the
old grants (or the old object, spec 213's own case) as the new. Each key is now taken once, before anything is read
(the role chunks', the objects', `KnownRoles`'); an answer read before a change is kept, at worst, under the
generation it was read at.

## Enforcement & security

A role's grants are read again by every role set holding the role at the next statement after the version is adopted;
a stale grant, revoke, mask or "unknown role" is the failure this must not have - the tests read each at once. A
writer that cannot bound its effect declares nothing (the full flush), and a node that cannot read a row flushes. The
change log is written in the write's own transaction (spec 213 C) with the version row taken first (spec 219).

## Testing

- `acl_policy_changes_targeted.test`: a name's generation is its catalog's - another catalog's `orders` (created,
  granted to another role) reloads nothing of a reader's `orders`, its own catalog's change answers at once, a second
  catalog granted answers at once; a relation written under a live schema alias's path answers at once; another
  catalog's principal view over the object reads the change at once. Each write's rows (catalog, object, role; a role's creation and a catalog with a
  function: none); a grant to one role re-reads that role's chunk only (`acl.policy.cache_loads{kind=role}`); an
  object's change leaves every role chunk; grant / mask / revoke of an object grant and a catalog grant answered at once
  (reads, DESCRIBE, `information_schema.tables`); a role known only by its catalog grant known once granted, unknown once
  revoked; a dropped relation with its grants and a dropped catalog (objects, roles, its row); another node's `role` row
  read targeted, an unknown kind and a role row naming no role flushed.
- `acl_policy_changes.test`: a catalog grant writes its role's row. `acl_role_union_audit.test`: the union is
  recomputed when a role of the set changes (an unrelated object's change no longer empties it).
- A local measure (the same build; a reader on `sales` while an administrator cycles the load test's writes on
  `dyn<i>`, 10 cycles, 6 reads after each write; "before" = a full flush after each write):

  | | role | object | names | listing | wall |
  | --- | --- | --- | --- | --- | --- |
  | full flush (before) | 160 | 400 | 80 | 80 | 5.3 s |
  | role generations, leaf across catalogs | 0 | 40 | 40 | 40 | 2.8 s |
  | spec 220 (a name's generation per catalog) | 0 | 0 | 40 | 40 | 2.7 s |

  What is left is the names index and the listings - one read each per object or catalog created or dropped (both
  span the catalogs).

## Alternatives considered

- **Per domain epochs** (identity, functions, policy): a grant would still re-read every role set's chunks and objects.
- **The names index and the listings per catalog**: the index spans every catalog (one read); a listing's key could
  carry its catalogs' generations as `acl_objects` does - the next step if they show in the load.
- **Declaring schema grants per role**: they re-materialize every role's inherited caps under the schema - kept as the
  full flush.
