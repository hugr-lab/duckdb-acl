# Spec 264: a definition's names stay names, and its body is judged whole

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: hugr-lab

## Summary

Whoever administers a catalog writes physical names, bodies and expressions that the node later reads as itself. This
spec makes three rules hold everywhere: a name reaches SQL as a name, a body is judged in every place where an
expression or a table may stand, and a probe of a definition evaluates nothing of its author's.

## Problem

- Some probes put a stored name key into SQL as text. A key is quoted only when a part holds `.` or `"`, so a name with
  other characters was read as SQL, not as a name.
- The checks of a body walked it by duckdb's `ParsedExpressionIterator`, which leaves out what duckdb's binder binds by
  itself: a PIVOT's `FOR` expressions and `IN` entries, a NEAREST join's ranking expression, an `AT` clause, the targets
  of `USING KEY`. What stood there was not judged.
- `SHOW <name>` was left out when a CTE had that name, while duckdb looks it up in the catalog.
- A function granted `AS USER` was accepted in a stored body, which runs in the node's context.
- A qualified call that is no member of a category was judged by its last part even when the node has a function of the
  qualified name.
- `refresh_schema_objects` was judged by its path as written, the call reads it as a key.

## Design

**Names.** SQL over a physical name is built from `NamePath::KeyToSql(key)`, in the key probes, the definition lineage,
`acl_check_catalog` and the `REPAIR` forms. A source's cache reset script is filled in one pass
(`FillSourceReset`), so a name that reads like a placeholder is a name.

**One walk** (`acl_body_walk.hpp`). `VisitBodyNode` visits every place of a query node; `VisitRefExpressions` gives the
expressions one table reference holds. Both work on duckdb's parsed tree. The checks of functions (`WalkBodyCalls`), of
sources (`BodyTables`, `ScopedReferences`) and the baking of markers share them. A kind of node or reference the walk
does not know is an error: a new one of duckdb's is added at the pin bump (spec 139's sweep).

**The probe connection** (`acl_probe.hpp`). `ProbeConnection::Query` takes one SELECT and nothing else, and marks its
context; every function registered by `MarkAclScalar` refuses to run under the mark.

**The author's rights in a body** (`AuthorizeBodies`). A function the author holds `AS USER` is refused: a definition
calls it by `acl_user_call`. The method-call reading of a qualified name (`x.lower()`) is taken for a scalar only, and
only where the node has no function of that name.

**Administration.** `set_source_cache_reset` and `drop_source_cache_reset` are the policy bundle's and are never granted
by name: the script runs as the node. A `passthrough` row written for one catalog grants nothing. The SQL form of a
platform function (`PlatformReadFunctionSql`) passes `AuthorizeSources` as its statement does.

**Types of a body.** An ENUM's labels are its source's data, so a type a definition names - a cast's, a declared
parameter's, a leaf of `from_json`'s structure - is judged as a table is: the engine's own, or one inside a source the
author is granted. `WalkBodyCalls` reports them beside the calls. The structure of `from_json` in such a definition is a
constant: what a call computes cannot be judged when it is written.

**Sources.** A name of a database the node has not attached has no known schema: only a grant of the whole database
reaches it. `acl_check_catalog` asked by a principal gets its granted sources from `AuthorizeSources`; what a source it
is not granted holds beyond the catalog is counted, not named.

**Roles.** A right to a policy set administers, as a catalog's `manage` does: given to a role that a mapping or a native
user reaches, it is passthrough's. The same holds whichever comes first, the grant or the user, and within one batch.

**The working copy.** The copy of the policy a load keeps is named `acl_load_<uuid>` and counts as the policy store
itself: no definition names it and no source grant reaches it.

**Policy sets.** Under a right to a set:

- a catalog's grant gives or takes data capabilities alone (`HandsOutMore`, a list of what is allowed): `manage` and
  `secrets` are the policy bundle's;
- a body's functions are judged by the node's policy as it stood, never by what the same document grants;
- a set is planned by the policy bundle, a right to it, or an administrator of a catalog; its repository is said, and a
  thing released from it, by the bundle or `SYNC`;
- a refusal to someone else names only an object, and that a role administers is said after the entry's own statements
  are judged;
- a catalog's grant whose capabilities are not stated grants them all, so a sync that would take it away shows it.

## Enforcement & security

Every rule fails closed: an unknown node kind, a name that cannot be looked up, a probe that is not one SELECT are
refusals. No parameters are added.

**Cost.** The checks of a body run where a definition is written. On the path of a client's statement only the baking of
markers changed its walk. `test/bench/rewrite_cost.py -n 2000`, best of three runs each, before and after, under a
policy: a point read 340 and 320 µs, a scan 388 and 370, four references 1158 and 1234 - within the spread of one build.

## Testing

A negative test for each rule, and the forms that must keep working: `acl_names_and_bodies.test` (names, bodies,
probes), `acl_rights_and_sources.test` (types, sources, roles, the check), `acl_policy_set_limits.test` (policy sets), and
the native user's part in `acl_native_users.test`.

## Alternatives considered

- Quoting each part of every stored key: changes every stored policy, and SQL text would still be built from keys.
- Extending duckdb's iterator: not ours to change, and its callers rely on what it skips.

- Attaching the working copy `HIDDEN`: the loader lists its tables through `duckdb_tables()`, which leaves it out.

## Follow-ups

- None.
