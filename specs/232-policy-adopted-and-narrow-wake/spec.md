# Spec 232: the platform hears what a policy version changed, and a policy write attaches only the sources it probes

- **Status**: implemented
- **Date**: 2026-12-23
- **Author**: Claude, for hugr-node spec 071 (the owner's idea of 2026-12-23)
- **Amends**: spec 177 (a policy write's wake), spec 231 (`acl_reached_sources` over a detached source)

## Summary

hugr-node spec 071 keeps attached only the sources a resource group's roles are granted. It needs three things here: to
hear what a policy version changed, policy writes that do not attach every source, and an answer to "who reads this
source" that is the same whether the source is attached or not.

## Problem

- acl reads the policy's change log to drop its caches name by name (specs 213, 220, 231), and keeps what it read to
  itself. The platform would have to ask everything again after every version.
- Any policy write attached every lazy source of the node (spec 177). With spec 071 most sources are lazy on most
  nodes, so creating one role would attach all of them.
- `acl_reached_sources` read a two-part name (`lazy.t`) as a table of the default database when `lazy` was not
  attached, and missed the source.
- `acl_reached_sources` asked a role's every name while none was allowed: 25 µs a name, for every role with a grant of
  its own below the catalog. 200 such roles over 2,000 names took 10 s; 2,000 roles over 20,000 would take minutes.

## Design

- **`NodeTraits::policy_adopted(changes, everything)`**: called when the node adopts a later policy version, with the
  rows of `policy_changes` it read (`PolicyTouched`: kind, vcat, name), or `everything` where acl itself drops every
  cache: the first version read, a version without rows, too many versions at once, lost rows. It runs on the thread of
  the statement that read the version: it notes and returns, and never blocks, queries or throws.
- **The wake of a policy write** (`WakeLazySourcesForCalls`) attaches the lazy sources that
  - an argument of the call contains by name (a physical name, a body; compared as text, so an escaped quote in JSON
    does not hide it), or
  - the object of a table's grant or revoke reads, or for any other call with a catalog, anything in that catalog reads
    (`SourcesRead`): physical names, live aliases, bodies, columns, functions, the grants' own predicates and masks.

  Where this cannot be told (a call the table of functions does not know, an argument that is no constant, no catalog
  named, a function driver, an error while asking), every lazy source is attached, as before. `acl_check_catalog` and
  `acl_check_grant` still attach every one.
- **One reader of the policy's sources** (`EachSourceReader`), shared by `acl_reached_sources` and `SourcesRead`. The
  sources it is asked about are databases to it, attached or not.

- **A role's reach is decided by its own rows** (`ReachDecider`). A decision reads three of them: the object's, the
  deepest schema's over the name, the catalog's. So all the names under one own schema grant (or under none) that no
  own object grant names are decided alike, and one of them is asked; what the three rows say is asked of the resolver
  (`GrantDecisions`) once, whichever role says it. The rows of all the asked roles are read by three queries.

## Enforcement & security

Nothing is opened. The wake decides only which sources are attached before a write is judged; a source it missed would
make the write's probe fail as for a source that is down, never pass. The hook carries names of the policy's own
objects to code of the same process.

## Testing

- `test/cpp/test_acl_lazy_sources.cpp`: which of two lazy sources each kind of write attaches (a role, a catalog, a
  table, a view, grants on a catalog, on objects, under a live alias, with an RLS body); a detached source reached
  through a two-part name (fails without the fix).
- `test/cpp/test_acl_policy_version_writes.cpp`: a grant and a group's row are named, a version with no row is
  `everything`, no version tells nothing.
- `test/cpp/test_acl_reached_sources.cpp`: 60 policies written at random (nested schema grants, object grants, views,
  names that sort between a schema and its objects, quoted and differently spelled ones), every role and source as
  `acl_exposures` answers, which asks every name.
- 20,000 objects, 2,000 roles: a role allowed nothing 21 ms (it was 225), all the roles 60 ms.
- `test/sql/acl_reached_sources.test` passes unchanged over the shared reader.

## Alternatives considered

- **The platform reads `policy_changes` itself**: a second reader of the log, with its own watermark and pruning rules.
- **No wake, each probe attaches what it binds**: the probes run in many places, some through a plain connection.
