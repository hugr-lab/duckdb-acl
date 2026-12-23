# Spec 231: a resource group's write drops only its scripts; which sources a role reaches

- **Status**: implemented
- **Date**: 2026-12-23
- **Author**: Claude, from the owner's question of 2026-12-23
- **Follows**: spec 220 (a management write says what it touched), spec 120 (`acl_exposures`); used by hugr-node spec 070

## Summary

Two costs around resource groups grew with the whole policy. A write of a group's own row (its limits, its comment, its
default mark, its script) made every node drop every policy cache; it now drops the group's scripts only. And the
question "which of these sources do these roles reach" had one answer, `acl_exposures`: every role's rights on every
object, one source at a time. `acl_reached_sources(roles, sources)` answers it for the roles asked, and stops at the
first object that proves it.

## Problem

- `CREATE | ALTER | DROP RESOURCE GROUP`, its comment, its default mark and its session or user context script declared
  no change (spec 220), so every node took the full flush: the names, the objects and every role's grants read again
  from the policy store. To raise a group's limits under load is just when that hurts.
- hugr-node's note on a grant (its specs 035 and 068) asks who reads each source of the profile. 2,000 objects and 200
  roles: 4.2 s for one `GRANT TABLE` to a role whose group lists its sources, 0.005 s for any other role. The time
  grows with roles times objects.

## Design

**A group's row is a change of its own.** `policy_changes` gains the kind `group` (`vcat` '', `name` the group),
declared by `CatalogCreateResourceGroup`, `CatalogAlterResourceGroup`, `CatalogSetDefaultResourceGroup`,
`CatalogCommentResourceGroup`, `CatalogDropResourceGroup` and `CatalogSessionScript` for a group's own script. What a
node keeps of a group is only its scripts (`acl_session_scripts`): placement and limits are read from the store at every
open. That key now carries the group's generation (`GroupGeneration`), as it carries its roles'.

A node of an earlier build does not know the kind and takes the full flush, as spec 220 has it for any unknown row: no
schema step.

**`acl_reached_sources(roles VARCHAR[], sources VARCHAR[])`** -> `source, role, catalog, object`: the asked sources (names
of attached databases) that at least one of the roles reaches, one row each, with the first grant found that proves it
(`object` NULL: the catalog grant's own RLS). A caller that keeps the answer can tell from `policy_changes` whether a
later write touched its proof (hugr-node spec 071). The rule is `acl_exposures`' own:

- a source is read by a relation's physical name, a live alias, a view's body, a relation's RLS, a computed column, a
  function's target or template, and a grant's own RLS and masks; a body that does not parse is judged by its text;
- a role reaches it when it holds a capability on one of those objects, decided by the resolver's `GrantDecisions`.

What it reads is bounded by the question: the catalogs the roles hold and the grants of those roles. Decisions are asked
in steps (4 names, then 64, 1,024, 4,096) until one says yes, and a source already reached is not asked again. 20,000 objects
and 2,000 roles: 27 ms for one role, 47 ms for all of them together, 225 ms for a role that holds the catalog and gets
nothing of it (every name is asked).

## Enforcement & security

- Nothing in the decision of a statement changes. A cache dropped too little would serve a stale answer, so the test
  covers each group write: the script is answered as written at once, also when another node wrote it.
- A `group` row with no name is the full flush.
- `acl_reached_sources` is in the never set as every `acl_*` name: no principal calls it and no grant by name opens it.
  It has no platform form; its caller is the platform's own part.

## Testing

- `acl_policy_changes_targeted.test`: what each group write declares, no cache read again after any of them, the script
  at once (this node's write and another's), a row with no name.
- `acl_reached_sources.test`: the proofs (a relation, a grant's RLS on a catalog); every pair of seven roles and ten sources compared with `acl_exposures`; then the answers
  said out, a role that gets only the last of 40 names, an empty and a NULL list, a revoke, the refusals.

## Alternatives considered

- **A role argument on `acl_exposures`**: it still decides every object of the role, once per source; the caller only
  needs yes or no.
- **To keep the answer per role**: 27 ms next to a written grant needs no cache.
