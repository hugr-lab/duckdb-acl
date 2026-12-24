# Spec 242: a read does not pay for a listing to describe its columns

- **Status**: draft
- **Date**: 2026-12-24
- **Author**: hugr-lab

## Summary

The Flight door puts the comments and tags of the read objects into the Arrow schema of a result (spec 143). For each
object it asks two listings narrowed to that object, and their planning is most of what a first read costs. The
description should be made of what the statement's decision already holds.

## Problem

Measured locally (4,000 objects, the policy in a local file, `SELECT * .. LIMIT 1` over ADBC), v0.6.16's code + spec 241:

| first reads | with the description | without |
| --- | --- | --- |
| one client, p50 | 48 ms | 6 ms |
| 8 clients, p50 | 68 ms | 11 ms |
| 8 clients, a second | 116 | 691 |

A repeated read is the same either way (3 ms): the description is kept. It is kept by the role set *with each role's
generation*, so one grant changed on a role describes every object again for everybody who holds it.

On the load stand (18,000 objects, 3 cores a node) the slow reads spend 3-4 s of `GetFlightInfo` after the decision was
made (0-220 ms), on a node at its CPU limit; a read of `sales` has a p95 of 0.41 s with a policy at rest and of 4.5 s
under changes. The description fits both; how much of the stand's seconds it is has not been measured.

## Design (to be decided)

- The object's row, its declared columns and their comments come from the policy's chunks; the source's comments and
  tags from the one catalog entry the bind has just resolved. No listing SQL.
- What does not depend on the roles (the object's and its columns' comments and tags) is kept per object, by its name's
  generation; a role's grant only selects columns, and the result's own columns are already that selection.
- One load at a time per object (`SingleFlight`).

The rule that must hold: the description says what the principal's own listing says - an existing test compares them.

## Testing

To write: parity with the listing over every form (alias, declared list, live schema alias, view, masked, hidden); a
role's change loads no description again (`acl.policy.cache_loads`); the table above measured again, then on the stand.
