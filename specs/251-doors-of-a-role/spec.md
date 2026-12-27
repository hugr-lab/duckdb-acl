# Spec 251: which doors a role may use

- **Status**: draft
- **Date**: 2026-12-27
- **Author**: hugr lab

## Summary

A role says through which doors its members may come: Flight, quack, TDS. One rule for every door, judged where a
session opens. Whether a door is open at all, and on which port, stays the node's configuration (hugr-node).

## Problem

Whoever has a role that holds anything can sign in at every door the node opened. With the TDS door (spec 250) that is
no longer wanted: it is for linked servers and for the tools of SQL Server's users, and an operator wants to say who
they are.

## Design

```sql
ACL ADMIN ALTER ROLE reports SET DOORS (tds, flight);
ACL ADMIN ALTER ROLE service SET DOORS ();            -- no door: a gateway's role
ACL ADMIN ALTER ROLE reports DROP DOORS;              -- unstated again
```

- The names are the doors' own in the audit: `flight`, `quack`, `tds`. An unknown name is refused where it is written.
- **Unstated means `flight` and `quack`**: nothing changes for a policy that exists, and a new door is never opened by
  an upgrade. The same rule as for capabilities (spec 012): what is outside the default has to be named.
- **Roles add up**, as every grant does: a principal may use a door when one of its roles may. There is no deny.
  A principal without a role in the policy is as one whose role states nothing.
- Stored in `roles.doors` (a list as text, NULL = unstated); a schema step. The change is a `role` change of the change
  log (spec 233), so other nodes adopt it as any grant.
- Judged in `SessionOpenBody`, after the principal is known and before the resource group: a principal without the
  right learns nothing about the groups. Refusal code `door`, the reason in the audit only: `role(s) ... may not use the
  door tds`. Flight answers `PERMISSION_DENIED`, quack its refusal of a session, TDS a failed login.
- A session that is open stays open until it ends: for one that must not, there is `acl_session_kill`. A session that
  moves to another node (spec 135) opens there and is judged again.
- `ACL ROLE` / `ACL TOKEN`, `acl_bind_role` and `acl_session_open` are a gateway's, not a door's, and are not judged.
- An administrator who looks as somebody else (`x-acl-view-as`) and a pool that acts for a user (spec 223) come through
  the door by their own role.
- Seen in `acl_roles()` and `platform.roles`, column `doors`.

## Enforcement & security

- Fail-closed: a source that cannot be read is `source_error`, as for the rest of a session's opening.
- The right to a door is about the way in, not about data: what a role may read is the same at each door.
- `platform` administrators are judged as everybody. If all of them lose their doors, the way back is a gateway's
  `ACL TOKEN` or the node's own connection.

## Testing

- sqllogictest: the grammar, unknown names, the listing, the schema step.
- End to end at each door: unstated, stated, `()`, two roles that add up, a revoke before the next sign-in, an open
  session that stays; the audit's code.
- Negative: a refusal tells the client nothing of the reason.

## Alternatives considered

- **A capability on the MAIN catalog grant** (as `temp` is): the right is not about a catalog, and a role without a main
  catalog would have nowhere to state it.
- **A grant on an object of the `platform` catalog**: those are for administration.
- **A setting of the resource group**: a group is about resources and placement, and one user has one group but several
  roles.

## Open

- Whether an unstated role should have `tds` too. The draft says no.
