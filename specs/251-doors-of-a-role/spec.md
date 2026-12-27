# Spec 251: which doors a role may use

- **Status**: implemented
- **Date**: 2026-12-27
- **Author**: hugr lab

## Summary

A role says through which doors its members may come: Flight, quack, TDS. One rule for every door, judged where a
session opens; what a role that says nothing has is a setting of the node. Whether a door is open at all, and on which
port, stays the node's configuration (hugr-node).

## Problem

Whoever has a role that holds anything can sign in at every door the node opened. With the TDS door (spec 250) that is
no longer wanted: it is for linked servers and for the tools of SQL Server's users, and an operator wants to say who
they are.

## Design

```sql
ACL ADMIN ALTER ROLE reports SET DOORS (tds, flight);
ACL ADMIN ALTER ROLE service SET DOORS ();            -- no door: a gateway's role
ACL ADMIN ALTER ROLE reports DROP DOORS;              -- unstated again
SET GLOBAL acl_default_doors = 'flight,quack';        -- what an unstated role has; 'flight' by default
```

- The names are the doors' own in the audit: `flight`, `quack`, `tds`. An unknown name is refused where it is written,
  in the statement and in the setting.
- **Unstated means `acl_default_doors`**, `flight` out of the box (the owner, 2026-12-27). So a node that serves quack
  to roles that state nothing has to set it: **this breaks such a node at the upgrade**, and hugr-node sets it from its
  configuration. The setting is global only.
- **Roles add up**, as every grant does: a principal may use a door when one of its roles may; an unstated role brings
  the default ones. There is no deny. A role the policy does not know (an IdP's own) adds nothing; a principal with
  none it knows has the default.
- Stored in `role_doors(role, door)`, beside `role_act_for`; one row with the door `''` is `SET DOORS ()`, no row is
  unstated. Schema v38, min_reader 38: an older build would seat a role at every door. The change is a `role` change of
  the change log, so other nodes adopt it as any grant.
- Judged in `SessionOpenBody`, after the principal is known and before the resource group: a principal without the
  right learns nothing about the groups. Reason code `door`. Flight answers `PERMISSION_DENIED` (the token is good, so
  a driver must not look for another), quack its refusal of a session, TDS a failed login.
- A session that is open stays open until it ends: for one that must not, there is `acl_session_kill`. A session that
  moves to another node (spec 135) opens there and is judged again, and so is each call without a cookie.
- `ACL ROLE` / `ACL TOKEN`, `acl_bind_role` and `acl_session_open` are a gateway's, not a door's, and are not judged.
- An administrator who looks as somebody else (`x-acl-view-as`) and a pool that acts for a user (spec 223) come through
  the door by their own role.
- The `policy` bundle's alone, never granted by name, as `ACT FOR` is.
- Seen in `platform.roles.doors` (NULL unstated, `[]` none) and `acl_role_doors()`. In a policy file `doors` is a role's
  field, where `[]` is no door; in a policy set it is a thing of its own, and goes when the file no longer says it.

## Enforcement & security

- Fail-closed: a source that cannot be read is `source_error`, as for the rest of a session's opening; a setting that
  is no list of doors is refused.
- The right to a door is about the way in, not about data: what a role may read is the same at each door.
- `platform` administrators are judged as everybody. If all of them lose their doors, the way back is a gateway's
  `ACL TOKEN` or the node's own connection.

## Testing

- `test/sql/acl_doors.test`: the grammar and its refusals, the default, the union, unknown roles, an open session that
  stays, the gateway's ways, who writes it, the listings, a policy file, a policy set. quack's sign-in is SQL there.
- `test/e2e/flight/auth.sh` (PERMISSION_DENIED, and back), `test/e2e/tds/run.sh` (a role that states nothing).
- The copies of a policy - load, export, backup, parity - carry the table; `make schema-check` the step.

## Alternatives considered

- **A capability on the MAIN catalog grant** (as `temp` is): the right is not about a catalog, and a role without a main
  catalog would have nowhere to state it.
- **A grant on an object of the `platform` catalog**: those are for administration.
- **A setting of the resource group**: a group is about resources and placement, and one user has one group but several
  roles.
- **A fixed default** (Flight and quack, the draft): the node knows which of its doors are everyone's.
- **A column of `roles`**: a policy set could not tell a role's doors from the role, and every re-create of a role would
  have to carry it.
