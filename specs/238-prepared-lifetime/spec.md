# Spec 238: how long a prepared statement runs as it was decided

- **Status**: draft
- **Date**: 2026-12-24
- **Author**: Claude, with the owner's decision: a prepared statement may run under the policy it was prepared under; what
  must stop at once is stopped by ending the session; a setting bounds the rest
- **Amends**: spec 045 / 047 (a reservation holds what was decided at its creation)

## Summary

A Flight prepared statement keeps running as it was decided, whatever the policy became. Ending its session now ends
that, and `acl_flight_prepared_lifetime` bounds it in time.

## Problem

Measured on the door:

- After `REVOKE CATALOG` a prepared SELECT and INSERT ran on. After a narrower row filter a prepared SELECT answered by
  the old one. That is accepted.
- Killing the session (`acl_session_kill`) did not stop them. The reservation holds the session's connection, so the
  connection stayed open, its temporary tables with it. The client's next call opened a new session with the same
  token, and the handle is checked against the principal, not the session.
- Each use prolongs a handle, so nothing bounded the time either.

## Design

A reservation notes the session it was prepared on, when, and the columns it announced. Before it runs,
`CurrentReservation` asks two questions:

1. Did that session end - killed, idle, expired, closed?
2. Is `acl_flight_prepared_lifetime` over? Seconds, GLOBAL, default `0` = no limit. Counted from the decision; use does
   not prolong it.

If neither, it runs as it is. Otherwise its text is prepared again under the policy of now:

- on the session's own connection while the session lives (its transaction and temporary tables are there), else on the
  calling session's; the old connection is let go;
- with the parameters bound to the handle;
- a refusal is the call's answer. The handle stays, and the next call tries again;
- a result with other columns or types is refused: `the statement's result changed since it was prepared - prepare it
  again`.

The record in the map is replaced, not edited: a concurrent call finishes with the one it holds.

**A client's first call** has no cookie yet, so what it prepares belongs to a per-call session. Its first use with a
cookie prepares it again and gives it to that session. Without this it would outlive every kill. A client that never
sends the cookie has no session to kill: the lifetime alone bounds its handles.

**Tickets** (GetFlightInfo to DoGet) follow the same two rules. A ticket from a per-call session is not prepared twice.

**What already ran** (spec 111: a count, a management statement) is answered from the kept result.

DDL kept as text (spec 153) is decided at each execution, as before.

## Enforcement & security

- The owner check is unchanged and comes first.
- Preparing again goes through the parser override like any statement, with an audit event of its own.
- The statement mode is the one it was prepared in, judged again.
- The setting is read at each execution: lowering it reaches handles already prepared.

## Testing

`test/e2e/flight/prepared.sh`, the ADBC driver and a raw Flight client: the default keeps the decision; a kill ends it for
SELECT, INSERT, a bound parameter, a temporary table and a ticket; a refused handle works once the right is back; the
lifetime with and without use, in an open transaction, with `executemany`, without a cookie; a changed result.

## Not covered

- A killed session's connection is released when its handle is used next, or swept with the idle timeout. Its temporary
  tables stay in memory until then.
- Quack has no handle of this kind: its door decides each request.

## Alternatives

- **Deciding again whenever the policy version moved.** The owner prefers the simple rule: a prepared statement keeps
  its decision.
- **Forgetting the handle when the session ends.** A client whose session merely idled out would have to prepare again
  for no reason.
