# Spec 273: sign-in, sessions and keys at the doors

- **Status**: implemented
- **Date**: 2026-12-30
- **Builds on**: 023 / 095 (an issuer's documents), 061 (the quack provider secret), 064 / 192 / 206 (password sign-in),
  120.3 (view-as), 238 (prepared statements), 250 (the TDS door), 269 (sign-in limits)

## Problem

What a door says and does around a sign-in, and what holds for a session afterwards, was decided door by door. This spec
states one rule for each: what a refusal says, how long a native user's session follows the user, what an issuer's
document may cost, what a log holds, and which statement may run on a session's connection.

## Design

**A password sign-in's refusal** (Flight). Once a password is judged, every refusal is `acl: authentication failed`,
whoever judged it, and the audit's `door` event has the reason. What is said before that is the door's configuration (no
client with the password flow, several of them), the same for every login. Several clients and no name: a login the node
does not know is judged as a wrong password, in its time. A client that said `x-acl-sign-in: idp` hears `the node cannot
decide now` when the IdP does not answer; one that said nothing hears the flat refusal.

**Failures of an IdP's logins are counted by the node**, as its own users' are: `idp_sign_in_limits`, apart from theirs. An
IdP that did not answer, or answered 5xx, judged nothing. A full table of logins forgets the one with the fewest failures.

**A native user's session follows the user.** It keeps a hash of the user's ticket key. A statement compares it with the key
of now, at most every 10 s, through the cache a ticket is verified with (60 s): a dropped user's or a new password's
session ends as killed on every node, within about a minute. A storage that does not answer ends no session.

**A ticket's login** has the form a user's may have, else the ticket is none. A login that was not found is remembered
apart, 1024 of them.

**An issuer's document** is at most 1 MiB, comes within 10 s, and is not followed through a redirect:
`acl_jwks_locations` judged the location, not where it leads. One token reads a location at a time; the others take the
copy at hand or wait for that read. A read that failed is not repeated for 2 s. Locations are told apart by letter case.
A secret whose URL is `local` names no issuer.

**A provider secret** (`TYPE quack, PROVIDER oidc`) that sends a password or a client secret names its `ISSUER`; a door's
advertised one serves the other flows, and is https unless the door is on this machine. What an issuer answers is printed
as plain characters. Under a principal the provider is refused: it signs in from where it runs, which would be the node.

**The quack log** names a connection by its label and a hash of its id, and a statement by a hash of its text. An
invalidated database is told to a client without the cause.

**A Flight statement runs only on a live session**: after the wait for the connection the session is judged again
(`LockLive`), a transaction's id too. What a client SET is read under the connection's lock. A Flight cookie is a key of
its own among the sessions' bindings. `GetSqlInfo` needs a token as every other call does. A door whose database is closed
answers UNAVAILABLE.

**A port is one door's.** A port another process listens on is refused when the door starts (quack, Flight; TDS does so
already). The default of both servers, `SO_REUSEPORT`, lets two nodes listen on one port and the kernel deal the clients
out between them, so a client's next connection met a node that did not know it. A name of two addresses (`localhost`) is
refused when either is taken (`RequirePortFree`): a server binds the one it can and says nothing of the other.

**A prepared statement and view-as.** On a bound connection a text is decided for the mode it was read in; in another it
is refused, and in the mode the right to it is judged at each run.

**A TDS statement beside another** of its session does not wait for memory. One such statement at a time may go beyond the
node's room; a further one is refused with 40501.

## Enforcement & security

Every check refuses when it cannot decide, but one: a user storage that does not answer keeps sessions that are open, as an
issuer's outage does under the `connect` binding. No rewriter parameter is added.

## Testing

- `test/cpp/test_acl_doors_and_sign_in.cpp`: documents (size, redirect, one read, no repeat), locations by case, native
  sessions after a change on another instance, unknown logins, view-as and prepared statements, a port that is taken.
- `test/cpp/`: `test_acl_sign_in_limits` (a full table), `test_acl_memory_line` (`Join` says whether it fits),
  `test_acl_quack_embed` (the log, `ISSUER`), `test_acl_flight_exit` (a call after the database closed).
- `test/e2e/flight/auth.sh`, `ca_bundle.sh`, `run.sh`; `test/e2e/tds/memory.sh`; `test/sql/acl_secrets.test`.

## Alternatives considered

- **Tell the cluster to end a user's sessions**: a message between nodes for a rare event; the user's key is read anyway.
- **Make both sign-ins take the same time**: the IdP's answer time is not the node's to set. A client that names the
  account has nothing to learn from it.

## Follow-ups

- The timing above is documented as a limit.
- `duckdb_logs` stays in the grantable category `meta`: other log types may hold statements.
