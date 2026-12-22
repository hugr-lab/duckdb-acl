# Spec 229: a session's renewed token reaches who acts for it

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: found live by hugr-platform's spec 033; Vladimir Gribanov (the direction), Claude
- **Builds on**: specs 059 (`exp` judged at the connect), 078 (session observers), 207 (the user's context), 223 (a
  pool's records); duckdb-ext-common spec 025 (ACLC 6)

## Problem

tresor asks the secrets service for a user's delegation grant once, when the session opens, with the token acl hands it
in `OnSessionOpen`. The grant ends with that token. The session goes on: by default `exp` is judged at the connect alone
(spec 059), and a Flight client sends its renewed token on every call. The door verifies that token, compares its
principal with the session's, and drops it.

So after an hour or so a user's own secrets stop working in a session that otherwise works. Seen on Azure on 2026-12-22:
opened at 10:55, the grant ended at 11:41; at 12:31 `SELECT 1` ran and `read_parquet('abfss://…')` was refused with
`NoAuthenticationInformation` - tresor found no secret and the azure extension asked with none.

A pool acting for users is not affected: a record's `exp` is judged on every use, and a new one is made (spec 223).

## Design

**Who is told, and when.** `SessionFor`, where the Flight door returns the connection's own live session for the same
principal, passes the call's token on: `PolicyStore::SessionRenewed(handle, token)`. The observers hear
`OnSessionRenewed` when all of this holds:

- the token is a JWT whose `exp` is later than that of the last token announced for the session (the opening one's at
  first);
- its `exp` has not passed: under `connect` the door admits an expired token on a live session, and such a token is
  never announced;
- its principal is the session's by `PrincipalIdentity` (issuer, subject, roles, claims): the comparison `SessionFor`
  already made. Any difference is a swap, a new session, as today.

The verification already made for the call answers `exp` too (`JudgeToken` gets an out parameter), so a call costs one
comparison under the store's lock, and nothing while nobody observes. Two calls with one renewed token: the first moves the session's
mark under the lock and announces; the second announces nothing, but waits until that announcement is delivered.

**Before the statement.** A renewal is delivered before the call that brought it runs anything, and before any other
call with that token does: a statement's lookup then waits for the new grant instead of meeting the ended one (tresor
relies on it). The wait is the observers' own, short by the contract; the grant itself is asked for on tresor's thread.

**Order.** `SessionNotifier` keeps a session's notices in order: a renewal after its open, one renewal at a time, a
close that comes meanwhile delivered after it. Observers are called outside the store's lock, on the call's thread,
timed and counted as an open's.

**What stays.** The session's own `expires_at` (what `every_use` judges, `acl_sessions()` and `AclSessionView` show)
remains the opening token's: this spec does not prolong a session, it only says that a newer token exists. acl keeps
no token.

**The quack door** sees a token only at the connect: quack's protocol has no message that renews it. A quack session's
grant ends with its token, and the client attaches again. tresor says so instead of "no secret" (its part of this
work). Gateway sessions (`acl_session_open`) get no renewal either: the gateway opens another session.

**Pins.** duckdb-ext-common v0.22.0 here, in tresor and in acl-otel (which uses none of it; hugr-node compares the
headers of the three byte for byte), then hugr-node takes all three in one release.

## Enforcement & security

- A renewal gives an observer what a new session at that moment would: a token verified in full, of the same principal.
  Nobody else's token can prolong a session's access: another issuer, subject, role or claim is another session.
- A stolen session cookie alone announces nothing: the token is the call's own.
- The token crosses by reference during the call and appears in no event, listing or log.
- An observer that throws or is slow fails nothing: counted, as at the open.
- A session whose token is not renewed loses the user's secrets when it ends, as today. The user's access follows
  their token.

## Testing

- `test/cpp/test_acl_session_renewed.cpp`: the notifier's turns (renewals in order, a close after them, a caller that
  waits, a throwing observer), and through a real Flight door with `test/e2e/flight/renewed_client.py`: a newer token
  is announced once with the session's id and its own `exp`, before its call's statement; the same token, an older one
  and a lapsed one are not; six calls at once with one newer token announce it once, and each runs after it; another
  principal's token ends the session. Fails without the door's call, without the wait and without the `exp` check.
- hugr-node with tresor and tresor-server on Keycloak with short tokens: a session reads the user's storage past its
  first token. Fails today.
- hugr-platform: `HUGR_DEMO_LONG_SESSION` on Entra (the check that found this).

## Alternatives considered

- **Close and open the session again under the client**: loses `USE`, settings, temporary tables and the prepared
  statements.
- **Judge `exp` on every use** (`every_use`): ends the session at its first token's end; the user loses all of it, not
  one part.
- **tresor asks for a grant longer than the token**: access that outlives the proof of who the user is.

## Follow-ups

- A quack client's renewal, if its protocol gets a message for it.
