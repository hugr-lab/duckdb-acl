# Spec 227: a session's owner is known with its issuer, and a pool's refusals say whose they are

- **Status**: accepted
- **Date**: 2026-12-21
- **Author**: found in the review of spec 223 and by the end-to-end of the clients' pools, Claude
- **Builds on**: specs 050 (F5: the subject in a session's identity), 069 (audit), 095 (issuers), 135 (a session moves),
  223 (a pool acts for its users)

## Problem

1. **The Flight door compares principals without the issuer.** `PrincipalFingerprint` is the subject, the roles and the
   claims. A subject is unique within its issuer only. On a node that trusts two identity providers, two people whose
   subject, roles and mapped claims are equal are one principal to the door wherever it asks "is this the same caller":
   a call that echoes a session's cookie (find, close), a statement or ticket reserved earlier, the state of a session
   that moves (`PrincipalTag`). It takes the other's session cookie or handle, both random and secret, so this is the
   second line of defence that is missing, not an open door. The records of a pool's users (`ActingIdentity`, spec 223)
   have the issuer already; the two functions are otherwise the same.
2. **A refused `act_as` does not name the pool.** `SessionActing` fills the principal's actor only after its refusals,
   so the event `session / refused / act_as` says which user was refused and not which service asked. When the user's
   token itself fails, the event says nothing of either. An operator who sees a series of them cannot tell whom to call.
3. **A temporary table under `x-acl-act-as` is refused with the wrong advice**: "temporary objects need the temp
   capability on the MAIN catalog grant". The user may hold that capability; it is the pool's session that has no place
   for the user's table, and no grant changes it.

## Design

- **One identity function**: `PrincipalIdentity(const Principal &)`, declared in `acl_policy.hpp`, replaces
  `PrincipalFingerprint` and `ActingIdentity`. It holds the issuer, the subject, the sorted roles and the sorted claims,
  **each part preceded by its length**: a value that contains a separator is then never read as two parts. The issuer
  is `Principal::issuer`, the provider's URL (or the native users' own issuer), the same on every node of a cluster.
  The door's owner of a record keeps its additions (the mode, `act_as`, the pool's session); the issuer it adds by hand
  there goes.
- **The actor before the first refusal**: `SessionActing` fills `user.actor` (subject, issuer, client, roles, session)
  before the user's token is verified, and again on the verified principal
  (verification may replace the whole struct). Every refusal's event carries it, the failed
  token's too, with the user's fields empty there: verification
  fills them only once the signature, `exp` and the client's rules held. The same for the door's own
  refusal of a pool in view-as mode, whose event is the pool's already.
- **The temp refusal under an actor**: `acl: act_as - a statement run for a user makes no temporary table: the session
  is the pool's`, thrown as the other `act_as -` refusals are (without the rewriter's own prefix), with the reason
  `CAPABILITY` noted as before. The words matter: the clients (acl-clients spec 018) type a refusal as the session's
  by `acl: act_as - ` together with `statement run for a user` or `pool session`; any other text would be told to the
  service as "this user may not be acted for". A door's ingest with a temporary target is refused with the same words
  before its statement is composed: its append would otherwise answer "no access" to a table nobody named. Every other
  principal keeps the present texts.
- **Docs**: `website/docs/security.md` and `authentication.md` describe the fingerprint as holding the subject; they and
  `.claude/rules/flight-door.md` / `sessions.md` say the issuer too.

No schema change, no new setting, no change of a contract: the actor's fields are in the audit contract since ACLA 5.

## Enforcement & security

- The comparison only narrows: whatever was two principals stays two, and some that were one become two.
- A caller of the other issuer that echoes a cookie is treated as any other principal today: a session of its own, the
  first one ended by the swap of spec 066 once the new one has opened - so a cookie in another's hands can still end
  its session, as it can today for any two principals; it never gives it. A foreign ticket or prepared statement is
  refused as an unknown one is.
- The event names the pool by what its session proved at sign-in. It holds no token and no claim's value (spec 069).
- **A rolling update loses a moving session's `USE` and settings, silently**: the tag in its state changes with the
  function, so a node of the other build reads the state as another principal's and seats the client afresh (an open
  transaction or a temp table still refuses once, as today). It lasts while both builds serve, and is written in the
  release notes. Sessions that stay on their node are not affected, and nothing stored holds a fingerprint.

## Testing

Each fails without its change.

- `test/cpp`: `PrincipalIdentity` differs by the issuer alone, by the subject alone, by a role, by a claim; does not
  depend on the order of roles and claims; a value with separators inside does not equal two values.
- `test/e2e/flight/run.sh` (the checks that leave the session alive first, the swap last): a second fixture issuer
  with a readable key set and the same mapping. Its token with the same subject, roles and claims: the first one's
  cookie does not give the first one's session; its prepared statement and ticket are refused; its `CloseSession` with
  that cookie leaves the session alive; its session state does not carry over (`drain.sh`'s move, or the state cookie
  alone).
- The same run: the audit's refused `act_as` events have `actor_subject` for a role the pool may not act for, a role
  that administers, an expired token and a forged one; the last two have no `subject`.
- `a_create_temp` and a temporary ingest under the header expect the new text; a principal without the `temp`
  capability and without an actor, the old one (`test/sql`).

## Alternatives considered

- **Only adding the issuer to `PrincipalFingerprint`**: two functions for one question is how the issuer came to be
  missing in one of them.
- **Comparing `(issuer, subject)` alone**: a session's rights are decided from its roles and claims, so a token with
  other ones has to be another session.
- **Accepting the old tag during an update**: compatibility code for a state that lives minutes, before the first
  release.

## Follow-ups

- The rare internal error of quack under load (`ActiveTransaction called without active transaction`, once in about 3900
  statements) is looked for apart: it has no reproduction yet.
