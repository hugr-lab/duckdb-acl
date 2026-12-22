# Spec 227: a session's owner is known with its issuer, and a refusal says whose and what it is

- **Status**: implemented
- **Date**: 2026-12-21
- **Author**: found in the review of spec 223 and by the end-to-end of the clients' pools, Claude
- **Builds on**: specs 050 (F5: the subject in a session's identity), 069 (audit), 095 (issuers), 135 (a session moves),
  223 (a pool acts for its users)
- **Supersedes in part**: specs 040 / 044, whose door gave one flat refusal for every cause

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
4. **The Flight door answers three different things with one code.** A session it does not seat is gRPC `UNKNOWN`
   `acl: authentication failed`, whether the token does not verify, the node is at `acl_max_sessions` (or the resource
   group at its own), or the policy source did not answer. A client cannot tell "get a new token" from "try another
   node" from "try again". The front cannot either: it looks for `UNAVAILABLE` with `acl: node at capacity` to seat the
   call on another node, and the Flight door never says it, so a full node refuses a client its neighbour would take.

## Design

- **One identity function**: `PrincipalIdentity(const Principal &)`, declared in `acl_policy.hpp`, replaces
  `PrincipalFingerprint` and `ActingIdentity`. It holds the issuer, the subject, the sorted roles and the sorted claims,
  **each part preceded by its length**: a value that contains a separator is then never read as two parts. The issuer
  is `Principal::issuer`, the provider's URL (or the native users' own issuer), the same on every node of a cluster.
  The door's owner of a record keeps its additions (`act_as`, the pool's session, the mode); the issuer it adds by hand
  there goes. The mode is the last of them now: the owner rule sets the last part aside for a result already kept, and
  the pool's session stood there, so such a result was the same user's from any pool session, against spec 223.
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
  before its statement is composed: its append would otherwise answer "no access" to a table nobody named (the event is
  an `act_as` refusal, as the door's other ones). Every other
  principal keeps the present texts.
- **A refused session has its cause's code** (`SessionFor` and what it calls):

  | cause (the audit's `reason_code`) | code | text |
  | --- | --- | --- |
  | no token, one that does not verify, a policy that does not route it (`principal`, `policy_error`) | `UNAUTHENTICATED` | `acl: authentication failed` |
  | the node's or the group's cap (`at_capacity`) | `UNAVAILABLE` | `acl: node at capacity - it seats no new session now; try another node` |
  | the policy source, or an issuer's keys, not read (`source_error`) | `UNAVAILABLE` | `acl: the node cannot decide now - try again` |
  | the session ended while the call was on its way | as elsewhere in the door | `acl: this session is no longer usable - reconnect` |

  `SessionOpen` hands its caller the refusal's code beside the empty handle, and the check of a token on a known cookie
  (`VerifyQuietly`) says whether the token was refused or could not be judged. A drain and a wrong resource group keep
  their answers, and are asked first as today. The password handshake's broken source answers the third row too.
- **Docs**: `website/docs/security.md` and `authentication.md` describe the fingerprint as holding the subject; they and
  `.claude/rules/flight-door.md` / `sessions.md` say the issuer too. `serving.md` gets the table above.

No schema change, no new setting, no change of a contract: the actor's fields are in the audit contract since ACLA 5.

## Enforcement & security

- The comparison only narrows: whatever was two principals stays two, and some that were one become two.
- A caller of the other issuer that echoes a cookie is treated as any other principal today: a session of its own, the
  first one ended by the swap of spec 066 once the new one has opened - so a cookie in another's hands can still end
  its session, as it can today for any two principals; it never gives it. A foreign ticket or prepared statement is
  refused as an unknown one is.
- **What a caller without a valid token learns**: nothing about the cap, since the token is verified before it is
  looked at. It does learn that the node cannot read its policy or the keys of the issuer its token names; the text
  never says which, and the audit does. Why a token was refused stays unsaid.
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
- `run.sh`: no token, a garbage and an expired one are `UNAUTHENTICATED`; a valid token at `acl_max_sessions = 1` is
  `UNAVAILABLE` with `node at capacity`, and a garbage one there still `UNAUTHENTICATED`; the issuer whose keys cannot
  be read is `UNAVAILABLE` with no word of the cause. The front's and the console's tests in hugr-platform with these
  answers: the front seats the call on another node, the console asks for no new sign-in.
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

- The quack door keeps its flat `Authentication failed`: its protocol has no codes, and its seats answer `node at
  capacity` already.
- acl-clients' fake node answers a refused token with `UNAUTHENTICATED` today; the real one will from this spec on.
- The rare internal error of quack under load (`ActiveTransaction called without active transaction`, once in about 3900
  statements) is looked for apart: it has no reproduction yet.
