# Spec 192: native users - a login the node checks itself

- **Status**: implemented
- **Date**: 2026-12-03
- **Author**: the owner (2026-12-03: users as secrets, roles and claims in the secret, the policy unchanged; a ticket
  for the doors; a ticket lives 12 h; a role change counts from the next sign-in) and the agent

## Summary

A user the node knows itself. A secret of type `acl_user` holds:

- a login;
- a password verifier, never the password;
- the user's roles and claims, the ones a token would carry;
- a random key.

`CREATE / ALTER / DROP USER` compile to `acl_create_user`, `acl_alter_user`, `acl_drop_user` and
`acl_reset_user_password`.

A user signs in at a door with a password. The node answers a **ticket**: its own token, signed with the user's key
from that secret. Every door and every node of the cluster verifies a ticket wherever it verifies a JWT. The policy does
not change; only where a session's principal comes from.

A node runs without an IdP. The TDS door's SQL logins will check the same users.

## Problem

Today every principal comes from an IdP's token or from a gateway's `ACL ROLE`. A node without an IdP serves people
only behind a trusted gateway, or with tokens its operator mints by hand.

Some tools speak only a username and a password: a JDBC / ADBC client's Basic auth, ODBC, SQL Server's linked server,
Elastic Query (SQL authentication only). Today they need an IdP that runs the password grant (ROPC). Entra does not run
it for federated or MFA accounts.

## Design

### The user is a secret

The secret type `acl_user` is registered by acl. Its fields:

| field | what | redacted |
|---|---|---|
| `login` | the user's name, kept as written, compared case-insensitively (ASCII, as duckdb compares names) | no |
| `verifier` | argon2id, a PHC string `$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>` (OpenSSL's `ARGON2ID` KDF) | yes |
| `ticket_key` | 32 random bytes (OpenSSL's CSPRNG): the key a ticket is signed with | yes |
| `roles` | a list of role names | no |
| `claims` | a map: what `acl_claim('<name>')` reads, as from a token | no |
| `comment` | text | no |

- **The type's create function takes `PASSWORD` or `VERIFIER`.** A password is hashed and dropped. A verifier is one
  computed elsewhere; its parameters are read from its string. Either way the function makes a new `ticket_key`.
- **The password never reaches a storage.** duckdb hands a storage the secret the create function made. tresor's
  `StoreSecret` receives the verifier and the key.
- **The name.** The secret is named after the login (`acl_user_<login>`) and found by that name. The login in the
  secret is compared after the read.
- **Where users live.**
  - On a node with a secrets service attached (spec 082), in that service, and only there: an `acl_user` in the
    node's own storage is not read. A platform node always has one.
  - On a standalone node without one, in the node's persistent local storage (spec 118's rule for its secrets).
  - Users are read on the store's own connection, the node as the caller, as an issuer's secret is (spec 095).

### Management

The statements are rules of the management grammar (spec 150), read by duckdb's PEG parser and built from the rules
already there (the owner, 2026-12-03: every grammar on the PEG parser, its rules reused where they apply):

- `<login>` is `AclNameValue`, as an issuer's name: a name or a quoted string;
- a role is `AclName`, as `CREATE ROLE` reads one (duckdb's identifier), in a new reusable `AclNameList <- '('
  AclName AclNameListMore* ')'`;
- the claims are `AclClaimItems`, a role's; the comment `AclComment`; the service `AclSecretServiceName`; the
  password and the verifier `AclQuotedValue`.

The batch's routing reads a statement's first words on duckdb's tokens (`IsMgmtHead`, spec 150 3g-1): it knows
`CREATE / ALTER / DROP USER` (duckdb has none of them), and a form its rule does not read is refused in its own words.

```sql
CREATE USER <login> (PASSWORD '<p>' | VERIFIER '<v>') [ROLES (r, …)] [CLAIMS (name = <constant>, …)]
                    [COMMENT '<c>'] [IN <service>]
ALTER USER <login> SET ROLES (…) | SET CLAIMS (…) | SET COMMENT '<c>'
ALTER USER <login> SET PASSWORD '<p>' | SET VERIFIER '<v>'
DROP USER [IF EXISTS] <login>
```

| statement | function |
|---|---|
| CREATE USER | `acl_create_user(login, spec_json)`: `password` or `verifier`, `roles`, `claims`, `comment`, `service` |
| ALTER USER … SET ROLES / CLAIMS / COMMENT | `acl_alter_user(login, spec_json)`: only the named fields change |
| ALTER USER … SET PASSWORD / VERIFIER | `acl_reset_user_password(login, password[, is_verifier])`: a new verifier and a new key |
| DROP USER | `acl_drop_user(login[, if_exists])` |

- **The writes.** Each function writes the secret on the store's own connection, as the node, into the service, or
  into local storage on a standalone node. The node's login to the service must be allowed to write there.
- **The values.** The claims are text, written as a role's claims are. Every role must exist in the policy and is
  named once.
- **The listing.** `acl_users()` is the operator's and `platform.users` (POLICY) the administrator's. Both show login,
  roles, claims, comment and storage, never the verifier or the key.
- **The gateway's sign-in.** `acl_user_sign_in(login, password)` answers the ticket, or NULL when the sign-in is
  refused (the audit says why), under the same limits as the doors.

### The ticket

```
acl1.<payload>.<mac>
  payload = base64url(JSON {"u": login, "r": [roles], "c": {claims}, "iat": s, "exp": s})
  mac     = base64url(HMAC-SHA256(ticket_key, "acl1." + payload))
```

- **Lifetime.** `exp = iat + acl_user_ticket_lifetime`: a GLOBAL setting, 43200 s (12 h) by default.
- **Roles and claims are the ticket's**, as in a JWT: a change to the user's roles counts from the next sign-in.
  `ALTER USER … SET PASSWORD` and `DROP USER` replace or remove the key, so every ticket of the user stops verifying on
  every node.
- **Verification.** `VerifyPrincipal` reads the `acl1.` form beside a JWT:
  - the user's key, read from where users live and kept in the instance's `ObjectCache` (`acl_user_key`, weighed,
    60 s old at most);
  - the mac compared in constant time;
  - `exp` judged as a JWT's is (spec 059: at a session's establishment under `connect`).
- **The principal.** `{issuer: "local", subject: login, roles, claims}`, named `local|<login>` in the audit. A JWT's
  principal names its issuer's URL, so no issuer's URL may be `local`.
- **Unknown roles.** A role the policy does not know grants nothing, as in a token.
- **Wherever a token goes.** A ticket is accepted at the Flight door's every call, by quack's `acl_quack_authenticate`,
  by `acl_session_open` and by a gateway's `ACL TOKEN`.

### The Flight door: Basic auth

1. `authorization: Basic <login:password>` on the Handshake, refused over cleartext, as today (spec 064).
2. If a user of that login exists, the node checks the password against the verifier and answers the ticket as the
   connection's bearer, where it answers the IdP's token today. A wrong password is refused. It never goes on to the
   IdP: a local user's password never leaves the node.
3. If there is no such user, the handshake is spec 064's: the one client with `FLOWS (password)`, or its refusal.
4. Every later call carries `authorization: Bearer acl1…` and is verified as a JWT is.

**The cookies are unchanged.** The session id, spec 135's state cookie and spec 134's label stay as they are. The
state's principal tag is the hash of the principal's fingerprint, here of `local`, the login, the roles and the claims.
The ticket is only ever in the `authorization` header, as a JWT is.

**A move to another node** (spec 135) works as with a JWT:

- The other node verifies the ticket with the user's key from the cluster's secrets service. Its principal and tag
  match, so the USE and SETs carry, and a transaction or a temp table refuses once.
- A ticket past its `exp` is refused there, and the client signs in again.
- After `DROP USER` or a new password, the node that ran it ends the user's sessions at once. Another node's Flight
  sessions are refused at their next call once its key cache has aged out (60 s at most). A quack session there lives
  until it ends: quack authenticates once per connection, as a JWT's session does.

### The quack door: a token endpoint

quack's CONNECT carries a token, so a client gets a ticket first. A TLS quack door answers, beside its
`/.well-known/quack-auth`:

- `GET /.well-known/openid-configuration` returns `issuer` (the door's URL), `token_endpoint` (`<door>/acl/token`) and
  `grant_types_supported: ["password"]`.
- `POST /acl/token` takes `grant_type=password`, `username` and `password`; `client_id` is accepted and ignored. It
  answers `{"access_token": <ticket>, "token_type": "Bearer", "expires_in": …}`. Refusals are OAuth's
  (`invalid_grant`, `unsupported_grant_type`, `invalid_request`). Only local users sign in there: it never runs an
  IdP's grant.

So the client's provider secret (spec 061) and a driver's password flow work unchanged:

```sql
CREATE SECRET (TYPE quack, PROVIDER oidc, SCOPE 'quack:node:9494', FLOW 'password',
               ISSUER 'https://node:9494', CLIENT_ID 'acl', USERNAME 'alice', PASSWORD '…');
ATTACH 'quack:node:9494' AS n (TYPE quack);
```

Since spec 191 a password flow keeps no refresh chain: when the ticket has expired, the client creates the secret
again.

### Signing in: the limits

- **Failures.** Five failed sign-ins of one login within 5 minutes refuse that login for the rest of the window. The
  count is per node, in memory, in a bounded map. Not per client address: behind a front or a NAT every client has
  one, and five failures anywhere would refuse everyone. A login that goes on to the IdP is not counted.
- **One answer for an unknown login and a wrong password**, at the token endpoint and on Flight when no IdP password
  client exists.
- **argon2id is bounded.** Each check holds about 19 MiB, so at most 4 run at once per node; the next waits up to
  10 s, then is refused (`at_capacity`).
- **An unknown login costs a check too**: it is checked against a fixed verifier, so the answer's time does not tell
  a login that exists. On Flight with an IdP password client, an unknown login goes on to that client and nothing is
  counted for it.
- **Audit.** A refusal is a `session` event, refused, with the bounded codes: `principal` (a wrong password, or too
  many failures), `at_capacity`, `source_error`. It names the login, never the password, the verifier, the key or the
  ticket. A sign-in that succeeds is seen as the session it opens. Counter `acl.users.sign_in{door, outcome}`, outcome
  `ok`, `bad_password`, `throttled`, `at_capacity`, `source_error` or `unavailable`.

## Enforcement & security

- **A verifier, never a password.** argon2id, salted. The password is consumed by the create function, never stored
  and never handed to a storage.
- **The storage is the trust anchor**, as for an issuer's key (spec 095). A leaked user secret lets one sign in as that
  user, through its key, as a leaked IdP key lets one mint tokens. tresor in a platform, the node's own files on a
  standalone node.
- **Who writes a user.**
  - The four functions are the `policy` bundle's alone: no point grant reaches them (`PolicyBundleOnly`, like
    view-as and session scripts).
  - Touching a privileged user needs passthrough: one whose roles hold an admin scope or a platform point grant
    (spec 095 / 117). That covers creating one, giving one such a role, setting one's password, and dropping one.
    Otherwise a policy administrator would set an administrator's password and become them.
  - Under a principal, `CREATE SECRET (TYPE acl_user …)` and a `DROP SECRET` of one (a name starting `acl_user_`)
    are refused: users are made by `CREATE USER`. `ACL NATIVE` is the break-glass and keeps them, and the node's own
    connection is the node.
- **TLS only.** The Flight handshake refuses cleartext, and the token endpoint is served only on a TLS door. A ticket is
  a bearer, as a JWT is.
- **No fallback.** A login the node knows is decided by the node, and an unknown one goes to the one IdP password
  client only.
- **Constant-time compares.** The verifier's hash and the ticket's mac.
- **Fail closed.** A users' storage that fails to answer is a refusal (`source_error`). A malformed ticket is no
  principal. A ticket of a user that is gone, or signed with an old key, does not verify.

## Testing

- `test/sql/acl_native_users.test`:
  - the forms and their refusals (an existing user, an unknown role, a role written as a string, a bare `CREATE USER`);
  - the secret holds a redacted verifier and key, and no password;
  - a verifier made by another library (argon2-cffi) signs its user in;
  - a ticket opens a session of the user's; a forged one does not;
  - `SET ROLES` keeps a ticket, `SET PASSWORD` and `DROP USER` end it and the user's sessions;
  - five failures refuse the right password too;
  - who writes a user: the policy bundle, not a catalog's manage; a user who administers is passthrough's; a
    principal's `CREATE / DROP SECRET` of one is refused; an issuer's URL `local` is refused.
- `test/cpp/test_acl_native_users.cpp`:
  - a ticket's claims are what RLS reads through `ACL TOKEN`; a forged mac and an expired ticket are rejected;
  - another instance reading the same users verifies the ticket;
  - the quack door's token endpoint: its discovery, a wrong password and another grant refused, none on a cleartext
    door; the provider secret signs in through it and its ticket carries a TOKEN-less ATTACH (an `ACL_QUACK` build).
- `test/e2e/flight/auth.sh`: a native user's Basic handshake reads the tenant's slice, a wrong password is the node's
  refusal (never the IdP's), and an IdP user's handshake still goes to the IdP.

## Alternatives considered

- **A JWT the node signs.** Signing keys would have to be shared across the nodes of a cluster, rotated and published,
  and a JWT cannot be revoked. The ticket's key is the user's own and lives in the user's secret: the read that checks a
  user also verifies their tickets, and a new password revokes them.
- **The session handle as the bearer.** It dies with its node: a move asks for the password again. quack would have
  needed the password at every CONNECT, kept by the client.
- **The roles in the policy**, through a pseudo-issuer `local` and a client's mapping (duckdb-tsql's design, §4.4). The
  policy would change, and a user would be two writes in two places. The authorizer guards the roles where they are
  written instead.

## Follow-ups

- duckdb-tsql: §4.4's `tsql_login` becomes this type when the door runs with acl. LOGIN7's password is checked against
  the same verifier; the connection holds its session, so it needs no ticket.
- A user's own password change: `ALTER USER CURRENT SET PASSWORD` with the old one.
- `VALID UNTIL` on a user.
- The console lists users and takes no password (the owner's rule): users are made in SQL.
- quack's `/.well-known/quack-auth` advertising the door itself, so a provider secret may omit `ISSUER`.

## Addendum (2026-12-09): a user in a service is granted to the nodes

Found on the stand, against a real tresor-server (0.9.1): a cluster node keeps its users in its secrets service, and
every node reads a user at a sign-in **as itself**. tresor hands a secret's value only to whom the secret is granted:
an administrator creates secrets but uses one only through a grant to one of its roles or groups. `CREATE USER` granted
nothing, so a user it wrote could not sign in:
- the node did not see the user, and passed the login to the IdP, which refused it;
- `DROP USER IF EXISTS` dropped nothing;
- a second `CREATE USER` was refused with "already exists".

**The nodes' principal** (the owner, 2026-12-09: "grant broadly to all nodes - the resource group and the roles are
judged anyway"). `acl_nodes_principal` (GLOBAL, `group:<name>` or `role:<name>`, default `''`) names the secrets
service's principal every node of the cluster is: the platform's group of all its nodes (`group:hugr-nodes` on
Keycloak, `role:hugr_node` on Entra, where an app-only token carries no groups), the same principal the nodes' other
secrets are granted to. Nodes of every resource group share it: a user may sign in at any node, and what the user may
do there is the resource group's and the roles' to say.

- **A write grants.** `WriteNativeUser`, behind `CREATE USER` / `ALTER USER` / a new password, writes the user's secret
  into the service, then runs the service's own `grant_secret('acl_user_<login>', <principal>, ['use'])` on the store's
  connection (`ServiceSecretCall`, the call spec 082's `GRANT SECRET` compiles to). Every write grants again: tresor
  answers the same grant, and a user written before the principal was set is granted at its next write. A refused grant
  is the write's error, which names what the nodes cannot do yet. `DROP USER` grants nothing: the service drops the
  secret's grants with it.
- **No principal, no user in a service.** Without `acl_nodes_principal`, a user that would be kept in a service is
  refused before anything is written, with the `SET GLOBAL` to run. Otherwise it would be a user that cannot sign in.
- **A node's own storage is untouched.** A standalone node without a service keeps its users in its persistent secrets
  and grants nothing.
- **Where it is set.** An open node's operator sets it in the bootstrap. hugr-node sets it from the platform's
  configuration, where the nodes' secrets are already granted (a follow-up there). The setting is refused unless it is
  global and shaped as a principal.

**Who holds `use` can sign the user's tickets.** The secret carries the user's ticket key. The principal must be the
nodes alone, never a role people hold. On hugr-node the setting is a trust setting: passthrough's, never the `cluster`
bundle's `ACL CLUSTER SET` (a follow-up there, beside its hardening list).

**The node writes the user, not the administrator's session** (the owner, 2026-12-09). An administrator may be a
native user too, and a ticket is no IdP token, so tresor cannot turn it into a delegation grant. The write and the
grant therefore go as the node, on the store's own connection. Who ran `CREATE USER` is acl's `admin` event, which
names the principal and the call; tresor's own event names the node as the writer. So the node's identity needs
`create` and `grant` in the service: today that means being the service's admin, as on the stand. A narrower right,
`acl_user_*` only, is a question for tresor-server. In the platform's demo the nodes hold `use` only, so its tresor
policy gives the nodes' principal those rights (a follow-up there).

Tests: `test_acl_secrets.cpp` - with no principal a user is not written to the service; a malformed principal and a
session-scoped one are refused; a create and every write grant the user to the principal; the user signs in.

## The memory of a check (2026-12-27)

A check fills 19 MiB, and it ran in the thread of whoever asked. glibc keeps such memory in the arena of the thread that
freed it. The TDS door has a thread per connection, so 96 sign-ins at once, three times over, took a Linux process from
58 MB to 2154 MB, and most of it stayed; refused ones did the same, before anybody was let in. `SignInLimits` now runs
the checks in up to four threads of its own, begun as they are needed: 442 MB with the 96 connections open, 278 MB after
them, no growth from one round to the next, and the sign-ins as fast. Test: `test_acl_sign_in_limits.cpp`.
