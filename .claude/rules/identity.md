---
paths:
  - "src/acl_identity.cpp"
  - "src/acl_identity_store.cpp"
  - "src/acl_token.cpp"
  - "src/acl_sign_in_limits.cpp"
  - "src/acl_users.cpp"
  - "src/acl_door_auth.cpp"
  - "src/oidc/**"
  - "src/include/acl_identity.hpp"
  - "src/include/acl_token.hpp"
  - "src/include/acl_users.hpp"
  - "src/include/acl_door_auth.hpp"
  - "src/include/acl_oidc_secret.hpp"
  - "src/include/acl_quack_auth.hpp"
  - "duckdb-ext-common/oidc/**"
  - "test/idp/**"
  - "test/scripts/idp_fixtures.py"
  - "test/sql/**/acl_identity.test"
  - "test/sql/**/acl_jwt.test"
  - "test/sql/**/acl_jwks*.test"
  - "test/sql/**/acl_native_users.test"
  - "test/sql/**/acl_role_claims_values.test"
  - "test/sql/**/acl_kubernetes_issuer.test"
  - "test/cpp/test_acl_identity_*.cpp"
  - "test/cpp/test_acl_cluster_issuer.cpp"
  - "test/cpp/test_acl_native_users.cpp"
  - "test/cpp/test_acl_oidc_provider.cpp"
---

# Identity: issuers, clients, JWT, keys, native users

How a token becomes a principal: offline JWT verification, issuers and clients (spec 095), role mappings, key documents
and their locations, the OIDC core's own client, native users and their tickets.

**JWT** (spec 007; the leeway on exp / nbf is `acl_jwt_clock_skew`): a JWT-shaped `ACL TOKEN` verifies offline
(RS256/ES256/HS256; mbedtls + vendored p256-m), roles resolve as a multi-role union. **Spec 095 - issuers and clients**
(`acl_identity.{hpp,cpp}` the pure model and decisions, `acl_identity_store.cpp` the store's side): an `ISSUER` is the
trust anchor - a name, a URL (unique; a token's `iss` routes to it), its keys by OIDC discovery
(`<url>/.well-known/openid-configuration` → `jwks_uri`, algs ∩ {RS256, ES256}) or by an `oidc_issuer` secret (`URL`,
`KEYS`, `KEYS_FROM`, `ALGS`; HS256 only from pasted `KEYS` with `ALGS` naming it). A `CLIENT` is which of its tokens
count and what they become: `AUDIENCES` (required), `AZP`, `REQUIRE` (`=`, `IN`, contains, `LIKE`), `ROLES FROM` /
`ROLES CONSTANT`, `UNMAPPED IGNORE|AS ROLE`, `ATTRIBUTES` (paths or `CONSTANT` - the claims RLS reads), `SUBJECT`,
`TOKEN TYPE`, `CLIENT ID`, `FLOWS`, or an `oidc_client` secret (`AUDIENCES`, `CLIENT_ID`, `CLIENT_SECRET`). A token goes
to the MOST SPECIFIC accepting client (AZP/REQUIRE 2 > explicit 1 > implicit 0); a tie is refused, never unioned;
overlap visible at write is refused there. Role mappings are scoped `FROM CLIENT|ISSUER`; a role holding an admin scope
is reached ONLY through the client's own mapping (never issuer-scope, `AS ROLE` or a constant). The short form `CREATE
ISSUER '<url>' AUDIENCES … ROLE CLAIM … [CLAIM MAP] [CLIENT ID]` = issuer + implicit client named after it (`UNMAPPED AS
ROLE`, flows `authcode, device` for a public id / `password` for a confidential one, set at creation only); an explicit
client defaults to `IGNORE`. The door's password handshake runs as THE ONE client with `FLOWS (password)` (several are
refused - a password never goes to a second IdP); a write judges only what it touches. **No key and no credential in the
policy**: they live in the secrets service (spec 082's tresor), named by `FROM SECRET s [IN c]`, read at use on the
store's own connection (the node as the caller), never from the node's memory/local_file storage; a service that goes
away fails only its issuers closed; a resolved-connection change is a `policy` event `connection_changed`. Functions
`acl_define_issuer(name, spec_json[, mode])`, `acl_define_client(name, issuer, spec_json[, mode])`, `acl_alter_*`,
`acl_drop_*`, `acl_map_role(scope_kind, scope, source, value, role)`; listings `acl_issuers()` / `acl_clients()` /
`acl_role_mappings()`; schema v17 (strict). The memory store keeps the same model and reads discovery, documents,
secrets and the `acl_jwks_*` settings through its instance. Tests: issuers are fixtures under `test/idp/<x>/` read
relative to the repository root (`SET GLOBAL acl_jwks_locations = 'test/idp/'`), tokens minted by
`test/scripts/idp_fixtures.py`.

**Spec 023**: the discovery document and the JWKS are read through duckdb's own filesystem (an https IdP needs httpfs)
and cached by location: `acl_jwks_refresh_interval` (300s), a re-read when a token names an unknown `kid`, and
`acl_jwks_max_stale` (3600s; `0` = a failed read is fatal at once).

**Spec 273 — what an issuer's document may cost**: `ReadDocumentText` reads an http(s) location by duckdb's `HTTPUtil`
(`ReadHttpDocument`: no redirect, 10 s of silence, 20 s in all, `MAX_ISSUER_DOCUMENT` = 1 MiB; http's settings and secrets reach it by
`InitializeParameters`), any other by `read_text` with the same cap, the cluster's documents too. `CachedDocument` answers
the kept text by pointer: one token reads a location at a time (`jwks_reading` / `jwks_read`), the others take a copy no
older than `acl_jwks_max_stale` or wait, 10 s at most (spec 279; so do the callers of `DiscoverEndpointsCached`); a failed read is not repeated for 2 s, a kid not found for 10 s. `jwks_cache` is
keyed by the exact location. `IssuerUrl` resolves no issuer to `local`. A `PROVIDER oidc` secret that sends a password or a
client secret needs `ISSUER` (`SendsSecret`), prints an issuer's text by `Shown`, and is refused under a principal
(`RefuseNodeCredentials`). Tests `test_acl_doors_and_sign_in.cpp`, `test_acl_quack_embed.cpp`, `acl_secrets.test`.

**Spec 071**: `acl_jwks_locations` (GLOBAL only, default `https://`) lists the prefixes every location the node reads
keys from may start with (discovery, JWKS, a secret's `KEYS_FROM`); `..` is refused anywhere; a location outside it is
refused where read (the node's setting binds, whatever a shared catalog or a secret says; the refusal is the cache row's
last attempt and a `keys` event `location_refused` / `policy_error`, floored); `acl_jwks_cache()` lists one row per
location (issuer, location, allowed, fetched/tried, error, key count, kids - never keys), `acl_jwks_refresh([issuer])`
drops what an issuer read so the next token re-reads (a read in flight cannot write the old document back).

**Spec 101**: a remote document is read WHOLE: `ReadDocumentText` puts `force_download` on its own connection - as a
value, not a `SET`, which a locked instance (hugr_node's `lock_configuration`) refuses. Entra ID's HEAD answers another
page (HTML) than its GET, and httpfs's ranged read refused the size mismatch.

**Spec 225 — the cluster's own issuer**: `KUBERNETES` on an issuer (`CREATE ISSUER … KUBERNETES`, `ALTER ISSUER … SET |
DROP KUBERNETES`; JSON `"kubernetes"`, `issuers.kubernetes` of schema v35, a function driver's optional fifth column)
says how this node reads its documents: `PolicyStore::ReadClusterDocument` - `oidc::HttpSend` with the core's own client
(an empty `TransportScope`), the bearer from `acl_kubernetes_token_file` read at each use from the local filesystem, TLS
trusting `acl_kubernetes_ca_file` ALONE (`CaTrust::BUNDLE_ONLY`, ext-common spec 024), no redirect, https only (the URL
at the write, a `jwks_uri` / `KEYS_FROM` at the read). Never httpfs, never a fallback; `jwks_cache` keys such a read apart from
an ordinary one of the same location. Both settings are GLOBAL and the
instance's. The error names the setting and the path, never the token. The flag is in the connection's fingerprint, which
an issuer without a secret has too. The doors' discovery document skips such an issuer's endpoints. Refused with a
secret's `KEYS`. Tests: `test_acl_cluster_issuer.cpp` (a fake API server; needs the build's OpenSSL, else the refusal
alone), `acl_kubernetes_issuer.test`.

**Spec 130**: the OIDC core's own client (a door's discovery, the Flight password grant, the quack provider secret's
flows) trusts `ca_cert_file` BESIDE the system's roots - ext-common v0.13.0's `oidc::CaBundleScope` around each call,
the door reading the instance's global value (`PolicyStore::CaBundle()`), the secret its context's; the discovery cache
is keyed by issuer + bundle. httpfs (the key documents) trusts it INSTEAD of them.

**Spec 192 - native users**: a user the node checks itself - a secret of type `acl_user` (`acl_users.{hpp,cpp}`: the
login, an argon2id verifier - OpenSSL's, never the password -, a random key, the roles and claims a token would carry)
in the secrets service, or a standalone node's `local_file`. `CREATE USER <login> PASSWORD | VERIFIER '…' [ROLES (…)]
[CLAIMS (…)] [COMMENT …] [IN <service>]`, `ALTER USER … SET ROLES | CLAIMS | COMMENT | PASSWORD | VERIFIER`, `DROP USER`
(rules of the management grammar, `AclNameList` reusable) -> `acl_create_user` / `acl_alter_user` /
`acl_reset_user_password` / `acl_drop_user`, the policy bundle's alone; a user who administers is passthrough's
(`AuthorizeRoleTargets`); a principal's CREATE / DROP SECRET of one refused. A sign-in (`NativeSignIn`: the Flight Basic
handshake before spec 064's IdP path, the quack TLS door's `POST /acl/token` - the OAuth password grant, so spec 061's
provider signs in unchanged -, `acl_user_sign_in`) answers a ticket `acl1.<payload>.<mac>` (HMAC-SHA256 under the user's
key) that `VerifyPrincipal` / `SessionOpenBody` take as a token (issuer `local`); the key cached 60 s
(`acl_native_user`); a new password / DROP USER replace the key and end the user's sessions here
(`SessionKillPrincipal`); `acl_user_ticket_lifetime` (12 h); `SignInLimits` (`acl_sign_in_limits.hpp`: 5
failures / 5 min per login and address, 50 per login (spec 269: `Begin` / `End`, attempts under way counted), 4 checks at
once in threads of its own - glibc keeps a check's 19 MiB for the thread that filled it, and a door has a thread per connection; `test_acl_sign_in_limits.cpp`). `platform.users`, `acl_users()`. **Spec 208**: a user kept in a secrets service is read by every node as itself by the
service's own rule (tresor-server v0.10.0: the nodes an administrator of the type `acl_user`, and the standing rule
"the nodes use every `acl_user` secret"); acl grants nothing - `WriteNativeUser` writes, then reads the user back as a
node (`GetSecretByName` on its own connection, the caller's trace on) and refuses a user the nodes cannot read, naming
the rule (the user stays written; it signs in once the rule is set). `acl_nodes_principal` is gone. Test
`test_acl_secrets.cpp`.

**Spec 273 — a native user's session follows the user, and a refused password says one thing**: `Session::native_key` is a
hash of the ticket key the session was opened under; `SessionUse` / `SessionTouch` -> `JudgeNativeSession` compares it with
`NativeUserKey` (by `CachedNativeUser`, 60 s) at most every 10 s, outside the store's lock - another key or no user ends
the session as killed, a storage that throws ends nothing. `ReadTicket` takes only a login a user may have; logins not
found are kept apart (`native_misses`, 1024). The Flight handshake answers `SessionRefused` for every judged password, the
reason in the audit; unknown logins fall through to the IdP only when exactly one client would take them; with none named
and several clients every login hears the several-clients text. `idp_sign_in_limits` counts an IdP's refusals (4xx or an
OAuth error; no answer and 5xx count nothing). A full `SignInLimits` forgets the login with the fewest failures;
an IPv6 address counts by its /64 (`NetworkOf`). Tests
`test_acl_doors_and_sign_in.cpp`, `test_acl_sign_in_limits.cpp`, `test/e2e/flight/auth.sh`, `ca_bundle.sh`.

**Spec 206 - the account a password sign-in names**: the Flight Handshake reads `x-acl-sign-in: native | idp` and
`x-acl-issuer` / `x-acl-client` beside `authorization: Basic` (`SignInAccountOf`, acl_flight_door.cpp). `native` =
`NativeSignIn` alone without fall-through (an unknown login is a wrong password, in its time); `idp` = no native check,
the IdP's password grant; an issuer (the door's name in any case, or its URL with or without the trailing slash -
`NamesIssuer`) or a client (its name) narrows the password clients to those named and implies `idp`, so several are no
longer refused when one is named; a name beside `native` or another value is refused. None = spec 192's order.
`discover-auth` lists a client's `password` flow (`IsDriverFlow`). The platform's front forwards the headers. Test
`test/e2e/flight/auth.sh`.

**Spec 271 — a token names its user**: `VerifyJwtPrincipal` refuses an empty subject (`the token names no subject (<paths>)`).
Test: `test/sql/acl_identity.test`.
