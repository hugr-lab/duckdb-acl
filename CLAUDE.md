# duckdb-acl — Development Guidelines

Role/token-scoped access control for DuckDB, implemented as **our grammar on DuckDB's PEG parser** (spec 200; a
`parser_override` until its stage 4b) that rewrites the query AST **before bind**. A trusted gateway prepends an `ACL`
prefix to a statement - one statement each, the last of its text - or a door binds its connection; the extension
verifies the principal, resolves virtual names to physical objects, applies row-level security and
column masking, gates functions, and returns real `SQLStatement`s to the normal
bind → optimize → execute path.

Read **[specs/001-parser-override-ast-rewrite/spec.md](specs/001-parser-override-ast-rewrite/spec.md)**
for the core model. Deeper research/thinking lives in a local `design/` folder (gitignored).

## Technology

- **Language**: C++17 (DuckDB extension standard).
- **DuckDB**: pinned to the **`v2.0.1` tag** (8d78114, spec 185 - the 2.0 line's latest release, as the community
  builds it; `v2.0.0` from spec 141; the 2.0 release branch `v2.0-cyanoptera`, which patch releases come from, until
  that tag; `main` until 2026-09-08). Depends on parser/AST APIs
  (`Identifier`, multi-level `QualifiedName`, `MergeQueryNode`, unified DML query nodes, and since
  2026-09-14 `Literal`) that land with 2.0. **A constant is a `Literal`, not a `Value`**: the
  literal is the text as written and the binder turns it into a value, so build one with
  `ConstantExpression::FromValue(v)` or the `String`/`Integer`/`Null` factories, and read one with
  `GetLiteral().ToValue()` - which returns by value, not by reference. **A result is a `QueryResult`**
  (since the 2026-09-17 pin, duckdb #25477): `MaterializedQueryResult` / `StreamQueryResult` /
  `PendingQueryResult` are gone - `Connection::Query` and `PreparedStatement::Execute` answer a
  retained result (`RowCount`, `GetValue`, `Fetch` read it), `Submit` answers a handle that runs on
  the workers but decides nothing, and a `QueryResultStream` opened on a handle is the one streaming
  form. Since the bba7360 pin (spec 123, duckdb #26880) the planner decides nothing: `Submit` leaves every result
  to its consumer, a write waits at its count until something settles it, and a result closed before its end is
  rolled back; `StreamsByDefault(written type, result, reads_to_the_end)` is duckdb's rule of who streams.
  **A statement may expand into several** (since the f702a1f pin, spec 128, duckdb #27108): a dynamic PIVOT, an
  `ALTER … ADD COLUMN` with a volatile default, `IMPORT DATABASE` run as ONE query, and `Prepare` accepts them with
  their metadata deferred - `MetadataAvailable()` false, the types a placeholder, the properties the defaults (they
  look read-only whatever the statement does: never judge such a statement by them).
  **A result has a format** (since the 2026-09-30 pin, spec 090): `QueryResult` has no `GetValue`;
  `Collection().GetValue(c, r)` rebuilds every row per call, so a loop over rows reads a `ResultRows`
  (`acl_result_rows.hpp`) built once; the stream is `QueryResultStream<>` (the chunk format), and a
  table function's parameters are its `FunctionSignature` (`GetName()` on a bound one).
  **A parser is an object** (since the eb0d9df pin, spec 100): `ParserOptions()` is private - options
  without a context are `ParserOptions::Builtin()` - and parsing is `Parser(options).ParseExpressionList(x)`
  (`ParseSingleExpression`, `ParseSelectNode` beside it), never the old static form.
  **Linking is opt-in** (since the a2af0a7 pin, spec 091, duckdb #26189): an extension is linked into
  duckdb only when `extension_config.cmake` names it with `duckdb_extension_statically_link` -
  `DONT_LINK` is gone (a FATAL_ERROR). We link acl, icu, ducklake and quack's json/autocomplete/httpfs;
  postgres/mysql/quack/mssql stay loadables by not being named.
  httpfs and mysql_scanner come from the submodule's own extension pins (`.github/config/extensions/`), patches
  included (none at v2.0.1). ducklake, postgres_scanner and mssql are pins of ours (spec 131): since v2.0.1 ducklake
  and postgres_scanner are the release's own (08089b1 with duckdb's test patches, 8b9d0bb; spec 185), mssql its main
  (1a47de8, spec 186: its openssl override is azure's 3.6.0 - v2.0.1 refuses two that differ). quack is the submodule's own pin (3bc63c0 since v2.0.1, spec 185; f96420e from spec 141), with whatever
  patches duckdb carries for it applied to the loadable (`APPLY_PATCHES`) and, by `sync.py`, to the embedded server's
  copies alike - v2.0.1 carries none, and `sync.py` copies the pin as it is then.
- **Dependencies**: none (no vcpkg/OpenSSL). The **shared repository** `duckdb-ext-common` is a
  submodule (spec 076): the audit contract (`contracts/acl_audit.hpp` + `acl_principal.hpp`, the same
  header acl-otel compiles - moved as is, contract version unchanged) and the OIDC client core
  (`oidc/`, compiled into the extension from its source list under OUR namespace,
  `DUCKDB_EXT_COMMON_OIDC_NAMESPACE=acl`, so the names stay `duckdb::acl::oidc::...`; TLS by
  `DUCKDB_EXT_COMMON_OIDC_TLS` in the flight build), and since v0.4.0 `contracts/acl_connection.hpp`
  (spec 078: the session a statement runs under, session open/close observers - tresor's). Pinned to a tag; a change to the contract is a
  PR there first (its charter R4: any layout change bumps `CONTRACT_VERSION`), then a re-pin here.
- **Platforms**: Linux (GCC), macOS (Clang), Windows (MSVC — a release target; CI builds the first two).

## Project structure

```text
src/
  acl_extension.cpp          # entry: model overview, creates the store, calls the registrations
  acl_policy.cpp             # PolicyStore + resolver methods, template cache (the resolver seam)
  acl_policy_catalog.cpp     # the catalog backend's READ path: resolution, gate, rights, caches
  acl_catalog_admin.cpp      #   ... its writers (PolicyStore::Catalog*), acl_metadata_listing.cpp the
  acl_catalog_validation.cpp #   listings, and the probe/bind validators; declared in acl_policy_catalog.hpp
  acl_catalog_maintenance.cpp # spec 039: acl_check_catalog (table function) + acl_repair_relation; seam acl_maintenance.hpp
  acl_rewriter.cpp           # the AST walker; exposes RewriteStatements(...)
  acl_identity.cpp           # spec 095: issuers/clients/mappings - the pure model + routing (acl_identity.hpp)
  acl_identity_store.cpp     #   ... the store's side: secrets, discovery documents, VerifyJwtPrincipal, doors
  acl_parser_override.cpp    # the ACL prefix + parser_override; exposes RegisterAclParser(...)
  acl_grammar.cpp            # spec 150: the prefix's head as a PEG rule (acl_grammar.hpp: AclGrammarCache)
  acl_mgmt_grammar.cpp       #   ... and the management statements' rules (stage 3; acl_grammar_util.hpp shared)
  acl_admin_functions.cpp    # acl_* admin stubs; exposes RegisterAclAdminFunctions(...)
  acl_platform.cpp           # spec 117: the platform catalog - views, functions, the ONE authorizer (acl_platform.hpp)
  acl_door_common.cpp        # what every acl_* scalar and both doors share: StoreOf/RequiredArg, PEM, JSON
  flight/                    # the Flight SQL door (spec 045); seam RegisterAclFlightDoor(...)
  quack_embed/               # the embedded quack server (spec 063) + acl_quack_door.cpp (serve/stop, the
                             #   two callbacks); seam acl_quack_embed.hpp: RegisterAclQuackEmbed/Door(...)
  oidc/                      # acl_quack_auth.cpp (the door's discovery document, spec 062/064) and the quack
                             #   PROVIDER oidc secret (spec 061); the OIDC core itself is duckdb-ext-common's
  include/                   # acl_extension.hpp (AclExtension : Extension) + one header per module
duckdb-ext-common/           # submodule (spec 076): contracts/acl_audit.hpp + acl_principal.hpp, oidc/
test/
  sql/acl.test               # sqllogictest suite (require acl)
  sql/integration/           # scenarios against live databases (make test-integration; skip w/o env)
  cpp/                       # standalone C++ invariant tests (make test-cpp), one main() per file
  harness/                   # runnable end-to-end demo (demo.sql + run.sh)
website/                     # the docs site (Docusaurus): website/docs/*.md are THE user docs, published by
                             #   pages.yml to hugr-lab.github.io/duckdb-acl, built on PRs by docs-build.yml
docker/                      # integration databases: compose + per-DB init SQL (specs/005)
specs/                       # one lightweight spec per feature, NNN-slug/spec.md (see specs/README.md)
design/                      # LOCAL, gitignored: numbered research topics NNN-topic/ (our scratch)
```

Internals live in `namespace duckdb::acl` (spec 004); only `AclExtension` sits directly in `duckdb`.
Each module exposes one seam (`RegisterAclParser`, `RegisterAclAdminFunctions`, `RewriteStatements`,
the `PolicyStore` types); TU-local code stays in anonymous namespaces.

## Commands

```sh
git submodule update --init --recursive
GEN=ninja make                      # release build of duckdb + the extension
build/release/test/unittest 'test/sql/*'         # run the WHOLE suite (what CI runs; ~50 files)
build/release/test/unittest test/sql/acl.test    # one file (acl.test is the memory-mode baseline only)
GEN=ninja make test-cpp             # standalone C++ invariant tests (specs/002)
make tidy                           # clang-tidy (the repo config) over our sources; needs LLVM's clang-tidy
test/harness/run.sh                 # end-to-end demo against the built extension
test/live/serve.sh [--tls]          # serve one seeded node for real client tools (spec 057 runbook)

# integration (specs/005): real DBs in docker + scanner-backed scenarios
cp .env.example .env                # once
make vcpkg-setup                    # once: scanner dependencies come from vcpkg (merged manifests)
make docker-up                      # postgres + mysql + sqlserver (initialized)
ACL_INTEGRATION=1 GEN=ninja make    # build incl. postgres_scanner/ducklake
ACL_QUACK=1 GEN=ninja make          # build incl. quack (spec 041): the live door test needs it
make test-integration               # scenarios in test/sql/integration/ (skip w/o scanner or DSN)
```

CI builds the linux job with both flags, so the served round trip is exercised on every PR; the
macOS job builds neither and runs the plain suite.

Build outputs: CLI `build/release/duckdb`, loadable
`build/release/extension/acl/acl.duckdb_extension`, test binary `build/release/test/unittest`.
The extension registers no parser override (spec 200 stage 4b): every connection parses with its grammar `acl` (put on
as the connection opens, and again after a statement that cleared it), a bound one with `acl_bound`; DuckDB's
`allow_parser_override_extension` is no switch of acl's - spec 017's is gone.

## Code style

- Follow DuckDB's conventions: tabs for indentation, ≤120 columns, `[u]int(8..64)_t` and `idx_t`,
  `unique_ptr`/`optional_ptr`/`reference`, never raw pointers or `const_cast`, braces always, short
  comments. Run `clang-format` (the repo `.clang-format`) before committing.
- Names: files `snake_case`, types `PascalCase`, functions `PascalCase`, variables `snake_case`.
- Prefer sqllogictest (`test/sql/*.test`) over C++ tests. Every feature lands with tests.

## Key concepts (see DESIGN.md for detail)

- **Two replacement forms**: RENAME (name → physical in place, writable) vs SUBQUERY (wrap a SELECT:
  projection/masks/computed columns/RLS/view SQL, read-only). The resolver picks per object.
- **Unstated caps = every data capability** (spec 012): a grant written without `CAPS` — or a driver
  row with NULL/empty caps — means `select, insert, update, delete, merge`, never `manage`; an
  explicit `'{}'` means none. An *object* grant that states nothing inherits the catalog grant's caps,
  so a refinement never widens by omission. The capabilities *outside* that default are explicit-only
  and never inherited: `create`/`drop` on a schema (spec 016/051), `temp` (spec 050), `explain`
  (spec 052) and `secrets` (spec 082) on the MAIN catalog grant, `lineage` (spec 129) on any catalog grant, `ingest`
  (spec 173) on what a door's bulk load writes — each granted by name or not held.
- **A grant's predicate confines writes too** (spec 024): it is AND-ed into the read/write `WHERE` and
  also checked against the row being written — an `INSERT`/`UPDATE`/`MERGE` that would leave a row
  outside the principal's slice is refused where the value is written (`error()` inside a `CASE`). An
  insert under a predicate must name its columns and supply what the predicate reads; an injected
  value satisfies it by construction.
- **Capabilities gate both paths**: `select` on every read of a relation (spec 003), the per-verb
  capability (`insert`/`update`/`delete`/`merge`) on DML targets.
- **`DESCRIBE` / `SUMMARIZE` / `SHOW TABLES` are answered** (spec 025): `DESCRIBE <name>` becomes
  `DESCRIBE (SELECT * FROM <name>)`, so the description is of the rewritten relation — a hidden column
  is hidden from it too; `SHOW TABLES [FROM s]` is the principal's `information_schema.tables` in the
  shape `SHOW TABLES` returns.
- **`PIVOT` / `UNPIVOT` are admitted** (spec 075): the `PivotRef`'s source, aggregates, pivot
  expressions and `IN (SELECT ...)` are walked like any FROM and expression; the implicit form arrives
  as a `MultiStatement` (the parser's `CREATE TEMP TYPE __pivot_enum_* AS ENUM (SELECT DISTINCT ...)`
  per column, then the SELECT) and only that shape is admitted, each enum query rewritten as a read.
- **A grant's projection is probed where it is written** (spec 026; since spec 158 a grant only tests names and masks
  a column cast to its type, so nothing is stored per grant - `grant_columns` dropped in schema v27):
  `information_schema.columns` and `DESCRIBE` describe the same thing — what the role reads.
- **Markers baked into template copies**: `acl_claim('<name>')` → claim constant; `acl_arg(n)` → n-th
  call argument's AST. Never registered as real functions ⇒ a missed marker fails closed at bind.
- **Administration is a capability** (spec 009): `{"manage": true}` in a catalog grant (per catalog,
  many catalogs per role, independent of `select`), or global bundles in `acl.admins` (spec 117: a set -
  `observe`, `operate`, `cluster`, `policy`, `passthrough`; `manage` = policy + observe), or point grants on the `platform`
  catalog; never self-escalating, and only `passthrough` leaves the virtual catalog - but a session script (spec 181,
  the `policy` bundle's) runs as the node, so that bundle is given as passthrough is.
- **Golden rule**: the rewriter adds no query parameters — a user's `$1`/`?` is the only parameter.
- **Function gating seam**: `PolicyStore::ResolveFunction` (spec 072) — a call is admitted when its
  key `(database, schema, name, kind)` is in a **category** granted to one of the principal's roles
  (or to `''`, every role) or is granted by name; a deny anywhere wins; a key in no category is
  refused; the **never set** (`acl_*`, `ducklake_*`, `quack_*`, `arrow_scan*`, `query*`,
  `json_execute_serialized_sql`, scanners' `*_query/_execute/_attach`, the engine's `__internal_*`
  helpers, a secrets service's `act_for_sessions` - spec 092) is code and no grant re-opens it. Categories live in the policy catalog
  (`function_categories` / `function_category_members` / `function_grants`, seeded ONCE at creation
  from `schema/function_categories/*.txt` - nothing is ever added automatically after that) or, in
  memory mode, in the seed (`src/acl_function_seed.hpp`, generated). The model
  (`acl_function_categories.hpp`) is built when the policy loads and never reads the source on the
  query path. Every admitted call is emitted **qualified** to its key (`system.main.lower(x)`), so a
  macro named like a builtin in a physical catalog cannot take a principal's call; result columns
  keep the names duckdb gives them (`KeepItemNames`). `acl_function_status([role])` is the operator's
  screen: every function of the node with its categories and status (`never` / `categorized` /
  `uncategorized` - the last is what a freshly loaded extension shows).
- **State is per-instance**: `PolicyStore` reached via `AclParserInfo` (parser) and `AclScalarInfo`
  (admin functions' `function_info`) — no process globals. Every `acl_*` scalar is registered through
  `MarkAclScalar` (fallible **and volatile**): a foldable side effect runs while the optimizer plans
  and may run again at execution; `test/sql/acl_scalar_stability.test` lists any function that forgot.

## Admin / setup functions

Two layers (spec 006). **Catalog model**: `acl_use_db(name[,schema[,init]])` switches the store to a
policy catalog in any ATTACHed database (standard duckdb dialect only, source agnostic);
`acl_create_catalog`, `acl_add_relation/_view/_schema_alias/_table_function[_alias]/_scalar[_alias]`,
`acl_grant_catalog(role, vcat, caps_json, is_main)`, `acl_revoke_catalog`, `acl_drop_relation`.
Settings `acl_version_check_interval` (policy staleness) and `acl_jwt_clock_skew` (JWT exp/nbf).
**JWT** (spec 007): a JWT-shaped `ACL TOKEN` verifies offline (RS256/ES256/HS256; mbedtls + vendored
p256-m), roles resolve as a multi-role union. **Spec 095 - issuers and clients** (`acl_identity.{hpp,cpp}`
the pure model and decisions, `acl_identity_store.cpp` the store's side): an `ISSUER` is the trust
anchor - a name, a URL (unique; a token's `iss` routes to it), its keys by OIDC discovery
(`<url>/.well-known/openid-configuration` → `jwks_uri`, algs ∩ {RS256, ES256}) or by an `oidc_issuer`
secret (`URL`, `KEYS`, `KEYS_FROM`, `ALGS`; HS256 only from pasted `KEYS` with `ALGS` naming it). A
`CLIENT` is which of its tokens count and what they become: `AUDIENCES` (required), `AZP`, `REQUIRE`
(`=`, `IN`, contains, `LIKE`), `ROLES FROM` / `ROLES CONSTANT`, `UNMAPPED IGNORE|AS ROLE`,
`ATTRIBUTES` (paths or `CONSTANT` - the claims RLS reads), `SUBJECT`, `TOKEN TYPE`, `CLIENT ID`,
`FLOWS`, or an `oidc_client` secret (`AUDIENCES`, `CLIENT_ID`, `CLIENT_SECRET`). A token goes to the
MOST SPECIFIC accepting client (AZP/REQUIRE 2 > explicit 1 > implicit 0); a tie is refused, never
unioned; overlap visible at write is refused there. Role mappings are scoped `FROM CLIENT|ISSUER`; a
role holding an admin scope is reached ONLY through the client's own mapping (never issuer-scope,
`AS ROLE` or a constant). The short form `CREATE ISSUER '<url>' AUDIENCES … ROLE CLAIM … [CLAIM MAP]
[CLIENT ID]` = issuer + implicit client named after it (`UNMAPPED AS ROLE`, flows `authcode, device`
for a public id / `password` for a confidential one, set at creation only); an explicit client
defaults to `IGNORE`. The door's password handshake runs as THE ONE client with `FLOWS (password)`
(several are refused - a password never goes to a second IdP); a write judges only what it touches. **No key and no credential in the policy**: they live in the secrets service
(spec 082's tresor), named by `FROM SECRET s [IN c]`, read at use on the store's own connection (the
node as the caller), never from the node's memory/local_file storage; a service that goes away fails
only its issuers closed; a resolved-connection change is a `policy` event `connection_changed`.
Functions `acl_define_issuer(name, spec_json[, mode])`, `acl_define_client(name, issuer, spec_json[,
mode])`, `acl_alter_*`, `acl_drop_*`, `acl_map_role(scope_kind, scope, source, value, role)`; listings
`acl_issuers()` / `acl_clients()` / `acl_role_mappings()`; schema v17 (strict). The memory store keeps
the same model and reads discovery, documents, secrets and the `acl_jwks_*` settings through its
instance. Tests: issuers are fixtures under `test/idp/<x>/` read relative to the repository root
(`SET GLOBAL acl_jwks_locations = 'test/idp/'`), tokens minted by `test/scripts/idp_fixtures.py`.
**Spec 023** (now per location): the discovery document and the JWKS are read through duckdb's own
filesystem (an https IdP needs httpfs) and cached by location: `acl_jwks_refresh_interval` (300s), a
re-read when a token names an unknown `kid`, and `acl_jwks_max_stale` (3600s; `0` = a failed read is
fatal at once).
**Spec 101**: a remote document is read WHOLE (`ReadDocumentText` sets `force_download` on its own
connection): Entra ID's HEAD answers another page (HTML) than its GET, and httpfs's ranged read refused
the size mismatch.
**Spec 130**: the OIDC core's own client (a door's discovery, the Flight password grant, the quack provider
secret's flows) trusts `ca_cert_file` BESIDE the system's roots - ext-common v0.13.0's `oidc::CaBundleScope`
around each call, the door reading the instance's global value (`PolicyStore::CaBundle()`), the secret its
context's; the discovery cache is keyed by issuer + bundle. httpfs (the key documents) trusts it INSTEAD of them.
**Spec 071**: `acl_jwks_locations` (GLOBAL only, default `https://`) lists the prefixes every location
the node reads keys from may start with (discovery, JWKS, a secret's `KEYS_FROM`); `..` is refused
anywhere; a location outside it is refused where read (the node's setting binds, whatever a shared
catalog or a secret says; the refusal is the cache row's last attempt and a `keys` event
`location_refused` / `policy_error`, floored); `acl_jwks_cache()` lists one row per location (issuer,
location, allowed, fetched/tried, error, key count, kids - never keys), `acl_jwks_refresh([issuer])`
drops what an issuer read so the next token re-reads (a read in flight cannot write the old document
back).
**Spec 009**: administering the ACL is a granted capability — `acl_grant_admin(role, 'manage'|'passthrough'[, vcat])`
/ `acl_revoke_admin(role)` (or `ACL ADMIN GRANT|REVOKE ADMIN …`), used through
the marker the client writes after the principal prefix: `ACL <mgmt>` (manage the ACL) or
`ACL NATIVE <sql>` (plain SQL outside the virtual catalog — passthrough only); a bare query stays
in the virtual catalog. `ALTER VIRTUAL …` / `ALTER ROLE|ISSUER|GRANT …` change existing objects
(missing target = error). `ACL ADMIN …` is the gateway's anonymous form and needs
`acl_allow_anonymous_admin` once a policy source is enabled.
**Spec 022**: references — declared join paths between objects: `acl_add_reference(vcat, name, from, to,
pairs, expr, cardinality, optional, join_method, comment[, mode])` / `acl_drop_reference`, or
`ACL ADMIN CREATE VIRTUAL REFERENCE c.name FROM a TO [FUNCTION] b ON (col = col) | ON EXPRESSION '<sql>'
[CARDINALITY …] [OPTIONAL] [JOIN asof] [COMMENT '…']`. An end may be a table, a view or a table
function; for a function the parenthesis after its name is the argument substitution
(`TO FUNCTION f(param => col)`, checked against the declared signature) and `ON` is the join condition
on its result — either may stand alone. A hint an agent reads, never enforced and
granting nothing; visible only when both ends and every column it names are. A principal reads its own
through `acl_references([object])`, substituted before the function gate.
**Spec 039 — catalog maintenance**: the source drifts and nothing on the query path may look (spec 065),
so `acl_check_catalog([vcat])` / `ACL ADMIN CHECK VIRTUAL CATALOG c` (a table function, the operator's,
catalog-scoped under a role's `manage`) probes every stored fact against the source off the query path
and answers one row per finding — `source_missing`, `column_missing`, `definition_broken`, `schema_stale`,
`rls_broken/unchecked`, `grant_column_missing`, `mask_broken`, `schema_missing`, `expansion_stale`,
`reference_dangling` — each with the repair statement to paste. `acl_repair_relation(vcat, vname,
action[, spec])` / `REPAIR VIRTUAL TABLE c.n REMAP (…) | DROP MISSING COLUMNS [AND MASKS]` mends a
declared list: `remap` probes each new expression to bind first; `drop_missing` refuses while an
object grant masks a name it would drop (never a silent loss of protection, spec 038); `AND MASKS`
removes those mask items by name and counts them; a catalog grant's mask is never touched (it
protects the column elsewhere; the object's reads refuse per 038 and the check says `mask_broken`).
The tables listings mark a broken declared-list object in its comment (`acl: broken - declared
column(s) … no longer exist in the source`) by a join, never a probe; the columns surface keeps the
contract as written. A role whose grant masks the vanished column keeps its rows (the mask never
reads it). `MgmtCallName`/`ProvenanceOf` know the one compiled form that is a table function in FROM.

**Spec 008**: `acl_use_functions('{"slot": "fn", ...}')` — the function-driver policy source
(registered table-function callbacks, explicit slot map, read-only); and management SQL —
`ACL ADMIN CREATE VIRTUAL CATALOG / CREATE ROLE / CREATE ISSUER / ADD TABLE|VIEW|SCHEMA|... /
GRANT CATALOG ... TO ROLE ... / MAP GROUP ... / DROP RELATION` — compiled (no parse-time side
effects) into the admin functions; anything else after `ACL ADMIN` stays native passthrough. **Legacy stubs / wrappers**:
`acl_define_token` (memory-only until JWT lands, spec 007), `acl_define_role`, `acl_grant_table`,
`acl_grant_view`, `acl_grant_table_function[,_alias]`, `acl_grant_scalar[,_alias]`,
`acl_deny_function`, `acl_allow_function` — without a catalog they fill the in-memory store; with one
they write the same content into the implicit virtual catalog `default` (the last two are now wrappers
over spec 072's grants by name to every role, for both kinds). **Spec 072** adds the category admin
functions: `acl_create_function_category(name[, comment])`, `acl_drop_function_category(name)`,
`acl_function_category_add/remove(category, members)` (a list or a csv of `[db.schema.]name [TABLE]`),
`acl_grant_function_category(role, category[, allowed])` / `acl_revoke_function_category(role, category)`,
`acl_grant_function(role, spec[, allowed])` / `acl_revoke_function(role, spec)`; role `''` is every
role; the never set is refused where the grant is written, and a member or an admitting grant must
name a function the node has unless its kind is written. The SQL forms: `CREATE | ALTER … ADD|DROP (…)
| DROP [IF EXISTS] FUNCTION CATEGORY c`, `GRANT | DENY | REVOKE FUNCTION [CATEGORY] … TO | FROM ROLE r
| ALL ROLES` (unrestricted `manage` only; see website/docs/management-sql.md).

## Serving clients directly

A gateway prefixes every statement. A client that connects for itself cannot, so a **session** turns a
token into a principal once and a **door** attaches it to every statement after that.

**Spec 040 — the session contract**: `acl_session_open(token)` mints an opaque random handle (or NULL
if the token does not verify; a policy source that throws is a NULL *for a door* - one `session
refused` event with `source_error` and no text out - while `acl_session_open()` itself still raises,
since the gateway is the trusted side and has to know), `acl_session_sql(handle, sql)` returns that SQL with
`ACL SESSION '<handle>'` in front (NULL if the session is unknown, closed or past its `exp` — judged on
every use), `acl_session_close(handle)` ends it. `ACL SESSION '<handle>'` is a fourth prefix kind
alongside ROLE/TOKEN/ADMIN, carrying the same markers. All three functions are denied to a principal:
a client can neither mint a session, compose a prefix, nor close somebody else's. State is in memory
per `DatabaseInstance`; the shared backends a cluster needs are a follow-up.

**Spec 044 — sessions end when nobody ends them**: a door mints one per connection and quack calls
nothing on disconnect, so two rules bound the map. A session dies at its token's `exp` *or* after
`acl_session_idle_timeout` seconds unused (default 900; `0` disables) — `exp` bounds a credential and
says nothing about whether anyone is still there. **Spec 059** relaxes the first rule by default:
`acl_session_token_binding='connect'` (default) judges `exp` only at establishment — an open session
works until idle/close/kill; `'every_use'` restores per-use judgment. `acl_session_sweep()` drops every dead record and
returns how many; `SessionOpen` runs the same pass by itself, at most once a minute or whenever the map
is at `acl_max_sessions` (default 1000; `0` unlimited). At the cap a new session is **refused**, never
an old one evicted — making room by ending somebody's session is the worse failure. `acl_session_count()`
reports the live total; both new functions are the door's, not a principal's.

**Spec 041 — the quack door**: quack calls an authentication function per connection and an
authorization function per statement **whose VARCHAR return replaces the executed SQL**, so serving
under the ACL is two thin wrappers over the contract: `acl_quack_authenticate(session_id, client_token,
server_token)` opens a session and binds it to the connection, `acl_quack_authorize(connection_id,
query)` composes the prefix or answers NULL, which quack turns into a refusal. `acl_quack_serve(uri,
token)` installs both and starts the listener, refusing an instance a client could step out of
(anonymous admin on, override not `STRICT`, no server token, quack not loaded);
`acl_quack_stop(uri)` closes the door and sweeps the sessions it served. quack's own functions are in
spec 072's never set — refused under a principal whatever the data says.
**Spec 062 → 063**: the door is now quack's **server compiled into acl** (`third_party/quack` submodule,
the server object graph in `src/quack_embed/`), replacing the spec-062 loopback front. `AclQuackServer`
binds the public address itself, terminates TLS (`acl_quack_serve(uri, token[, cert, key][, mode])`,
inline PEM or read through the filesystem), and answers `GET /.well-known/quack-auth` from the live
policy — so `ISSUER` in a provider secret (spec 061) is optional when its SCOPE names the door. Its SQL
surface is `acl_quack_*`-named (settings and the `acl_quack_scan_data` drain), so a standalone quack
co-loads without a clash; `mode := 'plain'` raises a bare, discovery-less (still acl-gated) server for
TLS-terminating-upstream deployments. The server's token/session RNG comes from an OpenSSL-backed
`EncryptionUtil` acl registers at serve time (only-if-empty, flight builds), so it needs neither `LOAD
httpfs` nor `force_mbedtls_unsafe` — duckdb's bundled mbedtls RNG is a non-crypto PRNG, unfit for auth
tokens. A namespace-alias shim (`acl_quack_httplib_ns.hpp`) lets quack's
`duckdb_httplib::` sources compile in the OpenSSL httplib namespace; `sync.py` regenerates the few
acl_-renamed TUs on a submodule bump - from a copy carrying duckdb's own quack patches, plus the
embed's one patch: two calls around quack's own statement driver - spec 074's profile arming before
the statement, spec 069's audit hook after it. The driver is quack's delegated collector
(`MakeQuackFetchCollector`: the executor's parallel sink encodes batches and a full stream buffer
parks the producing task) - from 2026-09-17 to 2026-09-22 it was ours, while duckdb ended a failing
delegated query twice (our #25887, fixed in #25978). Measured side by side
(`test/bench/door_stream.py`, spec 063): the full read 1.5x faster than our single-thread drain, and
with our default **`acl_quack_target_batch_bytes` = 8 MiB** (quack's is 32) the early stop costs what
it did: a quack client keeps 64 FETCHes in flight and waits for all of them before its CANCEL on a
LIMIT met, so the first answer of a big result costs 64 batches - LIMIT 1 over 1B rows 0.66 s and
+0.5 GiB at 8 MiB, 2.4 s and +2.3 GiB at 32 (and the client 7.9 GiB; duckdb-quack #277, a client
fix). **Spec 077 - the fetch window** bounds that from the server's side within the protocol: past
the window's batches with rows above the client's ack, a FETCH is answered at once with an EMPTY
batch (a zero-row chunk the client's scan skips) and the produced batches move to the next indices -
decided in index order whatever the arrival order (`AclFetchWindowPlan`, header-only, simulated in
`test/cpp/test_acl_quack_fetch_window.cpp`), the terminal total counting the empties and no empty
after the first terminal, so the client's own batch-count check holds; a FETCH > 65536 above the ack
is refused. An empty answer is HELD while a batch with rows below it is unacknowledged - until it is
produced (a pop wakes it; only when that batch's own FETCH has arrived - one shed at the connection
cap is waited for on the timer), then until the ack moves or 20 ms (doubling to 500 ms while the ack
stays stuck): the client's scan threads each claim their own index, and without the hold they spin empty
FETCHes for as long as a batch takes (a sort: seconds, then MAX_AHEAD fails the query) - #152
shipped without it, the addendum measures both. The window starts at `acl_quack_fetch_window` (8; 0 = quack's behaviour) and doubles per
window acknowledged up to `acl_quack_fetch_window_max` (0 = no cap; equal = fixed): LIMIT 1 over 1B
rows 0.126 s / +55 MiB, the full read unchanged (a fixed 8 halves it - the client decodes a batch per
thread). Four hunks of the FETCH handler in `sync.py`, the window per stream on the session's
connection. GLOBAL for now; a profile per role/token (resource groups) is the follow-up. Many clients at once
(`test/bench/door_concurrent.py`): the door seats ~16 quack clients (`acl_quack_server_max_connections`
1024 / a client's 64 keep-alive connections, one per FETCH in flight); past that quack's pool sheds
connections and queries fail, with or without the window. **Spec 079 - the node's seats**: the connect
handler (a `sync.py` patch) sweeps lapsed leases, counts live connections and asks `AclQuackSeatClaim`
(seated + clients still authenticating, under the store's `quack_seat_lock`) against
`acl_quack_server_max_connections / acl_quack_client_depth` (64; 0 = off) - past it the connect is
refused BEFORE authentication with `acl: node at capacity ...` (session refused, `at_capacity`); a
DISCONNECT or a lapsed lease ends the bound acl session at once (`SessionEndBound`, reasons
client / idle). `acl_node_load()` (`acl_node_load.{hpp,cpp}`) is the load report - sessions per door,
each quack door's seats, draining, admit flags - also `GET /.well-known/acl-node` and the Flight
Handshake payload `node-load`, both behind `acl_metrics_endpoint` and (spec 097) an `observe` bearer. **Spec 175** adds `memory` (`used`, `working` = used less the BASE_TABLE /
EXTERNAL_FILE_CACHE tags - the cache duckdb drops -, `limit`, `temp_used` / `temp_limit` = GetUsedSwap / GetMaxSwap,
`critical`: past `acl_node_admit_memory` (0.95) of either limit the admit flags are false, report only) and
`sessions.idle_since` (unix s, null while a session is live: `sessions_quiet_since` at every `SessionClosed` and the
records' `last_used`); `platform.node_load` carries them. **Spec 080 - the stream budget**:
a producing quack statement reserves (`AclQuackStreamSlot` in the driver patch, inside the `try`
around `Query()`, released when it returns) `acl_quack_stream_reserve_bytes` (0 = producer buffer +
window cap or client depth x batch, 768 MiB default) against `acl_node_stream_budget` (0 = half the
memory limit); a full budget makes the statement WAIT in arrival order (`StreamBudget`, header-only,
tickets; a lone oversized stream is admitted; an abandoned ticket is skipped) up to
`acl_stream_queue_timeout` (25 s - under the quack client's 30 s http_timeout), then fail with the
reason as the stream's error, which PREPARE answers; the load report's `streams` + `admit.new_stream`,
gauges `acl.streams.*`. Flight holds one chunk per stream and does not reserve.
**Spec 187 - the streams in duckdb's pool** (design/083's first step): a quack batch's bytes are the buffer pool's
(tag `EXTENSION`) - accounted while built (`AclQuackPoolGrowth`), reserved before it is published
(`AclQuackPoolAdmit`, `StreamPool` in `acl_stream_pool.hpp`: `ReserveMemory`, or forced for its stream's head),
given back when its memory goes (`AclPooledPayload`); no room parks the producing task and squeezes the stream's
fetch window to one batch; `acl_node_stream_budget` is the streams' share (½, held to ¾ of the limit); spec 080's line
admits a statement when (producing + 1) × its promise ((threads + 1) × batch) fits; `acl_quack_stream_reserve_bytes`
gone; `streams` reports `admit_bytes`, `held_bytes`, `parked`, `forced`.
**Spec 188 - a Flight ingest's batches**: `acl_flight_max_message_bytes` (GLOBAL, 64 MiB, 0 = none; read at serve)
is set on the gRPC builder by `builder_hook` (Arrow lifts it to -1 before the hook) - a bigger message is gRPC's
`RESOURCE_EXHAUSTED`; each exported batch is counted in the pool (`IngestPool`: `ReserveMemory`, else forced - it
has arrived, nothing waits: the arrow scan's lock freezes the load's own batches) until duckdb releases its array (the
release wrapped, `IngestPooledArray`); gauges `acl.ingest.held_bytes` / `.forced`; helpers `acl_pool_bytes.hpp`.
**Spec 189 - acl's caches in duckdb's object cache**: the resolved object / function policies (`acl_objects`,
`acl_functions`), a role set's callable functions (`acl_callable`), descriptions (`acl_description`) and parsed
templates (`acl_select_template` / `acl_expr_template`) are `ObjectCache` entries (`acl_pool_cache.hpp`:
`PoolCacheEntry` / `PoolCacheGet` / `PoolCachePut`, weights `TablePolicy::EstimatedBytes`, `TextBytes`, `ValueBytes`)
- weighed into the pool (`OBJECT_CACHE`), evicted by it; a key starts with the backend's `cache_epoch` (a new
`NewCacheEpoch` at every version adopted - the old entries are never read again; `CacheKey` / `Kept` / `Keep`, which
keeps nothing computed across a change); the count bounds of those caches gone, the small ones keep theirs. The load
report's `memory` adds `extension` / `object_cache` (`platform.node_load` `memory_extension` / `memory_object_cache`).
**Spec 190 - what the registries and the events keep, in the pool**: `PoolHeld` (`acl_pool_bytes.hpp`: holds DBConfig's
`shared_ptr<BufferPool>`, never the instance; `Add` counts without a refusal, `Reserve` through the instance, `Release`
from any thread, the rest given back when it goes) counts under `EXTENSION`, never evicted: `principal_texts` (now 64 MiB
too, `PrincipalText::Bytes`) and `write_guards` (counted, forced; gauge `acl.registries.held_bytes`); the audit's queue and both rings (`AuditEventBytes`,
sizes only so a ring's copy weighs the same; `acl_audit_queue_bytes` / `acl_audit_buffer_bytes` 64 MiB,
`acl_lineage_buffer_bytes` 16 MiB; reserved in `Emit` - no room = dropped `where=pool`; gauge `acl.audit.held_bytes`);
the lineage worker's queue (a run = its statement text x 16 + 1 KiB, 64 MiB, reserved at `Push`).
**Spec 191 - no cache is the process's**: two duckdb instances in one process share no cache of acl's - a stored
expression's verdict (`StoredExpressionsOk(db, …)` / `StoredListOk(db, …)`, `acl_expression_verdict`), the doors'
discovery documents (`DiscoverEndpointsCached`, `acl_door_discovery`, 300 s / 30 s) and the quack provider secret's
refresh chain (`RefreshChain`, never weighed, so never evicted - it was ext-common's process-wide `TokenCache`; the
device flow's alone, `KeepsChain`: a password / client secret is granted every time, so the IdP judges it) are
entries of the instance's `ObjectCache`. What stays process-wide is code and ports: the registrations of linked modules
(platform views / functions, management rules, never-callable prefixes, admin scopes), the doors' registry by URI, the
epoch counter (ids only).
**Spec 198**: a node's writes to the policy catalog (`CatalogBackend::Write` / `WriteWithReads` / the migration) hold
`write_lock` (recursive) for the whole transaction - an `acl_*` writer a statement runs on several threads conflicted on
the version row after some calls committed. Test `acl_parallel_writes.test`.
**Spec 199 - a node from one file**: `PRAGMA acl_wait_term` (acl_wait_term.cpp, a query pragma: it runs where duckdb
expands statements, on the connection's own thread) blocks until SIGTERM (answers `sigterm`) or the statement's
interrupt (Ctrl-C), then the rest of the node's file runs; the SIGTERM handler is installed for the wait only (Windows:
the console's Ctrl-C / Ctrl-Break, `console`); one wait per process. The wait's transaction touches only the default
database: a node starts in memory and attaches what it serves. Tests `test_acl_wait_term.cpp`, `acl_wait_term.test`.
**Spec 200 - the principal on the connection** (stage 1 of 4 built): a door binds the connection it makes for a client
to its session (`acl_binding.{hpp,cpp}`: `AclBinding` state, `BindSession` - Flight `ConnFor`, quack
`AclQuackSessionOpened`), a gateway / an embedding a connection of its own to a role (`acl_bind_role(role[, claims])`,
claims a STRUCT / MAP; refused under a prefix - `StatementDecided` - and nothing unbinds). The doors compose nothing:
the client's text runs as written (Flight `ClientCall` / `PrepareCall`, quack's authorize answers the text), the
session judged by `PolicyStore::SessionUse`, the call's trace / lineage / load (`BoundCall`, `ingest`) set around the
parse (`BoundCallScope`), the door's own statements unbound (`DoorInternalScope` - spec 181's scripts). On a bound
connection the override hands the text to duckdb's parser with our statements among its own
(`AclGrammarCache::ParseStatements`: the prefix, `ACL NATIVE <statement>`, the management rules as `Statement` choices
- `MakeMgmtStatementsGrammar`, finished at their transform by `FinishMgmtStatement`) and decides each by its type
(`Bound` in acl_parser_override.cpp); a parse while a query runs is duckdb's own (`QueryActive`) and left alone.
`ACL INGEST` is no text form. Stage 2 (built): the guards ride in the statement - `system.main.acl_guard('<keys>')`, a
conjunct where its node filters what it reads (`AttachGuardMarker`; CONSISTENT + FALLIBLE + SPECIAL null handling - a
marker that ran refuses), taken off the bound plan by `WriteGuardPreOptimize`; a view's record carries them as
`guards :=` and `RunRecord` binds them first. Stage 3 (built): a DDL's record rides on its decision's note
(`RecordCall`) and is written at the statement's end - `AclProfileState::StatementEnd` in a client's transaction (a
failure invalidates it), `TransactionCommit` on a connection of its own after an autocommit (a failure is the
statement's error); a view / VIRTUAL ONLY is still its record alone. Stage 4a (built): a bound connection parses with
`acl_bound` (`AclBoundGrammar`; switched on by the binding): `TopLevelStatement <- AclBoundStatement? …`, its transform
(`FinalizeBoundStatement`: PIVOT steps first, `StatementSlice`) calls `DecideBoundStatement` - one statement decided
when duckdb reaches it, its note found by its slice; the gate `AclProfileState::StatementBegin` refuses what acl did not
decide there. Stage 4b (built): an ordinary connection's `acl` (`AclOrdinaryGrammar`, `ActivateAclGrammar`; both
grammars compiled when the load of the extension loading acl ends - `OnExtensionLoaded`, after a module's rules), the
override gone: `AclTopStatement <- AclPrefixedTop / AclAttachLineage / Statement`; a prefix covers ONE statement, the
last of its text (`DecidePrefixedStatement` - `HeadOf`, `ReadUnreadRest` / `ParseOneStatement` for what no rule read,
`RouteManagement` by the routing rules, `Decide` shared with the binding's `Bound`); `ACL CLAIMS (…) ROLE "r"` (claims before the role: what follows the head is the client's); a
decided CREATE in a one-part MultiStatement (its `info->sql` without the head), `current_query()` the client's text
(`AuditTrail::client_text`), a token's / handle's lines cut from a drawn error (`CutLocationOnLines`), `acl_session_sql`
refuses a text the tokenizer refuses (`RequireTokenizes`); `ATTACH … LINEAGE` a rule (a MultiStatement with
`acl_lineage_source`); the drain fence and the profile boundary in `DecideTopStatement`. Tests `acl_bind_role.test`,
`acl_prefix_grammar.test`, `acl_override_setting.test`, `test_acl_ingest_prefix.cpp`, the door e2e.
**Spec 201 - a native connection**: `x-acl-statement-mode: native` on a Flight connection's calls (`StatementModeOfCall`;
the JDBC driver's `acl.mode=native`) - judged per call by `DeclaredNative` (passthrough, else the call and so the connect
refused); every statement its client wrote no marker before becomes `ACL NATIVE` (`NativeByMode` in
`DecideBoundStatement` -> `MakeNativeStatement`), its USE too, a management statement stays one; the catalog RPCs list
in the call's mode (`CallMode`), the key RPCs the node's constraints (`BuildNative*KeyListing`); `ACL ROLE "r" …` there
is read as an ordinary connection reads it (`ParseAsOrdinary`) - the CLI's way, its event carrying the native session.
Tests `test_acl_statement_mode.cpp`, `admin.sh`.
**Spec 192 - native users**: a user the node checks itself - a secret of type `acl_user` (`acl_users.{hpp,cpp}`: the
login, an argon2id verifier - OpenSSL's, never the password -, a random key, the roles and claims a token would carry)
in the secrets service, or a standalone node's `local_file`. `CREATE USER <login> PASSWORD | VERIFIER '…' [ROLES (…)]
[CLAIMS (…)] [COMMENT …] [IN <service>]`, `ALTER USER … SET ROLES | CLAIMS | COMMENT | PASSWORD | VERIFIER`, `DROP USER`
(rules of the management grammar, `AclNameList` reusable) -> `acl_create_user` / `acl_alter_user` /
`acl_reset_user_password` / `acl_drop_user`, the policy bundle's alone; a user who administers is passthrough's
(`AuthorizeRoleTargets`); a principal's CREATE / DROP SECRET of one refused. A sign-in (`NativeSignIn`: the Flight Basic
handshake before spec 064's IdP path, the quack TLS door's `POST /acl/token` - the OAuth password grant, so spec 061's
provider signs in unchanged -, `acl_user_sign_in`) answers a ticket `acl1.<payload>.<mac>` (HMAC-SHA256 under the
user's key) that `VerifyPrincipal` / `SessionOpenBody` take as a token (issuer `local`); the key cached 60 s
(`acl_native_user`); a new password / DROP USER replace the key and end the user's sessions here
(`SessionKillPrincipal`); `acl_user_ticket_lifetime` (12 h); `SignInLimits` (5 failures / 5 min per login,
4 checks at once). `platform.users`, `acl_users()`.
**Spec 193 - which statements are acl's, on rules**: the batch's routing is the `acl_route` grammar
(`Statement <- AclRoute <- AclMarker* AclMode? AclRouteKind? AclTailToken*`, acl_mgmt_grammar.cpp; spec 150 3g-1's word
table `IsMgmtHead` as rules, a module's keyword `AclRouteModule`) read by `AclGrammarCache::RouteStatements` -> a
`StatementRoute` per statement (`Mgmt()`, `Secrets()`, `Prefix()`, `Use()`), its first tokens only and never failing; the
prefix's marker rules are shared (`AddPrefixMarkerRules`), so the Flight door's `ClientTextIsMgmt` reads a client's
markers on them (`PolicyStore::grammar`). A statement no rule reads is refused by the form the `acl_forms` rules read
(`FormOf`, `AclForm*` most specific first; `FormUsage` keys the usage text by the rule's name). USE's path is
`AclRouteUseSchema` / `AclRouteUseLong` (`AclUsePathMatcher`); the rewriter reads its value with duckdb's
`QualifiedName::ParseComponents`. duckdb's PEG reads `!X` as `X` - an exclusion is a terminal matcher
(`AclRouteTokenMatcher`), and a slice of tokens is parsed with a terminator after it. `ATTACH … LINEAGE` stays on
duckdb's tokens (its marker ends the statement: no rule without `!`).
**Spec 194 - the policy texts a writer takes, read by duckdb's parser** (`acl_list_items.{hpp,cpp}`): a declared result
as a CREATE TABLE's columns (`ReadDeclaredResult`: name, type as duckdb prints it, NOT NULL - an explicit NULL is the
default; nothing else), a scalar's RETURNS as one type (`ReadDeclaredType`), a parameter list as a macro's
(`ReadDeclaredParameters`; a stored one at use `StoredParameters`, which never throws), a PRIMARY KEY as plain names
(`ReadNameList`, written back quoted by `NameListText`), SET TYPES as an UPDATE's SET list (`ReadWordSettings`), a
reference's pairs and arguments (`ReadColumnPairs`, `ReadNamedArguments`), category members a rule (`AclFunctionSpec`
each, the call a LIST). Our own SQL: `GetTableNames`' answers read back by the parser (`PrintedTableParts`), a narrowed
read's items carry their names (`TablePolicy::projection` is `ProjectionItem`s, `ProjectionSql()`), a drain's stream id
is the AST's (`DrainedStreamId`: the one INSERT's direct source, shared with `SourceIsOwnDrain`). Test
`acl_policy_text_readers.test`.
**Spec 195 - what a writer and a client write, on duckdb's parser and tokens** (spec 193's "found now"): a role's
claims are a SET list (`ReadClaims`: a name an identifier, quoted when it is no word - the list rule writes each quoted;
a value a string, a number / true / false as written, or a name; `eu-west`, NULL, a call refused; `ParseClaims` gone);
VERSIONS picks its form by duckdb's first token; `SqlTokens` (acl_list_items) is duckdb's tokenizer for every token
reader - `WrittenNameEnd` (a backtick name and a comment between parts now written whole), `ClientWrote`, the MASK split
(`ReadMasks` - kept: no duckdb construct reads `<column> AS <expression>`); spec 158's dead column-list helpers
(`ParseColumnList` … `StoresBare`, `SplitListItems`, `acl_field_paths.hpp`) gone; `platform.functions.params` by
`acl_platform_params` (`StoredParameters`), a catalog grant's stored COLUMNS shown whole. Test
`acl_written_text_readers.test`.
**Spec 196 - our own generated SQL, carried as data** (spec 193's third group): a guard read is a `GuardRead`
(kind `READ` / `NAMES_ONLY` / `DISTINCT`, object, sql; the key hashes all three - no `-- acl:` header lines); a principal's
view keeps the grants' wrapping in two halves (`TablePolicy::invoker_before` / `invoker_after`, `GrantOverParts`) and the
reader's read goes between them (no search, no "could not be composed"); `LegacyPrincipalView` reads the root's CTE names
on duckdb's parse; a quack drain's note carries the hash of the text it was decided in (`NoteDrain` in the override, the
completion hook compares hashes); a session script's statements are located on duckdb's tokens (`;` is a `TERMINATOR`);
the schema and migration statements are parts (`AclSchemaPart` / `AclSchemaStatement`, written by gen_schema.py,
`RenderSchemaStatement`); the policy's stored lists are JSON only (`ReadStoredList`; the v17 step writes JSON) and a
secret's `ALGS` / `AUDIENCES` its own reader (`SecretFieldList`); a mask expression carries its offset (`ReadMasks`'
`written`); the listing's relation scope is built with its qualifier. Kept then: the guard keys at the end of a
statement's text - since spec 200 stage 2 a marker in the statement instead. Test `acl_generated_sql_readers.test`.
**Spec 084**: the doors' registries (quack's `Servers()`, Flight's `ServedDoors`) are never destroyed - a door's
connections hold its instance, and a static map tore the instance down among the static destructors (an attached quack
client's curl destructor on a dead mutex, abort; Flight: a serving thread still joinable, `std::terminate`); at exit an
`atexit` stops accepting (Flight: `Shutdown` with an immediate deadline, the thread joined; not on Windows, where a DLL's
exit handlers run after every other thread is gone), nothing more, so an unstopped door's instance gets no final
checkpoint - stop the doors before closing.
**Spec 085 - resource groups**: `CREATE RESOURCE GROUP g (window_start|window_max|batch_bytes|
max_result_rows|queue_priority|max_sessions …)` / `GRANT RESOURCE GROUP g TO ROLE r` (unrestricted
manage; schema v15 `resource_groups` + `role_resource_groups`), resolved ONCE at `SessionOpenBody` into
the session's `ResourceLimits` (most generous per limit, 0 = unlimited wins; `max_sessions` charged to
the group allowing most, checked beside `acl_max_sessions`). quack: `AclQuackStatementStarting` puts
them on the door connection (`AclQuackSessionLimits` state + the session-scoped batch setting), the
window and the stream slot read them; `StreamBudget` orders by priority then arrival, +1 level per 5 s
waited. Flight: `MaxResultRowsFor(handle)`. Load report `sessions.by_group`, `acl_sessions()` groups.
The embed is default-on (escape hatch `ACL_NO_QUACK_EMBED`).
Streamed ingest
(`SEND_DATA`): since quack f4328c5 (the duckdb 2.0 pin) the drain statement is composed by the
**client** — `INSERT INTO t SELECT * FROM scan_data_from_quack_client('<id>', NULL::STRUCT(…),
ordered := …)` — and arrives through the door's authorization like any statement, under the
session; spec 042's exemption is keyed by the exact stream id the statement carries (the registry
is the session's own connection), and the rewriter retargets the call to `acl_quack_scan_data`.
The unprefixed fence stays for a stock quack's server-generated drain: it carries no principal and
is refused. Staging on quack is a **granted schema** (spec 056): a client's
`CREATE TEMP` is its own local catalog and an attached catalog cannot hold one, so the Flight door's
server-side temp (spec 050) is unreachable from here by construction — CREATE/drain/promote/DROP
through specs 016/042/051 is the pattern instead.

**Specs 045–053 — the Flight SQL door**: `acl_flight_serve(uri[, cert, key])` / `acl_flight_stop(uri)`
serve the
protocol ADBC and JDBC drivers speak. A statement is a single-use **reservation** (spec 047): parsed,
rewritten and bound once at GetFlightInfo, redeemable at DoGet only by the principal fingerprint that
made it. The catalog RPCs answer the principal's catalog (spec 046), bulk ingest appends as the door's
own load, set on the session's bound connection (spec 049; spec 200: no text form). **Spec 050**: a session IS a duckdb
connection — identified by the door's own CSPRNG cookie (a cookie-less call gets a per-call session;
a client has a durable one from its second call on), held as a `Connection` per session and executed
on under a per-session lock. On it, **session temp tables**: `CREATE TEMP TABLE` under the explicit
`temp` capability of the MAIN catalog grant (never in the unstated default), bare names resolve
virtual-first then via a direct no-transaction read of the connection's temp catalog (the thread-local
exec-context seam the door sets around Prepare; without it — quack — the rewriter temp-qualifies and
the bind decides), DML/DROP are symmetric, `SHOW TABLES`/tables listings include the session's own
temps, and ingest `temporary = true` stages into a session temp the client then moves with plain SQL.
duckdb reclaims everything with the connection; `acl_sessions()` / `acl_session_kill(id)` are the ops
surface (each session also shows its door, the audit level in force and which of instance / policy /
override decided it - spec 069's addendum, and the answer to acl_otel's spec 004). **Spec 051**: ingest `mode=create`/`replace` builds/replaces a table in a granted physical
home, and `CREATE OR REPLACE` is priced at `create`+`drop` (REPLACE is a drop). **Spec 052**: EXPLAIN
is the explicit `explain` capability (a plan names physical objects); the rest of the leak-audit
surfaces are confirmed fail-closed. **Spec 053**: `acl_flight_serve(uri, cert, key)` serves over TLS
(`grpc+tls`, cert/key inline-PEM or read through duckdb's filesystem) and may bind any address; the
one-arg form stays cleartext-localhost. **Spec 054**: `acl_session_reason(handle)` tells a client why
a session is gone (live/expired/idle/unknown), read-only so it survives the NULL from
`acl_session_sql`. **Spec 055**: transactions live on the session's connection -
`BeginTransaction`/`EndTransaction` open and end one, `transaction_id` is validated against the
session's own, so a driver with autocommit off (DBeaver, ADBC manual-commit) works; ingest still owns
its own transaction. **Spec 064**: auth discovery + the IdP-gated password handshake - the
Handshake payload `discover-auth` answers issuers (name, URL), their OIDC endpoints and their clients
with a driver flow (spec 095: `clients[]` - name, client_id, flows) unauthenticated
(FlightSqlServerBase seals DoAction), and a BasicAuth handshake becomes the OAuth password grant run
as each client with `FLOWS (password)` (its `CLIENT_SECRET` read from the secrets service for the
call), the IdP's token verified offline and returned as the connection's bearer; no flow toggle of
ours - the IdP's refusal is the gate; TLS-only by refusal.

**Spec 067 — the PEG world**: duckdb's PEG parser is the parser at our pin; `parser_override` is
intact and load-bearing upstream. Foreign syntax under the prefix is a three-way contract, pinned by
`test/cpp/test_acl_foreign_parser.cpp`: bare — a co-loaded extension's token peeler works (loading
acl costs nobody anything); in the virtual context — its opaque `ExtensionStatement` is
default-denied (unenumerable ⇒ unconfinable); under `ACL NATIVE` — works, gated on the passthrough
scope, never the syntax. **Spec 132**: duckdb's grammar extensions (#24919, `GrammarExtension::Register`,
opted into per connection by the LOCAL `active_grammar_extensions`) are the fourth row - the inner parse
copies the caller's `ParserOptions`, so a grammar extension's ordinary AST is walked under the prefix
(confined, not refused) and one yielding an `ExtensionStatement` is denied; the grammar is the
connection owner's (`SET active_grammar_extensions` / `current_dialect` refused under every prefix). The
prefix/management grammar as PEG rules is spec 150's.
**Spec 150 — our grammar on the PEG parser** (in stages; 1 and 2 built): no statement text parsed by hand. The prefix's
HEAD is a rule (`acl_grammar.{hpp,cpp}`): `AclPrefixedStatement <- 'ACL' AclPrincipal AclMarker* AclMode? AclTail?`
(`ROLE|TOKEN|SESSION|INGEST` + `AclQuotedValue`, or `ADMIN`; `TRACE|PARENT` and `LINEAGE PARENT|ROOT|JOB` markers;
`ACL [NATIVE]`), prepended to `Statement`, its transform an `ExtensionStatement` whose plan function refuses
(`IsPrefixStatement`). The override's variant (`acl_prefix_head`, never registered) passes the rest through as tokens
(`AclTail <- AclTailToken+`, duckdb's `PassthroughTokenMatcher` as a terminal override) and `ReadPrefix` parses ONE
top-level statement on duckdb's tokens, then: each value one plain literal (`WrittenPlainly`: the token is the value in
its quotes - no string joined across a line break, no `E'…'`, no bare name; never empty), `rest_start` past the head's
last token and its whitespace (where the scanner left it). `ReadAclPrefix` (acl_parser_override.cpp) keeps the
scanner's rules (markers once, LINEAGE parent a run ref, INGEST no mode marker, ADMIN native unless marked) and the
rest is parsed as its own text per mode, as before (positions, peelers, NATIVE). The registered variant (`acl`, tail
`Statement`) is for CLI completion only. `AclGrammarCache` (on `AclParserInfo`, per instance) compiles the connection's
grammar extensions with ours behind them; a CONNECT-ed / dialect connection refuses a prefix. A text not starting with
the word ACL is never tokenized. Stage 3 moved the management statements one family per PR (3a-3g, all built):
the batch is read by acl_mgmt_grammar.cpp's grammar (`Statement <- AclMgmtStatement`, compiled once, never registered)
- each family's rule yields the acl_* call (`MgmtParsed` -> `MakeAdminCall`, `MakeAdminTableCall` for CHECK's
`table_call`); a statement no rule reads is refused in its form's own words (`RefuseUnreadStatement`, by its head on
duckdb's tokens - since 3g-3c nothing is compiled from text). 3a: KILL SESSION, SET
SESSION … AUDIT LEVEL, PROFILE SESSION, DRAIN / RESUME NODE, MIGRATE POLICY CATALOG. 3b: CREATE / ALTER / DROP ROLE,
GRANT / REVOKE ADMIN, [DROP] MAP, SET / RESET SESSION VIEW AS - the compiler's values on duckdb's tokens
(`AclTokenMatcher`: a word - the run of tokens the tokenizer split at a leading digit -, a quoted name, a dotted name
judged whole, a list item; `AclName`, `AclNameValue`, a claims list as written with each comment a space -
its own rule since 4d). 3c: the virtual catalog's objects - CREATE / ALTER / COMMENT ON / ANALYZE / DROP VIRTUAL …, DROP RELATION |
[VIRTUAL] REFERENCE, CHECK, REPAIR, the ADD forms - `AclPathToken` (a path judged whole into its canonical key),
`AclPathName`, `AclList` (a list as written, each comment a space), `AclBody` (one plain quoted token its value, else
its tokens' text as written). 3d: GRANT / REVOKE CATALOG | SCHEMA | TABLE | VIEW | OBJECT, ALTER GRANT (`WITH (…)` a
list of names quoted as JSON; `ParseCaps(json, strict)` where caps are written; a platform view's grant a point
grant, `PlatformGrantCall` since 3f). 3e: CREATE / ALTER / DROP ISSUER | CLIENT - the spec JSON built in the
transform, a list inside it a marker its reading replaces (`TextArg::splice`, until 4c). 3f: function categories and grants,
platform's point grants, sources, resource groups (their limits a rule since 4b) - after it the compiler reads only hugr-node's
registered forms. 3g-1: the batch's classification on duckdb's tokens (`ReadStatementHeads` -> `IsMgmtHead`;
`SplitBatchText` gone; the Flight door's `ClientTextIsMgmt` reads the same heads). 3g-2a: GRANT / REVOKE SECRET as
rules (`MgmtParsed::secrets`). 3g-2b: `USE [SCHEMA]` on duckdb's tokens. 3g-2c: `ATTACH … LINEAGE` on duckdb's
tokens (the identity judged at parse, the sugar off under a dialect). 3g-3a: a module's statements as rules
(`RegisterMgmtRules` / `MgmtCall`, `acl_mgmt_rules.hpp` - public, hugr-node includes it; forms with their usage, rules
named `Acl<Keyword>…`, a registration that would touch acl's statements refused at load). 3g-3b: hugr-node's CLUSTER
forms as rules (its spec 020). 3g-3c: the old seam (`RegisterMgmtGrammar`), the compiler and `AclMgmtLegacy` go;
`AdminScanner` read only a statement's lists until 4c. Then spec 151, stage 4 the policy texts (read by rules
where written - stored rows stay text; 4a built: a name is read exactly as duckdb reads an identifier
(`DuckdbIdentifier`: quoted, or bare without a leading digit and no keyword duckdb's identifier mask refuses; a
function's one part by its function mask; nothing of ours on top; a refusal names the keyword - `NameHint`), a value
stays the scanner's word, `ToGrammar` quotes as `KeywordHelper::RequiresQuotes`, every revoke of nothing refused
(`ThrowNothingToRevoke`), `PlainColumnName` = duckdb's parser; 4b built: a group's limits are a rule (`AclLimits`,
`LimitsJson`); 4c built: a client's lists are rules (`AclItems`, `AclRequireList`, `AclAttributeList`, `AclClaimMapList`;
`AdminScanner` gone); 4d built: a role's claims are a rule (`AclClaimItems`; one reader of their text - `ReadClaims` since spec 195); 4e built: a grant's column list is a rule (`AclGrantColumnItems`:
a path of duckdb identifiers, a mask duckdb's `Expression`) and a stored list is split on duckdb's tokens (`acl_list_items.cpp`; since
spec 158 read by duckdb's parser, spec 195 removed the split); 4f built: an object's own column list is a rule (`AclDeclaredItems`: `name [= Expression]` or `Expression AS name`, NULL marks) read by ONE reader on duckdb's tokens (`SplitDeclaredColumns` - the function forms, REMAP and the body gate too; `UnquoteColumnsList` gone); spec 150 lists the hand-written readers left, each replace / keep). Tests `acl_prefix_grammar.test`,
`acl_prefix_completion.test`, `acl_mgmt_grammar.test`, `test_acl_client_mgmt.cpp`, `test_acl_mgmt_rules.cpp`.

**Spec 082 — secrets through the ACL** (tresor spec 009's acl side): the node's secrets live in an
attached catalog of type `tresor`, never its own secret manager. Under the explicit `secrets`
capability of the MAIN grant (never implied, not by `manage` either): `ACL GRANT|REVOKE SECRET n TO|FROM
ROLE|GROUP p [FROM|IN c]` (rules since spec 150 3g-2a) compiles in `Prefixed` (ahead of the admin-scope check) to
`c.main.grant_secret('n','role:p',['use'])` / `revoke_secret`; `CREATE [PERSISTENT] SECRET` / `DROP
SECRET` are retargeted to the service (`TEMPORARY` refused, parameters constants only - duckdb evaluates
calls there on the node). `PolicyStore::SecretService(named)` picks the catalog (named, else the one
attached; none/several refused with what to write) from the instance the store keeps since load. A
direct `corp.whoami()` is the function gate's (a category the operator grants); `whoami` is never only
as the system catalog's (quack's), and the resolver reads `x.f` as `x.main.f` when x is no schema.

**Spec 093 — the cluster profile** (since spec 127 the code is hugr-node's - `hugr-lab/hugr-node`, BUSL, which builds
this acl into the platform node's `hugr_node`; what follows describes it there, and the tables stay in acl's schema): the shared part of every node's bootstrap, in the policy catalog as
desired state (`cluster_items` + `cluster_deps`, schema v16, its own `config_version`; no history -
who changed what is the audit's, the previous state the orchestrator's). `ACL CLUSTER INSTALL|UPDATE|
REMOVE EXTENSION / ATTACH / DETACH / SET / RESET … [IN GROUP g]` (the `cluster` bundle, spec 118; a cluster
node only - a standalone one refuses the writes) compiles to
`acl_cluster_*` (`acl_cluster.cpp`, seam `RegisterAclCluster`): check, write + bump in one transaction
(`WriteWithReads(…, "config_version", before_commit)`), apply a hot change on this node before the
commit (a failure rolls the write back). Never a credential (keys linted in the path and options, a
SECRET required for postgres/mysql/mssql), never the hardening settings, extensions only from a
trusted repository (`LOAD … FROM <repo>` - duckdb installs them under `repositories/<repo>/`; an item is
a version and a repository, its integrity the repository's signature - spec 103 removed `SHA256`),
sources ordered by `DEPENDS ON`, DETACH refused while a
dependent (CASCADE) or the policy (FORCE) reads through it. Audit: object `<kind>:<name>`, capability
`cluster`, never the spec. `acl_cluster_items([group])`, `acl_cluster_version()`.

**Spec 094 — the schema window**: a catalog carries `schema_version` and `min_reader_version` (the
oldest build that may read it, declared per step as `-- min_reader: <n>` in schema/migrations and
checked by `make schema`). A build judges the pair at open, at init and at every freshness check
(`JudgeSchema`): its own version serves + writes; newer inside the window serves and NEVER writes
(`compat_read_only`, and `Write`/`WriteWithReads` re-check `schema_version` inside the transaction);
newer outside it, or older, is refused (fail closed; older says `acl_migrate_catalog`). The steps are
embedded (`ACL_SCHEMA_STEPS`) and `acl_migrate_catalog(db[, schema])` applies them in one transaction -
never automatically. `acl_catalog_schema()` reports build/catalog/window/mode.

**Spec 096 — a node's resource group** (the node's group and its settings are hugr-node's since spec 127; placement
and the limits stay acl's, judged against the group `NodeTraits` names): a 085 resource group is also a set of NODES. A node belongs to
the group its deployment names (`SET GLOBAL acl_node_group`, GLOBAL-only, never the policy's); it
serves only principals that hold the group (bound, or - bound to none - members of the DEFAULT group,
`CREATE RESOURCE GROUP g … DEFAULT` / `ALTER RESOURCE GROUP g SET|DROP DEFAULT`, at most one, schema
v18 `is_default`) with THAT group's limits only, and refuses others in `SessionOpenBody` (every door)
with `wrong_resource_group` naming the groups that serve them (Flight `UNAVAILABLE`, quack connect
error; `SessionOpen(…, &placement, &placement_groups)`); a group the policy lacks fails closed. For a front (the
2026-10-19 addendum, hugr-platform spec 002): the refusal also carries `x-acl-resource-groups` (percent-encoded names,
commas - `ResourceGroupsHeader`; a Flight trailer, quack's CONNECT header through the error's extra info
`acl_resource_groups`), and the load report says `group_default`. Decision is header-only
`acl_placement.hpp` (`Place`). No group = serves everyone (a single node needs nothing). The gateway
prefix path is not placed; admins are placed like anyone. Cluster items `IN GROUP g` apply live only
on g's nodes (`NotThisNodesScope`; a group item overrides the cluster's of that kind+name, so the
cluster's is not applied there either); a group source named like a cluster's is a re-point (drain),
and DETACH/CASCADE follow the scope (an edge is its dependent's scope's; a group item depends on the
cluster's source only while the group has none of that name). `acl_cluster_effective()` (kind order),
`acl_cluster_applied(version)`; the load report adds `group`, `group_known`, `config.{target,applied}`
(catalog reads cached 2 s, keyed on `CatalogBackend::local_writes`).

**Spec 097 — the `observe` scope**: a global admin scope (`GRANT ADMIN observe`; since spec 117 the
scopes are a SET of bundles - `AdminRights::MayAdminister()`, never an order) that reads
the load report and `/metrics` and administers nothing; `AdminRights::observe` = an observe row, or
passthrough, or an unrestricted manage (a catalog-scoped manage is not the node's). `GET /metrics`,
`GET /.well-known/acl-node` and the Flight Handshake `node-load` answer `ObserveAuthorize`
(`acl_node_load.{hpp,cpp}`): `Authorization: Bearer <jwt>` verified like a session's, then the cached
rights - 404 off / 401 + `WWW-Authenticate` / 403 / 503 (source), Flight `NotImplemented` /
`Unauthenticated` / `Unauthorized` / `Unavailable` (a `policy_error` is the node's: 503, never 401); a
`door` event `observe_<surface>` per read (principal-less refusals recorded in their own denial
bucket `door:<door>:observe`; an unnoted failure that is not `acl_rewrite: token rejected` is a 503; reads counted: `acl.door.observe`). `acl_observe_unauthenticated` (GLOBAL, default
off, never a cluster profile item) is the operator's opt-out; the report says `"observe": "token" |
"open"`. An observe role is privileged (spec 095: reached only through a client's own mapping). An
unknown scope in `admins` grants nothing (`TryParseAdminScope`) but keeps the role privileged
(`AdminRights::unknown_scope`); an `observe` row scoped to a catalog grants nothing. Nodes running `acl_otel` push the same metrics over OTLP.

**Spec 098 — a principal's functions**: `duckdb_functions()` (bare or qualified; also the bare name in
FROM - duckdb has no such view) is a metadata surface (`MetadataSurfaceOf`): under a principal it answers `PolicyStore::PrincipalFunctionsSql`
(`acl_principal_functions.cpp`) - (a) `system.main.duckdb_functions()` filtered by a constant list of
the keys `FunctionCategoryModel::AdmittedKeys(roles)` admits (the gate's own `Judge`, never set
dropped, a non-system key only when its bare name resolves to it; such a row loses
database/schema/definition/oid/comment), (b) the virtual functions a call reaches
(`CatalogBackend::VisibleFunctions`: flat names of the unique MAIN catalog, then each confirmed with
`Resolve*Function` + `select`; params split at depth 0, synthesized oids, no definition). Parsed
outside the template cache (`InstantiateSelect(…, false)`); metadata surfaces honour column alias lists. A `meta` grant no longer hands out the engine's listing. Follow-up: `acl_function_columns`.

**Spec 099 — types under the ACL**: under a principal only the system catalog's types can be named
(`GateTypeExpression` in the rewriter: casts, `TYPE` expressions, a created table's column types,
DEFAULT/generated/CHECK; another catalog's or schema's type is `type_denied` before bind, a leaf
builtin is emitted `system.main.<t>`, the constructors stay bare); `duckdb_types()` is the system
catalog's rows only. What a column is EXPOSED as: `acl_alias_types` (base|keep, default base - an
extension alias like `MSSQL_VARCHAR(n)` as its base type, else a quack client without that extension
fails its whole ATTACH) and `acl_enum_types` (keep|varchar, default keep), GLOBAL, cluster-profile
items, overridden per object by `ALTER VIRTUAL TABLE|VIEW c.t SET TYPES (aliases = …, enums = …)`
(`relations.alias_types/enum_types`, NULL = the node's; schema v19). The source's types are FACTS
probed where the object is written / ANALYZEd (`relation_types`: per column the three exposed
spellings, `TypeFactStatements` / `ExposedType` in `acl_types.{hpp,cpp}`); `LookupRelation` turns
them into `TablePolicy::casts`, and the read is `ReadFrom()` = `FROM (SELECT * REPLACE (CAST(c AS t)
AS c) FROM phys WHERE rls) AS <leaf>` - the cast sits ABOVE the row filter (an ENUM orders by position,
a VARCHAR lexically: predicates read physical values, projection and masks the exposed ones; a
view's casts go above its grant's filter in ApplyGrantPolicy); filters push through the cast
(measured on SQL Server), writes keep `phys`; the ResolveTable cache key carries the node settings.
A type written as text is gated too: `from_json[_strict]` / `json_transform[_strict]` need a constant
structure whose every type passes the gate (`GateTypeTextArguments`), and a bare name the system
catalog lacks is refused by us (`PolicyStore::SystemTypeExists`), never by the binder's "Did you mean". Every listing passes `data_type` through `acl_exposed_type(text, strip, enums)` (in the
never set - it binds a type by name) with the same effective flags. Not cast: live schema aliases,
table functions, the memory store. `acl_check_catalog` adds `types_stale`, `enum_domain_exposed`, `types_incompatible` (an entry or a mask
that does not bind over the exposed type) and `types_mismatch` (an entry that makes a type of its own).
e2e: `test/e2e/door/types.sh` (a quack client without mssql reads an mssql table), Flight run.sh.

**Spec 102 — fields of structured types per role** (superseded by spec 158, its code removed in 158's stage 3:
field trees, field writes, `acl_listed_type`, `grant_columns` - schema v27, min_reader 27; `acl_field_paths.hpp` went in
spec 195).

**Spec 107 — lineage for OpenLineage**: the node emits a `lineage` event kind (ext-common spec 014,
`acl_audit` v3: `AuditLineage`, delivered only to sinks with `WantsLineage()` and to its own ring
`acl_lineage_events()`, never the audit file). Static: virtual DDL and table functions
(`NoteDefinitionLineage` / `NoteFunctionLineage` after the write queue a task on the `LineageWorker` -
the definition read back, bound, walked; a write never waits on it nor fails by it), grants (per-role tags `acl.role.<r>` = caps /
`visible` / `masked` per field path / `.rls`), ATTACH/DETACH (`NAMESPACE`). Runtime: writes (and a read
under a declared parent) - the override copies the statement before the rewrite onto the profile
note, QueryEnd hands each execution to `LineageWorker`, which mirrors what the principal reads into a
scratch DuckDB (empty tables of the exposed shapes under canonical names) and binds the statement
there under the names as written - names stay virtual (the scratch loads no extension but the built-in
function sets). Physical statements (`ACL NATIVE`, operator SQL) from a pre-optimize hook; a PREPARE is
no run (a prepared physical write is rebound per execution).
The walker (`acl_lineage_walker.{hpp,cpp}`) maps bindings to source fields with OpenLineage's
transformations and spec 102 paths. Context: `LINEAGE PARENT/ROOT/JOB` prefix marker,
`acl_lineage_parent/_root_parent/_job` (068 allowlist, session record), Flight and quack
`x-openlineage-*` headers - a parent / root must be `<ns>/<job>/<UUID>` (spec 109, `LineageRunRefCheck`):
refused at the marker / SET, Flight `InvalidArgument`, quack blanked + one `door` event
`lineage_parent_invalid`. Settings `acl_lineage_*` (GLOBAL); `acl_lineage_flush()`,
`acl_lineage_resend([vcat])`. Transport is acl-otel's.

**Spec 112 — lineage after the client spikes**: names are OpenLineage's for a SQL endpoint - virtual
`<acl_lineage_namespace>` :: `<vcat>.<schema|main>.<object>` (and `<vcat>.main.<object>` resolves, a
fallback in `PolicyStore::ResolveTable`); the namespace is the cluster's (`ACL CLUSTER SET` on a cluster node, `SET GLOBAL` in a standalone node's
bootstrap), with no
default: none = no lineage (`acl_lineage_status()`). A source's identity (`<scheme>://<host:port>[/db]`,
never userinfo) names its physical datasets: the ext-common `acl_lineage_sources` registry first (hugr
node), then `acl_lineage_source(alias, identity)` / `ATTACH … LINEAGE '<x>'` (parser-override sugar,
`acl_attach_lineage.hpp`, read on duckdb's tokens since spec 150 3g-2c; the ATTACH keeps the marker in its text so
its NAMESPACE event is named) /
`ACL CLUSTER ATTACH … LINEAGE`, kept per attachment (`weak_ptr<AttachedDatabase>`: a DETACH ends it).
Runs: one per Flight DoPut batch (`LineageBatchBegin/End`, by text hash), held in a client's explicit
transaction (`AclProfileState` TransactionCommit/Rollback → `RUN_ABORT`, `LineageOutcome`), a door's
`Connection::Prepare` is no run (`LineagePrepareScope`), a write is never Submitted for its schema,
Flight ingest carries `LINEAGE` markers (the note survives its BEGIN), a declared read of only metadata
or of no rows is no run, fields carry types (`LineageFieldOf`). acl-otel spec 020 renders `ABORT`.

**Spec 129 — a catalog's definition lineage on demand** (the node side of acl-clients spec 005, OpenMetadata takes no
`DatasetEvent`): `acl_lineage_definitions([catalog])` (acl_lineage.cpp) - one row per definition edge of every virtual
table and view (`PolicyStore::RelationDefinitionWalk`, the walk the `DATASET` event makes, shared with
`EmitDefinitionLineageNow`), spec 112's names, computed at the call. The operator's as written; under a principal
the rewriter substitutes it (`BuildLineageDefinitionsSubquery`, before the gate, like acl_references): the
operator's form over the catalogs where the principal holds the explicit `lineage` capability
(`PrincipalCatalogsWithCap`; never in the default, on any catalog grant), filtered by its own tables / columns
listings. Needs a lineage namespace, not `acl_lineage_level`.

**Spec 113 — dbt's own statements**: DDL names are `[<vcat>.]<schema path>.<object>` -
`CatalogBackend::DdlTarget` reads the first part as a catalog the principal holds a grant on, else the
whole name as a path in the MAIN catalog; the home is the object's own parent schema (nested), a name
both readings fit is refused as ambiguous, and `DdlTarget::vname` is the object's name inside its
catalog. A DDL name part with a dot is refused. `CREATE SCHEMA IF NOT EXISTS` on a held schema (with a
capability) is a no-op (`HeldSchema`); a batch of no-ops answers one empty SELECT. `ALTER TABLE|VIEW …
RENAME TO` in the same home at `create` + `drop` (`RewriteAlterStatement` → `acl_rename_relation`):
not onto a record, not an object carrying the operator's declarations (`CatalogRelationDeclared`), not
a record declared over another object; the record moves back at the client's ROLLBACK
(`RecordUndo`, spec 154). DROP's CASCADE is taken off. Every other ALTER stays refused.

**Spec 116 — quoted names**: a virtual catalog, schema, object, function - and its physical name - may
be named the way SQL allows (case, spaces, `.`/`"` in a part). **Every vcat / vname / path / phys string
in C++ is a canonical key** (`NamePath`, header-only `acl_name_path.hpp`): parts joined by `.`, a part
quoted only when it holds `.` or `"` (the inverse of `QualifiedName::ParseComponents`; an empty part is
refused). Concatenating keys with `.` is a key; a RAW part joins with `NamePath::ChildKey`; never split a
key on `.` (use `SplitHeadKey` / `SplitLeaf` / `KeyToQualified`, and in SQL `KeyEqSql`, `KeyPrefixSql`,
`KeyLeafSql`, `KeyParentSql`, `KeyPartsSql`, ...). A physical key becomes SQL by `KeyToSql`; an
operator-facing name by `ToGrammar` (`ToSql` quotes keywords). Names compare case-insensitively at read
with ONE fold - ASCII, as duckdb (`KeyFoldSql` = translate A-Z, never SQL `lower()`; `Ä` / `ä` are two
names); a lookup whose winning reading names two objects is refused as ambiguous, never merged; an
alias tail is cut by parts; the audit notes a resolved object by its canonical name;
every write first takes the stored spelling (`PolicyStore::SpellCatalog` / `SpellName` / `SpellReference`
at each admin-function name argument, read by `KeyArg` / `CatalogArg`), and a NEW name differing only by
case from any stored name of its catalog is refused - so joins between policy tables stay exact. Grammar:
`Ident` / `Path` (a `"…"` is ONE identifier), `PathName` (`'…'` = the legacy whole path), `NameValue`
for issuers/clients/groups/secrets. Roles/groups compare exactly, issuers/clients in any case (spec 152). Listings compute in key
space and show names unquoted at the end (`named(...)`; a one-part schema holding a dot shows as its key
`"a.b"`, `NamePath::Display` / `FromDisplay`). Schema v20, `min_reader` 20; the step refuses case
collisions and unreadable keys. Tests: `test_acl_name_path.cpp`, `acl_quoted_names.test` (memory mode:
resolution only - the memory store lists nothing), `acl_quoted_names_driver.test`.

**Spec 114 — the session's catalog**: `USE <vcat>[.<schema>]` / `USE SCHEMA <s>` (the override compiles
it to `SET acl_use_schema`) on a session of the client's own (`ACL SESSION`) set its default catalog /
schema (read on duckdb's tokens since spec 150 3g-2b) - kept on the session record by the follow-up
`acl_session_use(<ops id>, …)`, applied by
`AclRewriter::Key` qualifying short names (the resolver and its caches untouched; a held catalog in
front wins, ambiguous with a schema of the session's catalog = refused); `current_database()` /
`current_schema()` and a bare `SHOW TABLES` answer them. A USE applies to the rest of its batch; each
statement's lineage job carries the USE it was read under (`AuditTrail::Statement::use_*`, qualified by
the worker and `USE`d in its scratch); an ingest reads it too. On Flight a client command
(SET/USE/CREATE/DROP/ALTER) runs at GetFlightInfo (`ClientStatementIsCommand`) whatever the rewrite
made of it.

**Spec 115 — metadata for tools**: GetSqlInfo carries quoting/terms/catalog-at-start/keywords/
`SQL_TRANSACTIONS_SUPPORTED`; every Arrow field the door describes carries `ARROW:FLIGHT:SQL:TYPE_NAME`
(`WithTypeNames`); GetXdbcTypeInfo answers the system types. A virtual function of ANY held catalog is
callable qualified (`c.f`, `c.a.b.f`, `c.main.f`; `AclRewriter::ResolveVirtualFunction` - the rewriter
used to drop the qualifier), a short name under `USE` is read in the session's catalog first; bare =
MAIN only. `duckdb_functions()` lists every held catalog's (schema path, `TABLE(…)` result type),
`acl_function_columns([c[, s[, f]]])` their params/columns/return; `duckdb_schemas` gives
`parent_schema` and functions-only schemas. Phase 0 of design/079 (DBeaver console).

**Spec 117 — the `platform` catalog**: a synthesized system catalog (`acl_platform.{hpp,cpp}`, the
reserved name - `IsPlatformCatalog`, refused in `CatalogKey` / `CatalogCreate` / the authorizer / a
driver's role_catalogs, `USE platform`; the v21 step refuses one) answering an admin without `ACL
NATIVE`: VIEWS `platform.[main.]<v>` (the registry `PlatformViews()`: typed columns - caps STRUCT via
`acl_platform_caps`, lists via `acl_platform_list`, a client's REQUIRE / ATTRIBUTES as LIST(STRUCT), a
cluster spec MAP; SQL over the policy tables, rows narrowed for a catalog admin by `KeyFoldSql` IN its
catalogs; the node views read typed `acl_platform_*` table functions) substituted in the rewriter's
BASE_TABLE before `Key()`; FUNCTIONS `platform.<op>` (`PlatformFunctions()`: the acl_* target, params with
`authz` / fallback, arities, the right) compiled by `CompilePlatformCall` ONLY at the top level (`SELECT f(…)`
one item, no FROM/WHERE/CTE/modifiers, or `CALL f(…)`; named args; a `?` where authz is refused; the
statement's parameter map carried over) in the override, refused anywhere else by the rewriter; read
functions `check_catalog([c])` / `console_info()` in FROM. **ONE authorizer**: `AuthorizeMgmt` /
`AuthorizeAdminCall` (moved from acl_admin_sql.cpp) judge every compiled call - grammar or call - by its
`PlatformRight` (CATALOG / POLICY / HANDS_OUT / ESCALATES / INFRASTRUCTURE / OPERATE / OPEN); OPERATE is
spec 118's `operate` bundle, INFRASTRUCTURE and the cluster views (`PlatformViewClass::CLUSTER`) its `cluster` bundle,
and no definition may name the policy store's own tables (`RequireNotPolicyStore`), nor may a non-passthrough
map a claim to a privileged role, repoint an issuer / client behind such a mapping or give a mapped role a
catalog's manage (`AuthorizeRoleTargets`); every stored body (view, template, alias, RLS, mask, a grant's
policy) is judged by its AUTHOR's function gate at write (`AuthorizeBodies`, `WalkBodyCalls`; the check's
`body_function_denied` for older ones). Steps' key columns are ACL_KEY_TEXT (gen_schema, the runner). Rights: `AdminRights`
is a SET (`passthrough`, `unrestricted_manage` = policy, `observe`, `operate`, `cluster`, `catalogs`, `platform` point grants
`<kind>:<object>` -> allowed; `MayAdminister()`, `Policy()`, `Privileged()` - spec 095's privileged roles
include any point grant); `platform_grants(role, object, kind, allowed)` written only by passthrough
(`GRANT|DENY|REVOKE VIEW|FUNCTION platform.x`, `acl_grant_platform` / `acl_revoke_platform`), never to
'' nor on ESCALATES/INFRASTRUCTURE/OPEN; a deny wins over a bundle, not passthrough. `admins` keyed
`(role, scope, vcat)` (v21, min_reader 21), spec 009's rows read as bundles, nothing rewritten. Under a
principal prefix the grammar needs no marker (`StartsWithMgmt`, each statement's head on duckdb's tokens - spec
150 3g-1); a batch mixing management and queries is refused (`BatchHasMgmtStatement`); `NoteManagement` gives each
compiled call its text hash. Listings: `PlatformListingCtes` (pobjects/pcolumns) joined into
`MetadataListingSql`, `PlatformFunctionRows` into duckdb_functions / acl_function_columns - absent on the
quack door (`SessionDoorOf`). Flight: a management statement / call is a command (runs at GetFlightInfo),
a retained result is read from the handle. The view comment and the stored catalog / schema comments
reach the listings. Tests: `platform_{views,calls,rights,markerless,reserved,memory}.test`,
`test_acl_session.cpp` / `test_acl_params_passthrough.cpp`, `test/e2e/flight/admin.sh`, the door e2e.

**Spec 152 — the role-target authorizer reads as the store does**: `AuthorizeRoleTargets` compares issuer / client
names case-insensitively (`ALTER ISSUER KC` is kc - it compared exactly, so a `policy` admin repointed an issuer behind
a passthrough mapping and became passthrough), and judges a batch with its own `acl_map_role` targets and catalog
`manage` grants, in either order (`MAP … TO ROLE r; GRANT … manage TO r` passed together). A role argument is never
`''` (`RoleArg`, every writer and revoke; only a function grant's `''` = every role), and an issuer / client spec JSON
names a property once and the attributes in one spelling. Judged when decided (a prepared statement executes as
decided - a known limit). Test `platform_review.test`.

**Spec 151 — a DDL's record answers nothing** (since spec 200 stage 3 a DDL's record is no statement: it rides on the
decision's note and is written at the statement's end - `StatementEnd` in a client's transaction, `TransactionCommit`
after an autocommit, `RunRecordCall`; the DDL answers as duckdb does; a view / VIRTUAL ONLY stays its record alone, the
statement below): the record the rewriter appends after a principal's DDL / USE
(`acl_register_created|existing|view`, `acl_rename_relation`, `acl_drop_relation`, `acl_session_use`) is `PRAGMA
<record>(…)`, a statement of its own after the DDL (`AclRecord`; `RunRecord` in acl_admin_functions.cpp binds the
SYSTEM catalog's scalar of that name; a false answer - a USE for a session gone - is an error). It answers `Success`, no
row: the `SELECT acl_…(…)` answered its call as the column's name (the physical name, a view's rewritten body with the
author's RLS). quack's collector skips it (`AclQuackRecordStatement`, a sync.py hunk), so `CREATE …; SELECT …` answers
the SELECT. Found by its reviews, fixed: `EXPLAIN` of a statement with a record is refused (it ran the record:
`EXPLAIN CREATE VIEW` made the view); `CREATE TABLE IF NOT EXISTS` with no record turns ERROR_ON_CONFLICT (it adopted a
physical table the expansion did not show); what a record probes inside a client's transaction is probed again at
commit (`RefreshAtCommit` -> `CatalogRefreshSchema`; a rename queues its new name); `ACL INGEST` creates only where no
record is kept. A one-query DDL + record (MultiStatement) was tried and dropped - the spec says why. With `drop` on an
expansion the drop is physical, an unrecorded table included (the owner, 2026-11-05). A record follows the client's
ROLLBACK since spec 154; the binder's "Did you mean" is cut from a principal's errors since spec 155. Tests
`acl_ddl_records.test`, `test_acl_ddl_records.cpp`.

**Spec 153 — a client's DDL over Flight runs as text**: `acl::ClientTextIsDdl` (acl_admin_sql, beside
`ClientTextIsMgmt`: past the client's markers, ONE CREATE - not a SECRET, which answers a row -, DROP or ALTER, no
placeholder) -> `RunDdlText`: `Connection::Query` on the session's connection under its lock and guards (the parse
decides it once, as on a gateway). A reservation `ddl_text` (no `stmt`): ad hoc GetFlightInfo runs it
(`DdlTicketInfo`), DoPut update runs it (duckdb's own count), a prepared one keeps its text and is decided at
each execution on the CALLING session (`RunPreparedDdl`: `ConnFor(caller)`, the old answer reset first), a bound
parameter refused; `FindReservation` skips a single-use ticket. So a table's CREATE / DROP / RENAME in an expansion
(DDL + record = two statements, which Prepare refused) works over Flight. Tests `test_acl_client_mgmt.cpp`, e2e
run.sh + adbc_client.py (expansion `c.made`).

**Spec 154 — a record follows the client's ROLLBACK**: a record is written on the store's own connection (spec 113),
so a record write inside a client's transaction (`acl_register_created|existing|view`, `acl_drop_relation`,
`acl_rename_relation`, only while `RunRecord` runs it - an operator's own call commits at once) keeps a `RecordWrite`:
the names it changed (a rename: both) with their rows before and after (`RelationRowSources` - the tables a drop clears,
the drop's deletes built from the same list - as sorted value SQL, the mark, the record's form/phys/body), read in its
own transaction (`WriteWithReads`' `after_writes`), and the policy version it committed. `RecordUndo` (replacing
`RecordRenameUndo`; cleared at every TransactionBegin/Commit) replays at ROLLBACK newest first through
`CatalogUndoRecordWrite`, in one write: a record CREATED goes as a drop takes it (what was written on it meanwhile too)
while it is still that record (`SameRecord`: form/phys/body + the facts probed from its source; declarations go with
it), a rename of such a record (`takes_created`) is taken where it is and goes back only to a free old name, and a
take puts back only what the write changed (the mark); a record DROPPED comes back only when every store version
since the drop is this transaction's own (a cascade - a role / schema / catalog dropped, a catalog grant revoked - never
touches the name's rows; the version chain sees it; any other write makes the drop stand, named only by the event); a
replace or a rename is put back while every name's rows are the after-image.
Conflicts retried; a step not undone is a `policy` event `record_not_undone` + `acl.policy.records_not_undone{reason}`
(changed_since / written_since / other_store / name_taken / refused). Lineage is reconciled at the end
(`NoteDefinitionLineageIfChanged`: what a drop / rename announced vs what the catalog holds). Test
`acl_record_rollback.test`.

**Spec 155 — a principal's error suggests nothing**: `AclProfileState::QueryEnd` rewrites the RESULT's own error
(`previous_error` = `result->GetErrorObject()`; a Prepare runs as a PREPARE and throws its result's error) of a
principal's statement - one the override recorded where it decided it (`StatementAudit::Decided` →
`PolicyStore::principal_texts`, a `PrincipalTextRegistry` LRU of 65536 text hashes, each with the physical leaves the
rewrite substituted - `NotePhysical(phys, vname)` → `renamed` - and its objects' parts), unless its own note says
NATIVE / the operator; never the note alone (lost by the next parse, a refused batch, another connection's parse; an
implicit PIVOT's parts carry the statement's text). `ScrubPrincipalError`: `Did you mean` / `Candidate bindings|tables`
lines cut; a substituted leaf reads as its virtual name only where duckdb names a Table / View entry or the written
table (`ReadAsVirtual`); a
CONSTRAINT error says its kind; a `Star expression` nothing it expanded; a CATALOG error (and `Catalog x does not
exist!`) keeps its names only when they are parts of the statement's resolved objects (a CREATE / DROP target's leaf
only as a table's - `target_leaves`), a COLUMN_NOT_FOUND only when the client's
tokens hold it (`ClientWrote` - never a string), else a sentence naming nothing; location kept, JSON re-read and
re-written, a throw fails closed. The text is copied at QueryBegin (QueryEnd may run with no active query). Tests
`acl_principal_errors.test`, `test_acl_principal_errors.cpp`.

**Spec 156 — a grant that leaves no column reads no column**: `TablePolicy::exposes_nothing` (set by `ApplyGrantPolicy`
when the grants narrow an object's declared list to none) - `BuildTableSubquery` refuses on it, `ResolveDmlTarget`
every verb, `VerbReadScope` reads no column of such a role; an empty projection beside an RLS read `SELECT *` over the
source before, and an empty column set let a write touch, filter on and return every column. Test
`acl_empty_grant_projection.test`.

**Spec 157 — a write binds the role's read**: the rewriter notes the role's read of a DELETE / UPDATE / MERGE target
(`NoteReadableGuard`: `TableReadSql` or the RENAME / cast read, markers baked) in `PolicyStore::write_guards` by the hash of
its text (spec 159) and puts the keys in the statement (spec 200 stage 2: the marker `system.main.acl_guard('<keys>')`,
`AttachGuardMarker`; it was a `/* acl:guard:… */` line at the text's end); `WriteGuardPreOptimize` (acl_profile.cpp)
takes the markers off the bound plan (TRUE in their place) and binds each read with a binder of its own
(`BindGuardReads`) before the write is optimized - a read that does not bind, or a key gone, refuses. The read itself is
never added to the statement: a subquery
guard correlated a lost name to the target's alias / USING / the merge source, a CTE broke mysql's / mssql's whole-statement
pushdown. `acl_check_catalog`'s `grant_exposes_nothing` (an object grant left no column; replaces its
`grant_column_missing`). Test `acl_no_column_at_query.test`.

**Spec 159 — a policy text binds only to its own source**: every policy read (`ReadRef`: `BuildTableSubquery` /
`BuildRenamedSubquery`, a table function called with closed arguments) joins spec 157's guards - bound alone before the
statement is optimized, so a name its source lost refuses instead of binding to a relation before it (implicit LATERAL), a
correlated query's column or a write's target. Guards are keyed by content (`WriteGuardKey`, 128 bits of SHA-256; the
marker `acl_guard('<key>,…')` lists them); the statement and its plan are unchanged (hoisting reads into root CTEs kept
them materialized under correlated joins over Postgres / MySQL). Shadowing by a principal's CTE / temp table is spec 160's.
Test `acl_policy_own_source.test`.

**Spec 160 — a policy's tables are written whole**: `QualifyBodies` (acl_platform.cpp, before the authorizers) has
`QualifiedBodyTables` (acl_platform_rights.cpp) rewrite each table a stored body names (RLS, mask, computed column, view
SQL, template - `BodiesOf`) to its entry's `<db>.<schema>.<table>` (`ResolvedReference`, the binder's reading), at the name's
location, the rest as written - so a principal's CTE or temp table never stands in for it. Stored rows are the check's
`body_table_unqualified`. Test `acl_policy_tables_qualified.test`.

**Spec 162 — a principal's view reads its policies at its root** (superseded by spec 169: the reads are the reader's
statement's now, and the `__acl_read_` prefix is no longer reserved).

**Spec 163 — a call's arguments are the caller's**: only `Spliceable` arguments (constants, casts, operators, CASE, the
system's plain scalars - `SystemScalarFunction` - and parameters) are spliced into a template; others are evaluated beside
the call in `(VALUES (…)) AS __acl_args(<names>)` (`ArgumentsRef`; one alias, so equal calls stay equal) and
`acl_arg(n)` reads its column: a table function (`CallWithArguments`), an alias of a non-system macro, a scalar template
that may bind a name of its own (`TemplateCaptures`: subquery, lambda, non-system call; one that aggregates refuses). A
call's column alias list goes outermost, around the grant's wrapper. A builtin an alias or a template calls is written
`system.main.<name>` (`QualifySystemCall`; a default-database macro must not stand in), and a system macro counts as a
macro. Test `acl_call_arguments_scope.test`. Since spec 166 a carrier column is named as duckdb names its
argument AS THE CLIENT WROTE IT, taken before the arguments are rewritten (`CarrierNames`: a column's name, an
expression's text, a repeat `_<k>` - a rewritten argument's text names physical objects and policy), so what reads it
is named as if spliced (`acl_carrier_names.test`).

**Spec 164 — a call with the caller's arguments is bound alone too**: `ProbeCall` builds a non-closed table function call
(spec 163) with its non-spliceable arguments NULL - template or alias target, plus the grant's wrapper - and adds it to the
statement's guards (spec 159), so a name its template or policy lost refuses instead of binding to the caller's columns;
the probe refuses only a name not found (a `NAMES_ONLY` guard - an untyped NULL may fail an overload), and a system
table function is not probed. Test `acl_call_bound_alone.test`.

**Spec 165 — a call in a principal's view keeps its probe** (superseded by spec 169: the probe is the reader's
statement's, and the `__acl_probe_` prefix is no longer reserved).

**Spec 169 — a principal's view reads under its reader's grants** (owner, 2026-11-16: a mask is the reader's): a
principal's `CREATE VIEW` stores `relations.query` (schema v26, min_reader 26) - the view as written, each relation
qualified to its canonical virtual key by the author's reading (`QualifyWrittenNames` with `ViewNameReading`; a
session temp refused, a virtual function call must name its catalog) - beside `view_sql`, the author's resolution,
now the view's SHAPE only (the write-time probes, types, a grant's RLS / MASK over it, the check, lineage). At read
the resolver gives `TablePolicy::invoker_query` / `invoker_before` / `invoker_after`, and the rewriter's `InvokerRead` rewrites the
query under the reader's grants (canonical names checked, USE and CTE scope cleared, a cycle or nesting past 16
refused) and puts it in place of the shape inside the reader's grant wrapping on the view. A refusal inside names
the outermost view (`reads what this principal may not read`). Reading needs `select` on the view AND the reader's
rights on what it reads; an operator's `CREATE VIRTUAL VIEW` still reads its own SQL. A view only reads (a
data-modifying CTE, a parameter refused), its author's reads are bound alone at create (the record carries the
guards, markers NULL), the composed read is bounded (4 MiB), a pre-v26 body with spec 162/165's CTEs is refused
(`LegacyPrincipalView`, check `view_recreate`). Found by its review: `RewriteQueryNode` scopes a CTE as duckdb's binder
does (in scope after its own definition; a recursive CTE's right side sees itself) - a self or forward reference read
a physical table or a file past the gate. Tests `acl_principal_view_invoker.test`, `acl_cte_scope.test`.

**Spec 158 — columns: the object's shape, the grant's test and masks** (owner, 2026-11-16; stage 1 built): every
column list is read by duckdb's parser. An object's list is a SELECT list (`ReadSelectList`, acl_list_items.cpp: `name`,
`<expr> AS name`, `name: <expr>`, `a.b` a column `b`; no NULL marks, no `name = expr`, a star refused until stage 2). A
catalog grant states no columns (a stored list refuses every read under it - `GrantUnion::refusal`, check
`catalog_columns`). An object grant's `COLUMNS` is a test on names (`acl_grant_columns.hpp`: `ColumnTest` ALL | ONLY |
EXCEPT from `a, b` / `*` / `* EXCLUDE (…)`, `ReadColumnTest`) and `MASK (<column> AS <expr>, …)` its masks
(`role_object_caps.masks`, schema v25 / min_reader 25; `ReadMasks`), each written over the object's columns and stored
cast to the column's type (`NormaliseObjectGrant`) - a grant never adds, renames or retypes a column, so nothing is
kept per grant (stage 3: `grant_columns` dropped, schema v27) and a listing filters the object's columns by the test
(`keeps`). Roles unite in
`UniteRoleColumns`: visible = some role's test admits it, unmasked = some role shows it without a mask, else one
common mask, two different masks refuse. `ApplyGrantPolicy`: a declared list keeps the admitted columns in its order,
a mask substituted onto the object's expressions (`OverObject`); an object read live gets `GrantOver` - `SELECT
COLUMNS(lambda …) FROM (SELECT * REPLACE (masks) FROM <read>)` - and its DML judged by exclusion
(`TablePolicy::columns_excluded` / `excluded_columns`, `Readable` / `Writable`). `acl_has_role('r')` is a marker baked
from the principal's roles. Function forms: `acl_grant_object(…, versions, masks)`, `acl_check_grant(…, caps, masks)`;
`platform.object_grants.columns` STRUCT(mode, names) and `masks` LIST(STRUCT(column, mask)) for the editors.
Stage 2: one star in an object's list (`*`, `EXCLUDE` / `REPLACE` / `RENAME`, `COLUMNS(…)`; stored as a
`relation_columns` row with a NULL name - `IsStarItem`, `DeclaredListFrom`) is read live by duckdb as
written (`ObjectListSelect`), the grant over it as over a live object (`GrantOver`, masks cast by `StarCastKey`),
listings from the snapshot (`object_columns`, write / ANALYZE), read-only. A name read twice (a subquery suffixes it,
`ssn_1`, past a grant's mask) fails closed: `DuplicateName` where the list or its source is written, a guard per read
(`DistinctNamesGuard`: `… UNION ALL BY NAME …`, a `DISTINCT` guard), the check's `column_duplicate`.
Test `acl_object_list_star.test`.

**Spec 172 — values an object computes on a write**: `ON INSERT SET (…)` / `ON UPDATE SET (…)` on `CREATE VIRTUAL
TABLE` (`ALTER … SET ON INSERT (…) | DROP ON INSERT`; `acl_add_relation`'s args 8/9, `acl_alter_relation` fields
`on_insert` / `on_update`), read as duckdb's SET list (`ReadWriteValues`), stored in `relation_write_values` (schema v28,
min_reader 28), judged where written (`RequireWriteValues`: an alias-form object, its columns, binds over its row as
`new`), read into `TablePolicy::on_insert` / `on_update` in physical names (`ReadWriteValueRows`). The rewrite sets them
on every INSERT (named: a projection over the source; a quack drain: `* REPLACE` by position), UPDATE (replaced or
appended to SET), MERGE branch; the client's value overwritten; `new.<c>` the client's value of c, a bare column (UPDATE)
the row's current; an upsert refuses. `column_default`, `platform.write_values`, the check's `write_value_broken`. Flight
ingest reads its stream through `arrow_scan_dumb` (the door's factory pushes no projection). Test
`acl_dml_computed_values.test`.

**Spec 173 — a bulk load by key, and `ingest`**: `CommandStatementIngest.options["acl.mode"]` = `merge` | `remove`
(any other `acl.` option refused; the protocol's mode must be append, not temporary) composes `MERGE INTO t AS
__acl_target USING (SELECT … FROM arrow_scan() QUALIFY row_number() OVER (PARTITION BY acl_ingest_key() ORDER BY
"__acl_ingest_row" DESC) = 1) AS __acl_ingest ON acl_ingest_key() …` / `DELETE FROM t AS __acl_target USING (…) AS
__acl_ingest WHERE acl_ingest_key()`; the door's load (spec 200: set on its bound connection) admits INSERT /
CREATE TABLE / MERGE / DELETE. The door numbers the stream's rows (`__acl_ingest_row`, appended to each batch; a stream naming it refused) so the last
row of a key wins; the rewriter expands the marker (`ExpandIngestKey`, under `arrow_ingest` only) from the target's
declared PRIMARY KEY (`PolicyStore::DeclaredRelationKey`; none refuses), drops the key's columns from the SET (all
key = DO NOTHING), refuses a key column the role reads masked or not at all (`RequirePlainKey`: a mask in the ON
matched by its value) and keeps every NULL-key row (`QUALIFY … OR k IS NULL`); elsewhere `acl_ingest_key` is an `acl_*`
name, gated. A quack drain is admitted only as an INSERT's direct source. The count check is the stream read to its
end (the door reads what a join left). `ingest` is explicit-only, judged on top of the verb wherever a door streams
rows: `ResolveDmlTarget` (Flight), the CREATE's home (`ResolveDdlTarget(…, "ingest")`), the MAIN grant for a temp
(`RequireIngestOnMain`), the quack drain's INSERT target (`in_insert_source`); in the platform caps STRUCT. Tests
`test_acl_ingest_prefix.cpp`, `integration/acl_quack_ingest.test`, e2e run.sh.

**Spec 174 — a Flight ingest whose client goes silent lets its session go**: Arrow's `FlightMessageReader::Next()` cannot
be interrupted, so from the statement's execution on the stream is read on a thread of its own (`IngestPump`) and the scan
waits for each batch in 200 ms steps (`IngestNextChunk`: cancelled call, `SessionAlive`, the clock; a batch is
`SessionTouch`): past `acl_flight_ingest_idle` (GLOBAL, 300 s; 0 = none) or once the session is killed the load rolls back
(`door` events `ingest_idle` / `ingest_session_ended`), every other scan thread answered at once; the pump lives in the
ingest's state, declared before the session's lock, so the session is free before the read's thread is joined (that waits
for the client). e2e `stream.sh` (`stream_client.py stall`).

**Spec 176 — a node with part of the sources writes no policy** (hugr-node spec 035): `NodeTraits::partial_sources`
(the platform part's) names the group whose declared source set is all the node attaches; there every management call
but OPERATE / OPEN / view-as (`RefuseWritesOnPartialNode`, beside `AuthorizeMgmt`; the trait read only for a batch
that writes) and `platform.check_catalog` / `check_grant` are refused, naming where to run them; a principal's DDL
record stays. Test `test_acl_partial_sources.cpp`.

**Spec 177 — a source attached on demand** (hugr-node spec 035 stage 2): `NodeTraits::lazy_sources` (the aliases the
platform part keeps `LAZY`) and `attach_on_demand(alias)` (attach if not attached, note the use; throws the source's
error class). While there are any, the rewrite attaches the lazy ones a statement reads before it binds (`NoteDatabase`,
`source_error` on failure): each physical name it resolves (`NotePhysical`), the rewritten statement walked by
`StatementDatabases` (tables of two parts or more, an INSERT's node name, a CREATE / DROP / ALTER target, EXPLAIN)
and its guards - a policy text's tables included, a principal's own names being virtual; the principal text and the
profile note keep them and `QueryBegin` asks again (a prepared statement, a source idle since); an authorized
management call that probes the sources wakes every lazy source before its bodies are probed
(`WakeLazySourcesForCalls`), and `acl_check_catalog` / `acl_check_grant` wake them themselves; a listing never wakes
one. Test `test_acl_lazy_sources.cpp`.

**Spec 178 — the platform part's never set**: `RegisterNeverCallablePrefix(prefix)` (acl_function_categories.hpp) - a
linked module (hugr-node: `hugr_node_`) adds its operator-only functions to the never set at load; every never-set
judgment reads it. A compiled `acl_cluster_*` table-function call is audited by its name (`ClusterAuditObject`). Test
`test_acl_never_set_prefix.cpp`.

**Spec 179 — what a management statement answers**: every compiled management statement and top-level
`platform.<op>(…)` call answers `(ok BOOLEAN, message VARCHAR)` - wrapped after every authorizer (`AnswerManagement`,
acl_mgmt_answer.cpp) into `SELECT __acl_answer.* FROM (SELECT acl_answer('<fn>', acl_<fn>(…), <args>…) AS
__acl_answer)` (never `unnest(…)`: one struct_extract per field ran the call per field). `ManagementAnswer`: a BOOLEAN
is ok (a false in the form's words), a count / a text the message, a STRUCT keeps its fields after the pair;
`NodeTraits::management_note(context, fn, args)` adds the platform part's note after a call that succeeded. A table
call, a direct `acl_*` call and the secrets service's calls answer as before. On Flight a management statement runs at
GetFlightInfo and its prepared form announces the answer's schema (`KindOfClientStatement`; JDBC took an empty one as an
update and lost the answer - found by acl-clients 010). Tests `test_acl_mgmt_answer.cpp`, e2e `admin.sh`.

**Spec 180 — a grant's MASK and VERSIONS as one literal**: `AclMaskClause <- 'MASK' AclList` and `AclVersionsSpec`
also `AclQuotedValue` - `MASK '<items>'` / `VERSIONS '<clause>'`, as `RLS '<predicate>'`, read by the same writers
(`ReadMasks`, `NormalizeVersions`) with duckdb's parser, so a client composing a grant (the console's editor) passes the
person's text as a value - its own scanner of SQL text gone. Test `acl_grant_literal_clauses.test`.

**Spec 181 — a session's scripts** (the owner, 2026-11-26): SQL the administrator writes runs when a client session
opens, on that session's own connection, before its first statement - unprefixed, as the node, full rights, never read
by us. In the policy at three levels - `ALTER RESOURCE GROUP g [FOR ROLE r] SET | DROP SESSION SCRIPT '<sql>' [ON ERROR
FAIL SESSION | CONTINUE]`, `ALTER ROLE r SET | DROP SESSION SCRIPT …` (`acl_set_session_script` /
`acl_drop_session_script`; schema v29, min_reader 28: `session_script`, `session_on_error` on `resource_groups`,
`roles`, `role_resource_groups`) - the `policy` bundle's ALONE (no point grant on `set_session_script` /
`drop_session_script` / `session_scripts`, `PolicyBundleOnly`, like view-as: a script is the node's power). Run in layers,
every one defined (`RunSessionScripts`, src/acl_session_scripts.cpp): the group's (the node's group, else the charged one,
else the principal's only one), each role's (name order), each grant's (role, that group); the variables
`acl_session_roles` / `_groups` / `_group` / `_subject` set first; resolved per role set + group and cached per policy
version (`CatalogBackend::SessionScripts`). After each script an open transaction is committed (an invalidated one
rolled back, counted as that script's failure): no script transaction reaches the client. Doors: Flight in `SessionFor`
before the bind and before a takeover's restore (a client's carried SETs win; a script's temp tables - by oid - and
committed work never pin a move); quack by a `sync.py` CONNECT patch - the connection made, scripted, then published. A
gateway's `acl_session_open` runs none (a scalar inside the gateway's query). Audit: `session` events `script_ran` /
`script_failed` / refused `session_script` - level, owner, error class, never the text. `platform.session_scripts(role[,
group])` lists the run order. Tests `acl_session_scripts.test`, `test_acl_session_scripts.cpp`, Flight e2e `run.sh`.

**Spec 183 — a session script tried before it is written**: `platform.try_session_script(group_name, role, sql[,
on_error[, session_role[, session_group]]])` (`acl_try_session_script`, POLICY, `PolicyBundleOnly`) runs what a session of
`session_role` on a node of `session_group` would run - the variables, every layer, the edited script in place of the
stored one (or added in its layer) - as the node, on a connection made for the trial and dropped after (statement by
statement, duckdb's own loop: a parse error at its place, any other at the failing statement's start; no setting
changed - a platform node locks its configuration; the caller's interrupt passed on); one row per script (`ok`, class,
message, line, column) and a `session` row (served / refused by). Nothing stored, no session opened; what a script does beyond its connection it
does. The owner check is the writer's (`RequireScriptOwner`). Test `acl_session_script_try.test`.

**Spec 167 — the versions of a time-travel table**: a catalog / object grant's `VERSIONS CURRENT | ANY | AT (…) | BETWEEN
<t1> AND <t2>` (duckdb's `AtClause` rule and BETWEEN operands; `role_catalogs` / `role_object_caps.versions`, schema
v24, min_reader 24), stored normalized - constants evaluated where written (`acl_versions.{hpp,cpp}`: `NormalizeVersions`
/ `ReadVersions` with duckdb's parser) -, an object's unstated = its catalog grant's, unstated = `CURRENT` (spec
168: history only by `ANY` / `AT` / `BETWEEN`; a driver and the memory store state none). `ApplyGrantVersions` unites
the roles (`UniteVersions`: `ANY` wins, unstated reads as CURRENT, different clauses refuse -
`versions_differ`); `VersionedAt` refuses a client's AT under CURRENT / a pinned AT, pins the grant's, checks a window's
constant TIMESTAMP (`CASE … ELSE error()`, none = `least(now, end)`); `SourceAt` puts the AT on the base table under
the subquery forms (it was dropped there), a parameter refused there (spec 159's guard binds alone); a view refuses an
AT and a VERSIONS grant; `RefuseVersionedWrite`: AT / BETWEEN write nothing. Test `acl_versioned_tables.test`.

**Spec 118 — node and cluster management** (all three stages built): the `operate` bundle
(`AdminScope::OPERATE`, `AdminRights::operate`; observe + the node's runtime, implied by passthrough, a
point grant on one operation stands in) - `KILL SESSION '<id>'`, `SET SESSION '<id>' AUDIT LEVEL …|DEFAULT`
(a single-quoted id - duckdb's `SET SESSION <setting>` is never captured), `PROFILE SESSION`, `DRAIN NODE`,
`RESUME NODE`, compiled to `acl_session_kill` / `acl_session_audit_level` / `acl_session_profile` /
`acl_drain` / `acl_resume` (`platform.kill_session`, `session_audit_level`, `drain`, `resume`);
`MIGRATE POLICY CATALOG <db>[.<schema>]` → `acl_migrate_catalog`, ESCALATES (passthrough). `platform.audit_events`
(observe) is the ring. **`ACL NATIVE` is the unrestricted break-glass** (owner, 2026-10-10): nothing is
refused there - a node's divergence is shown (118.2's drift, the audit), never blocked. A standalone node
with NO secrets service attached keeps a principal's `CREATE / DROP SECRET` (naming no storage) itself by
duckdb's rule (`PERSISTENT` to its files, else memory; `LocalSecrets` in the rewriter). The cluster DETACH
counts a virtual view whose `view_sql` names the source as a qualifier (`SqlNamesSource`, text: over-reading
blocks, FORCE answers; macro bodies too). 118.2: `PolicyStore::ClusterNode()` (`NodeTraits::cluster_node`, the
platform part's): an open node (this build) is standalone - no profile, local secrets; hugr-node's `hugr_node` is a
cluster node by construction (its spec 002 removed `acl_deployment`: a cluster may be one node) - secrets only in
its service. The `cluster` bundle (`AdminScope::CLUSTER`, `AdminRights::cluster` ⊇ operate ⊇ observe; passthrough
implies it) = INFRASTRUCTURE and the CLUSTER views, never a point grant; its settings an allowlist of resources
and tuning (`ClusterBundleMaySet` - the rest passthrough's); the node's trust settings are HARDENING. `platform.drift` (`acl_platform_drift()`, `PolicyStore::ClusterDrift`):
per database / loaded extension / profiled setting a state same | differs | node_only | profile_only | bootstrap;
showing only. Cluster parts stay in acl_cluster.cpp (to move to hugr_node). 118.3 (`acl_platform_sources.cpp`):
`platform.attached.<alias>.<schema>` - the sources' metadata (not the policy db, not a tresor) as nested schemas
of platform in every listing (`pobjects` / `pcolumns` carry `path` and `type`; schema rows have a NULL vname),
read per database by `acl_platform_attached[_columns]([sources])`; a read of it refused. `GRANT | REVOKE SOURCE
<db>[.<schema>] TO|FROM ROLE r` → `acl_grant_source` / `acl_revoke_source` (HANDS_OUT; platform_grants kind
`source`). `AuthorizeSources` (beside AuthorizeBodies): a principal that is not policy / passthrough (cluster included)
stores a physical name or a body (incl. column expressions, REMAP, ALTER … SET PHYS) reading a table only inside its
granted sources (GetTableNames - names as written, the alias cut); hidden databases and one failing source drop
out of the tree; nothing built is taken back.

**Spec 119 — metadata at scale** (measured first: specs/119's tables): a listing reads the physical facts
only of the sources it answers about - `acl_physical_tables / _columns(keys)` (acl_platform_sources.cpp:
duckdb_tables / _views / _columns' rows of the named `<db>.<schema>[.<object>]`, each read directly, a failing
source left out) inlined where `MetadataListingSql` used to join duckdb's node-wide `information_schema` (as
subqueries, never CTEs - a CTE under correlated subqueries is materialized and the planner blew up); the keys
come from the policy (relations' phys, aliases' phys_path), narrowed by `ListingScope` - the constant `=` / `IN` /
wildcard-free `LIKE` conjuncts on catalog / schema / name of the WHERE above the surface (`AclRewriter::ScopeOf`,
`listing_where` set in RewriteSelectNode before the FROM is rewritten; the WHERE stays as written); the
broken-list mark (`physcols`) only over relations that declare a list; the admin's `platform.attached` read
narrowed the same way; the Flight catalog RPCs write their filters as quoted literals (`acl_catalog_rpc.cpp`
Bind). `acl_metadata_max_rows` (1,000,000 - a quack client loads a catalog whole; 0 = unlimited; SESSION-default scope, the validator refuses a session
raise, a RESET's default passes) wraps each substituted surface: a constant `LIMIT node+1`, then
`least(session, node)` judged where it runs, above it `error()` - refused, never cut (duckdb segfaulted on a
LIMIT with a subquery). A narrowed listing is parsed outside the template cache. Bench: `test/bench/metadata_scale.py`.

**Spec 136 — a listing says which source it could not read**: the readers share a per-statement
`PhysicalReadCache` (a `ClientContextState`, cleared at QueryBegin/End, its lock held across a reader's init -
duckdb inits sources in parallel; `acl_platform_attached[_columns]` too): a `<db>.<schema>` that threw is read by no
other reader of the statement, and a database that failed before it answered anything is not tried for its other
schemas (a down source's timeout once). `acl_physical_unread(keys)` (probes only) answers `(database_name,
schema_name, error_class)` - the exception's type (`SourceFailureClass`), never its text; `not attached` for a
missing database (marked, never counted nor audited - absence, e.g. a group's source); an interrupt, FATAL-like and
INTERNAL are rethrown. Only the mark's surfaces (tables, SHOW TABLES, duckdb_tables/_views; duckdb_schemas over
alias keys) get a non-empty `unread` CTE, joined into `relations_marked`: the comment becomes `acl: source <db> could
not be read (<class>)[; comment]` (`UnreadSourceMark[Sql]`, acl_platform.hpp - before spec 039's broken mark; the
`<db>` only when a role's caps admit `select`, spec 035), and the
tables surface's join to `itables` is a LEFT JOIN kept for an unread object (`BASE TABLE`; it used to VANISH, so
Flight GetTables lists it again); `duckdb_tables` keeps spec 065's no-columns rule; an alias schema over it and the
admin's `platform.attached.<alias>` node (SourcesInit's row) carry the mark in `duckdb_schemas`. Audit
`policy`/`source_unreadable` (`PolicyStore::AuditSourceUnreadable`: once per source + class a minute on a steady
clock, its own rate bucket `:listing`), counter
`acl.listing.sources_unreadable{class}` at every failed read. A DuckLake scan in sqllogictest needs `require parquet`
(its `GetScanFunctionById` calls a null bind otherwise - DuckLake's SIGSEGV).

**Spec 137 — a relation's physical name is stored whole**: the listings join an object to its source by three
parts, so a two-part `phys` (`pg.orders`) was read but never listed. `PolicyStore::SpellRelationPhysical` (the
relation writers: add / register / grant_table / alter `phys`, after an IF NOT EXISTS skip; a schema alias's
`<db>.<schema>` keeps SpellPhysical; the memory store keeps names as written) expands it by
`PhysicalObjectReadings` (acl_platform.hpp, a fresh connection): `a` an attached database (not system/temp) - the
entry duckdb's own `Catalog::GetEntry(catalog, no schema)` finds, by its catalog/schema/name (MySQL `acltest`, not
`main`), else the default schema's real name; `a` also a schema of the default database = refused as ambiguous;
`a` only such a schema = KEPT AS WRITTEN (the default database is one node's; a shared policy must not carry it).
The source gate: a definition's two-part name via `SourceGranted(db, …)` as stored; a BODY's name with `as_written`
= the plain check (names inside a physical view bind in the view's catalog - review 137's hole) AND the attached
database's reading; ambiguous = `ThrowAmbiguousPhysical` (names neither reading), a lookup that threw = refused.
Stored rows are never rewritten: `acl_check_catalog`'s `phys_incomplete` gives the `SET PHYS` repair.

**Spec 139 — NEAREST and AT expressions are walked**: duckdb 2.0's `JoinRef::ranking_expression` (`NEAREST … BY
DISTANCE <expr>`) and `BaseTableRef::at_clause` (`AT (VERSION => <expr>)`, evaluated WHILE the reference binds) were
walked by neither the rewriter nor duckdb's own `ParsedExpressionIterator` - a principal read an ungranted source /
ran `acl_create_catalog` through them. The rewriter's JOIN case rewrites the ranking expression (and refuses the
planner-only `duplicate_eliminated_columns`), its BASE_TABLE case the AT expression first (before the CTE check);
`WalkBodyNode` collects both. A pin bump re-runs the spec's sweep of expression-bearing fields.

**Spec 138 — the source gate judges what a body names, by catalog entry** (catalog admins only; the owner: the
virtual catalog is a facade - a right on a view / table function is enough, what it reads inside is the
constructor's): `BodyReferences` (acl_platform_rights.cpp - a CTE-scoped walk of the body's parse: a one-part name
that is a CTE of ITS scope is left out) + `ResolvedReference` (acl_platform_sources.cpp - `Binder::BindTableName` +
`Catalog::GetEntry`, the binder's own reading) replace `GetTableNames` in AuthorizeSources' body loop (which kept
the "must bind" probe): a physical view is judged by its own database (name extraction never recorded a view), `t`
alone by the default database, a name of no object (a replacement-scan file) is refused. `acl_check_catalog`'s
`source_not_granted` reads bodies the same way; `RequireNotPolicyStore` adds the entry check beside its text and
GetTableNames ones (a policy store in a non-`main` default schema).

**Spec 120 — maintenance** (in stages; 120.1, 120.2, 120.3, 120.5 built): the missing forms - `ALTER ROLE r SET COMMENT` (`acl_comment_role`;
a re-define keeps the comment), `REVOKE TABLE|VIEW|OBJECT c.n FROM ROLE r` (`acl_revoke_object`, HANDS_OUT),
`ALTER VIRTUAL REFERENCE c.n SET COMMENT|CARDINALITY|OPTIONAL` + `COMMENT ON VIRTUAL REFERENCE` (`acl_alter_reference`),
`ALTER RESOURCE GROUP g SET (limits) | SET COMMENT` (`acl_alter_resource_group` fields `limits` / `comment`, only the
named limits change), `ALTER FUNCTION CATEGORY c SET COMMENT` (`acl_comment_function_category`, it must exist); no ALTER MAP (a mapping
is its key). `CatalogBackend::WriteWithReads` now emits the `written` policy event like `Write`. **120.2**
(`acl_platform_rights.cpp`): `platform.effective_rights(role, catalog[, object])` (CATALOG; the catalog argument a
KEY - `CatalogKey`, as the authorizer reads it) - per table / view / live alias / granted object under an alias:
the deciding level from `CatalogBackend::GrantDecision` (the resolver's own CapsExpr terms, never a re-read),
caps, MAIN (= unique_main), RLS / writable / refusal from `ResolveTable(Principal{roles: {r}})`, columns from the
role's own `columns` listing, masks as its grants state them; `platform.exposures(source[, schema[, object]])`
(POLICY) - relations, live aliases, and every stored body that NAMES it (view, template, computed column, a
relation's or a grant's RLS / mask - parsed, never bound, `BodyTables`; `t` / `x.t` completed by the default
database / schema), per role of the catalog. **120.3** - view-as: `SET SESSION VIEW AS ROLE 'r'` / `RESET SESSION VIEW AS` (or `platform.view_as(r)`, POLICY)
compile to `acl_session_view_as(role)`, which acts on the session the statement runs under (its AclConnection -
no session argument, so never another's) and keeps the role on the session record (`Session::view_as`, never the
Principal contract); the override (`ViewAsOf`) then rewrites the session's queries as `ACL ROLE "r"` would
(`VerifyPrincipal`), refuses management (but the view-as calls), secrets and NATIVE, and audits the real principal
(`detail = view_as`); the rewriter's `metadata_only` refuses every statement but SELECT / PRAGMA / SET /
transaction / CALL and, outside a DESCRIBE, every object read, table function (but the metadata surfaces) and
virtual scalar, plus SUMMARIZE; a function outside `system` (GateFunction), USE, temps. Below passthrough a role holding
administration may not be viewed (AuthorizeRoleTargets), and `ViewAsOf` re-judges every batch (a lost right ends
the mode); the decision is passed to `RewriteStatements(…, metadata_only)`. Flight reservations carry the mode
(owner suffix, `FlightDoorState::Owns`). Fails closed (addendum): a Flight call may declare the mode (`x-acl-view-as`, `DeclaredViewAs`
- a re-seated session is in it again; the driver's `acl.viewAs`); one judgment `ViewAsRefusal`; a SET-only cookie
whose session ended in the mode (`view_as_ended`), a swap and a per-call SET are refused; a lost right refuses the
batch; `view_as` is the policy bundle's alone (no GRANT by name). Tests `test/cpp/test_acl_view_as.cpp`, `test/e2e/flight/admin.sh`.
**120.5** - schema v22 (min_reader 21): `created_by` + `created_roles` on relations / schemas / functions /
references; `AuthorScope` (acl_door_common) around the creating admin functions takes the author from the decision's
note (`StatementAuthor` / `AuthorOf`: `<iss>|<sub>` or the role; NULL operator / anonymous) - a principal's own CREATE
names it in the rewriter's follow-up (`acl_register_*`'s last argument); a redefinition keeps `created_by`, while
`created_roles` is the CURRENT definition's writer when the source gate bound it (administers, below policy - `\x1f`
joined), NULL otherwise (`CreatedByLit`). The gate also judges `acl_refresh_schema_objects` (by the expansion's origin). `acl_check_catalog` adds
`source_not_granted` (`PolicyStore::SourcesNotGranted`, bodies via `StoredBodyTables`). Found: a parse nested in a
decision (the source gate's probe) left a boundary in front of the batch's notes - the definition ran noteless (no
profile, no AclConnection); `PushProfileNote` drops it. Export (120.4) after the release.

**Spec 122 — check a grant before writing it**: `platform.check_grant(role, catalog, object, rls, columns[, caps])`
(`acl_check_grant`, HANDS_OUT) answers what the write would say - `(item, name, type, status, message)`: the object,
the RLS bound, the caps, the list's stored form, each column the role would read with its exposed type and mask -
and writes nothing. One plan with the write (`PlanObjectGrant`, `CatalogCheckObjectCaps`); its bodies pass
`AuthorizeBodies`, which the read-function path now runs. For acl-clients 008's grant editor.

**Spec 125 — before the split** (design/080, the open node vs the platform's `hugr_node`): `MetadataMaxRows()` and
`SqlNamesSource` (acl_sql_text) left `acl_cluster.cpp`, which now holds the platform part only; `console_info`
says `deployment` and `scopes` (`GrantableAdminScopes()`), and a standalone node does not offer `drift` or the
profile's writes. The plugin reads both instead of guessing.
**Spec 126 — the split's seams**: the platform part (`acl_cluster.cpp`) plugs in through registration points -
`RegisterPlatformView/Function` (a view's `body`, a function's argument `rule`), `RegisterMgmtRules` (since spec 150
3g-3, `acl_mgmt_rules.hpp`; `RegisterMgmtGrammar` on the scanner until then), `RegisterAdminScope(CLUSTER)`, and `PolicyStore::NodeTraits` (deployment, node group,
group known, profile version). **Spec 127** moved it, with its history and tests, to `hugr-lab/hugr-node`: that
repository builds this acl in (`acl_sources.cmake`, `LoadAclCore`, `ACL_EMBEDDED`) as one extension, `hugr_node`, and
registers its part; this repository is the open node (tag `pre-platform-split` = the last state with the part in).

**Spec 135 — a session moves between nodes**: the Flight door sets `acl_session_state` (base64url JSON, codec
`acl_session_state.{hpp,cpp}`, ≤ 1 KiB written - past it the principal + pins + `context` - ≤ 4 KiB read, keys once,
no NUL): a principal tag (`p`, sha-256 of `PrincipalFingerprint`, required), the session's USE (spec 114), the
client's own spec 068 SETs (LOCAL and not what a fresh session of the node reads - `PORTABLE_SETTINGS` is THE list,
`ClientSettingAllowed` reads it) and `pinned` (`!IsAutoCommit()`, a temp table, view-as) - from `UnderSession`'s end
(and after a throw) by `ServerCallContext::AddHeader` (a middleware's headers go out BEFORE the handler runs); nothing
is sent when the session vanished mid-call, ran nothing here, or `exec` is busy (`try_lock`). A cookie this node does
not know (`SessionFor`, not a swap): a token that does not verify = `authentication failed`; another principal's tag
= nothing carried, its pins refuse once (a transaction aborted); an undeclared view-as pin = never seated (no node
record - the pin in the jar refuses); otherwise the new session's `exec` is taken BEFORE `SessionBind` and held
through `TakeOverState` (after `DeclaredViewAs`; an unfinished takeover ends the session - `AbandonTakeover`), which
restores the portable part through the client's own paths (`SET schema` / `SET acl_use_schema`, each `SET`, under the
session's prefix), begins + `ValidChecker::Invalidate`s a lost transaction (an unreadable state counts as one - fail
closed) and refuses the call once naming everything not carried. While `SessionConn::moved_txn`, `MovedTxnGuardLocked`
(every client-SQL path) passes ROLLBACK, answers COMMIT "nothing of it was committed", refuses the rest; EndTransaction
ends it whatever id. Events `session` `moved` (only when carried, names never values) / `move_refused`
(`session_pinned|unrestorable|unreadable`), counters `acl.sessions.moved{door}` / `.move_refused{door,reason_code}`.
quack (CONNECT authenticates): an unknown id / a lapsed lease answer `… - connect again` (two `sync.py` hunks).
Tests: `test/cpp/test_acl_session_state.cpp`, `test/e2e/flight/run.sh` (kill + a real cookie jar + `reforge`),
`test_acl_quack_embed.cpp`.

**Spec 068 — client-local settings**: `SET` stays refused under a principal except the two
render-only settings (`TimeZone`, `Calendar` — one allowlist, `ClientSettingAllowed`), a constant
value, a session scope, and only on a session of the client's own (`Principal::session_connection`,
set by `ACL SESSION` alone): a per-statement prefix runs on a connection the gateway shares, where a
setting would leak to the next principal. The Flight door's `SetSessionOptions`/`GetSessionOptions`
apply the same list on the session's connection. The build carries `icu` for the tests.

**Spec 066 — node drain**: `acl_drain()` stops seating new clients at the one seam they all cross
(`SessionOpen` refuses all but each cookie-less Flight call of a principal who holds the node's own rights - its
2026-10-20 addendum, `per_call` + `MayOperateNode` (a NODE view or an OPERATE function), the token verified for such a
call alone, no session cookie handed out while draining, the calling call's own session left out of `acl_drain()`
and the node's listings; the doors say why — Flight answers UNAVAILABLE "draining", quack's discovery
answers 503 `draining`) while established sessions keep working; repeating `acl_drain()` is the
watch loop (it sweeps, then answers what remains - the auto-sweep rode `SessionOpen`, which drain
turns off), stragglers go to `acl_session_kill`, then the doors stop and the process exits. `acl_resume()` / `acl_drain_status()` complete the surface; all three are denied to a
principal. The node never waits or times out by itself — the deadline belongs to the orchestrator.

**Spec 143 — comments and tags in the Arrow schema** (Flight; quack later): GetTables `include_schema` reads
`duckdb_columns()` (comment + tags), a `DESCRIBED_TABLES` listing (the object's comment after the protocol's columns,
`BatchFrom`'s `trailing`) and `PolicyStore::ObjectTags` (the listed objects' tags, C++); a field's comment is
`ARROW:FLIGHT:SQL:REMARKS`, the object's `duckdb:comment` on the schema, a tag `duckdb:tag:<key>`. Never
`duckdb_tables()` on these paths: its shape costs a planner pass per call. The internal surfaces `tables_tagged` /
`columns_tagged` (MetadataListingSql, no SQL name maps to them) keep the hidden tags. A result's columns: the rewriter
notes `ResultOrigin`s (with each item's name) off a copy of the statement as written, after the rewrite decided it
(`ResultOrigins`, a Flight batch only - `AuditTrail::origins`; a column reference to one virtual relation, a star = a
span, never an expression / CTE / union / a second star) onto the profile note; the door reads
`PolicyStore::DescribeObject` (those surfaces narrowed to the object, cached per role set + object, policy version,
≤ 10 min, none kept too) at Prepare onto the reservation, and `WithOrigins` writes CATALOG_NAME / SCHEMA_NAME /
TABLE_NAME + `duckdb:comment` (never REMARKS on a result) + tags - only when every item lands on its named field, a
star's span is its object's columns (a star over no virtual object only beside plain references), and the description
lists the column (labelled with its spelling). A grant's column list is split as the read splits it
(`ParseColumnList`, constants per stored list in the listing SQL - never a SQL split on commas). A relation with no column list (alias,
RLS-only) takes a virtual column comment (`column_comments`, schema v23; `IS ''` clears a kept one first; check
`comment_column_missing`). Tags are the PHYSICAL catalog's for now (`tags` on `acl_physical_tables` /
`_columns`, `acl_physical_schemas(keys)` for a live alias schema; a declared column by the spec 039 read-by-name
rule; none for views / functions / computed columns), in the duckdb_* surfaces, never information_schema (hidden
`acl_tags`, EXCLUDEd). A grant's projection keeps the column's comment and tags. No SQL sets a tag: tests make them
through the catalog API (`test_acl_physical_tags.cpp`) or DuckLake's metadata.

**Spec 145 — a capability's policy is the union of the grants that hold it**: `ResolveTable(…, capability =
"select")` (the cache key carries it) unites the `RowPolicy` of only the rows whose `EffectiveCaps` hold the
capability (`LookupRelation` / `LookupSchemaAlias`; `ResolveFunction`: a call is a read), the caps over every row, and
notes `capability_rows_read`; `ResolveDmlTarget` passes its verb and sets `dml_read_policy` (the read policy where
the principal reads - what SET / WHERE / ON / WHEN read, via MapReadable; the verb's RLS AND-ed in). Upserts need
`update` (`ConflictUpdatePolicy`; `OR REPLACE` refused under a row or column policy). RETURNING of an existing row
needs `select` and `capability_rows_read` (`returning_refused`); a plain INSERT's returns what was written. Listings:
`gcolumns` / `gfcolumns` the rows holding `select`, else (a write-only principal) every visible row's. Operator
screens: `ResolveTableOwnPolicy`. Test `acl_capability_union.test`.

**Spec 146 — the role union is per object, documented and audited** (the owner's decision): rows OR-ed and column
lists united independently (spec 011), so roles narrowing one object differently unite into cells neither reads.
`RoleUnionWidens` (acl_policy_catalog.hpp; `UnionWidening` in acl_policy.hpp) judges each union `LookupRelation` /
`LookupSchemaAlias` / `ResolveFunction` compute, after the policy applied (`grole` is each resolver select's last
column - `cvcat` / `cvname` are `ncols - 3/2`): one pair per filter and B (≤16 named), A's rows read whole by the
roles with A's filter or none, items by path and mask, columns known only from a declared list (never type facts),
predicates as written then as the parser prints them; an alias reports as the alias. `on_union_widens` →
`PolicyStore::AuditRoleUnionWidens`: a `policy` event `role_union_widens` (level DENIED, allowed; floored a minute per
object + capability + roles in `union_floor`, stamped only when recorded - spec 136's floor too) and
`acl.policy.role_union_widens{capability}`. Documented in security.md. Test `acl_role_union_audit.test`.

**Spec 144 — a listing says what the read returns**: a live alias's columns follow the read's two levels (the catalog
grant's list, the role's object grant on `alias.table` as a joined `aoc` column - `alias_visible`, only when the
principal holds such lists, read in C++: `catalog_lists` / `alias_object_lists`; spec 145: of the roles whose caps
chain admits `select`, else - write-only - of every role), and an object a relation names under
the alias path is the relation's (since spec 158 a mask keeps its column's type - spec 144's path typing is gone);
positions close up per object where a list narrowed; a separators-only list narrows nothing; `KeepItemNames`
leaves an item with an expanding star (`* LIKE`, `COLUMNS()` inside an expression; not `count(t.*)`) to duckdb.
Test `acl_listing_read_parity.test`.

**Spec 147 — a big virtual catalog** (bench `test/bench/catalog_scale.py`: 10,000 tables / views / table functions,
1,000 roles; build its catalog grants BEFORE the objects - each RLS grant probes every relation). PR 1, the read side:
`KnownRoles` cached per policy version (`known_roles_cache`; a gateway statement asked per claimed role); the functions
listing - `ResolveFunctions` (256 stored keys a query, `FunctionPolicyFrom` = ResolveFunction's per-row step, never
written to the per-name cache), rows from `acl_principal_function_rows(roles, quack_door, columns)` (never set,
2,048 a chunk, oids by `Hash<string_t>` as `OidOf` writes them), `NarrowedColumns` from `TablePolicy::granted_items`
(no DESCRIBE but for a mask that reads a column, once per shape), `callable_cache` per role set + version,
`VisibleFunctions` grouped before its per-function reads; the relation listings - `objects` by a semi-join, `greaders`
/ `glists` instead of per-role self-joins, `PrincipalCapsLevels` leaves out a caps-chain level the roles hold no row
of. Test `acl_catalog_scale.test`.

**Spec 148 — a policy expression is one expression**: an RLS, a mask, a computed column, a REMAP item, a scalar
template and a reference's join expression must be exactly one expression - `OneExpression` (acl_catalog_validation.cpp,
the real parser only: `SELECT <text>` = one item, no alias, no clause; and `SELECT <text> AS __acl_a, 1 AS __acl_b
FROM __acl_t WHERE true` keeps that structure with the same first item - an open comment, a parenthesis, a tail break
it; unparseable refused). Refused where written (`RequireOneExpression` in `RequirePolicyFreeExpressions` and the template /
reference writers), and never spliced by a probe (`ItemBinds`, `ProjectionSchema`, `PredicateError` judge first - a
stored row is the check's `mask_broken` / `rls_broken` with the reason). The gates judged `ParseExpressionList`'s
select list, which drops a FROM written after a mask. Test `acl_one_expression.test`.

**Spec 140 — a door picks up a renewed certificate**: a pair given as LOCAL files (`IsLocalCertificatePath`; the
csi-driver's, hugr-platform spec 005) is re-read every `acl_door_certificate_refresh` s (GLOBAL, 60; 0 = once) by a
`DoorCertificateWatcher` (`src/flight/acl_door_certificate.cpp`, OpenSSL: `CheckCertificatePair` judges the pair whole,
a refusal gets a second look a check later). Flight: Arrow's location is an unlinked unix socket in a `0700` dir, the
public port is added by `builder_hook` with gRPC's certificate-config FETCHER (`FlightCertificateFeed`: a new config
only for a checked pair, UNCHANGED otherwise - gRPC's FileWatcherCertificateProvider took a mismatched pair and every
handshake failed); quack: `SSLServer::update_certs_pem`. Status per door in `acl_node_load()`'s `certificates`, a
refusal is a `door` event `certificate_refresh_failed`. e2e `test/e2e/flight/certificate_reload.sh`.

**Spec 134 — the node's label in its sessions' names**: behind a front that keeps no table of sessions,
`acl_node_label` (GLOBAL only, default '' = today's behaviour; a DNS label, `[a-z0-9-]` ≤ 63 - header-only
`acl_node_label.hpp`) makes both doors send the cookie `acl_node=<label>; HttpOnly; Path=/; SameSite=Strict` to a
request that does not carry it (Flight: the cookie middleware beside the unchanged `acl_flight_session_id`; quack:
our own HTTP server on every `/quack` response) and the quack connection ids the embedded server mints start with
`<label>.` (one `sync.py` hunk in `GenerateConnectionId` → `AclQuackConnectionIdPrefix`; the random part is the
connection's secret, unchanged). The load report adds `"label"`. A routing hint, never an authority: an incoming
value is only compared with the node's own. hugr-node sets it from the pod at bootstrap. Addendum (2026-10-19): a
Flight ticket and a prepared handle (`PutReservation`) are `<label>.<32 hex>` too, for a client that keeps no cookie;
the six calls that redeem one open their per-call session on a draining node too (`UnderSession(…, redeems)`).

**Spec 069 — audit and metrics, layered**: every decision is an event (`AuditEvent`, header-only
contract in `acl_audit.hpp` - since spec 076 in `duckdb-ext-common/contracts/`, with `Principal` beside
it in `acl_principal.hpp`): statement/admin (emitted by the parser override after the decision, with
the objects the rewrite touched and the capability judged for each, `rewrite_us`, and on a refusal one
`reason_code` of a bounded taxonomy — the `Reason` enum every `Deny` site names, carried to the
override's catch by a thread-local note), session (open/close/refuse, with door and duration), ingest
(rows, from both doors; quack's drain outcome comes through a `sync.py` patch of the generated server
TU), door (Flight tickets and the password handshake), policy (reloaded/written/source_error, from the
catalog backend's `on_policy`), keys (JWKS refreshed/refresh_failed). The `AuditPipeline`
(`acl_audit_pipeline.hpp`, acl-internal) drains a bounded queue on one thread into registered sinks,
a ring (`acl_audit_events()`) and a JSON-lines file (`acl_audit_sink`); counters are derived from
the events whatever the level, gauges are readers the owners register; `acl_metrics()` answers both,
`GET /metrics` on the quack listener when `acl_metrics_endpoint` is on. Levels
`acl_audit_level` = off/denied/decisions/all, per-session override `acl_session_audit_level`.
Hooks live in the ObjectCache (`AuditHooks`, `GetOrCreate` by type string — no RTTI, no acl
symbol: a loadable extension is RTLD_LOCAL) so `acl_otel` ([hugr-lab/acl-otel](https://github.com/hugr-lab/acl-otel),
the contract in `specs/069-audit/extension-requirements.md`; it pins the SAME duckdb as this repo -
a pin bump here is a bump there the same day) registers sinks and a `SessionPolicy` without
linking acl. The registry is stamped with `AuditHooks::CONTRACT_VERSION` (its first member) and
reached through `AuditHooks::Reach` on both sides: a registry from another header revision is
refused - the base audits on a private one and says so in `acl.audit.contract`, the extension does
not attach. **Bump the version on any change to what `acl_audit.hpp` lays out.** Trace: `TRACE '<id>' [PARENT '<tp>']` prefix markers, composed by every door from
`acl_correlation_id` / `acl_traceparent` (session-scoped, on spec 068's allowlist; a session's
value also lands on its record, since quack composes on a server connection) or Flight's
`x-correlation-id` / `traceparent` headers; each marker once. Never a claim value, a handle or
statement text on an event: a `parse` reason is a fixed sentence, a `principal` reason has its
quoted values blanked, a source's ingest error keeps only its class (`AuditReasonText`,
`AuditIngest`); reasons ≤512 bytes, traces ≤128. `acl_audit_denials_per_second` (100) bounds the
recorded refusals per source (counted regardless). Metric attributes from bounded sets only. The
pipeline's worker never holds the instance (settings and the file are the emitting thread's);
`PolicyStoreHandle`'s destructor in the object cache is the shutdown seam. The gauges' readers run under the registry's lock (ext-common spec 009, v0.7.1): `Remove()` waits for a running snapshot, so a reader must not call back into the gauges nor take a lock held around `Register`/`Remove`.

**Spec 074 — the execution profile**: what the audit decided is one event; what then *happened* is
another - kind `profile`, one per decided statement executed (success or failure), emitted from a
`ClientContextState::QueryEnd` on every connection of the instance (`acl_profile.cpp`; the state
registered at load for the connections already open and by `OnConnectionOpened` after). It carries
`decision_seq` (the statement event's `seq`), `exec_us`, `cpu_us` (thread time summed), rows, bytes,
the memory peaks, `sources[]` (the rollup per attached database the rewrite resolved - `Table` from
the profile matched against the tail of a physical name, never a parse of scanner strings - and per
scanner kind, with the pushdown's *shape*: filters and projections counted, `dynamic_filters` seen)
and `plan[]` (the tree, preorder, ≤256 nodes / depth 32, `truncated` past that; the rollup is over
the whole tree). Never the statement's text, a literal, a path or a claim value - the texts of
`Filters`/`Projections`/`Filename(s)` are counted or ignored. Levels `acl_profile_level` = off
(default) | sampled (the caller's `traceparent` sampled flag) | all, GLOBAL; the level in force for a
statement (`ProfileLevelFor`) is, first answer wins: the operator's override on the session
(`acl_session_profile(id, level)` / `PROFILE SESSION CURRENT | '<id>' ON | SAMPLED | OFF`, the `operate`
bundle since spec 118, `''`/OFF clears; `acl_sessions()` shows `profile_level` + `profile_source`), the registered
`SessionPolicy::ProfileFor` rule, the connection's own `SET SESSION acl_profile_level` (an operator's
connection), the GLOBAL. The note that links execution to decision is the override's
(one per decided statement, with the hash of the statement's text), taken onto the connection by the
batch's first `QueryBegin` and by each statement **whose text matches** - a PREPARE keeps it for the
executions of the prepared text (Flight carries it in the reservation), a statement nobody decided
has no profile, and an unprefixed parse ends what was kept. The profiler is switched per connection
by whoever runs the statement (`ProfileConnectionFor`: the Flight door before each execution, quack's
driver before it submits, `QueryBegin` on the gateway path) and never over a client's own setting.
Contract `AuditHooks::CONTRACT_VERSION` = 2. Since duckdb v2.0.1 (spec 185) a failed statement's profile keeps its
tree in autocommit too (v2.0.0 reset the profiler at the rollback, before any hook); since the
664aafa pin (spec 123) a result closed before anything ended it (a superseded or cancelled stream) is ABORTED -
rolled back in autocommit - and its profile is the same, `detail = 'aborted'`.

**Spec 078 — the acl_connection contract** (duckdb-ext-common spec 005, `contracts/acl_connection.hpp`,
magic `ACLC` v2 since spec 081 / tag v0.6.0; consumer tresor's delegation): `AclConnection` (a ClientContextState,
key `acl_connection`) names the session a statement runs under - published at QueryBegin from the
override's note (`proto.session`, set only by `ACL SESSION`; the note carries opened/expires from
`SessionRefOf`) and withdrawn at QueryEnd whatever ended it, so a gateway's shared connection never
shows one principal's session to the next; `AclSessionHooks` (ObjectCache) holds `SessionObserver`s
that `SessionNotifier` (`acl_session_hooks.{hpp,cpp}`, a store member) calls: `OnSessionOpen` after
verification, before the handle is returned, outside the store lock, the verified token by reference
for the call only; `OnSessionClose` exactly once per open, after it (a close racing its open waits),
queued in `SessionClosed` - every removal's seam - and flushed after the lock by
`DeliverSessionNotices` declared before each closing method's lock_guard; reasons client / idle /
expired / killed / door_stopped / shutdown (the store's destructor). An observer that throws is
counted, never fails an open; gauges `acl.sessions.observers` (-1 = another contract version),
`.observer_failures`, `.observer_slow` (>100 ms). Never the handle, never a stored token. **Spec 081**: acl marks the
registry at load (`MarkPublisher("duckdb-acl <build> (ACLC 2)")`), so a consumer that must act for
sessions refuses on a node where nobody publishes them.

**Spec 111 — where a Flight statement runs** (Flight SQL's own rule, "GetFlightInfo: execute the
query"): a statement that answers only a count (DML without RETURNING, DDL - `AnswersOnlyCount`: the
bound return type, or for a parameter duckdb could not type the statement kind + the client's text)
runs AT GetFlightInfo (ad-hoc and prepared), its result kept on the reservation for the DoGet; a
DBAPI `execute` never fetched (ADBC cancels the DoGet) used to lose the write silently. A prepared
one is announced with an empty dataset schema (JDBC then takes DoPut); Flight SQL's `is_update` when
the Arrow pin carries it. Rows still stream lazily at DoGet.
**Spec 070 — the Flight door streams**: `DoGet` submits the statement (`PreparedStatement::Submit`,
a handle; a statement the door does not stream - `StreamsAtDoor`, duckdb's rule for a reader that may stop:
anything but a read-only SELECT, so a write is never undone by a client that stops reading - runs to completion
instead) and hands
gRPC a `RecordBatchStream` over `AclResultReader`, which pulls ONE duckdb chunk per Arrow batch
through the `QueryResultStream` opened on the handle — nothing beyond the chunk in flight is held,
whatever the result's size. The stream lives in a
slot (`FlightDoorState::ResultStream`) the reader and the session connection share: every pull takes
`SessionConn::exec` + `stream_lock` and releases them, so the session's next statement
(`LockForStatement`, every former `lock_guard(exec)` site) can end a stream that sat unpulled for
`acl_flight_stream_idle` seconds (30; 0 = never, the statement waits) from its own thread — interrupt,
`Close()` (what releases duckdb's active query; the destructor does it too since the unified
`QueryResult`, but the slot outlives its reader, so it is done where the outcome is known), drop the
result, mark the slot `superseded` — while one being pulled makes it wait. A pull touches the session
(`SessionTouch`) and a killed/expired durable session ends its stream at the next pull. Whatever ends
the stream interrupts and closes the query (duckdb's own LIMIT rule): consumed, cancelled (gRPC
destroys the reader — its destructor — or `is_cancelled()` between pulls), superseded, capped
(`acl_max_result_rows`, 0 = unlimited: exactly N rows out, then the refusal, reason `at_capacity`),
failed (`source_error`; the client gets the text, the audit its class; a partial result is an error,
never a short one). Schema and batches are built from ONE `ClientProperties` snapshot taken under
`exec` at execute. One `door` event `stream_<outcome>` with rows per stream, counter `acl.door.streams`
(also `ingest_cancelled`), gauge `acl.door.streams_open`. Ingest mirrors it: `IngestGetNext` checks
`is_cancelled()` between batches AND at end of stream (a dead client reads as a clean half-close), a
client that dies rolls the load back (`ingest` event `denied/unavailable`, `door` event
`ingest_cancelled`). The e2e is `test/e2e/flight/stream.sh` (pyarrow client; server answers read
through its own stdin) — the 200M-row view, the ms to the first batch, and each outcome.

## Security testing is part of development here

duckdb-acl is an access-control product, and we are its authors. Verifying enforcement means running
queries as a restricted principal and checking that the gate refuses what it must: functions,
macros, catalog listings, paths. A gap found this way is a bug in our own code - it gets a fix, a
regression test that fails without the fix, and a line in the relevant spec. Probe results live in
tests and specs, never as standalone "how to extract data" notes. Name things for what they check:
a "gate coverage probe" or a "negative test", not an exploit.

## Working process — per-feature specs

We do **not** run full spec-kit. Instead, each feature gets one lightweight spec under `specs/` (see
**[specs/README.md](specs/README.md)**):

1. Before (or alongside) implementing a feature, create `specs/NNN-slug/spec.md` from
   `specs/TEMPLATE.md` — problem, design, enforcement/security, tests, alternatives.
2. Implement with tests; keep the spec updated; set its status to `implemented` when done.
3. Reference the spec in the commit/PR.

Keep specs short and honest. When a decision changes, update the spec or supersede it with a new one.
`design/` (gitignored) is our scratch space for the research behind a spec. Contributions: the DCO check
(`.github/workflows/dco.yml`, `CONTRIBUTING.md`) fails an outside PR whose commits lack `Signed-off-by`; the
maintainer's and bots' PRs are exempt.

## Gateway

Deployment invariant: **only the gateway connects to DuckDB.** A reference Arrow Flight SQL gateway
(embedding DuckDB, doing JWT introspection → role/claims, prefixing, token-masking) is a separate repo.
