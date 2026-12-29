# duckdb-acl — Development Guidelines

Role/token-scoped access control for DuckDB, implemented as **our grammar on DuckDB's PEG parser** (spec 200) that
rewrites the query AST **before bind**. A trusted gateway prepends an `ACL` prefix to a statement - one statement each,
the last of its text - or a door binds its connection; the extension verifies the principal, resolves virtual names to
physical objects, applies row-level security and column masking, gates functions, and returns real `SQLStatement`s to
the normal bind → optimize → execute path.

Read **[specs/001-parser-override-ast-rewrite/spec.md](specs/001-parser-override-ast-rewrite/spec.md)** for the core
model (its `parser_override` hook is spec 200's grammar now). This file holds what every session needs; the detail
of each area is in **`.claude/rules/`** (see [Where the detail lives](#where-the-detail-lives)). Deeper
research/thinking lives in a local `design/` folder (gitignored).

## Technology

- **Language**: C++17 (DuckDB extension standard).
- **DuckDB**: pinned to the **`v2.0.1` tag** (8d78114, spec 185 - the 2.0 line's latest release, as the community builds
  it). The code depends on 2.0's parser/AST APIs (`Identifier`, multi-level `QualifiedName`, `MergeQueryNode`, unified
  DML query nodes, `Literal`). What it relies on at this pin:
  - **A constant is a `Literal`, not a `Value`**: the text as written, the binder makes it a value. Build one with
    `ConstantExpression::FromValue(v)` or the `String` / `Integer` / `Null` factories; read one with
    `GetLiteral().ToValue()` - by value, not by reference.
  - **A result is a `QueryResult`** (no `MaterializedQueryResult` / `StreamQueryResult` / `PendingQueryResult`):
    `Connection::Query` and `PreparedStatement::Execute` answer a retained result (`RowCount`, `Fetch`); `Submit`
    answers a handle that runs on the workers but decides nothing; a `QueryResultStream<>` (the chunk format) opened
    on a handle is the one streaming form. There is no `GetValue`: `Collection().GetValue(c, r)` rebuilds every row
    per call, so a loop over rows reads a `ResultRows` (`acl_result_rows.hpp`) built once.
  - **The planner decides nothing** (spec 123): `Submit` leaves every result to its consumer, a write waits at its count
    until something settles it, a result closed before its end is rolled back; `StreamsByDefault(written type, result,
    reads_to_the_end)` is duckdb's rule of who streams.
  - **A statement may expand into several** (spec 128): a dynamic PIVOT, an `ALTER … ADD COLUMN` with a volatile
    default, `IMPORT DATABASE` run as ONE query; `Prepare` accepts them with their metadata deferred -
    `MetadataAvailable()` false, the types a placeholder, the properties the defaults (they look read-only whatever the
    statement does: never judge such a statement by them).
  - **A table function's parameters are its `FunctionSignature`** (`GetName()` on a bound one).
  - **A parser is an object** (spec 100): `ParserOptions()` is private - options without a context are
    `ParserOptions::Builtin()` - and parsing is `Parser(options).ParseExpressionList(x)` (`ParseSingleExpression`,
    `ParseSelectNode` beside it), never a static form.
  - **Linking is opt-in** (spec 091): an extension is linked into duckdb only when `extension_config.cmake` names it with
    `duckdb_extension_statically_link` (`DONT_LINK` is a FATAL_ERROR). We link acl, icu, ducklake and quack's json /
    autocomplete / httpfs; postgres / mysql / quack / mssql stay loadables by not being named.
  - **Extension pins**: httpfs and mysql_scanner are the submodule's own (`.github/config/extensions/`, patches
    included - none at v2.0.1). ducklake, postgres_scanner and mssql are pins of ours (spec 131): ducklake (08089b1,
    with duckdb's test patches) and postgres_scanner (8b9d0bb) the v2.0.1 release's own (spec 185), mssql its main
    (c13cfce, spec 257; its openssl override is azure's 3.6.0 - v2.0.1 refuses two that differ). quack is the
    submodule's pin (3bc63c0); duckdb carries no patch for it at v2.0.1, and `sync.py` copies the pin as it is into
    the embedded server.
  - **On a pin bump**: run the whole gate (`'test/sql/*'`, `make test-cpp`, the e2e); re-run spec 139's sweep of the
    expression-bearing fields of the parser's nodes (a field the rewriter does not walk is a gate bypass); regenerate
    the quack embed with `sync.py`; acl-otel (and hugr-node, which builds this acl) re-pin to the same duckdb the
    same day.
- **Dependencies**: the Flight door (built by default) takes Arrow Flight SQL, gRPC and OpenSSL from vcpkg, the
  scanners for the integration build too; nothing else. The **shared repository** `duckdb-ext-common` is a submodule
  pinned to a tag (spec 076): the audit contract (`contracts/acl_audit.hpp` + `acl_principal.hpp`, the same header
  acl-otel compiles), `contracts/acl_connection.hpp` (spec 078: the session a statement runs under, session open /
  close observers - tresor's) and the OIDC client core (`oidc/`, compiled from its source list under OUR namespace,
  `DUCKDB_EXT_COMMON_OIDC_NAMESPACE=acl`, so the names stay `duckdb::acl::oidc::...`; TLS by
  `DUCKDB_EXT_COMMON_OIDC_TLS` in the flight build). A change to a contract is a PR there first (its charter R4: any
  layout change bumps `CONTRACT_VERSION`), then a re-pin here.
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
  acl_parser_override.cpp    # the ACL prefix and the connections' grammars; exposes RegisterAclParser(...)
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
.claude/rules/               # each area's current state, loaded by its paths (see Where the detail lives)
design/                      # LOCAL, gitignored: numbered research topics NNN-topic/ (our scratch)
```

Internals live in `namespace duckdb::acl` (spec 004); only `AclExtension` sits directly in `duckdb`.
Each module exposes one seam (`RegisterAclParser`, `RegisterAclAdminFunctions`, `RewriteStatements`,
the `PolicyStore` types); TU-local code stays in anonymous namespaces.

## Commands

```sh
git submodule update --init --recursive
GEN=ninja make                      # release build of duckdb + the extension
build/release/test/unittest 'test/sql/*'         # the WHOLE suite (what CI runs; ~165 files with integration/)
ACL_FLIGHT_TESTS=1 build/release/test/unittest 'test/sql/*'   # ... with the files a door's build needs, else skipped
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
scripts/spec_index.py [--check]     # regenerate / check the spec index in specs/README.md
python3 scripts/ci/check_dev_docs.py # CLAUDE.md budget, .claude/rules paths, the index (CI's lint job)
```

CI builds the linux job with both flags, so the served round trip is exercised on every PR; the
macOS job builds neither and runs the plain suite.

Build outputs: CLI `build/release/duckdb`, loadable
`build/release/extension/acl/acl.duckdb_extension`, test binary `build/release/test/unittest`.
The extension registers no parser override (spec 200 stage 4b): every connection parses with its grammar `acl` (put on
as the connection opens, and again after a statement that cleared it), a bound one with `acl_bound`; DuckDB's
`allow_parser_override_extension` is no switch of acl's.

## Code style

- Follow DuckDB's conventions: tabs for indentation, ≤120 columns, `[u]int(8..64)_t` and `idx_t`,
  `unique_ptr`/`optional_ptr`/`reference`, never raw pointers or `const_cast`, braces always, short
  comments. Run `clang-format` (the repo `.clang-format`) before committing.
- Names: files `snake_case`, types `PascalCase`, functions `PascalCase`, variables `snake_case`.
- Prefer sqllogictest (`test/sql/*.test`) over C++ tests. Every feature lands with tests.
- A C++ test waits for a state, never for a time: `Eventually` and `TestClock` (`test/cpp/acl_test_clock.hpp`). A pause
  that "should be enough" fails on a slow runner.

## Key concepts

- **Two replacement forms**: RENAME (name → physical in place, writable) vs SUBQUERY (wrap a SELECT:
  projection/masks/computed columns/RLS/view SQL, read-only). The resolver picks per object.
- **Unstated caps = every data capability** (spec 012): a grant written without `CAPS` — or a driver
  row with NULL/empty caps — means `select, insert, update, delete, merge`, never `manage`; an
  explicit `'{}'` means none. An *object* grant that states nothing inherits the catalog grant's caps,
  so a refinement never widens by omission. The capabilities *outside* that default are explicit-only
  and never inherited: `create`/`drop` on a schema (spec 016/051), `temp` (spec 050), `explain`
  (spec 052), `secrets` (spec 082) and `trace` (spec 222) on the MAIN catalog grant, `lineage` (spec 129) on any catalog grant, `ingest`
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
  helpers, a secrets service's `act_for_sessions` - spec 092) is code and no grant re-opens it. Every admitted call
  is emitted **qualified** to its key (`system.main.lower(x)`), so a macro named like a builtin in a physical catalog
  cannot take a principal's call. Where categories live: functions.md.
- **State is per-instance**: `PolicyStore` reached via `PolicyStore::Of(db)` and `AclScalarInfo` (admin functions'
  `function_info`) — no process globals. Every `acl_*` scalar is registered through
  `MarkAclScalar` (fallible **and volatile**): a foldable side effect runs while the optimizer plans
  and may run again at execution; `test/sql/acl_scalar_stability.test` lists any function that forgot.
- **Names are canonical keys** (spec 116): every vcat / vname / path / phys string in C++ is a `NamePath` key (parts
  joined by `.`, a part quoted only when it holds `.` or `"`). Never split a key on `.` (`SplitHeadKey` / `SplitLeaf` /
  `KeyToQualified`; in SQL `KeyEqSql`, `KeyPrefixSql`, …); names compare with ONE ASCII fold (`KeyFoldSql`, never SQL
  `lower()`). Detail in catalog-store.md.
- **duckdb's grammar, never a scanner of ours** (specs 150, 193–196): every text acl reads - a statement, a policy text,
  a client's text, our own generated SQL - is read by duckdb's PEG rules, parser or tokenizer (`SqlTokens`); a reader of
  our own needs its reason in its spec. Detail in grammar.md.
- **No cache is the process's** (specs 189–191): what acl keeps is the instance's (the store, or its `ObjectCache` -
  the big caches weighed into duckdb's buffer pool), never a static; what stays process-wide is code and ports.
  Detail in pool.md.
- **`ACL NATIVE` is the break-glass** (spec 118): no policy veto there (passthrough only); a node's divergence is
  shown by the drift and the audit, never blocked.
- **acl's own parses** (spec 200): a parse acl makes while deciding or reading a text of its own runs under
  `AclParseGuard` - without it, a parse with the client's `ParserOptions` on a bound connection is decided as the
  principal's statement. Detail in grammar.md.
- **An event carries no secret** (spec 069): never a claim value, a handle, a token or statement text on an audit
  event, whoever emits it (`AuditReasonText`, `AuditIngest`; reasons ≤ 512 bytes). Detail in audit-lineage.md.

## Where the detail lives

Each area's current state - one paragraph per spec, its symbols and tests - is a file in `.claude/rules/`. Claude Code
loads a file by itself when a file its `paths:` names is read or edited; **read it yourself** before changing an area
when you work by grep, across areas (a review, a spec that touches several), or after a compaction. The specs
themselves: **[specs/README.md](specs/README.md)** (the index, generated by `scripts/spec_index.py`).

| Area | File |
| --- | --- |
| the prefix, the `acl` / `acl_bound` grammars, a door's bound connection, management rules and routing, the text readers | [grammar.md](.claude/rules/grammar.md) |
| the rewriter: read forms, grants over them, role union, columns and masks, guards, calls, a principal's views and DDL, types, versions, errors | [rewriter.md](.claude/rules/rewriter.md) |
| the policy store: catalog model and writers, references, check / repair, schema window, names, DDL records, write lock | [catalog-store.md](.claude/rules/catalog-store.md) |
| function gating: categories, grants, the never set, `duckdb_functions()` | [functions.md](.claude/rules/functions.md) |
| metadata listings: the principal's surfaces, physical readers, scale, unread sources, parity | [listings.md](.claude/rules/listings.md) |
| identity: JWT, issuers and clients, key documents and locations, native users | [identity.md](.claude/rules/identity.md) |
| sessions and the node: contract, lifetimes, settings, USE, resource groups and placement, scripts, moves, drain | [sessions.md](.claude/rules/sessions.md) |
| the Flight SQL door | [flight-door.md](.claude/rules/flight-door.md) |
| the quack door (the embedded server, `sync.py`) | [quack-door.md](.claude/rules/quack-door.md) |
| the TDS door (duckdb-tsql built in) | [tds-door.md](.claude/rules/tds-door.md) |
| memory: the buffer pool and the object cache | [pool.md](.claude/rules/pool.md) |
| administration: scopes, the `platform` catalog, the one authorizer, secrets, node and cluster management | [platform.md](.claude/rules/platform.md) |
| audit, the execution profile, the acl_connection contract, lineage, a client's trace | [audit-lineage.md](.claude/rules/audit-lineage.md) |

The user docs are `website/docs/*.md` (management SQL: `management-sql.md`); a feature edits its page there too.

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
2. Implement with tests (sqllogictest in `test/sql/` first); keep the spec updated; set its status to `implemented`
   when done; run `scripts/spec_index.py` (the index in specs/README.md).
3. Write the current state where the next session reads it: a paragraph `**Spec NNN — <title>**: …` in its area's
   `.claude/rules/<area>.md` - what holds now, the symbols and the tests, never how it got there (that is the spec's). A
   later spec edits the paragraphs it changes instead of adding a "since"; a superseded spec's paragraph goes. A new
   area is a new file with its `paths:`, and a row in the table above.
4. **This file stays small** (CI's `scripts/ci/check_dev_docs.py`: ≤ 300 lines / 24 KB, a rules file ≤ 36,000
   characters, every `paths:` pattern matching a file, the index current): only what every session needs - the pin's
   API rules, the commands, the cross-cutting invariants. A spec does not add a paragraph here.
5. Reference the spec in the commit/PR.

Keep specs short and honest. When a decision changes, update the spec or supersede it with a new one.
`design/` (gitignored) is our scratch space for the research behind a spec. Contributions: the DCO check
(`.github/workflows/dco.yml`, `CONTRIBUTING.md`) fails an outside PR whose commits lack `Signed-off-by`; the
maintainer's and bots' PRs are exempt.

## Documentation for users

Which text to update and when (docs site, changelog, the page on hugr-lab.com/extensions) is in the skill
`extension-docs:extension-docs`. Use it before a pull request that changes what users see and before a release. If you do
not have it, ask the user to install it:
`claude plugin marketplace add hugr-lab/extensions && claude plugin install extension-docs@hugr-lab`

## Gateways and doors

Deployment invariant: **only a gateway or a door connects to DuckDB** (website/docs/concepts.md). A gateway verifies
the caller itself and prefixes each statement (`ACL ROLE` / `ACL TOKEN` / `ACL ADMIN`, one statement each) or binds a
connection of its own per user (`acl_bind_role`); a door - the built-in Flight SQL server, the embedded quack server -
verifies a client's token once, opens a session and binds the connection it serves that client on to it (spec 200). A
statement with no prefix on a connection nobody bound is DuckDB's own: the operator's.
