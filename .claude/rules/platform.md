---
paths:
  - "src/acl_platform.cpp"
  - "src/acl_platform_rights.cpp"
  - "src/acl_platform_sources.cpp"
  - "src/acl_admin_sql.cpp"
  - "src/acl_mgmt_answer.cpp"
  - "src/acl_admin_functions.cpp"
  - "src/include/acl_platform.hpp"
  - "src/include/acl_admin_sql.hpp"
  - "src/include/acl_mgmt_answer.hpp"
  - "test/sql/**/platform_*.test"
  - "test/sql/**/acl_admin_*.test"
  - "test/sql/**/acl_observe.test"
  - "test/sql/**/acl_secrets.test"
  - "test/sql/**/acl_created_by.test"
  - "test/sql/**/node_operate.test"
  - "test/cpp/test_acl_view_as.cpp"
  - "test/cpp/test_acl_mgmt_answer.cpp"
  - "test/cpp/test_acl_partial_sources.cpp"
  - "test/cpp/test_acl_lazy_sources.cpp"
  - "test/cpp/test_acl_secrets.cpp"
  - "test/cpp/test_acl_params_passthrough.cpp"
  - "test/sql/**/acl_source_gate_*.test"
---

# Administration: scopes, the platform catalog, the one authorizer, node and cluster management

Who may administer what and how it is judged: admin scopes and bundles, the `platform` catalog's views and functions,
`AuthorizeMgmt` and its gates (bodies, sources, role targets), management answers, secrets through the ACL, observe /
operate / cluster, maintenance forms and view-as, the platform part's seams (hugr-node).

**Spec 009**: administering the ACL is a granted capability — `acl_grant_admin(role, 'manage'|'passthrough'[, vcat])` /
`acl_revoke_admin(role)` (or `ACL ADMIN GRANT|REVOKE ADMIN …`), used through the marker the client writes after the
principal prefix: `ACL <mgmt>` (manage the ACL) or `ACL NATIVE <sql>` (plain SQL outside the virtual catalog —
passthrough only); a bare query stays in the virtual catalog. `ALTER VIRTUAL …` / `ALTER ROLE|ISSUER|GRANT …` change
existing objects (missing target = error). `ACL ADMIN …` is the gateway's anonymous form and needs
`acl_allow_anonymous_admin` once a policy source is enabled.

**Spec 082 — secrets through the ACL** (tresor spec 009's acl side): the node's secrets live in an attached catalog of
type `tresor`, never its own secret manager. Under the explicit `secrets` capability of the MAIN grant (never implied,
not by `manage` either): `ACL GRANT|REVOKE SECRET n TO|FROM ROLE|GROUP p [FROM|IN c]` (rules since spec 150 3g-2a)
compiles in `Prefixed` (ahead of the admin-scope check) to `c.main.grant_secret('n','role:p',['use'])` /
`revoke_secret`; `CREATE [PERSISTENT] SECRET` / `DROP SECRET` are retargeted to the service (`TEMPORARY` refused,
parameters constants only - duckdb evaluates calls there on the node; spec 270: no `PROVIDER credential_chain`, which
finds the node's credentials, `RefuseNodeCredentials`). `PolicyStore::SecretService(named)` picks the
catalog (named, else the one attached; none/several refused with what to write) from the instance the store keeps since
load. A direct `corp.whoami()` is the function gate's (a category the operator grants); `whoami` is never only as the
system catalog's (quack's), and the resolver reads `x.f` as `x.main.f` when x is no schema.

**Spec 093 — the cluster profile** (since spec 127 the code is hugr-node's - `hugr-lab/hugr-node`, BUSL, which builds
this acl into the platform node's `hugr_node`; what follows describes it there, and the tables stay in acl's schema):
the shared part of every node's bootstrap, in the policy catalog as desired state (`cluster_items` + `cluster_deps`,
schema v16, its own `config_version`; no history - who changed what is the audit's, the previous state the
orchestrator's). `ACL CLUSTER INSTALL|UPDATE| REMOVE EXTENSION / ATTACH / DETACH / SET / RESET … [IN GROUP g]` (the
`cluster` bundle, spec 118; a cluster node only - a standalone one refuses the writes) compiles to `acl_cluster_*`
(`acl_cluster.cpp`, seam `RegisterAclCluster`): check, write + bump in one transaction (`WriteWithReads(…,
"config_version", before_commit)`), apply a hot change on this node before the commit (a failure rolls the write back).
Never a credential (keys linted in the path and options, a SECRET required for postgres/mysql/mssql), never the
hardening settings, extensions only from a trusted repository (`LOAD … FROM <repo>` - duckdb installs them under
`repositories/<repo>/`; an item is a version and a repository, its integrity the repository's signature), sources
ordered by `DEPENDS ON`, DETACH refused while a dependent (CASCADE) or the policy (FORCE) reads through it. Audit:
object `<kind>:<name>`, capability `cluster`, never the spec. `acl_cluster_items([group])`, `acl_cluster_version()`.

**Spec 097 — the `observe` scope**: a global admin scope (`GRANT ADMIN observe`; since spec 117 the scopes are a SET of
bundles - `AdminRights::MayAdminister()`, never an order) that reads the load report and `/metrics` and administers
nothing; `AdminRights::observe` = an observe row, or passthrough, or an unrestricted manage (a catalog-scoped manage is
not the node's). `GET /metrics`, `GET /.well-known/acl-node` and the Flight Handshake `node-load` answer
`ObserveAuthorize` (`acl_node_load.{hpp,cpp}`): `Authorization: Bearer <jwt>` verified like a session's, then the cached
rights - 404 off / 401 + `WWW-Authenticate` / 403 / 503 (source), Flight `NotImplemented` / `Unauthenticated` /
`Unauthorized` / `Unavailable` (a `policy_error` is the node's: 503, never 401); a `door` event `observe_<surface>` per
read (principal-less refusals recorded in their own denial bucket `door:<door>:observe`; an unnoted failure that is not
`acl_rewrite: token rejected` is a 503; reads counted: `acl.door.observe`). `acl_observe_unauthenticated` (GLOBAL,
default off, never a cluster profile item) is the operator's opt-out; the report says `"observe": "token" | "open"`. An
observe role is privileged (spec 095: reached only through a client's own mapping). An unknown scope in `admins` grants
nothing (`TryParseAdminScope`) but keeps the role privileged (`AdminRights::unknown_scope`); an `observe` row scoped to
a catalog grants nothing. Nodes running `acl_otel` push the same metrics over OTLP.

**Spec 117 — the `platform` catalog**: a synthesized system catalog (`acl_platform.{hpp,cpp}`, the reserved name -
`IsPlatformCatalog`, refused in `CatalogKey` / `CatalogCreate` / the authorizer / a driver's role_catalogs, `USE
platform`; the v21 step refuses one) answering an admin without `ACL NATIVE`: VIEWS `platform.[main.]<v>` (the registry
`PlatformViews()`: typed columns - caps STRUCT via `acl_platform_caps`, lists via `acl_platform_list`, a client's
REQUIRE / ATTRIBUTES as LIST(STRUCT), a cluster spec MAP; SQL over the policy tables, rows narrowed for a catalog admin
by `KeyFoldSql` IN its catalogs; the node views read typed `acl_platform_*` table functions) substituted in the
rewriter's BASE_TABLE before `Key()`; FUNCTIONS `platform.<op>` (`PlatformFunctions()`: the acl_* target, params with
`authz` / fallback, arities, the right) compiled by `CompilePlatformCall` ONLY at the top level (`SELECT f(…)` one item,
no FROM/WHERE/CTE/modifiers, or `CALL f(…)`; named args; a `?` where authz is refused; the statement's parameter map
carried over) in the override, refused anywhere else by the rewriter; read functions `check_catalog([c])` /
`console_info()` in FROM. **ONE authorizer**: `AuthorizeMgmt` / `AuthorizeAdminCall` judge every compiled call - grammar
or call - by its `PlatformRight` (CATALOG / POLICY / HANDS_OUT / ESCALATES / INFRASTRUCTURE / OPERATE / OPEN); OPERATE
is spec 118's `operate` bundle, INFRASTRUCTURE and the cluster views (`PlatformViewClass::CLUSTER`) its `cluster`
bundle, and no definition may name the policy store's own tables (`RequireNotPolicyStore`), nor may a non-passthrough
map a claim to a privileged role, repoint an issuer / client behind such a mapping or give a mapped role a catalog's
manage (`AuthorizeRoleTargets`); every stored body (view, template, alias, RLS, mask, a grant's policy) is judged by its
AUTHOR's function gate at write (`AuthorizeBodies`, `WalkBodyCalls`; the check's `body_function_denied` for older ones).
Steps' key columns are ACL_KEY_TEXT (gen_schema, the runner). Rights: `AdminRights` is a SET (`passthrough`,
`unrestricted_manage` = policy, `observe`, `operate`, `cluster`, `catalogs`, `platform` point grants `<kind>:<object>`
-> allowed; `MayAdminister()`, `Policy()`, `Privileged()` - spec 095's privileged roles include any point grant);
`platform_grants(role, object, kind, allowed)` written only by passthrough (`GRANT|DENY|REVOKE VIEW|FUNCTION
platform.x`, `acl_grant_platform` / `acl_revoke_platform`), never to '' nor on ESCALATES/INFRASTRUCTURE/OPEN; a deny
wins over a bundle, not passthrough. `admins` keyed `(role, scope, vcat)` (v21, min_reader 21), spec 009's rows read as
bundles, nothing rewritten. Under a principal prefix the grammar needs no marker (`StartsWithMgmt`, each statement's
head on duckdb's tokens); a batch mixing management and queries is refused (`BatchHasMgmtStatement`); `NoteManagement`
gives each compiled call its text hash. Listings: `PlatformListingCtes` (pobjects/pcolumns) joined into
`MetadataListingSql`, `PlatformFunctionRows` into duckdb_functions / acl_function_columns - absent on the quack door
(`SessionDoorOf`). Flight: a management statement / call is a command (runs at GetFlightInfo), a retained result is read
from the handle. The view comment and the stored catalog / schema comments reach the listings. Tests:
`platform_{views,calls,rights,markerless,reserved,memory}.test`, `test_acl_session.cpp` /
`test_acl_params_passthrough.cpp`, `test/e2e/flight/admin.sh`, the door e2e.

**Spec 118 — node and cluster management**: the `operate` bundle (`AdminScope::OPERATE`, `AdminRights::operate`;
observe + the node's runtime, implied by passthrough, a point grant on one operation stands in) - `KILL SESSION '<id>'`, `SET
SESSION '<id>' AUDIT LEVEL …|DEFAULT` (a single-quoted id - duckdb's `SET SESSION <setting>` is never captured),
`PROFILE SESSION`, `DRAIN NODE`, `RESUME NODE`, compiled to `acl_session_kill` / `acl_session_audit_level` /
`acl_session_profile` / `acl_drain` / `acl_resume` (`platform.kill_session`, `session_audit_level`, `drain`, `resume`);
`MIGRATE POLICY CATALOG <db>[.<schema>]` → `acl_migrate_catalog`, ESCALATES (passthrough). `platform.audit_events`
(observe) is the ring. **`ACL NATIVE` is the unrestricted break-glass**: nothing is refused there - a node's divergence
is shown (118.2's drift, the audit), never blocked. A standalone node with NO secrets service attached keeps a
principal's `CREATE / DROP SECRET` (naming no storage) itself by duckdb's rule (`PERSISTENT` to its files, else memory;
`LocalSecrets` in the rewriter). The cluster DETACH counts a virtual view whose `view_sql` names the source as a
qualifier (`SqlNamesSource`, text: over-reading blocks, FORCE answers; macro bodies too). 118.2:
`PolicyStore::ClusterNode()` (`NodeTraits::cluster_node`, the platform part's): an open node (this build) is
standalone - no profile, local secrets; hugr-node's `hugr_node` is a cluster node by construction (a cluster may be one node) -
secrets only in its service. The `cluster` bundle (`AdminScope::CLUSTER`, `AdminRights::cluster` ⊇ operate ⊇ observe;
passthrough implies it) = INFRASTRUCTURE and the CLUSTER views, never a point grant; its settings an allowlist of
resources and tuning (`ClusterBundleMaySet` - the rest passthrough's); the node's trust settings are HARDENING.
`platform.drift` (`acl_platform_drift()`, `PolicyStore::ClusterDrift`): per database / loaded extension / profiled
setting a state same | differs | node_only | profile_only | bootstrap; showing only. 118.3 (`acl_platform_sources.cpp`):
`platform.attached.<alias>.<schema>` - the sources' metadata (not the policy db, not a tresor) as nested schemas of
platform in every listing (`pobjects` / `pcolumns` carry `path` and `type`; schema rows have a NULL vname), read per
database by `acl_platform_attached[_columns]([sources])`; a read of it refused. `GRANT | REVOKE SOURCE <db>[.<schema>]
TO|FROM ROLE r` → `acl_grant_source` / `acl_revoke_source` (HANDS_OUT; platform_grants kind `source`).
`AuthorizeSources` (beside AuthorizeBodies): a principal that is not policy / passthrough (cluster included) stores a
physical name or a body (incl. column expressions, REMAP, ALTER … SET PHYS) reading a table only inside its granted
sources (GetTableNames - names as written, the alias cut); hidden databases and one failing source drop out of the tree;
nothing built is taken back.

**Spec 120 — maintenance**: the missing forms - `ALTER ROLE r SET COMMENT` (`acl_comment_role`; a re-define keeps the
comment), `REVOKE TABLE|VIEW|OBJECT c.n FROM ROLE r` (`acl_revoke_object`, HANDS_OUT), `ALTER VIRTUAL REFERENCE c.n SET
COMMENT|CARDINALITY|OPTIONAL` + `COMMENT ON VIRTUAL REFERENCE` (`acl_alter_reference`), `ALTER RESOURCE GROUP g SET
(limits) | SET COMMENT` (`acl_alter_resource_group` fields `limits` / `comment`, only the named limits change), `ALTER
FUNCTION CATEGORY c SET COMMENT` (`acl_comment_function_category`, it must exist); no ALTER MAP (a mapping is its key).
`CatalogBackend::WriteWithReads` emits the `written` policy event like `Write`. **120.2** (`acl_platform_rights.cpp`):
`platform.effective_rights(role, catalog[, object])` (CATALOG; the catalog argument a KEY - `CatalogKey`, as the
authorizer reads it) - per table / view / live alias / granted object under an alias: the deciding level from
`CatalogBackend::GrantDecision` (the resolver's own CapsExpr terms, never a re-read), caps, MAIN (= unique_main), RLS /
writable / refusal from `ResolveTable(Principal{roles: {r}})`, columns from the role's own `columns` listing, masks as
its grants state them; `platform.exposures(source[, schema[, object]])` (POLICY) - relations, live aliases, and every
stored body that NAMES it (view, template, computed column, a relation's or a grant's RLS / mask - parsed, never bound,
`BodyTables`; `t` / `x.t` completed by the default database / schema), per role of the catalog. **120.3** - view-as:
`SET SESSION VIEW AS ROLE 'r'` / `RESET SESSION VIEW AS` (or `platform.view_as(r)`, POLICY) compile to
`acl_session_view_as(role)`, which acts on the session the statement runs under (its AclConnection - no session
argument, so never another's) and keeps the role on the session record (`Session::view_as`, never the Principal
contract); the override (`ViewAsOf`) then rewrites the session's queries as `ACL ROLE "r"` would (`VerifyPrincipal`),
refuses management (but the view-as calls), secrets and NATIVE, and audits the real principal (`detail = view_as`); the
rewriter's `metadata_only` refuses every statement but SELECT / PRAGMA / SET / transaction / CALL and, outside a
DESCRIBE, every object read, table function (but the metadata surfaces) and virtual scalar, plus SUMMARIZE; a function
outside `system` (GateFunction), USE, temps. Below passthrough a role holding administration may not be viewed
(AuthorizeRoleTargets), and `ViewAsOf` re-judges every batch (a lost right ends the mode); the decision is passed to
`RewriteStatements(…, metadata_only)`. Flight reservations carry the mode (owner suffix, `FlightDoorState::Owns`). Fails
closed (addendum): a Flight call may declare the mode (`x-acl-view-as`, `DeclaredViewAs` - a re-seated session is in it
again; the driver's `acl.viewAs`); one judgment `ViewAsRefusal`; a SET-only cookie whose session ended in the mode
(`view_as_ended`), a swap and a per-call SET are refused; a lost right refuses the batch; `view_as` is the policy
bundle's alone (no GRANT by name). Tests `test/cpp/test_acl_view_as.cpp`, `test/e2e/flight/admin.sh`. **120.5** - schema
v22 (min_reader 21): `created_by` + `created_roles` on relations / schemas / functions / references; `AuthorScope`
(acl_door_common) around the creating admin functions takes the author from the decision's note (`StatementAuthor` /
`AuthorOf`: `<iss>|<sub>` or the role; NULL operator / anonymous) - a principal's own CREATE names it in the rewriter's
follow-up (`acl_register_*`'s last argument); a redefinition keeps `created_by`, while `created_roles` is the CURRENT
definition's writer when the source gate bound it (administers, below policy - `\x1f` joined), NULL otherwise
(`CreatedByLit`). The gate also judges `acl_refresh_schema_objects` (by the expansion's origin). `acl_check_catalog`
adds `source_not_granted` (`PolicyStore::SourcesNotGranted`). A parse nested in a decision (the source gate's probe)
must leave no boundary in front of the batch's notes, or the definition runs noteless (`PushProfileNote` drops it).

**Spec 122 — check a grant before writing it**: `platform.check_grant(role, catalog, object, rls, columns[, caps])`
(`acl_check_grant`, HANDS_OUT) answers what the write would say - `(item, name, type, status, message)`: the object, the
RLS bound, the caps, the list's stored form, each column the role would read with its exposed type and mask - and writes
nothing. One plan with the write (`PlanObjectGrant`, `CatalogCheckObjectCaps`); its bodies pass `AuthorizeBodies`, which
the read-function path now runs. For acl-clients 008's grant editor.

**Spec 125 — before the split** (the open node vs the platform's `hugr_node`): `console_info` says `deployment` and
`scopes` (`GrantableAdminScopes()`), and a standalone node does not offer `drift` or the profile's writes. The plugin
reads both instead of guessing.

**Spec 126 — the split's seams**: the platform part (hugr-node) plugs in through registration points -
`RegisterPlatformView/Function` (a view's `body`, a function's argument `rule`), `RegisterMgmtRules`
(`acl_mgmt_rules.hpp`), `RegisterAdminScope(CLUSTER)`, and `PolicyStore::NodeTraits` (`cluster_node`, node group, group
known, profile version, partial / lazy sources, the management note). **Spec 127** moved it, with its history and tests,
to `hugr-lab/hugr-node`: that repository builds this acl in (`acl_sources.cmake`, `LoadAclCore`, `ACL_EMBEDDED`) as one
extension, `hugr_node`, and registers its part; this repository is the open node (tag `pre-platform-split` = the last
state with the part in).

**Spec 138 — the source gate judges what a body names, by catalog entry** (catalog admins only; the virtual catalog is a
facade - a right on a view / table function is enough, what it reads inside is the constructor's): `BodyReferences`
(acl_platform_rights.cpp - a CTE-scoped walk of the body's parse: a one-part name that is a CTE of ITS scope is left
out) + `ResolvedReference` (acl_platform_sources.cpp - `Binder::BindTableName` + `Catalog::GetEntry`, the binder's own
reading) replace `GetTableNames` in AuthorizeSources' body loop (which kept the "must bind" probe): a physical view is
judged by its own database (name extraction never recorded a view), `t` alone by the default database, a name of no
object (a replacement-scan file) is refused. `acl_check_catalog`'s `source_not_granted` reads bodies the same way;
`RequireNotPolicyStore` adds the entry check beside its text and GetTableNames ones (a policy store in a non-`main`
default schema).

**Spec 152 — the role-target authorizer reads as the store does**: `AuthorizeRoleTargets` compares issuer / client names
case-insensitively (`ALTER ISSUER KC` is kc), and judges a batch with its own `acl_map_role` targets and catalog
`manage` grants, in either order (`MAP … TO ROLE r; GRANT … manage TO r` passed together). A role argument is never `''`
(`RoleArg`, every writer and revoke; only a function grant's `''` = every role), and an issuer / client spec JSON names
a property once and the attributes in one spelling. Judged when decided (a prepared statement executes as decided - a
known limit). Test `platform_review.test`.

**Spec 264 — a definition's names stay names, its body is judged whole**: every check of a stored body walks duckdb's
tree by one walk (`acl_body_walk.hpp`: `VisitBodyNode`, `VisitRefExpressions`) - a PIVOT's `FOR` / `IN`, `USING KEY`, `AT`,
NEAREST included; a kind of node it does not know throws, so a pin bump adds the new one there. A definition is probed
on a `ProbeConnection` (`acl_probe.hpp`): one SELECT, and every `MarkAclScalar` function refuses under its mark - never a
plain `Connection` for a text an author wrote. SQL over a stored name is `NamePath::KeyToSql(key)`. `AuthorizeBodies`
refuses a function its author holds `AS USER`. `set_ / drop_source_cache_reset` are `PolicyBundleOnly`; a `passthrough` row with a catalog
grants nothing. A type a body names is judged as a table (`WalkBodyCalls`' second callback, `judge_type`); a name of a
database not attached needs a grant of the whole database; `acl_check_catalog`'s second argument is `AuthorizeSources`'
(the caller's sources: others' unrecorded objects are counted, not named); a right to a policy set given to a role a
mapping or a native user reaches is passthrough's, as `manage` is (`AuthorizeRoleTargets`). Tests
`acl_names_and_bodies.test`, `acl_rights_and_sources.test`.

**Spec 278 — a stored body calls what it was judged by**: `InstantiateSelect` / `InstantiateExpr` write a template's bare
(or `main.`) call of a system function whole when they parse it (`SystemCalls`, acl_policy.cpp), its column names kept
(`KeepItemNames`); a principal's own view is parsed with `principals` and left to the rewriter. `AuthorizeBodies` refuses
`x.f()` (write `f(x)`) and a bare name of a function that is not the system's (write its key). `TextTypes` /
`NamedAggregate` / a PIVOT's enum: what the live gate judges by text, a body's check does too - a new function of that
kind goes into both. A `platform` call is judged by the names as it reads them (`SpellCatalog`, `SpellName`). Tests
`acl_bodies_calls.test`, `acl_names_and_bodies.test`.

**Spec 160 — a policy's tables are written whole**: `QualifyBodies` (acl_platform.cpp, before the authorizers) has
`QualifiedBodyTables` (acl_platform_rights.cpp) rewrite each table a stored body names (RLS, mask, computed column, view
SQL, template - `BodiesOf`) to its entry's `<db>.<schema>.<table>` (`ResolvedReference`, the binder's reading), at the
name's location, the rest as written - so a principal's CTE or temp table never stands in for it. Stored rows are the
check's `body_table_unqualified`. Test `acl_policy_tables_qualified.test`.

**Spec 176 — a node with part of the sources writes no policy** (hugr-node spec 035): `NodeTraits::partial_sources` (the
platform part's) names the group whose declared source set is all the node attaches; there every management call but
OPERATE / OPEN / view-as (`RefuseWritesOnPartialNode`, beside `AuthorizeMgmt`; the trait read only for a batch that
writes) and `platform.check_catalog` / `check_grant` are refused, naming where to run them; a principal's DDL record
stays. Test `test_acl_partial_sources.cpp`.

**Spec 177 — a source attached on demand** (hugr-node spec 035 stage 2): `NodeTraits::lazy_sources` (the aliases the
platform part keeps `LAZY`) and `attach_on_demand(alias)` (attach if not attached, note the use; throws the source's
error class). While there are any, the rewrite attaches the lazy ones a statement reads before it binds (`NoteDatabase`,
`source_error` on failure): each physical name it resolves (`NotePhysical`), the rewritten statement walked by
`StatementDatabases` (tables of two parts or more, an INSERT's node name, a CREATE / DROP / ALTER target, EXPLAIN) and
its guards - a policy text's tables included, a principal's own names being virtual; the principal text and the profile
note keep them and `QueryBegin` asks again (a prepared statement, a source idle since); an authorized management call
that probes the sources wakes the lazy sources it may probe before its bodies are (`WakeLazySourcesForCalls`, spec 232:
those an argument contains by name, and those the grant's object - else anything in the call's catalog - reads,
`SourcesRead`; every one where that cannot be told), and `acl_check_catalog` / `acl_check_grant` wake every one
themselves; a listing never wakes one. Test `test_acl_lazy_sources.cpp`.

**Spec 232 — the platform hears what a policy version changed**: `NodeTraits::policy_adopted(changes, everything)`, called
once `EnsureFresh` adopted a later version, outside the lock: the `policy_changes` rows it read (`PolicyTouched`), or
`everything` where acl flushes every cache. The hook notes and returns. `EachSourceReader` is the one reader of what
in the policy reads a source (`acl_reached_sources`, `SourcesRead`); an asked source is a database whether attached or
not. `ReachDecider` asks `GrantDecisions` once per what a role's own rows (object, deepest schema, catalog) say, never a
name at a time. Tests `test_acl_policy_version_writes.cpp`, `test_acl_lazy_sources.cpp`, `test_acl_reached_sources.cpp`.

**Spec 210 — a client attaches the lazy sources behind a catalog**: `attach_lazy_sources('<catalog>')` (a scalar of
acl's, no `acl_` name - those are never a principal's; in the `node` category, granted by name). Under a principal the
rewrite answers it (`AclRewriter::AttachLazySourcesNow`, after the gate): a constant catalog name, the databases the
catalog's alias-form relations and live schema aliases are over (`PolicyStore::CatalogSourceDatabases`: `relations.phys`
/ `schemas.phys_path`, by their first part; none unless the principal holds `select` on the catalog -
`PrincipalCatalogsWithCap`), each kept lazy attached through `NoteDatabase`; the call becomes the constant `'<n> lazy
source(s) attached'` (never a name). The operator's own call (`AttachLazySourcesFunc`) attaches every lazy source of
the catalog. Test `test_acl_lazy_sources.cpp` (spec 210 scenario).

**Spec 179 — what a management statement answers**: every compiled management statement and top-level `platform.<op>(…)`
call answers `(ok BOOLEAN, message VARCHAR)` - wrapped after every authorizer (`AnswerManagement`, acl_mgmt_answer.cpp)
into `SELECT __acl_answer.* FROM (SELECT acl_answer('<fn>', acl_<fn>(…), <args>…) AS __acl_answer)` (never `unnest(…)`:
one struct_extract per field ran the call per field). `ManagementAnswer`: a BOOLEAN is ok (a false in the form's words),
a count / a text the message, a STRUCT keeps its fields after the pair; `NodeTraits::management_note(context, fn, args)`
adds the platform part's note after a call that succeeded. A table call, a direct `acl_*` call and the secrets service's
calls answer as before. On Flight a management statement runs at GetFlightInfo and its prepared form announces the
answer's schema (`KindOfClientStatement`; JDBC takes an empty one for an update). Tests `test_acl_mgmt_answer.cpp`, e2e
`admin.sh`.

**Spec 215 — platform.source_cache_resets**: what spec 214's reset runs, per (database, level) - every source the
answering node has attached (`SourceDatabases`, as `platform.attached`: not system / temp / hidden, not the policy
store, not a tresor) and every database with a binding of its own not attached here (a binding naming an attached
non-source is never listed); columns `database`, `type` (`GetCatalogType()`, NULL when not attached here), `attached`,
`level`, `sql` (the binding - `NONE` shown `''` - else `acl_detail::DefaultSourceReset`, '' where none; a database not
attached has no type: its unset levels ''), `origin` (`set` / `default`). Read through the operator's table function
`acl_source_cache_resets()` (acl_platform_sources.cpp; the bindings by `CatalogBackend::SourceResetBindings`, shared
with `RunSourceResets`, folded so a binding in another case is the attached catalog's) by `SourceCacheResetsBody`
(acl_platform.cpp, special-cased in `PlatformViewSql`): `PlatformViewClass::CATALOG` - the policy bundle reads `sql`, a
point grant every row with `sql` NULL, a catalog admin the databases its catalogs are over (`CatalogSourceDatabases`)
with `sql` NULL. Node-local: a console reads it from a node of the group whose catalogs it shows; in memory mode /
behind a driver the defaults only, and a catalog admin behind a driver none (`CatalogSourceDatabases` answers nothing in
function mode). Tests `platform_source_cache_resets.test`, the defaults in integration `acl_sqlserver.test` /
`acl_postgres.test` / `acl_mysql.test`.
