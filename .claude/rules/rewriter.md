---
paths:
  - "src/acl_rewriter.cpp"
  - "src/include/acl_rewriter.hpp"
  - "src/acl_types.cpp"
  - "src/include/acl_types.hpp"
  - "src/acl_versions.cpp"
  - "src/include/acl_versions.hpp"
  - "src/include/acl_grant_columns.hpp"
  - "src/acl_profile.cpp"
  - "test/sql/**/acl_principal_view_*.test"
  - "test/sql/**/acl_cte_scope.test"
  - "test/sql/**/acl_no_column_at_query.test"
  - "test/sql/**/acl_policy_own_source.test"
  - "test/sql/**/acl_policy_tables_qualified.test"
  - "test/sql/**/acl_call_*.test"
  - "test/sql/**/acl_carrier_names.test"
  - "test/sql/**/acl_versioned_tables.test"
  - "test/sql/**/acl_object_list_star*.test"
  - "test/sql/**/acl_dml_*.test"
  - "test/sql/**/acl_empty_grant_projection.test"
  - "test/sql/**/acl_capability_union.test"
  - "test/sql/**/acl_role_union_audit.test"
  - "test/sql/**/acl_principal_errors.test"
  - "test/sql/**/acl_types.test"
  - "test/sql/**/acl_nearest_and_at.test"
  - "test/sql/**/acl_ddl*.test"
  - "test/sql/**/acl_guard_marker.test"
  - "test/sql/**/acl_grant_*.test"
  - "test/sql/**/acl_view_call_probes.test"
  - "test/sql/**/acl_write_check.test"
  - "test/cpp/test_acl_principal_errors.cpp"
  - "src/acl_policy_catalog.cpp"
  - "src/include/acl_policy_catalog.hpp"
  - "src/acl_catalog_admin.cpp"
  - "test/sql/**/acl_set_operations.test"
  - "test/sql/**/acl_create_view.test"
  - "test/sql/**/acl_column_*.test"
  - "test/sql/**/acl_multi_relation_writes.test"
  - "test/sql/**/acl_bare_names_writable.test"
  - "test/sql/**/acl_expression_positions.test"
  - "test/sql/**/acl_struct_fields.test"
  - "test/sql/**/acl_interleave.test"
  - "test/sql/**/acl_columns_*.test"
---

# The rewriter: reads, writes, columns, masks, guards, types, versions

What the AST walker does to a principal's statement before bind: the read forms and the grants over them, the role
union, column tests and masks, write guards and the policy reads bound alone, calls and their arguments, a principal's
views and DDL, types, time travel, the principal's errors.

**Spec 099 — types under the ACL**: under a principal only the system catalog's types can be named (`GateTypeExpression`
in the rewriter: casts, `TYPE` expressions, a created table's column types, DEFAULT/generated/CHECK; another catalog's
or schema's type is `type_denied` before bind, a leaf builtin is emitted `system.main.<t>`, the constructors stay bare);
`duckdb_types()` is the system catalog's rows only. What a column is EXPOSED as: `acl_alias_types` (base|keep, default
base - an extension alias like `MSSQL_VARCHAR(n)` as its base type, else a quack client without that extension fails its
whole ATTACH) and `acl_enum_types` (keep|varchar, default keep), GLOBAL, cluster-profile items, overridden per object by
`ALTER VIRTUAL TABLE|VIEW c.t SET TYPES (aliases = …, enums = …)` (`relations.alias_types/enum_types`, NULL = the
node's; schema v19). The source's types are FACTS probed where the object is written / ANALYZEd (`relation_types`: per
column the three exposed spellings, `TypeFactStatements` / `ExposedType` in `acl_types.{hpp,cpp}`); `LookupRelation`
turns them into `TablePolicy::casts`, and the read is `ReadFrom()` = `FROM (SELECT * REPLACE (CAST(c AS t) AS c) FROM
phys WHERE rls) AS <leaf>` - the cast sits ABOVE the row filter (an ENUM orders by position, a VARCHAR lexically:
predicates read physical values, projection and masks the exposed ones; a view's casts go above its grant's filter in
ApplyGrantPolicy); filters push through the cast (measured on SQL Server), writes keep `phys`; the ResolveTable cache
key carries the node settings. A type written as text is gated too: `from_json[_strict]` / `json_transform[_strict]`
need a constant structure whose every type passes the gate (`GateTypeTextArguments`), and a bare name the system catalog
lacks is refused by us (`PolicyStore::SystemTypeExists`), never by the binder's "Did you mean". Every listing passes
`data_type` through `acl_exposed_type(text, strip, enums)` (in the never set - it binds a type by name) with the same
effective flags. Not cast: live schema aliases, table functions, the memory store. `acl_check_catalog` adds
`types_stale`, `enum_domain_exposed`, `types_incompatible` (an entry or a mask that does not bind over the exposed type)
and `types_mismatch` (an entry that makes a type of its own). e2e: `test/e2e/door/types.sh` (a quack client without
mssql reads an mssql table), Flight run.sh.

**Spec 113 — dbt's own statements**: DDL names are `[<vcat>.]<schema path>.<object>` - `CatalogBackend::DdlTarget` reads
the first part as a catalog the principal holds a grant on, else the whole name as a path in the MAIN catalog; the home
is the object's own parent schema (nested), a name both readings fit is refused as ambiguous, and `DdlTarget::vname` is
the object's name inside its catalog. A DDL name part with a dot is refused. `CREATE SCHEMA IF NOT EXISTS` on a held
schema (with a capability) is a no-op (`HeldSchema`); a batch of no-ops answers one empty SELECT. `ALTER TABLE|VIEW …
RENAME TO` in the same home at `create` + `drop` (`RewriteAlterStatement` → `acl_rename_relation`): not onto a record,
not an object carrying the operator's declarations (`CatalogRelationDeclared`), not a record declared over another
object; the record moves back at the client's ROLLBACK (`RecordUndo`, spec 154). DROP's CASCADE is taken off. Every
other ALTER stays refused. dbt-duckdb's introspection reads `system.information_schema.<view>` /
`system.main.duckdb_<view>`: `MetadataSurfaceOf` takes them as their bare surfaces; `duckdb_indexes()` /
`duckdb_constraints()` (its materializations' reads of the table they replace) answer empty in duckdb's shape
(`MetadataListing`).

**Spec 139 — NEAREST and AT expressions are walked**: duckdb 2.0's `JoinRef::ranking_expression` (`NEAREST … BY DISTANCE
<expr>`) and `BaseTableRef::at_clause` (`AT (VERSION => <expr>)`, evaluated WHILE the reference binds) were walked by
neither the rewriter nor duckdb's own `ParsedExpressionIterator` - a principal read an ungranted source / ran
`acl_create_catalog` through them. The rewriter's JOIN case rewrites the ranking expression (and refuses the
planner-only `duplicate_eliminated_columns`), its BASE_TABLE case the AT expression first (before the CTE check);
`WalkBodyNode` collects both. A pin bump re-runs the spec's sweep of expression-bearing fields.

**Spec 145 — a capability's policy is the union of the grants that hold it**: `ResolveTable(…, capability = "select")`
(the cache key carries it) unites the `RowPolicy` of only the rows whose `EffectiveCaps` hold the capability
(`LookupRelation` / `LookupSchemaAlias`; `ResolveFunction`: a call is a read), the caps over every row, and notes
`capability_rows_read`; `ResolveDmlTarget` passes its verb and sets `dml_read_policy` (the read policy where the
principal reads - what SET / WHERE / ON / WHEN read, via MapReadable; the verb's RLS AND-ed in). Upserts need `update`
(`ConflictUpdatePolicy`; `OR REPLACE` refused under a row or column policy). RETURNING of an existing row needs `select`
and `capability_rows_read` (`returning_refused`); a plain INSERT's returns what was written. Listings: `gcolumns` /
`gfcolumns` the rows holding `select`, else (a write-only principal) every visible row's. Operator screens:
`ResolveTableOwnPolicy`. Test `acl_capability_union.test`.

**Spec 146 — the role union is per object, documented and audited**: rows OR-ed and column lists united independently
(spec 011), so roles narrowing one object differently unite into cells neither reads. `RoleUnionWidens`
(acl_policy_catalog.hpp; `UnionWidening` in acl_policy.hpp) judges each union `LookupRelation` / `LookupSchemaAlias` /
`ResolveFunction` compute, after the policy applied (`grole` is each resolver select's last column - `cvcat` / `cvname`
are `ncols - 3/2`): one pair per filter and B (≤16 named), A's rows read whole by the roles with A's filter or none,
items by path and mask, columns known only from a declared list (never type facts), predicates as written then as the
parser prints them; an alias reports as the alias. `on_union_widens` → `PolicyStore::AuditRoleUnionWidens`: a `policy`
event `role_union_widens` (level DENIED, allowed; floored a minute per object + capability + roles in `union_floor`,
stamped only when recorded - spec 136's floor too) and `acl.policy.role_union_widens{capability}`. Documented in
security.md. Test `acl_role_union_audit.test`.

**Spec 155 — a principal's error suggests nothing**: `AclProfileState::QueryEnd` rewrites the RESULT's own error
(`previous_error` = `result->GetErrorObject()`; a Prepare runs as a PREPARE and throws its result's error) of a
principal's statement - one the override recorded where it decided it (`StatementAudit::Decided` →
`PolicyStore::principal_texts`, a `PrincipalTextRegistry` LRU of 65536 text hashes, each with the physical leaves the
rewrite substituted - `NotePhysical(phys, vname)` → `renamed` - and its objects' parts), unless its own note says NATIVE
/ the operator; never the note alone (lost by the next parse, a refused batch, another connection's parse; an implicit
PIVOT's parts carry the statement's text). `ScrubPrincipalError`: `Did you mean` / `Candidate bindings|tables` lines
cut; a substituted leaf reads as its virtual name only where duckdb names a Table / View entry or the written table
(`ReadAsVirtual`); a CONSTRAINT error says its kind; a `Star expression` nothing it expanded; a CATALOG error (and
`Catalog x does not exist!`) keeps its names only when they are parts of the statement's resolved objects (a CREATE /
DROP target's leaf only as a table's - `target_leaves`), a COLUMN_NOT_FOUND only when the client's tokens hold it
(`ClientWrote` - never a string), else a sentence naming nothing; location kept, JSON re-read and re-written, a throw
fails closed. The text is copied at QueryBegin (QueryEnd may run with no active query). Tests
`acl_principal_errors.test`, `test_acl_principal_errors.cpp`.

**Spec 211 — a refusal by the policy store says its class**: every throw of the store's backend failure carries the
inner error's class (`StoreFailed` in acl_policy_catalog.cpp: extra info `POLICY_STORE_CLASS`, text `acl catalog: …`);
`PolicyStoreRefusal(ErrorData)` (acl_policy.cpp) gives a principal `acl: the policy store failed (<class>) - the
statement is refused` for any `acl catalog:` error (no class when an intermediate rethrow lost it). Applied where a
principal's refusal leaves the decision (`ThrowPrincipalStoreRefusal` at the override's catch sites, after `Denied`
recorded the store's text as the audit's reason; not the anonymous operator) and in `ScrubPrincipalError` (an error at
bind / execution). Test `acl_policy_store_refusal.test`.

**Spec 156 — a grant that leaves no column reads no column**: `TablePolicy::exposes_nothing` (set by `ApplyGrantPolicy`
when the grants narrow an object's declared list to none) - `BuildTableSubquery` refuses on it, `ResolveDmlTarget` every
verb, `VerbReadScope` reads no column of such a role; an empty projection beside an RLS read `SELECT *` over the source
before, and an empty column set let a write touch, filter on and return every column. Test
`acl_empty_grant_projection.test`.

**Spec 157 — a write binds the role's read**: the rewriter notes the role's read of a DELETE / UPDATE / MERGE target
(`NoteReadableGuard`: `TableReadSql` or the RENAME / cast read, markers baked) in `PolicyStore::write_guards` by the
hash of its text (spec 159) and puts the keys in the statement (the marker `system.main.acl_guard('<keys>')`,
`AttachGuardMarker`); `WriteGuardPreOptimize` (acl_profile.cpp) takes the markers off the bound plan (TRUE in their
place) and binds each read with a binder of its own (`BindGuardReads`) before the write is optimized - a read that does
not bind, or a key gone, refuses. The read itself is never added to the statement: a subquery guard correlated a lost
name to the target's alias / USING / the merge source, a CTE broke mysql's / mssql's whole-statement pushdown.
`acl_check_catalog`'s `grant_exposes_nothing` (an object grant left no column). Test `acl_no_column_at_query.test`.

**Spec 158 — columns: the object's shape, the grant's test and masks**: every column list is read by duckdb's parser. An
object's list is a SELECT list (`ReadSelectList`, acl_list_items.cpp: `name`, `<expr> AS name`, `name: <expr>`, `a.b` a
column `b`; no NULL marks, no `name = expr`). A catalog grant states no columns (a stored list refuses every read under
it - `GrantUnion::refusal`, check `catalog_columns`). An object grant's `COLUMNS` is a test on names
(`acl_grant_columns.hpp`: `ColumnTest` ALL | ONLY | EXCEPT from `a, b` / `*` / `* EXCLUDE (…)`, `ReadColumnTest`) and
`MASK (<column> AS <expr>, …)` its masks (`role_object_caps.masks`, schema v25 / min_reader 25; `ReadMasks`), each
written over the object's columns and stored cast to the column's type (`NormaliseObjectGrant`) - a grant never adds,
renames or retypes a column, so nothing is kept per grant (`grant_columns` dropped, schema v27) and a listing filters
the object's columns by the test (`keeps`). Roles unite in `UniteRoleColumns`: visible = some role's test admits it,
unmasked = some role shows it without a mask, else one common mask, two different masks refuse. `ApplyGrantPolicy`: a
declared list keeps the admitted columns in its order, a mask substituted onto the object's expressions (`OverObject`);
an object read live gets `GrantOver` - `SELECT COLUMNS(lambda …) FROM (SELECT * REPLACE (masks) FROM <read>)` - and its
DML judged by exclusion (`TablePolicy::columns_excluded` / `excluded_columns`, `Readable` / `Writable`).
`acl_has_role('r')` is a marker baked from the principal's roles. Function forms: `acl_grant_object(…, versions,
masks)`, `acl_check_grant(…, caps, masks)`; `platform.object_grants.columns` STRUCT(mode, names) and `masks`
LIST(STRUCT(column, mask)) for the editors. One star in an object's list (`*`, `EXCLUDE` / `REPLACE` / `RENAME`,
`COLUMNS(…)`; stored as a `relation_columns` row with a NULL name - `IsStarItem`, `DeclaredListFrom`) is read live by
duckdb as written (`ObjectListSelect`), the grant over it as over a live object (`GrantOver`, masks cast by
`StarCastKey`), listings from the snapshot (`object_columns`, write / ANALYZE), read-only. A name read twice (a subquery
suffixes it, `ssn_1`, past a grant's mask) fails closed: `DuplicateName` where the list or its source is written, a
guard per read (`DistinctNamesGuard`: `… UNION ALL BY NAME …`, a `DISTINCT` guard), the check's `column_duplicate`. Test
`acl_object_list_star.test`.

**Spec 159 — a policy text binds only to its own source**: every policy read (`ReadRef`: `BuildTableSubquery` /
`BuildRenamedSubquery`, a table function called with closed arguments) joins spec 157's guards - bound alone before the
statement is optimized, so a name its source lost refuses instead of binding to a relation before it (implicit LATERAL),
a correlated query's column or a write's target. Guards are keyed by content (`WriteGuardKey`, 128 bits of SHA-256; the
marker `acl_guard('<key>,…')` lists them); the statement and its plan are unchanged (hoisting reads into root CTEs kept
them materialized under correlated joins over Postgres / MySQL). Shadowing by a principal's CTE / temp table is spec
160's. Test `acl_policy_own_source.test`.

**Spec 163 — a call's arguments are the caller's**: only `Spliceable` arguments (constants, casts, operators, CASE, the
system's plain scalars - `SystemScalarFunction` - and parameters) are spliced into a template; others are evaluated
beside the call in `(VALUES (…)) AS __acl_args(<names>)` (`ArgumentsRef`; one alias, so equal calls stay equal) and
`acl_arg(n)` reads its column: a table function (`CallWithArguments`), an alias of a non-system macro, a scalar template
that may bind a name of its own (`TemplateCaptures`: subquery, lambda, non-system call; one that aggregates refuses). A
call's column alias list goes outermost, around the grant's wrapper. A builtin an alias or a template calls is written
`system.main.<name>` (`QualifySystemCall`; a default-database macro must not stand in), and a system macro counts as a
macro. Test `acl_call_arguments_scope.test`. Since spec 166 a carrier column is named as duckdb names its argument AS
THE CLIENT WROTE IT, taken before the arguments are rewritten (`CarrierNames`: a column's name, an expression's text, a
repeat `_<k>` - a rewritten argument's text names physical objects and policy), so what reads it is named as if spliced
(`acl_carrier_names.test`).

**Spec 164 — a call with the caller's arguments is bound alone too**: `ProbeCall` builds a non-closed table function
call (spec 163) with its non-spliceable arguments NULL - template or alias target, plus the grant's wrapper - and adds
it to the statement's guards (spec 159), so a name its template or policy lost refuses instead of binding to the
caller's columns; the probe refuses only a name not found (a `NAMES_ONLY` guard - an untyped NULL may fail an overload),
and a system table function is not probed. Test `acl_call_bound_alone.test`.

**Spec 167 — the versions of a time-travel table**: a catalog / object grant's `VERSIONS CURRENT | ANY | AT (…) |
BETWEEN <t1> AND <t2>` (duckdb's `AtClause` rule and BETWEEN operands; `role_catalogs` / `role_object_caps.versions`,
schema v24, min_reader 24), stored normalized - constants evaluated where written (`acl_versions.{hpp,cpp}`:
`NormalizeVersions` / `ReadVersions` with duckdb's parser) -, an object's unstated = its catalog grant's, unstated =
`CURRENT` (spec 168: history only by `ANY` / `AT` / `BETWEEN`; a driver and the memory store state none).
`ApplyGrantVersions` unites the roles (`UniteVersions`: `ANY` wins, unstated reads as CURRENT, different clauses
refuse - `versions_differ`); `VersionedAt` refuses a client's AT under CURRENT / a pinned AT, pins the grant's, checks a
window's constant TIMESTAMP (`CASE … ELSE error()`, none = `least(now, end)`); `SourceAt` puts the AT on the base table
under the subquery forms (it was dropped there), a parameter refused there (spec 159's guard binds alone); a view
refuses an AT and a VERSIONS grant; `RefuseVersionedWrite`: AT / BETWEEN write nothing. Test
`acl_versioned_tables.test`; over an Iceberg REST catalog's snapshots (spec 209: iceberg + avro in the
`ACL_INTEGRATION_ICEBERG` build, `make docker-up-iceberg`) `integration/acl_iceberg.test`.

**Spec 169 — a principal's view reads under its reader's grants** (a mask is the reader's): a principal's `CREATE VIEW`
stores `relations.query` (schema v26, min_reader 26) - the view as written, each relation qualified to its canonical
virtual key by the author's reading (`QualifyWrittenNames` with `ViewNameReading`; a session temp refused, a virtual
function call must name its catalog) - beside `view_sql`, the author's resolution, now the view's SHAPE only (the
write-time probes, types, a grant's RLS / MASK over it, the check, lineage). At read the resolver gives
`TablePolicy::invoker_query` / `invoker_before` / `invoker_after`, and the rewriter's `InvokerRead` rewrites the query
under the reader's grants (canonical names checked, USE and CTE scope cleared, a cycle or nesting past 16 refused) and
puts it in place of the shape inside the reader's grant wrapping on the view. A refusal inside names the outermost view
(`reads what this principal may not read`). Reading needs `select` on the view AND the reader's rights on what it reads;
an operator's `CREATE VIRTUAL VIEW` still reads its own SQL. A view only reads (a data-modifying CTE, a parameter
refused), its author's reads are bound alone at create (the record carries the guards, markers NULL), the composed read
is bounded (4 MiB), a pre-v26 body with spec 162/165's CTEs is refused (`LegacyPrincipalView`, check `view_recreate`).
`RewriteQueryNode` scopes a CTE as duckdb's binder does (in scope after its own definition; a recursive CTE's right side
sees itself) - a self or forward reference read a physical table or a file past the gate. Tests
`acl_principal_view_invoker.test`, `acl_cte_scope.test`.

**Spec 172 — values an object computes on a write**: `ON INSERT SET (…)` / `ON UPDATE SET (…)` on `CREATE VIRTUAL TABLE`
(`ALTER … SET ON INSERT (…) | DROP ON INSERT`; `acl_add_relation`'s args 8/9, `acl_alter_relation` fields `on_insert` /
`on_update`), read as duckdb's SET list (`ReadWriteValues`), stored in `relation_write_values` (schema v28, min_reader
28), judged where written (`RequireWriteValues`: an alias-form object, its columns, binds over its row as `new`), read
into `TablePolicy::on_insert` / `on_update` in physical names (`ReadWriteValueRows`). The rewrite sets them on every
INSERT (named: a projection over the source; a quack drain: `* REPLACE` by position), UPDATE (replaced or appended to
SET), MERGE branch; the client's value overwritten; `new.<c>` the client's value of c, a bare column (UPDATE) the row's
current; an upsert refuses. `column_default`, `platform.write_values`, the check's `write_value_broken`. Flight ingest
reads its stream through `arrow_scan_dumb` (the door's factory pushes no projection). Test
`acl_dml_computed_values.test`.

**Spec 237 - a principal's wrong column name keeps the sources' caches**: postgres_scanner clears every PostgreSQL
attachment on any `COLUMN_NOT_FOUND` it is shown (`OnPlanningError`). `PrincipalErrorExtension` (`acl_profile.cpp`, an
`OperatorExtension` whose `Bind` duckdb calls when a statement did not bind) raises a principal's under
`ACL_COLUMN_NOT_FOUND`; `ScrubPrincipalError` puts duckdb's subtype back for the client. The operator's and NATIVE keep
the scanner's healing. Tests: `test/cpp/test_acl_column_error.cpp`, `test/sql/integration/acl_column_error_postgres.test`.

**Spec 265 — a write reads the columns and the rows the role reads**: `MapReadable` walks a list of expression classes
and refuses any other (a position, a later duckdb's class); an arrow is JSON's operator, both sides walked; the target's
alias alone is its whole row; a relation named as a hidden or masked column is refused - in list mode by a guard
(`GuardRead::Kind::NO_COLUMN`, `HAS_COLUMN`, bound by `BindGuardReads`); a mask is qualified with the target's alias;
bodies go through `VisitBodyNode`. A MERGE's USING is turned into ON (`JoinConditionOfUsing`), its INSERT / ERROR
expressions are walked, its DELETE needs `delete` (`ConfineMergeDelete`). `ConfineCondition`: the row filter first, the
client's computed conditions behind `__internal_barrier`, an equality's target side under `CASE WHEN <filter>` so a join
keeps its keys; with a WHEN NOT MATCHED BY SOURCE branch every expression that reads a row is under it (`Admit`).
`JudgeNewRow`: the filter over the row left - substituted, or over `__acl_new` when it holds a subquery
(`BindBodyNames`); the value judged must be stable (`PolicyStore::SystemFunctionStable`), except an INSERT's, computed
once. A stored predicate's `meta.x` is a field of the column meta (`ColumnPart`). CREATE TABLE: no FOREIGN KEY but a
temp table's, no `WITH (…)`, partition / sort keys walked. Tests `acl_write_columns.test`, `acl_write_rows.test`,
`acl_create_table_limits.test`.

**Spec 277 — a write is judged by what it stores**: under a row filter with a subquery `ConfineCondition` puts the
client's condition under `CASE WHEN <filter>` (duckdb computes what stands beside such a filter below its join), unless
no row can make it fail (`NeverFails`: a column beside a quoted constant, IS NULL); an upsert's SET stands under the same
CASE. The value judged is the column's own (`AsStored`: `cast_to_type`, the column asked with `LIMIT 0` where the target
is not in scope); an INSERT's judging projection is `* REPLACE` (`EveryColumnOf`), so the width stays duckdb's to check.
Under a column grant a lambda's parameter named as a relation of the statement or a hidden column is refused
(`MapReadable`); RETURNING refuses `schema.table`. Tests `acl_write_stored.test`, `acl_write_columns.test`.

**Spec 267 — a statement's depth and growth**: `RequireStatementDepth` / `RequireExpressionDepth`
(`acl_statement_depth.hpp`) refuse a tree deeper than `max_expression_depth` with a stack of their own, before anything
recursive reads it: right after the parse of a prefixed and a bound statement, and wherever a stored body or a template is
parsed - a new reader of a body calls it too; a refused tree is freed from its leaves up. `ArgExpression` counts the nodes
a statement's templates copy (`acl_max_template_nodes`, per statement: `StartStatement`). A virtual scalar's call is
rewritten whole (FILTER, ORDER BY); an alias of a system aggregate stays the query's aggregate
(`SystemCall(name, or_aggregate)`), a template takes no DISTINCT / ORDER BY / FILTER. A PIVOT's `IN <enum>` is only the
parser's own (`pivot_enums`). The quack drain's arguments are judged by `RequireDrainArguments`. Tests
`test_acl_statement_depth.cpp`, `acl_function_gate_arguments.test`.

**Spec 268 — one name, one object**: an alias's grants are read by the part of the name its reading matched (`path_case`);
a relation's readings are the qualified name, the whole name, then the bare one `main.` stands for (prio 1, 2, 3) - in
`…FromChunks` and `…FromSql` alike. An alias of a whole database names `<schema>.<table>` only (`LookupSchemaAlias`,
`DdlTarget`). DDL: `LiveAliasHolds` (through the client's own transaction, if one runs) refuses a view renamed onto an
alias's object and the drop / rename of a view over one (`RequireNothingUncovered`); `CatalogRelationShaped` refuses a
REPLACE of a record with a predicate or columns; the rights of a REPLACE / RENAME must name one `phys_schema`. Test
`acl_names_and_grants.test`. Spec 278: a REPLACE keeps the record's form (`CatalogRelationIsView`), and
`RequireNothingUncovered` asks `RelationCovers`: the alias's object or, under VIRTUAL ONLY, the home's, in the client's
transaction or committed. Test `acl_covering_views.test`.
