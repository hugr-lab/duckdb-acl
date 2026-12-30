---
paths:
  - "src/acl_function_categories.cpp"
  - "src/acl_function_seed.hpp"
  - "src/include/acl_function_categories.hpp"
  - "src/acl_principal_functions.cpp"
  - "schema/function_categories/**"
  - "test/sql/**/acl_function*.test"
  - "test/sql/**/acl_principal_functions.test"
  - "test/sql/**/acl_serialized_sql_gate.test"
  - "test/sql/**/acl_scalar_stability.test"
  - "test/cpp/test_acl_never_set_prefix.cpp"
---

# Function gating: categories, grants, the never set, a principal's functions

How a call is admitted under a principal (`PolicyStore::ResolveFunction`, spec 072's categories and grants by name, the
never set) and what `duckdb_functions()` answers a principal. The rewriter's side of a call (arguments, templates,
probes) is in rewriter.md.

**Where categories live** (spec 072): in the policy catalog (`function_categories` / `function_category_members` /
`function_grants`, seeded ONCE at creation from `schema/function_categories/*.txt` - nothing is ever added automatically
after that) or, in memory mode, in the seed (`src/acl_function_seed.hpp`, generated). The model
(`acl_function_categories.hpp`) is built when the policy loads and never reads the source on the query path. Result
columns keep the names duckdb gives them (`KeepItemNames`). `acl_function_status([role])` is the operator's screen:
every function of the node with its categories and status (`never` / `categorized` / `uncategorized` - the last is what
a freshly loaded extension shows).

**Spec 072 — function categories**, the admin functions: `acl_create_function_category(name[, comment])`,
`acl_drop_function_category(name)`, `acl_function_category_add/remove(category, members)` (a list or a csv of
`[db.schema.]name [TABLE]`), `acl_grant_function_category(role, category[, allowed])` /
`acl_revoke_function_category(role, category)`, `acl_grant_function(role, spec[, allowed])` / `acl_revoke_function(role,
spec)`; role `''` is every role; the never set is refused where the grant is written, and a member or an admitting grant
must name a function the node has unless its kind is written. The SQL forms: `CREATE | ALTER … ADD|DROP (…) | DROP [IF
EXISTS] FUNCTION CATEGORY c`, `GRANT | DENY | REVOKE FUNCTION [CATEGORY] … TO | FROM ROLE r | ALL ROLES` (unrestricted
`manage` only; see website/docs/management-sql.md).

**Spec 098 — a principal's functions**: `duckdb_functions()` (bare or qualified; also the bare name in FROM - duckdb has
no such view) is a metadata surface (`MetadataSurfaceOf`): under a principal it answers
`PolicyStore::PrincipalFunctionsSql` (`acl_principal_functions.cpp`) - (a) `system.main.duckdb_functions()` filtered by
a constant list of the keys `FunctionCategoryModel::AdmittedKeys(roles)` admits (the gate's own `Judge`, never set
dropped, a non-system key only when its bare name resolves to it; such a row loses
database/schema/definition/oid/comment), (b) the virtual functions a call reaches (`CatalogBackend::VisibleFunctions`:
flat names of the unique MAIN catalog, then each confirmed with `Resolve*Function` + `select`; params split at depth 0,
synthesized oids, no definition). Parsed outside the template cache (`InstantiateSelect(…, false)`); metadata surfaces
honour column alias lists. A `meta` grant no longer hands out the engine's listing.

**Spec 178 — the platform part's never set**: `RegisterNeverCallablePrefix(prefix)` (acl_function_categories.hpp) - a
linked module (hugr-node: `hugr_node_`) adds its operator-only functions to the never set at load; every never-set
judgment reads it. A compiled `acl_cluster_*` table-function call is audited by its name (`ClusterAuditObject`). Test
`test_acl_never_set_prefix.cpp`.

**Spec 207 part 2 — a function granted AS USER**: `GRANT FUNCTION [CATEGORY] … TO ROLE r AS USER` (`AclAsUser`; a DENY
takes none) / `acl_grant_function[_category](role, x, allowed, 'user')` store `function_grants.context = 'user'` (schema
v30, `min_reader` 30; `CatalogWriteFunctionGrant(…, user_context)` names its columns, the seed's inserts too); the model
keeps `keys_user` / `categories_user` beside the allowed rows and `Judge` sets `FunctionDecision::user_context` when ANY
of the principal's roles admits the key AS USER (never widened back by another role's plain grant). The rewriter
(`GateFunction(…, &user_context)`, off on acl's call connection - `in_user_call`; refused in a principal's column
definition - `in_column_definition`: a DEFAULT, a generated column, a CHECK runs for whoever writes the table later)
routes a table call into
`acl_user_call_routed` (`RouteToUserCall`: the call's text with `$n`, named arguments kept - a named argument, `name =
value` with an unqualified column on the left and `name => value`, as duckdb's table function binder reads them - the
arguments the values; its
bind refuses a first value that is a path on the node - `RequireRemotePath`, `FileSystem::IsRemoteFile`) and a scalar
into `acl_user_call_scalar` (`RouteScalarToUserCall`). `FROM '<path>'` naming no virtual object reads duckdb's
replacement scans (`ReplacementScanOf`) into the call it stands for, then the table-call path. Listings carry `context`
(`acl_function_grants()`, `platform.function_grants`). Test `acl_user_context_grants.test`, `test_acl_user_call.cpp`.

**Spec 267 — the never set by kind, arguments that name something**: `FunctionNeverCallable(name, database, kind)` - some
names are never only as TABLE (`histogram`, `histogram_values`, `duckdb_table_sample`, `duckdb_logs`,
`duckdb_logs_parsed`); a function that takes a statement, a plan or a table's name as text belongs in the never set, not
in a category (there is no category `plan`). A `REVOKE` / a category's DROP may name a never-set function
(`ParseFunctionSpec(…, removes)`): a catalog seeded before still holds such rows. A function that is told by an argument
which function or type to use passes that name through the gate: `GateNamedAggregate` (`list_aggregate` and its aliases),
`GateTypeTextArguments` (`make_type`, `variant_to_parquet_variant`, the JSON structures; by position only, `make_type` apart) - a pin bump's
new function of that sort is added there. Test `acl_function_gate_arguments.test`.
