# Function reference

Every management statement compiles into a call of one `acl_*` function (`SELECT acl_<fn>(<constants>)`), so the
grammar and the functions are the same operation. This page lists the functions in one place, family by family; the
statements, with what each function's arguments mean, are in [Management SQL](management-sql.md). A principal reaches
the same operations as `platform.<op>(…)` ([the platform catalog](platform-catalog.md)); the `acl_*` names themselves
run only in the native context.

All functions are registered by the extension; unless noted they return `BOOLEAN` and take
`VARCHAR` arguments. Optional arguments are in brackets; `mode` is the write mode of
[Notation](management-sql.md#notation).

## Policy source

| Function                                   | Purpose                                                                       |
| ------------------------------------------ | ----------------------------------------------------------------------------- |
| `acl_use_db(db[, schema[, init BOOLEAN]])` | read policy from an ATTACHed database (schema `acl`; `init` creates/migrates) |
| `acl_use_functions(slot_map_json)`         | read policy from registered table functions (read-only)                       |

## Virtual catalog content

| Function                                                                                              | Purpose                                                                 |
| ----------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------- |
| `acl_create_catalog(vcat[, comment[, mode]])`                                                         | create a virtual catalog                                                |
| `acl_alter_catalog(vcat, comment)`                                                                    | set its comment                                                         |
| `acl_drop_catalog(vcat[, cascade BOOLEAN[, mode]])`                                                   | drop it; `cascade` removes the grants on it                             |
| `acl_add_relation(vcat, vname, phys, columns_csv, rls[, comment[, mode[, pk_csv]]])`                  | virtual table over a physical one                                       |
| `acl_add_view(vcat, vname, select_sql[, returns[, comment[, mode[, pk_csv]]]])`                       | virtual view                                                            |
| `acl_alter_relation(vcat, vname, field, value)`                                                       | change `phys` / `columns` / `rls` / `view`                              |
| `acl_drop_relation(vcat, vname[, mode])`                                                              | drop a table or view definition                                         |
| `acl_add_schema_alias(vcat, path, phys[, comment[, mode]])`                                           | live schema alias                                                       |
| `acl_expand_schema(vcat, path, phys[, comment[, mode]])`                                              | schema expansion (one record per object, now)                           |
| `acl_alter_schema_alias(vcat, path, phys)`                                                            | retarget an alias                                                       |
| `acl_refresh_schema_objects(vcat, path[, prune BOOLEAN])` -> BIGINT                                   | re-read an expansion's source; records changed                          |
| `acl_drop_schema_alias(vcat, path[, mode[, cascade BOOLEAN]])`                                        | drop a schema; `cascade` takes its expanded records                     |
| `acl_add_table_function(vcat, vname, sql_template[, params, returns[, comment[, mode[, pk_csv]]]])`   | table-function macro                                                    |
| `acl_add_table_function_alias(vcat, vname, target[, '', '', comment[, mode]])`                        | table-function alias                                                    |
| `acl_add_scalar(vcat, vname, expr_template[, params, returns[, comment[, mode]]])`                    | scalar macro                                                            |
| `acl_add_scalar_alias(vcat, vname, target[, '', '', comment[, mode]])`                                | scalar alias                                                            |
| `acl_alter_function(vcat, vname, kind, form, definition)`                                             | redefine: `kind` `table`/`scalar`, `form` `macro`/`alias`               |
| `acl_drop_function(vcat, vname, kind[, mode])`                                                        | drop a function definition                                              |
| `acl_set_key(vcat, vname, kind[, pk_csv])`                                                            | declared primary key; `kind` `relation`/`table`; empty list drops it    |
| `acl_comment(vcat, vname, kind, column, comment)`                                                     | comment an object (`column` empty) or a column                          |
| `acl_refresh_schema(vcat[, vname])` -> BIGINT                                                         | re-derive stored schemas; objects re-probed                             |
| `acl_check_catalog([vcat])` (table function)                                                          | what no longer holds against the source, one row per finding (spec 039) |
| `acl_repair_relation(vcat, vname, action[, spec])` -> BIGINT                                          | mend a declared list: `remap`, `drop_missing`, `drop_missing_and_masks` |
| `acl_effective_rights(role, vcat[, vname])` (table function)                                          | what a role gets of each object and which grant decides it (spec 120)   |
| `acl_check_grant(role, vcat, vname, rls, columns[, caps])` (table function)                           | what writing that grant would say, written nowhere (spec 122)           |
| `acl_exposures(source[, schema[, object]])` (table function)                                          | the virtual objects reading a physical source, per role (spec 120)      |
| `acl_reached_sources(roles, sources)` (table function)                                                | which of the attached databases `sources` any of `roles` reaches, and by which grant (spec 231) |
| `acl_add_reference(vcat, name, from, to[, to_kind, args, pairs, expr, cardinality, optional, join_method, comment, mode])` | declare a join path                                |
| `acl_drop_reference(vcat, name[, mode])`                                                              | drop it                                                                 |
| `acl_register_created(vcat, vname, phys[, origin])`                                                   | internal: the record a principal's own `CREATE` writes                  |
| `acl_register_existing(vcat, vname, phys[, origin])`                                                  | internal: the `VIRTUAL ONLY` form (refuses a missing physical object)   |
| `acl_register_view(vcat, vname, body[, author[, query]])`                                             | internal: the record a principal's own `CREATE VIEW` writes             |
| `acl_rematerialize_schema_caps(vcat[, path])`                                                         | rebuild a subtree's inherited schema capabilities                       |

## Grants and scopes

| Function                                                                       | Purpose                                                                  |
| ------------------------------------------------------------------------------ | ------------------------------------------------------------------------ |
| `acl_grant_catalog(role, vcat, caps_json[, is_main BOOLEAN[, rls, columns]])`  | grant a catalog; empty `caps_json` = every data capability, `'{}'` = none |
| `acl_alter_grant(role, vcat, field, value)`                                    | change `caps` / `rls` / `columns` / `main` of a catalog grant             |
| `acl_revoke_catalog(role, vcat)`                                               | revoke it, with the role's object grants in it                            |
| `acl_grant_schema(role, vcat, path, caps_json[, comment[, into, virtual_only BOOLEAN]])` | schema grant                                                     |
| `acl_revoke_schema(role, vcat, path)`                                          | revoke it                                                                 |
| `acl_grant_object(role, vcat, vname, caps_json[, rls, columns])`               | object grant (table, view or function)                                    |
| `acl_grant_admin(role, scope)`                                                 | global scope `manage` / `passthrough`                                     |
| `acl_revoke_admin(role)`                                                       | drop the role's global scope                                              |
| `acl_session_profile(id, level)`                                               | the operator's profile level on a live session; `''` clears (spec 074)    |

## Principals

| Function                                                                                                                   | Purpose                                                  |
| -------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| `acl_define_role(role, claims_csv[, mode])`                                                                                | role with default claims                                 |
| `acl_alter_role(role, claims_csv)`                                                                                         | replace its claims                                       |
| `acl_drop_role(role[, mode])`                                                                                              | drop it and everything attached to it                    |
| `acl_define_issuer(name, spec_json[, mode])`                                                                              | an issuer, and its implicit client when the spec has one (spec 095) |
| `acl_alter_issuer(name, spec_json)` / `acl_drop_issuer(name[, mode])`                                                     | change / drop it (with its implicit client and mappings) |
| `acl_define_client(name, issuer, spec_json[, mode])` / `acl_alter_client` / `acl_drop_client`                              | a client of an issuer                                    |
| `acl_map_role(scope_kind, scope, source, external_value, role)`                                                           | map `group` / `claim-value` to a role, per client or issuer |
| `acl_drop_role_mapping(scope_kind, scope, source, external_value, role)`                                                  | drop a mapping                                           |
| `acl_define_token(token, role, claims_csv)`                                                                                | **legacy, dev**: bind a non-JWT token to a role in memory |

## Legacy wrappers

The pre-catalog API, kept for dev and test scripts. Without a policy source
they fill the in-memory store; with a catalog they write the same content into the implicit virtual
catalog `default`, granted to the role as its main catalog. `default` is an SQL keyword, so a
statement names it in double quotes: `CHECK VIRTUAL CATALOG "default"`, `"default".orders`.

| Function                                                        | Purpose                                                          |
| --------------------------------------------------------------- | ---------------------------------------------------------------- |
| `acl_grant_table(role, vname, phys, cols_csv, rls, caps_csv)`   | **legacy**: table policy for one role (`caps_csv` defaults to `select`) |
| `acl_grant_view(role, vname, select_sql)`                       | **legacy**: view for one role                                    |
| `acl_grant_table_function(role, vname, sql_template)`           | **legacy**: table-function macro                                 |
| `acl_grant_table_function_alias(role, vname, target)`           | **legacy**: table-function alias                                 |
| `acl_grant_scalar(role, vname, expr_template)`                  | **legacy**: scalar macro                                         |
| `acl_grant_scalar_alias(role, vname, target)`                   | **legacy**: scalar alias                                         |
| `acl_deny_function(name)` / `acl_allow_function(name)`          | **legacy**: a grant by name to every role, denied or allowed, for both kinds (spec 072) |
| `acl_create_function_category(name[, comment])` / `acl_drop_function_category(name)` | spec 072: a category of the operator's own; dropping one takes its members and grants with it |
| `acl_function_category_add(category, members)` / `acl_function_category_remove(category, members)` | spec 072: members as a list or a csv of `[db.schema.]name [TABLE]` (default `system.main`, default scalar); the never set is refused |
| `acl_grant_function_category(role, category[, allowed])` / `acl_revoke_function_category(role, category)` | spec 072: role `''` is every role; `allowed = 'false'` is a deny, which wins |
| `acl_grant_function(role, spec[, allowed])` / `acl_revoke_function(role, spec)` | spec 072: a grant by name admits the key whatever its categories (an admin's macro: `'lake.main.peek TABLE'`); a deny by name refuses it whatever they grant |
| `acl_function_status([role])` (table function) | spec 072: every function of the node with its categories and status (`never` / `categorized` / `uncategorized`), `present` for members this node has no function for; with a role, `allowed` and `decided_by` |

## Doors and sessions

Registered alongside the admin functions, these are the operator's and the
door's, never a principal's, and have no management-SQL form. `acl_flight_serve` / `acl_flight_stop`
are registered elsewhere and documented with [the Flight door](serving.md#the-flight-sql-door).

| Function                                                                   | Returns  | Purpose                                                        |
| -------------------------------------------------------------------------- | -------- | -------------------------------------------------------------- |
| `acl_quack_serve(uri, token[, mode])` / `(uri, token, cert, key[, mode])`, `acl_quack_stop(uri)` | VARCHAR | open the quack door (`mode` `embedded` / `plain`); close it and, if it was the last door, sweep its sessions |
| `acl_quack_authenticate(session_id, client_token, server_token)`, `acl_quack_authorize(connection_id, query)` | BOOLEAN, VARCHAR | the door's per-connection and per-statement callbacks (prefixed SQL, or NULL to refuse) |
| `acl_session_open(token)`, `acl_session_sql(handle, sql)`, `acl_session_reason(handle)` | VARCHAR | mint a handle (NULL if the token fails), prefix a statement (NULL if unusable), `live`/`expired`/`idle`/`unknown` |
| `acl_session_close(handle)`, `acl_session_kill(id)`                        | BOOLEAN  | end a session by handle, or by the ops id `acl_sessions()` shows |
| `acl_sessions()`                                                           | VARCHAR  | live sessions as JSON: ops ids (never handles), door, audit level in force and its source |
| `acl_session_sweep()`, `acl_session_count()`                               | BIGINT   | drop dead sessions / count live ones                            |
| `acl_drain()`, `acl_resume()`, `acl_drain_status()`                        | BIGINT, BOOLEAN, VARCHAR | stop seating new clients, resume, `draining`/`serving` |
