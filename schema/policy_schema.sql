-- The managed policy schema of duckdb-acl (spec 006), and the only place it is written down.
--
-- This file is the source of truth. `make schema` renders it into
--   src/acl_schema_sql.hpp           the statements the extension runs, placeholders intact
--   schema/acl_schema.sql            the same with names resolved, ready to apply by hand
-- so a hand-applied schema and the one the extension creates cannot drift apart (spec 034).
--
-- Placeholders, substituted by whoever renders this:
--   <schema>       the qualified schema  ("mydb"."acl")
--   <table>        a table in it         ("mydb"."acl"."relations")
--   ACL_KEY_TEXT   the type of a key column - a plain text type everywhere except SQL Server,
--                  whose scanner maps every VARCHAR to NVARCHAR(MAX) and then cannot index it
--                  (spec 033). Only columns that take part in a primary key carry it.
--
-- Only this dialect is kept. Translating to another engine is left to whoever applies it, or to a
-- later step through a real translator - the SQL is plain, and a hand-rolled per-dialect renderer
-- would be a second thing to keep correct for no gain.
--
-- Every table carries a primary key: sources without rowids need one for DELETE/UPDATE.
--
-- The stamp is only ever *inserted* here: bringing an existing one up to date is a decision about
-- versions, which the extension makes in C++ where a value that is not a number is a case rather
-- than an exception (spec 034).

-- @section schema
-- The tables as they are now: a catalog is created complete, in one statement each, and stamped with
-- the schema version at the end. A catalog an older version created is brought forward by the
-- hand-written steps in schema/migrations/ (v<n>.sql), under the contract its README states.

CREATE SCHEMA IF NOT EXISTS <schema>;

CREATE TABLE IF NOT EXISTS <meta>("key" ACL_KEY_TEXT PRIMARY KEY, "value" VARCHAR);

CREATE TABLE IF NOT EXISTS <catalogs>("vcat" ACL_KEY_TEXT PRIMARY KEY, "comment" VARCHAR);

CREATE TABLE IF NOT EXISTS <relations>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "form" VARCHAR, "phys" VARCHAR, "view_sql" VARCHAR, "rls" VARCHAR, "comment" VARCHAR, "origin" VARCHAR, "rls_checked" BOOLEAN, "alias_types" VARCHAR, "enum_types" VARCHAR, "created_by" VARCHAR, "created_roles" VARCHAR, "query" VARCHAR, PRIMARY KEY ("vcat", "vname"));

CREATE TABLE IF NOT EXISTS <relation_columns>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "pos" INTEGER, "name" VARCHAR, "expr" VARCHAR, "nullable" BOOLEAN, PRIMARY KEY ("vcat", "vname", "pos"));

-- spec 099: the types of a relation's source columns a client may not know - an extension's alias type,
-- an ENUM - probed when the relation is written. The type to read the column as, per policy:
-- as_base (aliases -> base type), as_varchar (ENUMs -> VARCHAR), as_both; NULL where it changes nothing.
CREATE TABLE IF NOT EXISTS <relation_types>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "column" ACL_KEY_TEXT, "as_base" VARCHAR, "as_varchar" VARCHAR, "as_both" VARCHAR, PRIMARY KEY ("vcat", "vname", "column"));

CREATE TABLE IF NOT EXISTS <functions>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, "form" VARCHAR, "target" VARCHAR, "template" VARCHAR, "comment" VARCHAR, "params" VARCHAR, "created_by" VARCHAR, "created_roles" VARCHAR, PRIMARY KEY ("vcat", "vname", "kind"));

-- spec 213 (schema v31): what a policy version changed, written in the write's own transaction beside its bump - kind
-- 'object': an object of one catalog by its virtual name (a rename writes the old name and the new). A version with no
-- row changed anything else, and a node that adopts it drops every cache; one whose rows are all objects' drops only
-- what those names shaped. The writer prunes rows 1024 versions behind its own.
CREATE TABLE IF NOT EXISTS <policy_changes>("version" BIGINT, "kind" VARCHAR, "vcat" VARCHAR, "name" VARCHAR);

-- spec 214 (schema v32): the SQL that resets an attached physical catalog's metadata cache on the other nodes, per level
-- ('TABLE' | 'SCHEMA' | 'SOURCE'); ${database} / ${schema} / ${table} are substituted as SQL literals. A catalog with no
-- row here takes its extension type's defaults; 'NONE' runs nothing at that level.
CREATE TABLE IF NOT EXISTS <source_cache_reset>("database" ACL_KEY_TEXT, "level" ACL_KEY_TEXT, "sql" VARCHAR, PRIMARY KEY ("database", "level"));

-- spec 181 (schema v29): a session script - SQL the node runs on a session's own connection when it opens, as
-- written; `session_on_error` is 'fail' (the default, NULL) or 'continue'. Here: a role's; on resource_groups: the
-- group's; on role_resource_groups: a role's grant of the group.
CREATE TABLE IF NOT EXISTS <roles>("role" ACL_KEY_TEXT PRIMARY KEY, "comment" VARCHAR, "session_script" VARCHAR, "session_on_error" VARCHAR, "call_script" VARCHAR, "call_on_error" VARCHAR);

CREATE TABLE IF NOT EXISTS <role_claims>("role" ACL_KEY_TEXT, "claim" ACL_KEY_TEXT, "value" VARCHAR, PRIMARY KEY ("role", "claim"));

CREATE TABLE IF NOT EXISTS <role_catalogs>("role" ACL_KEY_TEXT, "vcat" ACL_KEY_TEXT, "is_main" BOOLEAN, "caps" VARCHAR, "rls" VARCHAR, "columns" VARCHAR, "rls_checked" BOOLEAN, "versions" VARCHAR, "comment" VARCHAR, PRIMARY KEY ("role", "vcat"));

CREATE TABLE IF NOT EXISTS <role_object_caps>("role" ACL_KEY_TEXT, "vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "caps" VARCHAR, "rls" VARCHAR, "columns" VARCHAR, "rls_checked" BOOLEAN, "versions" VARCHAR, "masks" VARCHAR, "comment" VARCHAR, PRIMARY KEY ("role", "vcat", "vname"));

-- spec 072: what a principal may call. A function's key is (database, schema, name, kind) - kind is
-- 'scalar' or 'table', what the rewriter knows before bind - and a category is a named set of keys.
-- The shipped rows are seeded once, when the catalog is created (schema/function_categories/), and
-- never touched again by the extension; `builtin` marks provenance only.
CREATE TABLE IF NOT EXISTS <function_categories>("category" ACL_KEY_TEXT PRIMARY KEY, "comment" VARCHAR, "builtin" BOOLEAN);

CREATE TABLE IF NOT EXISTS <function_category_members>("category" ACL_KEY_TEXT, "database" ACL_KEY_TEXT, "schema" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, PRIMARY KEY ("category", "database", "schema", "name", "kind"));

-- a grant to role '' is every role's; a row names either a category (key columns '') or a function
-- (category ''); allowed = false is a deny, and a deny anywhere among a principal's roles wins; context 'user'
-- (spec 207): the call is admitted in the user's context - routed to a call where the user's own secrets read it
CREATE TABLE IF NOT EXISTS <function_grants>("role" ACL_KEY_TEXT, "category" ACL_KEY_TEXT, "database" ACL_KEY_TEXT, "schema" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, "allowed" BOOLEAN NOT NULL DEFAULT true, "context" VARCHAR, PRIMARY KEY ("role", "category", "database", "schema", "name", "kind"));

-- spec 095: an issuer is the trust anchor (its URL, or an oidc_issuer secret of the secrets service
-- carrying it); its keys come from OIDC discovery or that secret - never from here. A client is what of
-- its tokens counts and what they become; the list-valued columns are JSON arrays. No credential and
-- no key material is ever stored in this schema. kubernetes (v35, spec 225): its documents are read with the
-- node's own service account.
CREATE TABLE IF NOT EXISTS <issuers>("name" ACL_KEY_TEXT PRIMARY KEY, "url" VARCHAR, "secret_service" VARCHAR, "secret" VARCHAR, "kubernetes" BOOLEAN);

CREATE TABLE IF NOT EXISTS <clients>("name" ACL_KEY_TEXT PRIMARY KEY, "issuer" VARCHAR, "audiences" VARCHAR, "azp" VARCHAR, "requires" VARCHAR, "roles_from" VARCHAR, "roles_constant" VARCHAR, "unmapped" VARCHAR, "attributes" VARCHAR, "subject" VARCHAR, "token_type" VARCHAR, "client_id" VARCHAR, "flows" VARCHAR, "secret_service" VARCHAR, "secret" VARCHAR, "implicit" BOOLEAN);

-- '' as vcat means "every catalog": NULL cannot be part of the primary key. Spec 117: a role holds
-- several bundles (observe, policy, passthrough; manage is spec 009's policy + observe), so the key is the row
CREATE TABLE IF NOT EXISTS <admins>("role" ACL_KEY_TEXT, "scope" ACL_KEY_TEXT, "vcat" ACL_KEY_TEXT, PRIMARY KEY ("role", "scope", "vcat"));

-- spec 117: point grants on the platform catalog's objects (kind view | function); allowed = false is a
-- deny, which wins over every bundle but passthrough. Never in role_catalogs / role_object_caps /
-- function_grants: a row there would spread into every listing, and a category could hand platform's
-- keys to every role
CREATE TABLE IF NOT EXISTS <platform_grants>("role" ACL_KEY_TEXT, "object" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, "allowed" BOOLEAN NOT NULL DEFAULT true, PRIMARY KEY ("role", "object", "kind"));

-- spec 095: a mapping is scoped to one client or to every client of one issuer
CREATE TABLE IF NOT EXISTS <role_mappings>("scope_kind" ACL_KEY_TEXT, "scope_name" ACL_KEY_TEXT, "source" ACL_KEY_TEXT, "external_value" ACL_KEY_TEXT, "role" ACL_KEY_TEXT, PRIMARY KEY ("scope_kind", "scope_name", "source", "external_value", "role"));

-- spec 010 (schema v2): comments, and the column schema of every object - declared by an
-- admin or derived by binding the template at write time (a query-defined object has no
-- physical row to read names and types from). Runs after every CREATE TABLE above.
CREATE TABLE IF NOT EXISTS <object_columns>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, "pos" INTEGER, "name" VARCHAR, "type" VARCHAR, "comment" VARCHAR, "derived" BOOLEAN, "nullable" BOOLEAN, PRIMARY KEY ("vcat", "vname", "kind", "pos"));

-- spec 143 (schema v23): a column's virtual comment where the object stores no column list - an alias relation, whose
-- columns are its source's, read live. The listings show it over the source's own comment.
CREATE TABLE IF NOT EXISTS <column_comments>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "column_name" ACL_KEY_TEXT, "comment" VARCHAR, PRIMARY KEY ("vcat", "vname", "column_name"));

-- spec 172 (schema v28): what an INSERT ('insert') or an UPDATE ('update') of a relation sets by itself - the column by
-- its virtual name, the expression as duckdb prints it (`new.<column>` = the value this write gives that column).
CREATE TABLE IF NOT EXISTS <relation_write_values>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "verb" ACL_KEY_TEXT, "pos" INTEGER, "column" VARCHAR, "expr" VARCHAR, PRIMARY KEY ("vcat", "vname", "verb", "pos"));

CREATE TABLE IF NOT EXISTS <schemas>("vcat" ACL_KEY_TEXT, "path" ACL_KEY_TEXT, "phys_path" VARCHAR, "comment" VARCHAR, "origin" VARCHAR, "created_by" VARCHAR, "created_roles" VARCHAR, PRIMARY KEY ("vcat", "path"));

CREATE TABLE IF NOT EXISTS <role_schemas>("role" ACL_KEY_TEXT, "vcat" ACL_KEY_TEXT, "schema_path" ACL_KEY_TEXT, "caps" VARCHAR, "inherited" BOOLEAN, "comment" VARCHAR, "into" VARCHAR, "virtual_only" BOOLEAN, PRIMARY KEY ("role", "vcat", "schema_path"));

-- a record dropped on purpose must not come back on the next REFRESH
CREATE TABLE IF NOT EXISTS <schema_dropped>("vcat" ACL_KEY_TEXT, "path" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, PRIMARY KEY ("vcat", "path", "name"));

-- and the record is a hint an agent reads. The columns live in their own table so that
-- visibility is an anti-join rather than the parsing of a packed string.
CREATE TABLE IF NOT EXISTS <references>("vcat" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, "from_vname" VARCHAR, "to_vname" VARCHAR, "to_kind" VARCHAR, "expr" VARCHAR, "cardinality" VARCHAR, "optional" BOOLEAN, "join_method" VARCHAR, "comment" VARCHAR, "created_by" VARCHAR, "created_roles" VARCHAR, PRIMARY KEY ("vcat", "name"));

CREATE TABLE IF NOT EXISTS <reference_columns>("vcat" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, "pos" INTEGER, "side" ACL_KEY_TEXT, "column" VARCHAR, "param" VARCHAR, PRIMARY KEY ("vcat", "name", "pos", "side"));

-- spec 048 (schema v11): the declared shape - a primary key an admin states about a virtual
-- object (a table, a view or a table function; `kind` mirrors object_columns). Declared, never
-- enforced; visible only when the object and every named column are.
CREATE TABLE IF NOT EXISTS <keys>("vcat" ACL_KEY_TEXT, "vname" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, "pos" INTEGER, "column" VARCHAR, PRIMARY KEY ("vcat", "vname", "kind", "pos"));

-- spec 085 (schema v15): resource groups - named limits bound to roles, resolved once when a session
-- opens. A NULL limit is unset: the node's setting applies. Across a principal's groups each limit
-- takes the most generous value; `max_sessions` is charged to the group that allows the most.
CREATE TABLE IF NOT EXISTS <resource_groups>("group" ACL_KEY_TEXT PRIMARY KEY, "window_start" BIGINT, "window_max" BIGINT, "batch_bytes" BIGINT, "max_result_rows" BIGINT, "queue_priority" BIGINT, "max_sessions" BIGINT, "comment" VARCHAR, "is_default" BOOLEAN, "session_script" VARCHAR, "session_on_error" VARCHAR, "call_script" VARCHAR, "call_on_error" VARCHAR);

CREATE TABLE IF NOT EXISTS <role_resource_groups>("role" ACL_KEY_TEXT, "group" ACL_KEY_TEXT, "session_script" VARCHAR, "session_on_error" VARCHAR, "call_script" VARCHAR, "call_on_error" VARCHAR, PRIMARY KEY ("role", "group"));

-- spec 223 (schema v34): the roles a role may act for - a service's pool (its role) runs a statement as a user whose
-- token it carries, with the user's roles cut to the targets of the pool's roles. A target that holds administration
-- is refused where written and never taken at use.
CREATE TABLE IF NOT EXISTS <role_act_for>("role" ACL_KEY_TEXT, "target" ACL_KEY_TEXT, PRIMARY KEY ("role", "target"));

-- spec 251 (schema v38): the doors a role may come through ('flight', 'quack', 'tds'), the set as written; one row with
-- the door '' is a role with none. A role without a row takes the node's acl_default_doors.
CREATE TABLE IF NOT EXISTS <role_doors>("role" ACL_KEY_TEXT, "door" ACL_KEY_TEXT, PRIMARY KEY ("role", "door"));

-- spec 093 (schema v16): the cluster profile - the shared part of every node's bootstrap, as desired
-- state only (no history: who changed what is the audit's, the previous state the orchestrator's).
-- `scope` '' is the whole cluster, otherwise a resource group; `spec` is JSON and never a credential;
-- `class` is how a change of the item is applied (hot / drain / restart); `version` is the
-- config_version that last wrote it; `pos` orders sources that no dependency orders.
CREATE TABLE IF NOT EXISTS <cluster_items>("scope" ACL_KEY_TEXT, "kind" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, "spec" VARCHAR, "class" VARCHAR, "version" BIGINT, "pos" BIGINT, "comment" VARCHAR, PRIMARY KEY ("scope", "kind", "name"));

-- spec 093: a source that needs another source attached first (the start order is topological)
CREATE TABLE IF NOT EXISTS <cluster_deps>("scope" ACL_KEY_TEXT, "name" ACL_KEY_TEXT, "depends_on" ACL_KEY_TEXT, PRIMARY KEY ("scope", "name", "depends_on"));

-- spec 239 (schema v37): policy as code. A set of files and what they may hold: `parts` and `within` (the catalogs and
-- schemas its objects and grants lie in) are JSON arrays, NULL `within` is everywhere; `repository` is the one whose
-- files it last took. No right is read from either table.
CREATE TABLE IF NOT EXISTS <policy_sets>("set" ACL_KEY_TEXT PRIMARY KEY, "parts" VARCHAR, "within" VARCHAR, "repository" VARCHAR, "comment" VARCHAR);

-- what each set wrote: a thing belongs to one set at most. `id` is its folded name, `vcat` / `vname` as written;
-- `state` is a digest of what the last sync left, so a change by hand is seen.
CREATE TABLE IF NOT EXISTS <policy_set_items>("kind" ACL_KEY_TEXT, "id" ACL_KEY_TEXT, "role" ACL_KEY_TEXT, "set" VARCHAR, "vcat" VARCHAR, "vname" VARCHAR, "state" VARCHAR, PRIMARY KEY ("kind", "id", "role"));

-- @section seed
-- The shipped function categories (spec 072), rendered by scripts/gen_schema.py from
-- schema/function_categories/: the categories, their members, and the grants to the role '' of the
-- categories every role holds from the start. Written once - the `function_seed` stamp in meta says
-- it happened, and nothing re-seeds a catalog that carries it, so what the operator removed stays
-- removed. The statements are generated in place of this marker; do not edit them here.
-- @seed function_categories

-- @section schema
INSERT INTO <meta> SELECT 'schema_version', '38' WHERE NOT EXISTS (SELECT 1 FROM <meta> WHERE "key" = 'schema_version');


INSERT INTO <meta> SELECT 'policy_version', '1' WHERE NOT EXISTS (SELECT 1 FROM <meta> WHERE "key" = 'policy_version');
-- spec 214: the highest version whose policy_changes rows may have been pruned - a node behind it has lost rows (a
-- source's reset among them) and resets every attached source as well as flushing
INSERT INTO <meta> SELECT 'changes_pruned', '0' WHERE NOT EXISTS (SELECT 1 FROM <meta> WHERE "key" = 'changes_pruned');
INSERT INTO <meta> SELECT 'config_version', '0' WHERE NOT EXISTS (SELECT 1 FROM <meta> WHERE "key" = 'config_version');
-- spec 094: the oldest build that may read this catalog (it then serves, and never writes). Equal to the
-- min_reader the latest step in schema/migrations/ declares; gen_schema checks the two agree.
INSERT INTO <meta> SELECT 'min_reader_version', '38' WHERE NOT EXISTS (SELECT 1 FROM <meta> WHERE "key" = 'min_reader_version');
