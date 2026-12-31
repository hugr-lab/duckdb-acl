# Security model

What the extension enforces, how, what it deliberately does not, and what a client may rely on in an
error. Every statement here is taken from a spec or from the source; where a behaviour was verified
by running it, the section says so. Specs are cited as `spec NNN` and live in [`specs/`](https://github.com/hugr-lab/duckdb-acl/tree/main/specs/).

## 1. The model in one page

**The trust boundary is the connection.** The extension enforces nothing on a statement nobody
prefixed: "an unprefixed query runs natively and unrestricted in every mode, which is why only the
gateway may connect" (spec 017). The deployment invariant is therefore the whole
perimeter: **only the gateway connects to DuckDB** - or, when clients are served directly, only the
doors (section 5), which bind every connection they serve to its client's session.

**The prefix is the principal.** On an ordinary connection a statement arrives as `ACL ROLE "<role>" <sql>`,
`ACL TOKEN '<jwt>' <sql>`, `ACL SESSION '<handle>' <sql>` or the anonymous `ACL ADMIN <sql>` (`ACL INGEST` has no
text form: a door's load is set by its C++, spec 200). A prefix covers one statement, the last of its text (spec 200).
`ROLE` trusts the gateway; `TOKEN` verifies offline; `SESSION` resolves a handle `acl_session_open`
already exchanged a token for. A second `ACL …` inside the prefixed statement is no second principal: `ACL ROLE "r"
ACL NATIVE ACL ADMIN CREATE VIRTUAL CATALOG x` is refused (`one ACL prefix per statement`) or is duckdb's syntax
error - no re-entry, no mode laundering (specs 009, 200).

**A bound connection takes no principal from its text (spec 200).** A door binds the connection it
makes for a client to the client's session, and a gateway or an embedding binds a connection of its own
to a role (`acl_bind_role`), in C++ or by that one SQL call, never by a text a client wrote: everything
on it is that principal's, a batch included. Its text is read by DuckDB's parser with our statements
among its own, and each statement is decided by its type - a principal prefix (`ACL ROLE | TOKEN |
SESSION | INGEST | ADMIN …`) anywhere in it is refused, `ACL NATIVE` and a management statement stand
for one statement each. A binding is never changed nor cleared (`acl_bind_role` is in the never set, and
refused under any prefix), so the class of a forged prefix on such a connection is gone, not guarded.
What DuckDB parses while a statement runs (a type string, a column list) is its own, never a statement.

**The prefix is a statement of acl's grammar (specs 150, 200).** Every connection parses with the grammar extension
`acl` (switched on as it opens, and again after a statement that cleared it): `ACL <principal> <markers> [ACL [NATIVE]]
<statement>` is one top-level statement of DuckDB's PEG parser, on DuckDB's tokenizer - no hand scanner reads where the
prefix or its statement ends. **A prefix covers one statement, the last of its text**: a text holding another statement
after it is refused whole, before any of it runs - the statement after it would run as whoever runs the text. What the
prefix stands before is read by rules too - a query by DuckDB's own statement rules (the connection's grammar extensions
included), `ACL NATIVE` as DuckDB's SQL, management by the management rules (a linked module's - hugr-node's `CLUSTER` -
among them); one no rule reads is read by DuckDB's parser as its own text, so it is refused in its own words, never
handed to another extension's parser with the prefix in front. Each value in the head is one quoted literal written
plainly (`'…'` or `"…"`, never empty): a string the tokenizer would join across a line break (`'ana'` then `'lyst'` on
the next line) is refused, so a client writing after a gateway's prefix cannot finish the principal's name. A prefix
inside a prefixed statement is no second principal (DuckDB's syntax error, or `one ACL prefix per statement`). Under a
dialect or on a `CONNECT`-ed connection the grammar is the owner's, and a prefix is its syntax error.

**What an error shows.** DuckDB draws an error under the statement's text, its prefix included; on the lines a token or
a session handle stands on the location is cut (`LINE n: …` and its caret), so neither is echoed back. Two classes
DuckDB refuses before any statement is read, drawn under the whole text: bytes that are not UTF-8 and a text its
tokenizer refuses (an unclosed literal, comment or quoted name, `""`). The doors write no prefix into a text (their
connections are bound), and `acl_session_sql` refuses such a text before it composes the prefix; a gateway composing a
prefix itself checks the client's text first.

**The rewrite happens before bind.** The prefixed statement is decided where DuckDB's parser reads it (spec 200): the
parsed AST is rewritten and "returns real `SQLStatement`s to the normal execution path" (spec 001). Enforcement is
structural, not a filter: "a denied column is absent from the safe subquery, so the binder rejects
it; RLS claim values are baked as constants (pool-safe, no session state)". Two replacement forms
exist - **RENAME** (virtual name to physical name in place, writable) and **SUBQUERY** (a wrapped
SELECT carrying projection, masks, computed columns, RLS or view SQL, read-only) - and the resolver
picks per object.

**Fail-closed defaults.**

- "An unknown/denied name is refused (never left for the binder to hit the real catalog). A direct
  physical name is not a mapped virtual name ⇒ denied" (spec 001).
- The markers `acl_claim('<name>')` and `acl_arg(n)` "are not real functions ⇒ a missed marker fails
  closed at bind" (spec 001).
- The statement gate, the query-node gate and the table-reference gate each end in `default: Deny`:
  an AST form the rewriter does not enumerate is refused, which is what
  makes a co-loaded extension's opaque `ExtensionStatement` refused under the prefix (spec 067).
- Denials are **thrown, never returned**: "Refusals are security output; they do not get a channel
  a neighbour can mute" (spec 017) - and never as a parse error DuckDB could offer to another extension's parser.
  A connection whose owner cleared its grammar extensions gets `acl` back for its next statement; one that reads no
  prefix (a dialect) makes a prefixed text a syntax error - loud, not silent.

**The golden rule.** "The rewriter adds **no query parameters** - a user's `$1`/`?` is the only
parameter and binds normally" (spec 001). User-supplied values "are inserted as AST nodes (no text
injection)"; the door-composed ingest carries no parameters at all - its stream reaches `arrow_scan()` as
process-local bind input, never as a parameter or as SQL text (spec 049, duckdb #25726).

**State is per instance.** The `PolicyStore` - policy, sessions, drain flag - is reached through
`AclParserInfo` / `AclScalarInfo`, "no process globals, so two instances in one process never
share sessions" (spec 040).

## 2. What is enforced, per surface

### Reads

- `select` gates **every read position**: "Every read position routes through `RewriteTableRef`
  (subqueries, `EXISTS`/`IN`, CTE bodies, `INSERT … SELECT` sources, DML `FROM`/`USING`), so one gate
  covers them all" (spec 003). A write-only object "cannot be read anywhere in a statement -
  including from inside the statement that legitimately writes it".
- A virtual **function call is a read too**: a virtual table function or scalar needs `select`
  before its template is expanded, "so a denied call never reaches bind - its template is not even
  parsed" (spec 012).
- A grant only narrows: "a grant may narrow, never widen" (spec 011/012). An object grant's column
  list may hide or mask a column the object exposes and nothing else - "naming, computing and
  ordering belong to the virtual catalog" (spec 037). A catalog grant states no column list (spec 158; a
  stored one refuses every read under it), and a mask that cannot be applied **refuses**: "an unapplied
  *mask* is an error, never a skipped protection" (spec 038). Two roles masking one column differently are
  refused (spec 011/026).
- A CTE name never resolves as a catalog object (spec 001).

### Writes

- The per-verb capability (`insert`/`update`/`delete`/`merge`) gates every DML target, and a
  target must be RENAME-form: an object whose own list only names and renames its source's columns
  (`COLUMNS (id, amount AS total)`) is written through, a list with a computed item makes it a projection,
  and "a projection is read-only by construction" (specs 042, 171).
- **A grant's predicate confines what is written** (spec 024): it is AND-ed into the `WHERE` and
  checked per row where the value is written - `CASE WHEN <predicate over the new row> THEN <value>
  ELSE error('… cannot be written') END`. "A violating row fails the whole statement rather than
  being dropped from it". An insert under a predicate "must name its columns, and must supply every
  column the predicate reads - or be given one by an injection, which counts". `ON CONFLICT … DO
  UPDATE` and both `MERGE` branches carry the same policy. Injected columns override what the
  writer supplied.
- With a second relation in scope (`UPDATE … FROM`, `DELETE … USING`, `MERGE`) the predicate is
  qualified with the target's alias so "a same-named source column cannot capture it"; a `MERGE`
  carries it on the `ON` clause and on every `WHEN NOT MATCHED BY SOURCE` branch (spec 020). A
  predicate containing a subquery that was never checked where it was written is refused on those
  four paths (spec 027) - "Fail closed on the unknown".
- **The predicate decides first** (spec 265): the writer's own conditions are evaluated only over rows the
  predicate admits. A computed condition (`lower(name) = 'x'`) is therefore not sent to the source when the target
  has a predicate; a plain comparison is. When the predicate holds a subquery, only a comparison of a column with a
  quoted constant (`id = '5'`) or `IS NULL` is sent: with a number duckdb may convert the column, so such a condition is
  computed only over the admitted rows (spec 277).
- **A write reads the target as the role reads it** (specs 145, 265): naming a hidden column is refused in every
  form - by position, as a part of the whole row, in a `MERGE`'s `USING (…)` - and a masked one reads as its mask. A
  relation in the statement may not have the name of a column the role does not read: give it another alias. In a
  lambda the parameter may have neither such a name nor the name of a relation of the statement: duckdb reads `t.x` in
  `lambda t: t.x` as a column of the table `t` first (spec 277).
- **The new row is judged with the values written.** In an `UPDATE` and a `MERGE`, a value of a column the predicate
  reads may hold no subquery, no macro and no function that may answer differently on a second call (`random()`).
  A value is judged as its column stores it: 1.6 written to an `INTEGER` column is 2 (spec 277).
- **A `MERGE` that deletes needs `delete`** beside `merge`, and deletes only in the slice of the grants that hold
  `delete` (spec 265).

### DDL

- The statement gate admits `CREATE` and `DROP` and the rewriter decides: "only tables and views
  can be created through the ACL"; a table lands in a granted physical home under the explicit
  `create` capability, `DROP` needs `drop`, and `CREATE OR REPLACE` is priced at `create`+`drop`
  because "REPLACE is a drop" (specs 016/051). A plain `CREATE` refuses an existing name (spec 051).
- A principal's `CREATE TABLE` takes no `FOREIGN KEY` (it names a physical table; a temporary table may reference
  another temporary one) and no `WITH (…)` storage options, which are the source's owner's to choose (spec 265).
- The policy record a principal's DDL writes "can only add a record for the object just created, and
  its shape is fixed (`alias` form, the schema's origin) - a principal cannot choose a form, a
  projection or an RLS clause" (spec 016). `create` "is a data capability, not a manage scope, and
  no amount of DDL produces one".
- A principal's `CREATE VIEW` is stored as its query, each relation it names qualified to its virtual
  catalog, and **read under the reader's grants** (spec 169): a reader reads through it exactly what the
  reader may read directly - its own rows, columns and masks - and needs `select` on the view as well; the grants
on the view (RLS, COLUMNS, MASK) apply over that read as over any view's output. The
  author's rights decide only whether the view may be created (the author must read and call everything it
  names; a virtual function call names its catalog; a session temp table cannot be named). An operator's
  `CREATE VIRTUAL VIEW` still reads with the SQL the operator wrote. A view only reads (a data-modifying CTE
  and a parameter are refused), and its query runs with its reader's data: a function with an effect outside
  the node that both may call carries the reader's values where the author's query sends them - grant such a
  category to a role that creates views only knowingly.
- A CTE name is in scope where duckdb's binder sees it - after its own definition, never in it nor in an
  earlier sibling's (a recursive CTE's right side excepted); any other reading is a catalog name the gate
  resolves (spec 169's review: a self or forward reference read the default database's table or a file).
- The record is written at the DDL's end, in C++ (spec 200): in a client's transaction inside it (a
  failure aborts the transaction, so its COMMIT refuses), in autocommit after the commit (a failure is the
  statement's error). Nothing of its arguments (the physical name, a view's rewritten body) reaches the
  client; a view is its record alone, a `PRAGMA` answering `Success` with no row (spec 151). An `EXPLAIN`
  of a DDL that writes a record is refused.
- In an expansion, `CREATE TABLE IF NOT EXISTS` never adopts a physical table with no record: the
  name is free only if nothing physical holds it (spec 151).
- The record follows the client's transaction (spec 154): a `ROLLBACK` takes back the records its DDL wrote, and a
  dropped record comes back only into a policy store nobody else wrote since the `DROP` - fail closed: no grant it had
  comes back without it. What is taken back, and what is left (audited as `record_not_undone`), is in
  [management SQL](management-sql.md#a-record-follows-the-clients-rollback).
- A principal's error names nothing it was not shown (spec 155): duckdb's "Did you mean" and candidate lines
  (the closest names in every attached database, the policy store's own tables among them; a rewritten read's
  physical columns) are cut, a record's physical source reads as the record, a constraint error says only its
  kind, and a missing object or column keeps its name only when the statement wrote it. `ACL NATIVE` and the
  operator's own SQL keep duckdb's text. A refusal because the policy store failed (its PostgreSQL out of
  connections, a store gone) says only its class - `acl: the policy store failed (IO) - the statement is refused`
  (spec 211): the store's text names its database, its tables, the SQL acl sent and the backend's host and address,
  and is the operator's, in the audit's reason; the anonymous operator reads it as it is. A constraint stays an oracle: whether a write breaks a CHECK over a
  hidden column, or a key the RLS hides, tells the writer something about rows it cannot read - weigh it when
  granting writes.
- A name in management SQL is read exactly as duckdb reads an identifier (spec 150): bare in any script
  (`CREATE ROLE größe`), quoted when it is a reserved keyword or starts with a digit (`CREATE ROLE "full"`). Like
  duckdb, a bare name keeps whatever characters it holds - an invisible one or a decomposed spelling too. Names
  compare exactly - a look-alike (a Cyrillic `а`, a modifier letter `ʼ`, `o` + a combining mark) is another name
  and never reaches another's rights. Read the names you are shown with that in mind (the listings show them as
  stored); every `REVOKE` of a grant the role does not hold is refused (`… holds no … - nothing to revoke`), not
  answered with success. A `GRANT` or a `DENY` to a role nobody defined is accepted - a role may come from a
  token's claims alone - so check a deny's role name against the roles you see.
- `CREATE TEMP TABLE` needs the explicit `temp` capability; a temp name is resolved
  "virtual-first" and a miss "keeps today's `Deny("no access")`"; a temp over a granted virtual name
  is refused (spec 050).

### Functions

The gate is **default-deny by category** (spec 072). A function's key is `(database, schema, name, kind)`; a
category is a named set of keys, a row of the policy catalog; a call is admitted when its key is in
a category granted to one of the principal's roles (or to `''`, every role) or is granted by name;
a deny anywhere among the roles - by name or on a category - wins; a key in no category is refused.
Evaluated in this order:

1. the **never set**, in code: `acl_*` ("otherwise one statement `SELECT
   acl_grant_admin('me','passthrough')` defeats the whole model"), `ducklake_*`, `quack_*`, `uc_*`,
   `arrow_scan` / `arrow_scan_dumb` / `seq_scan` (pointers, spec 049; the one exemption is the Flight
   door's own load, set on its session's bound connection - spec 200), `query` / `query_table` / `json_execute_serialized_sql` (SQL past the
   rewriter), a scanner's `*_query` / `*_execute` / `*_attach` (SQL under the node's credentials on
   another server), the engine's `__internal_*` helpers; what takes a statement, a plan or a physical table's name as
   text (`json_serialize_plan`, `json_deserialize_sql`, substrait's functions, `index_key`, `emeans_stream` and
   `emeans_stream_spherical`, and in FROM `histogram`, `histogram_values`, `duckdb_table_sample`), the node's statement
   log (`duckdb_logs`), its external resources, and `reservoir_quantile`, whose sample is as large as the caller says
   (`quantile_cont` and `approx_quantile` stay). No grant re-opens one: the write refuses the name;
2. the key: a bare name resolves among the members of that name and kind - `system.main` first,
   then `system.pg_catalog`, then any other system schema, then a physical catalog's; two physical
   candidates refuse as ambiguous; a qualified name is its own key; a qualified name that is no
   member is duckdb's method-call spelling (`x.lower()`) and becomes the call over the column;
3. the verdict, flat: any deny by name or on a category holding the key → refused; a grant by
   name, or a grant on any category holding the key → admitted; else refused, and the text says
   whether the key is in no category at all;
4. the admitted call is emitted **qualified** to its key - `lower(x)` reaches the binder as
   `system.main.lower(x)` - so a macro named like a builtin in a physical catalog cannot take a
   principal's call; result columns keep the names duckdb gives them.

The shipped categories (`schema/function_categories/`, seeded once when a catalog is created and
never touched by the extension again): every role's from the start - `base` (core compute, the
operators, the names the parser rewrites syntax into), `generators`, `node_facts`, `json`, `icu`,
`spatial`, `inet`, `h3`, `hashfuncs`, `a5`, `geosilo`; nobody's until granted - `readers` (files,
URLs, object stores, other databases: unconfined by construction), `meta` (the `duckdb_*` listings the
rewriter does not substitute, `pragma_*`, the pg-compatibility readers such as `pg_get_viewdef`,
`stats`), `environment` (`getenv`, `current_setting`, `getvariable`,
`which_secret`, `duckdb_secrets`, …), `node` (checkpoints, logging, profiling, sequences, servers). A function of a newly loaded
extension, a builtin a pin bump adds, an admin's macro, a macro in a ducklake catalog: in no
category, refused, until the operator puts it somewhere. `acl_function_status([role])` is the screen
that shows them (`status = 'uncategorized'`).

A function that is told by an argument what else to use is judged by that argument too: `list_aggregate(l, 'sum')` and
its aliases call the aggregate they name, `make_type('T')`, `variant_to_parquet_variant(v, 'T')`, `from_json` and
`json_transform` name types. The argument must be a constant, and all of these but `make_type` take their arguments by
position. `PIVOT … FOR x IN <enum type>` is refused: write the values, or `IN (SELECT …)`.

What spec 041 said of the denylist - "loading an extension extends the function surface, and this
gate is a denylist - so its failure mode is the thing nobody named" - no longer holds: the failure
mode of default-deny is a refusal, and the refusal names the function.

### Depth

A statement that nests deeper than `max_expression_depth` (duckdb's setting, 1000) is refused before it is rewritten.
Each join, set operation and subquery counts, as each expression does; a flat `UNION ALL` of many parts is one. The same
holds for the text of a view, a mask or a filter. `acl_max_template_nodes` (100000) limits how far the arguments of a
statement's virtual functions grow when a template uses an argument more than once.

### Metadata

- The catalog surfaces are **replaced by the principal's own listing**, in duckdb's own shapes
  (specs 010/035): `information_schema.tables|columns|schemata`, `duckdb_tables`, `duckdb_views`,
  `duckdb_columns`, `duckdb_schemas`, `duckdb_databases` (function and view forms alike), and since
  spec 098 `duckdb_functions()` - the function, bare or qualified (`system.main.duckdb_functions()`),
  and the bare name in FROM. "The physical world does not appear in any of
  them" (spec 031). `test/sql/acl_metadata_leak.test` pins
  that an ungranted table "is in none of them, under any name" and that `duckdb_databases()` does
  not list the physical database.
- `duckdb_functions()` answers **what the principal may call** (spec 098): the engine's functions the
  function gate admits for its roles - enumerated from the gate's own model - and the virtual
  functions a call of the principal reaches (with `select`; since spec 115 in every catalog it holds -
  a flat name of the MAIN catalog by its bare name, any other qualified: `c.f`, `c.a.b.f`), with
  their parameters, a table function's `TABLE(…)` result type and comment. A virtual row names only
  virtual things (its catalog, its schema path, its comment) and never a definition; an engine row outside the `system` catalog carries no definition,
  database, schema or the operator's comment - a macro of an attached catalog granted by name is
  listed by name only, and only when that bare name reaches it (not when a builtin or a virtual
  function of that name takes the call). It answers whether or not the role holds `meta`
  (where `acl_function_status` still lists `duckdb_functions` as a member); before spec 098 a `meta`
  grant handed out the engine's whole listing, macro definitions included.
- Surfaces with no filtered form stay denied by the function gate: `duckdb_secrets()`,
  `duckdb_constraints()`, `pragma_table_info(...)` as a function, `duckdb_settings()` (spec 052).
- `DESCRIBE <name>` becomes `DESCRIBE (SELECT * FROM <name>)`, so it describes the rewritten
  relation (spec 025); `SHOW TABLES`, `SHOW DATABASES`, `SHOW SCHEMAS`, `SHOW ALL TABLES` answer
  from the listing; `SHOW VARIABLES` is refused; `PRAGMA table_info` / `PRAGMA show_tables` are
  answered through `DESCRIBE` and every other PRAGMA "stays denied, because a PRAGMA is otherwise a
  setting" (spec 031).
- The session-identity functions answer as the principal: `current_database()`,
  `current_catalog()`, `current_schema()`, `current_schemas()` return the MAIN virtual catalog - and
  so do the keyword spellings `current_catalog` / `current_schema`, which the parser hands over as
  column references (`test/sql/acl_metadata_leak.test`, spec 010 part 3, spec 052 addendum).
- The walker visits every position an expression can sit in - `VALUES` rows included, in FROM and in
  INSERT - so the function gate and the unknown-object refusal hold there as in a select list
  (`test/sql/acl_expression_positions.test`, spec 052 addendum).
- `PIVOT` / `UNPIVOT` go through the same gate (spec 075): the source is resolved and confined like any
  relation, the aggregates and pivot expressions are gated, and the implicit form's column discovery
  (the parser's `CREATE TEMP TYPE ... AS ENUM (SELECT DISTINCT ...)`) runs under the same RLS, so a
  value only a hidden row carries never becomes a column (`test/sql/acl_pivot.test`).
- A grant's projection is probed where it is written (spec 026); since spec 158 a grant never adds or retypes a
  column, so `information_schema.columns` lists the object's columns the grant's test admits. `duckdb_tables().sql` is
  never NULL and `is_insertable_into` "follows the grant, not the physical row" (spec 065,
  `test/sql/acl_listing_truth.test`).
- A listing judges by the read's own rule (spec 205): which objects a principal sees, with which capabilities and
  columns, is decided over the same policy data and by the same chain (an object grant, else the longest schema grant,
  else the catalog grant) as the read. A grant whose caps are `'{}'` hides the object; one that holds no `select` is
  listed and its read refused. A table under a live schema alias follows the role's object grant on it where one names
  it. With two MAIN catalogs no bare name is listed and `SHOW SCHEMAS` marks no schema current, as no bare name is
  read. A listing is one policy version: one that a policy write overtakes is refused ("run it again"); a prepared
  listing executed again after a policy write is refused until it is prepared again
  (`test/sql/acl_listing_one_rule.test`).
- References (spec 022) are "a hint an agent reads, never enforced and granting nothing; visible
  only when both ends and every column it names are".

### Names

- A virtual catalog, schema, object and function - and the physical name it points at - may be named
  the way SQL allows (spec 116) (any case, spaces, a `.` or a `"` inside a part). Every stored name is the
  **canonical key** of its parts: joined by `.`, a part quoted only when it holds `.` or `"`, so a key
  reads back as the same parts and a part is never read as two (`"a.b"` is one schema, beside the path
  `a.b`). Prefix matching on keys stays sound: a quoted part delimits itself.
- Names **compare case-insensitively**, as duckdb's catalog does - in the resolver, the DDL homes,
  the listings and the manage-scope check. A name is never two things: every write takes the spelling
  the policy already stores (the parent schemas, the object itself), and a NEW name that differs from
  any stored name of its catalog only by case is refused where it is written. Joins between the
  policy's own tables then stay exact. The fold is ASCII only, as duckdb's catalog folds - one fold in
  SQL and in C++ - so `"Ä"` and `"ä"` are two names, as in duckdb. When a name nonetheless matches
  more than one object (a function-driver source answering `Orders` and `orders`), the read is
  refused as ambiguous, never served from the union of their grants; a schema alias's tail is taken
  by parts, never by bytes.
- Roles, groups, issuers and clients are values (claims, mapping targets), not SQL identifiers: they
  may be written quoted. Roles and groups compare exactly; an issuer or a client is found in any case
  (its name is unique in any case), and the authorizer reads it the same way (spec 152). A role is
  never `''` - only a function grant names `''`, meaning every role.
- Schema v20 declares `min_reader_version` 20: a build before spec 116 refuses such a catalog rather
  than split a quoted part as a path; the migration refuses while one name is spelled several ways
  and lists them (`test/sql/acl_quoted_names.test`).

### Types

- **Only the system catalog's types can be named** under a principal (spec 099): a cast, a `NULL::t`, a column
  type of a table the principal creates (with its `DEFAULT`, generated column and `CHECK` gated like
  any expression). A type of another database - a user `CREATE TYPE`, an ENUM whose labels are the
  operator's - is refused before bind with `type "<db>.<schema>.<t>" is not available: only the system
  catalog's types can be named` (reason `type_denied`), the same text whether the type exists or not -
  the refusal is ours, so duckdb's "Did you mean" never names the database that has it. A type written
  as text is a type too: `from_json` / `json_transform` (and their `_strict` forms) take a constant
  structure only, every type in it gated the same way.
  A bare name resolves in `system.main` only, so a same-named type of an attached database never
  shadows a built-in. The built-ins, their aliases, `JSON` and the anonymous constructors (`STRUCT`,
  `LIST`, `MAP`, `UNION`, an inline `ENUM('a', 'b')`) stay.
- `duckdb_types()` answers the system catalog's types, once - never another database's, a user
  type, or an ENUM's labels, with or without `meta`.
- **What type a column is exposed as** is the operator's choice - an extension's alias type as its base type or kept,
  an ENUM kept or read as `VARCHAR`, per node and per virtual table - and the read, the listings, the DDL a quack
  client binds and the Flight schema always agree ([management SQL: column types](management-sql.md#column-types)).
  **An ENUM's type carries its whole domain**: whoever sees the column sees every label, whatever RLS leaves
  visible - `acl_enum_types = 'varchar'` (or `SET TYPES (enums = varchar)`) is the control, and `acl_check_catalog`
  reports `enum_domain_exposed` where a predicate narrows a table whose ENUMs are kept.

### Values a write computes

- **The object's, never the client's.** `ON INSERT SET` / `ON UPDATE SET` values (spec 172) are written by the rewrite of every
  write the node decides, over whatever the client sent: `tenant_id = acl_claim('tenant')` makes every row the
  writer's tenant by construction, so a grant's tenant RLS (spec 024) is satisfied without the client sending it. An
  UPDATE never rewrites a column the object computes on an INSERT unless ON UPDATE computes it too.
- **The object's only.** The values belong to the virtual table: another path to the same physical table (a schema
  alias over it, a second relation, `ACL NATIVE`) computes nothing - give it the same clauses, or no write right.
- **They read the row as the object does**, whatever the writer's grant shows (like an object's computed column),
  by design: the admin who grants decides how a column is written, and the writer cannot influence it. So
  `note = 'by ' || secret` writes a hidden column's value into a visible one - write such values on purpose.
- **Markers are the writer's**, baked where the statement is rewritten; `ACL NATIVE` and the operator's physical
  writes compute nothing (break-glass).
- **Fail closed**: a value that no longer binds refuses every such write (`write_value_broken`); an older build that
  cannot read them cannot open the catalog (schema v28, `min_reader` 28).

### Columns and masks

- **One place shapes a column: the object** (spec 158). Its list is a SELECT list over the source; a grant never adds, renames
  or retypes a column. An object grant's `COLUMNS` is a test on the object's column names (`a, b` / `*` /
  `* EXCLUDE (…)`) and its `MASK` what the role reads in place of a column - an expression over the object's
  columns, stored cast to that column's type. So a listing's types are the object's whatever the role, and the
  listing filters the object's columns by the same test the read applies.
- **A star in the object's list is read live** (stage 2): a column the source gains is the object's at once, and a
  grant's `*` / `* EXCLUDE (…)` shows it to its roles before any listing does (the listing follows at the next
  `ANALYZE`). Use a named list where a new source column must wait for the operator. A name the list would read
  twice (duckdb suffixes the second, past a grant's mask) refuses every read instead.
- **A catalog grant carries no columns.** One stored by an older build refuses every read under the grant (fail
  closed) and is the check's `catalog_columns`.
- **The union of roles is monotone**: a role adds what it sees; a column is unmasked when some role shows it without a
  mask. Two different masks of one column refuse the read rather than pick one.
- **Writes keep what the role cannot see.** A masked column is assigned its mask and never takes the client's value;
  a column `COLUMNS` leaves out is neither written nor read by a write's own conditions (`SET`, `WHERE`, `ON`): there
  the target reads as the role reads it, a masked column as its mask. `RETURNING` reads only visible unmasked
  columns. A `MERGE`'s `UPDATE SET *` / `UPDATE BY NAME` is refused under a column policy.
- A grant's predicate reads the physical row, hidden columns included (`country = acl_claim('country')`).
- A struct's fields are protected by masking the column with an expression (`struct_update(address, ssn := NULL)`) -
  spec 102's field paths, with their own write rules, are gone.

### Statements

| statement type | under a principal |
| --- | --- |
| `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE INTO` | rewritten (sections above) |
| `EXPLAIN [ANALYZE]` | needs the explicit `explain` capability on the MAIN grant, then the inner statement is rewritten (spec 052); refused over a DDL that writes the virtual catalog's record - a view, a recorded table, a rename or drop of one (spec 151) |
| `CREATE`, `DROP` | tables and views under `create`/`drop`/`temp` (above); `SECRET` under the explicit `secrets` capability, constant parameters only - kept in the attached secrets service, never `TEMPORARY` there (spec 082); with no service attached (a standalone node, spec 118) kept by the node itself, `PERSISTENT` in its secret files on disk - there `secrets` administers every secret of the node, the operator's included; on a platform node (hugr-node's `hugr_node`, a cluster node by construction) only in the service |
| `PRAGMA` | `table_info`, `show_tables` answered; the rest denied by name (spec 031) |
| `SET` / `RESET` | `TimeZone`, `Calendar` only, session scope, constant value, only on a session of the client's own - a door's bound connection, or `ACL SESSION` (spec 068) |
| `BEGIN` / `COMMIT` / `ROLLBACK` | pass through: "they are session control, not access" |
| anything else | `acl_rewrite: statement type <T> is not permitted under ACL` |

`test/sql/acl_statement_gate.test` pins `CONNECT` and `DISCONNECT` refused ("CONNECT hands every
following statement's text to another executor, stepping around the rewriter"); spec 067 pins
`statement type EXTENSION is not permitted under ACL` for a co-loaded extension's peeled syntax.
Below the statement gate, an unknown query-node type or table-reference form is refused the same way.

### Settings

A principal sets nothing that changes "what a name resolves to (`search_path`), what is read
(`file_search_path`, `enable_external_access`), or what a statement costs (`threads`,
`memory_limit`)" (spec 068). `SET GLOBAL` is refused; `SET VARIABLE` is refused; a listed setting
without a session of the client's own is refused, so a setting never passes from one principal to the next on a
connection a gateway shares. Temporary tables and an open transaction are the connection's: give each user a connection
where they use them (the checklist, section 9). Every setting a decision reads is registered `SetScope::GLOBAL`
and read through the `DatabaseInstance`, so a session-scoped `SET` cannot silently change it (spec 009,
spec 040 addendum for `acl_jwt_clock_skew`); the session-scoped ones are the quack door's tuning and a
client's own context - trace, lineage and a lower listing cap ([settings](settings.md)).

### Doors

`RefuseUnlessServable` refuses to open either door when: no policy
source is configured; `acl_allow_anonymous_admin` is on ("a served client could administer the ACL
with a bare `ACL ADMIN`"); or there is no TLS certificate and the address is
not loopback ("without a TLS certificate the door serves in the clear, so it binds only localhost").
Only the last is lifted by a certificate or by quack's explicit `mode := 'plain'`; the two above
stand regardless. A served connection is bound to its session and parses with `acl_bound`: what acl did not decide
on it is refused before it is planned (spec 200). The quack door additionally demands a server token ("a default-configured quack
accepts whatever a caller sends, and this is the outer fence around that") and refuses `plain` mode
combined with a certificate. Both doors require cert **and** key together.

### Administration

- Administering the ACL is a granted capability (spec 009): `{"manage": true}` on a catalog grant (per
  catalog), or a global `manage` / `passthrough` row in `acl.admins`. "A `manage` scope never
  leaves the virtual catalog (`ACL NATIVE` is `passthrough` only) and never hands out scopes."
- The client writes the marker after the principal: `ACL <mgmt>` needs `manage` or `passthrough`;
  `ACL NATIVE <sql>` - "plain SQL **outside** the virtual catalog - god mode" - needs
  `passthrough`. "Choosing a marker grants nothing by itself."
- "A catalog-scoped `manage` edits its catalogs' content but may not run `GRANT|REVOKE CATALOG` or
  `ALTER GRANT`" - handing out access is privilege administration; `acl_grant_admin` /
  `acl_revoke_admin` require `passthrough`: "no self-escalation".
- A management statement is authorized before it runs. A prefix covers one statement; on a bound connection
  each statement of a batch is decided when duckdb reaches it, so the statements before a refusal have run
  (spec 200); execution itself is not atomic.
- The anonymous `ACL ADMIN` hatch "is off by default the moment a real policy source exists"
  (`acl_allow_anonymous_admin`), and a door refuses to open while it is on.
- What `manage` really is: "may expose, through C, anything the DuckDB instance can reach - the
  grammar's `phys` targets are not themselves restricted … manage scopes belong to trusted
  operators".

### The platform catalog

- **The scopes are a set of bundles, never an order** (spec 117). `observe`, `operate`, `cluster`, `policy` and `passthrough` (spec
  009's global `manage` reads as `policy` + `observe`; a catalog's `manage` capability is that catalog's
  administration) are held side by side; every check asks the set ("may administer" = a bundle that
  writes, a catalog's `manage` or a point grant on a platform function - never `observe` alone), so a
  scope added later cannot be compared into rights it does not carry.
- **Rights on administration are grants on `platform`'s objects**: a bundle, or a point grant / deny on
  one view or function (`platform_grants`, its own table - never a catalog grant, a function grant or a
  category, which could spread it into every listing or hand it to every role). **Only `passthrough`
  grants on `platform` and grants the bundles** - a grantor that can grant everything is everything;
  never to every role, never on `grant_admin`, `revoke_admin`, `grant_platform`, `revoke_platform`, `migrate_catalog` (the passthrough scope's own), `cluster_extension`, `cluster_attach`, `cluster_detach`, `cluster_setting` (the cluster bundle's alone), `view_as` (the policy bundle's - granted by name it would grant nothing; a DENY on it still works) and `console_info` (every holder's). A deny wins over every bundle but `passthrough`.
- **A metadata answer is bounded, never cut** (spec 119): above `acl_metadata_max_rows` the statement is
  refused; the narrowing a listing takes from its WHERE only chooses which physical sources are read - it never
  changes the answer (the WHERE stays as written) and reads only sources behind objects the principal sees.
- **A catalog admin builds only over its granted sources** (spec 118.3): every physical name it stores and
  every table or view a body of its names lies inside a `GRANT SOURCE` of its role - handed out by `policy`
  or `passthrough`; the physical tree it sees under `platform.attached` is the same set. Delegating a catalog
  no longer delegates every attached database. A body's names are judged by the object each one resolves to,
  as duckdb binds it (spec 138): a physical view by its own database, a one-part name in the node's default
  database, a name of no object (a file) refused. What a granted view or function reads inside is the
  constructor's - the virtual catalog is a facade.
- **A stored body holds only what its author may call** (the review of spec 117): a view, a macro
  template, an alias target, an RLS, a column or mask expression, a grant's policy runs as the node when
  read, so an author who is not `passthrough` may store only calls its own function gate admits (its
  roles' categories and grants by name; the never set always refused) - judged where it is written.
  A bare call of a system function in a stored body is always that function, whatever macros the node's databases have.
  Such an author writes a function of another database whole (`<db>.<schema>.<name>`) and a column's method call as a
  plain one (`upper(t.name)`, not `t.name.upper()`).
  `acl_check_catalog` names a body stored before (`body_function_denied`). No definition names the
  policy catalog's own tables, under any reading of the name. A change to an issuer or a client behind
  a mapping to an administering role, a mapping to such a role, and a catalog's `manage` for a role a
  mapping reaches are `passthrough`'s - the names are read as the store resolves them (any case), and a
  batch is judged with what it maps and grants itself, in either order (spec 152). The judgment is made
  when the statement is decided: a statement prepared then is executed as decided.
- **A view as another role sees no more than that role, and reads no rows** (spec 120): `SET SESSION VIEW AS
  ROLE` is `policy`'s or `passthrough`'s, acts only on the session the statement runs under (the call takes no
  session argument, so no session can be put into another role's view by someone else), rewrites the
  session's statements as that role, and refuses every path that returns rows or changes anything - a read of
  an object, a table function, a virtual scalar, `SUMMARIZE`, DML, DDL, management, `ACL NATIVE`, secrets.
  `DESCRIBE` binds what it describes and runs nothing. A role holding administration is viewed by passthrough only,
  the viewer's right is judged on every statement, a function of an attached catalog (whose body may read) is
  refused, and a statement the session prepared outside the mode does not run inside it. The administrator is what
  the audit records.
- **One authorizer.** The grammar and a direct `platform.<op>(…)` compile to the same `acl_*` call and
  are judged by the same table of rights per operation (CATALOG / POLICY / HANDS_OUT / ESCALATES /
  INFRASTRUCTURE), before anything runs; an operation the table does not know is refused.
- **Management calls run at the top level only** - `SELECT platform.f(…)` with one item and nothing
  else, or `CALL platform.f(…)`; in FROM, a subquery, a WHERE, a CTE or per row of another selection
  they are refused at rewrite; on a bound connection a management statement beside a query runs as
  management (spec 200). One call is one
  change and one `admin` audit event.
- **Arguments that carry authorization are constants** (a catalog, a role, an object, a scope): they are
  judged before the call runs, which a `?` parameter cannot be. Other arguments may be parameters, and
  the compiled call carries exactly the user's parameters (the golden rule).
- **The views widen nothing**: they answer what the `acl_*` listings answered a passthrough operator,
  narrowed by scope - a catalog admin reads its catalogs' rows and the names of the roles holding them,
  nothing of identity, categories, resource groups, the cluster or the node. No view carries a secret or
  a handle (an issuer / client shows the secret's name). A missing grant fails closed: the object is not
  listed and is `no access`.
- **No definition reads the policy store itself**: a virtual table, schema alias, expansion, view or
  macro body, RLS or column expression naming the policy catalog's tables is refused where it is written
  - otherwise whoever may write the object could write their own `admins` row. And mapping a claim to a
  role that administers is `passthrough`'s alone, as granting the bundle is.
- **The name is reserved** and synthesized: no virtual catalog takes it, no management call names it,
  a function-driver source answering it is refused on every read, `USE platform` is refused, and the
  v21 migration refuses while a catalog carries it.
- **Absent on the quack door**: quack loads a catalog whole at `ATTACH`; `platform` is listed and read
  only on the Flight door and under the gateway's prefixes.
- **The grammar needs no marker under a principal prefix**, recognized by its leading phrase only
  ([management SQL](management-sql.md#without-the-acl-marker)); a principal holds no physical rights, so a `GRANT`
  there can only mean ours.

### Audit

Every decision is an event, emitted **after** it is made and off the decision path (spec 069). An event never carries
a claim value, a session handle or statement text, a metric attribute never names a role, a subject or an object, and
the audit surface is refused to a principal like every other operator function. What is recorded, and how it is
bounded, is in [Observability](observability.md#what-the-audit-guarantees).

## 3. Capabilities and scopes

| capability | where it is granted | in the unstated default? | gates |
| --- | --- | --- | --- |
| `select` | catalog, schema, object grant | yes | every read of a relation; every virtual function call (specs 003/012) |
| `insert`, `update`, `delete`, `merge` | catalog, schema, object grant | yes | the DML verb on a RENAME-form target; predicate-checked per row (spec 024); a `MERGE` that deletes needs `delete` too (spec 265) |
| `manage` | catalog grant (`{"manage": true}`) | **no** | `ACL <mgmt>` over that catalog; never `GRANT CATALOG` / `ALTER GRANT` / admin scopes (spec 009) |
| `create`, `drop` | schema (or catalog) grant | **no** | `CREATE TABLE|VIEW` into the granted physical home; `DROP`; `CREATE OR REPLACE` = both (specs 016/051) |
| `temp` | MAIN catalog grant | **no** | `CREATE TEMP TABLE` and temp-name resolution on a session connection (spec 050) |
| `explain` | MAIN catalog grant | **no** | `EXPLAIN [ANALYZE]` - "a plan names the physical objects a query resolves to" (spec 052) |
| `trace` | MAIN catalog grant | **no** | `SET SESSION TRACE` on the principal's own session and its own records in `platform.traces`; the plan and the rows scanned in them need `explain` too (spec 222) |
| bundle `policy` (global; spec 009's `manage` = `policy` + `observe`) | `acl.admins` via `acl_grant_admin` | - | the management grammar and the platform functions over every catalog plus catalog-less statements; the policy views (spec 117); session scripts (spec 181), which run as the node - so this bundle is given as `passthrough` is |
| bundle `passthrough` | `acl.admins` via `acl_grant_admin` | - | everything, including `ACL NATIVE`; the only scope that grants bundles and grants on `platform` |
| bundle `observe` | `acl.admins` via `acl_grant_admin` | - | the node views, the load report and `/metrics` (spec 097); administers nothing - implied by `passthrough` and a global `manage` |
| bundle `operate` (spec 118) | `acl.admins` via `acl_grant_admin` | - | the node's runtime: kill a session, set a session's audit level (`OFF` included - its own too) and profile, drain / resume; reads what `observe` reads; administers no policy - implied by `passthrough` |
| bundle `cluster` (spec 118; a platform node's - [hugr-node](https://github.com/hugr-lab/hugr-node), absent on an open node) | `acl.admins` via `acl_grant_admin` | - | `operate` + `ACL CLUSTER …` (settings: resources and tuning only), the cluster views and `drift`; never a source's data nor `ACL NATIVE`; a cluster node's - implied by `passthrough` |
| point grant on `platform.<view|function>` | `platform_grants` via `GRANT VIEW|FUNCTION platform.x` (passthrough) | - | one view (whole) or one function; a deny wins over bundles, not over `passthrough` (spec 117) |

The rules behind the table (spec 012): a grant "written without `CAPS` - or a driver row with
NULL/empty caps - means `select, insert, update, delete, merge`, never `manage`; an explicit `'{}'`
means none"; "an *object* grant that states nothing inherits the catalog grant's caps, so a
refinement never widens by omission"; the capabilities outside the default "are explicit-only and
never inherited". A schema grant "carries **capabilities only** - no RLS, no column list" (spec 015).
Capabilities and predicates union across a principal's roles; column lists union in the object's
order (specs 026/038). **The union is per object, not per row** (spec 146): rows are OR-ed and the column lists united
independently, so two roles that narrow one object differently unite into cells neither reads. A role reading the
`acme` rows without `salary` and a role reading the `globex` rows with it give a principal holding both the `acme`
salaries. Give the roles one person may hold the same column list on an object (or narrow its rows alike). When the
node resolves such a union - a table, a view, a live schema alias, a table function - it records a `policy` event
`role_union_widens`: the object, and each pair of roles with the items one lists on the other's rows (up to 16
pairs; never a value or a predicate), counted as `acl.policy.role_union_widens`. It judges what the policy states: a third role that reads
those rows whole, or the same filter written twice, is no widening. A filter that contains another (a manager's rows
holding an employee's) still reports, hence "may". So does a grant's `*` or `* EXCLUDE (…)` on an object without a
declared column list (reported as `*`), since the node does not look at the source on a query's path. A union is judged
when it is resolved - once per role set, name as written and capability until the policy changes; one resolved while
auditing is `off` is counted, not recorded. A capability's policy is the union of the roles that hold it (spec 145): a
role that may not read the object contributes nothing to what is read (a function call included), nor
a role that may not update it to what an update - or an upsert - may touch; a statement's own
conditions and the `RETURNING` of a row already there read under the read policy.

## 4. Identity

The token model - who verifies, who acquires, the admin's flow menu, session token binding - is in
[authentication.md](authentication.md). What matters for enforcement:

- `ACL ROLE` "trusts the gateway (role + optional default claims)"; `ACL TOKEN` "verifies offline →
  role + claims" (spec 001) - RS256/ES256 (HS256 only from a key pasted into a secret), issuer,
  `exp`/`nbf`, keys found by the issuer's OIDC discovery or named by a secret of the secrets service
  (specs 007/023/095); then exactly one client of the issuer accepts it (audiences required, `azp`,
  conditions - ties refused, never unioned) and makes roles and attributes of it. A role that
  administers - any bundle, any point grant on `platform` (grant or deny) or the `manage` capability on
  a catalog (spec 117) - is reached only through the client's own explicit mapping, never an
  issuer-wide mapping, `UNMAPPED AS ROLE` or `ROLES CONSTANT`, judged at use; a `CONSTANT` attribute is
  a ceiling the token cannot pass. "An unverified token never reaches the scope question" (spec 009).
- A session "carries exactly the prefix's principal, both ways" (spec 040 addendum):
  `SessionOpen` now merges role-default claims exactly as `ACL TOKEN` does, so the same token answers
  the same slice through a door and through a gateway. `acl_jwt_clock_skew` is GLOBAL, like every
  setting a verification reads.
- `acl_session_token_binding='connect'` (default) judges `exp` at establishment only; `'every_use'`
  re-judges it on every statement (spec 059). "An expired token can never *open* a session under
  either setting" (authentication.md).
- The Flight password handshake runs the IdP's password grant as the node's one client with the
  password flow - several are refused, so a password never reaches another customer's IdP, and the
  token endpoint must be on `acl_jwks_locations`; "the IdP's refusal is the gate", told to the client as every refused
  password is, and counted by the node; it is refused on a
  cleartext door and while draining. No key and
  no client secret is ever in the policy catalog or a listing: they live in the secrets service and
  are read at use (specs 064/066/095); a change of an issuer's or a client's connection made there is
  a `connection_changed` policy event.

## 5. Doors and sessions

**Whose secrets read a statement** (spec 207). A session is published on the connection a statement runs on, so a
secrets service knows who runs it; it resolves the user's own secrets only on a connection acl marks the user's context
(`user_context`, acl_connection ACLC 4) and only when it acts for sessions (tresor's `ACT_FOR_SESSIONS`). acl marks one
kind of connection: its own, for a call an administrator wrote into a definition (`acl_user_call`,
`acl_user_call_scalar`). Everything else a session reads - a DuckLake table, an attached source, a reader granted the
ordinary way - is read with the node's secrets. A call's text runs as the reader's statement (the reader's grants, not
the definition author's), on a connection that lives as long as the call. Each file it opens is asked of the server with
the reader's credentials (spec 228): the node-wide HTTP and parquet metadata caches are off there, and what a listing
said of a file does not replace the request, so a reader who may list a prefix and not read a file in it is refused
even when the node has that file cached. The file cache itself (`enable_external_file_cache`) stays shared and serves
an open the server allowed. A value that is a file carrying
its own metadata (`file_size`, `etag`, `last_modified`, `validate_external_file_cache`) - which would skip that
request and be served what another reader cached - is refused. A call needs a session: under a gateway's prefix it is
refused. Whose secrets it reads is the node's configuration - with no secrets service acting for sessions, the node's.
Under a grant `AS USER` a call opens remote files only, checked where the file is opened (spec 270). If what it reads has
other column types when it runs than when the statement was planned, it is refused; run it again.
The user's secrets are served as long as the user's token proves who they are (spec 229): a Flight client that sends its
renewed token on the same connection keeps them, the service being told of each newer token of the same principal. A
quack connection sends its token once, so its user's secrets end with that token - attach again.

**What a call's connection starts with** (spec 212). It carries a fixed list from the session's connection: the memory
budget (`operator_memory_limit`), the portable settings set there (`TimeZone`, `Calendar`, the trace and lineage ids)
and the variables. It carries no other setting: a session script runs as the node and may have put a credential on the
session's connection, and that credential stays there. The metadata caches and the credentials an extension falls back
to without a secret (`s3_*`; `azure_storage_connection_string`, `azure_credential_chain`, `azure_account_name`), which
are the node's, are held off after everything else has run; the user's own secrets are not affected. A user context
script (`ALTER ROLE … SET USER CONTEXT SCRIPT`) then runs there as the node, in the user's context: it acts with the
user's credentials inside that user's calls. That is the `policy` bundle's power, and the reason that bundle is given
as `passthrough` is. A principal can neither write one nor change what is carried: `SET` stays refused under a
principal.

**Handles, tickets and cookies are bearer credentials**, and they come from one minter.
`MintRandomHex` reads `std::random_device` - the OS CSPRNG on glibc, libc++
and MSVC - and checks the device is not deterministic (MinGW before GCC 9.2 "returned a fixed
sequence"): "Refusing to mint beats minting that" (spec 040). Since an addendum to spec
045 the session handle, the Flight ticket id and the Flight session cookie are all minted there. A
handle is "never derived from the token, never logged by us, revocable by `acl_session_close`, and
useless outside this instance".

**Who holds what.**

- Gateway contract (spec 040): `acl_session_open`/`acl_session_sql`/`acl_session_close` mint,
  compose and end; all three are `acl_*` and therefore denied to a principal, so "a client can
  neither mint a session, nor compose a prefix, nor close somebody else's".
- quack (spec 041): the connection id is "a bearer credential in quack's model; our handle is
  separate, minted by us", and never appears in SQL: the door binds the client's connection to it (spec 200). The
  callbacks "run on a fresh
  transient connection of quack's own making".
- Flight (spec 050): the session cookie "only selects a session, and only one of the **same
  principal**" - the match is the principal's identity: the issuer, the subject within it, the roles and
  the claims (spec 227), so two providers' users never merge; "a cookie
  presented with a different principal's token closes the old session and opens a fresh one"; the
  token is verified **before** the idle clock is touched; "Our handle never leaves the server". A
  ticket is a single-use reservation redeemable only by the principal that made it, and "a
  mismatch answers exactly like a handle that never existed: no oracle" (spec 047).

**A session is a connection** (spec 050): statements execute on the session's own held `Connection`
under a per-session lock; temp tables are "per-connection by construction, so no principal can
reach another session's temp through any surface"; duckdb reclaims everything when the session ends.
A cookie-less call gets a per-call session closed on the way out.
- Flight (spec 135): the **session-state cookie** `acl_session_state` is the client's own context, not a
  credential - unsigned on purpose, it grants nothing: on a node that does not know the session every item is judged
  again as if the client sent it now, and a state of another principal carries nothing. How a session moves, and what
  it carries, is in [Deployment](deployment.md#a-session-moves-to-another-node).

**Bounds** (spec 044): a session dies at idle (`acl_session_idle_timeout`, default 900 s) or - under
`every_use` - at `exp`; `acl_max_sessions` (default 1000) is a cap at which "a new session is
**refused**, never an old one evicted"; `SessionOpen` sweeps by itself. Arrow's own session store is
closed alongside ours so it "cannot grow without bound".

**Drain** (spec 066): `acl_drain()` sets one flag every new session crosses, so a draining node seats no new client -
but a cookie-less Flight call of a principal who holds the node's own rights - and never ends a session: established
sessions and a gateway's `ACL TOKEN` / `ACL ROLE` statements keep working, and the drain functions are denied to a
principal. What is refused, what keeps working and the stop sequence are in
[Serving clients: graceful shutdown](serving.md#graceful-shutdown).

**The drain and the unprefixed fence** (spec 042). A quack client composes its bulk
`INSERT … SELECT * FROM scan_data_from_quack_client('<id>', …)` itself (quack f4328c5); it arrives on the connection
the door bound to its session, like any statement, and the rewriter retargets the call to `acl_quack_scan_data`. The
session's principal carries `ingest_stream` set to that exact id, so the never-set scan passes "for that principal and
nothing else". The fence stays for a stock quack's server-generated drain, which carries no principal: while a door of
this instance is open, any unprefixed statement that *calls* `acl_quack_scan_data` or
`scan_data_from_quack_client` is either rewritten under the principal recovered from the stream id
(`connection_id:uuid` → session → principal) or refused: "The refusal is the default and the rewrite
is the exception". With no door open the fence is off - a stock quack's own ingest "is its own business".

**The Flight ingest** (spec 049): the door composes `INSERT … SELECT … FROM arrow_scan()` - the
client's stream attached to that ref as process-local bind input (duckdb #25726), never as SQL text -
as the door's own load, which its C++ sets on the session's bound connection around the one statement
it composes - no text form exists (spec 200: `ACL INGEST` written anywhere is refused); it admits
"exactly one INSERT, MERGE, DELETE or CREATE TABLE statement" (the CREATE form is spec 050/051's
staging and create/replace, MERGE / DELETE a load by key, spec 173). A client cannot author it: nothing
in SQL sets the load, and a principal written on a bound connection is refused. The load is one statement, so a refusal on row N
stores nothing, and the row count is cross-checked against the rows the stream delivered.

**Instance identity** (spec 045 addendum): a door holds a `weak_ptr<DatabaseInstance>` to its
opener; a stop from another instance is refused (`belongs to another database instance`).

## 6. Accepted risks and known limits

Each item below is written down in a spec as accepted, pending or open. None is a data leak; one
confirms a name to an already-granted principal.

- **A binder error echoes a name the client wrote (spec 065, narrowed by spec 155).** For "a
  bare alias, every table function", a misconfigured grant or a drifted source mapping still
  surfaces **duckdb's** binder error, rewritten where the client reads it (spec 155): its `Did you mean` and
  candidate lines (once the source's physical columns) are cut, and a missing column keeps its name only when the
  statement's tokens hold it - else `acl: a column this statement reads does not exist in its source`. What remains:
  an alias written as a guess (`SELECT 1 AS ssn_raw …`) keeps a drifted source column's name, so a principal can
  confirm the guessed name of a column that no longer exists. RLS and masks are not bypassed, and only a principal
  already holding a grant on that object can provoke it. Declared shapes refuse
  cleanly (`acl_rewrite: object "orders" exposes no readable columns`, pinned in
  `test/sql/acl_listing_truth.test`), and "declaring the shape upgrades any given object to clean
  refusals". A mask whose column is gone surfaces duckdb's `Column "ssn" in REPLACE list not found`
  (spec 038). The named compensating control is `acl_check_catalog` (spec 039): run by the administrator, off
  the query path, it probes every stored fact against the source and names what no longer holds -
  the dead declared column included - with the repair each finding wants; the tables listings mark
  a broken object rather than describe a narrower one.
- **A write's constraint error is an oracle (spec 155).** The physical leaf name spec 052 accepted in a write's
  error is gone: an `INSERT`/`UPDATE` naming a nonexistent column gets duckdb's `Table "<virtual name>" does not have
  a column with name …` - the leaf the rewrite substituted reads as the virtual name - and a constraint error says
  only its kind. Whether a write breaks a CHECK over a hidden column, or a key the RLS hides, still tells a
  principal that holds a write capability something about rows it cannot read: weigh it when granting writes.
- **A plan names physical objects - by grant (spec 052).** `EXPLAIN` under the `explain`
  capability shows `phys.schema.table`; "that a principal who may run a query also learns where it
  lands is acceptable *behavior*, but it belongs to a role that was granted it". A **SECURE view**
  as the physical object (duckdb 2.0) keeps the plan to the view's one name: recommended behind any
  relation a role reads with `explain` (spec 052 addendum). It does not keep the
  statistics of a view that only projects: those pass through since duckdb #25969, and our
  row-level predicate is outside the view.
- **`stats()` answers over rows the role cannot see (spec 052 addendum).** Over a
  RENAME or an RLS subquery - and over a secure view that only projects - duckdb's `stats(<column>)`
  reports the physical table's min/max and distinct count. It is in the grant-only `meta` category
  (spec 072): never in a role's default, and a grant of `meta` is the operator saying that role may
  read facts about the data. That grant is the control.
- **Upsert against an invisible row (spec 020).** Under RLS a `MERGE` may insert beside a row the
  principal cannot see; where a unique constraint exists "the failure does disclose that *some* row
  with that key exists outside the principal's slice … a deployment that cares should not grant
  `merge` on a table whose key space is shared across tenants".
- **A very long chain of set operations in a few places ends the process.** duckdb's parser copies the query a named
  `WINDOW`, a new column's `DEFAULT` or an index's expression holds, and the copy recurses once per link, before duckdb or
  this extension can count them. Tens of thousands of `EXCEPT` or `INTERSECT` in one statement can exhaust the stack.
  Reported as [duckdb#31102](https://github.com/duckdb/duckdb/issues/31102). A gateway can limit the length of the text
  it accepts.
- **Concurrency under load is proven the way spec 043 asked for.**
  Isolation is by construction - identity rides in the statement's prefix or in the connection's binding (a
  door's session, `acl_bind_role`; spec 200), never in state another principal shares; each session executes under
  its own lock on its own
  connection - and it is exercised two ways. In process, on every build: four writers of two
  tenants, an auditor with a hidden column and a thread bumping the policy version under them,
  then six threads interleaving two principals' prefixes on one shared connection
  (`test/cpp/test_acl_concurrency.cpp`, under ASan/UBSan in CI; `test/sql/acl_interleave.test`).
  Through the door, with real sources (`make test-e2e`): on each leg two clients stream 20 000
  rows apiece while a reader ticks through the load (zero foreign rows on every tick, and a count
  that is all or nothing - an ingest is one statement), a fourth client is `SIGKILL`ed mid-load
  (its rows stored all or not at all, the door answering afterwards), and a postgres × ducklake leg
  joins across sources under the load. Every assertion is by `id`, never by the computed `tenant`.
- **An ingest is atomic per statement, not per stream (spec 042).** A session that expires
  mid-stream "ends the drain with an error and a partially written table". The fence keys on two
  scan names; "if quack ever drains a stream by another name, an unprefixed write runs natively
  again".
- **Foreign syntax is refused under the prefix (spec 067).** A co-loaded extension's peeled
  statement is an opaque `ExtensionStatement`: "an AST we cannot enumerate is an AST we cannot
  confine". It works only under `ACL NATIVE` (passthrough). An **unprefixed** foreign query "runs
  without the ACL - the same property every unprefixed query has" (spec 017).
- **A grammar extension's syntax is confined, not refused (spec 132).** duckdb's grammar extensions
  are opted into per connection (`SET active_grammar_extensions = [...]`, LOCAL only). The text after
  the prefix parses with that connection's grammar. A statement the extension builds from ordinary AST
  is therefore walked like any other: virtual names resolved, the grant's RLS and projection applied,
  a physical name refused. One that yields an `ExtensionStatement` is refused as above.
  - **The grammar is the connection owner's choice** (gateway, door, operator), never the principal's:
    `SET active_grammar_extensions` and `SET current_dialect` are refused under every prefix, a
    session's own included.
  - **An active extension can change what ordinary SQL means**, since a transform may replace a core
    rule's. Activate only extensions the node trusts, on the connections that need them.
- **The function gate is default-deny by category** (spec 072): a newly loaded extension's functions
  are refused until the operator puts them in a category; quack's functions and `arrow_scan` are in
  the never set, which no grant re-opens.
- **`memory_limit` does not bound everything a function takes.** Long values made inside an expression, and the
  libraries of extensions such as `spatial`, take memory duckdb does not count. A node short of memory ends
  statements, the one that started last first: it cannot tell which one holds such memory, so one that holds little may
  be ended before it. Leave room for it when you size a node, and grant heavy functions by name: see
  [memory that functions take](serving.md#memory-that-functions-take).
- **The listing marks a declared object that is dead (spec 039).** After the source drops a mapped column, a
  read of it fails with the refusal above, the tables listings mark the object in its comment (`acl: broken -
  declared column(s) … no longer exist in the source`) and `information_schema.columns` keeps the contract as
  written, the vanished column included. Likewise "an object whose mask cannot be applied is unreadable but still
  listed" (spec 038).
- **`manage` is trusted-operator territory** (spec 009): its physical targets are unrestricted; "a
  physical allowlist per scope is possible future work".
- **Management and native SQL through the doors** are the session's scope, exactly (spec 009
  addendum; `test_acl_session.cpp`): no scope is refused both, `manage` administers but
  is refused `ACL NATIVE` and cannot grant itself `passthrough`, and `passthrough` runs native SQL
  including the node's control surface - that is the operator path over a door, by decision.
- **The audit trail is the node's events** (spec 069): every decision is an event, delivered to a ring, a JSON-lines
  file and registered sinks; a full queue drops events and counts them (`acl.audit.dropped`).
- **Memory mode** (no policy catalog) is the dev stub: the anonymous hatch is unconditionally open
  there (spec 009), and it cannot serve, list or read a JWKS.
- **`enums = varchar` hides a domain from readers, not from writers (spec 099).** A role that may write
  the ENUM column is told the labels by duckdb's own conversion error (`Could not convert string 'x'
  to ENUM('a', 'b')`) - writing a value is a way to test labels anyway - and its `RETURNING` reads the
  physical row, ENUM type included. A role that holds no write capability sees neither. How the types are exposed,
  probed and checked is in [management SQL: column types](management-sql.md#column-types).
- **`RETURNING` on a refused row** names the grant, not the row - deliberately, "a row identifier
  in the message … would leak the row to the principal" (spec 024).
- **Sessions are per node.** There is no shared session backend; a cluster front routes by cookie, and a Flight
  session whose node goes away moves with its own context only ([deployment](deployment.md#a-session-moves-to-another-node)).

## 7. The live-alias decision: what happens when the source grows

This is policy an operator must read. It was verified by adding and dropping physical columns and tables under
every object form, and it agrees with specs 014/026/029/037/038/065.

**A "live" alias is live and total.** A virtual table that is a plain alias (`CREATE VIRTUAL TABLE
c.orders AS phys.main.orders`, no `COLUMNS`) read through a **whole-table grant** (no `COLUMNS` on
any grant in the chain) shows a column added to the physical source later - `ssn_backup` appeared in
`SELECT *` and in `information_schema.columns` for the role the moment it was added, with nobody
granting it. That is what live means, and spec 014 states it at the schema level: an alias schema
"resolves through the prefix, live: a table added physically is visible at once, and nothing can be
excluded". Verified: a table created in the source after `CREATE VIRTUAL SCHEMA c.raw AS phys.main`
was readable as `raw.newtab` and listed at once.

**A mask is by name.** `MASK (ssn AS NULL)` protects the column named `ssn` and knows nothing about an
`ssn_backup` added later. Whether the new column is *visible* depends only on whether a column list
is in force somewhere in the chain:

| object form | grant | column added to the source | column dropped from the source |
| --- | --- | --- | --- |
| plain alias | whole-table (no `COLUMNS`) | **appears, ungranted** | the object adapts (the rest is readable) |
| plain alias | `COLUMNS (id, tenant, ssn) MASK (ssn AS NULL)` | invisible - not listed | a bare name intersects away (spec 038); a masked name that vanished **refuses** with duckdb's `Column "ssn" in REPLACE list not found` |
| plain alias | `COLUMNS (* EXCLUDE (salary))` | **appears** (every column but the excluded) | the object adapts |
| declared object (`COLUMNS (pk AS id, internal_tenant AS tenant, ssn_raw AS ssn)`) | any | invisible until declared | **the object refuses, it does not narrow** - with `acl: a column this statement reads does not exist in its source` (spec 065 probe A; duckdb's own text named the source's columns until spec 155); the tables listings mark it `acl: broken - …` while `information_schema.columns` keeps the declared columns (spec 039) |
| alias schema (`AS`) | whole-table | a **whole new table** appears and is listed | the table is gone |
| expansion schema (`FROM`) | whole-table | invisible (`no access to object "cur.newtab"`) until `ALTER VIRTUAL SCHEMA c.cur REFRESH`, which reported `1` and made it readable | `REFRESH PRUNE` removes the record (spec 014) |

Three consequences, stated as the decision:

1. **A whole-table grant on a live alias is a grant on the source's future.** A mask
   such as `MASK (ssn AS NULL)` does not cover an `ssn_backup` added later; with a whole-table grant that
   column is readable in the clear. A schema alias likewise exposes every table the source grows.
2. **For sensitive objects, declare the shape.** Give the object an explicit `COLUMNS (…)` list
   (or grant with a `COLUMNS` list): a new physical column is then invisible until it is declared,
   and a dropped one makes the object refuse rather than quietly narrow. Note what "refuse" means
   here: the refusal is duckdb's binder error, rewritten by spec 155 to name no column the statement did not
   write (`acl: a column this statement reads does not exist in its source`) - fail-closed on data. The
   refusal `acl_rewrite: object "orders" exposes no readable columns` is the empty-intersection case on a
   declared object, whatever the row filter - and every write of it refuses too (spec 156). A `DELETE` / `UPDATE` / `MERGE`
   binds the role's read of its target, so a source that dropped the columns a grant names refuses it too
   (spec 157). A policy text - an RLS, a mask, a computed column, a view's SQL - binds only to its own source:
   a name the source lost refuses, never binding to a column of the principal's query (spec 159). A table a
   policy names is stored whole (`<db>.<schema>.<table>`), so a principal's CTE or temp table of that name never
   stands in for it; `CHECK VIRTUAL CATALOG` names a body stored before (`body_table_unqualified`, spec 160).
   Repair is the administrator's, by rewriting the object's list (`ALTER VIRTUAL TABLE … SET
   COLUMNS`): a refresh (`acl_refresh_schema` / `ANALYZE VIRTUAL CATALOG`, spec 010) re-probes
   verdicts and derived schemas but does not heal a declared list - healing it automatically would
   drop a mask silently, which spec 038 refuses. The check-and-repair procedure is spec 039: `CHECK VIRTUAL CATALOG` finds the dead entry,
   `REPAIR VIRTUAL TABLE … REMAP (…)` mends a column that moved, `… DROP MISSING COLUMNS` removes one
   that is gone - and refuses while an object grant masks it, unless told `AND MASKS`, which removes
   the mask by name and counts it.
3. **Expansions record objects; aliases do not.** `CREATE VIRTUAL SCHEMA … FROM` is "a snapshot plus
   edits"; new source tables need `REFRESH`, an excluded object stays excluded, and this is the only
   way to exclude a single table (spec 014: "nothing about this is dynamic-with-exceptions").

## 8. The error contract

Every refusal the extension raises carries a prefix that names its subsystem, then a message that
names **virtual facts only**: "every message a principal can provoke names only what the principal's
own catalog shows - virtual names, virtual columns, the acl prefix" (spec 065). duckdb's own errors under a
principal are rewritten to the same rule (specs 155, 274): a file, a host or a remote database that fails is
"a source of this statement failed" (with the status of an HTTP answer), and the operator reads the cause with `ACL NATIVE`.
A secrets service that no longer accepts the session says "... - connect again": a new session helps. What remains is the
accepted-risk cases in section 6, where duckdb's binder error echoes a name the statement wrote to an already-granted principal.

Prefixes in use, and what each marks:

| prefix | raised by | what it marks |
| --- | --- | --- |
| `acl_rewrite:` | the prefix's reader (`ParserException`), principal resolution (`… token rejected: …`, `… role verification failed`, `… session unknown|expired|idle`), every refusal of the rewriter (`BinderException`), the per-row write check (`InvalidInputException` via `error()`: `the row does not satisfy the grant on "<name>", so it cannot be written`), template errors | **a principal's statement was refused** - the class a client sees most |
| `acl admin:` | the management grammar and the one authorizer, the admin functions, the catalog writers | a management statement or admin function was malformed or not authorized (`a bare ACL ADMIN is disabled - …`) |
| `acl catalog:` | the policy-catalog backend | malformed caps/claim JSON, a failed catalog read/write/transaction, the read-only function driver - the operator's text: a principal is told `acl: the policy store failed (<class>) - the statement is refused` in its place (spec 211) |
| `acl:` | the drain fence (`a streamed insert carries no principal, so it would be written outside the policy (…)`), door runtime refusals returned as `arrow::Status` (`node is draining - not accepting new sessions`, transaction and ticket errors, the password handshake), the multi-relation predicate check, join-expression checks, internal errors (`this build's std::random_device is deterministic, …`) | the door or the store refused something that is not one statement's rewrite; **also** the start of the description text of every `acl_*` setting |
| `acl_flight_serve:`, `acl_quack_serve:`, `acl_flight_stop:`, `acl_quack_stop:` | the serve/stop functions (the precondition check substitutes the function name) | a door could not be opened or closed: preconditions, TLS arguments, an occupied uri, `belongs to another database instance` |
| `acl_define_issuer:`, `acl_use_functions:` | that function | its own argument validation |
| `acl oidc secret:` | the quack provider secret | the **client-side** OIDC secret provider (spec 061), not the node |
| `acl_quack_scan_data:` | the embedded door's drain | internal (`no active stream`) |

Two other texts are not prefixes: `acl embedded door:` is the description of the embedded
server's settings, and `acl_references takes at most one argument: …` / `acl_keys takes …` are
rewriter refusals that reach a client as `acl_rewrite: acl_references takes …`.

What a client may rely on:

- the prefix is stable enough to match on: a message beginning `acl_rewrite:` is a policy refusal
  of the statement, one beginning `acl admin:` is a management refusal, one beginning `acl:` came
  from a door or the store;
- a refusal names the virtual object (`no access to object "cur.newtab"`, `select on "audit_log" is
  not allowed`, `statement type CONNECT is not permitted under ACL`) and never data;
- through the Flight door a refusal arrives as the gRPC status the door chose (`Unavailable` for
  draining, `Invalid`, `KeyError`, …) with the same text; through quack, an authentication or
  authorization refusal is quack's own "Authentication failed" / "Authorization failed" (spec 041).

The rule: **the prefix is the contract; the exception class says which kind of
thing went wrong; the wording after the prefix is not promised.** A client matches on the prefix and,
if it needs more, on a keyword (`no access`, `not allowed`, `read-only`, `draining`) - never on the
whole sentence. duckdb prints the class in front of every message:

| class | printed as | when |
| --- | --- | --- |
| `BinderException` | `Binder Error:` | a refusal or a policy/configuration problem: every `acl_rewrite:` and `acl admin:` refusal, `acl catalog:`, a door precondition (`acl_flight_serve: …`), an occupied uri |
| `InvalidInputException` | `Invalid Input Error:` | the shape of an argument or a token: a NULL where a value is required, malformed JSON, the per-row write check |
| `IOException` | `IO Error:` | the environment, not the policy: a certificate or key that could not be read or parsed, a listen address that could not be bound (`acl_quack_serve: failed to bind …`, `acl_flight_serve: …`) |
| `ParserException` | `Parser Error:` | the prefix itself (`acl_rewrite: …`) or the statement text after it does not parse |

A token that does not verify is refused as `acl_rewrite: token rejected: <reason>` on the prefix
path (`ACL TOKEN '…'`); a door never sees that text - `acl_session_open` answers NULL and
`acl_quack_authenticate` false, and `acl_session_reason` says why a session is gone.

## 9. Hardening checklist

The deployment invariants and what to check before a node serves anyone:

- [ ] **One of two shapes: gateway-only, or doors.** Nothing but the gateway or the doors can open a connection to the
      DuckDB instance. Every unprefixed statement is unrestricted; this is the perimeter. With doors, clients connect
      to the node and every door binds the connection it serves a client on to that client's session (spec 200); a
      client never names a principal.
- [ ] **acl's grammar is every connection's** (spec 200): a door's connection parses with `acl_bound` and runs only
      what acl decided on it (a statement another parser took is refused before it is planned); any other connection
      parses with `acl`, put there as the connection opens and put back after a statement that cleared it -
      `current_setting('active_grammar_extensions')` lists `acl` on a gateway's connection. DuckDB's `allow_parser_override_extension` is no switch of acl's: it
      stays `DEFAULT`, so no other extension's parser override reads a text before acl's grammar.
- [ ] A gateway that serves several users on one connection by a prefix does not pass on their `BEGIN` / `COMMIT` /
      `ROLLBACK` and grants them no `temp`: both belong to the connection, so the next user would run inside another's
      transaction and read another's temporary tables. Otherwise each user has a connection (`acl_bind_role`). A door
      gives each session its own.
- [ ] A gateway checks a client's text before it composes the prefix - valid UTF-8, one statement, accepted by DuckDB's
      tokenizer: DuckDB refuses either kind of text before any extension sees it and draws that error under the whole
      text, the prefix - a token - included (specs 150, 200). `acl_session_sql` makes the tokenizer's check itself; the
      doors write no prefix into a text.
- [ ] A policy catalog is configured (`acl_use_db`); memory mode is the dev stub.
- [ ] `acl_allow_anonymous_admin` is **off** once the first `passthrough` admin exists; the doors
      refuse to open while it is on. It is the bootstrap's escape hatch: end the admin block with
      `SET GLOBAL acl_allow_anonymous_admin=false;` and only then serve.
- [ ] The audit goes somewhere that outlives the node (`acl_audit_sink`, or a registered sink) and
      `acl.audit.dropped` is watched; the load report and `/metrics` answer only an `observe` token
      (spec 097) - `acl_observe_unauthenticated` stays off unless the listener's address is private.
- [ ] Admin scopes are minimal: catalog-scoped `manage` for operators of one catalog, `passthrough`
      for the platform only - it is "the actual god mode" and the only scope that runs `ACL NATIVE`.
- [ ] The control functions are `acl_`-prefixed and denied to principals: `acl_*_serve` / `_stop`, the session
      contract, the ops listing and kill, drain / resume - a client cannot reach any of them. The operator's path
      over a door is a `passthrough` admin's `ACL NATIVE <sql>` (spec 009); a `manage` admin administers policy
      through `ACL <mgmt>` but does not leave the virtual catalog.
- [ ] The `policy` bundle is given as `passthrough` is: it writes session scripts (spec 181), SQL the node runs
      with its own rights on a principal's connection - read them in `platform.session_scripts`. Through one, a
      `policy` holder acts as the node and so steps past the guards its own management writes pass: the role-target
      check (no mapping a claim to a privileged role, no repointing an issuer behind one), the policy store's tables
      no definition may name, the source gate, the bodies judged by their author's function gate - and the rule
      that a scope never escalates itself. That is by design: roles and groups are the policy's, and so are the
      scripts.
- [ ] Sensitive objects declare `COLUMNS (…)`; no whole-table grant sits on a live alias whose
      source may grow (section 7). Schema aliases are used only where "everything, forever" is
      intended; otherwise expand with `FROM` and `REFRESH` deliberately.
- [ ] Explicit-only capabilities are granted by name and reviewed: `create` / `drop` (DDL, ingest create /
      replace, staging), `temp` (session temp tables), `explain` (a plan names physical objects), `secrets` (the
      attached secrets service, spec 082), `ingest` (a bulk load through either door, spec 173), `manage`. None is in
      the unstated default. `EXPLAIN` shows physical names to whoever holds `explain`.
- [ ] `merge` is not granted on tables whose key space is shared across tenants (spec 020).
- [ ] Every loaded extension's functions have been placed in a category or deliberately left out:
      `SELECT * FROM acl_function_status() WHERE status = 'uncategorized'` is the review list
      (spec 072); a name left there is refused, which is the safe side.
- [ ] Grants' predicates and projections carry a `true` verdict (`acl_relations()`,
      `acl_object_grants()` show `rls_checked`); run `acl_refresh_schema` with every source attached
      (spec 027).
- [ ] Doors leave the machine only over TLS (`acl_flight_serve(uri, cert, key)`;
      `acl_quack_serve(uri, token, cert, key)`), or `mode := 'plain'` sits behind a TLS-terminating
      proxy on purpose: a cleartext door binds loopback only, and the password handshake exists only on a TLS
      Flight door. The quack server token is set explicitly.
- [ ] Session bounds fit the deployment: keep the idle reaper on (`acl_session_idle_timeout` > 0 is mandatory under
      `connect` binding); size `acl_max_sessions` for held connections, knowing the cap refuses rather than evicts,
      and that its last quarter is not for a principal who holds a quarter of it already; `acl_max_ingest_rows` where a
      ceiling is wanted.
- [ ] The token binding is chosen knowingly: `connect` (default) means disabling a user at the IdP ends new
      sessions, not open ones; `every_use` ends them at the next statement at the price of long tokens or
      reconnects - choose it where revocation latency matters.
- [ ] Node-local state is planned for: sessions, reservations, drain state and the door registries live in this
      process (registries per process, sessions per `DatabaseInstance`). There is no shared session store: behind a
      load balancer, stickiness is the front's cookie, and each node drains on its own
      ([deployment](deployment.md#several-nodes-behind-a-front)).
- [ ] Issuers and clients (spec 095): every client names the audiences its tokens carry; a client of
      an IdP you do not run is `UNMAPPED IGNORE` (the explicit default) and maps what it grants;
      a role that administers is mapped `FROM CLIENT` only; `acl_jwks_max_stale` is `0` if a failed
      key read must be fatal at once; `acl_jwks_locations` names the origins keys may be read from
      (the default admits https only; a local directory is listed by name - spec 071).
- [ ] Stopping a node follows spec 066: `acl_drain()` → watch the count → `acl_session_kill` for
      stragglers → `acl_flight_stop` / `acl_quack_stop` → close duckdb. Stop the doors before
      closing the instance ([graceful shutdown](serving.md#graceful-shutdown)).
- [ ] The node is not built from the demo: `test/live/serve.sh [flight|quack|all] [--tls]` (`make serve-flight` /
      `serve-quack` / `serve-live`) seeds a demo policy and prints URIs and tokens, and `test/live/RUNBOOK.md` walks
      DBeaver, ADBC and a quack client through it. It is a validation rig, not a deployment template - its issuer is
      a fixture under `test/idp/` signed with a key committed to the repository.
- [ ] The accepted risks of section 6 are known to whoever owns the policy: a binder error echoes a
      column name the statement wrote, and a constraint error tells a writer something about rows it
      cannot read - both only to an already-granted principal.

## 10. Reporting a vulnerability

Report a way past the gate privately, not in a public issue:
[report a vulnerability](https://github.com/hugr-lab/duckdb-acl/security/advisories/new).
[SECURITY.md](https://github.com/hugr-lab/duckdb-acl/blob/main/SECURITY.md) says what to put in the report and which
versions get fixes.
