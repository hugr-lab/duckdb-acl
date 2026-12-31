# Management SQL reference

The policy of the extension - virtual catalogs, the objects in them, roles, issuers and grants - is
administered with a small SQL grammar. Every statement of it compiles, with no side effect at parse
time, into a call of one `acl_*` administration function (`SELECT acl_<fn>(<constants>)`), which then
runs through the normal bind -> execute path. The grammar and the functions are therefore the same
operation; use whichever a script is easier to write in. Both are listed here, family by family, and the
[function reference](functions.md) lists every function in one place.

## Where management SQL runs

A statement is administered from behind one of the `ACL` prefixes:

| Written as                                          | Who writes it              | What it needs                                                                                                                                                       |
| --------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ACL ADMIN <management statement>` (or, marker explicit, `ACL ADMIN ACL …`) | the gateway, anonymously | in the in-memory dev store: always allowed; once a policy source is enabled (`acl_use_db` / `acl_use_functions`): `SET GLOBAL acl_allow_anonymous_admin = true` |
| `ACL ADMIN <plain sql>` / `ACL ADMIN ACL NATIVE <sql>` | the gateway                | native SQL outside the virtual catalog, not rewritten; as above                                                                                                     |
| `ACL ROLE "r" [ACL] <management statement>`         | a principal                | a bundle that administers (`policy`, `passthrough`), a catalog's `manage`, or a point grant on the function (see [Statements and authorization](#statements-and-authorization)) - the `ACL` marker is optional (spec 117) |
| `ACL TOKEN '<jwt>' [ACL] <management statement>`    | a principal                | the same; `ACL SESSION '<handle>' …` is a gateway's session - a door's client writes the statement bare, on its bound connection (spec 200) |
| `ACL ROLE "r" ACL NATIVE <sql>`                     | a principal                | `passthrough` only                                                                                                                                                  |

`ACL ADMIN` is the native context: a statement after it that is not a management form (`CREATE
TABLE`, `INSERT`, `SELECT`, duckdb's own `ALTER TABLE` or `COMMENT ON TABLE`) is plain SQL. The
management forms are recognized by their first words - `ADD`, `GRANT`, `REVOKE`, `MAP`, `CREATE
[OR REPLACE] VIRTUAL|ROLE|ISSUER|CLIENT`, `ALTER VIRTUAL|ROLE|ISSUER|CLIENT|GRANT`, `DROP VIRTUAL|RELATION|
REFERENCE|ROLE|ISSUER|CLIENT|MAP`, `COMMENT ON VIRTUAL`, `ANALYZE VIRTUAL`, `CHECK VIRTUAL`, `REPAIR VIRTUAL` -
and a typo after one of those
is an error, never a fallthrough into native SQL.

The `acl_*` functions themselves can only be called in the native context (`ACL ADMIN SELECT
acl_…(…)`, `ACL … ACL NATIVE SELECT acl_…(…)`, or a plain connection). A principal's own query may
not name any of them.

A principal reaches every management operation also as a function of the system catalog, `SELECT
platform.<op>(…)` at the top level of a statement, judged by the same authorizer, and reads the policy and the node
through `platform`'s views - see [the platform catalog](platform-catalog.md).

### Without the ACL marker

**Under a principal the marker is optional** (spec 117) - under a prefix (`ACL ROLE`, `ACL TOKEN`, `ACL SESSION`)
or on a bound connection (every door, `acl_bind_role`): `ACL ROLE "r" GRANT CATALOG sales TO ROLE analyst WITH
(select)` is the management statement, and `GRANT CATALOG sales TO ROLE analyst WITH (select)`, `CREATE ROLE r`,
`CREATE VIRTUAL TABLE …` are written as in any DBMS. A statement is management when its leading phrase is one of the
grammar's (`GRANT` / `REVOKE` / `DENY`, `CREATE|ALTER|DROP ROLE|ISSUER|CLIENT|VIRTUAL …|FUNCTION CATEGORY|RESOURCE
GROUP`, `MAP`, `DROP MAP|RELATION`, `ADD`, `CHECK|REPAIR VIRTUAL`, `PROFILE SESSION`, `CLUSTER`, `COMMENT ON
VIRTUAL`, `ANALYZE VIRTUAL`); everything else stays an ordinary query rewritten in the virtual catalog - `CREATE
TABLE`, `DROP TABLE`, `ALTER TABLE … RENAME`, duckdb's `COMMENT ON TABLE`, `ANALYZE t` and `CREATE FUNCTION` are
answered as before. `ACL <mgmt>` is still accepted; `ACL ADMIN` and `ACL NATIVE` are unchanged. How a prefix and a
bound connection's batch are decided is in [Statements and authorization](#statements-and-authorization).

### What a statement answers

Every management statement and every top-level `platform.<op>(…)` call answers one row of two columns (spec 179):

| column    | type    | what it says                                                                                     |
| --------- | ------- | ------------------------------------------------------------------------------------------------ |
| `ok`      | BOOLEAN | the statement did what it says; `false` when there was nothing to do (`RESUME NODE` on a serving node, `KILL SESSION` of no session) |
| `message` | VARCHAR | NULL for a plain write; otherwise what happened, in words: what remains (`DRAIN NODE`: `3 sessions still open`), what changed (`REPAIR`: `2 entries changed`), what was refreshed, a migration's report, or a note the platform adds after the write |

A refusal is still an error, never a row with `ok = false`. A statement whose call answers more (a
platform's cluster answer) keeps its own fields after these two. A form that answers rows (`CHECK
VIRTUAL CATALOG`, a platform read function in FROM) answers its rows as before, and so does a direct
`acl_*` call in the native context - the pair is the answer of the grammar and of `platform`.

Writing policy needs a catalog policy source enabled with `acl_use_db`. The function driver
(`acl_use_functions`) is read-only and refuses every write; without any source the store is
in-memory, where `CREATE ROLE`, `acl_define_token` and the legacy wrappers work and the virtual
catalog forms refuse.

## Notation

- `<catalog>.<name>` - a virtual name. The first component is the virtual catalog, the rest the
  path inside it: `sales.raw.orders` is object `raw.orders` of catalog `sales`. Each part is an
  identifier as duckdb reads one (specs 116, 150): a bare word - letters of any script, digits, `_`,
  not starting with a digit and not a keyword duckdb takes as no name (a reserved word like `select`,
  `default`, or a word only a function or a type may be, like `full`, `left`, `join`; `user`, `schema`
  are names) - or a double-quoted (or backtick) identifier with `""` for a quote - any case, spaces, a
  dot inside: `"Sales Mart"."Order Items"`,
  `c."Raw Data".sub."T"`, `"a.b"` (one schema, never the path `a.b`). A double-quoted name is always
  ONE identifier. After a dot any word is a name (`c.select.t`), and a function's own name may be a
  word only a function may be (`GRANT FUNCTION left TO ROLE r`). A name is taken as written - a
  connection's `preserve_identifier_case` does not fold it. A statement refused at such a name says
  so: `… - full is an SQL keyword: a name spelled so is written in double quotes ("full")`.
- `<phys>` - a physical path such as `phys.main.orders` or `pg."Raw Data"."Order Items"`, written
  like a virtual name, or as the legacy single-quoted string holding the whole path
  (`'pg."Raw Data".orders'`).
- Names compare **case-insensitively**, as duckdb's catalog does: `"Upper"` is read as `upper` and
  `UPPER`, and a write naming an existing record lands on it, in the case the policy stores. A new
  catalog, schema, object, function or reference that differs from an existing name of its catalog
  only by case is refused (`… differs only by case from the existing …`); `IF NOT EXISTS` keeps the
  one there.
- `<role>`, `<catalog>` - one identifier each (a bare word or double-quoted). A role or a group is
  a value and compares exactly, an issuer or a client in any case (spec 152); an issuer or a client
  may also be a single-quoted string (an issuer named by its URL).
- The `acl_*` functions take a name argument as its key: the parts joined by `.`, a part that holds
  a `.` or a `"` in double quotes (`acl_add_relation('Sales Mart', 'Raw Data.Order Items', …)`,
  `acl_create_catalog('"x.y"')`). Listings answer each name unquoted (`table_schema` = `Raw Data`);
  a nested schema answers its path, and a schema part with a dot is shown quoted (`"a.b"`, `a."b.c"`)
  so it never reads as two levels. Lineage names a dataset by the same key rules
  (`Sales Mart.main.Order Items`, `c."a.b".Sink`).
- Quoted values take `'…'` or `"…"`; a doubled quote is a literal one. The empty text is `''` - the
  management forms are read by duckdb's tokenizer, to which `""` is an empty identifier, which it
  refuses.
- A body (after `AS` or `MACRO`) is either one quoted string - the whole body, nothing after it - or
  written inline to the end of the statement: a `;` inside a literal does not end it, one outside
  does. In the forms of the virtual catalog's objects (`CREATE | ALTER VIRTUAL …`, `ADD …`) a `$$…$$`
  string is a literal too, and an inline body keeps the comments inside it, not one before its first
  token or after its last.
- A list is written `( … )` or as the legacy quoted csv/JSON string; both are accepted wherever a list
  is taken. `WITH (select, insert)` and `CAPS '{"select": true, "insert": true}'` store the same. A
  comment inside a parenthesised list reads as a space. A list its writer reads with duckdb's parser (a
  key, a reference's pairs and arguments, parameters, a declared result, TYPES, columns, REMAP, the
  quoted form of a role's claims) is read as duckdb reads it - a `$$…$$` string, an `E'…'` string and a
  backtick name are one item - and its reader judges the shape (a key is names, a setting a word); a
  comment in a quoted list is refused, so a stored list reads back as written. An RLS predicate is one
  expression, read whole by duckdb, its comments kept. A list read item by item by acl's own rules (a
  parenthesised claims list, a resource group's limits, an issuer's or a client's lists, a category's
  members) takes a value as one plain literal (`'…'`, `"…"` or a backtick name): a `$$…$$` string or a
  string continued on the next line is refused there. A mask or a REMAP item is SQL and duckdb joins it.
- Keywords are case-insensitive. Statements of a batch are separated by `;`, where duckdb's tokenizer
  ends a statement. A comment may stand anywhere between a form's words, as in SQL.
- Write modes on `CREATE`: `CREATE` refuses an existing object, `CREATE OR REPLACE` overwrites,
  `CREATE … IF NOT EXISTS` keeps what is there. The legacy `ADD` forms always upsert. Where a
  function takes a `mode` argument the values are `create`, `replace`, `skip` and `upsert` (or
  omitted, which is `upsert`). `DROP … IF EXISTS` makes a missing target silent; `ALTER` has no
  `IF EXISTS` - a missing target is an error.

## Choosing the policy source

There is no SQL form; these are called directly.

```sql
SELECT acl_use_db('aclcat');                 -- read policy from the ATTACHed database 'aclcat', schema 'acl'
SELECT acl_use_db('aclcat', 'acl', true);    -- init := true creates/migrates the managed schema first
SELECT acl_use_functions('{"policy_version": "pol_version", "role_catalogs": "pol_role_catalogs",
  "relations": "pol_relations", "relation_columns": "pol_columns", "schema_aliases": "pol_aliases",
  "functions": "pol_functions", "role_claims": "pol_claims",
  "function_categories": "pol_fcats", "function_category_members": "pol_fmembers", "function_grants": "pol_fgrants"}');
```

- `acl_use_db(db[, schema[, init]])` - `schema` defaults to `acl`; `init` defaults to false. A
  catalog whose `schema_version` does not match the build is refused by name.
- `acl_use_functions(slot_map_json)` - the six slots `policy_version`, `role_catalogs`, `relations`,
  `relation_columns`, `schema_aliases`, `functions` are required; every named function must be a
  registered table function. The two sources are exclusive: the last call wins. The three function
  category slots (spec 072) - `function_categories()`, `function_category_members()`,
  `function_grants()`, listings with no arguments and the columns the tables have - are declared
  together or not at all; without them the shipped seed decides what a principal may call.

## Virtual catalogs

```
CREATE [OR REPLACE] VIRTUAL CATALOG [IF NOT EXISTS] <catalog> [COMMENT '<text>']
ALTER VIRTUAL CATALOG <catalog> SET COMMENT '<text>'
DROP VIRTUAL CATALOG [IF EXISTS] <catalog> [CASCADE]
```

A virtual catalog is a shared tree of virtual names with their definitions; roles are granted
catalogs, never objects of their own. Dropping one always removes its definitions; grants held on it
by roles are removed only with `CASCADE`, otherwise the drop fails and names the roles.

```sql
ACL ADMIN CREATE VIRTUAL CATALOG sales COMMENT 'orders and customers';
ACL ADMIN DROP VIRTUAL CATALOG sales CASCADE;
```

Functions: `acl_create_catalog(vcat[, comment[, mode]])`, `acl_alter_catalog(vcat, comment)`,
`acl_drop_catalog(vcat[, cascade[, mode]])`.

## Virtual tables

```
CREATE [OR REPLACE] VIRTUAL TABLE [IF NOT EXISTS] <catalog>.<name> AS <phys>
    [COLUMNS (<item>, …)] [RLS (<predicate>)] [PRIMARY KEY (<column>, …)] [COMMENT '<text>']
ADD TABLE <phys> AS <catalog>.<name> [COLUMNS (<item>, …)] [RLS (<predicate>)]        -- legacy, upsert
```

The four clauses after `AS <phys>` come in any order, each once. `COLUMNS` is a **SELECT list** over the source, read by
duckdb's parser (spec 158):

| Item                         | Meaning                                                                              |
| ---------------------------- | ------------------------------------------------------------------------------------ |
| `name`                       | expose the physical column                                                           |
| `column AS new_name`         | rename                                                                               |
| `<expression> AS name`       | a computed column (`amount * 2 AS total`), evaluated over the physical row           |
| `name: <expression>`         | the same, in duckdb's prefix spelling                                                |
| `a.b`                        | a column of its own named `b` (`struct_extract`), as in SELECT                       |
| `*`, `* EXCLUDE (…)`, `* REPLACE (…)`, `* RENAME (…)`, `COLUMNS('<regex>')`, `COLUMNS(lambda c: …)` | the source's columns, read live (one star per list) |

Each name is an identifier as duckdb reads one (quote a keyword or a name holding other characters); an expression is
any duckdb expression - `['a', 'b']`, `{'k': 1}`, a lambda. An expression without a name, a positional reference
(`#2`) and anything after the list (`FROM`, `WHERE`) are refused. A column's nullability is its
source's: the list carries no `NULL` / `NOT NULL` marks. The legacy quoted form `COLUMNS '<list>'`, `SET COLUMNS`,
`REMAP` and the function forms (`acl_add_relation`, `acl_alter_relation`) read their text the same way.

**A star** (spec 158 stage 2) is read by duckdb as written, so a column the source gains appears at once, and one it
loses goes at once.
- A list holds one star, unqualified and standing alone. Not allowed: `t.*`, a star inside an expression, or
  `* LIKE` (write `COLUMNS('<regex>')`).
- Its expressions (`REPLACE`, the selector of `COLUMNS`) read the source by its columns' names: no subquery, no
  qualified name, no marker in the selector.
- **No name may be read twice.** A star's column and a named item, or two of the star's own, never share a name.
  This is refused where the list is written. If the source later gains a column named like an item, every read
  refuses ("reads a column name twice") and `acl_check_catalog` says `column_duplicate`; `EXCLUDE` the name from the
  star.
- Listings describe the columns as of the write or the last `ANALYZE VIRTUAL TABLE`. `acl_check_catalog` says
  `schema_stale` when the source has moved on.
- An object whose list holds a star is read-only.

```sql
ACL ADMIN CREATE VIRTUAL TABLE c.people AS pg.public.people
    COLUMNS (* EXCLUDE (ssn), '***-**-' || right(ssn, 4) AS ssn_tail);
```

**Values a write computes** (spec 172): `ON INSERT SET (<column> = <expression>, …)` and `ON UPDATE SET (…)` - each
clause once, beside the others - are set by the node on every write it decides: an INSERT (VALUES or SELECT, a Flight
ingest, a quack stream), an UPDATE, each branch of a MERGE. The client's own value of such a column is overwritten.
`new.<column>` is the value the client's write gives a column (NULL on an INSERT that writes none; the row's current
value on an UPDATE that sets none); on an UPDATE a bare column is the row's current value; `current_timestamp` and the
other SQL value keywords are values. No subquery, star, positional reference, parameter, window or DEFAULT inside; the
object must be writable (an alias form). A column computed on an INSERT and not on an UPDATE keeps its value when an
UPDATE sets it. An upsert (`ON CONFLICT DO UPDATE`, `INSERT OR REPLACE`) into such an object is refused - write a MERGE;
so is a principal's `CREATE OR REPLACE` of it. `new.<column>` has the type of what the client wrote (a VALUES literal
is text until it is stored: cast it), and on an UPDATE it repeats the client's expression (a volatile one runs
again). `ALTER VIRTUAL TABLE c.t SET ON INSERT (…) | SET ON UPDATE
(…) | DROP ON INSERT | DROP ON UPDATE` change them; `information_schema.columns.column_default` shows the ON INSERT
expression, `platform.write_values` both.

```sql
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS pg.public.orders
    ON INSERT SET (tenant_id = acl_claim('tenant'), created_at = now(), discount = new.amount * new.discount_rate)
    ON UPDATE SET (updated_at = now(), discount = new.amount * new.discount_rate, changes = changes + 1);
```

A bulk upsert stages the rows in the session, then merges them - each branch computes its own:

```sql
-- adbc_ingest("stage", data, temporary=True), then:
MERGE INTO orders o USING stage s ON o.id = s.id
WHEN MATCHED THEN UPDATE SET amount = s.amount
WHEN NOT MATCHED THEN INSERT (id, amount, discount_rate) VALUES (s.id, s.amount, s.discount_rate);
```

A computed column and an `RLS` predicate are each **one SQL expression**: text with a comment left open, a parameter
or a clause after it is refused where it is written (spec 148); a stored one refuses the reads it would have shaped,
and `acl_check_catalog` names it.

Any column not listed is hidden. With no `COLUMNS` and no `RLS` the relation is an **alias**
(RENAME in place, writable); a list made only of bare names and renames keeps the alias form (spec 171: a listless
`INSERT` writes the columns it shows, a column not listed takes its default); a computed
column or an `RLS` predicate makes it a read-only **subquery**. `RLS` is a predicate over
the physical columns, AND-ed into every read and write; `acl_claim('<name>')` inside it is replaced
by the principal's claim. `PRIMARY KEY` is declared, never enforced; it is a list of column names, read by duckdb's
parser (spec 194: `("a,b", id)` is two columns, each named once). It may name only columns the
declaration has, and a computed column is refused as a key (nothing vouches that it is never NULL). The physical
`<phys>` is not checked at write time: a source attached later is fine - except for a catalog admin, whose
`<phys>` must lie in a source granted to it (spec 118.3), which a grant requires to be attached.
A two-part `<phys>` over an attached database (`pg.orders`) is stored whole, as duckdb finds the object there:
`pg.public.orders` (MySQL: its database; SQL Server: the ATTACH's `default_schema`, else `dbo`). One that also names
a schema of the node's default database is refused as ambiguous - write it whole; one that names only such a schema
is kept as written, since the default database is that node's own (spec 137).

```sql
ACL ADMIN CREATE VIRTUAL TABLE sales.created AS phys.main.orders_physical
    COLUMNS (id, amount) RLS (amount > 0) COMMENT 'positive orders';
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders
    COLUMNS (pk AS id, internal_tenant AS tenant, "odd name") PRIMARY KEY (id);
ACL ADMIN CREATE VIRTUAL TABLE c.totals AS phys.main.orders
    COLUMNS (id, amount * 2 AS total, address.city);
ACL ADMIN ADD TABLE phys.main.orders_physical AS sales.orders COLUMNS (id, amount) RLS (tenant = acl_claim('tenant'));
```

Function: `acl_add_relation(vcat, vname, phys, columns, rls[, comment[, mode[, pk_csv[, on_insert, on_update]]]])` -
`columns` is the SELECT list as text (`id, amount * 2 AS total`), `pk_csv` the key columns, `on_insert` / `on_update`
the items (`''` none; a call without them keeps what is stored).

Related: `ALTER VIRTUAL TABLE`, `DROP VIRTUAL TABLE` / `DROP RELATION`, `COMMENT ON VIRTUAL TABLE`
below.

## Virtual views

```
CREATE [OR REPLACE] VIRTUAL VIEW [IF NOT EXISTS] <catalog>.<name> [(<column> <TYPE> [NOT NULL | NULL], …)]
    [PRIMARY KEY (<column>, …)] [COMMENT '<text>'] AS <select>
ADD VIEW <catalog>.<name> [(<column> <TYPE>, …)] AS <select>                             -- legacy, upsert
```

A view is a full SELECT in physical names, always read-only and always wrapped as a subquery.
`acl_claim('<name>')` in the body is replaced per principal. A declared column list is stored as the
view's shape instead of probing the body at write time; `PRIMARY KEY` and `COMMENT` come before
`AS`, in either order, because the body runs to the end of the statement.

```sql
ACL ADMIN CREATE VIRTUAL VIEW sales.mine AS SELECT id, amount FROM phys.main.orders_physical WHERE tenant = acl_claim('tenant');
ACL ADMIN CREATE VIRTUAL VIEW c.stats (day VARCHAR NOT NULL, total INTEGER) PRIMARY KEY (day)
    AS 'SELECT tenant AS day, sum(amount)::INTEGER AS total FROM phys.main.orders GROUP BY 1';
ACL ADMIN CREATE VIRTUAL VIEW sales.created_view (n BIGINT) COMMENT 'row count' AS SELECT count(*) AS n FROM phys.main.orders_physical;
```

Function: `acl_add_view(vcat, vname, select_sql[, returns[, comment[, mode[, pk_csv]]]])` -
`returns` is the declared column list (`day VARCHAR NOT NULL, total INTEGER`).

### Column types

How a column's type is exposed - in the rows and in every listing alike - is the node's setting,
overridden per object (spec 099). The read, the listings, the DDL a quack client binds and the Flight schema always
agree: the rewriter casts where the source is read, and every listing describes the cast type.

| | values | node setting (`SET GLOBAL`, or the cluster profile) | default |
| --- | --- | --- | --- |
| an extension's alias type (`MSSQL_VARCHAR(n)`) | `base` (its base type) / `keep` | `acl_alias_types` | `base` |
| an ENUM, at any depth of a struct, list, map, array or union | `varchar` / `keep` | `acl_enum_types` | `keep` |

```sql
ACL ADMIN ALTER VIRTUAL TABLE c.accounts SET TYPES (enums = varchar);
ACL ADMIN ALTER VIRTUAL TABLE c.legacy SET TYPES (aliases = keep, enums = default);  -- default = the node's
-- read as an UPDATE's SET list: each key once, each value a word or DEFAULT (not a quoted string)
```

A key not written keeps its value; an operator's redefinition (`ALTER … SET RLS`, `CREATE OR REPLACE
VIRTUAL …`) keeps both - a principal's own `CREATE` registers a fresh record, as it does its comment.
A cast changes only the read - the relation stays writable, a string still reaches the ENUM column.
The cast sits above the row filter: predicates (the object's or a grant's) read the physical values, the projection
and masks the exposed ones - an ENUM orders by its labels' positions, a VARCHAR lexically, so a predicate over the
cast value would change which rows a role sees. The types are probed where the object is written and stored
(`relation_types`; nothing on the query path reads the source): a source retyped since is reported as `types_stale`,
and `SET TYPES` and `ANALYZE VIRTUAL TABLE` probe them again. `acl_check_catalog` also names an entry or a mask that no
longer binds over the exposed type (`types_incompatible`, e.g. `enum_code(...)`) or that makes a type of its own
(`types_mismatch`). A live schema alias, a table function and the memory store are not cast: they expose the source's
types as they are.

`base` is what lets a quack client without the source's extension attach the catalog at all; `keep` is for clients
that have it. **An ENUM's type carries its whole domain**: whoever sees the column sees every label, whatever RLS
leaves visible - `varchar` hides the labels from readers (not from a role that may write the column, see the
[security model](security.md#6-accepted-risks-and-known-limits)), and `acl_check_catalog` reports
`enum_domain_exposed` where a predicate narrows a table whose ENUMs are kept.

## Virtual schemas

```
CREATE [OR REPLACE] VIRTUAL SCHEMA [IF NOT EXISTS] <catalog>.<path> AS <phys schema> [COMMENT '<text>']    -- live alias
CREATE [OR REPLACE] VIRTUAL SCHEMA [IF NOT EXISTS] <catalog>.<path> FROM <phys schema> [COMMENT '<text>']  -- expansion
ADD SCHEMA <phys schema> AS <catalog>.<path>                                                            -- legacy alias, upsert
ALTER VIRTUAL SCHEMA <catalog>.<path> SET PHYS <phys schema>
ALTER VIRTUAL SCHEMA <catalog>.<path> REFRESH [PRUNE]
DROP VIRTUAL SCHEMA [IF EXISTS] <catalog>.<path> [CASCADE]
```

- `AS <phys>` records a **live alias**: any name under the prefix resolves through it in place, a
  table added physically is visible at once, and nothing under it can be excluded. Its objects' columns are
  narrowed like any object's - the catalog grant's `COLUMNS` and an object grant on `c.raw.orders` - and the
  listings show what the read returns (spec 144).
- `FROM <phys>` records an **expansion**: the physical schema is read once, at write time, and one
  alias-form relation record is written per object it holds. A table created physically later is
  invisible until `REFRESH`. Records may then be edited or dropped individually; a record an admin
  changed with `ALTER` stays part of the expansion, one rewritten with `CREATE OR REPLACE` leaves it.
- `REFRESH` adds records for objects that appeared and never rewrites an existing one; records
  dropped on purpose are not re-added. `PRUNE` also removes records whose physical object is gone,
  but only the ones the expansion itself produced. The call returns how many records changed.
  `REFRESH` on a live alias is an error.
- `SET PHYS` retargets an alias. A path may nest (`sales.raw.eu`).
- An alias of a whole database (`AS <db>`) names its tables with their schema: `c.whole.main.orders`, not
  `c.whole.orders` (spec 268).
- An expansion's records are relations of the catalog in their own right, so the schema is dropped
  with them only under `CASCADE`; without it the drop fails and says how many would be orphaned. The same holds for
  object grants under the schema, a live alias's included. `CASCADE` also drops the schemas nested under it and their
  grants. A schema under another live alias is not dropped while it holds object grants: revoke them first (spec 268).

```sql
ACL ADMIN CREATE VIRTUAL SCHEMA sales.raw AS phys.main COMMENT 'everything in main, live';
ACL ADMIN CREATE VIRTUAL SCHEMA sales.curated FROM phys.main;
ACL ADMIN ALTER VIRTUAL SCHEMA sales.curated REFRESH PRUNE;
ACL ADMIN DROP VIRTUAL SCHEMA sales.curated CASCADE;
```

Functions: `acl_add_schema_alias(vcat, path, phys[, comment[, mode]])`,
`acl_expand_schema(vcat, path, phys[, comment[, mode]])`,
`acl_alter_schema_alias(vcat, path, phys)`, `acl_refresh_schema_objects(vcat, path[, prune])`
(returns BIGINT), `acl_drop_schema_alias(vcat, path[, mode[, cascade]])`.

## Virtual functions

```
CREATE [OR REPLACE] VIRTUAL TABLE FUNCTION [IF NOT EXISTS] <catalog>.<name>[(<param> <TYPE>, …)]
    [RETURNS [TABLE] (<column> <TYPE> [NOT NULL], …)] [PRIMARY KEY (<column>, …)] [COMMENT '<text>']
    AS <select template>
  | ALIAS OF <physical function> [COMMENT '<text>']

CREATE [OR REPLACE] VIRTUAL SCALAR [IF NOT EXISTS] <catalog>.<name>[(<param> <TYPE>, …)]
    [RETURNS <TYPE>] [COMMENT '<text>']
    AS <expression template>
  | ALIAS OF <physical function> [COMMENT '<text>']

ADD TABLE FUNCTION <catalog>.<name>[(<param> <TYPE>, …)] [RETURNS [TABLE] (<column> <TYPE>, …)]
    MACRO <select template> | ALIAS [OF] <physical function>                              -- legacy, upsert
ADD SCALAR <catalog>.<name>[(<param> <TYPE>, …)] [RETURNS <TYPE>]
    MACRO <expression template> | ALIAS [OF] <physical function>                          -- legacy, upsert
```

Two forms per kind. A **macro** (`AS` / `MACRO`) is a template in physical names: `acl_arg(n)` stands
for the caller's n-th argument, `acl_claim('<name>')` for a claim; a table-function macro expands as
a read-only subquery, a scalar macro as an expression. An **alias** (`ALIAS OF`) retargets the call
to a physical function in place; an alias of an aggregate is an aggregate, `DISTINCT`, `ORDER BY` and `FILTER` included,
and a macro's call takes none of these. The parameter list types the probe that derives the result schema;
a declared `RETURNS` replaces the probe. `PRIMARY KEY` is accepted on a table function only, after
`RETURNS`, and describes the result; a scalar cannot carry one. The clause order is as written above:
parameters, `RETURNS`, `PRIMARY KEY`, `COMMENT`, then the body or `ALIAS OF`. A table function and a
scalar of the same name are different objects.

```sql
ACL ADMIN CREATE VIRTUAL TABLE FUNCTION sales.created_fn(threshold INTEGER) RETURNS TABLE (id INTEGER) COMMENT 'big orders'
    AS SELECT id FROM phys.main.orders_physical WHERE amount >= acl_arg(1);
ACL ADMIN CREATE VIRTUAL TABLE FUNCTION c.perday(m INTEGER)
    RETURNS (id INTEGER NOT NULL, amount INTEGER NOT NULL) PRIMARY KEY (id)
    AS 'SELECT id, amount FROM phys.main.orders WHERE amount >= acl_arg(1)';
ACL ADMIN CREATE VIRTUAL TABLE FUNCTION sales.created_rng ALIAS OF range;
ACL ADMIN CREATE VIRTUAL SCALAR sales.created_scalar(text VARCHAR) RETURNS VARCHAR AS upper(acl_arg(1));
ACL ADMIN ADD SCALAR sales.tag MACRO acl_arg(1) || '@' || acl_claim('tenant');
```

**A call in the user's context** (spec 207): a definition reads with the node's secrets, except what it wraps in
`acl_user_call('<SELECT …>', values…)` (a table) or `acl_user_call_scalar('SELECT <expression>', values…)` (a value
per row). That text runs as the reader's own statement - the reader's grants, virtual names and functions - on a
connection of acl's bound to the reader's session, where a secrets service acting for sessions (tresor's
`ACT_FOR_SESSIONS`) resolves the reader's own secrets. `$1`, `$2`, … are the values after the text. The definition
declares its result (`RETURNS`), and it needs a session: a gateway's per-statement prefix is refused. On a node whose
secrets service does not act for sessions (or that has none) the call reads with the node's secrets, as everything does
there. The call's connection carries the session's memory budget, its portable settings and its
variables, and runs the user context scripts before the call (spec 212; see [User context
scripts](#user-context-scripts)). A call in the user's context is no part of a column's definition: a principal's `DEFAULT`, generated column
or `CHECK` that calls a function granted `AS USER` is refused - stored, it would run in the session of whoever writes
the table later.

```sql
ACL ADMIN CREATE VIRTUAL TABLE FUNCTION lake.files(path VARCHAR) RETURNS TABLE (id BIGINT)
    AS SELECT * FROM acl_user_call('SELECT * FROM read_parquet($1)', acl_arg(1));
ACL ADMIN CREATE VIRTUAL SCALAR lake.tagged(x VARCHAR) RETURNS VARCHAR
    AS acl_user_call_scalar('SELECT upper($1)', acl_arg(1));
```

Functions: `acl_add_table_function(vcat, vname, sql_template[, params, returns[, comment[, mode[, pk_csv]]]])`,
`acl_add_table_function_alias(vcat, vname, target[, '', '', comment[, mode]])`,
`acl_add_scalar(vcat, vname, expr_template[, params, returns[, comment[, mode]]])`,
`acl_add_scalar_alias(vcat, vname, target[, '', '', comment[, mode]])`. `params` is the parameter
list text (`threshold INTEGER`), `returns` the result declaration (`id INTEGER, amount INTEGER` for a
table function, `VARCHAR` for a scalar); the two empty strings of the alias forms are the unused
parameter and result slots.

Both forms read these texts with duckdb's parser where they are written (spec 194):

- **The parameter list** as a macro's: `name [TYPE] [:= default]`. A parameter may be untyped, and its default is
  not used by the virtual function.
- **A table function's result** as a `CREATE TABLE`'s columns: `name TYPE [NOT NULL]` and nothing else.
  - An explicit `NULL` is the default, as in duckdb.
  - A default value, a generated column or a constraint is refused.
- **A scalar's `RETURNS`** as one type.

So `DECIMAL(10, 2)`, `STRUCT(a INTEGER, b VARCHAR)` and a quoted `"my col"` are one column each, and the listings
show the types as duckdb writes them.

## References

```
CREATE [OR REPLACE] VIRTUAL REFERENCE [IF NOT EXISTS] <catalog>.<name>
    FROM <object> TO <object> ON (<from column> = <to column>, …) | ON EXPRESSION '<sql>'
    [CARDINALITY many_to_one | one_to_many | one_to_one | many_to_many] [OPTIONAL]
    [JOIN asof | positional] [COMMENT '<text>']

CREATE [OR REPLACE] VIRTUAL REFERENCE [IF NOT EXISTS] <catalog>.<name>
    FROM <object> TO FUNCTION <table function>[(<param> => <from column>, …)]
    [ON (<from column> = <result column>, …) | ON EXPRESSION '<sql>'] [CARDINALITY …] [OPTIONAL] [JOIN …] [COMMENT '<text>']

DROP [VIRTUAL] REFERENCE [IF EXISTS] <catalog>.<name>
```

A reference is a declared join path between two objects of one virtual catalog - a hint an agent
reads through `acl_references([object])`. It is never enforced and grants nothing; a principal sees
it only when both ends and every column it names are visible. Its `to_has_key` column says whether the
far end declares a key whose every column the principal sees (what a tool's foreign-key listing names).
`acl_references()` / `acl_keys()` asked about an object - their argument, or `WHERE vcat = … AND
object | from_object | to_object = …` - read only the sources behind it (and, for a reference, its other
end), not every source of the node (spec 121). Ends are virtual names, written with or
without the reference's own catalog in front (`FROM orders` and `FROM c.orders` are the same in
`c.…`). `ON (…)` lists column pairs, each `from = to` of two column names (quoted where duckdb needs it: `"a,b" =
id`); `ON EXPRESSION '…'` is arbitrary SQL in which every column must
be qualified by its end. Exactly one of the two is written for a relation end. For a `TO FUNCTION`
end the parenthesis is the argument substitution - which column of the source row feeds which
parameter, checked against the declared signature, read as a call's named arguments (`param => column` or
`param := column`) - and `ON` names columns of the function's result;
either may stand alone. `CARDINALITY` and `JOIN` accept only the values listed. `OPTIONAL` says the
far side may be absent. The trailing clauses come in any order, each once.

Its hints change in place (spec 120) - `ALTER VIRTUAL REFERENCE c.n SET COMMENT '…' | SET CARDINALITY <c> |
SET OPTIONAL true | false`, `COMMENT ON VIRTUAL REFERENCE c.n IS '…'` (`acl_alter_reference(catalog, name, property,
value)`); its ends and condition only by a re-create.
A mapping (`MAP …`) has no ALTER: it is only its key, so `DROP MAP` + `MAP` is the change.

```sql
ACL ADMIN CREATE VIRTUAL REFERENCE c.orders_customer FROM c.orders TO c.customers
    ON (customer_id = id) CARDINALITY many_to_one COMMENT 'the ordering customer';
ACL ADMIN CREATE VIRTUAL REFERENCE c.order_rate FROM orders TO rates
    ON EXPRESSION 'orders.amount >= rates.rate' CARDINALITY many_to_one OPTIONAL JOIN asof;
ACL ADMIN CREATE VIRTUAL REFERENCE c.cust_orders FROM customers TO FUNCTION orders_of(cust => id)
    CARDINALITY one_to_many COMMENT 'the orders of this customer';
ACL ADMIN DROP VIRTUAL REFERENCE IF EXISTS c.by_secret;
```

Functions: `acl_add_reference(vcat, name, from, to[, to_kind, args, pairs, expr, cardinality, optional, join_method, comment, mode])`
with `to_kind` `relation` (default) or `function`, `args` the substitution text (`cust => id`),
`pairs` the pair list (`customer_id = id`), `optional` `'true'`/`'false'`; `acl_drop_reference(vcat, name[, mode])`.

## Roles

```
CREATE [OR REPLACE] ROLE [IF NOT EXISTS] <role> [CLAIMS (<name> = '<value>', …) | CLAIMS '<name> = <value>, …']
ALTER ROLE <role> SET CLAIMS (<name> = '<value>', …) | '<name> = <value>, …'
ALTER ROLE <role> SET COMMENT '<text>'
ALTER ROLE <role> SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE]   -- spec 181: Session scripts
ALTER ROLE <role> DROP SESSION SCRIPT
ALTER ROLE <role> SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE] -- spec 212: User context scripts
ALTER ROLE <role> DROP USER CONTEXT SCRIPT
ALTER ROLE <role> SET ACT FOR ROLES (<role>, …)                                    -- spec 223: A pool acts for its users
ALTER ROLE <role> DROP ACT FOR
ALTER ROLE <role> SET DOORS (<door>, …) | ()                                       -- spec 251: flight, quack, tds
ALTER ROLE <role> DROP DOORS
DROP ROLE [IF EXISTS] <role>
```

`SET ACT FOR ROLES` lets a service's pool - a principal of `<role>` - run a statement as a user whose token its call
carries, for the user's roles among those named (see [A pool acts for its users](serving.md#a-pool-acts-for-its-users)).
The set as written replaces the one held; a role that administers (a bundle, a catalog's `manage`, a point grant on
`platform`) is refused, and a target that comes to administer later is never taken. The `policy` bundle's alone
(`platform.set_act_for(role, '["a", "b"]')` / `platform.drop_act_for(role)`); `platform.roles.act_for` lists it, and
dropping either role drops the right.

`SET DOORS` says through which doors a principal of the role may come: `flight`, `quack`, `tds`; the set as written
replaces the one held, and `()` is none (a role only a gateway speaks for). A role that states nothing, or `DROP DOORS`,
has the doors of the node's setting `acl_default_doors`: `flight` alone, unless the node says otherwise. Roles add up: a
principal may use a door when one of its roles may, and a role without doors of its own brings the default ones. The
right is judged where a session opens - an open session stays, end it with `acl_session_kill` - and a gateway's prefix
(`ACL ROLE`, `ACL TOKEN`) is not judged. The `policy` bundle's alone (`platform.set_doors(role, '["flight", "tds"]')` /
`platform.drop_doors(role)`); `platform.roles.doors` lists it: `NULL` is a role that states nothing, `[]` one with no
door.

In the list form a claim's name is one word or a quoted name (`"custom:tenant"`, `"tenant id"`). A value is a word,
words joined by `.`, a signed number (`-1`), or a quoted literal (`'eu-west'`), which may hold `,`, `=` or `'`
(doubled). Anything else is quoted: a bare `custom:tenant` or `eu-west` is refused, and so is a value written `E'…'`
or `$$…$$`. A comment inside the list is ignored, and an empty item is none. A quoted name is the name it quotes,
whatever it holds (`"tenant id"` is the claim `tenant id`, `" t "` keeps its spaces).

The quoted form and the function forms (`claims_csv` below) take the same items as a text, which duckdb's parser reads
as a SET list (spec 195): `CLAIMS '"custom:tenant" = ''acme'', unit = eu'`. In that text a name is quoted as duckdb
quotes an identifier, and a value is a string literal, a number, `true` / `false` or a name (words joined by `.`).
Anything else is refused, naming the claim: `eu-west` (it reads as a subtraction), `NULL`, a call, an empty item, a
comment. In every form each item names its claim once, in any case (`tenant = 'a', TENANT = 'b'` is refused).

A role is an internal name that grants attach to. Its claims are defaults: they are what
`acl_claim('<name>')` answers under the bare `ACL ROLE "r"` form, and under a token they fill in only
what the token's claim map did not supply (explicit token claims win). `SET COMMENT` (spec 120) is what a
console shows of the role (`acl_comment_role(role, comment)`); a later `SET CLAIMS` keeps it. `ALTER … SET CLAIMS` replaces the whole
list. Dropping a role takes its grants, object capabilities, admin scope and mappings with it.

```sql
ACL ADMIN CREATE ROLE analyst CLAIMS (tenant = 'acme');
ACL ADMIN CREATE ROLE IF NOT EXISTS analyst;
ACL ADMIN ALTER ROLE analyst SET CLAIMS 'tenant = globex';
ACL ADMIN DROP ROLE IF EXISTS nobody;
```

Functions: `acl_define_role(role, claims_csv[, mode])`, `acl_alter_role(role, claims_csv)`,
`acl_drop_role(role[, mode])`.

## Native users

```
CREATE USER <login> PASSWORD '<password>' | VERIFIER '<verifier>' [ROLES (<role>, …)] [CLAIMS (<name> = '<value>', …)]
                    [COMMENT '<text>'] [IN <service>]
ALTER USER <login> SET ROLES (<role>, …) | SET CLAIMS (<name> = '<value>', …) | SET COMMENT '<text>'
ALTER USER <login> SET PASSWORD '<password>' | SET VERIFIER '<verifier>'
DROP USER [IF EXISTS] <login>
```

A user the node checks itself: a secret of type `acl_user` holding the login, an argon2id verifier (never the
password), a random key, and the roles and claims a token would carry. A user signs in with the password at a door,
or a gateway calls `acl_user_sign_in(login, password)`, and gets a ticket, the node's own token (spec 192). How a
user signs in, what a ticket is and how long it lives are in [Authentication: native users](authentication.md#native-users).

- **The login** is a name or a quoted string (`"dave@corp"`). It is compared case-insensitively.
- **The roles** are role names, read as `CREATE ROLE` reads one. Each must exist.
- **The claims** are written as a role's are. They are what `acl_claim('<name>')` answers for the user.
- **`VERIFIER`** takes a verifier computed elsewhere, so the password never reaches the node. It is an argon2id PHC
  string, `$argon2id$v=19$m=<KiB>,t=<passes>,p=<lanes>$<salt>$<hash>`; a node reads m 8192..262144, t 1..16,
  p 1..4.
- **`IN <service>`** names the secrets service when several are attached. Without a service a standalone node
  keeps the user in its own persistent secret storage, and a cluster node refuses.
- **In a secrets service, the nodes read the user by the service's rule.** Every node reads a user at a sign-in, as
  itself, and the service hands a secret's value only to whom may use it: its own rule that the nodes use every
  `acl_user` secret ([authentication](authentication.md#native-users)). acl grants nothing; after each write
  (`CREATE`, `SET …`) it reads the user back as a node, and a user the nodes cannot read is refused out loud - written,
  signing in once the rule is set (spec 208).
- **`SET ROLES / CLAIMS / COMMENT`** keep the user's tickets: a change counts from the next sign-in.
- **`SET PASSWORD / VERIFIER`** gives the user a new key: every ticket of the user stops verifying, and this node
  ends the user's sessions at once. `DROP USER` does the same.

Who writes a user: the `policy` bundle alone (no point grant reaches these four). A user whose roles hold
administration is passthrough's: creating one, giving one such a role, setting its password, dropping it. A
principal's `CREATE SECRET (TYPE acl_user …)` or `DROP SECRET` of one is refused; `ACL NATIVE` keeps them.

```sql
ACL ADMIN CREATE USER alice PASSWORD 'wonder' ROLES (analyst) CLAIMS (tenant = 'acme');
ACL ADMIN ALTER USER alice SET CLAIMS (tenant = 'globex');
ACL ADMIN ALTER USER alice SET PASSWORD 'another';
ACL ADMIN DROP USER IF EXISTS alice;
```

Functions: `acl_create_user(login, spec_json)` (`password` or `verifier`, `roles`, `claims`, `comment`, `service`),
`acl_alter_user(login, spec_json)` (`roles`, `claims`, `comment`), `acl_reset_user_password(login, password[,
is_verifier])`, `acl_drop_user(login[, mode])`; `acl_users()` and `platform.users` list them, never a verifier or a
key.

## Issuers and clients

```
CREATE [OR REPLACE] ISSUER [IF NOT EXISTS] <name | '<url>'> [URL '<url>'] [FROM SECRET <s> [IN <service>]]
    [KUBERNETES] [<client clause> …] [CLIENT FROM SECRET <s> [IN <service>]]
ALTER ISSUER <name> SET [URL '<url>'] [FROM SECRET <s> [IN <service>]] [CLIENT FROM SECRET <s> [IN <service>]]
    [KUBERNETES] [<client clause> …]
ALTER ISSUER <name> DROP FROM SECRET | DROP CLIENT FROM SECRET | DROP KUBERNETES
DROP ISSUER [IF EXISTS] <name>

CREATE [OR REPLACE] CLIENT [IF NOT EXISTS] <name> ISSUER <issuer> <client clause> … [FROM SECRET <s> [IN <service>]]
ALTER CLIENT <name> SET [FROM SECRET <s> [IN <service>]] [<client clause> …] | DROP FROM SECRET
DROP CLIENT [IF EXISTS] <name>

<client clause> := AUDIENCES ('<aud>', …) | AZP ('<azp>', …)
    | REQUIRE (<path> = '<v>' | <path> IN ('<v>', …) | '<v>' IN <path> | <path> LIKE '<p>', …)
    | ROLES FROM ('<path>', …) | ROLES CONSTANT ('<role>', …) | ROLE CLAIM '<path>'
    | UNMAPPED IGNORE | UNMAPPED AS ROLE
    | ATTRIBUTES (<name> = '<path>' | <name> = ('<path>', …) | <name> = CONSTANT '<v>', …)
    | CLAIM MAP (<jwt path> => <name>, …) | CLAIM MAP '<json>'
    | SUBJECT '<path>' | SUBJECT ('<path>', …) | TOKEN TYPE '<typ>'
    | CLIENT ID '<id>' | FLOWS (password | authcode | device | client_credentials | tds, …)
```

An issuer is the trust anchor of one IdP (spec 095); a client is which of its tokens count and what
they become. The model, the routing and the role rules are in
[authentication.md](authentication.md#issuers-and-clients). The clauses come in any order,
each once - and `ROLE CLAIM` / `ROLES FROM` (both the role sources) and `ATTRIBUTES` / `CLAIM MAP`
(both the attributes) are one clause each: the second would take effect while a reader saw the first.

A value in these lists - an audience, a flow, a role, a claim path, a `REQUIRE` value - is a word,
words joined by `.` (`realm_access.roles`), a number (`-2`) or a quoted string; anything else is
quoted (`'acme-prod'`, `'https://acme/roles'`, `'custom:tenant'`). An empty item is none. A
`REQUIRE` path is never single-quoted (`'v' IN path` is the contains form); a quoted path is
double-quoted. A bare `TRUE` / `FALSE` is lower-cased, as a boolean claim reads. A list that does not
read so is refused saying how its items are written.

- **The short form.** A quoted URL in place of a name, with client clauses, is one issuer and its
  implicit client of the same name - `UNMAPPED AS ROLE`, flows `authcode, device` for a public client
  id (`password` when its `CLIENT FROM SECRET` carries a `CLIENT_SECRET`), set when it is created.
  The door's password flow is otherwise written explicitly, and only one client of a node may run it.
  `ALTER ISSUER` changes the implicit client too; `ALTER CLIENT` / `DROP CLIENT` refuse it.
- **No key and no credential here.** `KEYS`, `ALGS` and `CLIENT SECRET` are refused and name where
  they go: an `oidc_issuer` (`URL`, `KEYS`, `KEYS_FROM`, `ALGS`) or `oidc_client` (`AUDIENCES`,
  `CLIENT_ID`, `CLIENT_SECRET`) secret of the node's secrets service, named by `FROM SECRET`. Without
  them the keys come from the issuer's OIDC discovery.
- **`KUBERNETES`** (spec 225) - the cluster's own issuer: its discovery document and keys are read with the
  node's service account token, over TLS verified by the cluster's CA alone; the URL is `https://`. See
  [authentication.md](authentication.md#a-kubernetes-clusters-own-issuer).
- **Write checks**: one URL per issuer; every client has audiences (on it or in its secret); a
  parameter is on the object or in its secret, never both; two clients of one issuer that would
  accept the same tokens are refused (judged at use when `REQUIRE` is involved); `FLOWS` needs a
  client id; a role with an administration scope is never a `ROLES CONSTANT` nor mapped for every
  client of an issuer. A named secret must exist in the service, with the right type.
- `CREATE` refuses an existing issuer or client, `OR REPLACE` overwrites it, `IF NOT EXISTS` keeps it
  (spec 013). `DROP ISSUER` and `CREATE OR REPLACE ISSUER` take its implicit client and every mapping
  scoped to either (`DROP` is refused while an explicit client names the issuer); `DROP CLIENT` takes
  its mappings, and so does a `CREATE OR REPLACE CLIENT` that moves it to another issuer.
- A write judges what it changes: a client or mapping it did not touch is not refused again (a role
  made an administrator after it was mapped issuer-wide stops counting at use, it does not block the
  next write).

```sql
ACL ADMIN CREATE ISSUER 'https://kc/realms/x' AUDIENCES ('account') ROLE CLAIM 'realm_access.roles'
    CLAIM MAP (tid => tenant) CLIENT ID 'acl-cli';
ACL ADMIN CREATE ISSUER kc URL 'https://kc/realms/y';
ACL ADMIN CREATE CLIENT desktop ISSUER kc AUDIENCES ('account') AZP ('acl-desktop')
    ROLES FROM ('realm_access.roles') ATTRIBUTES (tenant = 'tenant') CLIENT ID 'acl-desktop' FLOWS (authcode, device);
ACL ADMIN CREATE CLIENT door ISSUER kc AUDIENCES ('account') AZP ('acl-door') ROLES FROM ('roles')
    FLOWS (password) FROM SECRET kc_door IN corp;
ACL ADMIN ALTER CLIENT desktop SET UNMAPPED AS ROLE;
ACL ADMIN DROP CLIENT door;
```

Functions: `acl_define_issuer(name, spec_json[, mode])`, `acl_alter_issuer(name, spec_json)`,
`acl_drop_issuer(name[, mode])`, `acl_define_client(name, issuer, spec_json[, mode])`,
`acl_alter_client(name, spec_json)`, `acl_drop_client(name[, mode])` - the specs are the JSON the
SQL forms compile to (authentication.md). Listings: `acl_issuers()`, `acl_clients()`.

Every location the node reads keys from - the discovery document, its JWKS, a secret's `KEYS_FROM` -
must start with a prefix in `acl_jwks_locations` (GLOBAL, default `https://`; `..` is refused
anywhere), judged where it is read (specs 071, 095).

## Role mappings

```
MAP GROUP | CLAIM '<value>' FROM CLIENT <client> | ISSUER <issuer> TO ROLE <role>
DROP MAP GROUP | CLAIM '<value>' FROM CLIENT <client> | ISSUER <issuer> TO ROLE <role>
```

A mapping turns a value found at a client's `ROLES FROM` paths into a role: `GROUP` for a group
identifier (an EntraID GUID), `CLAIM` for a plain claim value - scoped to one client, or to every
client of one issuer. One value may map to several roles; a token's roles are the union. A role that
holds an administration scope is mapped `FROM CLIENT` only.

```sql
ACL ADMIN MAP GROUP 'g-0001' FROM CLIENT desktop TO ROLE analyst;
ACL ADMIN MAP CLAIM 'ops' FROM ISSUER kc TO ROLE operator;
ACL ADMIN DROP MAP GROUP 'g-0001' FROM CLIENT desktop TO ROLE analyst;
```

Functions: `acl_map_role(scope_kind, scope, source, external_value, role)` and
`acl_drop_role_mapping(scope_kind, scope, source, external_value, role)`; `scope_kind` = `client` |
`issuer`, `source` = `group` | `claim-value`. Listing: `acl_role_mappings()`.

## Catalog grants

```
GRANT CATALOG <catalog> TO ROLE <role>
    [WITH (<capability>, …) | CAPS '<json>'] [MAIN] [RLS (<predicate>) | RLS '<predicate>']
    [VERSIONS <versions> | VERSIONS '<versions>'] [COMMENT '<text>']
ALTER GRANT CATALOG <catalog> TO ROLE <role>
    SET CAPS '<json>' | SET RLS '<predicate>' | SET MAIN true | false
REVOKE CATALOG <catalog> FROM ROLE <role>
REVOKE TABLE | VIEW | OBJECT <catalog>.<name> FROM ROLE <role>
```

The grant that makes a catalog resolve for a role. `REVOKE TABLE | VIEW | OBJECT` (spec 120) takes one object's own
grant (`GRANT TABLE … CAPS …`) - its caps, policy and columns; the catalog's or a schema's grant then decides that
object again (`acl_revoke_object(role, catalog, name)`). Policy-level, like every grant. Clauses after the role come in any order, each once.
`VERSIONS` limits the versions of the catalog's time-travel tables the role reads ([below](#versions-of-a-time-travel-table));
an object grant that states none takes the catalog grant's, and `ALTER GRANT` keeps it.

- **Capabilities.** `WITH (…)` is the list form of `CAPS '{"select": true, …}'`. A grant that states
  nothing holds every data capability - `select`, `insert`, `update`, `delete`, `merge` - and never
  `manage`; `CAPS '{}'` holds none. A `MERGE` with a `DELETE` branch needs `delete` beside `merge`.
  The capabilities outside that default are explicit-only and never implied: `manage` (administer this catalog, see
  below), `create`/`drop` (reserved - a principal never creates a schema, spec 113),
  `temp` (session temp tables on the Flight door), `explain` (EXPLAIN), `secrets` (the node's
  secrets service, see below) and `trace` (a client tracing its own session, see
  [tracing a session](#tracing-a-session)) on the main catalog grant, and `lineage` (the catalog's definition lineage,
  `acl_lineage_definitions` - [lineage](lineage.md#a-catalogs-definitions-on-demand)) on any catalog grant,
  and `ingest` (a door's bulk load, [serving](serving.md)) on what the load writes - beside `insert` / `merge` /
  `delete` on the object, `create` on the home schema, `temp` on the main catalog grant - each held only when named.
  An unknown name is stored as written and enforces nothing. A capability's name is a word (ASCII
  letters, digits, `_`): each item of `WITH (…)` is one - bare or double-quoted, lower-cased, the same
  one twice counting once - and `CAPS` JSON naming anything else, or a capability twice (names compare
  case-insensitively), is refused where it is written. Each clause of a grant is written once.
- **`MAIN`** marks the catalog whose objects the role addresses unqualified. A principal with more than
  one main catalog across its roles resolves only qualified names.
- **`RLS`** is the grant's own predicate, AND-ed onto every object of the catalog for this role (and
  onto the object's own). A catalog grant states **no columns** (spec 158): which columns a role sees, and masked how,
  is the object grant's (`COLUMNS` / `MASK` [below](#object-grants)). A list stored on a catalog grant by an older build
  refuses every read under that grant, and `acl_check_catalog` reports it (`catalog_columns`, the repair
  `acl_alter_grant(role, vcat, 'columns', '')`). When an object grant leaves no column, every read and every
  write of the object by the role refuses, whatever the `RLS` (spec 156). A `DELETE`, `UPDATE` or `MERGE`
  binds the role's read of its target first: one whose columns are gone from the source - or, over an object without a
  list, never were there - refuses rather than writing (spec 157). A grant narrows, it never widens. Across roles the
  effective policy is the union of the roles that hold the capability exercised (spec 145): a role that
  may read without a narrowing grant lifts it for a principal holding both, while a role that may not
  read - one with `insert` only, an object grant `CAPS '{}'` - lifts no read role's filter or columns;
  likewise for each write verb, and for a function call (a read). An upsert (`ON CONFLICT DO UPDATE`,
  `INSERT OR REPLACE`) updates the row already there: it needs `update`, under the update's policy;
  `OR REPLACE` is refused under a row or column policy. `RETURNING` of a row already there (UPDATE,
  DELETE, MERGE, an upsert) reads: it needs `select`, and is refused where a role whose policy the verb
  unites may not read; a plain INSERT's returns what was written.
- `CAPS '{"manage": true}'` is the catalog-scoped administration scope: the role may run the
  management grammar over this catalog's content (and only that - see [Statements and
  authorization](#statements-and-authorization)).
  Managing a catalog does not imply reading it.
- **`COMMENT`** (of a catalog's, a schema's and an object's grant) says why the grant is there, and comes last. A grant
  written again without one keeps it; `COMMENT ''` takes it off. No right reads it.
- `ALTER GRANT` changes one property and keeps the rest; its values are always quoted strings, and
  `MAIN` takes `true` or `false` only.

```sql
ACL ADMIN GRANT CATALOG sales TO ROLE analyst WITH (select, insert) MAIN;
ACL ADMIN GRANT CATALOG sales TO ROLE compliance CAPS '{"select": true}' MAIN RLS 'tenant = acl_claim(''tenant'')';
ACL ADMIN GRANT CATALOG c TO ROLE fnarrow WITH (select, explain) MAIN;
ACL ADMIN ALTER GRANT CATALOG sales TO ROLE analyst SET CAPS '{"select": true, "manage": true}';
ACL ADMIN REVOKE CATALOG sales FROM ROLE auditor;
```

Functions: `acl_grant_catalog(role, vcat, caps_json[, is_main[, rls, columns[, versions[, comment]]]])` (`columns` empty, spec
158), `acl_alter_grant(role, vcat, field, value)` with `field` = `caps` | `rls` | `main` (and `columns` to clear a
stored list),
`acl_revoke_catalog(role, vcat)` - the revoke also removes the role's schema and object grants in that catalog. A role that holds no grant there is refused (`holds no grant on catalog`), as
`REVOKE TABLE` and `REVOKE ADMIN` are: a revoke never answers success for a name it did not find.

## Schema grants

```
GRANT SCHEMA <catalog>.<path> TO ROLE <role> [WITH (<capability>, …) | CAPS '<json>']
    [INTO <phys schema> | VIRTUAL ONLY] [COMMENT '<text>']
REVOKE SCHEMA <catalog>.<path> FROM ROLE <role>
```

The middle level of the grant chain: capabilities for everything under a schema path, including
objects that appear in it later. It carries capabilities only - `RLS`, `COLUMNS` and `MASK` are refused
unless empty, and `manage` is refused at this level. Capabilities resolve by the longest granted prefix of
a name (`object -> schema -> catalog`); a level that states none inherits from the nearest ancestor
that does, and the inheritance is materialised when a grant or a schema changes. `REVOKE` re-points
the subtree at the next ancestor. A schema grant does not make names resolve - the role still needs
the catalog grant.

`create`/`drop` on a schema grant are the right to create/drop **objects** in it (neither implies the
other; schemas themselves are the operator's). Where a role's `CREATE` lands is the grant's
decision: `INTO <phys schema>` names the physical schema (checked to exist); `VIRTUAL ONLY` lets the
role only register objects that already exist physically; neither follows the schema declaration (an
alias creates in what it aliases, an expansion in its origin). A principal's own DDL then records the
object through `acl_register_created` / `acl_register_existing` / `acl_register_view`, which a
principal cannot call directly. The record is written at the DDL's end - in its transaction, or after
its autocommit's commit (spec 200) - and is no statement of the batch: the DDL answers as DuckDB answers it
(a `CREATE TABLE … AS` its row count), nothing of the physical name or of a view's rewritten body. A
principal's view is its record alone, a `PRAGMA acl_register_view(…)` answering `Success` and no row. In a
quack batch (`CREATE TABLE …; SELECT …`) the `SELECT` answers. Over Flight the door runs a DDL as text (spec 153), so a `CREATE TABLE`,
`DROP TABLE` or table `RENAME` in an expansion - the DDL and its record - works there too. With `drop`
on an expansion, a `DROP` or `CREATE OR REPLACE` acts on the physical table, one the expansion does not
show included. In an expansion, `CREATE TABLE IF NOT EXISTS` of a name with
no record is refused when a physical table holds it - it would adopt a table the expansion does not
show (`VIRTUAL ONLY` registers what exists, by design). A table does not replace a view, nor a view a table, and
a view that stands over a physical object of the schema's source is the operator's to drop or rename. An `EXPLAIN` of a DDL that writes a record (any
`RENAME` among them) is refused; one in a live alias's schema explains, and a no-op answers the empty
`Success` it always did.

```sql
ACL ADMIN GRANT SCHEMA sales.raw TO ROLE analyst WITH (select) COMMENT 'raw zone, read only';
ACL ADMIN GRANT SCHEMA sales.vs TO ROLE ingest WITH (select, insert, create, drop);
ACL ADMIN GRANT SCHEMA sales.vs TO ROLE lander WITH (select, create) INTO phys.staging;
ACL ADMIN GRANT SCHEMA sales.vs TO ROLE curator WITH (select, create) VIRTUAL ONLY;
ACL ADMIN REVOKE SCHEMA sales.raw.eu FROM ROLE analyst;
```

**What a principal's DDL may say** (spec 113 - so a stock dbt project runs unchanged):

- **Names** are `[<vcat>.]<schema path>.<object>`. The first part is a catalog when it names one the
  principal holds a grant on (any of them, not only the MAIN one - with several catalogs the
  three-part name picks one); otherwise the name is a path in the MAIN catalog. Schemas nest: the
  object's home is the longest granted schema prefix. A first part that is both a catalog of the
  principal and a schema of its MAIN catalog is refused as ambiguous.
- **`CREATE [OR REPLACE] TABLE|VIEW`** and **`DROP TABLE|VIEW [IF EXISTS]`** in the home; `CASCADE`
  is taken off, so a drop never reaches past the one object (an object with dependents refuses).
  A `REPLACE` is refused for an object that carries the operator's predicate or columns, and a view does not
  replace a table. A view never takes the name of an object of its live schema alias, by `CREATE` or by `RENAME`; one
  the operator put over such an object is the operator's to drop or rename (spec 268).
- **`CREATE SCHEMA IF NOT EXISTS`** on a schema the principal holds is a no-op; without `IF NOT
  EXISTS` it is "already exists"; a schema it does not hold is refused - schemas are the operator's.
- **`ALTER TABLE|VIEW … RENAME TO`** in the same home, priced at `create` + `drop` on it: the new name
  must not be a record of the catalog, an object carrying the operator's declarations (a predicate,
  columns, keys, references, a grant by name) keeps its name, an expansion's record follows the
  object, and a rename is a lineage run (old name in, new name out) with a `DROP` of the old
  name and, where a record exists, a `CREATE` of the new one. Every other `ALTER` is refused.
- **dbt-duckdb's introspection** reads the principal's listings: `system.information_schema.*` and
  `system.main.duckdb_*` are their bare forms, and `duckdb_indexes()` / `duckdb_constraints()` answer empty (a
  principal's catalogs hold no index or constraint; a physical one never shows).
- dbt through quack: the `table`, `view` and `incremental` (`append`) materializations run as they
  are. `delete+insert` / `merge` incremental strategies fail in the quack client itself (`DELETE`
  through an attached quack catalog is not planned there), before the node sees them.

Functions: `acl_grant_schema(role, vcat, path, caps_json[, comment[, into, virtual_only]])`,
`acl_revoke_schema(role, vcat, path)`, and the repair call
`acl_rematerialize_schema_caps(vcat[, path])`, which rebuilds a subtree's inherited rows from the
nearest ancestor that states capabilities (function only).

### A record follows the client's ROLLBACK

The record is written in the policy store's own transaction, so other sessions see it before the client's
`COMMIT`. A `ROLLBACK` (an aborted transaction's `COMMIT`, a closed connection) takes back what the client's
records wrote, newest first (spec 154):

- a created object's record goes - with a grant or a comment written on it meanwhile, as a `DROP` takes them;
- a dropped one comes back with its grants, references and comments, but only when nothing else was written to
  the policy store since the `DROP` (one `CREATE ROLE` by anybody is enough) - otherwise it stays dropped, which
  only the event names: add the record and its grants again. An operator's `REVOKE CATALOG`, `DROP ROLE` or schema
  drop meanwhile is never undone by it, and the object then stays dropped (fail closed: no grant it had comes back
  without it);
- a replaced view gets its old body back, and a renamed object its old name, unless another write changed them
  meanwhile (a renamed object the transaction created goes back and goes whatever was written on it).

What is not taken back is left as the write made it, with a `policy` event `record_not_undone`. A `USE` is not
taken back (a setting, as in duckdb). A node that crashes - or a session moved to another node, until its old
node ends it - takes nothing back: a crash before the `ROLLBACK` leaves the records as written - a created one is
reported by `acl_check_catalog` (`source_missing`), a dropped one stays dropped. An operator's own management
statement is no record: it commits at once, whatever the operator's transaction does.

## Object grants

```
GRANT TABLE | VIEW | OBJECT <catalog>.<name> TO ROLE <role>
    [WITH (<capability>, …) | CAPS '<json>'] [RLS (<predicate>)]
    [COLUMNS (<name>, … | * | * EXCLUDE (<name>, …))] [MASK (<column> AS <expression>, …) | MASK '<items>']
    [VERSIONS <versions> | VERSIONS '<versions>'] [COMMENT '<text>']
```

The three keywords are the same statement: the name may be a table, a view, a table function or a
scalar of the catalog (not a bare schema alias). An object grant refines the catalog grant for this
role: capabilities it does not state are inherited from the catalog grant, never widened by omission;
`CAPS '{}'` takes every capability away. `RLS` is AND-ed onto the catalog grant's predicate and the
object's own. On a view the policy applies to the view's output, on a table function to its result;
`RLS` / `COLUMNS` / `MASK` on a scalar is refused. The target must exist.

**What the role sees** (spec 158). The object says what its columns are; the grant says which of them the role
sees and what it reads in place of some:

- **`COLUMNS`** is one of three forms, a test on a column's name - never a list of new columns:
  - `COLUMNS (id, amount)`: only those columns;
  - `COLUMNS (*)`, or no `COLUMNS`: every column of the object;
  - `COLUMNS (* EXCLUDE (salary, ssn))`: every column but those.

  The names must be columns the object exposes (refused otherwise); they are stored in the object's spelling and
  order. A column the source gains later is seen under `*` and `EXCLUDE`; one it loses disappears.
- **`MASK (<column> AS <expression>, …)`**: what the role reads in place of a column the grant shows (a mask of a
  column `COLUMNS` leaves out is refused). The expression reads the object's columns, not the physical row; it is one
  expression as duckdb reads it, judged by its author's function gate (spec 117) with its tables stored whole (spec
  160). It is stored cast to the column's type (`CAST((<expression>) AS <type>)`) - a mask never changes what a column
  is, so a listing's type is the same for every role.
- **One literal** (spec 180): `MASK '<column> AS <expression>, …'` is the same items as one string literal (quotes
  doubled), and `VERSIONS '<versions>'` the same clause, as `RLS '<predicate>'` is the predicate - read by the same
  writers with duckdb's parser, so a tool that composes a grant passes the text as a value. A literal that is no mask
  list or no versions clause is refused where it is written; `MASK ''` is no mask, and `VERSIONS ''` is refused (leave
  the clause out instead: on an object grant that inherits the catalog grant's).
- **`acl_has_role('<role>')`** in a mask (or an RLS, or an object's computed column) is `true` when the principal holds
  that role, `false` otherwise - the constant is baked in where the statement is rewritten.
- **Several roles** of a principal unite per object: a column is visible when some role's `COLUMNS` admits it; it
  reads unmasked when some role shows it without a mask; otherwise, when every role that shows it masks it the same
  way, it reads that mask; two different masks refuse the read.
- **Writes.** A visible, unmasked column stays writable; a masked one is assigned its mask (spec 024) - added to an
  `INSERT` when absent, overriding a supplied value and a `SET` - and a mask that reads the row makes the column
  read-only. A column `COLUMNS` leaves out is neither written nor read by a write's conditions (`WHERE`, `SET`, `ON`):
  a write statement reads what the role reads, a masked column as its mask. `RETURNING` reads only visible unmasked
  columns.

Writing the grant again replaces it whole (caps, `RLS`, `COLUMNS`, `MASK`, `VERSIONS`), but its `COMMENT`. `REVOKE TABLE | VIEW | OBJECT <catalog>.<name> FROM ROLE <role>` takes it away (spec 120), and the
catalog's or a schema's grant decides the object again.

```sql
ACL ADMIN GRANT TABLE c.people TO ROLE analyst COLUMNS (* EXCLUDE (salary)) MASK (ssn AS '***-**-' || right(ssn, 4));
ACL ADMIN GRANT TABLE c.people TO ROLE hr COLUMNS (*);
ACL ADMIN GRANT TABLE c.people TO ROLE payroll COLUMNS (id, salary)
    MASK (salary AS CASE WHEN acl_has_role('payroll_lead') THEN salary ELSE round(salary, -3) END);
ACL ADMIN GRANT TABLE c.orders TO ROLE inj WITH (select, insert, update)
    RLS (tenant = acl_claim('tenant')) COLUMNS (id, amount, tenant) MASK (tenant AS acl_claim('tenant'));
ACL ADMIN GRANT TABLE c.customers TO ROLE support MASK (address AS struct_update(address, tax_id := NULL));
ACL ADMIN GRANT TABLE sales.shout TO ROLE ingest CAPS '{"select": true}';   -- read on one function only
```

A struct's fields are masked by an expression over the column (`struct_update`, `struct_pack`) or exposed as columns
of the object (`address.city` in its list); spec 102's field paths are gone.

Function: `acl_grant_object(role, vcat, vname, caps_json[, rls, columns[, versions[, masks[, comment]]]])`. In a grant's function a NULL `comment` is one not
said, and any other NULL is refused. The platform's
`object_grants` view shows `columns` as `STRUCT(mode, names)` (`all` | `only` | `except`) and `masks` as
`LIST(STRUCT(column, mask))`, for an editor.

### Versions of a time-travel table

A table of a catalog that keeps its history (DuckLake, Iceberg) is read at an older version with duckdb's
`AT (VERSION => n)` / `AT (TIMESTAMP => t)`. A grant's `VERSIONS` says which versions the role reads (spec 167):

| `VERSIONS` | the role reads |
| --- | --- |
| not stated | the catalog grant's; on a catalog grant, the current version, as `CURRENT` (spec 168) |
| `ANY` | every version: the role's own `AT (…)` as it is written |
| `CURRENT` | the current version; any `AT (…)` is refused |
| `AT (VERSION => 42)` / `AT (TIMESTAMP => TIMESTAMP '2026-06-30')` | that snapshot: a read without `AT` reads it, any other `AT` is refused |
| `BETWEEN TIMESTAMP '2026-01-01' AND TIMESTAMP '2026-06-30'` | an `AT (TIMESTAMP => t)` with `t` inside the window; a read without `AT` reads the window's latest version (`least(now(), end)`) |

```sql
ACL ADMIN GRANT CATALOG lake TO ROLE analyst MAIN;                 -- the current version
ACL ADMIN GRANT CATALOG lake TO ROLE historian MAIN VERSIONS ANY;  -- every version
ACL ADMIN GRANT TABLE lake.orders TO ROLE auditor VERSIONS BETWEEN TIMESTAMP '2026-01-01' AND TIMESTAMP '2026-06-30';
ACL ADMIN GRANT TABLE lake.orders TO ROLE closing VERSIONS AT (VERSION => 1204);
```

- **History is granted.** A grant that states no `VERSIONS` reads the current version only, so a role reads older
  versions only where a grant says `ANY`, `AT` or `BETWEEN`. `platform.grants` shows `versions` NULL for such a grant.
- **Values are constants.** They are evaluated where the grant is written and stored as constants. A version is an
  integer. A timestamp is a finite instant, stored in UTC. A `TIMESTAMP` without an offset is read in the node's time
  zone (UTC on a build without ICU), so write an offset (`TIMESTAMPTZ '2026-06-30 00:00:00+00'`) to be exact.
- **The version is read below the policy.** The grant's `RLS`, masks and columns apply to the version read, as they
  do to the current one.
- **Inside a window**, the role's `AT (TIMESTAMP => …)` is a constant. `AT (VERSION => …)` is refused there: a
  version number says nothing about its time.
- **Parameters.** A read through the grant's policy (an `RLS`, a mask, a column list) takes a constant `AT`, not a
  parameter. Such a read is also bound alone before the statement runs (spec 159), where a parameter has no value.
- **Writes.** A role whose grant reads a snapshot or a window (`AT`, `BETWEEN`) writes nothing to the table: a write
  reads and writes the current rows.
- **Several roles.** A principal's roles unite: when one of them reads every version (`ANY`), the principal does. Two
  different limits are refused (read under one role), as two masks of one column are. An unstated grant is `CURRENT`
  here too, so beside another role's `AT` or `BETWEEN` on the same table the read is refused. When the role that reads
  every version sees another slice than a limited role (another `RLS`, other columns), the union reads the limited role's
  slice in history. That is audited as `role_union_widens` (spec 146), never refused.
- **The virtual name decides.** `VERSIONS` follows the object the name resolves to. A live schema alias reaching the
  same physical table takes the alias's grants, the catalog grant's `VERSIONS` included, not the table object's.
- **Views and functions.** A view or a table function reads what its definition reads, so it takes no `VERSIONS`.
  An `AT` on a virtual view is refused.
- **Other ways to name a version.** DuckLake's own functions (`ducklake_*`, its snapshot listings and change feeds)
  are in the never set. A scan function that takes a version (`iceberg_scan(…, version => …)`) is in no category
  until an operator puts it in one.

## Function categories

What a principal may call (spec 072). A function's key is `database.schema.name` plus its kind -
`scalar` (the default: scalars, aggregates, windows, macros) or `TABLE` (a function in FROM). A
**category** is a named set of keys; a call is admitted when its key is in a category granted to one
of the principal's roles (or to all roles) or is granted by name; a deny anywhere wins; a key in no
category is refused. The shipped categories are seeded once, when the catalog is created, and never
touched again by the extension: `base`, `generators`, `node_facts`, `json`, `icu`, `spatial`, `inet`,
`h3`, `hashfuncs`, `a5`, `geosilo` are every role's from the start; `readers`, `meta`, `environment` and
`node` are nobody's until granted. A function of a newly loaded extension, a builtin a pin
bump adds, a macro an admin creates: in no category, refused, until put somewhere -
`SELECT * FROM acl_function_status() WHERE status = 'uncategorized'` is the screen. A principal reads
its own side of it through `duckdb_functions()`: what it may call, and nothing else (spec 098) -
the virtual functions of every catalog it holds (spec 115), each called by its qualified name
(`other.f(…)`, `FROM c.raw.eu.feed()`; a flat name of the MAIN catalog also bare, and under a
session's `USE` a short name is read in its catalog first), and `acl_function_columns([catalog[,
schema[, function]]])` lists their parameters, result columns and a scalar's return type.

```sql
CREATE [OR REPLACE] FUNCTION CATEGORY <name> [COMMENT '<text>']
ALTER FUNCTION CATEGORY <name> ADD (<function> [, …]) | DROP (<function> [, …])
ALTER FUNCTION CATEGORY <name> SET COMMENT '<text>'      -- it must exist; the members stay (spec 120)
DROP FUNCTION CATEGORY [IF EXISTS] <name>      -- a category named cascade / restrict is dropped quoted ("cascade")

GRANT  FUNCTION CATEGORY <name> TO ROLE <role> | TO ALL ROLES
DENY   FUNCTION CATEGORY <name> TO ROLE <role> | TO ALL ROLES
REVOKE FUNCTION CATEGORY <name> FROM ROLE <role> | FROM ALL ROLES

GRANT  FUNCTION <function> TO ROLE <role> | TO ALL ROLES
DENY   FUNCTION <function> TO ROLE <role> | TO ALL ROLES
REVOKE FUNCTION <function> FROM ROLE <role> | FROM ALL ROLES
```

A `<function>` is `name`, `schema.name` or `database.schema.name` - a bare name is `system.main`,
where every builtin lives - optionally followed by `TABLE` (or `SCALAR`, the default). Each part is a
word or a double-quoted name, read as duckdb reads a qualified name (`""` a quote): an operator is
double-quoted (`"+"`, `"IS DISTINCT FROM"`, `system.main."||"`), and a kind is read only outside
quotes (`main."read_csv TABLE"` is a function of that name). A part never starts or ends with a
space; `category` alone names a category (`system.main.category` is the function). The members of a
category are written the same way. A member or an admitting grant must name a function this node has, unless the
kind was written explicitly: that is how a fleet-shared catalog records a function of an extension
the writing node does not carry. The never set - `acl_*`, `ducklake_*`, `quack_*`, `arrow_scan*`,
`query`, `query_table`, `json_execute_serialized_sql`, `json_serialize_plan`, a scanner's `*_query` / `*_execute` /
`*_attach` and [the rest of it](security.md#functions) - is refused where it is written: only
`ACL NATIVE` runs those. A `REVOKE` or a category's `DROP` may name such a function.

```sql
ACL ADMIN CREATE FUNCTION CATEGORY sequences COMMENT 'read and advance a sequence';
ACL ADMIN ALTER FUNCTION CATEGORY sequences ADD (nextval, currval, setval);
ACL ADMIN GRANT FUNCTION CATEGORY sequences TO ROLE etl;
ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE etl;          -- unconfined: any path the node can read
ACL ADMIN DENY FUNCTION read_text TABLE TO ROLE etl;            -- readers, but not this one
ACL ADMIN GRANT FUNCTION lake.main.peek TABLE TO ROLE analyst;  -- an admin's macro: only by a grant on its key
ACL ADMIN DENY FUNCTION CATEGORY base TO ROLE quarantine;       -- takes back what every role holds
ACL ADMIN REVOKE FUNCTION CATEGORY spatial FROM ALL ROLES;      -- spatial is nobody's from now on
ACL ADMIN DROP FUNCTION CATEGORY IF EXISTS sequences;           -- with its members and grants
ACL ADMIN GRANT FUNCTION CATEGORY readers TO ROLE analyst AS USER;  -- read with the analyst's own secrets (spec 207)
```

`AS USER` (spec 207) admits the call in the user's context: a principal's `read_parquet(…)` - or a file named in FROM,
`FROM 's3://…/x.parquet'`, which is the reader duckdb reads it with - runs on a connection of acl's bound to the
principal's session, where a secrets service acting for sessions resolves the principal's own secrets. Such a call
opens remote files only (the node's disk is guarded by no user's secret), whatever names the file - an argument, or
the metadata of a remote table; this holds for `acl_user_call` in a definition too, when what it calls is granted `AS
USER`, so a view over a local file is joined outside the call (spec 270). A scalar granted so runs per row the same
way. A node has at most `acl_max_user_calls` (256) such calls open at once. Without `AS USER` a call reads with the
node's secrets, as before. A role granting a key AS USER makes it the user's whatever another of the principal's roles
grants; a deny takes no `AS USER`. A definition - a virtual view, a function, a mask - runs in the node's context, so
its author may not call there what they hold `AS USER`: write `acl_user_call`.

The bulk form is a native statement (the operator's own connection, or `ACL NATIVE` under a passthrough
principal): `SELECT acl_function_category_add('myext', list(function_name || CASE WHEN function_type IN
('table', 'table_macro') THEN ' TABLE' ELSE '' END)) FROM duckdb_functions() WHERE function_name LIKE 'myext_%'
AND function_type <> 'pragma' AND function_name NOT IN (SELECT name FROM acl_function_status() WHERE status =
'never');` - a table function is named with `TABLE`, and the never set is left out (one of its names refuses
the whole list). A category acts in every catalog a role
holds, so these statements take an unrestricted `manage` scope - a catalog-scoped one is refused as
"not catalog-specific".

## Secrets

The node's secrets are kept by a secrets service attached to it - a catalog of type `tresor`
(`ATTACH 'tresor:<host>' AS corp`) - never by the node's own secret manager. A principal manages them
under the explicit **`secrets`** capability of its MAIN catalog grant (`WITH (select, secrets) MAIN`);
an administration scope does not include it (spec 082):

```sql
ACL GRANT  SECRET <name> TO   ROLE | GROUP <principal> [FROM | IN <catalog>]
ACL REVOKE SECRET <name> FROM ROLE | GROUP <principal> [FROM | IN <catalog>]
CREATE [PERSISTENT] SECRET [<name>] [IN <catalog>] (TYPE …, …)
DROP [PERSISTENT] SECRET <name> [FROM <catalog>]
```

A principal's `CREATE SECRET` states its values. `TYPE quack, PROVIDER oidc` is refused: it signs in from where it runs -
create it in your own duckdb. `PROVIDER credential_chain` is refused, because the chain is resolved on
the node and finds the node's credentials (spec 270).

- **The catalog** is the one written, which must be a secrets service; otherwise the one attached.
  Several unnamed is refused with what to write. It is one name (a word, `"…"` or `'…'`); the secret's
  name and the principal are names that are values - quoted either way, or words joined by `.`
  (`v2.lake`) - and none of them is `''`.
- **No service attached** (a standalone node, spec 118): `CREATE` / `DROP SECRET` that name no storage
  keep the secret on the node by duckdb's own rule - `PERSISTENT` in its secret files (**a file on the
  node's disk**: `secret_directory`, in the clear), otherwise in memory until the node restarts. The
  `secrets` capability and the constant parameters still apply; `GRANT` / `REVOKE SECRET` are the
  service's and are refused; a storage named (`IN memory`, `IN local_file`) must still be a service.
  The node keeps no owner per secret: there, **`secrets` is the administration of the node's own
  secrets** - the operator's included (a `DROP`, a `CREATE OR REPLACE`, a longer `SCOPE` that the node's
  reads then pick) - so grant it only to whoever administers the node. Where secrets need an owner and
  an admin check, a standalone node attaches a secrets service too, logged in as its own service
  identity: the service then decides who may create, drop and grant (its administrators), and records
  the owner - the session's user when the node acts for an ACL session (tresor's delegation), the node's
  identity otherwise (spec 082). A cluster node always does.
- **GRANT / REVOKE SECRET** follow the principal prefix with the `ACL` marker (`ACL TOKEN '…' ACL GRANT
  SECRET …`; unmarked after the gateway's `ACL ADMIN`) and compile to the service's own calls,
  `<catalog>.main.grant_secret('<name>', 'role:<r>', ['use'])` / `revoke_secret(…)`. A secret is granted
  to a role or a group, never to one user, and only its use. A batch holds nothing else.
- **CREATE / DROP SECRET** keep the secret in the service. With a service attached, `TEMPORARY` is refused (a temporary secret
  would serve every statement on the node after it), and so is any storage that is not a service.
  A secret's parameters are constants - literals and lists of them: duckdb evaluates them on the node,
  so a call there (`SECRET getenv('…')`) would store what the node knows.
- **The service decides too.** It manages only for a principal it knows as an administrator (tresor's
  spec 009); the capability is acl's half of the gate.
- **A direct call** into the service catalog (`corp.whoami()`, `corp.main.secrets()`) is the function
  gate's like any other: the operator puts what a role may call in a category - `ALTER FUNCTION CATEGORY
  secrets_service ADD (corp.main.whoami TABLE, corp.main.secrets TABLE)` - and grants it. Manage through
  the statements above, which also need `secrets`, rather than by categorizing `grant_secret`. quack's
  own `whoami()` (the system catalog's) stays never callable.
- No secret value is written to an audit or profile event: a decision names the service and the
  secret's name with capability `secrets`.

## Resource groups

```sql
CREATE [OR REPLACE] RESOURCE GROUP <group> [WITH] [(<limit> <value>, …)] [DEFAULT] [COMMENT '<text>']
                                      -- DEFAULT and COMMENT in any order, each once
ALTER RESOURCE GROUP <group> SET DEFAULT | DROP DEFAULT
ALTER RESOURCE GROUP <group> SET (<limit> <value>, …)   -- only the limits named change (spec 120)
ALTER RESOURCE GROUP <group> SET COMMENT '<text>'
ALTER RESOURCE GROUP <group> [FOR ROLE <role>] SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE]
ALTER RESOURCE GROUP <group> [FOR ROLE <role>] DROP SESSION SCRIPT     -- spec 181: Session scripts
ALTER RESOURCE GROUP <group> [FOR ROLE <role>] SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE]
ALTER RESOURCE GROUP <group> [FOR ROLE <role>] DROP USER CONTEXT SCRIPT -- spec 212: User context scripts
DROP RESOURCE GROUP [IF EXISTS] <group>
GRANT  RESOURCE GROUP <group> TO   ROLE <role>
REVOKE RESOURCE GROUP <group> FROM ROLE <role>
```

A resource group is a set of named limits bound to roles (spec 085). It is resolved once when a
session opens, and a limit it does not name is the node's setting.

| limit | what it limits | 0 means |
| --- | --- | --- |
| `window_start` | the quack fetch window at the start of a stream (`acl_quack_fetch_window`) | no window |
| `window_max` | how far that window grows (`acl_quack_fetch_window_max`) | no cap |
| `batch_bytes` | the quack batch target (`acl_quack_target_batch_bytes`); a size like `'32MiB'` is accepted | - |
| `max_result_rows` | the rows a Flight stream hands out before its refusal (`acl_max_result_rows`) | unlimited |
| `queue_priority` | the order in the stream budget's line; higher goes first, and waiting raises it | - |
| `max_sessions` | the live sessions charged to this group | unlimited |

- **Writing a limit.** Each item is the limit's name, an optional `=`, and one value: a number
  and its unit written together (`64`, `32MiB`, `.5GB`), a signed number (`-1`) or a quoted string
  (`'32 MiB'` - a value with a space is quoted). A name is written once in any case, and an empty
  item (`(, window_max 8,)`) is none.
- **Validation.** A name outside the table is refused, and so is a negative value. Only
  `queue_priority` may be negative.
- **Several groups.** A principal whose roles are in several groups gets the most generous value of
  each limit, the same rule capabilities follow. The session is charged to the group that allows the
  most sessions. A group that limits none leaves the session uncharged.
- **Node settings.** A group may exceed the node's settings. The node's capacity bounds, which are
  `acl_node_stream_budget`, the quack seats and `acl_max_sessions`, still hold for everyone.
- **Re-creating.** A re-create replaces the group's limits, and the roles bound to it stay bound. A
  drop removes the group's bindings, and so does dropping a role.
- **Authorization.** A group acts on the whole node, so these statements need an unrestricted `manage`
  scope.
- **Listings.** `acl_resource_groups()` and `acl_role_resource_groups()` list the groups (with
  `is_default`) and their bindings. `acl_sessions()` shows each session's `groups` and its
  `charged_group`.
- **Functions.** The admin functions behind the statements are `acl_create_resource_group(group,
  limits_json[, comment[, is_default]])`, `acl_alter_resource_group(group, 'default', 'true' |
  'false')` / `(group, 'limits', limits_json)` (only the named limits change; the result is judged as CREATE judges
  it) / `(group, 'comment', text)` (spec 120), `acl_drop_resource_group(group[, 'skip'])`, `acl_grant_resource_group(role, group)` and
  `acl_revoke_resource_group(role, group)`.

- **The default group** (`DEFAULT`, or `ALTER RESOURCE GROUP g SET DEFAULT`): a principal whose roles
  are in no group is its member - for its limits. At most one group is the default: marking a second is refused,
  naming the current one. A re-create without `DEFAULT` keeps the mark; `DROP DEFAULT` removes it.

**A group as a set of nodes** (spec 096: a node of a group serves only that group's principals), the **cluster
profile** (`ACL CLUSTER …`, spec 093), **drift** and the **`cluster` bundle** (spec 118) are the hugr platform's:
they live in [hugr-node](https://github.com/hugr-lab/hugr-node) (its `docs/cluster.md`), which builds this acl into
the platform node's extension, `hugr_node` (spec 127). An open node is configured by its bootstrap SQL and its
admin's `ACL NATIVE`.

## Session scripts

```sql
ALTER RESOURCE GROUP <group> SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE]
ALTER RESOURCE GROUP <group> DROP SESSION SCRIPT
ALTER ROLE <role> SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE]
ALTER ROLE <role> DROP SESSION SCRIPT
ALTER RESOURCE GROUP <group> FOR ROLE <role> SET SESSION SCRIPT '<sql>' [ON ERROR FAIL SESSION | CONTINUE]
ALTER RESOURCE GROUP <group> FOR ROLE <role> DROP SESSION SCRIPT
```

A session script (spec 181) is SQL the node runs on a client session's own connection when the session opens, before the
session's first statement. It runs **as the node**: unprefixed, outside the ACL, with the node's full rights. It may
put the session's variables in place, a local setting (`SET TimeZone`), or anything else the node itself may do on a
connection.

A session's memory budget is set here: `SET operator_memory_limit = '2GB'` in a group's or a role's script bounds what
each statement of its sessions may hold. The principal cannot change it - `SET`, `RESET` and `PRAGMA
operator_memory_limit` are refused under ACL, to raise it as much as to lower it (serving.md, Client-local settings).
Computations that have a limit wait for each other when their limits together do not fit the node's `memory_limit`.
`SET acl_operator_memory_limit = 'auto'` has the node work the limit out from its memory and threads.
What the group's reads ask for, and how much of the pool reads may have, is set here too: `acl_read_buffers_per_thread`,
`acl_read_free_percent`, `acl_read_max_percent`, `acl_read_warmup` ([serving.md](serving.md#how-the-pool-is-divided)).

- **The SQL is one literal**, stored and run exactly as written. acl does not read or check it. It may hold several
  statements (`'SET VARIABLE a = 1; SET VARIABLE b = 2'`); a quote inside is doubled.
- **Three levels**, all stored in the policy:
  1. a resource group's, for every session of a principal of that group;
  2. a role's, for every session of a principal holding the role;
  3. a role's grant of a resource group (`FOR ROLE r`): the role must be in the group (`GRANT RESOURCE GROUP g TO
     ROLE r` first). Revoking the grant drops its script, and dropping the role or the group drops what hangs on it.

  A re-created group, a re-defined role (`SET CLAIMS`) and a grant made again keep their scripts: they are set and
  dropped by `ALTER` alone.
- **Every script that applies runs, layered** from the general to the specific, each on the same connection, so a
  later one sees, and may override, what an earlier one set:
  1. the group's - the node's group (spec 096) where it has one; otherwise the session's charged group, or the
     principal's one group (its own, or the default group for a principal in none);
  2. each of the session's roles that has a script, in role name order;
  3. each grant of that group to one of the session's roles that has a script, in role name order.
- **What a script knows.** Before the scripts run, the node sets four variables on the connection:

  | variable | value |
  | --- | --- |
  | `acl_session_roles` | `VARCHAR[]`: the principal's roles |
  | `acl_session_groups` | `VARCHAR[]`: the resource groups the session is in - on a node of a group, exactly that one group (the node serves the principal as a member of its group alone, spec 096); on a node without one, every group the principal's roles are in (or the default group for a principal in none) |
  | `acl_session_group` | the group of the first layer, NULL when none |
  | `acl_session_subject` | the token's subject |

  DuckDB has no `IF`, so a script branches in its expressions:
  `SET VARIABLE region = (SELECT 'north' WHERE list_contains(getvariable('acl_session_roles'), 'analyst_a'))`. The
  variables are set only on a session that runs a script, and they name only the principal's own roles and groups.
  A principal reads a variable back with `getvariable` where its roles are granted that function - grant it by name
  (`GRANT FUNCTION getvariable TO ROLE r`): its category, `environment`, also hands out `getenv`, `current_setting`
  and the like.
- **`ON ERROR`.** `FAIL SESSION`, the default, refuses the session: the client gets "the session could not be
  prepared" and nothing more. `CONTINUE` records the failure and serves the session; the scripts after it still run.
  Either way the audit records a `session` event -
  `refused` or `script_failed` - with reason code `session_script`, the script's level and owner and the error's
  class, never the script's text nor the error's message. `acl.sessions.script_failed{door}` counts the `CONTINUE`
  ones. Each script that ran is a `session` event `script_ran` (level `decisions`, `acl.sessions.scripts_ran{door}`)
  naming its level and owner: SQL run unprefixed leaves no statement or profile event of its own (a cookie-less
  Flight call records one per script per call). A session a script
  refused is then closed with the observers' reason `client`, the event saying it was refused by a session script.
- **A script hands the client no transaction.** After each script, a transaction it left open is committed. One it
  left invalidated (a statement of it failed), or one whose COMMIT fails, is rolled back and counts as that script's
  failure under its `ON ERROR`. So the client always starts in autocommit, and a `CONTINUE` serves a connection that
  answers.
- **When it runs.** Once per session, on the doors' sessions:
  - Flight SQL: on the session's connection when the door opens the session, and again when another node takes a
    moved session over (spec 135) - before the client's carried settings are put back, so the client's own SETs
    win. A cookie-less call is a session of one call, so it runs the scripts on every call. A value a script sets
    in a setting a session carries (spec 135's portable settings) travels in the state cookie like the client's own.
    A temp table the scripts made pins no move: the next node runs its scripts first, which make it again - so rows
    the client wrote into a script's own temp table do not carry across a move. One the client made, or dropped and
    made again under the scripts' name, pins as before, and so does the client's own transaction. DuckDB reads a
    script's temp table first wherever a bare name is written, a physical view's text too: give it a name no table
    of the sources has.
  - quack: on the connection quack makes for the client, right after it authenticated and before quack publishes
    the connection - no request reaches it and its heartbeat lease starts once the scripts are done. While they run
    the client holds one of the node's seats as authenticating.
  - A gateway's per-statement prefix (`ACL ROLE …`, `ACL TOKEN …`) and a session the gateway opens itself with
    `acl_session_open` run none: the gateway owns its connections, and the node never gets one of its own to run
    them on.
  - A script runs before the session's first statement and holds the session's open until it ends: keep it short.
- **The cache.** The list a session runs is resolved once per role set and group, and kept until the policy
  changes: a write empties it, so a session opened after the write runs the new scripts. A session already open keeps
  what it ran.
- **Who writes.** The `policy` bundle (an unrestricted `manage`), as for roles and resource groups - and only it:
  `platform.set_session_script`, `drop_session_script`, `session_scripts` and `try_session_script` are never granted by name (a `DENY`
  still is), and a reader of the views below by a point grant sees no script. A catalog admin's `manage` does not
  reach them, and no principal can see them.
- **Reading.** `platform.resource_groups`, `platform.roles` and `platform.role_resource_groups` carry
  `session_script` and `session_on_error` (`fail` or `continue`, NULL where none is set).
  `platform.session_scripts(role[, group_name])` lists what a session of that role, on a node of that group (without
  one: the role's own group, as a session would take it), runs - `pos`, `level` (`group` | `role` | `grant`),
  `group`, `role`, `on_error`, `sql` - in run order.
- **Trying one first** (spec 183). `platform.try_session_script(group_name, role, sql[, on_error[, session_role[,
  session_group]]])` runs what a session would run with the edited script in place of the stored one - the variables,
  then every layer in its order, each as a session runs it - on a connection of the node made for the trial and
  dropped after. It answers each script that ran (`ok`, `error_class`, the error's `message`, its `line` and `column`
  in that script - a parse error's own place, any other the failing statement's start) and a last `session` row:
  served, or `refused by the <level> script`. The edited script must be one that session runs: a role's needs `session_role` to be that role, a group's or a grant's `session_group` that group.
  Nothing is stored, no session is opened and no seat is taken - but the trial is a run as the node: what a script
  does beyond its own connection (a write to a source, `SET GLOBAL`, `ATTACH`, `INSTALL` / `LOAD`, `COPY … TO`, an
  HTTP call) it does, once, as each session would. It differs from a session in its subject (none) and in having no
  session for a secrets service to act for. The `policy` bundle's alone, like the writers.

  ```sql
  SELECT pos, level, ok, error_class, message, line, "column"
  FROM platform.try_session_script('', 'analyst', 'SET TimeZone = ''Asia/Tokyo''', 'fail', '', 'north');
  ```
- **Memory mode** keeps no session scripts: the writers need a policy catalog, as resource groups do.
- **Functions.** `acl_set_session_script(group, role, sql[, on_error])` and `acl_drop_session_script(group,
  role)` - `role` `''` for a group's script, `group` `''` for a role's, both for a grant's; `on_error` is `fail`
  or `continue`. `platform.set_session_script` / `drop_session_script` call them. `acl_session_scripts(role[,
  group])` is the listing, `acl_try_session_script(group, role, sql[, on_error[, session_role[, session_group]]])` the
  trial.

:::warning A session script is the node's power on a principal's connection
A script runs with the node's rights - it can read any source, run `ACL NATIVE`'s SQL and write the policy. Whoever
holds the `policy` bundle can therefore act as the node through one, past every guard the bundle's own writes pass
(see [security](security.md)), so give that bundle as you give `passthrough`.
:::

```sql
ACL ADMIN ALTER RESOURCE GROUP north SET SESSION SCRIPT 'SET VARIABLE region = ''north''';
ACL ADMIN ALTER ROLE etl SET SESSION SCRIPT 'SET TimeZone = ''UTC''' ON ERROR CONTINUE;
ACL ADMIN ALTER RESOURCE GROUP north FOR ROLE analyst SET SESSION SCRIPT 'SET VARIABLE desk = ''north analysts''';
ACL ADMIN ALTER ROLE etl DROP SESSION SCRIPT;
```

## User context scripts

```sql
ALTER RESOURCE GROUP <group> [FOR ROLE <role>] SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE]
ALTER RESOURCE GROUP <group> [FOR ROLE <role>] DROP USER CONTEXT SCRIPT
ALTER ROLE <role> SET USER CONTEXT SCRIPT '<sql>' [ON ERROR FAIL CALL | CONTINUE]
ALTER ROLE <role> DROP USER CONTEXT SCRIPT
```

A call in the user's context (spec 207: `acl_user_call`, `acl_user_call_scalar`, a function granted `AS USER`) runs on
a connection acl opens for the call. Spec 212 decides what that connection starts with.

**What the call's connection carries from the session's.** The connection that made the call is running the client's
statement, and the call is a part of that statement. So the call's connection takes a fixed list from it:

| carried | why |
| --- | --- |
| `operator_memory_limit` | the session's memory budget bounds its call too |
| the portable settings set on the session (`TimeZone`, `Calendar`, `acl_metadata_max_rows`, `acl_correlation_id`, `acl_traceparent`, `acl_lineage_*`) | what the client set, and what links the call's statement, and its scripts' statements, to the client's in the audit, a trace and lineage: the client's statement reads a table function, which a lineage run does not name, so the call's statement is the run that names what the call reads |
| every variable | what the session scripts set; a principal sets none |

Nothing else is carried: not the session's `USE` (a definition reads the same whatever the reader `USE`d), and no other
local setting. A session script runs as the node and may have put a credential on the session's connection; the call's
connection exists so that only the user's credentials are used there. The node-wide metadata caches (HTTP, parquet)
and the node's `s3_*` and azure credential settings stay off on it, whatever was carried or set. Each file is asked of
the storage at every open with the user's credentials, so a read by a mask makes one small request per file (spec 228).

**A user context script** is SQL an administrator writes for that connection. It is a second kind of session script,
set at the same three levels and resolved in the same order (the group's, each role's, each grant's; see
[Session scripts](#session-scripts)), with the same four `acl_session_*` variables set first.

- **When it runs.** On every call, after the carried state and before the call's own text: at bind and at execution
  for a table call, at bind and once on each worker thread for a scalar call. It runs on a call of every session, a
  session the gateway opened with `acl_session_open` included. The client's interrupt stops a script as it stops the
  call, and a session that ends while the scripts run stops them: no script runs without the user's session.
- **As whom.** As the node, unprefixed and outside the ACL, like a session script, but in the user's context: its
  statements see the session as the user's, so a secrets service acting for sessions resolves the user's secrets for
  them.
- **What it is for.**
  - A budget of the call's own, smaller or larger than the session's: `SET operator_memory_limit` here wins over the
    carried value. The call streams into the client's statement, so a session's peak is the session's budget plus the
    call's. By default that is about twice the session's budget; the node's `memory_limit` stays the ceiling.
  - Variables only the call's definitions read.
  - Preparing access as the user: a temporary secret from the user's token, or a setting the user's reads need.
- **Keep it to `SET` and `SET VARIABLE`.** It runs on every call, so `ATTACH`, a persistent secret and other
  instance-wide statements repeat on every call: they fail on "already exists", or act for every session at once. A
  transaction it leaves open is committed after it; one it leaves invalidated counts as its failure.
- **`ON ERROR`.** `FAIL CALL`, the default, fails the call and so the client's statement. The principal is told
  `acl_user_call: the call's script failed (<class>)`, never the script's text nor the error's message. `CONTINUE`
  records the failure and runs the call. The audit records a `session` event: `call_script_ran`,
  `call_script_failed` or `call_refused`, reason code `call_script`, naming the script's level and owner; the session
  stays open either way. The counters are `acl.user_calls.scripts_ran{door}`, `acl.user_calls.script_failed{door}`
  and `acl.user_calls.refused{door, reason_code}`, once per call scope.
- **Read from the policy.** The scripts are read as the call's own statement is resolved: from the policy cache, and
  from the store after the policy moved. A call whose scripts cannot be read is refused, as its statement would be: a
  script may be what bounds the call.
- **Who writes and reads.** The `policy` bundle alone, as for session scripts. `platform.roles`,
  `platform.resource_groups` and `platform.role_resource_groups` carry `call_script` and `call_on_error` (`fail` or
  `continue`, NULL where none is set). A reader by a point grant, or a catalog admin, sees no script.
- **Functions.** `acl_set_session_script(group, role, sql, on_error, 'call')` and `acl_drop_session_script(group, role,
  'call')`. `platform.set_session_script` / `drop_session_script` take the same `kind := 'call'`.

:::warning A user context script acts as the node, with the user's credentials
Whoever holds the `policy` bundle can already act as the node through a session script. A user context script also
acts with each user's own credentials, inside that user's calls: that is its purpose. Give the bundle as you give
`passthrough` (see [security](security.md)).
:::

```sql
ACL ADMIN ALTER ROLE analyst SET USER CONTEXT SCRIPT 'SET operator_memory_limit = ''512MB''';
ACL ADMIN ALTER RESOURCE GROUP north SET USER CONTEXT SCRIPT 'SET VARIABLE lake_region = ''eu''' ON ERROR CONTINUE;
ACL ADMIN ALTER ROLE analyst DROP USER CONTEXT SCRIPT;
```

## Sources

```
GRANT SOURCE <database>[.<schema>] TO ROLE <role>
REVOKE SOURCE <database>[.<schema>] FROM ROLE <role>
ALTER SOURCE <database> SET CACHE RESET TABLE | SCHEMA | SOURCE '<sql>'
ALTER SOURCE <database> DROP CACHE RESET [TABLE | SCHEMA | SOURCE]
REFRESH SOURCE <database>[.<schema>[.<table>]]
```

A source granted to a role (spec 118.3) - by `policy` or `passthrough` - is what a catalog admin sees of the node's
physical sources (`platform.attached.<alias>.<schema>`, metadata only) and the only physical names it may
build over: a table, a schema alias / expansion, a function alias, the tables and views a view / macro / RLS /
mask body names - each judged by the object it resolves to (spec 138: a physical view by its own database, `t`
alone in the node's default database, a name of no object refused; what a granted view or function reads inside
is not judged). A type of a source's (an ENUM) that a definition casts to is judged the same way, and a name in a
database the node has not attached needs a grant of the whole database. `policy` and `passthrough` build over every
source; `cluster` sees every source but, holding a catalog's manage too, builds only over granted ones (it hands out no data). Never
the policy store's database, a secrets service or a hidden database (another catalog's internals, ducklake's
metadata). A revoke takes back nothing already built; `REVOKE ADMIN FROM ROLE r` removes its source grants
with its other administration. Functions:
`acl_grant_source(role, source)`, `acl_revoke_source(role, source)` (`platform.grant_source` /
`revoke_source`).

`ALTER SOURCE … SET | DROP CACHE RESET` (spec 218) sets or drops an attached physical catalog's own script at one level
- the SQL that resets the source extension's metadata cache on every other node after a DDL (spec 214; `''` = nothing at
that level, a drop goes back to the extension's default); one level a statement, the `policy` bundle's (the script runs
as the node). `REFRESH SOURCE <database>[.<schema>[.<table>]]` resets it on every node, this one too, for a change made
outside acl - the `cluster` bundle's or passthrough. `platform.source_cache_resets` lists what runs (policy-catalog.md,
"The attached sources' own metadata caches"). Functions: `acl_set_source_cache_reset(database, level, sql)`,
`acl_drop_source_cache_reset(database[, level])`, `acl_refresh_source(database[, schema[, table]])`. The reset runs as
the node, so setting and dropping it are the `policy` bundle's and never granted by name.

### A lazy source, attached by a client

```sql
SELECT attach_lazy_sources('<catalog>');   -- '1 lazy source(s) attached'
```

On the hugr platform a node may keep a source lazy (hugr-node's `CLUSTER ATTACH … LAZY` and lazy source sets): it
attaches the source when a statement first reads it, and a listing never wakes it (spec 177). A client that lists
before it reads - dbt's introspection, a quack client's `ATTACH`, which binds the catalog it is listed - sees such a
source's objects as missing. `attach_lazy_sources('<catalog>')` (spec 210) attaches now every lazy source the
catalog's objects are over, as a statement reading them would; dbt calls it in `on-run-start`.

- A principal calls it when the function is granted to it (`ACL ADMIN GRANT FUNCTION attach_lazy_sources TO ROLE
  etl`; it is in the `node` category, nobody's until granted) and it may read the catalog (`select`). A catalog it may
  not read attaches nothing.
- The catalog's name is a constant. The answer is how many lazy sources the catalog has attached, never which.
- The operator's own call attaches them too; a node without lazy sources answers 0.

## Administration scopes

```
GRANT ADMIN observe | operate | cluster | policy | manage | passthrough TO ROLE <role>
REVOKE ADMIN [observe | operate | cluster | policy | manage | passthrough] FROM ROLE <role>
GRANT | DENY VIEW platform.<view> TO ROLE <role>
GRANT | DENY FUNCTION platform.<function> TO ROLE <role>
REVOKE VIEW | FUNCTION platform.<object> FROM ROLE <role>
```

The global scopes are **bundles** of the [platform catalog](platform-catalog.md) (spec 117), held as a
set - a role holds several, a grant adds one and keeps the others. `observe` (spec 097) reads the node
views, the load report and `/metrics` and administers nothing; `operate` (spec 118) is `observe` + the node's
runtime; `cluster` (spec 118, a cluster node's) is `operate` + the cluster profile and its drift; `policy` is
the management grammar over
every catalog plus the statements that belong to no catalog (roles, issuers, mappings, categories,
resource groups, catalogs themselves, grants) and the policy views; `manage` is spec 009's name for
`policy` + `observe`; `passthrough` is anything, including `ACL NATIVE` SQL outside the virtual catalog,
the bundles and the grants on `platform`. `REVOKE ADMIN <bundle>` takes one bundle; `REVOKE ADMIN FROM
ROLE r` takes every one, the `manage` capability of the role's catalog grants and its point grants on
`platform`. Managing one catalog is not granted here but with `GRANT CATALOG … CAPS '{"manage": true}'`.

A **point grant** gives one view (read whole) or one function (callable for any catalog) of `platform`;
`DENY` writes a deny, which wins over every bundle but `passthrough`; `REVOKE` takes the grant or the
deny. Never to `ALL ROLES`, and never on `grant_admin`, `revoke_admin`, `grant_platform`, `revoke_platform`, `migrate_catalog` (the passthrough scope's own), `cluster_extension`, `cluster_attach`, `cluster_detach`, `cluster_setting` (the cluster bundle's alone) and `console_info` (every holder's).

Granting or revoking a bundle or a point grant needs `passthrough` - `policy` never hands them out, and
no scope is self-granted.

```sql
ACL ROLE "platform_admin" GRANT ADMIN policy TO ROLE auditor;
ACL ROLE "platform_admin" GRANT VIEW platform.sessions TO ROLE support;
ACL ADMIN REVOKE ADMIN observe FROM ROLE auditor;
ACL ADMIN REVOKE ADMIN FROM ROLE sales_owner;
```

Functions: `acl_grant_admin(role, scope)`, `acl_revoke_admin(role[, scope])`,
`acl_grant_platform(role, 'view' | 'function', object[, allowed])`, `acl_revoke_platform(role, kind,
object)`.

## Profiling a session

```
PROFILE SESSION CURRENT | '<ops id>' ON | ALL | SAMPLED | OFF
```

The operator's profile level on one live session (spec 074): what its statements' execution
profiles are recorded at from its next statement on - `ON` / `ALL` every statement, `SAMPLED` the
ones whose trace context carries the sampled flag, `OFF` clears the override so the registered
policy's rule and the node's `acl_profile_level` decide again. `CURRENT` is the session the
statement runs under (an `ACL SESSION` prefix - a client connected through a door); off a session
it is a refusal. Another session is named by its ops id from `acl_sessions()`, which also shows the
level in force and who decided it (`profile_level`, `profile_source` = `instance` / `policy` /
`override`). A session is the node's, not a catalog's: the statement needs the `operate` bundle (spec
118; `passthrough` carries it - the policy bundle administers the ACL, not the node). An operator's own connection (no session) uses `SET SESSION acl_profile_level = ...`
instead, which outranks the node's `SET GLOBAL` on that connection alone.

```sql
ACL SESSION 'h…' ACL PROFILE SESSION CURRENT ON;
ACL ADMIN PROFILE SESSION '62F31C2A7615' SAMPLED;
ACL ADMIN PROFILE SESSION '62F31C2A7615' OFF;
```

Function: `acl_session_profile(id, level)` (`''` clears).

## Tracing a session

```
SET SESSION [ '<ops id>' ] TRACE [ FOR <n> MINUTE[S] ]
RESET SESSION [ '<ops id>' ] TRACE
```

A traced session's statements are recorded for its principal to read back (spec 222): the text as the client wrote
it, the outcome and the error it was told, the virtual objects, the timings and the rows - and, when the principal
also holds `explain`, the plan in virtual names. The records are read through
[`platform.traces`](platform-catalog.md#the-views); [observability](observability.md#tracing-your-own-statements)
says what a record holds and what it never does.

- **Your own session** (no id): needs the `trace` capability on your MAIN catalog grant, granted by name
  (`GRANT CATALOG c TO ROLE r WITH (select, trace) MAIN`) - no administration scope. It goes in a batch of its own.
  From a quack client (dbt's `on-run-start`): `FROM quack_query_by_name('<alias>', 'SET SESSION TRACE FOR 30
  MINUTES')`.
- **Another session**, by its ops id from `acl_sessions()`: the `operate` bundle, as `KILL SESSION`. It traces only a
  session whose principal holds `trace` - the right is the role's, whoever switches it.
- `FOR <n> MINUTES`: a whole number above zero; without it 15 minutes. `acl_trace_max_minutes` (GLOBAL, 60) caps it, and
  the answer says when it did. A trace ends by itself; `SET SESSION TRACE` again starts its clock again.
- It answers `(ok, message)`: until when the session is traced, or for `RESET` how many statements its trace left
  (`the session was not traced` when it was not). `acl_sessions()` shows `trace_until_us`, `platform.sessions`
  `trace_until`.
- The trace is the session's and the node's: a quack `ATTACH` is one session, a new `ATTACH` starts untraced, and a
  session that moves to another node is untraced there.

```sql
ACL SESSION 'h…' SET SESSION TRACE FOR 30 MINUTES;
ACL ADMIN SET SESSION '62F31C2A7615' TRACE FOR 10 MINUTES;
ACL ADMIN RESET SESSION '62F31C2A7615' TRACE;
```

Function: `acl_session_trace(id, minutes)` (`''` = the session the statement runs under - a session script's; `-1` the
default; `0` no longer traced) - `platform.session_trace(session, minutes)`.

## Operating the node

```
KILL SESSION '<ops id>'
SET SESSION '<ops id>' AUDIT LEVEL OFF | DENIED | DECISIONS | ALL | DEFAULT
DRAIN NODE
RESUME NODE
MIGRATE POLICY CATALOG <database>[.<schema>]
```

The node's runtime (spec 118), the `operate` bundle's (`passthrough` carries it; a point grant on the
one function stands in): `KILL SESSION` ends a live session by its ops id from `acl_sessions()` /
`platform.sessions` (true when one was found); `SET SESSION … AUDIT LEVEL` is the operator's audit level
on that session, `DEFAULT` clears it back to the policy's and the node's (spec 069); `DRAIN NODE` stops
seating new clients and answers how many sessions remain, `RESUME NODE` seats them again (spec 066) -
this node, never the fleet. The session is a single-quoted id: duckdb's own `SET SESSION <setting> = …`
(spec 068's `TimeZone`) is never taken for it. `MIGRATE POLICY CATALOG` applies the schema steps to a
policy catalog (spec 094) - it moves the schema window of every node that reads it, so it is
`passthrough`'s alone.

```sql
ACL ROLE "ops" KILL SESSION '62F31C2A7615';
ACL ROLE "ops" SET SESSION '62F31C2A7615' AUDIT LEVEL all;
ACL ROLE "ops" DRAIN NODE;
ACL ROLE "root" MIGRATE POLICY CATALOG store.acl;
```

Functions: `acl_session_kill(id)`, `acl_session_audit_level(id, level)`, `acl_drain()`, `acl_resume()`,
`acl_migrate_catalog(database[, schema])` - or `platform.kill_session`, `session_audit_level`, `drain`,
`resume`, `migrate_catalog`.

## Viewing the catalog as a role

```
SET SESSION VIEW AS ROLE '<role>'
RESET SESSION VIEW AS
```

On a session of its own (a door's `ACL SESSION` - the Flight or quack connection a console keeps), an
administrator holding `policy` (or `passthrough`) sees the catalog as `<role>` sees it (spec 120): from then on
every statement of that session is rewritten as `ACL ROLE "<role>"` would be - `information_schema`, the
`duckdb_*` listings, `SHOW TABLES`, `DESCRIBE`, the Flight catalog RPCs and the `platform` listings answer what
the role sees - and **metadata only**: a read of an object's rows, a table function, a virtual scalar (its
template may read), `SUMMARIZE`, a write, DDL, management, `ACL NATIVE` and the secrets statements are refused
(`a view-as session reads metadata only`). `RESET SESSION VIEW AS` (judged as the session's own principal)
leaves the mode. A view never shows more than the viewer may read: a role that holds administration (a bundle,
a catalog's `manage`, a point grant) is viewed by `passthrough` only, and the right is judged again on every
statement - a viewer that loses `policy` is out of the mode at once. Inside it, `USE` is refused (and the
viewer's own `USE` and temp tables do not apply), functions of attached catalogs are refused (system functions
run), and a Flight statement prepared before the mode does not run inside it. The mode is the session's:
another session of the same administrator is untouched, a
per-statement prefix (`ACL ROLE …`, a gateway's shared connection) has no session to set it on, and the call
acts on the session the statement runs under - never one named by an argument. A catalog admin may not take
a view (the role's tree spans catalogs it does not administer). The audit keeps who looked (the session's
principal), with the detail `view_as`.

```sql
ACL SESSION 'h…' SET SESSION VIEW AS ROLE 'analyst';
ACL SESSION 'h…' SELECT table_schema, table_name FROM information_schema.tables;
ACL SESSION 'h…' RESET SESSION VIEW AS;
```

A console that checks how a role sees the catalog (a DBeaver data source, for one) **declares the mode on every
call** instead: on the Flight door the header `x-acl-view-as: <role>` (percent-encoded) puts the call's session in
the mode - judged like the statement, or the call is refused - so a session the door seats afresh (the old one went
idle, was killed, the node restarted, another node took the connection) is in the mode again, never the viewer's
own. The JDBC driver's `acl.viewAs` sends it. On such a connection a `SET` / `RESET SESSION VIEW AS` is refused (open
another connection to change the role); a `DENY FUNCTION platform.view_as` refuses the mode however it is asked for. A client that only SETs the mode is guarded on this node for a day, and on any
node its connection moves to for as long as its session-state cookie says the session was in the mode (spec 135):
its connection is refused once its session ended in the mode (`… viewed the catalog as a role and is gone - connect
again`); a SET on a per-call session (a Flight call without the session cookie) is refused - the mode would end
with the call. Another principal's token on a connection in the mode is refused (`… needs a connection of its
own`); the viewer's session is kept. When the viewer loses the right, or the role comes to hold administration or
is dropped, the session's statements - and its statements prepared in the mode - are refused (`the view-as mode can
no longer be kept … - connect again`), never run as the viewer; a RESET is the policy bundle's too, so the way out is
a new connection. A data preview is refused in the mode.

Function: `acl_session_view_as(role)` (`''` leaves) - or `platform.view_as(role)`.

## Comments

```
COMMENT ON VIRTUAL TABLE | VIEW | SCHEMA | TABLE FUNCTION | SCALAR <catalog>.<name> [COLUMN <column>] IS '<text>'
```

Documents a virtual object or one of its columns. The target - and, with `COLUMN`, the column in the
object's stored schema - must exist; an object whose schema is unknown is refreshed first (below). A
comment survives a definition change and goes with its object when that is dropped. The `CREATE`
forms take the same comment inline (`COMMENT '<text>'`), and `ALTER VIRTUAL CATALOG … SET COMMENT`
comments a catalog.

```sql
ACL ADMIN COMMENT ON VIRTUAL VIEW sales.stats IS 'per-tenant totals';
ACL ADMIN COMMENT ON VIRTUAL VIEW sales.stats COLUMN top IS 'the largest order';
ACL ADMIN COMMENT ON VIRTUAL SCHEMA sales.raw IS 'raw zone';
```

A column of a table declared without a column list (`CREATE VIRTUAL TABLE c.orders AS phys.main.orders`, or one
with only an `RLS`) takes a comment of its own too (spec 143): the column must be the source's, and the listings
show the virtual comment over the source's, which shows where there is none. A table that declares its columns
keeps theirs, and takes none for a source column its list does not read. `IS ''` removes a comment - a kept one even
once the source dropped its column or the table came to declare its columns (`CHECK VIRTUAL CATALOG` reports
`comment_column_missing` with that repair). A grant that names a column, masked or not, keeps its comment. A Flight client reads the comments in the Arrow schema
([serving](serving.md#descriptions-and-tags-in-the-arrow-schema)).

Function: `acl_comment(vcat, vname, kind, column, comment)` with `kind` = `relation` (table or view)
| `schema` | `table` (table function) | `scalar`; `column` empty for the object itself.

## Loading a policy

```text
LOAD POLICY '<json>'
LOAD POLICY FROM (<query>)
CHECK POLICY LOAD '<json>' | FROM (<query>)
```

Writes many objects, roles and grants as **one policy version**. Each entry is judged as the statement it stands for, by
the same rules and with the rights of whoever loads. One refusal and nothing is written.

```sql
ACL ADMIN LOAD POLICY '[
  {"kind": "role", "name": "analyst", "comment": "reads sales",
   "grants": [{"catalog": "sales", "caps": ["select"], "main": true}]},
  {"kind": "catalog", "name": "sales", "comment": "what is sold"},
  {"kind": "table", "catalog": "sales", "name": "eu.orders", "source": "pg.public.orders",
   "comment": "orders of the EU",
   "columns": [{"name": "id"}, {"name": "total", "expr": "amount * 1.2", "comment": "with VAT"}, {"name": "email"}],
   "grants": [{"role": "analyst", "caps": ["select"], "masks": {"email": "NULL"}}]}
]';
```

A document is one entry or a list of them, in any order.

| `kind` | Fields, beside `name`, `comment` and `note` | Stands for |
| --- | --- | --- |
| `function_category` | `functions`: `{name, table}` | `CREATE FUNCTION CATEGORY` and its members |
| `resource_group` | the limits by name, `default`, `session_script`, `user_context_script` | `CREATE OR REPLACE RESOURCE GROUP` |
| `role` | `claims`, `session_script`, `user_context_script`, `grants`, and its links below | `CREATE OR REPLACE ROLE` |
| `catalog` | - | `CREATE VIRTUAL CATALOG IF NOT EXISTS` |
| `schema` | `catalog`, `source`, `grants` | `CREATE OR REPLACE VIRTUAL SCHEMA … AS` |
| `table` | `catalog`, `source`, `columns` or `column_comments`, `rls`, `primary_key`, `types`, `on_insert`, `on_update`, `grants` | `CREATE OR REPLACE VIRTUAL TABLE` |
| `view` | `catalog`, `query`, `columns`, `primary_key`, `types`, `grants` | `CREATE OR REPLACE VIRTUAL VIEW` |
| `table_function`, `scalar_function` | `catalog`, `macro` with `params`, `returns` and `primary_key`, or `source`; `grants` | `CREATE OR REPLACE VIRTUAL TABLE FUNCTION`, `SCALAR` |
| `reference` | `catalog`, `from`, `to` or `to_function` with `args`, `on` or `expression`, `cardinality`, `join`, `optional` | `CREATE OR REPLACE VIRTUAL REFERENCE` |
| `grant` (no `name`) | `role`, `catalog`, and for less than a catalog `schema` or `name` | `GRANT … TO ROLE` |
| `everyone` (no `name`) | `functions` | `GRANT FUNCTION … TO ALL ROLES` |
| `sql` (no `name`) | `sql`, `file` | a file of management statements, [below](#files-of-management-sql) |

- A **grant** has `caps`, a list of capabilities. On a catalog also `rls`, `versions`, `main`. On a schema `into`,
  `virtual_only`. On an object `rls`, `versions`, `columns` or `exclude`, and `masks` by column. On each `comment`. Inside a
  `role` it names the catalog; inside a schema's or an object's entry only the role.
- A **role's links** add to what it holds:

  | Field | Items |
  | --- | --- |
  | `resource_groups` | `{group}`, with the scripts of the role in that group |
  | `functions` | `{category}` or `{function, table}`, with `deny` or `as_user` |
  | `sources` | the names, as in `GRANT SOURCE` |
  | `mapped_from` | `{group}` or `{claim}`, with its `client` or `issuer` |
  | `act_for` | role names; the one set, as written |
  | `doors` | `flight`, `quack`, `tds`; the one set, as written |

- A table's **column** is `name`, `expr`, `comment`, or `{"expr": "*"}` with `exclude`, `replace`, `rename`. A view's
  and a function's result's is `name`, `type`, `nullable`, `comment`; a scalar's `returns` is one type.
- A **script** is `{sql, on_error}`; `on_error` is `continue`, `fail_session` or, for a user context script, `fail_call`.
- `on` and `args` of a reference are objects: `{"customer_id": "id"}`, `{"<parameter>": "<column>"}`.
- A field left out, or `null`, is a clause left out: what the statement does without it. **Comments, scripts, `default`,
  `types`, a category's `functions` and `act_for`** left out stay as they are; `""`, `{}` or `[]` takes them off.
  `doors` left out stay too, but `[]` is a role without a door, as `SET DOORS ()` is.
- A misspelt field is refused, and so are two entries for one thing.
- `note` is for the file's readers and is not stored.
- A role that holds an administration bundle or a grant on the `platform` catalog is refused. A catalog's `manage` is a
  grant like the others.

**Loaded again**, the same document writes nothing and makes no version. A load creates and replaces; it drops and
revokes nothing.

`CHECK POLICY LOAD` writes nothing and answers a row for every refusal:

| `outcome` | `entry` | `kind` | `name` | `role` | `message` |
| --- | --- | --- | --- | --- | --- |
| `refused` | `3` | `grant` | `sales.eu.orders` | `analyst` | `… lists "emial", which the object does not have …` |

With nothing refused it answers one row, `would write` with the counts or `unchanged`. After the counts it says how many
of the document's objects and of their listed columns the policy holds no comment for. `LOAD POLICY` answers `written` or
`unchanged`; its refusals are an error that names the first ten.

`FROM (<query>)` runs the query as the node, so it needs `passthrough`. A row of one JSON or text column is a document,
any other row an entry with the columns as its fields:

```sql
ACL ADMIN LOAD POLICY FROM (SELECT * FROM read_json_objects('policy/**/*.json', format = 'auto'));
ACL ADMIN LOAD POLICY FROM (SELECT 'table' AS kind, 'sales' AS catalog, table_name AS name,
                                   'pg.public.' || table_name AS source FROM memory.main.wanted);
```

### Files of management SQL

An entry may be a whole file of management SQL, beside JSON entries or alone:

```sql
ACL ADMIN LOAD POLICY FROM (SELECT 'sql' AS kind, filename AS file, content AS sql
                            FROM read_text('policy/**/*.sql'));
ACL ADMIN CHECK POLICY LOAD '{"kind": "sql", "file": "roles/analyst.sql", "sql": "CREATE ROLE analyst; …"}';
```

```sql
-- roles/analyst.sql
CREATE ROLE analyst CLAIMS (tenant = 'acme');
ALTER ROLE analyst SET COMMENT 'Sales analysts';
GRANT CATALOG sales TO ROLE analyst WITH (select);
GRANT TABLE sales.orders TO ROLE analyst WITH (select) MASK (phone AS 'x');
ALTER ROLE analyst SET SESSION SCRIPT $$
  SET threads = 2;
$$ ON ERROR CONTINUE;
```

- A file says **what there is**: `CREATE`, `GRANT`, `DENY`, `MAP`, `COMMENT ON` and `ALTER … SET | ADD`. `DROP` and
  `REVOKE`, administration, users, issuers and clients, an expansion of a schema (`FROM <schema>`) and queries are refused.
- Statements have no `ACL` prefix and stand in any order. `CREATE` of what exists replaces it, as `CREATE OR REPLACE`.
- The members of a category's `ALTER FUNCTION CATEGORY … ADD` in a file are all the members it has.
- A comment the file does not say stays, as in JSON.
- A refusal names the file and the line: `roles/analyst.sql:4: …`. One thing said twice, in one file, in two, or in a file
  and a JSON entry, is refused.
- However many files, a load is one policy version: the nodes adopt it once.

A script, a comment and a policy document may be written between `$$ … $$` or `$tag$ … $tag$` in any management
statement; a value that names or proves something (a session, a claim, an audience) is one plain `'…'`.

### Written meanwhile

If another write changes the policy while a load is judged, the load is judged again; after five times it gives up and
writes nothing. A load of grants on tables, views and functions alone is not judged again for a write that touched none of
its objects, their catalogs' schemas or its roles.

## Keeping a policy in files

```
CREATE POLICY SET [IF NOT EXISTS] <set> CONTAINS (<part>, ...) [IN (CATALOG <catalog> | SCHEMA <catalog>.<schema>, ...)]
       [COMMENT '<text>']
ALTER POLICY SET <set> SET CONTAINS (...) [IN (...)] | SET REPOSITORY '<name>' | DROP REPOSITORY | SET COMMENT '<text>'
DROP POLICY SET [IF EXISTS] <set>
PLAN POLICY SET <set> FROM (<query>) | '<json>' | EMPTY [REPOSITORY '<name>']
SYNC POLICY SET <set> FROM (<query>) | '<json>' | EMPTY [REPOSITORY '<name>'] [PLAN '<id>']
PLAN POLICY SETS FROM (<query>) | '<json>' [REPOSITORY '<name>']
SYNC POLICY SETS FROM (<query>) | '<json>' [REPOSITORY '<name>'] [PLAN '<id>']
GRANT  PLAN | SYNC ON POLICY SET <set> TO ROLE <role>
REVOKE PLAN | SYNC ON POLICY SET <set> FROM ROLE <role>
```

`LOAD POLICY` adds and changes; it never removes. A **policy set** also removes: it remembers what its files wrote, so
what they no longer hold can be found and taken away. A policy written by hand needs no set.

```sql
ACL ADMIN CREATE POLICY SET sales_model  CONTAINS (objects) IN (CATALOG sales);
ACL ADMIN CREATE POLICY SET sales_access CONTAINS (grants)  IN (CATALOG sales);

ACL ADMIN PLAN POLICY SET sales_model FROM (SELECT 'sql' AS kind, filename AS file, content AS sql
                                            FROM read_text('model/**/*.sql'));
ACL ADMIN SYNC POLICY SET sales_model FROM (…the same…) PLAN '9c435ee15b6a9da1';
```

The files are those of a load, in SQL or JSON. They are judged as a load is, or by a
[right to the set](#the-right-to-a-set).

**What a set may hold** is said on the node (the `policy` bundle), never in the files:

| Part | Holds |
| --- | --- |
| `resource_groups` | the resource groups |
| `functions` | the function categories, and what every role may call |
| `roles` | roles with their claims, resource groups, functions, sources, mappings, doors and `ACT FOR` |
| `objects` | virtual catalogs, schemas, tables, views, functions, references, their comments |
| `grants` | grants on catalogs, schemas and objects |
| `all` | all of these |
| `scripts` | the session and user context scripts of roles, resource groups, and roles in a group; not in `all` |
| `bootstrap` | on a platform node, the cluster profile: extensions, sources, settings, node scripts, a group's sources (`CLUSTER …`); not in `all`, and it needs the `cluster` bundle too |

`IN` confines the objects and the grants. An entry outside is refused - a grant written inside a table's entry too, when
the set does not contain `grants`. A script runs as the node, so `scripts` is always named, and an entry that holds one
is refused in a set without it. A role that is not in the set may still have its script there.

**The plan** has a line for each thing that differs: `action`, `kind`, `catalog`, `name`, `role`, `before`, `after`,
`note`.

| `action` | Means |
| --- | --- |
| `create` | the files hold it, the policy does not |
| `change` | both hold it, and it differs; the note says when it was changed by hand since the last sync |
| `adopt` | the policy holds it and no set does: it becomes the set's, with the changes shown |
| `remove` | the set wrote it, and the files no longer hold it |
| `release` | the set wrote it, and may not hold it any more (`SET CONTAINS`): it stays, of no set |
| `refused` | why the sync would write nothing; the plan then holds the refusals alone |

What is there and neither the files nor the set hold gets no line, and no sync touches it. A grant to a role nobody
defined is written, and the note says so: the name may be misspelt.

- The last line is `plan`, with the plan's id in `name`, or `unchanged`.
- **A sync that removes needs that id**: `PLAN '<id>'`. If the files or the policy changed since, the id is another one,
  and the sync is refused. Without removals the id may be left out. A sync repeated after it succeeded is `unchanged`.
- A sync is one transaction and one policy version, whatever the number of files. A refusal anywhere writes nothing.
- An object is taken from the virtual catalog; the physical table stays.
- A removal that would take something of another set, or of none - a grant given by hand on a table that goes, say - is
  refused and names it.
- A thing belongs to one set. Another set's files naming it are refused.
- No files at all are refused, as a build that found none. `EMPTY` removes everything a set wrote.
- Two repositories must not keep one set, or each would remove what the other wrote. The first sync that says its
  `REPOSITORY` leaves the name with the set, and another name is refused until `ALTER POLICY SET … SET REPOSITORY`.
- `DROP POLICY SET` forgets the set and keeps what it wrote.

### Several sets in one sync

Each entry says its `set`, and all of them are one plan and one version:

```sql
ACL ADMIN PLAN POLICY SETS FROM (SELECT split_part(filename, '/', 2) AS set, 'sql' AS kind, filename AS file,
                                        content AS sql FROM read_text('sales/*/*.sql'));
```

- The plan has the line's `set` as its first column.
- A table and the grants on it may go together, though they are of two sets. A thing may move from one set to the other.
- A set no entry names is not touched. A set is emptied by itself, with `PLAN POLICY SET <set> EMPTY`.

### Exporting a policy

```
EXPORT POLICY [SET <set> | CATALOG <catalog>] [AS SQL]
```

The policy as the files that would state it: a row per entry, with `file` (a name for it), `kind`, `catalog`, `name`,
`role`, `entry` and `note`. An entry is JSON, or management SQL with `AS SQL`. It is how the files of a policy written by
hand are begun:

```sql
ACL ADMIN CREATE POLICY SET sales_model CONTAINS (objects) IN (CATALOG sales);
ACL ADMIN EXPORT POLICY SET sales_model AS SQL;   -- write these to the repository
ACL ADMIN SYNC POLICY SET sales_model FROM (…);   -- every line is an `adopt` that changes nothing
```

- `SET` answers what the set may hold and no other set holds; `CATALOG`, a catalog's objects and the grants on them.
- Several entries may share a `file`: a role's grants in one catalog do. Join them in the order they come.
- What is exported plans as no difference, and loaded into an empty policy it is the same policy.
- **What a file cannot say is left out**, and its row says why in `note`: a role that administers, a view a user
  made with their own `CREATE VIEW` (it reads what each of its readers may), an expansion of a schema. Issuers, clients,
  users and administration are not a file's at all. The built-in function categories are every policy's, and are not
  listed.
- It needs the `policy` bundle; `CATALOG` needs `manage` on it, `SET` a right to the set. A script's text is answered to
  who may sync the set. The cluster profile (`bootstrap`) is answered to the `cluster` bundle.

Function: `acl_export_policy([set[, catalog[, 'json' | 'sql']]])`, for a query of the operator's:
`COPY (SELECT entry FROM acl_export_policy('', '', 'sql')) TO 'policy.sql' (FORMAT csv, HEADER false, QUOTE '', DELIMITER '')`.

### Backing up and restoring a policy

```
BACKUP POLICY
RESTORE POLICY FROM (<query>) | '<the backup's lines>'
```

An export is what files can say. A backup is all of it: administration, issuers and clients, the policy sets, the
cluster profile, the objects users made themselves. It answers every row of the policy, a line of JSON each. The
functions are `acl_backup_policy()` and `acl_restore_policy(document[, query])`, and the same in `platform`:

```sql
-- on the operator's connection: a file of lines
COPY (SELECT entry FROM acl_backup_policy()) TO 'policy.jsonl' (FORMAT csv, HEADER false, QUOTE '', DELIMITER '');

-- into a new policy
ACL ADMIN RESTORE POLICY FROM (SELECT content FROM read_text('policy.jsonl'));
```

- Both need `passthrough`. Keep the file as you keep the policy's database: it holds the rules, the scripts and who
  administers. It holds no secret: those are in the secrets service, and so are the native users. Back that up
  by itself.
- **Into a new policy only.** One that holds catalogs, grants, sets or a cluster profile of its own refuses, and names
  what it holds. The first administrator may stand, with its role, issuer, clients, mappings and resource groups: they
  stay beside the backup's, so nobody is locked out. A row of the same name is the backup's.
- One transaction and one version, or nothing. The first line counts the others, so a file cut short is refused.
  The order of the lines does not matter.
- The backup is of one schema version, and is restored into the same one. A newer node restores an old backup in two
  steps: a node of the old version restores it, then the new one opens the policy and updates it.
- The sources need not be there. `CHECK VIRTUAL CATALOG` says afterwards what no longer holds against them.
- A dump of the policy's database is a backup too, versions and all; this one also moves a policy from one kind of
  database to another.

### The right to a set

A sync needs, for each line, the right its single statement needs: a catalog's `manage` for its objects, the `policy`
bundle for grants and roles. So that a pipeline need not hold that bundle, a role is given one set:

```sql
ACL ADMIN GRANT SYNC ON POLICY SET sales_access TO ROLE sales_policy_ci;    -- after the merge
ACL ADMIN GRANT PLAN ON POLICY SET sales_access TO ROLE sales_policy_check; -- on a pull request
```

`SYNC` writes what the set may hold, and includes `PLAN`. `PLAN` compares and writes nothing. The `policy` bundle makes
and changes the sets and gives the rights. `DROP POLICY SET` takes the rights to it away.

| Under the right alone | |
| --- | --- |
| Sources | only those granted to the role: `GRANT SOURCE sales_pg TO ROLE sales_policy_ci`. For tables, for `GRANT SCHEMA … INTO`, and to grant one on |
| A view's or a mask's functions | only those the role may call already - not what the same files grant it |
| `manage` and `secrets` on a catalog | refused: neither given, nor taken from a role that has it |
| `ACT FOR`, a role's doors | refused |
| Mapping to a role that administers | refused, as for the `policy` bundle |
| The role itself | not in the files: a role with a right to a set administers |

- **The right is as wide as the set.** A set of `grants` may open its catalogs to any role. A set of `roles` may bind any
  role that does not administer to anybody. A set of `scripts` runs SQL as the node, as passthrough does.
- `SET CONTAINS` changes what the holders may write, at once.
- The right is administration: a role that a mapping or a native user already reaches is given it by `passthrough` alone,
  as a catalog's `manage` is.
- A set is planned by the `policy` bundle, by a right to it, and by who administers a catalog. It is synced by the bundle
  or a right to `SYNC` it alone: who administers a catalog writes its objects with single statements or `LOAD POLICY`, or
  is given `SYNC` on a set of the catalog.
- A plan shows the predicates and masks of what it changes. A script's text it shows to who may sync the set.

`platform.policy_sets` and `platform.policy_set_items` show the sets and what each wrote; `platform.platform_grants`, who may plan and
sync them.

## Refreshing stored schemas

```
ANALYZE VIRTUAL CATALOG <catalog>
ANALYZE VIRTUAL [TABLE [FUNCTION] | VIEW | SCALAR] <catalog>.<name>
```

Query-defined objects (views, macros, projections) have their schema derived by binding the
definition when it is written and stored. When the physical schema moves under them, `ANALYZE
VIRTUAL` re-derives it for one object or for every object of a catalog and returns how many were
re-probed. Alias-form objects read their schema live and never need it. An expansion's object *list*
is refreshed with `ALTER VIRTUAL SCHEMA … REFRESH` instead.

```sql
ACL ADMIN ANALYZE VIRTUAL CATALOG sales;
```

Function: `acl_refresh_schema(vcat[, vname])` (returns BIGINT).

## Checking and repairing a catalog

```
CHECK VIRTUAL CATALOG <catalog>
REPAIR VIRTUAL TABLE <catalog>.<name> REMAP (<expression> AS <column>, …)
REPAIR VIRTUAL TABLE <catalog>.<name> DROP MISSING COLUMNS [AND MASKS]
```

The source changes under the catalog - a column dropped or renamed, a table gone, a view's
dependency moved - and nothing on a principal's query path may look (spec 065). `CHECK VIRTUAL
CATALOG` is the administrator's look, off the query path: it probes every stored fact of the catalog
against the source and answers **one row per finding** - `vcat`, `kind` (`table`, `view`,
`function`, `schema`, `grant`, `reference`), `object`, `role` (a grant's, else NULL), `problem`,
`detail` (our sentence; it may name the physical column or path - this is the admin's surface) and
`repair` (the statement that mends it, ready to paste). It writes nothing. The problems:

| problem | what no longer holds | the repair it names |
| --- | --- | --- |
| `source_missing` | the relation's physical source does not bind (dropped, renamed) | `ALTER VIRTUAL TABLE … SET PHYS` / `DROP VIRTUAL TABLE` |
| `phys_incomplete` | the physical name is stored in two parts over an attached database (written before spec 137, or before its source was attached): it is read, but not listed | `ALTER VIRTUAL TABLE … SET PHYS <db>.<schema>.<object>` (the finding names it) |
| `column_missing` | a declared `COLUMNS` entry whose expression no longer binds against the source | `REPAIR VIRTUAL TABLE … REMAP (…)` or `… DROP MISSING COLUMNS` |
| `definition_broken` | a view's SQL, a macro's template (with its declared parameter types), or an alias's target function does not bind / exist | `CREATE OR REPLACE VIRTUAL VIEW … AS` / `acl_alter_function` |
| `schema_stale` | a query-defined object's stored (derived) schema - a view's, a macro's, or a declared-list table's projection - differs from what its definition binds to now | `ANALYZE VIRTUAL …` (re-derives a table's projection too since spec 039, keeping its marks and column comments) |
| `rls_broken` / `rls_unchecked` | a predicate (object or grant) fails to bind / was accepted unchecked and binds now (spec 027) | `… SET RLS`, a re-grant / `ANALYZE VIRTUAL CATALOG` |
| `grant_column_missing` | a name of an object grant's `COLUMNS` (listed or excluded) matches no column of the object | `acl_grant_object(…)` without it |
| `catalog_columns` | a catalog grant stores a column list (an older build's; spec 158 writes none) - every read under that grant refuses | `acl_alter_grant(role, vcat, 'columns', '')`, then object grants |
| `columns_unreadable` | an object grant's stored `COLUMNS` or `MASK` does not read (an older build's `name = expr`) - every read of the object by that role refuses | `acl_grant_object(…)` with the new forms |
| `write_value_broken` | an ON INSERT / ON UPDATE value no longer binds over the object (a column renamed or dropped) - every such write refuses (spec 172) | `ALTER VIRTUAL TABLE … SET ON INSERT (…)` or `DROP ON INSERT` (likewise UPDATE) |
| `grant_exposes_nothing` | a role's object grant lists columns and its grants leave it none of the object's: the object's list changed under the grant, or (an object without a list) the source dropped them - it replaces that grant's `grant_column_missing` rows (spec 157) | `acl_grant_object(…, '<columns>')` naming what the role reads |
| `body_table_unqualified` | a stored body (an RLS, a view, a template, a declared column, a grant's RLS or list) names a table without its database - a principal's CTE or temp table of that name would stand in for it (spec 160) | redefine it; a write through the grammar stores the table whole |
| `mask_broken` | an object grant's `MASK` names a column the object does not expose, or its expression does not bind - every read of that object by that role refuses (spec 038) | `acl_grant_object(…)` without it |
| `schema_missing` | a schema alias's or expansion's physical schema has no schema behind it | `ALTER VIRTUAL SCHEMA … SET PHYS` / `DROP VIRTUAL SCHEMA` |
| `expansion_stale` | an expansion's source has tables it did not record (and did not exclude; named to who is granted the source, else counted), or records whose source is gone | `ALTER VIRTUAL SCHEMA … REFRESH [PRUNE]` |
| `reference_dangling` | a reference's end object, or a column it names, is not in the catalog (catalog facts only) | `DROP VIRTUAL REFERENCE` |
| `types_stale` | the source's column types differ from the type facts stored with the object (spec 099) - a retyped column, or a source that did not exist when the object was written | `ANALYZE VIRTUAL TABLE …` / `… VIEW …` |
| `enum_domain_exposed` | an object with an ENUM column whose labels are exposed (`enums = keep`) while a predicate - the object's or a grant's - narrows its rows (a view's own `WHERE` is not seen) | `ALTER VIRTUAL TABLE … SET TYPES (enums = varchar)` |
| `types_incompatible` | a declared entry or a grant's mask that binds over the source but not over the exposed type (`enum_code(tier)` once ENUMs are VARCHAR) - every read refuses | `… SET TYPES (enums = keep)`, or rewrite the expression |
| `source_not_granted` | an object whose current definition an administrator below `policy` wrote (spec 120) reads a physical source its roles are no longer granted (`REVOKE SOURCE`) - its physical name, an alias' schema, a function alias' database, the objects its view / template / RLS / computed columns / reference expression name (each as it resolves, spec 138); it goes on working | `GRANT SOURCE <db>.<schema> TO ROLE <r>` (a role that still administers), or - when those roles are gone - redefine or drop the object |
| `body_function_denied` | a stored body (view, template, alias, RLS, column or mask, a grant's policy) calls a function no principal may call - written before spec 117 judged bodies by their author's gate | redefine it without the call, or drop it |
| `comment_column_missing` | a column comment kept for a table without a column list (spec 143) that no listing shows: its source no longer has the column, or the table now declares its columns | `COMMENT ON VIRTUAL TABLE … COLUMN "<c>" IS ''` |
| `types_mismatch` | a declared entry that makes a type of its own (`CAST(x AS ENUM(…))`) - described as the exposed type, read as its own | `REPAIR VIRTUAL TABLE … REMAP (CAST(… AS <type>) AS n)` |

A bare alias (no declared list) has no contract beyond "binds", so only `source_missing` (and spec 137's
`phys_incomplete`, spec 143's `comment_column_missing`) can be found on it - declaring `COLUMNS` is the opt-in to `column_missing`, as it is to spec 065's clean
refusals. A column *added* to the source is not a finding: it appears live under a whole-table grant
by design ([security](security.md#7-the-live-alias-decision-what-happens-when-the-source-grows): "a grant on the
source's future").

`REPAIR VIRTUAL TABLE` mends a declared list on purpose, and **never drops a mask silently**:

- `REMAP (ssn_v2 AS ssn, …)` gives the named entries new expressions, each probed to bind before
  anything is written (a name the list does not declare, or an expression that does not bind, is
  refused and nothing changes); the object's grants (their RLS verdicts, their masks' casts) are re-judged after.
- `DROP MISSING COLUMNS` removes every entry whose expression no longer binds. It is **refused**
  while an object grant on that object masks one of those names (`… would orphan the mask(s) on
  "ssn" (role "analyst") - REMAP the column, alter those grants, or DROP MISSING COLUMNS AND MASKS`).
- `DROP MISSING COLUMNS AND MASKS` also removes exactly those mask items from the object grants
  that carried them, by name; the count includes them. The mask protected a column that no longer
  exists; what the administrator acknowledges is that a column of that name is gone for good.

Both return how many entries changed (`0` when nothing was missing). A view has nothing to repair
here (`ANALYZE VIRTUAL VIEW` re-derives, `CREATE OR REPLACE VIRTUAL VIEW` redefines), and a bare
alias has no list to mend.

While a declared-list object is broken, the tables listings a principal sees (`information_schema.
tables`, `duckdb_tables()`) carry the mark in the object's comment - `acl: broken -
declared column(s) ssn no longer exist in the source` - rather than quietly describing a narrower
object; the columns surface keeps the contract as written. A role whose grant *masks* the vanished
column (`MASK (ssn AS NULL)`) never reads it and keeps its rows; a role whose grant reads it is refused with
`acl: a column this statement reads does not exist in its source` (spec 155). The mark judges declared entries that read a bare source column - a
computed column written as an expression, a constant or one of SQL's bare-word functions
(`current_user`, `current_date`, …) is not judged; write anything else that is not a column with
parentheses or a cast so it cannot be mistaken for one.

A source the listing could not read at all (spec 136) is said before anything else: the object's
comment begins `acl: source <database> could not be read (<class>)` - the class of the exception
(`IO`, `Binder`, `not attached`, ...), never its text, and the database only to a principal that may
read the object - and the object stays listed with no physical columns. Nothing about its declared list is known then, so the broken mark waits for the source.

```sql
ACL ADMIN CHECK VIRTUAL CATALOG sales;
ACL ADMIN REPAIR VIRTUAL TABLE sales.customers REMAP (ssn_v2 AS ssn);
ACL ADMIN REPAIR VIRTUAL TABLE sales.customers DROP MISSING COLUMNS AND MASKS;
```

Functions: `acl_check_catalog([vcat])` (a table function; no argument walks every catalog),
`acl_repair_relation(vcat, vname, action[, spec])` (returns BIGINT; `action` is `remap` with the
list in `spec`, `drop_missing`, or `drop_missing_and_masks`). Both are the administrator's: denied to
a principal, and under a role's management scope confined to the catalogs it manages (the
no-argument function form, which walks every catalog, is the operator's own connection's - the
management grammar always names one).

## ALTER

`ALTER` changes one property of an existing object: a missing target is an error (there is no `IF
EXISTS`), every property not named keeps its value, and one statement carries one `SET`. The object
forms carry the `VIRTUAL` marker so duckdb's own `ALTER TABLE` stays native.

| Statement                                                                                        | Function                                                    |
| ------------------------------------------------------------------------------------------------ | ----------------------------------------------------------- |
| `ALTER VIRTUAL CATALOG <c> SET COMMENT '…'`                                                      | `acl_alter_catalog(vcat, comment)`                          |
| `ALTER VIRTUAL TABLE <c>.<n> SET PHYS <phys>`                                                    | `acl_alter_relation(vcat, vname, 'phys', value)`            |
| `ALTER VIRTUAL TABLE <c>.<n> SET COLUMNS (<item>, …)`                                            | `acl_alter_relation(vcat, vname, 'columns', csv)`           |
| `ALTER VIRTUAL TABLE <c>.<n> SET RLS (<predicate>)`                                              | `acl_alter_relation(vcat, vname, 'rls', predicate)`         |
| `ALTER VIRTUAL TABLE <c>.<n> SET ON INSERT (<items>)` / `SET ON UPDATE (…)`                      | `acl_alter_relation(vcat, vname, 'on_insert' \| 'on_update', items)` |
| `ALTER VIRTUAL TABLE <c>.<n> DROP ON INSERT` / `DROP ON UPDATE`                                  | `acl_alter_relation(vcat, vname, 'on_insert' \| 'on_update', '')` |
| `ALTER VIRTUAL TABLE <c>.<n> SET PRIMARY KEY (<column>, …)` / `DROP PRIMARY KEY`                 | `acl_set_key(vcat, vname, 'relation', pk_csv)` (empty = drop) |
| `ALTER VIRTUAL TABLE <c>.<n> SET TYPES (aliases = …, enums = …)` (or `VIEW`)                  | `acl_alter_relation(vcat, vname, 'types', list)` (spec 099) |
| `ALTER VIRTUAL VIEW <c>.<n> SET AS <select>`                                                     | `acl_alter_relation(vcat, vname, 'view', sql)`              |
| `ALTER VIRTUAL VIEW <c>.<n> SET PRIMARY KEY (…)` / `DROP PRIMARY KEY`                            | `acl_set_key(vcat, vname, 'relation', pk_csv)`              |
| `ALTER VIRTUAL SCHEMA <c>.<path> SET PHYS <phys schema>`                                         | `acl_alter_schema_alias(vcat, path, phys)`                  |
| `ALTER VIRTUAL SCHEMA <c>.<path> REFRESH [PRUNE]`                                                | `acl_refresh_schema_objects(vcat, path, prune)`             |
| `CHECK VIRTUAL CATALOG <c>`                                                                        | `SELECT * FROM acl_check_catalog(vcat)` (spec 039)                                      |
| `REPAIR VIRTUAL TABLE <c>.<n> REMAP (<expr> AS <v>, …)` / `DROP MISSING COLUMNS [AND MASKS]`        | `acl_repair_relation(vcat, vname, 'remap', list)` / `(…, 'drop_missing[_and_masks]')`   |
| `ALTER VIRTUAL TABLE FUNCTION <c>.<n> SET MACRO <select>` / `SET ALIAS [OF] <fn>`                | `acl_alter_function(vcat, vname, 'table', 'macro' or 'alias', definition)` |
| `ALTER VIRTUAL TABLE FUNCTION <c>.<n> SET PRIMARY KEY (…)` / `DROP PRIMARY KEY`                  | `acl_set_key(vcat, vname, 'table', pk_csv)`                 |
| `ALTER VIRTUAL SCALAR <c>.<n> SET MACRO <expression>` / `SET ALIAS [OF] <fn>`                    | `acl_alter_function(vcat, vname, 'scalar', 'macro' or 'alias', definition)` |
| `ALTER ROLE <r> SET CLAIMS (…)`                                                                  | `acl_alter_role(role, claims_csv)`                          |
| `ALTER ISSUER <i> SET …` / `ALTER CLIENT <c> SET …`                                               | `acl_alter_issuer(name, spec)` / `acl_alter_client(name, spec)` |
| `ALTER GRANT CATALOG <c> TO ROLE <r> SET CAPS '…'` / `SET RLS '…'` / `SET COLUMNS '…'` / `SET MAIN true` / `SET MAIN false` | `acl_alter_grant(role, vcat, field, value)` |

`ALTER VIRTUAL VIEW` on a table (or the reverse) is refused. The `SET PHYS`, `SET COLUMNS` and `SET
RLS` forms take a list in parentheses or quoted; `ALTER GRANT` takes quoted values only. Redefining an
object with `CREATE OR REPLACE` or `ALTER` carries its comment, declared key and nullability marks
unless the statement states them; a key whose column the new shape no longer has lapses.

```sql
ACL ADMIN ALTER VIRTUAL TABLE c.two SET COLUMNS (id AS order_id, amount AS total);
ACL ADMIN ALTER VIRTUAL TABLE c.orders SET PRIMARY KEY (id, tenant);
ACL ADMIN ALTER VIRTUAL VIEW c.daily SET AS 'SELECT tenant AS day, count(*)::INTEGER AS total FROM phys.main.orders GROUP BY 1';
ACL ADMIN ALTER VIRTUAL TABLE FUNCTION c.report SET MACRO 'SELECT id, amount FROM phys.main.orders WHERE amount > acl_arg(1)';
```

## DROP

A drop removes a definition from the policy and leaves the physical object alone (a principal's own
`DROP TABLE` through a virtual name, under the `drop` capability, is the one that removes both).
Without `IF EXISTS` a missing target is an error.

| Statement                                                        | Function                                                 |
| ---------------------------------------------------------------- | -------------------------------------------------------- |
| `DROP VIRTUAL CATALOG [IF EXISTS] <c> [CASCADE]`                 | `acl_drop_catalog(vcat, cascade, mode)`                  |
| `DROP VIRTUAL TABLE [IF EXISTS] <c>.<n>` / `DROP VIRTUAL VIEW …` / `DROP RELATION [IF EXISTS] <c>.<n>` | `acl_drop_relation(vcat, vname, mode)`       |
| `DROP VIRTUAL SCHEMA [IF EXISTS] <c>.<path> [CASCADE]`           | `acl_drop_schema_alias(vcat, path, mode, cascade)`       |
| `DROP VIRTUAL TABLE FUNCTION [IF EXISTS] <c>.<n>`                | `acl_drop_function(vcat, vname, 'table', mode)`          |
| `DROP VIRTUAL SCALAR [IF EXISTS] <c>.<n>`                        | `acl_drop_function(vcat, vname, 'scalar', mode)`         |
| `DROP [VIRTUAL] REFERENCE [IF EXISTS] <c>.<name>`                | `acl_drop_reference(vcat, name, mode)`                   |
| `DROP ROLE [IF EXISTS] <r>`                                      | `acl_drop_role(role, mode)`                              |
| `DROP ISSUER [IF EXISTS] <i>`                                    | `acl_drop_issuer(name, mode)` (its implicit client and mappings) |
| `DROP CLIENT [IF EXISTS] <c>`                                    | `acl_drop_client(name, mode)` (its mappings)             |
| `DROP MAP GROUP '<v>' FROM CLIENT|ISSUER <n> TO ROLE <r>` (or `MAP CLAIM`) | `acl_drop_role_mapping(kind, scope, source, external, role)` |

`mode` is `skip` for `IF EXISTS`, otherwise empty. Dropping an object takes its stored schema,
comments, declared key and every reference that names it with it; a schema dropped with `CASCADE`
takes those of its expanded records too. A relation whose name is also an object of a live schema alias
(`c.raw.t` under `CREATE VIRTUAL SCHEMA c.raw AS …`) is not dropped while object grants are on that name: a grant is
kept by name and cannot say which of the two it was written for, so revoke them first and grant the alias's object
what it should read (spec 170); a function follows the same rule (spec 268). A principal's own `DROP TABLE | VIEW` takes its grants with it.

## Statements and authorization

- **One prefix, one statement** (spec 200). The prefix names one principal (or the anonymous gateway) and the mode
  of the statement after it - the last of its text: `ACL ADMIN CREATE ROLE a; CREATE ROLE b` is refused whole
  (`an ACL prefix covers one statement, the last of its text`), nothing of it run. Write each statement under a prefix
  of its own - one call each, or one line each in a file the CLI reads. A second `ACL …` inside a prefixed statement is
  no prefix (`one ACL prefix per statement`, or DuckDB's syntax error).
- **Bound connections keep their batches.** A door's session or a connection bound by `acl_bind_role` names its
  principal once; each statement of a batch there is decided when DuckDB reaches it, a management statement beside a
  query included.
- **Authorized where it is read.** A management statement compiles to one function call, checked against the
  principal's rights before it runs. A marked one (`ACL <principal> ACL <statement>`) is always management; an unmarked
  one is management when the routing rules say so (`DROP FUNCTION category CASCADE` drops a macro named category).
- **What each scope may do** (spec 009):

  | Scope                                                               | May run                                                                                                                                                         |
  | ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | anonymous `ACL ADMIN` (where allowed)                               | everything, native SQL included                                                                                                                                 |
  | `passthrough` (`GRANT ADMIN passthrough`)                           | everything, native SQL included                                                                                                                                 |
  | `policy` (`GRANT ADMIN policy`; spec 009's global `manage` = `policy` + `observe`) | every management statement except `GRANT ADMIN` / `REVOKE ADMIN`, the grants on `platform`, `CLUSTER …` and the node's operations (`operate`'s); no `ACL NATIVE`                    |
  | `cluster` (`GRANT ADMIN cluster`, spec 118, a cluster node's)       | `CLUSTER …` (settings: resources and tuning only) and what `operate` runs; reads the cluster views and `drift`; no `ACL NATIVE` |
  | `operate` (`GRANT ADMIN operate`, spec 118)                         | `KILL SESSION`, `SET SESSION … AUDIT LEVEL`, `PROFILE SESSION`, `DRAIN NODE`, `RESUME NODE`; reads what `observe` reads; no `ACL NATIVE`                     |
  | `observe` (`GRANT ADMIN observe`)                                   | no management statement and no `ACL NATIVE` - it reads the node views, the load report and `/metrics` (spec 097)                                               |
  | a point grant on `platform.<f>` (`GRANT FUNCTION platform.f`)      | that one operation (the grammar form and the call alike), for any catalog                                                                                      |
  | catalog-scoped `manage` (`GRANT CATALOG c … CAPS '{"manage": true}'`) | statements whose target names one of its catalogs; **not** `GRANT`/`REVOKE CATALOG`, `GRANT`/`REVOKE SCHEMA`, `GRANT TABLE`/`VIEW`/`OBJECT`, `ALTER GRANT`, `DROP VIRTUAL CATALOG` (handing out or taking away access is privilege administration), and not the statements that belong to no catalog (roles, issuers, mappings, `CREATE VIRTUAL CATALOG`) |

  Catalog names compare as names do (case-insensitively, spec 116). A `manage` scope can create anything the
  duckdb instance can reach under its catalogs, so it belongs to trusted operators.
- **Anonymous administration** is the gateway's escape hatch: always on in the in-memory dev store,
  and off by default once a policy source is enabled (`SET GLOBAL acl_allow_anonymous_admin = true`
  turns it on; the setting is global, a session `SET` changes nothing). The doors refuse to serve
  while it is on. The usual bootstrap is one `GRANT ADMIN passthrough TO ROLE platform` through the
  hatch, then closing it.
