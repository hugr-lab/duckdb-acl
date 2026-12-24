# Spec 234: a big catalog is loaded in one write

- **Status**: draft
- **Date**: 2026-12-23
- **Author**: Claude, with the owner: a grant may be adequately slow, a big catalog needs a loader, and neither may cost
  the check of rights anything

## Summary

`ACL ADMIN LOAD POLICY FROM (<query>)` writes many objects, roles and grants as one policy version, checked by the rules
of the single statements. The single `GRANT` stops reading the same things several times.

## Problem

One `GRANT TABLE … COLUMNS … MASK …` makes 89 round trips to a PostgreSQL policy catalog. The database works about 2 ms
of them; the rest is the way there and back:

| Objects in the catalog | Added delay | One grant, median |
| --- | --- | --- |
| 200 | none | 41 ms |
| 20,000 | none | 53 ms |
| 20,000 | 1 ms | 187 ms |

20,000 grants with 1 ms of delay are about an hour. Each is also a policy version of its own: every node adopts it, and
every other policy write waits while it is checked.

Where a grant's round trips go:

- the object's source is probed three times, each on a connection of its own;
- the object's row is read twice, its column list four times;
- the names' spelling reads every name of the catalog: its fold is no filter a scanner sends;
- six transactions, each with its connection's reset.

## Design

### The load

```sql
ACL ADMIN LOAD POLICY FROM (SELECT * FROM read_json('policy/**/*.json'));  -- files the caller may read
ACL ADMIN LOAD POLICY FROM (SELECT …);                                     -- generated from a table
ACL ADMIN LOAD POLICY '<json>';                                            -- a client's own text
ACL ADMIN CHECK POLICY LOAD …;                                             -- the same answer, nothing written
```

The format is JSON. An entry is one object with the grants on it, or one role; a file holds one or an array of them, so
a policy kept in a repository is a file per object and a change reads as a change:

```json
{"kind": "role", "name": "analyst", "comment": "reads sales",
 "grants": [{"catalog": "sales", "caps": ["select"], "main": true, "rls": "tenant = acl_claim('tenant')"}]}

{"kind": "table", "catalog": "sales", "name": "eu.orders", "source": "pg.public.orders",
 "comment": "orders of the EU",
 "columns": [{"name": "id"}, {"name": "total", "expr": "amount * 1.2", "comment": "with VAT"}, {"name": "email"}],
 "grants": [{"role": "analyst", "columns": ["id", "total", "email"], "masks": {"email": "NULL"}}]}
```

### Everything the policy holds

Order is the order of loading: an entry may name what an earlier step of the same load makes. Who may load a kind is who
may write its single statement.

| Step | `kind` | Fields, beside `name` and `comment` | Loaded by |
| --- | --- | --- | --- |
| 1 | `function_category` | `functions`: `{name, table}` | 234 |
| 2 | `resource_group` | the limits by name, `default`, `session_script`, `user_context_script` | 234 |
| 3 | `role` | `claims`, the two scripts | 234 |
| 4 | `catalog` | - | 234 |
| 5 | `schema` | `catalog`, `source` (a live alias) or none (a plain one) | 234 |
| 6 | `table` | `catalog`, `source`, `columns`, `rls`, `primary_key`, `types`, `on_insert`, `on_update` | 234 |
| 7 | `view` | `catalog`, `query`, `columns`, `primary_key`, `types` | 234 |
| 8 | `table_function`, `scalar_function` | `catalog`, `params`, `returns`, `macro` or `source`, `primary_key` | 234 |
| 9 | `reference` | `catalog`, `from`, `to` or `to_function` with `args`, `on` or `expression`, `cardinality`, `optional`, `join` | 234 |
| 10 | `grant`, and `grants` of a role, a schema, an object | below | 234 |
| 11 | a role's links | below | 234 |
| - | `extension`, `setting`, `source`, `node_script`, `group_sources` | a node's bootstrap, below | hugr-node, after the groups and before the rest |
| - | `issuer`, `client` | the clauses; a secret by its name | not yet: a mistake here locks everybody out |

**A grant**: `role`; `caps`, `rls`, `versions`; on a catalog `main`; on a schema `into`, `virtual_only`, `comment`; on an
object `columns` or `exclude`, `masks` by column. On its own it is `{"kind": "grant", "catalog", "schema" | "name", …}`,
under a role it names the catalog and the schema, under an object only the role.

**A role's links**: `resource_groups` (`group` and the two scripts for the role in it), `functions` (`category` or
`function` with `table`; `deny`, `as_user`), `sources` (`GRANT SOURCE`), `act_for`, `mapped_from` (`group` or `claim`, and
its `client` or `issuer`). `{"kind": "everyone", "functions": […]}` holds what every role is granted (`TO ALL ROLES`).

**A script** is `{"sql", "on_error"}`. **A column** is `{"name", "expr", "type", "comment", "nullable"}`; `{"expr": "*"}`
is the star, with `exclude`, `replace`, `rename`.

**Comments** are what people, agents and BI tools read, so each has its field:

| Of | Written |
| --- | --- |
| a category, a resource group, a role, a catalog, a schema, a table, a view, a function, a reference, any grant | `comment` of the entry or the grant |
| a column of a declared list, of a view, of a function's result | `comment` of the item in `columns` / `returns` |
| a column of a table without a list | `column_comments`: `{"id": "…"}`. Naming it in `columns` would declare a list and hide every other column |

- A comment left out keeps the one there is, as a definition's change does; `""` takes it off, and the source's own shows
  again. A source's comment shows wherever the policy has none, so a file repeats none of them. A table under a live
  schema has only its source's.
- A catalog's and an object's grant had no place for a comment: `role_catalogs` and `role_object_caps` get a `comment`
  column (a schema version), `GRANT … COMMENT '<text>'` writes it, the console shows it. No statement's rights read it.
- `column_comments` of a column the source does not have is refused, as `COMMENT ON VIRTUAL` refuses it.
- `CHECK POLICY LOAD` ends with a count of the objects and columns the load leaves without a comment, the source's
  included: a note, never a refusal.
- `note` may stand in any object of the file: why a grant was given, a ticket. It is for the file's readers - JSON has no
  comments of its own - and is not stored.

**Never in a file**

| | Why |
| --- | --- |
| users and their passwords | no file's |
| administration: `GRANT ADMIN`, the `platform` catalog's grants | who may load is not a load's to say |
| secrets | tresor's; a file names them |
| an expansion of a schema (`FROM <phys schema>`), and what a refresh dropped | it is a moment's copy of the source: a file lists the tables, or names the live alias |
| a source's cache reset scripts | the node's own care, not the policy's; a statement as today |
| derived: types probed, checks' verdicts, who created a thing, the versions' log | the node computes them |

**Loading, step by step**

1. The resource groups: a profile's item `IN GROUP` is refused while the group does not exist.
2. The nodes' bootstrap, by hugr-node's load.
3. The whole policy, steps 1 to 11, in one transaction and one version. The groups are equal by then and write nothing.
   The load waits for nothing: an object whose source is not attached here is refused by name, so CI repeats this step
   once the sources are there.

`CHECK POLICY LOAD` is the same with nothing written: a pull request's check.

- A field is a clause of the single statement and takes what the clause takes. SQL inside is text, read by duckdb's
  parser as everywhere. An unknown field is refused, never skipped: a misspelt `masks` would open a column.
- A field left out is a clause left out. `caps` left out is every data capability on a catalog and the catalog grant's
  on an object (spec 012); `[]` is none.
- A role's scripts, function grants, `act_for`, groups and mappings are not touched when their field is left out, as
  `CREATE OR REPLACE ROLE` keeps them; `null` takes them off. A memory limit set by a script must not go because a file
  does not speak of it.
- Not in the format: users (a password is no file's), and administration (`GRANT ADMIN`, the `platform` catalog): who
  may load a policy is not what a load decides.
- A query gives the same fields as columns: duckdb's structs and lists are the JSON's objects and arrays, so
  `read_json` and a `SELECT` over a table are one path.
- YAML is not read by the node: duckdb has no reader of its own for it, and a parser in the extension is a dependency on
  the most sensitive input there is. The shape is plain enough to be kept as YAML and turned into JSON by CI.

### A node's bootstrap

What every node runs at its start is the cluster profile, stored in the same catalog and written by hugr-node's `CLUSTER`
statements. Its kinds are defined here, for one format, and loaded by hugr-node in a spec of its own:
`ACL CLUSTER LOAD PROFILE FROM (<query>)` and `CHECK PROFILE LOAD`.

```json
{"kind": "extension", "name": "postgres_scanner", "from": "core"}
{"kind": "setting", "name": "preserve_insertion_order", "value": false, "resource_group": "etl"}
{"kind": "node_script", "name": "10_defaults", "place": "before_sources", "sql": "SET GLOBAL …", "on_error": "fail_node"}
{"kind": "source", "name": "warehouse", "path": "", "type": "postgres", "secret": "warehouse", "comment": "the ERP's copy",
 "scripts": [{"name": "20_analyze", "sql": "CALL postgres_execute('warehouse', 'ANALYZE')", "on_error": "detach_source"}]}
{"kind": "group_sources", "resource_group": "etl", "sources": "granted", "lazy": true, "idle": "30 min"}
```

| Order at a node's start | `kind` | Fields, beside `name`, `comment`, `resource_group` |
| --- | --- | --- |
| 1 | `extension` | `from`, `version` |
| 2 | `setting` | `value` |
| 3 | `node_script`, `place` `before_sources` | `sql`, `on_error` |
| 4 | `source`, each followed by its `scripts` | `path`, `type`, `secret`, `options`, `lazy`, `idle`, `lineage`, `depends_on` |
| 5 | `node_script`, `place` `after_sources` | `sql`, `on_error` |
| - | `group_sources`: which sources a group's nodes attach | `sources`: a list, `all` or `granted`; `lazy`, `idle` |

- Without `resource_group` an item is every node's; with it, that group's, over the cluster's item of the name.
- The order is by kind, `depends_on` and the scripts' names, never by the place in a file.
- A source's scripts are in its entry: a node that attaches it finds them with it. Written as two statements, a node
  may attach the source before its script exists.
- One load is one `config_version`, so the nodes roll once, not once per item. As today a new source or extension is
  taken by running nodes at their tick; a setting, a script, a changed extension waits for a restart. The answer says
  which entries wait for one.
- The loading node ensures the extensions in the store and attaches the new sources before it commits. One that fails
  refuses the load and what was attached is detached again; an extension already fetched stays in the store, unused.
- The profile's own refusals stand: no credential in a path or an option, no hardening setting, no extension from a
  source the platform does not list.
- **Who**: the `cluster` bundle. A node script does anything the node can, so whoever merges to these files holds the
  node. Kept in their own directory, they can have reviewers of their own.
- **Not here**: the bootstrap document - the catalog's address and secret, tresor, the node's identity, the extension
  sources - is what a node needs before it can read any policy. It comes from the platform's chart (`HugrPlatform`), as
  the nodes' number, size and disk do (`HugrNodeGroup`).

### From nothing

A load needs an administrator who can sign in, and an empty policy has none. That beginning is not the load's:

| | Who | Writes |
| --- | --- | --- |
| 0 | one node, once, into an empty catalog: `platform.spec.firstPolicy` (hugr-node spec 015), as today | the issuer, the clients, `platform_admin` and its mapping, the first resource groups |
| 1 | the first administrator, once, by hand | the role CI signs in as, its mapping, `GRANT ADMIN policy, cluster` |
| 2 | CI | the groups, then the nodes' bootstrap, by hugr-node's load |
| 3 | CI, once the sources are attached | the whole policy |

- The files may name the groups the first policy made: they are updated, not made twice. They may not name
  `platform_admin` or another role that holds administration: losing the first administrator's way in to a file is not
  repaired by a file. Such an entry is refused.
- No node loads these files at its start: it reads what they made, from the catalog. It would need the repository's address and a login, its sources are not attached
  yet, and a policy would change because a pod restarted.
- A node of its own, without the platform: the operator's connection makes the catalog (`acl_use_db(…, true)`) and runs
  the same `LOAD POLICY`.
- A lost policy database is rebuilt by the same steps, but for what no file holds: users, secrets, administration.
  The files are no backup.

### The format is kept

Files outlive the node they were written for, so what may come later is given its place now. None of it is built here.

- **A new field or kind** only adds: an object's tags, the identity's kinds. A node that does not know one refuses the entry and names it.
- **A changed meaning** is a new `format`; a node reads the formats it knows.
- **What may grow is an object or a list of them** (`columns`, `grants`), never a bare string whose meaning would have
  to change.
- **A removal is never in a file.** What is no longer there is found by comparing (spec 239), and whose files they are is
  said in the statement, so files move between repositories unedited.
- **A rename** will be `renamed_from` on the entry.
- **An object and grants on it may live apart**: the object's team keeps the object, a central repository keeps the
  roles and, as `grant` entries, what they read.

**Groups and nodes**: a resource group's entry holds what the policy keeps. How many nodes it has, their size and image
are the platform's `HugrNodeGroup`, a file in a repository already.

### Loaded again

- An entry or a grant equal to what is stored writes nothing, so a load of 20,000 entries with three changed writes
  three. Its version names those three, and the nodes drop only what they shaped. Nothing changed is no version.
- An entry says its object whole: a field taken out of the file is a clause taken off the object, as `CREATE OR REPLACE`
  does. A grant in the file replaces that role's grant on that object.
- A grant the file does not name stays, and so does an object.

An entry creates or replaces, as `CREATE OR REPLACE` and `GRANT` do. A load drops and revokes nothing. Two entries for
one thing are refused.

1. The query runs first, on the caller's connection and with the caller's rights.
2. The stored names, the objects and the roles the entries name are read once, by `IN` lists.
3. Every distinct source is probed once. Its columns answer every grant over it; a distinct pair of column list and
   masks over one object is bound once.
4. The rows are judged in the order of the table above, so a grant may name an object or a role of the same load.
5. The write takes the version row, reads again whether the version it judged at still stands, writes in batches and
   commits one version. If another write moved it, the rows its log names are judged again (spec 233's rule).

The answer has one row per refused entry or grant: the entry's number, kind, name, the grant's role and the reason. One refusal and nothing is written.

The version's log rows are the objects and roles written. Past `DECLARED_CHANGES_MAX` the version says nothing and the
nodes flush once, instead of adopting thousands of versions.

### The single grant

- One probe of the object, its result used by all three checks.
- The object, its columns and the grant's target read once, in the write's own transaction.
- A name is looked up as written first; the folded search runs only when that finds nothing.

## Enforcement & security

- Each row is judged by the function its single statement uses, not by a copy: the never set, the reserved names, the
  policy-free expressions, the probes.
- Authorization is per row: a catalog-scoped administrator loads rows of that catalog only, a role row needs what
  `CREATE ROLE` needs. One row outside the scope refuses the load.
- A script runs as the node, so an entry with one needs the `policy` bundle, as `SET SESSION SCRIPT` does. A
  catalog's administrator who loads one is refused, whatever else the load holds. The same for `mapped_from`, `act_for`
  and `functions`, which reach past one catalog. The check names the entries that carry a script.
- The read path is not touched: nothing a statement's rights are read by changes.
- The audit records one event with the counts per kind. No row's text is in it (spec 069).

## Testing

- The same policy written by single statements and by one load gives equal tables.
- Every refusal the single statements have, met by a load: nothing written, the row named.
- A grant on an object of the same load; two rows for one thing; a row outside a scoped administrator's catalog.
- A concurrent write between the judgment and the commit.
- Into a catalog that holds only a first policy; an entry naming a role that administers is refused.
- One version for the whole load; a second node answers by it.
- A comment at every place of the table above, read back in the listings; left out, it stays; `""` clears it.
- A load repeated writes nothing and makes no version; one changed entry is one change in the log.
- The number of the store's reads for a grant and for a load of 1, 100 and 1000 rows, so a round trip per row cannot
  come back unnoticed.

## Alternatives

- **Many statements in one transaction.** It saves the commits and versions. The reads and probes per grant stay, and
  they are most of the cost.
- **Writing the policy tables directly.** Nothing would be checked.
- **Only a cheaper grant.** Still a version and dozens of round trips each.

## Follow-ups

The catalog and its grants as code, none of it in this spec:

- Scopes, bringing the node to what a repository says with its removals, and the export: spec 239, built with this one.
- Import and update from the GraphQL schemas of hugr classic, translated into the same entries.
