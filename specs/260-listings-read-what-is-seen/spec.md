# Spec 260: a listing reads what the role sees, and costs less for each column

- **Status**: implemented
- **Date**: 2026-12-28
- **Builds on**: 224 (a listing's keys), 236 (its rows in the buffer pool), 243 and 249 (it reads the role's own), 143
  and 046 (Flight SQL's `GetTables`)

## Problem

In the load run on EKS (a catalog of 20,000 objects and 350,000 columns), Flight SQL's `GetTables` with
`include_schema` took 7.9 s at rest and 68 s at the peak. It is a standard call: Arrow's JDBC `getColumns` and ADBC's
`get_objects` make it. The same columns asked by SQL took 1.7 s. Three things cost more than they had to:

- the door parsed a type's text and built its Arrow form for every column, though a catalog has a few dozen types;
- a listing without a filter read the columns of every relation of the catalogs a role holds, then kept the ones the role
  sees: a role with ten tables of 18,000 paid for all of them;
- the keys of what to read came from a query of their own over every relation of the policy. It compares folded names, so
  no index of any store serves it. With 180,000 relations in PostgreSQL that was half of the whole listing.

An administrator's tool had no way to ask for one schema's objects: the `platform` views name an object by its whole
path, so the DBeaver plugin read a catalog whole to show it.

## Design

**The schemas of `GetTables`** (`SchemasFor`): each distinct type text is parsed and exported once; a column is that
field under its own name. The objects' row ranges are found in one pass, and their schemas are written by tasks of the
statement's scheduler, 16,384 columns a task. The answer is the same byte for byte.

**The physical readers** (`PhysicalState`) write into the chunk's vectors, no `Value` for each cell. A key's rows count
once the key is read whole. A failure to hold the rows (memory_limit) is the statement's and is raised - never a source
that "could not be read".

**What is read** (`CatalogBackend::ListingSourceKeys(roles, scope)`): the objects the roles see (`ListingObjectRows`)
and the relations' facts, which every listing asks for anyway (`RelationFactReads`), so the store is asked once for
both. A physical schema of which the roles see most is read whole; otherwise each seen object is looked up (a lookup
costs about three scanned entries). The keys are kept per role set, with each role's generation.

**The policy in PostgreSQL**: its scanner splits a table of more than a thousand pages into ranges of `ctid`, and such a
range is a scan of its pages whatever else the query asks. acl's own reads of the policy set
`pg_use_ctid_scan = false` on their connection (`ReadByIndex`), so the store's index answers them. The SQL is the same
for every store, and a user's scan of a source is as before.

**Per row**: `acl_exposed_type` writes each distinct spelling once a chunk; the key fragments (`KeyLeafSql`,
`KeyTokensSql`, `KeyDisplaySql`) run a regular expression only for a key that holds a quote.

**`platform.relations`, `.functions`, `.references`** get a last column `schema`: the path the object lies in (`main`
for the root; a reference's is its from side's). A tool reads one schema by `WHERE catalog = … AND schema = …`.

## Measured

One machine under other load, the same data before and after; 18,003 tables, 358,000 columns:

| | before | after |
| --- | --- | --- |
| `GetTables` with schemas, every table seen | 1.7-2.0 s | 0.5-0.7 s |
| the columns listing, a role that sees 10 tables | 130 ms | 6-8 ms |

With the policy in PostgreSQL (180,000 relations, 2,000 roles, 200,000 object grants), the statements of three roles'
listings took 640 ms in the database before and 35 ms after; the first listing of a role with ten tables 635 ms and
234 ms. In SQL Server every statement of a listing is a seek of the primary key; nothing had to change.

## Enforcement & security

What a role sees is decided as before: by the listing's join with the shown objects. The keys only bound what is read of
the source. Both come from the same `ListingObjectRows`; a grant's write moves the role's generation and with it the
key. `schema` says nothing `name` does not.

## Testing

- `test_acl_listing_keys.cpp`: a role that sees two of 300 tables reads two objects, three after a grant; one that sees
  all reads the schema.
- `acl_listing_memory.test`: rows that do not fit `memory_limit` are an error, not an empty answer.
- `test/e2e/flight/run.sh`: 40 tables of up to 700 columns - names, types, NOT NULL and order of every schema.
- `test_acl_name_path.cpp`: the key fragments against the C++ side for every shape of key.
- `platform_views.test`: the `schema` column, a quoted path, the filter.

Not under a test: that PostgreSQL answers the policy's reads by index. It shows only on a policy of more than a thousand
pages; on the measured one it was read from the server's own statistics.

## Alternatives considered

- **A cache of the columns**: reading them is about a quarter of what is left, and nearly all of that was making values
  and type texts, not the source. A cache would add stale columns after a DDL for hundredths of a second.
- **An index on folded names in each store**: a different schema per store, for a query a listing does not need.

## Follow-ups

- The load test calls `GetTables` unfiltered every time; a tool does it once. A rare case of its own says more.
