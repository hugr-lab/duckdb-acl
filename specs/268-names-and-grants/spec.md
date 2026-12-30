# Spec 268: a name has one owner, and a grant lives as long as what it was written on

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: vgsml

## Summary

A grant is a row that names a role, a catalog and an object. It protects what it was written on only while every way to
write the name finds it, and while nothing else comes to stand under that name. This spec closes the places where one of
the two did not hold.

## Problem

**One name, two readings.**

- Under a live alias whose path begins with the catalog's own name (`c.c`), the object grant was looked up by a different
  part of the name than the alias was found by, so the grant's mask was not applied.
- An object stored as `main.x` was looked up as `x` only. Its predicate and columns were not found, and the listings
  joined it with the facts of `x`.
- An alias of a whole database (`AS db`) gave a table two names, `alias.t` and `alias.main.t`; a grant holds for one.
- The rename check compared the operator's declarations by exact spelling, though names compare case-insensitively.

**A principal's DDL and what stood there before.**

- `ALTER VIEW … RENAME TO` took the name of a live alias's object, which `CREATE VIEW` refuses (spec 170). `DROP VIEW` and
  a rename took away a view the operator had put over such an object, and the object was read in its place.
- `CREATE OR REPLACE` wrote over a record with the operator's predicate or columns, and a view replaced a table's record.
- With two roles, one that creates in another schema (`INTO`) and one that drops, the replace was priced at the drop
  right on a schema it does not write to.
- A rolled back `CREATE` deleted grants it had found.
- A `PREPARE` of a DDL wrote its catalog record though nothing had run.

**Grants that outlived or did not outlive their object.**

- `REVOKE CATALOG` left the role's schema grants; the next grant in the catalog put them in force again.
- `DROP VIRTUAL SCHEMA` left object grants for the next schema of that name, and left what nested schemas inherited.
  With `CASCADE` it took the object grants of nested live aliases that stayed, so their objects were read without them.
- Dropping a function, or a `REFRESH … PRUNE`, took grants that another object of the same name uses.

**Roles.** Function grants, a driver's grants and the inherited schema grants compared role names without case; every
other grant compares them exactly.

## Design

**Resolution**, the same in both resolvers (chunks and SQL):

- An alias's grants are read by the part of the name that the matched reading used.
- A relation is looked up by the qualified name, then by the whole name, then by the bare name `main.` stands for.
- Under an alias of a whole database a table is `<schema>.<table>`. The one-part name resolves to nothing, and no DDL
  makes a table there.
- The listings carry the name an object is stored under (`acl_object`, never shown) and join its facts and grants on it.

**A principal's DDL.** `LiveAliasHolds` says whether a live alias holds an object under a name. In a client's own
transaction it looks through that transaction, so a swap (rename the table away, rename the view in) still works. A view's
rename to such a name, and a drop or a rename of a view that stands over such an object, are refused.
`CatalogRelationShaped` refuses a `CREATE OR REPLACE` of a record with a predicate or columns. The replace and the rename
compare the physical schema of both rights.

**Records.** A `PREPARE` keeps its records by the hash of its text, and each execution writes them. An undo leaves a grant
it did not write when a live alias holds the name.

**Grants.**

- `REVOKE CATALOG` takes the role's schema grants too.
- `DROP VIRTUAL SCHEMA` without `CASCADE` is refused while object grants are under it. With `CASCADE` it takes the nested
  schemas and their grants. Under another live alias it is refused until the grants are revoked, as for a relation
  (spec 170). What stays inherits again from what is above it.
- A function's drop follows the relation's rule, and a prune leaves the grants a function of that name uses.

**Roles** compare exactly everywhere. The key of a function decision states each role's length.

## Enforcement & security

Each change either refuses more or finds a grant that was missed. The checks before a DDL are made where the statement is
decided; the native error of a name already taken stays as the second line. Nothing new is stored.

## Testing

- `test/sql/acl_names_and_grants.test`: a negative test for each point above. Each one that describes a fault fails on
  the build before the fix.
- `test_acl_ddl_records.cpp`: a prepared `DROP` and `CREATE` record nothing until they run, also after other statements.
- The whole SQL suite with `ACL_RESOLVER_COMPARE=1`: both resolvers answer the same.

## Alternatives considered

- **Refuse `main` as a path when it is written.** An operator may name a schema so, and existing policies do.
- **Store the kind of object in a grant's row.** It would tell a function's grant from a relation's, at the cost of a
  change to the schema and to every driver. The rules above need only what is stored.

## Follow-ups

- `x` and `main.x` declared together are listed under one name. Each reads as its own object.
