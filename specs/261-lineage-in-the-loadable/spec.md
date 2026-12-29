# Spec 261: lineage binds against the node's own functions

- **Status**: implemented
- **Date**: 2026-12-29
- **Builds on**: 107 (the scratch database a run is bound in), 112 (approximate runs)

## Problem

In the extension people install, a write under a role that calls `sum` has no lineage:

```sql
ACL ROLE "etl" INSERT INTO totals SELECT sum(amount) FROM orders;
```

The run says `approximate`, names the target, and names no source and no field. The write itself is right. The same
goes for `avg`, `median`, `stddev`, `arg_max`, every function of json and icu, and every function of any other extension
(emeans, spatial). `max`, `count` and `upper` work.

The worker binds the statement in a scratch DuckDB and loaded `core_functions`, `json` and `icu` into it. duckdb loads
by name only what is linked into the copy of duckdb that asks. A loadable acl carries a copy of its own, and those
three are not in it: the load did nothing and said nothing. Our tests link acl into the duckdb that has them, so they
passed.

Two flaws, then: the functions come from the wrong place, and one function that does not bind loses the names of the
tables that were read.

## Design

**The functions are the node's.** `CopyFunctionsForLineage(node, scratch)` (`acl_lineage_functions.cpp`) reads the
node's system catalog and registers in the scratch what it lacks: scalar, aggregate and window functions, macros,
types, collations, the schemas an extension keeps them in, and extensions' settings at their defaults. Nothing is
loaded by name any more, so a linked and a loadable acl do the same.

- **duckdb's own** - `core_functions`, `json`, `icu` - come as they are. Their binds are what knows that the sum of a
  DECIMAL is a DECIMAL and which fields a struct has.
- **Every other extension's** come as a stand-in: the same name and signature, no bind, no state, no body. A result type
  only its bind could tell is VARCHAR. None of the extension's code runs in the worker.
- **The never set** (spec 072) does not come, acl's own functions among it: no statement of a principal calls them.
- **Table functions** do not come. Only their bind knows their columns, and the bind opens the source: a second request
  to it, outside the statement. Such a statement stays `approximate`.

**A statement that does not bind still says what it read.** Its target stays as before; the tables the role read are
the run's inputs, with no edges. The same for a read under a declared parent, which was dropped before. The price: a probe
(`WHERE 1 = 0`) that does not bind cannot be told from a read, and is a run too.

## Enforcement & security

- The scratch keeps its limits: no external access, no extension loaded, one thread, 64 MB, the statement bound and
  never executed.
- A stand-in is why an extension's function can be copied at all. A bind may keep a pointer to the running query or
  look for state its extension put on the connection (emeans' aggregate does the first); in the scratch neither is
  there. A stand-in is volatile and throws if called, so the planner does not run it over constants either.
- An extension's setting is copied without the value set on the node.
- No new name reaches an event: the inputs are virtual objects the role read under names it wrote.

## Cost

A write under a role and its run, 100 in a row on a laptop, an average of three rounds: 6 ms each, 8 ms before (the
three extensions registered themselves anew in every scratch).

## Known limits

- A function of the policy (a virtual scalar or table function) and an admin's macro in an attached database do not
  come: `approximate`, with the tables read.
- An overload an extension adds to a function of duckdb's own comes as it is: duckdb does not record whose it is.
- An extension's casts do not come (duckdb has no way to list them). An explicit cast binds without them; a call that
  needs an implicit one does not bind, and is `approximate`.

## Tests

- `test/cpp/test_acl_lineage_loadable.cpp`: a duckdb without acl LOADs the built artifact. `sum`, `avg`, `median`, a
  DECIMAL, json, icu, and a scalar, an aggregate and a window call of another extension keep their source and field;
  the other extension's code runs as often as the statement itself needs; a table function's statement names what it
  read. Without the fix `sum`, json and icu fail.
- `test/sql/acl_lineage.test`, `acl_lineage_definitions.test` unchanged.

## Alternatives

- **Link `core_functions`, `json` and `icu` into the loadable**: some 20 MB of static libraries, the same in every
  extension that builds acl in, and still nothing for any other extension.
- **Only the functions the statement names**: the binder and macros call others the text does not show.
- **Which function made a field**, in the event: a change of the audit contract, spec 262.
