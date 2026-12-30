# Spec 267: what a function is told by text is judged, and a statement's tree has a depth

- **Status**: implemented
- **Date**: 2026-12-30
- **Author**: vgsml

## Summary

The function gate judges a call by its name. Some functions are told by an argument what else to run or to read: an
aggregate's name, a type's name, a table's name, a statement's text. These arguments now pass the same gate, or the
function is never callable. And a statement whose tree is deeper than duckdb allows is refused before acl goes down it.

## Problem

**The gate.**

- `list_aggregate(l, 'string_agg')` called an aggregate the role may not call. `make_type('db.schema.t')` and
  `variant_to_parquet_variant(v, 'T')` read a type of the node by name, as `PIVOT … IN <enum>` did.
- The JSON functions' structure was judged by its position, so named arguments in another order put another text there.
- Functions that take a table by its physical name, a statement as text, or a plan as bytes stood in categories an
  operator grants for something else (`base`, `json`, `meta`, `node`, `plan`).
- The quack client's drain call skips the gate, and its arguments after the first passed as written.
- A virtual function over an aggregate did not rewrite the call's `FILTER` and `ORDER BY`. It also put the aggregate into
  a subquery of its own, so it aggregated each row alone.
- `json_serialize_sql('ACL ROLE …')` inside a principal's statement showed the rewritten text.

**The depth.** duckdb's parser counts the nesting of expressions and subqueries against `max_expression_depth` (1000).
It reads a chain of joins, set operations or pivots in a loop, and its binder refuses the tree later. acl copies and
rewrites the tree before the binder, by recursion, so a long chain used up the thread's stack.

**The growth.** A virtual scalar whose template uses its argument twice doubles it, and calls inside calls double it
again. Lineage kept, for each column, every column it reads through every level.

## Design

**The never set** (`FunctionNeverCallable(name, database, kind)`) takes the kind now, and grew:

- `json_serialize_plan`, `get_substrait[_json]`, `from_substrait[_json]`, `json_deserialize_sql`, `index_key`,
  `mssql_scan`, `emeans_stream`, `emeans_stream_spherical`, the external resources' functions;
- a scanner's `exec`, `exec_params`, `dml`, `scan_params`, `scan_unsafe`, `scan_params_unsafe` beside `query` and the rest;
- in FROM only: `histogram`, `histogram_values`, `duckdb_table_sample`, `duckdb_logs`, `duckdb_logs_parsed`. The
  aggregate `histogram(x)` stays.

They left the seeds, and the category `plan`, which held nothing else, is gone. The never set is judged at the call, so a
catalog seeded before needs no migration. A `REVOKE` or a category's `DROP` may name such a function, so that the old rows
can be taken off.

**Arguments that name something** (rewriter):

- `list_aggregate`, `list_aggr`, `array_aggregate`, `array_aggr`, `aggregate`: the aggregate is a constant and passes
  `GateFunction` (`GateNamedAggregate`).
- `make_type`: its first argument is a constant and passes the type gate. `variant_to_parquet_variant`: its second.
- These functions, `make_type` apart, and the JSON functions with a structure take their arguments by position only.
- `PIVOT … IN <enum>` is only the parser's own enum of the same statement (`pivot_enums`).
- The drain call holds what the quack client writes: the stream, `NULL::<type>`, `ordered := <constant>`
  (`RequireDrainArguments`).
- A virtual scalar's call is rewritten whole, `FILTER` and `ORDER BY` included. An alias of a system aggregate stays an
  aggregate of the query. A template takes no `DISTINCT`, `ORDER BY` or `FILTER`.
- An ACL prefix in a text read inside a principal's running statement is refused. The operator's `query('ACL …')` stays.

**Depth** (`acl_statement_depth.cpp`): `RequireStatementDepth` walks the tree with a stack of its own and counts as
duckdb's binder does. It runs right after the parse, before anything of acl's reads the tree, and over every stored body
and template. A refused tree is freed from its leaves up, because its destructor is recursive as well. The JSON structure
has the same limit.

**Growth**: `acl_max_template_nodes` (GLOBAL, 100000) limits the nodes that the templates of one statement copy from its
arguments. The lineage walk reads at most 32 entries for each edge it may report; past that the event is `truncated`.

## Enforcement & security

Everything here refuses. No parameter is added. What cannot be read as a constant is refused, not guessed. The limits
refuse the statement; lineage never refuses one, it marks the event.

The cost of a decision (`test/bench/rewrite_cost.py`, six runs in turns with the build before) did not change.

## Testing

- `test/sql/acl_function_gate_arguments.test`: each refusal with the form beside it that stays allowed.
- `test/sql/acl_lineage_limits.test`, `test_acl_lineage_walker.cpp`: the walk ends and says it was cut.
- `test_acl_statement_depth.cpp`: chains of each shape on a small stack, in a statement, a body, a template.
- `test_acl_session.cpp`: the drain's arguments.

## Alternatives considered

- **A limit on the statement's length.** A long `VALUES` list is long and flat, and is an ordinary load.
- **Rewriting the walkers without recursion.** duckdb's own copy and destructor of a tree are recursive too.
- **A migration that takes the old members out of categories.** They decide nothing since the never set is judged first.

## Follow-ups

- duckdb's parser copies the source of `PIVOT x ON …` by recursion before acl sees the statement.
- An operator's own `acl_add_view(…)` under `ACL ADMIN SELECT` stores a body that is too deep, as it stores one that does
  not bind. Reading it is refused.
