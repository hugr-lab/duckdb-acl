# Spec 210: a client attaches the lazy sources behind a catalog

- **Status**: implemented
- **Date**: 2026-12-11
- **Author**: the owner's ask (2026-12-11), Claude

## Summary

`attach_lazy_sources('<catalog>')` attaches now every lazy source the catalog's objects are over, as a statement reading
them would. A client that lists before it reads - dbt's introspection, a quack client's `ATTACH` - calls it first
(dbt's `on-run-start`), so the source's objects are there when it looks.

## Problem

On the hugr platform a node may keep a source lazy (hugr-node spec 035 stage 2; spec 177 here): the rewrite attaches it
when a statement reads one of its objects, and a listing never wakes it (the owner's decision - a listing reads the
policy, not the sources). hugr-platform's load test (spec 020) found what that means for an ETL on the platform:

- a quack client's `ATTACH` binds the catalog it is listed - a lazy source not attached yet is listed empty, so its
  tables do not exist for the client;
- dbt, running on the node through quack's `CONNECT`, asks for its relations before it builds them: a model already
  materialized in a lazy DuckLake is not found, and dbt's `CREATE TABLE` / `RENAME` then fails on the table that exists.

The owner (2026-12-11): a method to attach a lazy source by hand, "something like `acl_lazy_db_refresh('name')`", that
dbt can call to kick the node; a function, granted.

## Design

- **The function**: `attach_lazy_sources(catalog VARCHAR) -> VARCHAR`, a scalar of acl's in the system catalog. Not
  `acl_*`: those are in the never set, never a principal's whatever the grant. It is in the shipped `node` category
  (the operator's knobs; nobody's until granted) - a principal is given it by name: `ACL ADMIN GRANT FUNCTION
  attach_lazy_sources TO ROLE etl`.
- **Under a principal** the rewrite answers the call, after the function gate admitted it
  (`AclRewriter::AttachLazySourcesNow`):
  - the argument is one constant VARCHAR (a catalog's name), else refused;
  - the databases the catalog's objects are over: its alias-form relations' `phys` and its live schema aliases'
    `phys_path`, by their first part (`PolicyStore::CatalogSourceDatabases`) - none unless the principal holds `select`
    on the catalog (`PrincipalCatalogsWithCap`);
  - each one the node keeps lazy is attached through `NoteDatabase` - spec 177's path: `attach_on_demand`, a
    `source_error` refusal on failure, the trail's `lazy_sources`;
  - the call becomes the constant `'<n> lazy source(s) attached'` - how many the catalog has, never which.
- **The operator's own call** (`AttachLazySourcesFunc`) attaches every lazy source of the catalog. A node without lazy
  sources (no `NodeTraits`, an open node) answers 0.
- A view's SQL is not read for its sources: a statement reading the view attaches them, as before.

## Enforcement & security

- The gate decides who may call it, as any function: in no category granted to a role by default; a grant by name.
- It attaches only sources the policy already reaches through the catalog, as a read of the catalog's objects would; a
  catalog the principal may not read attaches nothing, and the answer is the same as for a catalog with no lazy source.
- Nothing physical reaches the principal: no source name, no error text of the source (`source_error` carries the
  class only, as spec 177's).
- No query parameters are added; the call is a constant after the rewrite.

## Testing

`test_acl_lazy_sources.cpp`, the spec 210 scenario:

- without a grant the call is refused (`in no function category`) and nothing is attached;
- granted by name: `'1 lazy source(s) attached'`, the trait asked for the source, the source attached (a relation and a
  live schema alias over it, a source that is not lazy beside it);
- a catalog the principal holds no grant on: `'0 lazy source(s) attached'`, nothing asked;
- a computed argument is refused;
- the operator's own call attaches it.

`acl_function_categories.test`: no function of the build is uncategorized (it is in `node`).

## Alternatives considered

- **`acl_lazy_db_refresh('<source>')`** (the owner's first wording): an `acl_*` name is never a principal's, and a
  source's alias is a physical name a principal does not know - it names its virtual catalog instead.
- **A `platform.<fn>`**: the platform catalog may be closed to the client (the owner); a function granted by name is
  what the ETL's role is given.
- **A listing that wakes the sources**: the owner's decision stays - a listing reads the policy only.

## Follow-ups

- hugr-node: document it beside the lazy source (docs/cluster.md) at the re-pin; hugr-platform's load test calls it in
  its dbt project's `on-run-start`.
