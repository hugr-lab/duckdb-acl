# Spec 215: platform.source_cache_resets - the script each attached catalog's cache is reset by

- **Status**: implemented
- **Date**: 2026-12-13
- **Author**: the owner's order (2026-12-13: the view first, then hugr-platform spec 025 part 2 and the DBeaver plugin),
  the shape agreed with the neighbour session that builds 025, Claude

## Summary

Spec 214 binds, to each attached physical catalog, the SQL that resets its metadata cache at three levels, and falls
back to the catalog's extension's defaults. Nothing lists what runs: the bindings sit in a policy table and the
defaults in code. hugr-platform spec 025 (accepted) shows and edits the scripts in the console. This spec adds the view
it reads, `platform.source_cache_resets`: per catalog and level, the script a reset runs on the answering node, and
whether it is the catalog's own or the default.

## Problem

- `source_cache_reset(database, level, sql)` holds only what an administrator set. A catalog with no binding runs its
  extension's defaults, which no listing shows; a console would have to copy them out of acl's code.
- Whether a catalog is attached, and with which extension, is the node's alone: the defaults depend on it, so the
  answer cannot come from the policy store.
- The script is the node's power (it runs as the node), so who may read it is the same question as for a session
  script (spec 181).

## Design

**The view** `platform.source_cache_resets(database, type, attached, level, sql, origin)`, over the operator's table
function `acl_source_cache_resets()` (acl_platform_sources.cpp, the node's readers' file):

- **One row per (database, level)**, levels `TABLE`, `SCHEMA`, `SOURCE`.
- **The databases**: every source the answering node has attached (`SourceDatabases`, as `platform.attached`: not
  duckdb's system or temp catalog, not a hidden one - another catalog's internals -, not the policy store, not a
  secrets service), and every database with a binding of its own that is not attached here. A binding that names an
  attached catalog that is no source is never listed, and `RunSourceResets` skips a secrets service too, so what runs is
  what the view lists (the review's finding).
- `type`: the attached catalog's type (`Catalog::GetCatalogType()`); NULL when it is not attached on this node.
- `sql`: the binding where one is set (`origin` = `set`; a level set to nothing - stored `NONE` - shows `''`), else
  the extension's default (`origin` = `default`; `''` where the extension has none). A database not attached here has
  no type, so a level it binds nothing at shows `''`.
- **One reader of the defaults**: `acl_detail::DefaultSourceReset` (spec 214's) is shared by `RunSourceResets` and the
  view; the bindings are read by `CatalogBackend::SourceResetBindings` (folded database → level → as written, as
  stored), also shared. A binding written in another case than the attachment is that catalog's (one row set, the
  attached spelling).
- **Readers** (`PlatformViewClass::CATALOG`):
  - the `policy` bundle (and passthrough): every row, `sql` shown;
  - a point grant on the view: every row, `sql` NULL;
  - a catalog admin: the databases its catalogs are over (`PolicyStore::CatalogSourceDatabases` - relations' and live
    aliases' physical heads, spec 210's reader), `sql` NULL; a catalog over no source sees none.
  `sql` is hidden as a session script's is in `platform.roles` (`ScriptColumnsSql`): only the policy bundle reads what
  runs as the node.
- **Node-local**: the attached catalogs are the answering node's, so a console reads the view from a node of the group
  whose catalogs it shows. In memory mode and behind a function driver the view answers with the defaults only (no
  binding table); a catalog admin behind a driver sees none (a driver states no physical names:
  `CatalogSourceDatabases` answers nothing in function mode).

## Enforcement & security

- The view only reads: the bindings are written by spec 214's writers (`policy` bundle alone).
- No script text reaches a reader below the policy bundle; a catalog admin sees no source its catalogs are not over.
- `acl_source_cache_resets()` is an `acl_*` function: the never set, so a principal reaches it only through the view.
- The policy store's database and a secrets service are never listed (they are no sources).

## Testing

`test/sql/platform_source_cache_resets.test`:

- the attached duckdb catalogs at three levels, `''` defaults, `type` duckdb; the policy store, system and temp not
  listed;
- a binding per level (and `''`), the platform function writing the same, a binding for a database not attached (no
  type, `''` for the rest), a binding in another case kept on the attached spelling, a drop back to the default;
- readers: a catalog admin sees its catalog's database with `sql` NULL, one over no source nothing; a point grant
  every row with `sql` NULL; a role with none refused; the table function refused to a principal and read by the
  operator.

The extensions' defaults (mssql at three levels, PostgreSQL's `SOURCE`, MySQL's) are checked where those catalogs are
attached: the integration scenarios `acl_sqlserver.test`, `acl_postgres.test`, `acl_mysql.test`.

## Alternatives considered

- **A table of the defaults in the policy store**: two copies of one rule, and the defaults depend on the node's
  attached extension, which the store does not know.
- **The bindings alone** (`source_cache_reset` as a view): the console would copy the defaults from acl's code.
- **A NODE view (the observe bundle)**: the script is policy, not the node's state; the readers follow a session
  script's.

## Follow-ups

- The `ALTER PHYSICAL CATALOG … CACHE RESET` grammar (spec 214's not built).
