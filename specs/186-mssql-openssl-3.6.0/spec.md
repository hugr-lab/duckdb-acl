# Spec 186: mssql-extension at 1a47de8 - openssl 3.6.0, azure's

- **Status**: in progress
- **Date**: 2026-11-30
- **Author**: the agent, for the owner's move to DuckDB v2.0.1 (spec 185): hugr-node's release build stopped there.

## Problem

duckdb v2.0.1's `scripts/merge_vcpkg_deps.py` refuses two extensions whose vcpkg overrides of one port differ
(v2.0.0 kept the last one silently). duckdb-azure (bf93a0a, v2.0.1's pin; 906e924 at v2.0.0 too) overrides openssl
3.6.0, mssql-extension 6df11bc 3.5.4. hugr-node links azure into the node and builds mssql for its release, so its
release build stopped at configure: `Conflicting vcpkg overrides for 'openssl'`.

## Design

mssql-extension moved its override to 3.6.0, azure's (its #691, 1a47de8). The pin here follows, and hugr-node takes
it through `hugr_node_load_from_acl`. Nothing else changes; the integration leg (`ACL_INTEGRATION_MSSQL=1`) builds
it against v2.0.1 as it built 6df11bc. 1a47de8 is 469 commits past 6df11bc on mssql's main, all of it built on
duckdb 2.0.

Neither 3.5.4 nor 3.6.0 is a patched openssl: vcpkg packages neither 3.5.5+ nor 3.6.1+ at the baselines in use.
When duckdb-azure moves (duckdb/duckdb-azure#231, 3.6.5), mssql's override moves with it, and this pin again.

## Testing

`ACL_INTEGRATION=1 ACL_QUACK=1 ACL_INTEGRATION_MSSQL=1`: the build, and the mssql legs of test-integration and of
the door's `types.sh` against the docker SQL Server.

Run on macOS: the build with the mssql leg (mssql 1a47de8 against v2.0.1); test-integration 21 files / 634 assertions,
none skipped - SQL Server included (`acl_sqlserver`, `acl_catalog_sqlserver`); test-e2e: the legs postgres, mssql,
ducklake and the pair, and `types.sh` with its mssql leg (alias types read as VARCHAR by a client without mssql).
