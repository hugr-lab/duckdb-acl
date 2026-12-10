# Spec 209: Iceberg under the ACL - a REST catalog's tables in the integration build

- **Status**: implemented
- **Date**: 2026-12-10

## Summary

Iceberg is a source the platform's nodes are to serve (hugr-platform spec 020's load test, the owner 2026-12-10). acl
never exercised it: spec 167 left "Iceberg is not exercised (no Iceberg catalog in the test build)". This spec builds
duckdb's `iceberg` and `avro` extensions into the integration build at duckdb v2.0.1's own pins. It runs an Iceberg REST
catalog in the integration environment and proves that its tables read under the ACL as any attached catalog's do:
- by a name, or through a schema alias;
- under a grant's row filter and columns;
- with a grant's VERSIONS over the table's snapshots.

The physical catalog and the scan functions stay refused to a principal. hugr-node then ships both extensions from
these pins, the way it ships postgres_scanner, mssql and ducklake.

## Problem

- A node attaching an Iceberg catalog was never tested under the rewriter: the read forms over its tables, the version
  clauses Iceberg answers (`AT (VERSION => <snapshot id>)`, `AT (TIMESTAMP => …)`), its functions.
- hugr-node takes the pins of the extensions it ships from acl's `extension_config.cmake` - the combination acl's suite
  proves. Without a block here it cannot ship Iceberg.

## Design

- **The build.** `ACL_INTEGRATION_ICEBERG=1` loads `avro` (duckdb-avro 4176191, `third_party/avro-c`, duckdb's patches)
  and `iceberg` (duckdb-iceberg f979b5b) and links both into the test build. Iceberg reads its manifests through avro.
  Their dependencies come through the merged vcpkg manifest: aws-sdk-cpp, roaring, jansson, curl. A separate opt-in,
  like mssql's: the plain integration build stays lean. CI's integration job builds it, and vcpkg's binary cache keeps
  aws-sdk-cpp after the first build.
- **The environment.** `docker/docker-compose.yml` gains the REST catalog duckdb-iceberg's own CI runs at the pin
  (`apache/iceberg-rest-fixture:1.10.1`) and its S3 store (`seaweedfs`, a `warehouse` bucket made by `aws-cli`).
  `make docker-up-iceberg` starts them, and the Makefile passes `ACL_ICEBERG_ENDPOINT`, `ACL_ICEBERG_S3_ENDPOINT`,
  `ACL_ICEBERG_S3_KEY` and `ACL_ICEBERG_S3_SECRET` to the scenarios. The fixture keeps its catalog in memory: the
  scenario writes its own table, in two snapshots.
- **Nothing in acl changes for Iceberg.** An attached Iceberg catalog is a physical catalog like any other:
  - `CREATE VIRTUAL TABLE` / `SCHEMA` over it;
  - the rewriter's forms;
  - spec 167's VERSIONS: the AT the grant allows is put on the base table, and a pinned one is evaluated where written.

  A snapshot id is the catalog's choice, so a pinned grant is written with it by the function form
  (`acl_grant_object(…, versions)`), as any client would read the id first.
- **The functions.** `iceberg_scan`, `iceberg_snapshots`, `iceberg_metadata` and the rest are in no category by
  default: a principal is refused them, as spec 072 refuses any function nobody categorized. An operator who wants a
  role to read snapshots grants the function by name.

## Enforcement & security

- A principal reads an Iceberg table only through a virtual object. The physical name is refused like any physical
  catalog's (`no access to object`).
- A scan function that names a path or a table directly (`iceberg_scan('s3://…')`) is refused unless granted.
- The S3 credential is the node's secret. Under a principal, reads go through the node's secrets on the door's
  connection, as spec 207 describes for any source.

## Testing

`test/sql/integration/acl_iceberg.test`, run when the build carries iceberg and the catalog is up. CI requires it to
run (`assert_ran`'s forbidden skips name `ACL_ICEBERG_ENDPOINT`). It covers:

- a role reads the current snapshot;
- a row filter and a column list over it;
- a schema alias;
- VERSIONS:
  - unstated (CURRENT) refuses an AT;
  - ANY lets `AT (TIMESTAMP => …)` through;
  - a grant pinned to the first snapshot reads that snapshot without an AT, and refuses another;
- the physical table, `iceberg_snapshots` and `iceberg_scan` are refused to a principal;
- `information_schema.columns` lists what the role reads.

## Alternatives considered

- **Polaris** (hugr-lab/examples' Iceberg catalog). It needs a bootstrap of principals and a catalog, and OAuth.
  duckdb-iceberg's own CI uses the REST fixture, which is what its pin is proven against. The load test (hugr-platform
  spec 020) uses Polaris, the examples' catalog, on the platform.
- **Linking iceberg into acl's artifact**: no. A node installs it from a repository like the other scanners. The test
  build links it only so the scenarios run.

## Follow-ups

- hugr-node: `iceberg` and `avro` among the extensions a release builds and a repository publishes, from these blocks.
