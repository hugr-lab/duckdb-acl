---
slug: /
---

# duckdb-acl

Role- and token-scoped access control for DuckDB. A principal - a role a gateway resolved, a verified
OIDC token, or a session a door opened - sees **virtual** catalogs, never the physical databases
behind them. Each statement is rewritten before DuckDB binds it:

- virtual names resolve to physical objects;
- row-level security is applied to reads and writes;
- columns are narrowed and masked;
- every function call is gated;
- the result is ordinary SQL, which DuckDB then plans and runs.

Real clients connect directly through two doors: the built-in **Arrow Flight SQL** server (ADBC,
JDBC/DBeaver, Fabric notebooks) and the embedded **quack** server (another DuckDB).

```sql
INSTALL acl FROM community;   -- DuckDB v2.0.1: Linux, macOS arm64, Windows
LOAD acl;
```

## Where to start

- [Getting started](getting-started.md): from an empty DuckDB to a principal reading a row-filtered
  table, then a client over a door.
- [Concepts](concepts.md): how a statement reaches the rewrite, virtual catalogs, grants and
  capabilities, the function gate, sessions.

## Reference

- Policy:
  - [Management SQL](management-sql.md): every `ACL ADMIN …` statement and its `acl_*` equivalent,
    covering catalogs, tables, views, schemas, functions, references, roles, issuers, grants, function
    categories, resource groups and secrets.
  - [Function reference](functions.md): every `acl_*` administration function in one place.
  - [Platform catalog](platform-catalog.md): the administrator's views and `platform.<op>(…)` functions, and who
    may read and call what.
  - [Policy catalog](policy-catalog.md): where policy lives, the tables, schema versions and
    migrations, staleness, and the function-driver source.
- [Authentication](authentication.md): the prefix forms, issuers and clients, keys by discovery, role mapping, how a token
  is judged, sessions, native users, and how clients get a token.
- Clients:
  - [Serving clients](serving.md): the Flight SQL and quack doors, what each does with its sessions, capacity,
    drain, and troubleshooting.
  - [DBeaver / JDBC](clients/dbeaver.md), [ADBC (Python)](clients/adbc.md), [DuckDB + quack](clients/quack.md),
    [Microsoft Fabric](clients/powerbi-fabric.md).
- Operations:
  - [Deployment](deployment.md): one node, a node from one file, several nodes behind a front, a session that moves.
  - [Observability](observability.md): the audit, the metrics, and the execution profile.
  - [Lineage](lineage.md): lineage for OpenLineage.
- [Security model](security.md): what is enforced and how, accepted risks, the error contract, and the
  hardening checklist.
- [Development](development.md): building, testing, and the specs.

A section marked *planned* names the spec that will deliver it.
