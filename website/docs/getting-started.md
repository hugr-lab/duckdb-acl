# Getting started

This page takes a fresh DuckDB from nothing to a principal reading a row-filtered table, first
through a trusted gateway's prefix and then through a door a real client connects to. Each step links
to the page that covers it in full.

## 1. Install and load

The extension is built for DuckDB **v2.0.1**. community-extensions signs and serves it for Linux
amd64/arm64, macOS arm64 and Windows (MSVC and MinGW):

```sql
INSTALL acl FROM community;
LOAD acl;
```

There is no WebAssembly build: the model needs a boundary the query's author cannot cross (a gateway
or a door), and a browser tab has none. There is no Intel macOS build either; build from source there.

Each [GitHub release](https://github.com/hugr-lab/duckdb-acl/releases) carries the same builds, one
file per platform, with `SHA256SUMS.txt` and a build-provenance attestation per file. These files are
unsigned, so DuckDB loads them only when started with `-unsigned`:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing
gh attestation verify acl.<version>.linux_amd64.duckdb_extension --repo hugr-lab/duckdb-acl
duckdb -unsigned -c "INSTALL '/path/to/acl.<version>.linux_amd64.duckdb_extension'"
duckdb -unsigned          # and then: LOAD acl;
```

Keep the file name starting with `acl.`: DuckDB takes the extension's name from the file name, up to the
first dot. Give the path whole; macOS refuses a relative one.

To build from source instead:

```sh
git clone --recursive https://github.com/hugr-lab/duckdb-acl
cd duckdb-acl
GEN=ninja make            # duckdb + the extension, release build
build/release/duckdb      # a CLI with acl built in
```

`LOAD acl` (implicit in the source-built CLI) puts the extension's grammar (`acl`) on every connection: from then
on every `ACL …` statement is the extension's. It sets nothing of DuckDB's.

## 2. A policy catalog

Policy lives in a schema the extension manages, inside any attached database: a DuckDB file, a
DuckLake, Postgres or SQL Server. See [Policy catalog](policy-catalog.md).

```sql
ATTACH 'policy.duckdb' AS store;
SELECT acl_use_db('store', 'acl', true);       -- create or open the managed schema `acl`

-- the data a principal will see through the ACL
ATTACH 'warehouse.duckdb' AS phys;
CREATE TABLE phys.main.orders(id INT, tenant VARCHAR, amount INT);
INSERT INTO phys.main.orders VALUES (1, 'acme', 100), (2, 'globex', 200);
```

## 3. Write the policy

While there is no administrator yet, the gateway's anonymous form `ACL ADMIN …` writes policy. It
needs a switch that you turn off again before anything serves.

```sql
SET GLOBAL acl_allow_anonymous_admin = true;

ACL ADMIN CREATE VIRTUAL CATALOG c;
ACL ADMIN CREATE VIRTUAL TABLE c.orders AS phys.main.orders;
ACL ADMIN CREATE ROLE analyst CLAIMS (tenant = 'acme');
ACL ADMIN GRANT CATALOG c TO ROLE analyst MAIN;
ACL ADMIN GRANT TABLE c.orders TO ROLE analyst WITH (select)
    RLS (tenant = acl_claim('tenant'));
```

The virtual name `orders` is what a principal writes. The physical `phys.main.orders` is never
visible to them. The RLS predicate is AND-ed into every read, and it also confines writes. See
[Management SQL](management-sql.md) for every statement, and [Concepts](concepts.md) for what they
mean.

## 4. Query as a principal

A trusted gateway puts the principal in front of the statement:

```sql
ACL ROLE "analyst" SELECT id, amount FROM orders;
-- rewritten before bind: ... FROM phys.main.orders WHERE tenant = 'acme'
```

Anything the grant does not cover is refused before it runs. For example, the physical name
`phys.main.orders` is refused, and so is a function outside the role's categories.

## 5. Real tokens

In production the principal comes from a verified OIDC token, not a role name. Register the issuer
once; the node finds its keys by the IdP's OIDC discovery. See [Authentication](authentication.md).

```sql
ACL ADMIN CREATE ISSUER 'https://login.example.com/realm'
    AUDIENCES ('duckdb') ROLE CLAIM 'roles';

ACL TOKEN 'eyJhbGciOi…' SELECT * FROM orders;
```

## 6. Serve clients directly

A client that connects for itself writes no prefix: a **door** turns the client's token into a
session once and binds the client's connection to it, so the client's statements run as written. See
[Serving clients](serving.md).

```sql
SET GLOBAL acl_allow_anonymous_admin = false;   -- a door refuses to open while it is on

-- Arrow Flight SQL: ADBC, JDBC (DBeaver), Fabric notebooks
SELECT acl_flight_serve('grpc+tls://0.0.0.0:31337', 'cert.pem', 'key.pem');

-- quack: another DuckDB attaches this one. A role that names no doors has Flight alone, unless the node says more
SET GLOBAL acl_default_doors = 'flight,quack';
SELECT acl_quack_serve('quack:0.0.0.0:9494', 'a-server-token', 'cert.pem', 'key.pem');
```

Then connect a client: [DuckDB + quack](clients/quack.md), [DBeaver](clients/dbeaver.md),
[ADBC](clients/adbc.md), or [Microsoft Fabric](clients/powerbi-fabric.md).

## Next

- [Security model](security.md): what is enforced, and the risks the design accepts.
- [Observability](observability.md): the audit, metrics and execution profiles. The
  [acl-otel](https://hugr-lab.github.io/acl-otel/) extension exports them over OpenTelemetry.
- [Deployment](deployment.md): TLS, proxies, and the shape of a fleet.
