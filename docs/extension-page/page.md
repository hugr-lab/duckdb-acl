---
description: Role and token scoped access control for DuckDB: row filters, column masks and virtual objects.
license: MIT and BUSL-1.1
note: acl is MIT. The T-SQL dialect and TDS server built into it are BUSL-1.1.
---

## One DuckDB, many people, and each sees only their part

DuckDB itself has no users and no permissions. acl adds them: people work with tables that you publish for their role,
and every statement is rewritten before it runs, so it reaches only the rows and columns they may see.

### Say what a role may see

```sql
ACL ADMIN CREATE VIRTUAL TABLE shop.orders
  AS warehouse.main.orders;
ACL ADMIN CREATE ROLE analyst
  CLAIMS (tenant = 'acme');
ACL ADMIN GRANT CATALOG shop
  TO ROLE analyst MAIN;
ACL ADMIN GRANT TABLE shop.orders TO ROLE analyst
  WITH (select)
  RLS (tenant = acl_claim('tenant'))
  MASK (email AS '***');
```

### Query as that role

```sql
ACL ROLE "analyst"
  SELECT id, email, amount FROM orders;
-- only the rows of acme, and every email is ***

ACL ROLE "analyst"
  SELECT * FROM warehouse.main.orders;
-- refused: the real table is not visible
```

## What you get

- **Rows and columns by role.** Row filters, masks and hidden columns, for reads and for writes.
- **Your company login.** Tokens of your OpenID Connect provider are checked by acl, and roles come from their
  claims.
- **Clients connect directly.** Through Arrow Flight SQL, for example DBeaver and Python. Another DuckDB can
  connect too, once you open the quack door.
- **Functions are controlled too.** Reading files, environment variables and settings needs a grant of its own, and
  people cannot change the server's settings.

## Set it up

### 1. A place for the rules

```sql
ATTACH 'policy.duckdb' AS store;
SELECT acl_use_db('store', 'acl', true);
ATTACH 'warehouse.duckdb' AS warehouse;

-- only while you write the first rules
SET GLOBAL acl_allow_anonymous_admin = true;
ACL ADMIN CREATE VIRTUAL CATALOG shop;
-- ... your tables, roles and grants ...
SET GLOBAL acl_allow_anonymous_admin = false;
```

### 2. Let people in

```sql
-- before the last line on the left
ACL ADMIN CREATE ISSUER
  'https://login.example.com/realm'
  AUDIENCES ('duckdb') ROLE CLAIM 'roles';

-- after it: Arrow Flight SQL, with TLS
SELECT acl_flight_serve(
  'grpc+tls://0.0.0.0:31337',
  'cert.pem', 'key.pem');
```

---

All steps are in [Getting started](https://hugr-lab.github.io/duckdb-acl/getting-started).

## Good to know

- There is no release yet: what you install is the latest build of `main`, and it may change.
- The rules hold for those who connect through acl or through a gateway of yours that puts `ACL` in front of
  each statement. The gateway must check who the user is, and must not pass on a prefix the user wrote. Who can open DuckDB
  itself is not limited by them.
- To send its audit to your monitoring, add [acl_otel](https://hugr-lab.com/extensions/acl_otel/).
