# SQL Server clients (TDS)

A node can answer SQL Server's protocol with T-SQL, so a linked server, ODBC, JDBC, SqlClient or `sqlcmd` reads it as a
SQL Server. The policy is the same as at every door: a client sees its catalogs, rows and masks, and nothing else.

:::note License
The T-SQL dialect and this door are duckdb-tsql's, under the Business Source License 1.1. The door is free for your own
internal use; in a product or a service that you offer commercially it needs a commercial license. The rest of
duckdb-acl is MIT. See `NOTICE`.
:::

## Opening the door

```sql
SELECT acl_tds_serve('tds://0.0.0.0:1433', '/etc/acl/tds.crt', '/etc/acl/tds.key');
SELECT acl_tds_stop('tds://0.0.0.0:1433');
```

The certificate and the key are paths of PEM files, and every connection is encrypted. As at every door the node needs a
policy source, and `acl_allow_anonymous_admin` has to be off.

A renewed certificate is taken from the same files without a restart, as at the other doors (see
[Serving](../serving.md#the-flight-sql-door), `acl_door_certificate_refresh`): new connections get it, open ones go on. An
operator without files opens the door with a secret instead, and the door takes the pair again when the secret is
replaced:

```sql
CREATE SECRET door (TYPE tsql_certificate, CERT '-----BEGIN CERTIFICATE-----...', KEY '-----BEGIN PRIVATE KEY-----...');
CALL tsql_serve('tds://0.0.0.0:1433', secret := 'door');
```

Such a door looks at its secret every `tsql_certificate_refresh` seconds (60).

T-SQL is translated to functions of the category `tsql`, which a new policy catalog grants to every role. A catalog
that was made before has no such category, and its clients are refused at functions named `tsql_...`: make the category
with `acl_create_function_category`, fill it with the names of `schema/function_categories/tsql.txt` and grant it to
the role `''` (see [Functions](../functions.md)).

A door reads these settings when it starts (`SET GLOBAL` before `acl_tds_serve`):

| Setting | Default | Meaning |
| --- | --- | --- |
| `tsql_max_logins` | `100` | connections that may be before their sign-in at once; the next ones wait. One that has sent nothing gives its place to a new one |
| `tsql_max_logins_per_address` | `0` | the same for one address; `0` is no limit. Set it where clients come to the door directly: behind a front, a NAT or a linked server many of them share one address |
| `tsql_login_grace` | `2` | seconds after which a client that began to sign in and keeps the door waiting gives its place to a new one, when all places are taken; `0` is never |
| `tsql_max_token_waits` | `0` | clients that may fetch a token at once, after the door told them where; `0` is half of `tsql_max_connections`. When all are taken, the address that has the most gives one up to an address that has fewer |

## Signing in

- **A login and a password** are those of a [native user](../authentication.md). A password is never passed on to an
  identity provider.
- **An access token** (`SQL_COPT_SS_ACCESS_TOKEN`, `accessToken`, `AccessToken`) of any issuer of the policy, issued
  for an audience of the policy. A token for Azure SQL is refused unless a client of the policy names its audience, which
  only [a managed identity](#entra-id) needs.

`Database` names a catalog the principal holds; without one it is the main catalog. A schema is the one you write:
objects without a schema of their own are in `main`, and `dbo` is there only if the catalog has a schema of that name.

### Entra ID

A linked server of SQL Server 2025 signs in through Entra as an application or as the managed identity of its machine. The
two bring different tokens, and the policy has a client for each.

**An application** asks the door where to get its token: the one client of the policy with `FLOWS (tds)` answers. The
application's registration has the URI `api://<app id>`, `requestedAccessTokenVersion` 2 and an app role, which the caller
is assigned:

```sql
ACL ADMIN CREATE ISSUER entra URL 'https://login.microsoftonline.com/<tenant>/v2.0';
ACL ADMIN CREATE CLIENT sqlserver ISSUER entra AUDIENCES ('<app id>') ROLES FROM ('roles')
    CLIENT ID '<app id>' FLOWS (tds);
ACL ADMIN MAP CLAIM '<app role>' FROM CLIENT sqlserver TO ROLE reader;
```

In SQL Server the mapping holds the application's id and secret:

```sql
EXEC sp_addlinkedserver @server = 'acl', @srvproduct = '', @provider = 'MSOLEDBSQL', @datasrc = 'node.example,1433',
    @provstr = 'Authentication=ActiveDirectoryServicePrincipal;Encrypt=Mandatory;User ID=<client id>';
EXEC sp_droplinkedsrvlogin 'acl', NULL;
EXEC sp_addlinkedsrvlogin 'acl', 'false', '<login of SQL Server>', '<client id>', '<secret>';
```

**A managed identity**: SQL Server asks the door nothing and brings a token for Azure SQL, from the older issuer of Entra
and without the application's roles. The client names that audience and the identity, and gives the role itself:

```sql
ACL ADMIN CREATE ISSUER entra_v1 URL 'https://sts.windows.net/<tenant>/';
ACL ADMIN CREATE CLIENT vm ISSUER entra_v1 AUDIENCES ('https://database.windows.net/')
    AZP ('<client id of the identity>') ROLES CONSTANT ('reader');
```

```sql
EXEC sp_addlinkedserver @server = 'acl', @srvproduct = '', @provider = 'MSOLEDBSQL', @datasrc = 'node.example,1433',
    @provstr = 'Authentication=ActiveDirectoryMSI;Encrypt=Mandatory';
EXEC sp_addlinkedsrvlogin 'acl', 'false', NULL, NULL, NULL;
```

On an Azure machine Entra has to be enabled for SQL Server first (`az sql vm enable-azure-ad-auth`, for which the identity
holds the role Directory Readers in Entra); the service is restarted after it. Without it SQL Server answers with error 37563.

- **Always with `AZP`.** Everybody in the tenant who may use Azure SQL can get a token for this audience; without `AZP`
  each of them would be `reader`.
- The token is not the node's own: a database of Azure SQL where this identity has rights would accept it too. Give the
  identity none there.
- The mapping above has no login of SQL Server: everybody who may use the linked server comes as the identity.

In both cases SQL Server has to trust the door's certificate, the role holds the door (`ACL ADMIN ALTER ROLE reader SET
DOORS (tds)`), and `EXEC (...) AT` needs `rpc out`, as below.

## A linked server

```sql
EXEC sp_addlinkedserver @server = 'acl', @srvproduct = '', @provider = 'MSOLEDBSQL', @datasrc = 'node.example,1433',
    @provstr = 'Encrypt=yes;User ID=none';
EXEC sp_addlinkedsrvlogin 'acl', 'false', NULL, 'reports', '<password>';
EXEC sp_serveroption 'acl', 'rpc out', 'true';
EXEC sp_serveroption 'acl', 'remote proc transaction promotion', 'false';

SELECT * FROM acl.sales.main.orders WHERE id > 100;
SELECT * FROM OPENQUERY(acl, 'SELECT region, sum(amount) AS amount FROM orders GROUP BY region');
EXEC ('INSERT INTO orders (id, tenant) VALUES (?, ?)', 7, 'acme') AT acl;
```

A write goes by `EXEC (...) AT`: `INSERT INTO acl.sales.main.orders` opens a server cursor, which the door does not
have.

`INSERT INTO #t EXEC (...) AT acl` needs `remote proc transaction promotion` off: the door takes no part in a distributed
transaction. So a `ROLLBACK` in SQL Server does not take back what the node has written.

The node knows the login of the linked server, not the person who is signed in to SQL Server: with one login for all, as
above, everybody who may use the linked server has the rights of `reports`. Where they are to differ, map each login of
SQL Server to a user of its own, and leave no mapping for the rest:

```sql
EXEC sp_droplinkedsrvlogin 'acl', NULL;
EXEC sp_addlinkedsrvlogin 'acl', 'false', 'CORP\anna', 'anna', '<password>';
EXEC sp_addlinkedsrvlogin 'acl', 'false', 'nightly_job', 'reports', '<password>';
```

`User ID=none` in `@provstr` is no user of the node: without a `User ID` there SQL Server refuses a mapped login that is no
administrator of it (7416, `no login-mapping exists`). The login and the password of the mapping are the ones sent.

### Several statements, all or none

A transaction ends with its call, so a job that has to do two things sends them in one text that begins with `ATOMIC`:

```sql
EXEC ('ATOMIC DELETE FROM sales.totals WHERE day = ?;
       INSERT INTO sales.totals SELECT day, sum(amount) FROM sales.orders WHERE day = ? GROUP BY day', @day, @day) AT acl;
```

- The policy is asked about every statement before the first one runs. If one is refused, none runs; if one fails, what the
  others did is rolled back.
- It takes `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `MERGE` and options as `SET NOCOUNT ON`, at most 1000 statements. `USE`,
  `CREATE`, `DROP` and management statements go alone.
- `ATOMIC QUACK ...` is the same with DuckDB's SQL.
- DuckDB writes to one attached database in a transaction: a text that writes to two fails, and writes to neither.
- A client reads the answers to the end: the error of a later statement comes after the answer of an earlier one.

### Joining on text

Text comes as UTF-8 and compares byte by byte, `A` is not `a`. Its collation is `Latin1_General_100_BIN2_UTF8`, and SQL
Server does not compare it with a column of another one: name the collation at your own column.

```sql
SELECT r.name, s.amount FROM dbo.regions r
JOIN acl.sales.main.sales s ON r.region COLLATE Latin1_General_100_BIN2_UTF8 = s.region;
```

SQL Server sends the whole text to the node when all of its tables are there. In a `UNION ALL` of a column and a text of
your own write the text as `N'...'`: without the `N`, SQL Server 2022 may show letters that are not Latin as `???`.

### A job whose data are in SQL Server

A node that has this SQL Server attached can read from it and write to it by itself. The job sends the statement, and the
rows do not pass through the linked server:

```sql
EXEC ('INSERT INTO sales.totals SELECT region, sum(amount) FROM erp.orders GROUP BY region') AT acl;
```

The node reads with a connection of its own. If the job has changed `erp.orders` in a transaction that is still open, the
node waits for the job and the job for the node, until `mssql_query_timeout` ends the statement with an error. Commit
before the call. In a database with `READ_COMMITTED_SNAPSHOT` on the node does not wait and reads the rows as they were.

## Who may use it

A role has to name this door, or the node make it a default one: `ALTER ROLE reports SET DOORS (flight, tds)`, or
`SET GLOBAL acl_default_doors = 'flight,tds'` ([Who may use a door](../serving.md#who-may-use-a-door)). Otherwise the
sign-in fails.

## When a sign-in is refused

| Error | Meaning |
| --- | --- |
| 18456 | the login or the password is wrong, the token is not accepted, or no role of the user may use this door; the reason is in the audit |
| 50100, then 18456 | the login is right, and the user belongs to the resource groups that the text names, which this node does not serve |
| 40501, state 2 | the node, or the user's resource group on it, is at its `max_sessions` |
| 40501, state 1 | not now: the node is draining, checks too many passwords, or cannot read its policy |

Clients do not sign in again by themselves after these: `sqlcmd`, go-mssqldb, FreeTDS and a linked server do not.

## What to know

- One statement a text. Only options may stand before it: `SET NOCOUNT ON; SELECT ...`. More of them take
  [`ATOMIC`](#several-statements-all-or-none).
- `#t` needs the capability `temp` on the main catalog's grant.
- A text that begins with `QUACK` is DuckDB's SQL instead of T-SQL, under the same policy.
- A statement waits for memory in the same line as those of the other doors
  ([Serving](../serving.md)). A client that takes nothing of its answer for `acl_flight_stream_idle` seconds is
  disconnected when another statement needs the memory.
  Microsoft's ODBC driver may then end with the rows it had and no error, as it does when it loses a real SQL Server: a
  client that pauses inside a long answer should compare the number of rows.
- With MARS one session has several connections of DuckDB; inside a transaction they are one. A statement beside another
  does not wait for memory; when the node has no room, one of a session runs anyway and a further one answers 40501.
