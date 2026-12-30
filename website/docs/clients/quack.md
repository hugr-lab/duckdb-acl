# duckdb + quack

A duckdb process is the client; the attached catalog is the principal's virtual world.

```sql
LOAD httpfs; LOAD quack;
ATTACH 'quack:<host>:<port>' AS remote (TYPE quack, TOKEN '<access token>');
SELECT count(*) FROM remote.main.orders;               -- your slice
INSERT INTO remote.main.orders SELECT * FROM payload;  -- bulk SEND_DATA drain, enforced row by row
```

- A drain is a bulk load: it needs the explicit `ingest` capability on the target beside `insert` (spec 173).
- Instead of an inline TOKEN, a secret works today: `CREATE SECRET s (TYPE quack, TOKEN '...',
  SCOPE 'quack:<host>:<port>')` and ATTACH without TOKEN.
- Bulk staging is a granted schema (spec 056): `CREATE TABLE remote.stage.load(...)`, drain into it,
  promote with ordinary SQL, `DROP` it. A bulk insert into a predicate-confined table needs a list of
  named columns - the grant's `COLUMNS (a, b, …)` or the object's own list (spec 171) - since the drain is
  positional on the wire.
- The client's own `CREATE TEMP TABLE` is local to the client and never reaches the server.

## Three ways to send a statement

The same query reaches the node in one of three ways, and they differ in the transaction it runs in:

| How | Where it runs | Transaction on the node |
| --- | --- | --- |
| `SELECT … FROM remote.main.orders` | on the node when every table of the query is the attached catalog's, else the client reads the tables and joins them | the client sends `BEGIN`, the query, `COMMIT` |
| `CONNECT remote;` … `DISCONNECT;` | on the node, each statement as you wrote it | none added: each statement commits by itself |
| `FROM quack_query_by_name('remote', '<sql>')` | on the node, the text as you wrote it | none added |

```sql
CONNECT remote;
SELECT region, sum(amount) FROM orders JOIN customers USING (customer_id) GROUP BY ALL;
DISCONNECT;
```

The `BEGIN` and the `COMMIT` are two more round trips to the node for each query, so many small queries run faster the
other two ways.

**A batch in a `CONNECT` block is not one transaction.** The client sends its statements one at a time and each commits
by itself. When one fails, what ran before it stays written and the rest of that batch does not run. Write
`BEGIN; … COMMIT;` in the block to make it one transaction.

**A read of an external database** (SQL Server, PostgreSQL) sees the difference:

- In a transaction, the source's connection is held until the `COMMIT` arrives.
- SQL Server: a transaction has one connection to a source. A join or an aggregate that SQL Server can run itself is
  sent there whole and loses nothing. When the node has to join two tables of that source itself (a function SQL Server
  does not have, for example), it first copies what it reads of each to the node (in its buffer pool, spilling to disk)
  instead of streaming it.
- PostgreSQL: a transaction that only reads still scans a large table in parallel. One that has written to the source
  reads it on one thread.

So send a heavy read of SQL Server in a `CONNECT` block or through `quack_query_by_name`, with no `BEGIN` around it.

**Python.** duckdb's Python client gives no Arrow result in a `CONNECT` block (`to_arrow_table()`, `to_arrow_reader()`):
read the rows with `fetchall()` / `fetchmany()`, or use `quack_query_by_name`, whose result comes as Arrow too.

**An error of the client.** With quack for DuckDB 2.0.1, a query over the attached catalog can rarely fail with
`INTERNAL Error: TransactionContext::ActiveTransaction called without active transaction`: the client's heartbeat held
its connection at the moment of the `COMMIT`. The node is not affected, but the client's database is unusable after it:
open a new one, attach again and repeat the read. Check a write before you repeat it. A statement in a `CONNECT` block
or in `quack_query_by_name` has no such `COMMIT`. quack's main branch no longer has the code that fails.

## OIDC without hand-carried tokens

The `oidc` provider runs a real flow at `CREATE SECRET` and stores the minted token where quack
already looks - `ATTACH` then needs no TOKEN at all (spec 061):

```sql
CREATE SECRET kc (TYPE quack, PROVIDER oidc, SCOPE 'quack:<host>:<port>',
                  ISSUER 'https://kc/realms/x', CLIENT_ID 'cli',
                  FLOW 'device');                      -- prints a URL + code, waits for approval
-- FLOW 'password'            + USERNAME/PASSWORD     (where the IdP allows it)
-- FLOW 'client_credentials'  + CLIENT_SECRET         (machine identity)
-- FLOW 'token'               + TOKEN                 (a token you already have)
ATTACH 'quack:<host>:<port>' AS remote (TYPE quack);   -- rides the secret
```

The full form is `CREATE SECRET s (TYPE quack, PROVIDER oidc, SCOPE 'quack:<host>:<port>', ISSUER '...',
CLIENT_ID '...', FLOW 'token' | 'client_credentials' | 'password' | 'device' [, CLIENT_SECRET ...]
[, USERNAME ...] [, PASSWORD ...] [, TOKEN ...] [, OAUTH_SCOPE ...])`.

Every `CREATE` (`OR REPLACE`) mints fresh. Only the device flow keeps its refresh token, keyed by issuer, client and
scope, so `CREATE OR REPLACE SECRET` re-mints it silently, off the cached refresh token, without asking its user
again - in that database instance alone: another instance in the same process runs its own flow (spec 191). A password
or a client secret is written in the statement, so its grant runs every time and the IdP judges it: a replace with a
wrong password is refused. Passwords and client secrets are consumed by the flow and never stored; the secret
carries only the minted token (redacted) and the visible issuer/client/flow. `OAUTH_SCOPE` passes an
OAuth scope through (plain `SCOPE` is the secret's own matching clause).

Refusals are named: a missing FLOW with guidance (*"name a FLOW ('token', 'client_credentials', 'password' or
'device')"*), a flow missing its credential with *"FLOW 'x' needs Y"*, and an IdP refusal verbatim (*"the password
flow was refused: ..."*).

Worth knowing:

- **When the minted token expires**, the door refuses the next connection with its ordinary
  verification error - the fix is `CREATE OR REPLACE SECRET` (the re-mint lever), not a new ATTACH.
- **`CREATE PERSISTENT SECRET` writes the minted token to disk** (duckdb's standard secret storage,
  `redact_keys` governs display only), and after a restart it revives with whatever staleness it
  has while the refresh chain lived only in process memory - prefer the default temporary secret
  and re-mint per session.
- The `CREATE SECRET` statement itself carries the password/client secret as ordinary SQL text -
  run it locally, never through a gateway or shell that logs statements.

## Discovery: ISSUER is optional

A served door advertises the issuers the node trusts on `GET /.well-known/quack-auth` (spec 062), so a secret
whose `SCOPE` names a concrete door needs no IdP configuration at all:

```sql
CREATE SECRET kc (TYPE quack, PROVIDER oidc, SCOPE 'quack:<host>:<port>',
                  CLIENT_ID 'acl-cli', FLOW 'device');   -- ISSUER discovered from the door
```

The secret refuses the omission by count when the door advertises none or several issuers (*"name ISSUER
explicitly"*) - name `ISSUER` then. A flow that sends a password or a client secret (`password`, `client_credentials`,
any with `CLIENT_SECRET`) names its `ISSUER` always: which issuer gets them is not the door's to say. A native user of
the node (spec 192) signs in with `FLOW 'password'` and the door itself as `ISSUER`
([Authentication: native users](../authentication.md#native-users)). The door
itself serves TLS when given a cert/key (`acl_quack_serve(uri, token, cert, key)`); a remote quack
client speaks https by default, a loopback one stays plain.
