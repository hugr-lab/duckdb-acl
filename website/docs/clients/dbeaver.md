# DBeaver

Three ways to connect, the first one recommended: the **Hugr Platform for DBeaver** plugin, the JDBC driver on its
own, or the stock Arrow Flight SQL driver.

## The Hugr Platform for DBeaver plugin

A DBeaver plugin from [hugr-lab/acl-clients](https://github.com/hugr-lab/acl-clients): a connection type of its own
with the driver inside - nothing to download or configure. It works with a Hugr Platform node and with a standalone
duckdb-acl node alike.

**Install**, once:

1. **Help → Install New Software…** → **Work with:** `https://hugr-lab.github.io/acl-clients/dbeaver/` → select
   **Hugr Platform for DBeaver** → Next, accept the license (MIT).
2. DBeaver asks whether to trust the PGP key the plugin is signed with. Its fingerprint is
   `AE3D 7257 F4FA 2848 A5EF  A042 56AC 9F6F 979E 19EC` (hugr-lab releases - the key the driver on Maven Central is
   signed with too). Trust it and restart DBeaver.

DBeaver finds the plugin's updates at the same address (**Help → Check for Updates**). It needs DBeaver CE 26.2 or
later; a DBeaver installed in a write-protected folder cannot install plugins.

**Without the update site** (a machine with no internet access, a proxy that blocks github.io, or a release
candidate, which is published only as a zip):

1. Download `acl-dbeaver-<version>.zip` and `acl-dbeaver-<version>.zip.sha256` from the
   [acl-clients releases](https://github.com/hugr-lab/acl-clients/releases), and check the zip:
   `shasum -a 256 -c acl-dbeaver-<version>.zip.sha256` (Linux: `sha256sum -c`).
2. **Help → Install New Software…** → **Add…** → **Archive…** → the zip → **Add**. Select **Hugr Platform for
   DBeaver** and go on as above: the license, the PGP key, the restart.

A plugin installed from a zip is updated the same way, from the next release's zip: **Check for Updates** looks only
at the archive it came from.

**Connect**: **New Database Connection → Hugr Platform**, the host and port of the node's Flight SQL door (the
template's 32010 is the platform's front; a standalone node's port is its operator's choice).

- **Sign-in**: leave user and password empty and Connect opens the identity provider's own page in the browser
  (authorization code with PKCE); nothing is stored by DBeaver. Fill them in for the door's password sign-in. A device
  code and a token work too (the driver properties `flow`, `token`).
- **TLS**: a door whose certificate the machine does not trust needs its CA in the system trust store, or named by the
  driver property `tlsRootCerts`. **Trust the node's certificate without checking it** (Main page, TLS) is for a
  self-signed development node only.

**What you get**:

- The node's tree as the signed-in principal sees it: catalogs, schemas nested by their path, tables with their
  columns, declared keys and references, views, table functions and scalars - with the objects' comments.
- For an administrator, an **Access control** folder beside the catalogs, each part shown only when the node says it
  works for you ([`platform.console_info()`](../platform-catalog.md#the-functions)): roles with their grants and the effective rights
  they give, virtual catalogs with their objects and the check (each finding with its repair), sources and who reads
  them, issuers, clients and role mappings, function categories, resource groups, and - for the node's operators - its
  sessions, load and doors and the cluster profile.
- **Editing the policy** with DBeaver's own actions (**Create New …**, the object's editor, **Delete**): **Save**
  shows the management statements first - exactly what runs - and writes only what you changed. A grant's row filter
  and columns (visible, masked, hidden) are tabs of its editor; **Check with the node** asks what the write would say
  and writes nothing.
- **Access control ▸** on a connection: a **management console** (every statement is management), a **native console**
  (plain SQL outside the virtual catalog, the passthrough scope only - a [native connection](../serving.md#overview)), and
  **View as role…** - the catalog as that role sees it, metadata only ([view-as](../management-sql.md#viewing-the-catalog-as-a-role)).

The plugin's README in acl-clients lists everything it shows and edits.

## The JDBC driver on its own

The same driver without the plugin, from Maven Central: `io.github.hugr-lab:acl-jdbc`, the self-contained jar
`acl-jdbc-<version>-all.jar`. It signs the user in, then connects through Arrow's Flight SQL driver; it asks the door
which issuer and client to use, so a connection needs only host and port. Sign-ins: the **browser** (authorization
code with PKCE, redirected back to `127.0.0.1`), a **device code**, **user and password** (the IdP's password grant), a
**token** as given. Tokens are kept between connections and refreshed silently.

Driver setup, once:

1. **Database → Driver Manager → New**: class `io.github.hugrlab.acl.jdbc.AclDriver`, URL template
   `jdbc:acl://{host}:{port}`, library `acl-jdbc-<version>-all.jar`.
2. Add `--add-opens=java.base/java.nio=ALL-UNNAMED` below `-vmargs` in `dbeaver.ini`, for Arrow's memory layer.

The client the door advertises (a client with `CLIENT ID` and `FLOWS (authcode, device)`) must be a public client at
the IdP that allows PKCE with a `http://127.0.0.1/*` redirect, and the device grant if device codes are wanted.

Driver properties worth knowing (the [driver's README](https://github.com/hugr-lab/acl-clients/tree/main/jdbc) has
them all):

| Property | What it does |
| --- | --- |
| `flow` | `auto` (default), `authcode`, `device`, `password`, `token` |
| `acl.mode` | `data` (default): statements as written, the principal's virtual catalog. `native`: a native connection - the node's physical catalog as it is, for the passthrough scope alone (the node refuses the connect to anyone else). `manage`: every statement is management |
| `acl.viewAs` | an administrator's connection as a role sees the catalog: metadata only, the `policy` bundle's |
| `catalog`, `schema` | where the connection starts (`USE`) |
| `tlsRootCerts` | a PEM file with the CA that signed the door's certificate |
| `disableCertificateVerification` | development only |

## The stock Arrow driver

**Database → Driver Manager → New**: class `org.apache.arrow.driver.jdbc.ArrowFlightJdbcDriver`, Maven artifact
`org.apache.arrow:flight-sql-jdbc-driver:<current>`. URL: `jdbc:arrow-flight-sql://<host>:<port>/?useEncryption=true`.
Add `&disableCertificateVerification=true` only against a self-signed development door.

- **Username / Password**: DBeaver's own fields. The door runs the IdP's password grant as a client with
  `FLOWS (password)` and hands the token back to the driver. This needs a TLS door, and the IdP must allow the grant.
- **A token**: driver property `token` = `<access token>`, with Username/Password left empty. It must be replaced when
  it expires.

## Either way

What you see is the policy:

- only the virtual catalog in the tree (the physical one only on a native connection);
- hidden columns absent from the column list, masked ones masked;
- your row slice;
- refusals in plain sentences.

Transactions work with auto-commit off. `EXPLAIN` needs the `explain` capability.
