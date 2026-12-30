# Security policy

## Reporting a vulnerability

duckdb-acl is access control, so a way past it is a vulnerability. Please report it privately:
**[report a vulnerability](https://github.com/hugr-lab/duckdb-acl/security/advisories/new)** (the repository's
Security tab, "Report a vulnerability"). Only you and the maintainers see the report.

Do not open a public issue or pull request with the details, and do not publish them before a fix is out.

A useful report says:

- the version or commit of duckdb-acl, the DuckDB version and the platform;
- the policy (roles, grants, row filters, masks) and the statement, as small as you can make them;
- what the principal could read, write or run, and what the policy should have allowed.

Leave out real tokens, passwords and data. For findings of a scanner or an AI review, please check that each one
happens on a running node, or say that it is not checked.

We confirm the finding on the current `main`, fix it with a regression test, and publish an advisory with the release
that holds the fix. We name you in it if you want.

## What counts

- A principal reads, writes or runs something its grants do not allow: rows, columns, objects, functions, metadata.
- A door (Flight SQL, quack, TDS) accepts a client it should refuse, or mixes up two sessions.
- A secret, a token or a claim's value appears in an error, a log or an audit event.
- A client stops the node or breaks its memory safety.

What the extension does not protect against is written down in the [security model](website/docs/security.md): a
statement with no `ACL` prefix on a connection nobody bound is the operator's own, so only a gateway or a door may
connect to DuckDB, and section 6 lists the accepted risks. If you are not sure on which side a finding falls, report
it privately.

A vulnerability in DuckDB itself or in another extension goes to that project. If it opens a way past duckdb-acl, tell us
too.

## Supported versions

Fixes go to `main` and to the latest release. Older releases get no fixes: please update. Until the first release,
`main` is the only supported version.
