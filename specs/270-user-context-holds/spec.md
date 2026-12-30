# Spec 270: what a call in the user's context holds to

- **Status**: implemented
- **Date**: 2026-12-30
- **Builds on**: 082 (secrets), 207 (calls in the user's context), 212 (what a call carries), 223 (act as), 228 (files asked of the server), 269 (one principal's share)

## Problem

Spec 207 states what a call in the user's context reads and with whose credentials. Some of it was checked on the call's
first argument or at one moment only. Each rule belongs where the thing it is about happens: where a file is opened,
where a result is taken, where a connection is made.

## Design

**AS USER opens remote files only.** Once a function granted `AS USER` is admitted on a call's connection - a routed call
or an administrator's `acl_user_call` text - that connection's file system refuses every path of the node: open, glob,
listing, existence, whatever named it (an argument, a list, a remote table's metadata). DuckDB's extension directory is
the one exception: a function's extension is loaded through the same file system. The rewriter sets it on the binding
(`AclBinding::remote_files_only`) while it decides the text, before anything is bound. The cost: such a call reads no view
over a local file; join it outside the call. A reader granted the ordinary way reads as before.

The first argument is still judged before the call: a reader with file access of its own does not pass that file system. Text,
an ENUM, lists and a file struct (`filename` in any case, as DuckDB reads it) are judged; another type that could be a path
is refused.

**A file's own metadata.** `validate_external_file_cache` is taken off at the open too, beside `file_size`, `etag` and
`last_modified`; the refusal of such a struct compares field names as DuckDB does.

**The result has the types it was planned with.** A call is bound twice, at the plan and at the execution. A column whose
type differs is refused (`what the call reads changed its columns' types … run it again`), never converted: once per
stream for the table form, per answer for the scalar form.

**The calls open at once.** `acl_max_user_calls` (GLOBAL, 256, `0` = unlimited) bounds them per node; the last quarter
goes to principals who hold less than a quarter (269's `PastOwnShare`). A call past it is refused at once: waiting could
be for a call of the same statement.

**The node's fallback credentials.** They are held off as settings, which exist once their extension is loaded. httpfs and
azure are loaded, where the node has them, before the node's first call (looked for once). A path whose extension arrives only with
the open is refused with "run it again".

**A column's definition.** A virtual scalar whose template calls in the user's context is refused in a DEFAULT, a generated
column and a CHECK, as a function granted `AS USER` is.

**A user context script** stops at the first statement after its session ended.

**Act as.** A user's token without a subject is refused: a record is found again by its user.

**A principal's CREATE SECRET** takes no `PROVIDER credential_chain`, named or a type's default: the chain is resolved on
the node, so what it finds is the node's. There is no capability for it; an administrator writes such a secret natively.

## Enforcement & security

Every rule refuses; none falls back to the node's rights. The checks run per open file, per stream and per call - nothing
per row.

## Testing

`test_acl_user_call.cpp`: each way to name a local file, read under a plain grant and refused under `AS USER`; a result
whose type changed after the plan, both forms; the registry's bound and share, a statement with two calls; a node's first
call before httpfs is loaded; a script whose session ended. `acl_user_context_grants.test` (column definitions),
`acl_secrets.test` (the provider), e2e `flight/run.sh` (a token without a subject).

## Alternatives considered

- **Refusing local paths by argument only**: a path has more ways into a reader than one.
- **Converting a changed result**: the plan was made for the old types, and a lossy cast would be silent.
- **Waiting for a free call**: a statement can wait for itself.
- **A capability for credential_chain**: on a node it can mean nothing but the node's credentials.
