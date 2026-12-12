# Spec 211: a refusal by the policy store says its class

- **Status**: implemented
- **Date**: 2026-12-12
- **Author**: the owner's decision (2026-12-11), Claude

## Summary

When the policy store fails while a principal's statement is decided - its PostgreSQL out of connections, the store
detached - the principal is told `acl: the policy store failed (<class>) - the statement is refused`. The store's own
words stay the operator's: the audit's reason carries them, and the anonymous operator still reads them.

## Problem

Every failure of the store's backend was thrown as `acl catalog: query failed: <the backend's error>` and reached the
principal as it was. hugr-platform's load test (spec 020) ran the catalog's PostgreSQL out of connections, and its
clients read `Unable to connect to Postgres … connection to server at "pg.db.svc" (10.107.216.143), port 5432 failed:
FATAL: remaining connection slots are reserved …`: the store's host and address. Detaching the store under a live node
showed more: the database's name, acl's schema and tables, and the SQL acl sent, with the principal's role in it (`LINE
1: SELECT "vcat", "caps" FROM "store"."acl"."role_catalogs" WHERE "role" IN ('r')`). Spec 155 rewrites duckdb's own
errors of a principal's statement, but none of its rules covered acl's own store text. Spec 177 tells a principal only
the class of a lazy source's failure; the store's failures did not get the same treatment.

## Design

- **The throw carries the class.** Each throw of a backend failure in `CatalogBackend` (a read, a snapshot or write
  transaction, a write, the version bump, a commit) goes through `StoreFailed(what, error)`. Its text stays `acl
  catalog: <what><the backend's error>` for the operator. The inner error's class (`IO`, `Catalog`, …) goes into the
  exception's extra info, under `POLICY_STORE_CLASS`.
- **One text for a principal.** `PolicyStoreRefusal(ErrorData)` answers `acl: the policy store failed (<class>) - the
  statement is refused` for any error whose text begins `acl catalog:` - the store's every throw, including the ones
  that carry no backend text. If an intermediate rethrow lost the extra info, it answers the same text without the
  class. For any other error it answers `""`.
- **Where it applies.**
  - At the override's catch sites, the bound connection's statement, the prefixed statement and the quack drain
    (`ThrowPrincipalStoreRefusal`). It runs after `StatementAudit::Denied` has recorded the store's text as the audit
    event's reason. It does not apply to the anonymous operator (`ACL ADMIN` with no principal, `proto.detail ==
    "anonymous"`).
  - In `ScrubPrincipalError` (spec 155), for an error at bind or execution of a principal's statement: a listing's
    table function, a read of the store after the decision. It applies first, before spec 155's other rules, in text or
    JSON form.

## Enforcement & security

- What a principal learns is that the store failed, and the class of the failure. It learns none of the store's
  database name, schema, tables or query text, and nothing of a backend's host, address or reply.
- The decision is unchanged: the statement is refused exactly as before (fail closed). Only the text is different.
- The operator loses nothing. The audit event's reason (≤ 512 bytes, spec 069) carries the text, and so does the
  anonymous operator's own error.

## Testing

`test/sql/acl_policy_store_refusal.test` detaches the store under a live node:

- a principal's listing, and a read of an object not resolved before, get exactly `acl: the policy store failed
  (Catalog) - the statement is refused`;
- with `errors_as_json`, the error's `exception_message` is that text;
- the audit's reason of the denied statement carries the store's text, `acl catalog: query failed: Catalog Error: …
  store.acl.…`;
- the anonymous operator's `ACL ADMIN CREATE ROLE` still reads `acl catalog: … store …`.

Without the fix, the principal's error was the store's text, including its tables and the SQL acl sent.

## Alternatives considered

- **A fixed text at the throw.** This would lose the store's words for the audit and for the operator's own
  statements.
- **A scanner of the backend's message, extracting its class from the text.** The class is known where the error is
  caught (`ErrorData::Type()`), so acl carries it rather than reading it back out of a sentence.
