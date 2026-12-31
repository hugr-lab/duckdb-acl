# Spec 279: what a caller nobody knows may keep waiting, and one user's share

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab

## Summary

Follow-up of specs 192, 269 and 273. Reading an issuer's documents has an end for the reader and for those who wait. An
issuer's discovery is read once for all who ask. A native user's session is looked at while its client reads. Failed
sign-ins count an IPv6 host as one, and a user has one TDS statement beyond the node's room.

## Problem

- The HTTP client's timeout ends a transfer that stands still, not one that trickles. The tokens that waited for that
  read waited without an end, each on a place of its door.
- The doors' discovery document reads each issuer by the OIDC core. Callers that came at once each read it.
- A native user's session was compared with the user when a statement began. A long result went on after a new password.
- Failures count by login and address, and an IPv6 host has a whole /64 of addresses.
- One statement beside another may go beyond the node's room (spec 273). It was one of a session, and a user opens many.
- The quack log keeps a hash of a statement, but duckdb's error quotes the statement.

## Design

- `ReadHttpDocument` ends a read after 20 s in all; `CachedDocument` lets a token wait 10 s for another's read, then
  refuses it as a source that does not answer. A copy at hand serves meanwhile, as before.
- `DiscoverEndpointsCached`: one caller reads an issuer, the others wait for it for 10 s and take what it kept.
- `SessionTouch` calls `JudgeNativeSession`: at most each 10 s, by the copy of the user the node keeps for 60 s.
- `SignInLimits::NetworkOf`: an IPv6 address counts by its /64; IPv4, also in IPv6's form, and `::1` as they are.
- `TdsRuns::TakeBeyond` is keyed by the user (`PrincipalIdentity`).
- `AclQuackLogError`: the log's error without the quoted lines; a parser's error says only that it was one.

## Enforcement & security

No right changes. A session whose user is gone ends within the same minute as before, now also while it only reads.

## Testing

- `test_acl_doors_and_sign_in.cpp`: eight callers and one read of a discovery; a session that only reads ends.
- `test_acl_sign_in_limits.cpp`: the forms of an address, and the count by network.
- `test_acl_quack_embed.cpp`: no statement in the log's errors.
- `test/e2e/tds/memory_client.py`: a second session of the user has no statement beyond the room.
- The two time limits of a document's read have no test: it would last as long as they do.

## Alternatives considered

- **Reading the discovery by duckdb's HTTP client**, as the keys are: a door would then need httpfs to answer it.
