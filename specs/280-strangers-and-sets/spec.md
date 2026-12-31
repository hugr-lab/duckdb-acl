# Spec 280: how many unknown clients an address has, and whose a policy set is

- **Status**: implemented
- **Date**: 2026-12-31
- **Author**: hugr-lab

## Summary

An operator can bound how many quack connections and Flight calls of one address may be open before the door knows whose
they are. A policy set is synced by who holds it, not by who administers a catalog.

## Problem

- A door gives a client it does not know ten seconds (spec 269), and has no bound on how many such clients one address
  has at once. The TDS door has one, `tsql_max_logins_per_address`.
- Who administers a catalog could sync a set without a right to it: its own objects became the set's, and the next sync of
  who keeps the set found things to remove that its files never held.

## Design

**`acl_max_unidentified_per_address`** (GLOBAL, BIGINT, 0 = no limit, the default). Each door counts for itself.

- quack: a connection counts from its accept, before the TLS handshake, until its CONNECT was answered or it carried a
  request of a seated connection. Past the number a new one is closed unread.
- Flight: a call counts from its headers until its token was verified, or it ends; a password handshake to its end. Past
  the number a new one answers `UNAVAILABLE`.
- An IPv6 address counts by its /64, as failed sign-ins do (spec 279). The audit hears of a refusal once a second.

**Policy sets**: SYNC needs the policy bundle or `SYNC` on the set, asked before anything is read of the files. PLAN stays
as spec 264 made it: it writes nothing.

**A seat kept**: on a node nearly full, spec 269 refused a quack client that authenticates again on its connection when
its principal held its share. It takes no seat it did not have, so the share is not asked of it.

## Enforcement & security

A refusal ends nothing of a client that is known. With the number reached, a client with a good token of the same address
is refused as well, since the door does not know it yet: that is why it is off by default - behind a front or a NAT every
client has one address.

## Testing

- `test_acl_sign_in_limits.cpp`: the count. `test_acl_quack_embed.cpp`: two of five connections are served, four signed-in
  clients are. `test/e2e/flight/checked.sh`: a third call beside two that say nothing. The TLS listener has no test of its
  own.
- `acl_quack_door.test`: who authenticates again on a full node keeps the seat, a new connection is refused.
- `acl_policy_set_limits.test`: who administers the catalog plans the set, does not sync it, and does with the right.

## Alternatives considered

- **A number by default**: it would refuse clients behind a front.
- **Taking a client's address from a header of the front**: the front does not pass it on yet; anybody can write one.
- **Letting a catalog's administrator sync what is in the set already**: whoever writes a set says what it no longer holds.
