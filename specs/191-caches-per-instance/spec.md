# Spec 191: no cache is the process's

- **Status**: implemented
- **Date**: 2026-12-02
- **Author**: the agent, on the owner's rule (2026-12-02): everything is per duckdb instance - two instances embedded
  in one process are independent in their caches

## Summary

Three caches of acl's lived in the process, not in an instance. Each is now an entry of the instance's
`ObjectCache`, beside spec 189's:

- a stored expression's verdict;
- an issuer's discovery document for the doors;
- the quack provider secret's refresh chain.

Two instances in one process share none of them.

## Problem

A sweep for process-wide state (function-local statics, globals) found three caches:

| cache | where | what crossed instances |
|---|---|---|
| expression verdicts (spec 148) | `StoredExpressionsOk`, a static map of 8,192 | a text's one-expression verdict - pure, but computed and kept for every instance at once |
| the doors' discovery documents (spec 064 / 130) | `acl_door_auth.cpp`, a global map | an issuer's endpoints, read under one instance's trust settings and served to another's door |
| the quack provider secret's refresh chain (spec 061) | the OIDC core's `TokenCache::Instance()`, owner `nullptr` | a refresh token minted by one instance's `CREATE SECRET` |

The third is a credential crossing instances. A second instance's `CREATE SECRET … FLOW 'password'` with the same
issuer, client, username and scope was answered through the first instance's chain: its own password never went to
the IdP. The test below shows it.

## Design

Each cache is an `ObjectCache` entry of the instance that computed or fetched it.

**Verdicts.**

- `StoredExpressionsOk(db, texts)` and `StoredListOk(db, list)` take the instance; their callers pass their backend's.
- A verdict is `acl_expression_verdict`, keyed by the text and weighed (spec 189's `PoolCachePut`): the pool may
  evict it, and an evicted verdict is computed again.

**Discovery documents.**

- `DiscoverEndpointsCached` keeps `acl_door_discovery`, keyed by issuer + CA bundle (spec 130's key), with the read
  time.
- The age rule is unchanged: 300 s for a document read, 30 s for a failure.
- Weighed, so the pool may evict it.
- With no instance (its teardown), nothing is kept.

**The refresh chain.**

- `RefreshChain`, an `ObjectCacheEntry` that is not weighed (`GetEstimatedCacheMemory()` invalid), so the pool never
  evicts it: a lost chain would ask a device flow's user again.
- Keyed as before: issuer, client, flow, username, scope.
- An `invalid_grant` deletes it.
- It goes with its instance. acl no longer uses the OIDC core's process-wide `TokenCache`.
- **Only the device flow keeps one** (the owner, 2026-12-03). A password or a client secret is written in the
  statement, so its grant runs every time and the IdP judges it. Before, a password flow's replace rode the chain:
  the password was never sent, so a wrong one minted too. A device flow has nothing in the statement to judge, and a
  lost chain would ask its user again: its chain is the instance's sign-in, one instance one user.

**What stays process-wide**, none of it a cache of an instance's data:

- **Code and its registrations.** A linked module registers once for the process: the platform views and functions,
  the management rules, the never-callable prefixes, the admin scopes.
- **The doors' registry by URI.** A port is the process's, and each door holds its own instance.
- **`NewCacheEpoch`'s counter.** It hands out unique numbers. The keys built from them live in each instance's cache.
- **The thread-locals.** They scope one call.

## Enforcement & security

- **A credential no longer crosses instances.** Each instance's provider secret runs its own flow the first time. The
  refresh within one instance is unchanged: its operator created the chain.
- **A password is always judged by the IdP.** A provider secret's replace with a wrong password is refused.
- **No verdict or endpoint is served to an instance that did not compute it.** An endpoint learned under one
  instance's `ca_cert_file` was already keyed by the bundle (spec 130). Now it is also the instance's.
- **No new lock order.** Each lookup is one `ObjectCache` call, with nothing of ours held.

## Testing

`test/cpp/test_acl_instance_caches.cpp`, two instances in one process:

- A verdict is kept in the instance that read the policy, not in the other. The other computes and keeps its own.
- An issuer's discovery document (a counting HTTP issuer) is read once per instance: the second instance reads it
  again.

`test/cpp/test_acl_oidc_provider.cpp`:

- A second instance's device-flow secret runs the full grant (one more device grant, no refresh), while the first
  instance still refreshes through its own chain.
- A password flow's replace with a wrong password is the IdP's `invalid_grant`, and with the right one it runs the
  password grant again (no refresh).
- The chain's own checks (silent replace, rotation, a different scope) are the device flow's now.

Without the change:

- the verdict and discovery checks fail (nothing in the object cache, one read for both);
- the provider scenarios fail: the second instance refreshed through the first's chain, and the wrong password
  minted.

## Alternatives considered

- **The OIDC core's `TokenCache` with the instance as its owner.** The owner is a pointer: a later instance at the
  same address would find the dead one's chain. The object cache dies with its instance.
- **Dropping the verdict cache.** On spec 189's cached resolutions it runs only on a miss, but a listing of a big
  catalog reads many rows of one policy. Kept, per instance.

## Follow-ups

- **duckdb-ext-common's `TokenCache`.** It is still keyed by an owner pointer for its other consumers. An owner whose
  address is reused would see a dead owner's tokens. A note for ext-common.
