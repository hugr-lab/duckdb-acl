# Spec 225: the cluster's own issuer - its keys read with the node's service account

- **Status**: implemented
- **Date**: 2026-12-20
- **Author**: the owner, 2026-12-20: services around the platform run in the same Kubernetes cluster, in namespaces of
  their own, with no credential pinned in an environment variable or anywhere else and their identity managed where
  they run (acl-clients spec 018, "a service next to the platform"). Claude.

## Summary

A workload in a Kubernetes cluster proves itself with a projected service account token: a JWT the cluster's issuer
signs, with the audience the pod asked for, renewed by the kubelet. acl already trusts such a token through an
`ISSUER` and a `CLIENT` (spec 095: `REQUIRE sub = 'system:serviceaccount:<namespace>:<account>'`, `ROLES CONSTANT`)
- when it can read the issuer's keys. A managed cluster (AKS, EKS, GKE) publishes them at a public URL; a cluster's own
issuer (`https://kubernetes.default.svc…`, minikube, kind, on-premises) publishes them only on the API server, to
service accounts. This spec lets an issuer say so: its discovery document and keys are read with the node's own
service account token, over TLS verified by the cluster's CA alone.

## Problem

- The API server serves `/.well-known/openid-configuration` and `/openid/v1/jwks` to the `system:serviceaccounts`
  group (the default binding of `system:service-account-issuer-discovery`), not to an anonymous caller.
- acl reads an issuer's documents with `read_text` through httpfs, without a header, against the public CA bundle: the
  API server answers 401 (and its certificate is the cluster CA's).
- The ways around it are worse: binding the discovery role to `system:unauthenticated` (a cluster-wide change), or
  pasting the JWKS into an `oidc_issuer` secret's `KEYS` (rotated by hand when the cluster's signing key rotates).
  tresor-server already trusts this issuer for the platform's install job and operator, and reads it exactly this way
  (the platform's `global.clusterIssuer.private`: "its discovery with its own token and the cluster's CA"); the nodes
  cannot.

## Design

- **Syntax**: an issuer's clause `KUBERNETES` - `ACL ADMIN CREATE ISSUER cluster URL
  'https://kubernetes.default.svc.cluster.local' KUBERNETES;` (and `ALTER ISSUER … SET KUBERNETES | DROP
  KUBERNETES`). It names no credential and no path: it says *how* this node reads the issuer's documents, as `URL` says
  *where*. It is part of the issuer's connection, so a change is spec 095's `connection_changed`.
- **The read**: for such an issuer the discovery document and the JWKS it names are read by the OIDC core's HTTPS
  client (`oidc::HttpSend` of duckdb-ext-common - the one the door's password grant rides; no redirect followed),
  never by httpfs, with:
  - `Authorization: Bearer <token>` - the node's service account token, read from
    `acl_kubernetes_token_file` (GLOBAL, default `/var/run/secrets/kubernetes.io/serviceaccount/token`) at each
    read: the kubelet renews it, nothing keeps it;
  - `Accept: application/json, application/jwk-set+json` - the API server writes the discovery document as the first
    and its keys as the second, and answers 406 to a request that does not accept the one it writes;
  - the cluster's CA **alone** as the trust bundle (`acl_kubernetes_ca_file`, default `…/serviceaccount/ca.crt`), set
    for that request only (the core's scoped bundle).
  The settings are the node's own, like `acl_jwks_locations`: a policy shared by a fleet cannot point a node's token
  at a file or a CA it was not told to use.
- **Where the token may go**: TLS completes before the request is sent, and the only CA trusted is the cluster's, so the
  header reaches only a server holding a certificate the cluster's CA issued - the API server the discovery document
  and its `jwks_uri` name. A location that fails that check is a read error, never a fallback to the public bundle or
  to a read without the header. `acl_jwks_locations` applies as for every location.
- **The CA alone is ext-common's to give** (its spec 024, `CaTrust::BUNDLE_ONLY`): the scope of its spec 016 adds a
  bundle BESIDE the system's roots, and a token sent under it could reach any host with a public certificate. The read
  also runs on the core's own client whatever transport the thread has set, since a consumer's transport ignores the
  bundle, and takes `https://` only: the issuer's URL is checked at the write, a `jwks_uri` or `KEYS_FROM` at the read.
- **With a secret**: `KEYS_FROM` is read the same way; pasted `KEYS` beside `KUBERNETES` contradict it and are refused.
- **The doors' discovery document** lists the issuer without endpoints: it runs no flow a driver could use.
- **The cache keeps the two reads apart**: an entry is keyed by the location and by how it was read, so a document an
  ordinary issuer read from the same location (httpfs, no cluster CA) is never a `KUBERNETES` issuer's.
- **Everything else is the issuer's as today**: the cache by location (`acl_jwks_refresh_interval`, a new `kid`,
  `acl_jwks_max_stale`), `acl_jwks_cache()`, `acl_jwks_refresh(...)`, the algorithms (RS256 / ES256), the clients and
  their mappings.
- **A node outside a cluster** (or with no token mounted): the read fails, naming the setting and the path - the issuer
  fails closed, the node and its other issuers do not. A write is not refused for it: a policy is shared, and another
  node may run in the cluster.
- **A build without the core's TLS** (the plain build with no Flight door): the clause is refused at use with the
  transport's error. Every node of the platform is built with it.

## Enforcement & security

- The token is the node's own and is never written: not into the policy, not into a duckdb secret (a secret is the
  instance's, and a principal's read of the same URL could ride it), not into an event, a log line or
  `acl_jwks_cache()` (which names the location, never a header). A read error names the setting and the path, not
  the content.
- The token grants what the node's service account holds in the cluster; the platform gives it nothing beyond the
  default discovery binding (hugr-platform spec 031). The token file is the operator's: a principal's file reads are
  gated as they are today.
- A token the issuer signed is still judged by a `CLIENT` (`AUDIENCES` required, `REQUIRE`, the roles) - this spec
  changes how keys are read, not what a token is worth.

## Testing

- **C++** (`test_acl_cluster_issuer.cpp`): a TLS fake API server with its own CA that serves discovery and a JWKS only
  to `Bearer <a token from a temporary file>` - a token it signed verifies; the file replaced, the next read sends the
  new token; a `jwks_uri` on a server with a certificate from another CA is a read error (the header never sent there:
  the fake records it); no token file - the issuer fails closed with the setting's name; the token appears in no
  error, event or `acl_jwks_cache()` row.
- **sqllogictest**: the clause in `CREATE ISSUER` / `ALTER ISSUER` / `acl_issuers()`, `connection_changed` on the
  change, the refusal in a build without the core's TLS.
- **e2e** (the platform's demo stand, hugr-platform spec 031): a pod in another namespace with a projected token for
  the nodes' audience runs a statement through the front as `system:serviceaccount:<ns>:<account>`.

## Alternatives considered

- **`system:unauthenticated` on the discovery role**: one line of RBAC, but cluster-wide and the operator's to accept;
  the docs mention it for clusters that already do.
- **The JWKS pasted into an `oidc_issuer` secret**: no code, but the cluster's key rotation becomes a manual step.
- **An `http` secret with a bearer for the API server's URL**: duckdb's secrets are the instance's; a principal's
  `read_text` of the same URL would carry the node's token.
- **TokenReview against the API server per token**: a call per statement and the node's RBAC widened; acl verifies
  offline.

## Follow-ups

- hugr-platform spec 031: the nodes' pods mount the token, the first policy names the cluster's issuer, a service is
  registered by its namespace and account.
