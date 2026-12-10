# Spec 208: a native user kept in a secrets service - the service's own rule gives the nodes its use

- **Status**: implemented
- **Date**: 2026-12-10
- **Author**: duckdb-acl (with tresor-server v0.10.0: administrators of some types, use by type)

## Summary

A native user (spec 192) kept in a secrets service is read by every node at a sign-in, as itself. The service decides
who may use a secret; acl no longer grants the user to the nodes at each write. tresor-server v0.10.0 gives that
right as its own configuration: an administrator of the type `acl_user` (the nodes' principal - it writes, replaces,
annotates and drops `acl_user` secrets, grants nothing) and a standing rule "the nodes use every `acl_user` secret",
set once by an administrator of the service. acl reads a user back as a node after each write and says clearly when
the nodes cannot.

## Problem

Spec 192's addendum made each write of a user also call the service's `grant_secret(acl_user_<login>,
'<nodes' principal>', ['use'])`, with the principal from `acl_nodes_principal`. That needed the nodes to grant -
tresor-server's administrators, or a scoped administrator by secret names (its spec 041) - and a setting acl had to
know. Both were the wrong shape: who may use which type of secret is the service's policy, written once by its
administrator, not a grant acl repeats per user; and granting is a power the nodes should not hold.

## Design

- `WriteNativeUser` writes the secret (as before) and no grant. In a service it then reads the user back as the node
  does at a sign-in (`SecretManager::GetSecretByName` on the node's own connection, the caller's trace published -
  spec 204): a read the service refuses, or one that finds nothing, is an error naming the cause - the nodes may not
  use the type - and what to set (tresor-server: the use rule of `acl_user` for the nodes' principal). The user stays
  written: once the rule is set it signs in, with no second write. A standalone node's `local_file` is not read back.
- `acl_nodes_principal` is gone (no compatibility before the release), and with it `RequireNodesPrincipal` /
  `PolicyStore::NodesPrincipal`.
- The service's side, tresor-server v0.10.0: `policy.admins: [{principal: <the nodes' principal>, issuer: <idp>,
  types: [acl_user]}]` and `PUT /admin/v1/types/acl_user/grants/<id>` `{"principal": "group:<the nodes>", "verbs":
  ["use"]}` (the console's Access, `type:acl_user`).

## Enforcement & security

- The nodes write users and read them; they grant nothing (the type administrator cannot).
- A write the nodes cannot read is refused out loud, never a user nobody can sign in as found at the sign-in.
- What a sign-in reads is unchanged (spec 192): the verifier and the key, on the node's own connection.

## Testing

`test/cpp/test_acl_secrets.cpp`: a user written to the fake service is read back as the node (the read is recorded,
with the caller's trace - spec 204's check moves from the grant to the read), nothing granted; a service that refuses
the read makes the write fail with the rule's name, the user written; `acl_nodes_principal` unknown.

## Alternatives considered

- Keep the grant per user: needs the nodes to grant, and repeats per user what is one rule of the service.
- Use created on creation (a rule per creator): the nodes would use only the users they wrote; a user written on one
  node signs in on every node.
