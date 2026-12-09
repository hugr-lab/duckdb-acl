# Spec 206: the account a password sign-in names

- **Status**: implemented
- **Date**: 2026-12-09
- **Author**: the owner, reviewing the DBeaver plugin on 2026-12-09: "and where is the sign-in mode for a native user?"
  Answering the choice offered: an explicit mode, and the node judges only the account it names. Also: "we will need to
  check how this works in the cluster - DBeaver's connection goes through the orchestrator".
- **Builds on**: specs 064 (the Flight door's password handshake), 095 (one password client), 192 (native users).
- **Pairs with**: acl-clients spec 015 (the driver's `account` property, the plugin's sign-in mode).

## Problem

A Basic handshake on the Flight door is decided by the node in one order. A login the node has a user of is judged by
the node, and a wrong password never goes on. Any other login goes to the one client with `FLOWS (password)`. Three
things follow:

- A client cannot say which account it means. A person who has both a native login and an IdP account of the same
  name always gets the native one.
- A typo in a native login sends that person's password to the IdP.
- With two password clients (two IdPs), every password handshake is refused. Spec 095 left "a driver that names its
  IdP" as the follow-up.

## Design

The Handshake reads three headers beside `authorization: Basic` (`SignInAccountOf`, acl_flight_door.cpp):

- `x-acl-sign-in: native` - judged by `NativeSignIn` alone, with no fall-through. An unknown login is a wrong password,
  checked against the same dummy verifier in the same time, and the password never leaves the node.
- `x-acl-sign-in: idp` - `NativeSignIn` is not called; the IdP's password grant decides.
- `x-acl-issuer` (the door's name for the issuer, case-insensitive, or its URL with or without the trailing slash -
  `NamesIssuer`) and `x-acl-client` (the client's name, case-insensitive) narrow the password clients to the ones
  named, and imply `idp`. With a name, several candidates are no longer refused: the client chose. Naming one beside
  `native`, or any other value of `x-acl-sign-in`, is refused (UNAUTHENTICATED, audited as a `principal` refusal).
- None of them: unchanged, the node's user first, then the one password client.

`discover-auth` lists a client's `password` flow too (`IsDriverFlow`), so a tool can offer the password clients to name.
The implicit client's default flows stay `authcode, device`.

**The cluster.** The platform's Flight front forwards every header of a call but gRPC's own (`forwarded`, hugr-platform
internal/front/flightproxy), and the node's answer header (the bearer) back. It seats a Handshake as a replayable call,
and dials the nodes over TLS by default (the internal CA), so the door's TLS-only refusal does not fire there. A native
user's ticket is HMAC'd with the user's key from the secrets service, so any node of the cluster verifies it.

## Enforcement / security

- `native` closes the typo path: a password for a node's own user never reaches an IdP.
- `idp` sends the password only to the IdP the client named, or the one password client. Spec 095's rule holds: never
  one IdP after another.
- The headers name, they grant nothing: the IdP's token is verified offline as before; a native ticket is the node's.

## Tests

`test/e2e/flight/auth.sh` (spec 064's fake IdP, a TLS door, a native user `nat`):
- `native` signs `nat` in, and refuses the IdP's `alice` without the IdP;
- `idp` signs `alice` in, and sends `nat` to the IdP, which refuses;
- an issuer named by URL with a trailing slash signs in; an unknown issuer, `native` with an issuer, and an unknown
  account kind are refused with their sentences;
- discovery lists `password`.

## Alternatives considered

- **A login prefix** (`local:alice`): rejected. It overloads the user name every tool shows and stores, and the header
  is the protocol's own place for call metadata.
- **Trying every IdP**: rejected by spec 095, and still rejected.
