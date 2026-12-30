# Spec 269: what a door gives before a sign-in, and to one principal

- **Status**: implemented
- **Date**: 2026-12-30
- **Builds on**: 044 (session cap), 079 (seats), 187 / 245 (streams in the pool), 192 (native sign-in), 217 / 230 (silence), 266

## Problem

A door's memory, threads, seats and records are finite and shared. Each needs a bound for a caller who has not signed in,
and a bound for one principal among the others. A session that ended has to give back what it held on every door.

## Design

**A quack request's body.** The header is read first, within 4 KiB; what may follow depends on it.

- A CONNECT, and `POST /acl/token`: 64 KiB. A message of a connection the node does not know is answered from its header.
- A message of a known connection: 100 MB, as now. Its bytes are counted in the buffer pool while they arrive.
- A multipart body is refused. The header's strings are read by a bounded reader (266's).

**A quack connection's wait.** A TCP connection has 10 s for its first request and keeps
`acl_quack_server_keep_alive_timeout` only once a request of a known connection was served on it.

**A quack client's lease.** `heartbeat_timeout` is lowered to `acl_quack_heartbeat_max` (300 s, GLOBAL), and the answer
says what was accepted.

**The end of a session ends its work.** A quack connection goes with its acl session, whoever ended it: its statement is
interrupted, its load stops, its seat is free. FETCH and SEND_DATA count as the session's activity. DISCONNECT stops the
statement as a lapsed lease does.

**One principal's share.** The last quarter of the node's sessions (`acl_max_sessions`), of the quack seats and of the
Flight door's statement records goes only to principals who hold less than a quarter themselves. Nothing changes below
three quarters, so a service that opens many sessions on a quiet node is not limited, and no setting is added.

**A native user's sign-in.** An attempt is counted when it is admitted and forgotten when it succeeds, so attempts at once
count as attempts one by one. Five failures in five minutes refuse a login from THAT address; fifty refuse the login from
everywhere. Clients behind a front share its address until the front passes theirs on (a follow-up there).

**The Flight door's calls that wait.** A Handshake, DoPut or DoExchange whose first message does not come within 10 s is
ended (a gRPC interceptor and one thread per door). A DoPut or DoExchange without a token is refused before that wait.

**A load's batches.** With no room in the pool, a batch is let in past the budget when the statement waits for it next, or
when it comes before every one that is there and fewer than 16 are: the client numbers them, and sends them at once, a
little out of order.

## Enforcement & security

Every bound refuses the new call; none ends what somebody else has.

## Testing

One negative test per bound, that fails without it; the door serves on after each. The cost of a load, measured as in 266.

## Alternatives considered

- **A fixed number of sessions per principal**: a service or a BI pool is one principal with many sessions; any number is
  wrong for somebody.
- **A bound on gRPC's threads**: strangers would fill it, and the refused calls would be everybody's.
- **Slowing a login down instead of refusing it**: whoever guesses takes the slow slots too.
