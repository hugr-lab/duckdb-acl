# Spec 226: a computing query hears its client, and a user's prepared statement its types

- **Status**: implemented
- **Date**: 2026-12-21
- **Author**: found by the end-to-end of the Go pool (acl-clients specs 018 / 019), Claude
- **Builds on**: specs 070 (the Flight door streams), 123 (a write is never undone by its reader), 200 (the decided-text
  gate), 223 (a pool acts for its users)

## Problem

1. A Flight stream looked at its call between two chunks. An aggregate has no second chunk: a client's deadline or
   cancel during `SELECT count(*)` over a large join was not seen, the query ran on at full width for minutes, and the
   session's next statement waited for it. A session the operator killed did the same, and one with a short idle limit
   lapsed while its client waited for the answer.
2. Under `x-acl-act-as`, `GetFlightInfo` of a prepared statement whose parameter has no type of its own (`SELECT ?`,
   `? IS NULL`, `octet_length(?)`) announced duckdb's placeholder (`unknown: utf8`). The door asks duckdb for the types
   with the bound row; duckdb binds the statement again, and the gate of spec 200 looked for its text among the pool's
   own, not the user's, and refused. The refusal was swallowed as "no better schema". A strict client (Go's ADBC driver)
   compares the announced schema with the stream's and fails. The pool's own statements were not affected.

## Design

- **`PullWatch`**: one thread per door, started with its first stream, looks every 100 ms at the streams whose client is
  being answered right now. A cancelled call interrupts the query; so does a session that ended; any other session is
  touched. The reader sees the interrupt as its pull's end and records `stream_cancelled`, or answers `acl: the session
  ended`. A stream nobody pulls is left to `acl_flight_stream_idle`, as before.
- **A thread, not steps on the pull's own**: duckdb's `ExecuteTask` answers after up to 50 source chunks, each of which
  may meet the whole other side of a join. Tried: the same query ran on for more than 30 s.
- **Only streams**: a statement that writes, or answers a count, still runs to its end when its client leaves (specs
  111, 123).
- **`ActingRun`**: the schema probe, the execution and the update of a prepared statement run with the call's user set on
  the connection's binding, under the connection's lock, as its Prepare did.

## Enforcement & security

The gate is not widened: a text is still admitted only under the user it was decided for (`prep_b`, `prep_pool`,
`ticket_b` stay refused); the execution now says who that is. An interrupt reaches only the connection of the call that
is watched: the watch reads the call and the connection under the pull's own lock, and a pull that is over is not
interrupted.

## Testing

`test/e2e/flight/stream.sh`: a computation cancelled after half a second leaves its session free, recorded once as
`stream_cancelled`; a killed session's computation ends with "the session ended". `act_as_client.py` in `run.sh`: the
announced schema is the stream's, for the pool and for its user. All fail without the change.

## Alternatives considered

- **A statement timeout**: a limit is the operator's choice; hearing a client that left needs none.
- **The probe's error as the caller's**: the error was ours, and a refusal in its place would only have said so.

## Follow-ups

- The same question for the quack door: a client's CANCEL is a request of its own there and interrupts at once; a
  client that vanishes is ended by its silence limit.
