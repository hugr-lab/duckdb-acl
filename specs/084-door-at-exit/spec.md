# Spec 084: a door nobody stopped does not crash the process at exit

- **Status**: implemented
- **Date**: 2026-09-24
- **Follows**: spec 079's follow-up ("pre-existing, found here"), spec 063

## Problem

A quack door's connections hold its `DatabaseInstance`. A door nobody stopped therefore keeps its
instance alive after the caller releases it (the `DuckDB` object or the CLI's database), until the
process ends.

acl kept its doors in a static map. At exit, the static destructors destroyed that map, the map
destroyed the server, the server destroyed its connections, and the last connection destroyed the
instance. The instance closed its attached databases, and a quack client's catalog runs httpfs's curl
client destructor. The curl statics were created later than the map (at the client's `ATTACH`), so
they had been destroyed earlier. The process aborted with `mutex lock failed: Invalid argument`.

Reproduction: serve, `ATTACH 'quack:…' AS r (TYPE quack, TOKEN …)` in the same process, and exit
without `acl_quack_stop`. Exit status 134, every time.

## Design

- **The registry and its mutex are never destroyed** (`Servers()` / `ServersLock()`, allocated once
  with `new`). This is stock quack's shape: its per-instance map lives in the instance's config, so
  the same cycle leaks at exit there. A door is torn down only by `acl_quack_stop` or by the reclaim
  of a later serve on the same address, both unchanged.
- **At exit a door stops accepting.** An `atexit` handler registered at the first serve calls
  `StopAccepting()` on every door, which ends the listener and releases the port. It destroys nothing,
  so it touches no static that may already be gone.
- **Consequence: no final checkpoint.** An instance behind a door nobody stopped is left as the process
  leaves it. A persistent database is then not checkpointed at exit, and its WAL replays at the next
  open. The shutdown order the docs already give still applies: drain, stop the doors, close (spec
  066). With that order the instance closes normally.

## Tests

`test/cpp/test_acl_quack_exit.cpp` runs the reproduction in a child process (the same binary with
`--child`), three times:

- the child serves, attaches a quack client to its own door, reads through it, and returns from `main`;
- each run must exit with status 0;
- without the fix, every run aborts (SIGABRT).

The test is skipped without a quack build, as the other door tests are.

## Alternatives

- **A hook when the instance closes.** It never fires: the door's own connections keep the instance
  alive.
- **Stopping the door when the caller's last connection closes.** Rejected: an embedding may serve while
  holding only its `DuckDB` object, and it would lose its door.
- **Tearing the doors down fully in the `atexit` handler.** Rejected: statics created after the first
  serve, such as the curl client's, are already destroyed by then. That is the same crash, moved
  earlier.

## Addendum 2026-12-07: the Flight door

The Flight door had the same shape with another ending. Its registry (`ServedDoors`) was a function-static,
and an entry holds the thread that runs `Serve()`. A CLI that served the door and exited without
`acl_flight_stop` destroyed that thread while it was still joinable: `libc++abi: terminating`, exit status
134, every time. It was found 2026-10-20 by spec 140's `tls.sh` fix and kept in the backlog. It matters for
the release: a user who installs from community-extensions and tries the door in the CLI meets it first.

- **The registry is never destroyed** (`new`, as quack's), so no serving thread is destroyed at exit.
- **At exit a door still serving stops.** An `atexit` handler takes the doors out of the registry under its
  lock and stops them outside it, one by one:
  1. the certificate watcher;
  2. an interrupt of every connection of the door's instance (`ConnectionManager`), so a call executing a
     statement returns - a per-call session's connection too, which the door keeps in no list;
  3. `Shutdown` with an immediate deadline: every call is cancelled, and a client reading a result gets
     `unavailable` or the interrupt;
  4. the serving thread is joined.

  It destroys nothing. The instance behind a door is left as the process leaves it, as the quack door's is.
- **The handler is registered when the first door is up, after Arrow's default memory pool is made.** Exit
  handlers and static destructors run in the reverse order of their registration. A static made after the
  handler is destroyed before it runs, while a call may still use it. Arrow's `SupportedBackends()` is made
  at the first `default_memory_pool()`, and a door registered before that aborted at exit with `cannot
  create default memory pool` while a statement ran. Hence the order: the server up, the pool made, then the
  handler.
- **Not on Windows.** A loadable extension's exit handlers run at `DLL_PROCESS_DETACH`, after the process has
  terminated every other thread. gRPC's shutdown would wait on threads that are gone, and no thread runs
  past the leaked registry there.

Tests:

- `test/cpp/test_acl_flight_exit.cpp` runs the reproduction in a child process three times: serve the door and
  return from `main`. Without the fix every run aborts (status 6, SIGABRT); with it each exits 0.
- `test/e2e/flight/stream.sh` ends by closing the serving CLI's input while a client holds a stream of 200M
  rows. The process must exit by no signal within 10 s. Without the fix: status 134. With it: at once.
- By hand, a CLI exiting while a client's call runs a long count (13 s on its own): before the interrupt it
  waited the 13 s, and before the late registration it aborted after them; now it exits at once and the
  client gets `INTERRUPT Error: Interrupted!`.

## Addendum 2026-12-08: the CPU memory manager, made before the handler too

`stream.sh`'s exit scenario ended now and then in SIGSEGV (status 139), only on Linux CI: once in four runs of PR
#347, never on macOS. The owner asked to find it (2026-12-07). Reproduced in a loop on an Ubuntu runner: 60 runs
clean, then under load on every core (`stress-ng`) run 32 crashed. The core's crashing thread was a gRPC handler of a
DoGet writing its next batch - `FlightDataSerialize` → `Buffer::ViewOrCopy(buf, default_cpu_memory_manager())` →
`CPUMemoryManager::ViewBufferFrom` - while the main thread stood in the exit handler's `Shutdown`.

The same order as the pool's, twice. `default_cpu_memory_manager()` returns a copy of a function-static made at its
first use, and the IPC writer puts a function-static null buffer (`RecordBatchSerializer::VisitArray`'s `kNullBuffer`)
into every array without a validity bitmap: both are made at the first DoGet, after the handler was registered, so at
exit they were destroyed before the handler stopped the doors, and a stream still writing copied a destroyed
`shared_ptr` - the second crash site, `~FlightPayload` releasing that copy, showed in the loop's cores once the first
was gone. Both are now made beside the pool before the handler is registered (`RegisterDoorsExitStop`: the manager
asked for, one batch serialized).

Tests: `stream.sh`'s exit scenario adds a client reading the 200M-row result as fast as it can (`stream_client.py
reading`) beside the one holding its stream, so a DoGet serializes batches while the process exits. The loop on the
runner, under load (`stress-ng` on every core two runs in three): without the change 6 of 30 runs crashed at exit, with the
manager alone made early 1 of 60 (the null buffer's site), with both 0 of 90.
