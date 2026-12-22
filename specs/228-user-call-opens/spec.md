# Spec 228: a file read in the user's context is asked of the server, whatever the node has cached

- **Status**: implemented
- **Date**: 2026-12-22
- **Author**: found while designing users' access to Azure storage; Vladimir Gribanov (decisions), Claude
- **Builds on**: specs 207 (a call in the user's context), 212 (what a call's connection carries)

## Problem

Spec 207 keeps duckdb's file cache (`enable_external_file_cache`: the bytes, one per node, on by default) shared, and
relies on the open: httpfs asks the server for the file with the user's credentials, and a user who may not read it is
refused there. That held for a path, not for a mask. A listing gives every file its size, etag and time; an open that
has them sends no request, and the cache, keyed by the path, answers with the bytes another reader fetched. So a user
who may **list** a prefix and not **read** a file in it read that file under a grant `AS USER`, once anybody else had.
Measured on duckdb v2.0.1 with an S3 server of the test's own. azure's extension opens the same way (by its source:
size, etag and time from the listing mean no request); in ADLS a directory listed and a file not readable is an
ordinary pair of rights.

Found next to it, each needing a setting the node's operator chose:

- `validate_external_file_cache = 'NO_VALIDATION'`: a cached file's columns were described without asking the server.
- `parquet_metadata_cache = true`: a `count(*)` in an administrator's `acl_user_call` text was answered from the cached
  footers, without opening the files.
- azure's `azure_storage_connection_string`, `azure_credential_chain`, `azure_account_name`: what its extension falls
  back to for an `az://` path when no secret matches - the node's access, as httpfs's `s3_*` settings are.

## Design

Only the call's own connection changes (`UserCallScope`); the node's reads, DuckLake's and Iceberg's among them, keep
the cache and its free opens.

- **The call's file system** (`UserCallFileSystem`, `ClientData::client_file_system` of that connection): duckdb's own
  per-connection wrapper, whose open drops `file_size`, `etag` and `last_modified` from what the listing said. The file
  system behind it then asks the server with the user's credentials, and refuses or answers the current etag. The
  cache stays shared: an open the server allowed is served from it when the etag is the cached one.
- **Held settings** (`HoldNodeSettingsOff`, before and after the user context scripts): `parquet_metadata_cache` off
  and `validate_external_file_cache` at `VALIDATE_ALL`, beside `enable_http_metadata_cache`; the three azure settings
  empty, beside the `s3_*` ones. A user's own secret is looked up before any of these and is not touched; proxies,
  endpoints and transport settings stay the node's.

**Cost**: a read by a mask in the user's context makes one request (HEAD) per file at each open: at the bind for the
files it opens, and at the execution.

## Enforcement & security

- The answer to "may this user read this file" is the server's at every open, never the node's memory of another
  reader.
- What a listing itself says (names, sizes, times) stays visible to a user who may list: that is the server's answer
  to them.
- A reader that opens files past duckdb's file system for the connection is not covered. Checked by source: parquet,
  csv, json, text and blob readers, httpfs and azure go through it.
- An administrator's own text may still name a file as a struct with its metadata; a principal's value may not (207).

## Testing

`test/cpp/test_acl_user_call.cpp`, an S3-shaped bucket where one key reads both files and the other lists both and
reads the first only:

- the second key is refused by a mask, by the path, for `count(*)`, for `read_blob`, for `DESCRIBE`, and for a count
  inside an administrator's text - after another reader filled the cache, and again with the node's metadata caches on
  and its validation off;
- the first key's repeated read asks for the file (HEAD) and fetches no bytes: the cache still serves it;
- the node's own repeated read by a mask makes no request for the files;
- the azure credential settings are empty in a call, its proxy setting is kept (the settings registered by the test: no
  azure in this build).

Each of the four parts was taken out in turn: the test fails without any one of them. Not run: a live Azure account.

## Alternatives considered

- `enable_external_file_cache = false` on the node: closes it, and takes the cache from DuckLake and Iceberg too.
  Refused by the owner.
- The same setting on the call's connection only: duckdb has it global only.
- A cache key with the user in it: duckdb's cache, not ours, and every user would fetch the same bytes again.

## Follow-ups

- Users' access to Azure storage by their own Entra token (tresor-server, tresor, hugr-node): its own specs.
