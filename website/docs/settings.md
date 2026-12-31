# Settings reference

Every setting the extension registers, grouped by topic, with the page that explains it. The node's value is set with
`SET GLOBAL acl_x = …`; a plain `SET acl_x = …` sets the scope the setting was registered with (the **scope**
column), and a *global only* setting refuses `SET SESSION` (`acl_x is global - use SET GLOBAL`). Under a principal
`SET` is refused except for the client-local settings of spec 068's allowlist - `TimeZone` and `Calendar`, the trace
and lineage context, and `acl_metadata_max_rows` (lowered only) - and only on a session of the client's own
([client-local settings](serving.md#client-local-settings)). The node lists its settings with their current values
with `SELECT * FROM duckdb_settings() WHERE name LIKE 'acl_%'`.

## Reading the tables

**scope**

- `global` - registered with the global scope: a plain `SET` sets the node's value, and the node reads that value, so
  set it with `SET GLOBAL`.
- `global only` - the same, and `SET SESSION` is refused.
- `session` - a plain `SET` sets this connection's value; `SET GLOBAL` sets the node's, which a new connection starts
  from. A door's connections are its own, so a door setting of this scope is set with `SET GLOBAL` too.
- `session, client` - also on spec 068's allowlist: a principal may set it on a session of its own.

**profile** - what a platform node ([hugr-node](https://github.com/hugr-lab/hugr-node)) lets its cluster profile
carry (spec 093, `ACL CLUSTER SET`); an open node has no cluster profile.

- `cluster` - on the `cluster` bundle's list: the node's resources and tuning (spec 118,
  [administration scopes](management-sql.md#administration-scopes)).
- `hardening` - the node's own trust, fixed by its bootstrap: never a profile item, for anyone.
- `—` - any other setting is `passthrough`'s.

Byte values are written as the node shows them, with the size in parentheses.

## Sessions

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_session_idle_timeout` | BIGINT | `900` | global | cluster | seconds a session may go unused before it is dead, whatever its token's `exp` says; `0` disables the rule, refused while the binding is `connect` | [Authentication: sessions](authentication.md#sessions-and-token-binding) |
| `acl_session_token_binding` | VARCHAR | `connect` | global only | — | when a token's `exp` is judged: `connect` at the session's establishment only, `every_use` on every use; entering `connect` with the idle timeout at `0` is refused | [Authentication: sessions](authentication.md#sessions-and-token-binding) |
| `acl_default_doors` | VARCHAR | `flight` | global only | — | the doors of a role that states none (`ALTER ROLE … SET DOORS`): a comma-separated list of `flight`, `quack`, `tds`; `''` = none | [Management SQL: roles](management-sql.md#roles) |
| `acl_max_sessions` | BIGINT | `1000` | global | cluster | sessions that may live at once; at the cap a new one is refused, never an old one evicted; `0` = unlimited | [Authentication: sessions](authentication.md#sessions-and-token-binding) |
| `acl_max_acting_records` | BIGINT | `256` | global | cluster | users one pool session may act for at once (spec 223); at the cap the pool's own oldest idle record ends; `0` = unlimited; no seat of `acl_max_sessions` | [Serving: a pool acts for its users](serving.md#a-pool-acts-for-its-users) |
| `acl_max_user_calls` | BIGINT | `256` | global | cluster | calls in a user's context (`AS USER`, `acl_user_call`) open on the node at once, each with a connection; past it a call is refused, and the last quarter goes to principals who hold less than a quarter; `0` = unlimited | [Management SQL: function categories](management-sql.md#function-categories) |

## Tokens and keys

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_jwt_clock_skew` | BIGINT | `60` | global | — | seconds of clock skew allowed on a JWT's `exp` / `nbf` | [Authentication: what a token must carry](authentication.md#what-a-token-must-carry-and-how-it-is-judged) |
| `acl_jwks_refresh_interval` | BIGINT | `300` | global | — | seconds a key document read (discovery, JWKS) is used before it is read again | [Authentication: keys](authentication.md#keys-and-algorithms-discovery-by-default) |
| `acl_jwks_max_stale` | BIGINT | `3600` | global | — | seconds a key document that can no longer be read may still be used; past that a token is refused; `0` = a failed read is fatal at once | [Authentication: keys](authentication.md#keys-and-algorithms-discovery-by-default) |
| `acl_jwks_locations` | VARCHAR | `https://` | global only | — | comma-separated prefixes every location the node reads keys from must start with (discovery, JWKS, a secret's `KEYS_FROM`); `''` admits none | [Authentication: keys](authentication.md#keys-and-algorithms-discovery-by-default) |
| `acl_kubernetes_token_file` | VARCHAR | `/var/run/secrets/kubernetes.io/serviceaccount/token` | global only | — | the node's service account token, sent when a `KUBERNETES` issuer's documents are read; the file is read at each use | [Authentication: a cluster's own issuer](authentication.md#a-kubernetes-clusters-own-issuer) |
| `acl_kubernetes_ca_file` | VARCHAR | `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` | global only | — | the cluster's CA, the only one trusted for those reads | [Authentication: a cluster's own issuer](authentication.md#a-kubernetes-clusters-own-issuer) |
| `acl_user_ticket_lifetime` | BIGINT | `43200` (12 h) | global | — | seconds a native user's ticket lives after a sign-in | [Authentication: native users](authentication.md#native-users) |

## Doors

### Both doors

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_door_certificate_refresh` | BIGINT | `60` | global | — | seconds between a door's re-reads of its certificate and key when they were given as local files; a renewed pair that checks serves the new connections; `0` = read once, at serve | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |
| `acl_max_unidentified_per_address` | BIGINT | `0` | global | cluster | quack connections, and Flight calls, of one address (an IPv6 one by its /64) that may be open at once before the door knows whose they are; past it a new one is refused; `0` = no limit | [Serving: seats](serving.md#seats-and-the-load-report) |

### The Flight SQL door

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_max_result_rows` | BIGINT | `0` | global | cluster | rows one statement may hand out: exactly that many go out, then the stream ends in a refusal; `0` = unlimited | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |
| `acl_flight_batch_bytes` | BIGINT | `2097152` (2 MiB) | session | cluster | bytes of rows in one Arrow batch of a read the door streams; each worker of the read holds one. Not a client's to set: the node's, or a role's or a group's session script's | [Serving: the Flight door](serving.md#the-flight-sql-door) |
| `acl_flight_stream_idle` | BIGINT | `30` | global | cluster | seconds an open result may sit unread before a Flight session's next statement, or one of either door that waits for its memory, ends it and runs; `0` = never, the statement waits for the stream | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |
| `acl_flight_prepared_lifetime` | BIGINT | `0` | global | cluster | seconds a prepared statement runs as it was decided; past them its next execution prepares it again, under the policy of then; `0` = as long as its session lives | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |
| `acl_max_ingest_rows` | BIGINT | `0` | global | cluster | rows one bulk ingest may stream; `0` = unlimited | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |
| `acl_flight_ingest_idle` | BIGINT | `300` | global | cluster | seconds a bulk ingest may wait for its next batch before the load rolls back and the session is free; `0` = no limit | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |
| `acl_flight_max_message_bytes` | BIGINT | `67108864` (64 MiB) | global | cluster | the largest message (one batch) the door receives, a bigger one refused by gRPC; `0` = no limit; read when the door is served | [Serving: the Flight SQL door](serving.md#the-flight-sql-door) |

### The quack door

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_quack_authentication_function` | VARCHAR | `acl_quack_authenticate` | global | hardening | the callback the server SELECTs once per connection to authenticate it | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_authorization_function` | VARCHAR | `acl_quack_authorize` | global | hardening | the callback the server SELECTs per statement: its answer is the SQL that runs, NULL a refusal | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_server_max_connections` | UBIGINT | `1024` | global | cluster | concurrent connections the server accepts | [Serving: seats](serving.md#seats-and-the-load-report) |
| `acl_quack_server_keep_alive_timeout` | UBIGINT | `300` | global | cluster | seconds an idle keep-alive connection is kept open | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_client_depth` | UBIGINT | `64` | global | cluster | workers one quack client reserves (its read-ahead); the door seats `acl_quack_server_max_connections` / this many clients and refuses the next at connect; `0` = no seat accounting | [Serving: seats](serving.md#seats-and-the-load-report) |
| `acl_quack_fetch_window` | UBIGINT | `8` | global | cluster | batches with rows a client may have in flight when its result starts; its further FETCHes are answered with empty batches; `0` = no window | [Serving: the fetch window](serving.md#the-fetch-window) |
| `acl_quack_fetch_window_max` | UBIGINT | `0` | global | cluster | the most the fetch window grows to while the client keeps reading; `0` = no cap | [Serving: the fetch window](serving.md#the-fetch-window) |
| `acl_quack_prepare_inline_rows` | UBIGINT | `24576` | session | cluster | rows returned inline in a PREPARE response, before the first FETCH, at most: a client may ask for fewer | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_cache_max_rows` | UBIGINT | `100000` | global | cluster | rows the server keeps in its result cache; `0` = unlimited | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_result_ttl` | UBIGINT | `3600` | global | cluster | seconds an idle cached result is kept; `0` = it never expires | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_enable_reconnects` | BOOLEAN | `false` | session | — | keep the last result until the client acknowledges it, for a reconnect | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_debug_emit_delay_ms` | UBIGINT | `0` | session | — | debug: a random delay of up to this many ms before a batch is published | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_running_silence_max` | UBIGINT | `3600` | global | cluster | seconds a running statement keeps its connection while the client sends nothing; `0` = as long as it runs | [Serving: seats](serving.md#seats-and-the-load-report) |
| `acl_quack_unread_silence_max` | UBIGINT | `300` | global | cluster | seconds a silent client's unread result is kept in the node's memory; its connection stays; `0` = off | [Serving: seats](serving.md#seats-and-the-load-report) |
| `acl_quack_heartbeat_max` | UBIGINT | `300` | global | cluster | the longest `heartbeat_timeout` a client gets, in seconds; a longer one it asks for is lowered to it; `0` = whatever it asks for | [Serving: seats](serving.md#seats-and-the-load-report) |
| `acl_quack_debug_heartbeats_ignored` | BOOLEAN | `false` | global | — | for tests: a heartbeat counts as no message, as on a node too starved to serve one | [Serving: seats](serving.md#seats-and-the-load-report) |
| `acl_quack_debug_statement_delay_ms` | UBIGINT | `0` | global | — | for tests: a statement waits this long before it runs, its connection active | [Serving: seats](serving.md#seats-and-the-load-report) |

## Streams and memory

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_quack_target_batch_bytes` | UBIGINT | `8388608` (8 MiB) | session | cluster | target in-memory size of one quack wire batch (quack's own is 32 MiB); a resource group's `batch_bytes` sets it on the door's connection | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_rebalance_buffer_bytes` | UBIGINT | `0` | session | cluster | pending bytes the batch rebalancer buffers before it gates the producers; `0` = no override | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_quack_fetch_producer_buffer_bytes` | UBIGINT | `268435456` (256 MiB) | session | cluster | server-side cap on the bytes the fetch collector buffers ahead | [Serving: the quack door](serving.md#the-quack-door) |
| `acl_node_stream_budget` | UBIGINT | `0` | global | cluster | bytes the node's quack streams may hold together in the buffer pool; `0` = half of `memory_limit` | [Serving: the streams in the buffer pool](serving.md#the-streams-in-the-buffer-pool) |
| `acl_stream_queue_timeout` | UBIGINT | `25` | global | cluster | seconds a statement waits for room for its stream and for memory before it is refused; `0` = refused at once | [Serving: the streams in the buffer pool](serving.md#the-streams-in-the-buffer-pool) |
| `acl_read_buffers_per_thread` | VARCHAR | `100MB` | session | cluster | memory a read asks for each thread it scans with: it starts when there is room for one; `0` = reads ask nothing. Not a client's to set: the node's, or a role's or a group's session script's | [Serving: how the pool is divided](serving.md#how-the-pool-is-divided) |
| `acl_read_free_percent` | UBIGINT | `25` | session | cluster | the threads of a read that starts beside others take at most this percentage of what is left for reads (one it always has); set as the one above | [Serving: how the pool is divided](serving.md#how-the-pool-is-divided) |
| `acl_read_max_percent` | UBIGINT | `25` | session | cluster | the percentage of `memory_limit` the running reads may count for together; set as the one above | [Serving: how the pool is divided](serving.md#how-the-pool-is-divided) |
| `acl_read_warmup` | UBIGINT | `5` | session | cluster | seconds after its start a read counts for all its threads ask; then for what is in use, at most what it asked; set as the ones above | [Serving: how the pool is divided](serving.md#how-the-pool-is-divided) |
| `acl_operator_memory_limit` | VARCHAR | empty | session | cluster | the `operator_memory_limit` a door's session gets as it opens: empty = none, `auto` = `memory_limit` divided by the node's threads, or a size. One that a session script sets outright stays; set as the ones above | [Serving: how the pool is divided](serving.md#how-the-pool-is-divided) |
| `acl_node_memory_reserve` | DOUBLE | `0.15` | global | cluster | the share (0 to 0.9) of the container's memory limit kept free: past the rest the node seats no new session and frees memory, and the load report admits no new session or stream | [Serving: a node short of memory](serving.md#a-node-short-of-memory) |
| `acl_node_admit_memory` | DOUBLE | `0.95` | global | cluster | the share (0 to 1) of `memory_limit` or of `max_temp_directory_size` past which the load report admits no new session or stream; `0` = never, and the node does nothing about its container's memory | [Serving: the load report](serving.md#seats-and-the-load-report) |

## Audit and profile

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_audit_level` | VARCHAR | `decisions` | global | — | what is recorded: `off`, `denied` (refusals only), `decisions` (every statement, admin and ingest decision), `all` (plus the session and door lifecycle); another value is refused | [Observability: the audit](observability.md#the-audit) |
| `acl_audit_sink` | VARCHAR | `''` | global | — | a path or URI the audit appends one JSON line per event to, through duckdb's filesystem; `''` = none | [Observability: the audit](observability.md#the-audit) |
| `acl_audit_buffer` | BIGINT | `10000` | global | — | the newest events the ring `acl_audit_events()` holds; `0` = none | [Observability: the audit](observability.md#the-audit) |
| `acl_audit_buffer_bytes` | BIGINT | `67108864` (64 MiB) | global | — | bytes the ring may hold, counted in the buffer pool; the oldest events go past it; `0` = the count alone | [Observability: the audit](observability.md#the-audit) |
| `acl_audit_queue` | BIGINT | `10000` | global | — | events waiting for the audit thread before new ones are dropped and counted | [Observability: the audit](observability.md#the-audit) |
| `acl_audit_queue_bytes` | BIGINT | `67108864` (64 MiB) | global | — | bytes of events waiting for the audit thread, counted in the buffer pool; past it new events are dropped and counted; `0` = the count alone | [Observability: the audit](observability.md#the-audit) |
| `acl_audit_denials_per_second` | BIGINT | `100` | global | — | refusals recorded per second per source (a session, a principal, a door); the rest are counted only; `0` = unlimited | [Observability: the audit](observability.md#the-audit) |
| `acl_profile_level` | VARCHAR | `off` | global | cluster | what is profiled: `off`, `sampled` (statements whose traceparent is sampled), `all`; an operator's own connection may `SET SESSION` it | [Observability: switching the profile on](observability.md#switching-the-profile-on) |
| `acl_correlation_id` | VARCHAR | `''` | session, client | — | the correlation id the audit events of this session's statements carry | [Observability: the audit](observability.md#the-audit) |
| `acl_traceparent` | VARCHAR | `''` | session, client | — | the W3C traceparent the audit events of this session's statements carry | [Observability: the audit](observability.md#the-audit) |

## Lineage

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_lineage_level` | VARCHAR | `off` | global only | cluster | `on` emits lineage facts for OpenLineage - what the node defines and what it writes - once a namespace is set | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_namespace` | VARCHAR | `''` | global only | cluster | the cluster's OpenLineage namespace, e.g. `acl://prod`; `''` = no lineage is sent | [Lineage: names](lineage.md#names) |
| `acl_lineage_identity` | VARCHAR | `client` | global only | — | who a run names: `none`, `client` (the client, issuer, roles, door, node group) or `subject` (plus the token's `sub`) | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_sql` | VARCHAR | `off` | global only | — | `normalized` adds the SQL facet: the statement as written, every constant a `?` | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_physical` | BOOLEAN | `true` | global only | — | whether lineage may name physical datasets; `false` drops them and their edges | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_max_edges` | BIGINT | `4096` | global only | cluster | edges per lineage event before it is truncated | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_buffer` | BIGINT | `1000` | global only | cluster | the newest lineage events `acl_lineage_events()` holds | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_buffer_bytes` | BIGINT | `16777216` (16 MiB) | global only | cluster | bytes those events may hold, counted in the buffer pool; the oldest go past it; `0` = the count alone | [Lineage: settings](lineage.md#settings) |
| `acl_lineage_parent` | VARCHAR | `''` | session, client | — | the OpenLineage parent run of this session's statements, `<namespace>/<job>/<UUID>`, checked at the `SET` | [Lineage: external jobs](lineage.md#external-jobs-dbt-spark-airflow) |
| `acl_lineage_root_parent` | VARCHAR | `''` | session, client | — | the root parent run of this session's statements, the same form | [Lineage: external jobs](lineage.md#external-jobs-dbt-spark-airflow) |
| `acl_lineage_job` | VARCHAR | `''` | session, client | — | the OpenLineage job name of this session's statements | [Lineage: external jobs](lineage.md#external-jobs-dbt-spark-airflow) |

## Metadata and listings

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_metadata_max_rows` | BIGINT | `1000000` | session, client | — | the most rows a metadata surface (information_schema, duckdb_*, SHOW, the Flight catalog RPCs, quack's catalog load) answers a principal - above it the statement is refused, never cut; `0` = unlimited; a session may only lower the node's value | [Serving: what a tool reads](serving.md#what-a-tool-reads) |

## Types

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_alias_types` | VARCHAR | `base` | global only | cluster | an extension's alias type (`MSSQL_VARCHAR(n)`, …) is exposed as its base type (`base`) or as it is (`keep`); an object's `SET TYPES` overrides it | [Management SQL: column types](management-sql.md#column-types) |
| `acl_enum_types` | VARCHAR | `keep` | global only | cluster | an ENUM column is exposed as it is (`keep`) or as VARCHAR (`varchar`) - an ENUM's description carries its whole domain; an object's `SET TYPES` overrides it | [Management SQL: column types](management-sql.md#column-types) |

## Node and cluster

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_node_id` | VARCHAR | `''` | global | — | the node's name on every audit event and metric; `''` = `<hostname>:<pid>` | [Observability: the audit](observability.md#the-audit) |
| `acl_node_label` | VARCHAR | `''` | global only | — | the node's label in its sessions' names: both doors set the cookie `acl_node=<label>` and quack connection ids start with `<label>.`; a DNS label (`[a-z0-9-]`, at most 63); `''` = none | [Deployment: several nodes behind a front](deployment.md#several-nodes-behind-a-front) |
| `acl_metrics_endpoint` | BOOLEAN | `false` | global | — | serves `GET /metrics` (Prometheus text) on the quack listener, and the load report at `GET /.well-known/acl-node` and in the Flight Handshake `node-load` | [Serving: the load report](serving.md#seats-and-the-load-report) |
| `acl_observe_unauthenticated` | BOOLEAN | `false` | global | hardening | serves the load report and `/metrics` without a token; by default only a bearer token whose roles hold `observe` reads them | [Serving: the load report](serving.md#seats-and-the-load-report) |

## Policy and administration

| setting | type | default | scope | profile | what it does | explained in |
| --- | --- | --- | --- | --- | --- | --- |
| `acl_version_check_interval` | BIGINT | `1000` | global | cluster | milliseconds between checks of the policy catalog's `policy_version`; `0` = check on every batch; with `acl_policy_notices`, the least time between two applies of what the platform told (spec 213) | [Policy catalog: staleness](policy-catalog.md#staleness-policy_version-and-acl_version_check_interval) |
| `acl_policy_max_staleness` | BIGINT | `60` | global | cluster | seconds a node serves on the rights it holds while the policy catalog does not answer, from its last answer; past them every statement of a principal is refused; `0` = at once | [Policy catalog: staleness](policy-catalog.md#staleness-policy_version-and-acl_version_check_interval) |
| `acl_policy_notices` | BOOLEAN | `false` | global | — | the platform tells the node of every policy write (`PolicyStore::PolicyNotice`): no poll - the store is read only when told of a newer version, after the node's own write, or when a read found it ahead, at most once per `acl_version_check_interval` (spec 213) | [Policy catalog: staleness](policy-catalog.md#staleness-policy_version-and-acl_version_check_interval) |
| `acl_policy_changes_kept` | BIGINT | `1024` | global | — | versions of `policy_changes` a policy write keeps behind its own; `0` = the writer never prunes - `acl_prune_policy_changes` / `platform.prune_policy_changes` does (spec 213) | [Policy catalog: the change log's size](policy-catalog.md#the-change-logs-size) |
| `acl_policy_cache_ttl` | BIGINT | `300` | global | — | seconds a cached answer read from a source or the node (an object's comments and tags, a role set's callable functions) is served before it is read again, and seconds any cached answer may go unread before it is dropped; `0` = the policy's version alone bounds them | [Policy catalog: staleness](policy-catalog.md#staleness-policy_version-and-acl_version_check_interval) |
| `acl_policy_cache_limit` | VARCHAR | `256MB` | global | — | how much the cached rights may hold: a size, or a percentage of `memory_limit` (`'2%'`); over it the least recently used are dropped; `0` = duckdb's object cache holds them, and drops them all when memory is short | [Policy catalog: the cache](policy-catalog.md#the-cache-of-the-policy) |
| `acl_policy_settle` | BIGINT | `500` | global | — | with `acl_policy_notices`: milliseconds without a further write before the node applies what it was told, so a series is applied once; never later than `acl_version_check_interval` after the first; `0` = at once | [Policy catalog: the cache](policy-catalog.md#the-cache-of-the-policy) |
| `acl_listing_connections` | BIGINT | `8` | global | — | how many connections with a prepared metadata listing are kept between statements, 2 to 6 MiB each; `0` = every listing is planned by its statement | [Policy catalog: the cache](policy-catalog.md#the-cache-of-the-policy) |
| `acl_policy_memory_wait` | BIGINT | `5000` | global | — | milliseconds a read of the policy that met out-of-memory is tried again before the statement is refused | [Policy catalog: the cache](policy-catalog.md#the-cache-of-the-policy) |
| `acl_max_template_nodes` | BIGINT | `100000` | global | — | expression nodes the templates of one statement's virtual functions may copy from its arguments, each use counted; past it the statement is refused | [Security: depth](security.md#depth) |
| `acl_policy_write_wait` | BIGINT | `30000` | global | — | milliseconds a policy write that met another node's commit is tried again, from the first conflict, before it is refused (0 = refused at once) | [Policy catalog: several nodes](policy-catalog.md#several-nodes-on-one-catalog) |
| `acl_allow_anonymous_admin` | BOOLEAN | `false` | global | hardening | accepts a bare `ACL ADMIN` (no principal) once a policy source is enabled - the gateway's escape hatch; a door refuses to open while it is on | [Serving: preconditions](serving.md#preconditions-to-open-any-door) |

## Settings acl reads but does not register

- `ca_cert_file` (httpfs's) - the PEM bundle the node trusts for an IdP behind a private CA
  ([authentication](authentication.md#an-idp-behind-a-private-ca)).
- `allow_parser_override_extension` (duckdb's) - no switch of acl's: it stays `DEFAULT`
  ([hardening checklist](security.md#9-hardening-checklist)).
- `active_grammar_extensions`, `current_dialect` (duckdb's) - the connection owner's choice, refused under every
  prefix ([security: known limits](security.md#6-accepted-risks-and-known-limits)).
- `TimeZone`, `Calendar` (icu's) - the client-local rendering settings a principal may set on a session of its own
  ([client-local settings](serving.md#client-local-settings)).
- `acl_node_group` - a platform node's resource group, registered and set by
  [hugr-node](https://github.com/hugr-lab/hugr-node) ([serving: resource groups](serving.md#resource-groups)).
