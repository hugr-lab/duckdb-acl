// Per-principal policy state (specs/001): the policy shape, the per-instance PolicyStore with its
// resolver methods and template cache, and the info carriers that attach the store to DuckDB's parser
// extension and to the admin functions. In production the resolver methods become the read-only,
// role-aware ACL callbacks behind this same seam.

#pragma once

#include "acl_grant_columns.hpp"

#include "acl_list_items.hpp"
#include "acl_name_path.hpp"
#include "acl_door_certificate.hpp"
#include "acl_function_categories.hpp"
#include "acl_identity.hpp"
#include "acl_principal.hpp"
#include "acl_probe.hpp"
#include "acl_session_hooks.hpp"
#include "acl_user_call.hpp"
#include "acl_memory_guard.hpp"
#include "acl_memory_line.hpp"
#include "acl_stream_budget.hpp"
#include "acl_trace.hpp"
#include "acl_stream_pool.hpp"
#include "acl_pool_bytes.hpp"
#include "acl_pool_cache.hpp"
#include "acl_users.hpp"
#include "duckdb/common/case_insensitive_map.hpp"
#include "duckdb/common/random_engine.hpp"
#include "duckdb/common/mutex.hpp"
#include "duckdb/common/optional_idx.hpp"
#include "duckdb/function/scalar_function.hpp"
#include "duckdb/parser/parser_extension.hpp"
#include "duckdb/parser/qualified_name.hpp"
#include "duckdb/parser/query_node.hpp"
#include "duckdb/parser/statement/select_statement.hpp"
#include "duckdb/storage/object_cache.hpp"
#include "duckdb/function/table_function.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <list>
#include <map>
#include <tuple>
#include <set>
#include <unordered_map>
#include <unordered_set>

namespace duckdb {
class DatabaseInstance;
class ClientContext;
class ExtensionLoader;

namespace acl {

class AuditPipeline;   // the audit's own side (spec 069), acl_audit_pipeline.hpp
class LineageWorker;   // spec 107, acl_lineage.hpp
class ListingPool;     // spec 249, acl_listing_run.hpp
class AclGrammarCache; // spec 150 / 193, acl_grammar.hpp
struct TdsRuns;        // spec 250, src/tds/acl_tds_door.cpp
struct LineageWalk;    // spec 107, acl_lineage_walker.hpp
class AuditHooks;      // its registry, acl_audit.hpp

// `Principal` is the audit contract's (duckdb-ext-common/contracts/acl_principal.hpp, spec 076): a
// member of AuditEvent by value, so a field added to it is a CONTRACT_VERSION bump in acl_audit.hpp

//! The client-local settings a principal may set on its own session (spec 068): rendering only -
//! a TIMESTAMPTZ shown in the server's zone is a wrong answer - and nothing that changes what a
//! statement resolves to, reads, or costs. One list for the SQL gate and the Flight door's
//! SetSessionOptions, so the two doors can never disagree about it.
bool ClientSettingAllowed(const string &name);
//! spec 107: the client's lineage context as prefix markers (`LINEAGE PARENT '..' ROOT '..' JOB '..'`), bounded
string LineageMarkers(const string &parent, const string &root_parent, const string &job);
string BoundLineage(const string &value);
//! spec 107: the lineage context a connection's own settings carry
void LineageFromContext(ClientContext &context, string &parent, string &root_parent, string &job);

//! The trace a caller's context carries (spec 069): the client-local settings `acl_correlation_id`
//! and `acl_traceparent`, which a client may SET on its own session and a door composes into the
//! prefix. Empty when unset.
void TraceFromContext(ClientContext &context, string &correlation_id, string &traceparent);
//! The `TRACE '<id>' PARENT '<tp>' ` markers for a prefix, or empty when neither is set
string TraceMarkers(const string &correlation_id, const string &traceparent);
//! A trace value as the audit keeps it (spec 069): control characters dropped, at most 128 bytes,
//! cut on a character boundary - an id names a request, it does not carry a payload
string BoundTrace(const string &value);
//! `text` cut to at most `max_bytes`, never inside a UTF-8 sequence
string TruncateUtf8(const string &text, idx_t max_bytes);
//! spec 274: the text with every byte that is no UTF-8 replaced - duckdb makes no value of such a text
string ValidUtf8(string text);
//! spec 274: acl's own words in an error's text ("" - they are not acl's): what an error says begins with them, after
//! the names of its types; anywhere else they may be a value of a client's rows
string OwnRefusal(const string &error);

//! The exec-context seam (spec 050): the ClientContext of the connection a statement is being
//! prepared on, stashed in a thread-local by a door that owns the Prepare call site (the Flight door
//! does; quack's Prepare is quack's). The rewriter reads it to resolve session temp names
//! authoritatively; unset, it falls back to temp-qualifying, which binds only against the private
//! temp catalog and can never reach a physical object. `ParserOptions` carries no context, and a
//! live catalog lookup during the statement's own parse throws - this seam is what remains.
void SetTempScanContext(ClientContext *context);
ClientContext *TempScanContext();

//! The ingest seam (spec 049; duckdb #25726 made arrow_scan's stream process-local bind input on
//! the ref, never SQL text): the door sets the factory of the DoPut it is composing on the calling
//! thread around its Prepare, and the rewriter attaches it to the composed `arrow_scan()` under the
//! INGEST prefix. Taken once - the second call, and any other thread, answers null.
void SetArrowIngestFactory(shared_ptr<TableFunctionInfo> factory);
shared_ptr<TableFunctionInfo> TakeArrowIngestFactory();
//! Whether this connection's private temp catalog holds a table of this name - a direct read of the
//! committed entries via the no-context, no-transaction DuckCatalog scan (~70ns, measured;
//! independent of attached-catalog size). Safe on the parse thread: the door holds the connection's
//! exec lock around Prepare, so nothing else runs on the connection while this reads it.
bool TempCatalogHas(ClientContext &context, const string &name);
//! spec 252: where a principal's temporary tables live in the connection's temp catalog. Beside its `main`, which is on
//! every search path of duckdb's: a name somebody else wrote never means a table of the session's. What the node makes
//! itself (a session script, `ACL NATIVE`) stays in `main`
constexpr const char *TEMP_HOME = "acl_session";
//! ... whether that schema (`main` for the other) holds a table of this name: as the open transaction sees it, else
//! the committed ones
bool TempSchemaHas(ClientContext &context, const string &schema, const string &name);
//! ... and the schema itself, made when the connection has none yet: duckdb's SQL makes no schema there. It needs no
//! transaction and belongs to none
void EnsureTempHome(ClientContext &context);
//! Every temp table name of the connection, for the metadata surfaces (spec 050): a session lists
//! its own temp objects and nobody else's - per-connection by construction.
vector<string> TempCatalogNames(ClientContext &context);
//! spec 181: each temp table of the connection with its catalog entry's oid - a table dropped and made again under
//! the same name is another entry
vector<std::pair<string, idx_t>> TempCatalogEntries(ClientContext &context);

//! `bytes` bytes from the platform's CSPRNG, hex-encoded - the ONE minter behind every credential
//! we hand a client: the session handle (spec 040), the Flight ticket id and the Flight session
//! cookie (spec 050). Refuses, rather than mints, on a build whose `std::random_device` is
//! deterministic (MinGW before GCC 9.2 - a supported target); see the definition for why the device
//! and not duckdb's own utilities. Three copies of this once existed and only one carried the guard
//! (the 2026-09-03 review).
string MintRandomHex(idx_t bytes);

//! spec 169: a view body a principal's CREATE VIEW stored before v26 - its policy reads hoisted to root CTEs (spec
//! 162, `__acl_read_<n>`) or its calls' probes kept there (spec 165, `__acl_probe_<n>`): its author's policy, read
//! with its reader's markers, and no longer probed. Refused where read, named by acl_check_catalog. spec 196: the
//! root's CTE names as duckdb's parser reads them - a literal holding the word is no such body
bool LegacyPrincipalView(const string &view_sql);

//! spec 194: one item of a narrowed read - the column's name, the item as the read writes it (`"c"` or `<expr> AS
//! "c"`), and whether it reads the column of its own name (`c`, `c AS c`: no mask, no computation)
struct ProjectionItem {
	string name;
	string sql;
	bool bare = true;
};

//! Policy for one virtual relation (table or view) under one role. The resolver picks the replacement
//! form: RENAME (subquery_form=false) swaps the name in place for a physical object - it stays a real
//! table, so it is writable; SUBQUERY (subquery_form=true) wraps a SELECT - projection with computed
//! columns / masks, an RLS predicate, or a full view SQL - and is read-only by construction (you cannot
//! write through a subquery). Claim values are baked in for either RLS or view/computed SQL.
struct TablePolicy {
	bool subquery_form = true; // true: wrap a SELECT (read-only); false: rename in place (writable)
	string phys;               // physical relation reference, e.g. "phys.main.orders_physical"
	string canonical;          // spec 107: the virtual object the name resolved to, `vcat.vname` (catalog store)
	//! the select items (SUBQUERY), e.g. `"id"`, `NULL AS "ssn"`, `amount*2 AS "total"` - each with its name
	vector<ProjectionItem> projection;
	//! the items as a SELECT list
	string ProjectionSql() const;
	string rls; // predicate template (SUBQUERY); may contain acl_claim('<name>'); empty = none
	//! spec 156: the grants narrowed the object's declared columns to none - an empty `projection` alone means "every
	//! column" (a row-only grant), so the read refuses on this, never on an empty list beside an RLS
	bool exposes_nothing = false;
	//! Whether some part of `rls` was never bound against this object (spec 027): the object did not
	//! exist where the predicate was written, so nothing judged what its names refer to. Harmless on a
	//! read - the binder decides - but a write with a second relation in scope must not inject a
	//! subquery whose free names could resolve against the source instead of the target (spec 020).
	bool rls_unchecked = false;
	string query; // full SELECT template for a view (SUBQUERY; replaces phys/projection/rls)
	//! spec 169: a principal's view as written, its relations qualified to canonical virtual keys - rewritten under
	//! the reader's grants where it is read, the rewrite then standing in `query`; empty = an operator's view
	string invoker_query;
	//! spec 169 / 196: what the grants wrapped the view's shape (its author's resolution, `query` as stored) in - the
	//! text before and after it; the reader's rewrite of `invoker_query` goes between them
	string invoker_before;
	string invoker_after;
	//! spec 167: the versions of a time-travel table the roles' grants admit - the stored clause (`ANY` every version,
	//! `CURRENT`, `AT (…)`, `BETWEEN … AND …`, acl_versions.hpp; '' - nothing stated, a driver, the memory store - is
	//! `CURRENT`, spec 168); `versions_differ` when the roles' clauses differ, which refuses the read (never one role's
	//! clause over another's)
	string versions;
	bool versions_differ = false;
	//! The object is a virtual view (its SQL is its definition). Never read off `query`, which a grant's column list
	//! sets on a table with no declared columns too (review 145: DROP left the physical table, RENAME refused it)
	bool is_view = false;
	//! How a grant narrows a *table function's* result (spec 038). The function's returns cannot be
	//! known without calling it, so the narrowing is expressed as SQL the engine resolves while it
	//! binds: masks in an inner `REPLACE` (which errors when the column is not there) and the listed
	//! names in an outer `COLUMNS(lambda …)` (which keeps what matches and ignores what does not).
	//! Wraps the call, which appears in it as the placeholder `"__acl_inner"`. Empty = no projection.
	string wrap_sql;
	//! spec 147, 158: a table function grant's united columns (the test and the masks), the ones wrap_sql is written
	//! from - what a listing narrows the function's declared columns by, without binding wrap_sql
	acl_detail::RoleColumns granted_columns;
	bool granted_restricts = false;
	case_insensitive_set_t caps; // {"select","insert","update","delete","merge"}
	//! Column renames of a writable (alias-form) relation: virtual name -> physical name. Renaming is
	//! not a restriction, so it does not force the read-only subquery form: reads go through
	//! `SELECT * RENAME (...)` (by name, so a new physical column can never shift an alias) and writes
	//! map the names back (spec 010). A restricting projection stays subquery-form and read-only.
	vector<std::pair<string, string>> renames;

	// --- grant-level policy (spec 011): a grant narrows an object without redefining it ------------
	//! Whether DML may target this relation. Independent of `subquery_form` since spec 011: a grant's
	//! predicate and injected values force the read-only *shape* on reads, while writes still go to
	//! the physical table with the predicate AND-ed in and the values assigned.
	bool writable = false;
	//! Found through a live schema alias (which claims every name under it), not a stored object
	bool from_schema_alias = false;
	//! spec 145: a DML target's RETURNING reads - refused when the principal may not read the object, or a role whose
	//! policy the verb unites may not read it (then the verb's policy may be wider than the read's); empty = it may
	string returning_refused;
	//! spec 145: every grant row the capability's policy unites also holds `select` - the policy is no wider than
	//! the read's (fewer predicates OR-ed, fewer lists united)
	bool capability_rows_read = true;
	//! Columns a grant assigns on writes: physical column name -> value template (claims/constants
	//! only). On INSERT the value is added when absent and overridden when supplied; on UPDATE a SET
	//! of the column is overridden - so a row cannot be written outside the grant's slice.
	vector<std::pair<string, string>> injections;
	//! The physical columns a grant allows to be written; empty = unrestricted. Writing anything else
	//! is refused rather than silently dropped.
	case_insensitive_set_t write_columns;
	//! The same columns under the names the principal knows them by, in the order the object is
	//! published in (spec 042). duckdb matches an INSERT that names no columns by *position* against
	//! the table's full width and never by name, while a client counts the columns spec 035 published
	//! - so the list has to be supplied, or the client is counting columns it was never shown.
	vector<string> write_order;
	//! What a DML statement's own expressions (SET, WHERE, ON) may read of the target, physical
	//! names: empty = everything (no column policy). A column outside it is refused there exactly as
	//! it is absent from a read; a masked column (`injections`) is read as its mask - a write statement is
	//! never a way back to what a read hides.
	case_insensitive_set_t visible_columns;
	//! spec 158: the columns are narrowed by what is left out, not by what is listed - an object read live (no list of
	//! its own) under a grant's `* EXCLUDE (…)` or masks: every physical column but `excluded_columns` may be read and
	//! written (`visible_columns` / `write_columns` are then empty); the masked ones are `injections`
	bool columns_excluded = false;
	case_insensitive_set_t excluded_columns;
	//! spec 158 stage 2: a read of an object whose list holds a star that does not bind when two of its columns share
	//! a name - the rewriter binds it alone before the statement runs (spec 157 / 159's guards)
	string distinct_guard;
	//! spec 172: what an INSERT / an UPDATE of the object sets by itself - (physical column, expression), its column
	//! references physical names and `new.<physical>` the value the write gives that column
	vector<std::pair<string, string>> on_insert;
	vector<std::pair<string, string>> on_update;

	//! Whether a column policy narrows what a DML statement reads or writes
	bool ColumnsNarrowed() const {
		return columns_excluded || !visible_columns.empty();
	}
	bool WritesNarrowed() const {
		return columns_excluded || !write_columns.empty();
	}
	//! Whether a DML statement may read physical column `name` (as stored or masked - a mask is `injections`)
	bool Readable(const string &name) const {
		return columns_excluded ? !excluded_columns.count(name) : visible_columns.count(name) > 0;
	}
	//! Whether a write may name physical column `name` (a masked one is assigned its mask, never the client's value)
	bool Writable(const string &name) const {
		if (!columns_excluded) {
			return write_columns.empty() || write_columns.count(name) > 0;
		}
		return !excluded_columns.count(
		    name); // a masked one is written its mask (`injections`), never the client's value
	}
	//! spec 099: source columns read as another type - physical column name -> the exposed type's
	//! spelling (an extension alias as its base type, an ENUM as VARCHAR). Cast where the source is
	//! read, so a mask, a predicate and the listing all see the exposed type; writes keep `phys`.
	vector<std::pair<string, string>> casts;

	//! What a read selects from, with its row filter: ` FROM phys [WHERE rls]`, or - with casts -
	//! ` FROM (SELECT * REPLACE (CAST(c AS t) AS c, ...) FROM phys [WHERE rls]) AS <phys's own name>`.
	//! The cast sits right above the filter: a predicate reads the physical values (an ENUM's order is
	//! its labels' positions, a VARCHAR's is lexical), the projection and the masks the exposed ones.
	//! duckdb pushes a filter through the cast into the scan (measured, spec 099 §3a).
	string ReadFrom() const;
	//! `* REPLACE (CAST(c AS t) AS c, ...)` - the select list that exposes `casts`
	static string CastItems(const vector<std::pair<string, string>> &casts);
	//! spec 189: what a cached copy holds, roughly - its weight in duckdb's object cache
	idx_t EstimatedBytes() const;
};

//! Where a principal's DDL lands (spec 016): the virtual schema the written name belongs to, the
//! physical schema its grant creates in, and whether the catalog needs a record for what is made.
struct DdlTarget {
	string vcat;        // the virtual catalog
	string vname;       // spec 113: the object's name inside it (`schema.name`), whatever the name written
	string schema_path; // the virtual schema inside it
	string phys_schema; // `db.schema` the object is created in / dropped from
	bool needs_record;  // an expansion shows only its records, so a new object needs one
	bool virtual_only;  // the role may register existing objects, never create them
	string origin;      // the expansion's source, stamped on the record so REFRESH owns it too
};

//! One row set of the introspection surface (spec 010 part 3): the shape follows the active source,
//! so a listing never has to declare a schema of its own.
struct IntrospectionRows {
	vector<string> names;
	vector<LogicalType> types;
	vector<vector<Value>> rows;
};

//! What a principal may do with the ACL itself (spec 009). NONE is the default: the ACL is managed
//! by the gateway, not by the roles it serves.
//! wingdi.h (windows.h, reached through httplib and gRPC on Windows) defines PASSTHROUGH as a GDI
//! escape code; where it got in before this header, the macro would turn the enumerator into a
//! number (the 2026-09-04 windows_amd64 distribution build). The embed shim leaves GDI out
//! (NOGDI); this covers every other include order.
#ifdef PASSTHROUGH
#undef PASSTHROUGH
#endif
//! The built-in administration bundles (spec 117) - fixed sets of the `platform` catalog's objects,
//! held as a SET (a role holds several): there is no order between them, so no site may compare two
//! (the linear `NONE < OBSERVE < MANAGE < PASSTHROUGH` of spec 097 is gone). OBSERVE reads the node
//! views (and the load report / metrics, spec 097); OPERATE (spec 118) is observe + the node's runtime
//! (sessions, drain / resume); CLUSTER (spec 118) is operate + the cluster profile and its drift; POLICY reads the
//! policy views and calls every policy function but the admin grants; PASSTHROUGH is everything - `ACL NATIVE`, grants
//! on `platform` and the bundles. MANAGE is the name spec 009 wrote: a global row reads as POLICY + OBSERVE, a row
//! scoped to a catalog as that catalog's administration.
enum class AdminScope : uint8_t { OBSERVE, OPERATE, CLUSTER, POLICY, MANAGE, PASSTHROUGH };

//! Parse/print the scope names used by the admin functions, the grammar and the policy source
AdminScope ParseAdminScope(const string &scope);
//! The read path's parse (spec 097): a scope this build does not know is no scope, never an error - so
//! a scope a later build writes cannot break an older one inside the schema window (spec 094)
bool TryParseAdminScope(const string &scope, AdminScope &out);
const char *AdminScopeName(AdminScope scope);
//! spec 125: the scopes `GRANT ADMIN` takes on this node, in the order a picker shows them (console_info)
vector<string> GrantableAdminScopes();
//! spec 126: a scope a linked module brings (the platform part's `cluster`), registered at load
void RegisterAdminScope(AdminScope scope);

//! duckdb answers "what is in this catalog?" three ways - a table function, a view of the same name
//! and `information_schema` - and under a principal all three are replaced by a listing of the
//! principal's own catalog (spec 010 part 3). Returns the surface a written name maps to, or nullptr.
//! The names are reserved: a virtual object may not take one, or it would be listed but unreachable.
const char *MetadataSurfaceOf(const string &name);

//! Whether a column list renames and nothing else - every entry is `virtual = <plain column>`. Such a
//! list keeps a relation in the writable alias form; anything else (a mask, a computed column) makes
//! it a read-only subquery. Since spec 029 both restrict alike, so this decides writability only -
//! and it is shared, because ADD and ALTER giving the same list two different forms is a bug.
bool RenameOnlyColumns(const vector<std::pair<string, string>> &columns);
//! spec 150 4a: `text` is one column reference of one part, as duckdb's parser reads it
bool PlainColumnName(const string &text);

//! Parsed template prototypes. On a hit it returns a fresh Copy() of the prototype (so the caller may bake markers
//! into the copy); on a miss it parses via `parse`, keeps the prototype, and copies. Keyed by the exact template
//! text, so a re-registered policy is a new key. Spec 189: kept in the instance's object cache under `type`,
//! weighed into the buffer pool (an AST is some times its text) and evicted by it; no instance = parsed each time.
template <class T>
struct TemplateCache {
	explicit TemplateCache(const char *type_p) : type(type_p) {
	}
	const char *type;

	unique_ptr<T> GetCopy(DatabaseInstance *db, const string &key, const std::function<unique_ptr<T>()> &parse) {
		if (db) {
			if (auto kept = PoolCacheGet<T>(db->GetObjectCache(), type, key)) {
				return kept->Copy();
			}
		}
		auto prototype = parse(); // may throw on a malformed template; nothing is kept then
		auto copy = prototype->Copy();
		if (db) {
			PoolCachePut<T>(db->GetObjectCache(), type, key, shared_ptr<const T>(std::move(prototype)),
			                TextBytes(key) + key.size() * 16 + 512);
		}
		return copy;
	}
};

namespace acl_detail {
//! spec 224 B: what a level statement over `information_schema.tables` asks for - one catalog and at most one schema
//! (as shown), a bound on the name and a prefix of it, and how many rows (LIMIT + OFFSET): the page its ORDER BY and
//! LIMIT cut. Every value is a constant the statement wrote
struct ListingPage {
	string catalog;
	bool has_schema = false;
	string schema;
	//! `table_name > bound` (`>=` when inclusive)
	bool has_bound = false;
	bool inclusive = false;
	string bound;
	//! `table_name LIKE 'prefix%'`
	bool has_prefix = false;
	string prefix;
	idx_t count = 0;
};

//! spec 119: what a metadata query asks about - the constant conjuncts of the WHERE above a substituted
//! surface on its catalog / schema / name columns (`=`, `IN`, a LIKE with no wildcard). Each list holds the
//! names as shown, folded; empty = not narrowed. A narrowing only selects which physical sources are read -
//! the WHERE stays as written, so it never changes an answer
struct ListingScope {
	vector<string> catalogs, schemas, tables;
	//! spec 121: the keys / references surfaces name objects by key (`raw.eu.events`, `customers`) - the backend
	//! adds a reference's other ends and reads their schemas and tables
	vector<string> objects;
	//! spec 224 B: a level statement's page - the producers that narrow by `tables` walk it when they run (once an
	//! execution) and narrow by its names; the rest read `catalogs` / `schemas` alone, a superset
	shared_ptr<const ListingPage> page;
	//! spec 249: the SQL names neither the roles nor the scope - its producers take them from the run (ListingRun), so
	//! one prepared statement answers whoever asks. What is here still shapes the SQL
	bool of_run = false;
	bool Empty() const {
		return catalogs.empty() && schemas.empty() && tables.empty() && objects.empty();
	}
};

struct CatalogBackend; // catalog-DB policy backend (spec 006), declared in acl_policy_catalog.hpp
} // namespace acl_detail
using acl_detail::ListingPage;
using acl_detail::ListingScope;

//! Per-database policy store: the seam the rewriter and the admin functions talk to. Two backends:
//! the in-memory maps below (default; dev/tests) and, once acl_use_db() ran, the catalog backend
//! (spec 006) reading policy from an ATTACHed database in standard duckdb dialect. Owned by
//! AclParserInfo (reached from the parser override) and shared with the admin setup functions via
//! ScalarFunctionInfo - no process-global state, so DB instances stay isolated.
//! spec 085: what a session's resource groups allow, resolved once when it opens. An unset limit (an
//! invalid optional_idx) means the node's setting applies. Across a principal's groups each limit
//! takes the most generous value (0 = unlimited / off wins where 0 means that); `max_sessions` is
//! charged to the one group that allows the most.
struct ResourceLimits {
	vector<string> groups; // every group the principal's roles are in, sorted
	string charged;        // the group this session counts against ('' = none limits it)
	idx_t charged_max = 0; // that group's max_sessions
	optional_idx window_start;
	optional_idx window_max;
	optional_idx batch_bytes;
	optional_idx max_result_rows;
	int64_t queue_priority = 0;
	//! spec 096: whether this node serves the principal (its resource group), and if not, why - a
	//! sentence safe for the client and the front (group names only)
	bool admitted = true;
	string refusal;
};

//! spec 181: one script a session runs when it opens - its layer (group | role | grant), whose it is, the SQL as the
//! administrator wrote it, and what a failure does (ON ERROR FAIL SESSION, the default, or CONTINUE)
struct SessionScript {
	string level;
	string group; // level group or grant
	string role;  // level role or grant
	string sql;
	bool fail_session = true;
	//! spec 212: a user context script - run on a call's connection in the user's context (ON ERROR FAIL CALL fails
	//! the call), not on the session's
	bool call = false;
};

//! The limits a resource group states, as written (spec 085): the names a group may carry
static constexpr const char *RESOURCE_LIMIT_NAMES[] = {"window_start",    "window_max",     "batch_bytes",
                                                       "max_result_rows", "queue_priority", "max_sessions"};

//! spec 146: one pair of a principal's roles whose union shows cells neither reads - B's columns on A's rows
struct UnionWidening {
	string role_a;          // whose rows (the first role holding that filter)
	string role_b;          // whose columns
	vector<string> columns; // items of B as listed; `*` = beyond the lists read on A's rows
	//! how many pairs an event names; past it, "and more" (the reason is cut at 512 bytes anyway)
	static constexpr idx_t REPORTED = 16;
	//! spec 167: the item of a pair where B reads every version of a time-travel table and A a limited one
	static constexpr const char *EVERY_VERSION = "\x01every version";
};

//! spec 155: the statements decided for a principal (not NATIVE, not the anonymous operator) on this instance, by the
//! hash of the text each executes under - recorded where the override decides, read by every connection's QueryEnd:
//! a gateway parses on one connection and runs on another, a prepared statement runs long after its note is gone.
//! With each, what its error may say: the virtual leaf for each physical leaf its rewrite put in, and the parts of
//! the virtual objects it names. Bounded, the least recently used forgotten first.
//! spec 211: the extra-info key a failure of the policy store carries its class in (StoreFailed,
//! acl_policy_catalog.cpp)
constexpr const char *POLICY_STORE_CLASS = "acl_store_class";

//! spec 249: this thread's reads of a policy store and the time it waited for them, another statement's load of the
//! same key included - a decision takes the difference
struct PolicyReads {
	int64_t reads;
	int64_t us;
};
PolicyReads PolicyReadClock();

//! spec 211: the text a principal is told in place of `error` when it is the policy store's ("acl catalog: …" - the
//! store's host, its tables, the SQL acl sent, the backend's own words: the operator's, in the audit's reason) - its
//! class alone; "" when it is not
string PolicyStoreRefusal(const ErrorData &error);

struct PrincipalText {
	vector<std::pair<string, string>> renamed;
	vector<string> lazy_sources;  // spec 177: the lazy sources it reads - attached again before it runs
	vector<string> object_parts;  // folded: every part of the objects it resolved
	vector<string> target_leaves; // folded: the name a CREATE / DROP / temp offers - said back as a table's only
	//! spec 190: what the registry keeps for it, roughly - its texts, and the entry's own nodes
	idx_t Bytes() const {
		idx_t bytes = sizeof(PrincipalText) + 96;
		for (auto &pair : renamed) {
			bytes += 2 * sizeof(string) + pair.first.size() + pair.second.size();
		}
		for (auto *list : {&lazy_sources, &object_parts, &target_leaves}) {
			for (auto &text : *list) {
				bytes += sizeof(string) + text.size();
			}
		}
		return bytes;
	}
};

//! Spec 190: both registries below are counted in the buffer pool (`pool`, tag EXTENSION) and bounded in bytes by
//! their own rule - the pool never evicts them: a guard forgotten refuses its statement, a text forgotten leaves an
//! error unscrubbed
class PrincipalTextRegistry {
public:
	void Note(uint64_t hash, PrincipalText text) {
		auto weight = text.Bytes();
		lock_guard<mutex> guard(lock);
		auto found = texts.find(hash);
		if (found != texts.end()) {
			Forget(found);
		}
		order.push_back(hash);
		texts.emplace(hash, Entry {std::move(text), weight, std::prev(order.end())});
		bytes += weight;
		pool.Add(weight);
		while (order.size() > CAPACITY || (bytes > MAX_BYTES && order.size() > 1)) {
			Forget(texts.find(order.front()));
		}
	}
	bool Find(uint64_t hash, PrincipalText &out) {
		lock_guard<mutex> guard(lock);
		auto found = texts.find(hash);
		if (found == texts.end()) {
			return false;
		}
		order.splice(order.end(), order, found->second.position); // used: the last to be forgotten
		out = found->second.text;
		return true;
	}
	PoolHeld pool;

private:
	struct Entry {
		PrincipalText text;
		idx_t bytes;
		std::list<uint64_t>::iterator position;
	};
	void Forget(std::unordered_map<uint64_t, Entry>::iterator entry) {
		bytes -= entry->second.bytes;
		pool.Release(entry->second.bytes);
		order.erase(entry->second.position);
		texts.erase(entry);
	}
	static constexpr idx_t CAPACITY = 65536;
	static constexpr idx_t MAX_BYTES = 64 * 1024 * 1024; // spec 190: a text's parts are a statement's names
	mutex lock;
	idx_t bytes = 0;
	std::list<uint64_t> order;
	std::unordered_map<uint64_t, Entry> texts;
};

//! spec 157 / 159 / 196: a read a statement binds alone before it is optimized. `NAMES_ONLY` (spec 164, a call's
//! probe) refuses only a name it cannot resolve; `DISTINCT` (spec 158 stage 2, a star list's names) refuses a name read
//! twice, naming `object`
struct GuardRead {
	//! HAS_COLUMN / NO_COLUMN (spec 265): `sql` reads one name of a write's target - it binds, or it finds no column
	enum class Kind : uint8_t { READ, NAMES_ONLY, DISTINCT, HAS_COLUMN, NO_COLUMN };
	Kind kind = Kind::READ;
	string object;
	string sql;
};

//! spec 157 / 159: the policy reads a principal's statements bind alone first, each by the hash of what it is
//! (WriteGuardKey) - the keys the rewriter puts at the end of the statement's text (WriteGuardMarker), so every
//! execution finds them, whichever connection runs it; a key no longer here refuses (WriteGuardPreOptimize)
class WriteGuardRegistry {
public:
	void Note(const string &key, const GuardRead &read) {
		lock_guard<mutex> guard(lock);
		auto found = entries.find(key);
		if (found != entries.end()) {
			order.splice(order.end(), order, found->second.second);
			return;
		}
		order.push_back(key);
		entries.emplace(key, std::make_pair(read, std::prev(order.end())));
		auto weight = Weight(key, read);
		bytes += weight;
		pool.Add(weight);
		while (order.size() > CAPACITY || (bytes > MAX_BYTES && order.size() > 1)) {
			auto oldest = entries.find(order.front());
			weight = Weight(oldest->first, oldest->second.first);
			bytes -= weight;
			pool.Release(weight);
			entries.erase(oldest);
			order.pop_front();
		}
	}
	bool Find(const string &key, GuardRead &out) {
		lock_guard<mutex> guard(lock);
		auto found = entries.find(key);
		if (found == entries.end()) {
			return false;
		}
		order.splice(order.end(), order, found->second.second);
		out = found->second.first;
		return true;
	}
	PoolHeld pool;

private:
	//! spec 190: the read's texts and its key, twice (the map's and the order's), and the nodes
	static idx_t Weight(const string &key, const GuardRead &read) {
		return 4 * sizeof(string) + 2 * key.size() + read.object.size() + read.sql.size() + 96;
	}
	static constexpr idx_t CAPACITY = 65536;
	static constexpr idx_t MAX_BYTES = 64 * 1024 * 1024; // a read's text carries a call's constants
	mutex lock;
	idx_t bytes = 0;
	std::list<string> order;
	std::unordered_map<string, std::pair<GuardRead, std::list<string>::iterator>> entries;
};

struct PolicyStore {
	mutex lock;
	// role -> virtual name -> policy (tables and views share one namespace)
	case_insensitive_map_t<case_insensitive_map_t<TablePolicy>> tables;
	// role -> virtual table-function name -> policy (a separate namespace from relations)
	case_insensitive_map_t<case_insensitive_map_t<TablePolicy>> table_functions;
	// role -> virtual scalar-function name -> policy (subquery_form=true: expr macro; false: alias)
	case_insensitive_map_t<case_insensitive_map_t<TablePolicy>> scalar_functions;
	// token -> principal (the dev stub; a JWT-shaped token takes the real verification path instead)
	case_insensitive_map_t<Principal> tokens;
	//! Served sessions (spec 040): a door verifies a token once and every statement afterwards carries
	//! the handle instead. Handles are cryptographically random and case-sensitive, so this is a plain
	//! map. In-memory and per-instance for now; the shared backends a cluster needs come later.
	struct Session {
		Principal principal;
		//! A short, NON-secret id for the ops surface (spec 050): the handle is a bearer credential and
		//! must never appear in a listing or a log, so acl_sessions()/acl_session_kill() speak this
		//! instead. It authenticates nothing - only the handle/cookie can act as the session.
		string id;
		int64_t expires_at = 0; // seconds since the epoch; 0 = the token carried none (the dev stub)
		//! When it was last opened or resolved (spec 044). `exp` bounds a credential and says nothing
		//! about whether anyone is still there; a door sees connections that simply stop, so this is
		//! what ends them.
		int64_t last_used = 0;
		//! Which door opened it (spec 069: on every event about it) and when - the close event's duration
		string door;
		int64_t opened_at = 0;
		//! spec 229: the `exp` of the last token announced to the session observers after the opening one's (0 =
		//! none yet). It judges nothing: the session ends as `expires_at` says
		int64_t renewed_until = 0;
		//! The session's own audit level (spec 069): -1 inherits the instance's; set by the door's
		//! SessionPolicy at open or by the operator afterwards, never by the principal
		int8_t audit_level = -1;
		//! Which of the two set it, so `acl_sessions()` can say where the level in force came from
		//! (spec 069 addendum): an operator's `acl_session_audit_level` outranks the policy's answer
		//! (C6), and an operator debugging a node needs to see that it did.
		bool level_from_operator = false;
		//! spec 074 slice 3: the operator's profile level for this session (-1 none): outranks the
		//! registered policy's answer and the instance's level, read by whoever runs the session's
		//! next statement; set by `acl_session_profile`, never by the principal
		int8_t profile_override = -1;
		//! The trace the client SET on its session (spec 069): kept here, not only on the connection,
		//! because the prefix is composed wherever the door evaluates it - quack's authorization runs
		//! on a connection of the server's, not the client's
		string correlation_id;
		string traceparent;
		//! spec 107: the lineage context the client SET on its session (acl_lineage_parent / _root_parent
		//! / _job), composed into the prefix the same way as the trace
		string lineage_parent;
		string lineage_root_parent;
		string lineage_job;
		//! spec 114: the default catalog / schema the client chose with `USE` (empty = the role's MAIN
		//! catalog / the catalog's root)
		string use_catalog;
		string use_schema;
		//! spec 120.3: the role an administrator views the catalog as (empty = none) - the session's statements
		//! are rewritten as that role and read metadata only; set by `SET SESSION VIEW AS ROLE`, never by a role
		string view_as;
		//! A door's per-call session (a Flight call without the cookie, spec 050): it ends with the call, so a mode
		//! set on it would end there too - `SET SESSION VIEW AS` is refused on one (120.3 addendum)
		bool per_call = false;
		//! The door's calls declare the mode (x-acl-view-as): a SET / RESET on the session would race the
		//! declaration of the next call, so it is refused (120.3 addendum)
		bool declared_view_as = false;
		//! The stream the session's last rewritten statement drained (spec 042, judged on the AST), for
		//! the door's completion hook to tell a load's outcome from any other statement's (spec 069);
		//! taken once. spec 196: with the hash of the text it was decided in - the completed text's must match
		string drain_stream;
		uint64_t drain_text_hash = 0;
		//! spec 273: a native user's session - which key of the user it was opened under (0 = another's session), and
		//! when that was last compared with the user's key of now (JudgeNativeSession)
		uint64_t native_key = 0;
		int64_t native_judged_at = 0;
		//! spec 085: what its resource groups allow, resolved at open
		ResourceLimits limits;
		//! spec 222: traced until (unix microseconds; 0 = not traced) - set by `SET SESSION TRACE`, only for a
		//! principal holding the trace capability
		int64_t trace_until_us = 0;
		//! spec 223: a pool's record of one of its users (an acting session) - the pool session's handle; empty for
		//! every other session. It has no connection of its own: the pool's runs the user's statement
		string acting_for;
		//! spec 223: a pool session's records of its users, by "<issuer>\x1f<subject>" - their handles
		unordered_map<string, string> acting;
	};
	unordered_map<string, Session> sessions;
	//! spec 223: how many of `sessions` are records of a pool's users - they hold no seat (acl_max_sessions)
	idx_t acting_records = 0;
	//! The audit pipeline of this instance (spec 069); set at load, before anything serves
	shared_ptr<AuditPipeline> audit;
	//! spec 107: the lineage worker - what a decided statement read and wrote, off its path
	shared_ptr<LineageWorker> lineage_worker;
	//! The instance, set at load (spec 082): what the parse path reads the attached catalogs from
	weak_ptr<DatabaseInstance> instance;
	std::mutex listings_lock;
	weak_ptr<ListingPool> listings; // spec 249: Listings()
	//! The audit registry the pipeline drains and the doors register their gauges on (spec 069):
	//! the instance's shared one, or a private one when the shared one was stamped with another
	//! contract version (AuditHooks::Reach). Set at load before the doors register.
	shared_ptr<AuditHooks> hooks;
	//! spec 080: the line producing quack statements wait in (spec 187: for room in the pool)
	StreamBudget stream_budget;
	//! spec 247: the line the statements of both doors wait in for memory
	MemoryLine memory_line;
	//! spec 259: what the node does short of memory - what the guard says, the statements it may end, its thread
	NodeMemoryState node_memory;
	MemoryPlaces memory_places;
	shared_ptr<MemoryGuardThread> memory_guard;
	//! spec 250: the statements the TDS doors run, and the doors (acl_tds_door.hpp). Null in a build without them
	shared_ptr<TdsRuns> tds_runs;
	//! spec 187: the bytes the node's quack streams hold in duckdb's pool; shared with every batch that
	//! holds some, so a batch freed after the store still gives its bytes back to the pool's account
	shared_ptr<StreamPool> stream_pool = make_shared_ptr<StreamPool>();
	//! spec 188: the bytes the Flight ingests' received batches hold in the pool; shared with each batch, which may be
	//! released after the store
	shared_ptr<PoolCount> ingest_pool = make_shared_ptr<PoolCount>();
	//! spec 079: quack clients between the seat check and their connection (AclQuackSeatClaim)
	mutex quack_seat_lock;
	idx_t quack_seats_claimed = 0;
	//! spec 107: the `x-openlineage-*` headers each quack connection's requests carry (an http
	//! secret's EXTRA_HTTP_HEADERS: the same on every request), by quack connection id - read by the
	//! authorization callback, which may run on any of the instance's threads. Ended with the connection.
	mutex quack_lineage_lock;
	unordered_map<string, std::array<string, 3>> quack_lineage; // parent, root_parent, job
	//! spec 096 addendum: the groups that serve a principal a quack CONNECT was refused for by placement, by the
	//! connection id it was refused under - noted by the authentication callback (any thread), taken at once by
	//! the CONNECT handler for its answer (x-acl-resource-groups)
	mutex quack_placement_lock;
	unordered_map<string, string> quack_placements;
	//! spec 112 §9: the lineage identity the operator declared per attached source (alias ->
	//! `<scheme>://<host:port>[/<prefix>]`): acl_lineage_source / ATTACH … LINEAGE. Tied to the
	//! attachment it was declared for (one declared before the ATTACH, to the first it meets): after a
	//! DETACH, or a new ATTACH under the alias, it says nothing and is dropped
	struct LineageSourceIdentity {
		string identity;
		bool bound = false;
		weak_ptr<AttachedDatabase> attached;
	};
	mutex lineage_sources_lock;
	case_insensitive_map_t<LineageSourceIdentity> lineage_sources;
	//! spec 109: the connections whose malformed parent was already reported (once each)
	std::unordered_set<string> quack_lineage_reported;
	//! spec 078: the session opens and closes, delivered to acl_connection.hpp's observers
	SessionNotifier session_notices;
	//! spec 207: the open connections of calls in the user's context
	UserCallRegistry user_calls;
	//! spec 204: the ids of the traces acl makes - the instance's, seeded from the OS (`random_device` per statement
	//! cost two opens of it on the query path; a client's engine follows its `setseed`); its own lock
	RandomEngine trace_ids;
	//! Declared BEFORE a method's lock_guard, so its destructor runs after the lock is released: the
	//! closes the method queued are delivered outside the store's lock.
	struct DeliverSessionNotices {
		explicit DeliverSessionNotices(SessionNotifier &notices_p) : notices(notices_p) {
		}
		~DeliverSessionNotices() {
			try {
				notices.Flush();
			} catch (...) {
				// may run while an exception unwinds (acl_session_open rethrows): never a second one
			}
		}
		SessionNotifier &notices;
	};
	//! A door's own connection id -> our handle (spec 041). quack hands its `session_id` to the
	//! authentication callback and the same value as `connection_id` on every later message, so this
	//! is what turns "which connection is this" into "which principal is this" without the door ever
	//! holding one.
	unordered_map<string, string> session_bindings;
	//! spec 120.3 addendum: the door ids (a Flight cookie) whose session ended while it viewed the catalog as a
	//! role, and when. Such an id is never seated again (SessionViewAsEnded): a door re-seats a known cookie
	//! with a fresh session, which would carry the client's connection on as the viewer under a
	//! view-as label. Swept a day after.
	unordered_map<string, int64_t> view_as_ended;
	//! Whether a door of ours is serving on this instance (spec 043); see SetDoorOpen. Atomic, not
	//! under `lock`: the parser override reads it on every unprefixed statement of the process.
	std::atomic<bool> door_open {false};
	//! Drain (spec 066): while set, SessionOpen seats nobody new; established sessions keep working.
	//! Atomic rather than under `lock`: the doors read it on paths that must not contend with the
	//! session map, and a flag flip needs no invariant with anything else.
	std::atomic<bool> draining {false};
	//! spec 140: the served doors' certificates, as their watchers last saw them, by door uri - the load
	//! report's `certificates`. Its own lock: a watcher's thread writes it, never with `lock` held.
	mutable std::mutex door_certificates_lock;
	std::map<string, DoorCertificateStatus> door_certificates;
	//! When sessions were last swept (spec 044), so the automatic sweep inside SessionOpen runs at most
	//! once a minute rather than on every arrival.
	int64_t last_sweep = 0;
	//! spec 095: issuers, clients and role mappings in memory mode - immutable once built; a writer
	//! copies, edits, validates and swaps under identity_write_lock (EditIdentity)
	shared_ptr<const IdentityModel> memory_identity;
	mutex identity_write_lock;
	//! spec 095: the last resolved connection of each issuer / client that reads one from a secret,
	//! as a fingerprint - a change made in the secrets service is a `connection_changed` policy event
	case_insensitive_map_t<string> connection_fingerprints; // guarded by `lock`
	// role -> its global administration bundles (spec 009 / 117); per-catalog manage lives in the
	// catalog grant
	case_insensitive_map_t<std::set<string>> admin_scopes;
	//! spec 117: point grants on the `platform` catalog's objects, memory mode (role, kind, object)
	struct PlatformGrantRow {
		string role;
		string object;
		string kind; // view | function
		bool allowed = true;
	};
	vector<PlatformGrantRow> platform_grants;
	// role -> default claims (used by the ROLE form, which carries no token)
	case_insensitive_map_t<case_insensitive_map_t<string>> role_claims;
	//! What a document location last yielded - an issuer's discovery document or its JWKS (specs 023,
	//! 095), keyed by location and how it is read (spec 225). Reading is the whole mechanism: a TTL says when to read
	//! again, and a bounded staleness says how long a failed read may be survived.
	struct JwksEntry {
		string uri;    // the location
		string issuer; // the issuer that read it last - what acl_jwks_cache() and acl_jwks_refresh() name
		shared_ptr<const string> document; // null = none at hand
		int64_t fetched_at = 0;            // seconds since epoch of the last successful read; 0 = never
		int64_t tried_at = 0;              // last attempt, successful or not - the floor under retries
		string error;
		bool refused = false; // `error` is acl_jwks_locations', and nothing was read
	};
	//! By the location as it is written: a path's letter case tells one document from another
	unordered_map<string, JwksEntry> jwks_cache;
	//! spec 273: the locations being read now (one read each), and that one of them ended. Under `lock`
	unordered_set<string> jwks_reading;
	std::condition_variable jwks_read;
	//! spec 279: the issuers whose discovery a door reads now, one read each (DiscoverEndpointsCached)
	mutex discovery_lock;
	unordered_set<string> discovery_reading;
	std::condition_variable discovery_read;
	//! spec 072: what a principal may call in memory mode - the shipped categories and their auto
	//! grants, edited by the legacy acl_deny_function / acl_allow_function and the category admin
	//! functions. Immutable once built; a writer copies, edits and swaps (EditMemoryFunctions).
	shared_ptr<const FunctionCategoryModel> memory_functions;
	//! spec 072: decisions cached per role signature and name as written, against the model they
	//! were made with - a policy change swaps the model, and every cached decision goes with it
	struct FunctionDecisionCache {
		static constexpr idx_t CAPACITY = 4096;
		//! spec 272: a longer key (the role set and the name as the client wrote it) is decided each time, never kept
		static constexpr idx_t MAX_KEY_BYTES = 16384;
		shared_ptr<const FunctionCategoryModel> model;
		std::unordered_map<string, FunctionDecision> decisions;
	};
	FunctionDecisionCache function_decisions; // guarded by `lock`
	// parsed rewrite-template prototypes, so a template is parsed once and only copied per request
	TemplateCache<QueryNode> select_cache {"acl_select_template"};    // relation / table-function subquery templates
	TemplateCache<ParsedExpression> expr_cache {"acl_expr_template"}; // scalar macro templates
	// catalog backend (spec 006); present after acl_use_db()
	unique_ptr<acl_detail::CatalogBackend> catalog;

	// ctor/dtor out of line: the inline-defaulted versions would need ~CatalogBackend, incomplete here
	PolicyStore();
	~PolicyStore();

	//! Switch to the catalog backend: read policy from schema `schema` of the ATTACHed database
	//! `db_name` (standard duckdb dialect only). init=true creates/migrates the managed schema first.
	void EnableCatalog(DatabaseInstance &db, const string &db_name, const string &schema, bool init);
	//! Switch to the function-driver backend (spec 008): policy comes from registered table-function
	//! callbacks named by an explicit slot map (JSON); read-only by definition, fails closed at enable.
	void EnableFunctions(DatabaseInstance &db, const string &slots_json);
	bool CatalogEnabled() const {
		return catalog != nullptr;
	}

	//! spec 116: the policy's own spelling of a catalog name / of an in-catalog name (a key), so a write
	//! naming an existing record lands on it whatever case it was written in. Each part takes the
	//! spelling a stored name already gives that part (a parent schema, the object itself); a part no
	//! stored name has stays as written. `creating`: the name is a NEW object's, and one that differs
	//! from a stored one only by case is refused (one spelling per name, as duckdb has one entry).
	//! The memory store keeps every map case-insensitive and answers the name as given.
	string SpellCatalog(const string &vcat, bool creating = false);
	string SpellName(const string &vcat, const string &key, bool creating = false);
	//! spec 234: this thread's catalog reads inside `body` are one transaction of the store - a name's spelling, its
	//! catalog's and what it names cost the round trips of one connection, not of each
	void ReadTogether(const std::function<void()> &body);
	//! spec 116: a physical name (a key) as the engine's catalog spells it - each part that the attached
	//! database, its schema and its table answer to (folded as duckdb folds, ASCII) takes their spelling,
	//! so the exact joins on information_schema / duckdb_tables match it. An exact match wins (a
	//! case-sensitive source - postgres - may hold `Orders` and `orders`); several answers and none exact,
	//! or nothing there yet (a CREATE in the client's open transaction), keep the part as written.
	string SpellPhysical(const string &key);
	//! spec 137: a relation's physical name, stored whole - `<database>.<schema>.<object>`. A two-part name is
	//! expanded the way duckdb binds it (PhysicalObjectReadings); one that reads two ways is refused
	string SpellRelationPhysical(const string &key);
	//! The same over a catalog's references (their own namespace, spec 022)
	string SpellReference(const string &vcat, const string &name, bool creating = false);

	// catalog admin operations (spec 006); each throws unless the catalog backend is enabled.
	// columns are (name, expr) pairs with an empty expr for a plain projected column.
	void CatalogCreate(const string &vcat, const string &comment);
	//! `on_insert` / `on_update` (spec 172): the items as written, '' none; nullptr keeps what is stored
	void CatalogAddRelation(const string &vcat, const string &vname, const string &form, const string &phys,
	                        const string &view_sql, const string &rls, const vector<std::pair<string, string>> &columns,
	                        const string &returns = string(), const string &pk = string(),
	                        const case_insensitive_map_t<int8_t> &nullable_marks = {},
	                        optional_ptr<const string> on_insert = nullptr,
	                        optional_ptr<const string> on_update = nullptr);
	//! The declared primary key of an existing object (spec 048): empty csv drops it. Declared,
	//! never enforced; validated against the object's declared columns where they are known.
	void CatalogSetKey(const string &vcat, const string &vname, const string &kind, const string &pk);
	string ExistingKeyCsv(const string &vcat, const string &vname, const string &kind);
	//! Whether `db.schema.name` exists physically - what VIRTUAL ONLY checks before recording it
	bool PhysicalObjectExists(const string &phys);
	//! spec 154: one relation name's rows in the policy tables a record or a drop writes (the record, what hangs on it,
	//! its schema_dropped mark), read inside that write's own transaction
	struct RelationRows {
		struct Table {
			vector<string> columns; // as the read named them
			vector<string> rows;    // each row's values as SQL, sorted
		};
		vector<Table> tables; // one per table, in RelationRowSources' order
		string record;        // the record's form, physical name and body - empty when the name has none
	};
	//! What one record write did to a name: its rows before and after the write
	struct RelationChange {
		RelationRows before, after;
	};
	//! One record write: the names it changed (a rename: the old name, then the new), the store it wrote and the
	//! policy version it committed
	struct RecordWrite {
		string store;
		int64_t version = 0;
		vector<std::pair<string, RelationChange>> names;
	};
	//! Record a view a role created (spec 018 / 169): `body` its author's resolution - the view's shape, what the
	//! write-time probes bind - and `query` the view as written, its relations qualified: what a reader reads,
	//! rewritten under the reader's grants (empty = the view reads `body`)
	void CatalogRegisterView(const string &vcat, const string &vname, const string &body, const string &query,
	                         optional_ptr<RecordWrite> write = nullptr);
	//! Record an object a principal's own DDL just created (spec 016): alias form, the schema's
	//! origin, nothing else to choose
	void CatalogRegisterCreated(const string &vcat, const string &vname, const string &phys,
	                            const string &origin = string(), optional_ptr<RecordWrite> write = nullptr);
	//! spec 113: a principal's RENAME inside a granted schema - the record (if the object has one)
	//! follows the object, in one transaction; `new_phys` empty for a view record (nothing physical)
	//! Answers whether the object had a record.
	bool CatalogRenameRelation(const string &vcat, const string &vname, const string &new_vname, const string &new_phys,
	                           optional_ptr<RecordWrite> write = nullptr);
	//! spec 268: the operator gave the relation a predicate or a column list - what a CREATE OR REPLACE would take away
	bool CatalogRelationShaped(const string &vcat, const string &vname);
	//! spec 278: whether the record of that name is a view's
	bool CatalogRelationIsView(const string &vcat, const string &vname);
	//! spec 268: a live schema alias holds an object under `vname` - as `context`'s own transaction sees it, if one
	//! runs
	bool LiveAliasHolds(const string &vcat, const string &vname, optional_ptr<ClientContext> context);
	//! spec 278: whether the relation stands over a physical object: its live alias's, or `home_object` where a role
	//! registers what its schema holds (VIRTUAL ONLY). As the client's transaction sees it, or as it is committed: the
	//! record goes at once, and what the transaction dropped is back when it rolls back
	bool RelationCovers(const string &vcat, const string &vname, const string &home_object,
	                    optional_ptr<ClientContext> context);
	//! spec 113: the object carries the operator's own declarations - a predicate, a column list, keys,
	//! references, or a grant on it by name: its name is what they are tied to, so no principal renames it
	bool CatalogRelationDeclared(const string &vcat, const string &vname);
	//! spec 172: whether a relation computes values on a write (ON INSERT / ON UPDATE)
	bool CatalogHasWriteValues(const string &vcat, const string &vname);
	//! spec 173: the declared PRIMARY KEY of a relation (spec 048), its columns in virtual names in key order - empty
	//! when none is declared (or the source keeps no keys)
	vector<string> DeclaredRelationKey(const string &canonical);
	//! The SQL behind a metadata surface for this principal (spec 010 part 3): duckdb's own shape,
	//! filtered to what the roles hold, with virtual names in place of physical ones. False when the
	//! active source cannot enumerate (memory mode); the driver mode throws with the reason.
	bool MetadataListing(const Principal &principal, const string &surface, string &sql,
	                     const ListingScope &scope = ListingScope());
	//! spec 249: whether `surface` is answered for this principal by a listing kept prepared (acl_listing) - not a
	//! page, not the functions, not a principal with a share of the platform catalog
	bool ListingShared(const Principal &principal, const string &surface, const ListingScope &scope);
	//! spec 249: the prepared listings - the caller keeps the pool alive (a client's connection, a door); the store
	//! itself only knows it, as a kept connection holds the database that holds the store
	shared_ptr<ListingPool> Listings();
	//! spec 205 step 4: `acl_principal_objects` - the relations (or functions) a listing built at `version` shows for
	//! `roles` in `scope` (CatalogBackend::ListingObjectRows); refused without a policy catalog
	shared_ptr<const vector<vector<Value>>> ListingObjects(const vector<string> &roles, const ListingScope &scope,
	                                                       int64_t version, bool functions);
	//! spec 205 step 4: `acl_principal_aliases` (CatalogBackend::ListingAliasRows)
	vector<vector<Value>> ListingAliases(const vector<string> &roles, const ListingScope &scope, int64_t version);
	//! spec 143: what a principal's listings say about one object - its comment and tags, each column's - for a
	//! Flight result's Arrow schema. Null when nothing is listed (memory mode, an object it does not see).
	//! Kept per role set and object until the policy's version moves, at most ten minutes (a source's own comment
	//! or tags change without it); an object nothing describes is kept as null
	struct ColumnDescription {
		Value comment, tags;
	};
	struct ObjectDescription {
		string catalog, schema, table; // as the listing names the object (the spelling a result is labelled with)
		Value comment, tags;
		case_insensitive_map_t<ColumnDescription> columns; // by name; those the principal's grants admit
	};
	shared_ptr<const ObjectDescription> DescribeObject(const Principal &principal, const string &catalog_name,
	                                                   const string &schema, const string &table);
	shared_ptr<const ObjectDescription> DescribeListed(const Principal &principal, const string &catalog_name,
	                                                   const string &schema, const string &table);
	//! spec 143: the tags of the listed objects (catalog, schema, name - as a tables listing names them) the
	//! principal's listing gives a non-empty map, in one narrowed read - include_schema's schema metadata
	std::map<std::tuple<string, string, string>, Value>
	ObjectTags(const Principal &principal, const vector<std::tuple<string, string, string>> &objects);
	//! spec 143: DescribeObject's answers, by role set and object (spec 189: in the object cache, `acl_description`)
	struct CachedDescription {
		std::chrono::steady_clock::time_point read;
		shared_ptr<const ObjectDescription> description;
	};
	//! spec 098: the principal's own `duckdb_functions()` - the engine's functions the gate admits for
	//! its roles (no definition, database or schema outside the system catalog) and the virtual
	//! functions of its catalogs, in duckdb's shape. Works in every mode; the catalog adds (b).
	//! spec 115: a function by name, then `<vcat>.main.<f>` as the catalog's root (as ResolveTable does)
	bool ResolveFunctionNamed(const Principal &principal, const string &vname, bool table_kind, TablePolicy &out);
	//! spec 224 A2: `scope` (a WHERE's constant database / schema / name) narrows both halves
	string PrincipalFunctionsSql(const Principal &principal, const ListingScope &scope = ListingScope());
	//! spec 115: `acl_function_columns()` under a principal - parameters and result columns of the
	//! functions it can call (constants, never a parameter)
	string PrincipalFunctionColumnsSql(const Principal &principal);
	//! spec 099: whether the system catalog has a type of this name (the built-ins, their aliases and
	//! every loaded extension's). Names seen are cached; a miss reads the catalog again, since an
	//! extension may have been loaded since.
	bool SystemTypeExists(const string &name);
	mutex system_types_lock;
	case_insensitive_set_t system_types;
	//! spec 163: whether a function of that name is the system catalog's (a builtin: its arguments are values, never
	//! names bound in a body of its own over a table); read once
	bool SystemFunctionExists(const string &name);
	//! spec 163: a system function of that name that is a plain scalar - no aggregate, window or macro of that name
	bool SystemScalarFunction(const string &name);
	//! spec 163: a system function of that name with a macro overload
	bool SystemMacroFunction(const string &name);
	//! spec 265: a system function of that name none of whose overloads is volatile - two evaluations answer the same
	bool SystemFunctionStable(const string &name);
	mutex system_functions_lock;
	case_insensitive_set_t system_functions;
	case_insensitive_set_t system_aggregates; // names with an aggregate or window overload
	case_insensitive_set_t system_macros;     // names with a macro overload (its body may read a table)
	case_insensitive_set_t system_volatile;   // names with a volatile overload
	bool system_functions_loaded = false;
	void LoadSystemFunctions();
	//! Read one listing of the active policy source for an operator (spec 010 part 3). `listing` names
	//! a table of the policy model ("relations", "grants", …) or "status". Throws when the active
	//! source cannot enumerate - silence on an admin surface reads as "nothing is configured".
	IntrospectionRows Introspect(const string &listing);
	//! Resolve where a principal's `CREATE`/`DROP` of `vname` lands, requiring `capability`
	//! (`create` or `drop`) on the virtual schema that owns the name (spec 016). False = no such
	//! schema for this principal; a schema without the capability throws.
	bool ResolveDdlTarget(const Principal &principal, const string &vname, const string &capability, DdlTarget &out);
	//! spec 113: the virtual schema `[<vcat>.]<path>` names, when the principal holds it (any capability) -
	//! what `CREATE SCHEMA IF NOT EXISTS` asks. The naming rule and the ambiguity refusal of DdlTarget.
	bool ResolveHeldSchema(const Principal &principal, const string &written, string &vcat, string &path);
	//! Grant/revoke one schema to a role (spec 015): capabilities only, `manage` refused. Both
	//! rematerialise the subtree, so the stored rows always show what a role effectively has.
	//! `ensure_grant`: the role's catalog grant (an empty one when it has none) is written in the same transaction,
	//! so a refused grant leaves none behind. `comment` (each grant's, spec 234): nullptr keeps the stored one, '' none
	void CatalogGrantSchema(const string &role, const string &vcat, const string &path, const string &caps_json,
	                        optional_ptr<const string> comment = nullptr, const string &into = string(),
	                        bool virtual_only = false, bool ensure_grant = false);
	void CatalogRevokeSchema(const string &role, const string &vcat, const string &path);
	//! "Rebuild this subtree from the nearest ancestor that states capabilities" - idempotent, so
	//! grants, schema DDL and drift repair are all the same call (spec 015)
	void CatalogRematerializeSchemaCaps(const string &vcat, const string &path);
	//! Expand a physical schema into one virtual record per object (spec 014): a snapshot the admin
	//! can then edit object by object, unlike the live alias
	void CatalogExpandSchema(const string &vcat, const string &path, const string &phys_path);
	//! Re-read an expansion's source: add what appeared, and with `prune` remove what is gone. A
	//! record dropped on purpose is not resurrected. Returns how many rows changed.
	int64_t CatalogRefreshSchemaObjects(const string &vcat, const string &path, bool prune);
	//! One schema row (spec 014): a physical path makes it a live alias, an origin makes it an
	//! expansion whose content is the catalog's own records, neither makes it a plain namespace
	void CatalogAddSchemaAlias(const string &vcat, const string &alias_path, const string &phys_path,
	                           const string &origin = string());
	//! `params`/`returns` are the declared signature and result ("name TYPE, …"): a declared result is
	//! stored as-is and never probed - an argument-dependent template cannot be typed from NULLs, and
	//! binding admin SQL at write time would touch the sources (spec 010)
	void CatalogAddFunction(const string &vcat, const string &vname, const string &kind, const string &form,
	                        const string &target, const string &template_sql, const string &params = string(),
	                        const string &returns = string(), const string &pk = string(),
	                        const case_insensitive_map_t<int8_t> &nullable_marks = {}, bool pk_carried = false);
	//! spec 022: a reference is a declared join path between two objects - a hint, never a constraint.
	//! Either `pairs` ("from_col=to_col, …") or `expr` (a qualified SQL condition), never both.
	//! `to_kind` is "relation" or "function": a table function end is fed arguments (a lateral call),
	//! so the pairs read "source column => parameter" and are checked against its declared signature.
	void CatalogAddReference(const string &vcat, const string &name, const string &from_vname, const string &to_vname,
	                         const string &to_kind, const string &args, const string &pairs, const string &expr,
	                         const string &cardinality, bool optional, const string &join_method,
	                         const string &comment);
	void CatalogDropReference(const string &vcat, const string &name);
	//! `judge_columns` / `judge_caps`: only where that part itself is being written - never re-judging a stored one
	//! `versions` (spec 167): the grant's VERSIONS as written, normalized where written; nullptr keeps the stored one
	void CatalogGrant(const string &role, const string &vcat, const string &caps_json, bool is_main,
	                  const string &rls = "", const string &columns = "", bool judge_columns = true,
	                  bool judge_caps = true, optional_ptr<const string> versions = nullptr,
	                  optional_ptr<const string> comment = nullptr);
	void CatalogRevoke(const string &role, const string &vcat);
	//! `record` (a principal's DDL record, spec 151): its grants go with it; otherwise (spec 170) a drop is refused
	//! while the name holds object grants a live alias's object would take over
	void CatalogDropRelation(const string &vcat, const string &vname, optional_ptr<RecordWrite> write = nullptr,
	                         bool record = false);
	//! spec 154: a client's ROLLBACK of a record written on the store's own connection, in one write of the store:
	//! - a record the write created goes as a drop takes it (what was written on it meanwhile too), while it is still
	//!   that record (its form, physical name, body and probed facts); so does a rename of such a record
	//!   (`takes_created`), back to its old name;
	//! - a record the write dropped comes back only while nothing but this transaction wrote the store since
	//!   (`own`: the versions its record writes and this undo committed) - a cascade (a role, a schema, a catalog
	//!   dropped, a catalog grant revoked) leaves the name's rows as the drop left them, and is seen only so;
	//! - anything else (a replaced view, a rename) is put back while every name's rows are what the write left.
	//! Only the tables the write changed are written; `own` gains the version an undo commits.
	enum class RecordUndoOutcome : uint8_t { UNDONE, CHANGED_SINCE, WRITTEN_SINCE, OTHER_STORE };
	RecordUndoOutcome CatalogUndoRecordWrite(const string &vcat, const RecordWrite &write, vector<int64_t> &own,
	                                         bool takes_created = false);
	//! spec 154 / 107: after a ROLLBACK's undo, the DATASET event a name needs when what lineage was last told
	//! (`announced`: the name exists) is not what the catalog now holds; nothing when lineage is off or `store` is
	//! not the one in use
	void NoteDefinitionLineageIfChanged(const string &vcat, const string &vname, bool announced, const string &store);
	//! spec 234: the databases a load keeps its copy of the policy in while it runs. Bookkeeping, as the policy
	//! catalog is: what is written there is nobody's lineage
	void NoteWorkingCopy(const string &database, bool attached) {
		std::lock_guard<std::mutex> guard(working_copies_lock);
		if (attached) {
			working_copies.insert(database);
		} else {
			working_copies.erase(database);
		}
	}
	bool IsWorkingCopy(const string &database) {
		std::lock_guard<std::mutex> guard(working_copies_lock);
		return working_copies.count(database) > 0;
	}
	std::mutex working_copies_lock;
	case_insensitive_set_t working_copies;
	//! spec 107: after a virtual object's definition was written (or dropped), the static lineage event
	//! - its definition as it now stands in the catalog, read back and bound; nothing when lineage is off.
	//! Queued to the lineage worker: the write never waits on a probe of the source, and nothing the
	//! event needs can fail the write that already committed.
	void NoteDefinitionLineage(const string &vcat, const string &vname, const string &lifecycle);
	//! spec 107: a grant changed what the roles of `vcat` see - every object of the catalog (or the one
	//! named) gets a DatasetEvent with its per-role tags; no lifecycle, nothing about the definition.
	//! Queued like NoteDefinitionLineage.
	void NoteGrantLineage(const string &vcat, const string &vname = string());
	//! The worker's side of the two above: the events made now, on the calling thread. Never throws.
	void EmitDefinitionLineageNow(const string &vcat, const string &vname, const string &lifecycle);
	//! spec 107 / 129: what a virtual table or view of `vcat` is made of - its definition read back and walked
	//! (`walked` false: it did not bind - approximate). False when it cannot be read (`dataset_type` empty: no
	//! such object); `source_columns` the physical source's columns, for the role tags
	bool RelationDefinitionWalk(const string &vcat, const string &vname, idx_t max_edges, LineageWalk &walk,
	                            string &dataset_type, bool &walked, case_insensitive_set_t *source_columns = nullptr);
	void EmitGrantLineageNow(const string &vcat, const string &vname);
	//! spec 107: a virtual TABLE function's static event - a macro's body bound and walked, an alias's
	//! declared result (what it reads is the physical function's) - queued like NoteDefinitionLineage
	void NoteFunctionLineage(const string &vcat, const string &vname, const string &lifecycle);
	void EmitFunctionLineageNow(const string &vcat, const string &vname, const string &lifecycle);
	// DROP of the remaining virtual-catalog elements (spec 010). Dropping a catalog removes its own
	// definitions always; the role grants pointing at it need `cascade`, so an accidental drop cannot
	// silently revoke people's access.
	//! Comments on virtual objects and their columns (spec 010); `kind` is relation|table|scalar,
	//! `column` empty means the object itself
	void CatalogSetComment(const string &vcat, const string &vname, const string &kind, const string &column,
	                       const string &comment);
	//! Re-derive the stored column schema of query-defined objects: one object, or a whole catalog
	idx_t CatalogRefreshSchema(const string &vcat, const string &vname);
	//! spec 039: one finding of acl_check_catalog - what no longer holds, and the repair it wants
	struct CatalogFinding {
		string vcat, kind, object, role, problem, detail, repair;
	};
	//! spec 039: probe every stored fact of a catalog (every catalog when `only` is empty) against
	//! the source, off the query path, and answer what no longer holds; writes nothing
	//! `granted` (spec 264): the sources whose unrecorded objects the caller is told by name; none given - every one
	vector<CatalogFinding> CatalogCheck(const string &vcat = string(),
	                                    optional_ptr<const vector<string>> granted = nullptr);
	//! spec 120.5: source_not_granted - appended to a catalog's findings
	void SourcesNotGranted(const string &vcat, vector<CatalogFinding> &out);
	//! spec 039: mend a declared COLUMNS list on purpose - `remap` (spec: "name = expression, ..."),
	//! `drop_missing`, `drop_missing_and_masks`; returns the entries changed
	int64_t CatalogRepairRelation(const string &vcat, const string &vname, const string &action, const string &spec);
	void CatalogDropCatalog(const string &vcat, bool cascade);
	void CatalogDropSchemaAlias(const string &vcat, const string &alias_path, bool cascade = false);
	void CatalogDropFunction(const string &vcat, const string &vname, const string &kind);
	void CatalogDropRole(const string &role);
	void CatalogDefineRole(const string &role, const case_insensitive_map_t<string> &claims);
	// spec 072: the function categories' writers (acl_catalog_admin.cpp). Every one bumps the policy
	// version, so the next statement resolves against a model rebuilt from the rows.
	void CatalogCreateFunctionCategory(const string &name, const string &comment);
	//! spec 085: resource groups. `limits` maps a name of RESOURCE_LIMIT_NAMES to its value (a
	//! re-create replaces them all); a drop takes the group's role bindings with it.
	//! spec 096: `is_default` "" keeps what the group was, "true" / "false" mark it
	void CatalogCreateResourceGroup(const string &name, const case_insensitive_map_t<int64_t> &limits,
	                                const string &comment, const string &is_default = string());
	void CatalogSetDefaultResourceGroup(const string &name, bool is_default);
	void CatalogDropResourceGroup(const string &name, bool if_exists);
	//! spec 239: a role's right (`plan` | `sync`) to a policy set
	void CatalogPolicySetRight(const string &role, const string &right, const string &name, bool remove);
	//! spec 239: a set of files and what they may hold (acl_policy_sets.cpp); `parts` and `within` are JSON lists
	void CatalogCreatePolicySet(const string &name, const string &parts, const string &within, const string &comment,
	                            bool if_not_exists);
	void CatalogAlterPolicySet(const string &name, const string &property, const string &value, const string &within);
	void CatalogDropPolicySet(const string &name, bool if_exists);
	void CatalogBindResourceGroup(const string &role, const string &group, bool remove);
	//! spec 223: ALTER ROLE r SET ACT FOR ROLES (…) / DROP ACT FOR - the roles r (a pool's) may act for, the set as
	//! written replacing the one held; a target holding administration refused
	void CatalogSetActFor(const string &role, const vector<string> &targets, bool remove);
	//! spec 223: the roles a principal of these roles may act for - the union of their ACT FOR sets (empty: none)
	vector<string> ActForTargets(const vector<string> &roles);
	//! spec 251: ALTER ROLE r SET DOORS (…) / DROP DOORS - the doors r may come through, the set as written replacing
	//! the one held; an empty set is none, no set the node's acl_default_doors
	void CatalogSetDoors(const string &role, const vector<string> &doors, bool remove);
	//! spec 251: the doors a principal of these roles may come through - what its roles state, and acl_default_doors
	//! when one of them, or none the policy knows, states nothing
	vector<string> DoorsFor(const vector<string> &roles);
	//! spec 093: the cluster profile. Each change checks, writes the item and bumps config_version in
	//! one catalog transaction, and applies a `hot` change on this node before the commit - a failure
	//! there rolls the write back. `scope` "" is the whole cluster, otherwise a resource group.
	struct ClusterAnswer {
		int64_t version = 0;
		string item_class;
		bool applied_here = false;
		string note;
	};
	struct ClusterItem {
		string scope, kind, name, spec, item_class, comment;
		int64_t version = 0;
		vector<string> depends_on;
	};
	//! spec 096: this node's resource group (acl_node_group, '' = none), whether the policy has it, the
	//! items that apply to this node (the cluster's, its group's over them), and the profile version the
	//! node agent last reported applied (-1 = never)
	string NodeGroup();
	//! spec 118: a cluster node (NodeTraits::cluster_node, the platform part's - hugr-node's hugr_node is one by
	//! construction, its spec 002); never the policy's. An open node is standalone
	bool ClusterNode();
	//! spec 119: the node's acl_metadata_max_rows (0 = unlimited)
	int64_t MetadataMaxRows();
	bool NodeGroupKnown();
	//! spec 096 addendum: the node's group is the policy's default (false: no group, no catalog; throws: a catalog
	//! not readable) - what a front seats an ungrouped principal by
	bool NodeGroupDefault();
	vector<ClusterItem> ClusterEffective();
	//! spec 118: what this cluster node carries that its effective profile lacks and the other way round -
	//! kind (database | extension | setting), name, state (same | differs | node_only | profile_only | bootstrap),
	//! the node's value and the profile's, the item's scope. Showing only: nothing is reverted
	struct DriftRow {
		string kind, name, state, node_value, profile_value, scope;
	};
	vector<DriftRow> ClusterDrift();
	std::atomic<int64_t> cluster_applied {-1};
	//! spec 175: when the node last had a session end (unix seconds; the store's creation before any) - with the
	//! records' own `last_used`, the load report's `sessions.idle_since`
	std::atomic<int64_t> sessions_quiet_since {0};
	//! spec 238: sessions ended so far - a door that sees it move looks which of its connections to let go
	std::atomic<idx_t> sessions_ended {0};
	//! ... and those an operator killed, by handle, for ten minutes: their running statement is interrupted, while one
	//! that outlived its session's idle timeout finishes
	std::unordered_map<string, int64_t> killed_sessions;
	void NoteKilledLocked(const string &handle, int64_t now);
	bool SessionKilled(const string &handle);
	idx_t SessionsEnded() const {
		return sessions_ended.load();
	}
	//! spec 232: one row of what a policy version changed: `kind` object | role | catalog | function | function_grants
	//! | group | source, `vcat` and `name` as keys (which is empty is the kind's: specs 214, 220, 231)
	struct PolicyTouched {
		string kind, vcat, name;
	};
	//! spec 126: what the platform's part says about this node, set at load by the module that knows it. An open
	//! node has none of it: standalone, no group (serves everyone), no profile to target
	struct NodeTraits {
		std::function<bool()> cluster_node;     //! a cluster node: secrets only in the service
		std::function<string()> node_group;     //! acl_node_group, '' = none
		std::function<bool()> node_group_known; //! the policy has the node's group (throws: a catalog not readable)
		std::function<int64_t()> config_target; //! the profile's version (throws: no profile)
		//! spec 176 (hugr-node spec 035): the resource group whose declared source set is all this node attaches
		//! ('' = every source). Such a node writes no policy: a write judged against sources it lacks would be wrong
		std::function<string()> partial_sources;
		//! spec 177 (hugr-node spec 035 stage 2): the sources this node attaches on demand (`LAZY`), by alias - a
		//! statement's databases are collected only while there are any
		std::function<vector<string>()> lazy_sources;
		//! spec 177: attach the lazy source `alias` if it is not attached, and note its use; throws (the source's
		//! error class, never its text) when it cannot
		std::function<void(const string &alias)> attach_on_demand;
		//! spec 179: what the platform part adds to a management statement's `message` after its call succeeded
		//! (`function` the acl_* call, `args` its values; '' = nothing) - the grant's group-source hint. It runs inside
		//! the statement's execution: it reads through the store's own connection, never `context` (a query on it
		//! deadlocks), and writes nothing; a throw drops the note, never the answer
		std::function<string(ClientContext &context, const string &function, const vector<Value> &args)>
		    management_note;
		//! spec 213 D: a policy write this node committed made `version` - the platform tells the other nodes, which
		//! call PolicyNotice. The version only, never what changed: a node reads that from the store's log. On the
		//! writer's thread, under acl's write lock: it queues and returns, it never blocks or writes the policy
		std::function<void(int64_t version)> policy_written;
		//! hugr-node spec 074: a load or a sync is about to write these items into the cluster profile - what they need
		//! before any node reads them (an extension fetched into the platform's store); a throw writes nothing. The
		//! writers themselves, run on the load's working copy, touch nothing but its rows (OnWorkingCopy)
		std::function<void(const vector<ClusterItem> &items)> profile_prepare;
		//! spec 239: the CLUSTER statement that writes an item of the profile as it stands, for an export
		std::function<string(const ClusterItem &item)> profile_sql;
		//! spec 232: this node adopted a later policy version - what it changed, as `policy_changes` says it (the rows
		//! that drop acl's own caches), or `everything` (the first version read, a version with no rows, too many). On
		//! the thread of the statement that read the version: it notes and returns, it never blocks, queries or throws
		std::function<void(const vector<PolicyTouched> &changes, bool everything)> policy_adopted;
	};
	NodeTraits node_traits;
	//! spec 234: this store is a load's working copy: what runs on it is judged and its rows are compared, nothing else
	bool OnWorkingCopy() const;
	//! spec 213 D: the platform tells this node a policy write made `version` (hugr-node calls it per notice). Noted,
	//! not read: the next statement whose freshness check is due reads the version and the log past the node's own and
	//! applies all of it at once - with acl_policy_notices at most once per acl_version_check_interval, the poll off.
	//! A late, repeated or forged notice costs one check at most; -1 = "something changed", whatever the version
	void PolicyNotice(int64_t version);
	//! spec 213: delete policy_changes rows more than `keep` versions behind the current one (the platform's call with
	//! acl_policy_changes_kept = 0, or any time); answers how many went
	int64_t PrunePolicyChanges(int64_t keep);
	//! spec 214: an attached physical catalog's metadata changed - a 'source' row for every other node (`own`: this
	//! node's DDL, which its extension reset already). `schema` '' = the whole source, `table` '' = the schema
	void NoteSourceChanged(const string &database, const string &schema, const string &table, bool own);
	//! spec 214: what `name` (a virtual catalog, a schema of one, an object) stands on physically - the rows a
	//! refresh_source writes; a principal's only what it may read (`select`)
	struct SourceTarget {
		string database, schema, table;
	};
	vector<SourceTarget> SourceTargets(optional_ptr<const Principal> principal, const string &name);
	void NoteSourceTargets(const vector<SourceTarget> &targets, bool own);
	//! spec 214: a physical catalog's own reset script at a level ('TABLE' | 'SCHEMA' | 'SOURCE'; '' sql = 'NONE')
	void CatalogSetSourceCacheReset(const string &database, const string &level, const string &sql);
	void CatalogDropSourceCacheReset(const string &database, const string &level);
	//! spec 176: the group whose source set this node attaches only ('' = every source)
	string PartialSourcesGroup();
	//! spec 177: the aliases this node attaches on demand (none without the trait)
	vector<string> LazySources();
	//! spec 210: the databases a catalog's objects are over - its alias-form relations' and its live schema aliases'
	//! physical names, by their first part (raw); none when the principal may not read the catalog (null: the
	//! operator's own call)
	vector<string> CatalogSourceDatabases(optional_ptr<const Principal> principal, const string &vcat);
	//! spec 179: the platform part's note on a management call's answer ('' without the trait)
	string ManagementNote(ClientContext &context, const string &function, const vector<Value> &args);
	ClusterAnswer ClusterExtension(const string &verb, const string &scope, const string &name, const string &version,
	                               const string &repository, const string &comment);
	ClusterAnswer ClusterAttach(const string &scope, const string &alias, const string &path, const string &type,
	                            const string &secret, const string &options_json, const vector<string> &depends_on,
	                            const string &comment, const string &lineage = string(), bool lazy = false,
	                            const string &idle = string());
	ClusterAnswer ClusterDetach(const string &scope, const string &alias, bool cascade, bool force);
	ClusterAnswer ClusterSetting(const string &verb, const string &scope, const string &name, const string &value);
	int64_t ClusterVersion();
	//! spec 094: take the catalog in (db_name, schema) to this build's schema version, then have the
	//! store's own catalog - if it is that one - re-judged at its next check
	string CatalogMigrate(DatabaseInstance &db, const string &db_name, const string &schema);
	//! spec 094: {build, catalog, min_reader, mode}: mode current | read_only | none
	Value CatalogSchemaState();
	vector<ClusterItem> ClusterItems(const string &scope);
	//! The limits of the principal's groups, merged (catalog mode; memory mode has no groups)
	ResourceLimits ResolveResourceLimits(const Principal &principal);
	//! spec 181: the scripts a session of these roles runs on a node of `group` ('' = no group layer), in their run
	//! order - the group's, each role's by name, each grant of the group by role name; none in memory mode and in the
	//! driver contract. Cached per role set and group for the policy version; throws when the source does not answer.
	//! spec 181 / 212: the session's scripts, or (call) its user context scripts
	vector<SessionScript> SessionScriptsFor(const vector<string> &roles, const string &group, bool call = false);
	//! spec 181: the group a session's first layer is: the node's (spec 096), else the session's charged group, else
	//! its one group ('' when none decides)
	string SessionScriptGroup(const ResourceLimits &limits);
	//! spec 181: a session script on the session `handle`'s connection - `detail` is `script_ran` (it ran: a decision,
	//! the only trace of SQL that runs unprefixed), `script_failed` (it failed ON ERROR CONTINUE: served on) or
	//! `refused` (ON ERROR FAIL SESSION, or the scripts could not be resolved: `script` null). The event names the
	//! script's level and owner and the error's class, never its text nor the error's message.
	//! spec 181 / 212: a script's event - `call` for a user context script's (also where `script` is null)
	void AuditSessionScript(const string &door, const string &handle, const SessionScript *script,
	                        const string &error_class, const char *detail, bool call = false);
	void CatalogDropFunctionCategory(const string &name, bool if_exists);
	//! add=true inserts the keys as members (the category must exist), add=false removes them
	void CatalogFunctionCategoryMembers(const string &name, const vector<FunctionKey> &keys, bool add);
	//! A grant row on a category (key == nullptr) or on a function by name; remove=true deletes the row
	//! whatever its verdict, otherwise upserts it with `allowed`
	//! spec 207: `user_context` - an admitting grant AS USER (stored as context 'user')
	void CatalogWriteFunctionGrant(const string &role, const string &category, optional_ptr<const FunctionKey> key,
	                               bool allowed, bool remove, bool user_context = false);
	// ALTER operations (spec 009): partial change of an EXISTING object - unlike the ADD/GRANT
	// upserts, a missing target is an error. field names the single property being set.
	void CatalogAlterRelation(const string &vcat, const string &vname, const string &field, const string &value,
	                          const vector<std::pair<string, string>> &columns,
	                          const case_insensitive_map_t<int8_t> &nullable_marks = {});
	void CatalogAlterSchemaAlias(const string &vcat, const string &alias_path, const string &phys_path);
	void CatalogAlterFunction(const string &vcat, const string &vname, const string &kind, const string &form,
	                          const string &definition);
	void CatalogAlterCatalog(const string &vcat, const string &comment);
	void CatalogAlterRole(const string &role, const case_insensitive_map_t<string> &claims);
	//! spec 120: the missing maintenance forms - a role's comment, one object's grant revoked, a reference's
	//! metadata (comment / cardinality / optional), a resource group's limits (only those named) or comment
	void CatalogCommentRole(const string &role, const string &comment);
	void CatalogCommentFunctionCategory(const string &category, const string &comment);
	void CatalogRevokeObject(const string &role, const string &vcat, const string &vname);
	void CatalogAlterReference(const string &vcat, const string &name, const string &field, const string &value);
	void CatalogAlterResourceGroup(const string &name, const case_insensitive_map_t<int64_t> &limits);
	void CatalogCommentResourceGroup(const string &name, const string &comment);
	//! spec 181: set (or with `remove` drop) a session script - a group's (role ''), a role's (group '') or a role's
	//! grant of a group (both); `on_error` 'fail' | 'continue'
	//! spec 181 / 212: a session script, or (call) a user context script
	void CatalogSessionScript(const string &group, const string &role, const string &sql, const string &on_error,
	                          bool remove, bool call = false);
	//! spec 183: the owner a session script would hang on exists (a grant: its binding), refused in the writer's words
	void CatalogRequireScriptOwner(const string &group, const string &role, const char *fn);
	void CatalogAlterGrant(const string &role, const string &vcat, const string &field, const string &value);
	void CatalogGrantAdmin(const string &role, const string &scope);
	//! spec 220: rows of one role's, written as that role's change (`role` empty: anything)
	void WriteForRole(const string &role, const vector<string> &rows);
	void CatalogRevokeAdmin(const string &role, const string &scope);
	//! spec 117: platform_grants - one row (role, object, kind) upserted, or removed
	void CatalogWritePlatformGrant(const string &role, const string &kind, const string &object, bool allowed,
	                               bool remove);
	//! role -> (scope, vcat) rows of the principal; missing roles simply do not appear
	//! Every administration source of the principal, version-cached: the catalogs whose grant carries
	//! the "manage" capability, the (scope, vcat) rows of acl.admins (a non-empty vcat restricts
	//! a manage scope to that catalog; the driver may return several rows per role) and (spec 117) the
	//! point grants on `platform` as (kind:object, allowed)
	void CatalogAdminRights(const Principal &principal, std::set<string> &catalogs,
	                        vector<std::pair<string, string>> &scopes, vector<std::pair<string, bool>> &platform);
	bool CatalogAnonymousAdminAllowed();
	//! spec 095: one identity write - `apply` changes (and validates) the model read inside the write's
	//! transaction, and the difference is written as rows
	void CatalogEditIdentity(const std::function<void(IdentityModel &)> &apply);
	//! per-object grant: its capabilities and (spec 011) the policy it imposes on the object
	//! `versions` (spec 167): as CatalogGrant's; `masks` (spec 158): the grant's MASK, nullptr = keep the stored ones
	void CatalogSetObjectCaps(const string &role, const string &vcat, const string &vname, const string &caps_json,
	                          const string &rls = "", const string &columns = "", bool judge_caps = true,
	                          bool ensure_grant = false, bool written_list = true,
	                          optional_ptr<const string> versions = nullptr, optional_ptr<const string> masks = nullptr,
	                          optional_ptr<const string> comment = nullptr);
	//! spec 167: a grant's VERSIONS as written -> as stored (acl_versions.hpp), its values evaluated on the store
	string NormalizeGrantVersions(const string &written);
	//! spec 032 / 122: what an object grant's capabilities name (`manage` per object, a write verb on a function);
	//! `strict` where they are written (spec 150 stage 3d: a name twice, a NUL in a name)
	void CatalogCheckObjectCaps(const string &vcat, const string &vname, const string &caps_json, bool strict = true);
	//! spec 122: one finding of platform.check_grant - item rls | columns | column | caps | object, status ok |
	//! refused | unchecked
	struct GrantCheckRow {
		string item;
		string name;
		string type;
		string status;
		string message;
	};
	//! spec 122: what writing the grant would say, written nowhere - the write's own steps (vname empty = a catalog
	//! grant)
	vector<GrantCheckRow> CatalogCheckGrant(const string &role, const string &vcat, const string &vname,
	                                        const string &rls, const string &columns, const string &caps_json,
	                                        bool has_caps, const string &masks = string());
	//! Whether an object of that kind already exists - what CREATE / CREATE OR REPLACE /
	//! CREATE IF NOT EXISTS decide on (spec 013). kind: catalog|role|issuer|schema|relation|table|scalar
	bool CatalogObjectExists(const string &vcat, const string &vname, const string &kind);
	//! refuse a grant naming an object nobody defined - a policy that never applies is worse than none
	//! - and a policy on a scalar function, which has neither rows nor columns to narrow
	void CatalogRequireGrantTarget(const string &vcat, const string &vname, bool with_policy, const string &caps_json);
	//! ensure a role->catalog grant row exists without clobbering an existing one
	void CatalogEnsureGrant(const string &role, const string &vcat, bool is_main);
	//! ... as the statement a grant's own write carries
	string EnsureGrantSql(const string &role, const string &vcat, bool is_main);

	//! Instantiate a SELECT template: a fresh SelectStatement whose node is a copy of the cached
	//! prototype (parsed once). The caller bakes markers into the copy.
	//! `cached` false: parse once, outside the template cache (a one-off text it must not fill up with)
	//! Its calls of the system's functions are written whole (spec 278), but in a text a principal wrote
	//! (`principals`): the rewriter reads that one, its names virtual first
	unique_ptr<SelectStatement> InstantiateSelect(const string &sql, const ParserOptions &options, bool cached = true,
	                                              bool principals = false);
	//! Instantiate an expression template: a fresh copy of the cached parsed prototype.
	unique_ptr<ParsedExpression> InstantiateExpr(const string &expr, const ParserOptions &options);

	//! Does a capability sit EXPLICITLY on the principal's MAIN catalog grant (spec 050)? Explicit
	//! means written: an unstated caps column defaults to the data capabilities (spec 012), and
	//! `temp` is deliberately not among them, so this answers false unless somebody granted it.
	//! Memory mode has no catalog grants and answers false - the session-temp surface needs a policy
	//! catalog, like the rest of the served story.
	bool PrincipalMainCap(const Principal &principal, const string &capability);
	bool CatalogPrincipalMainCap(const Principal &principal, const string &capability);
	//! spec 129: the catalogs on whose grant `capability` is written explicitly for the principal (memory mode:
	//! none - it has no catalog grants)
	vector<string> PrincipalCatalogsWithCap(const Principal &principal, const string &capability);

	//! spec 082: the node's secrets service a statement acts on - an attached catalog of type
	//! `tresor`. `named` (the statement's IN / FROM, '' when none) must be one; unnamed, exactly one
	//! must be attached. Anything else throws, with the reason noted, and says what to write.
	string SecretService(const string &named);
	//! spec 118: whether any secrets service is attached - without one, a standalone node keeps a
	//! principal's secrets itself (duckdb's own storage rule)
	bool SecretServiceAttached();

	//! Verify a principal offline. A JWT-shaped token goes through real signature verification against
	//! the issuer registry (spec 007, throws with a specific reason on failure); a non-JWT token is a
	//! dev-stub lookup in the in-memory map; the ROLE form trusts the gateway.
	//! `expires_at` (a token's alone): its `exp`, 0 when it has none (the dev stub)
	bool VerifyPrincipal(bool is_token, const string &value, Principal &out, bool ignore_exp = false,
	                     int64_t *expires_at = nullptr);
	//! spec 227: a token verified for a caller who must not learn why it failed: "" = verified, else the refusal's code
	//! (TokenRefusalCode) - whether the token was refused or could not be judged - with the audit's text in `reason`
	string JudgeToken(const string &token, Principal &out, string &reason, bool ignore_exp = false,
	                  int64_t *expires_at = nullptr);
	//! Verify a token and mint an opaque handle for it (spec 040). Empty when the token does not
	//! verify: a door refuses rather than learning why, and the reason belongs to whoever verified.
	//!
	//! The same holds for a policy source that is not answering (spec 040 addendum): the read of the
	//! issuer, the role mapping and the role claims all go to the source, and a source fails with a
	//! message that can name a DSN or a catalog. For a DOOR that is one more refusal - an empty
	//! handle and a `session refused` event carrying `source_error` - never an exception a client
	//! reads. `acl_session_open()` (door `session`) is the operator's own call and still throws: the
	//! gateway is the trusted side by the deployment invariant, and it is the one that has to know.
	//! `placement` (spec 096) receives the sentence a door tells the client when the node does not serve
	//! the principal's resource group - the one refusal a client should act on (go elsewhere) - and
	//! `placement_groups` the groups that serve the principal, for a front (the addendum's
	//! x-acl-resource-groups).
	//! `despite_drain` (spec 134's addendum): a per-call session of a call that redeems a reservation its principal
	//! holds - a cookie-less client's ticket or prepared statement - opens on a draining node, as a connection-long
	//! session keeps working there (spec 066: the node seats nobody NEW).
	//! `per_call` (spec 066's addendum): the session lives for one call and closes on its way out (a cookie-less
	//! Flight call, spec 050) - the one kind a draining node seats for a principal who may resume it.
	//! `refusal` (spec 227) receives the refusal's code beside the empty handle - draining, principal, policy_error,
	//! source_error, door, wrong_resource_group, at_capacity: a door answers by it, the reason stays the audit's.
	string SessionOpen(const string &token, const string &door = "session", const string &replacing = string(),
	                   string *placement = nullptr, vector<string> *placement_groups = nullptr,
	                   bool despite_drain = false, bool per_call = false, string *refusal = nullptr);
	//! spec 223: the record of a pool's user for a call that declares `x-acl-act-as` - found, or opened (no placement:
	//! the pool session's node, group and limits; the observers told with the user's token). `token` is verified as a
	//! door verifies a bearer, every call; the user's roles are cut to the pool's ACT FOR set, a role's default claims
	//! loaded after the cut. A record ends at its token's `exp`, on a changed principal (the new one first), idle,
	//! with its pool session. `pool_client`: the client the pool's token was issued to, for the actor. Answers the
	//! record's handle, or "" with `why` - the client's words, never a role the user holds
	string SessionActing(const string &pool_handle, const string &token, const string &pool_client, string &why);
	//! spec 223: the pool session a record acts in ("" - not a record)
	string SessionActingFor(const string &handle);
	//! spec 223: how many records of pools' users live (the gauge acl.sessions.acting)
	int64_t ActingRecordCount() {
		lock_guard<mutex> guard(lock);
		return NumericCast<int64_t>(acting_records);
	}
	//! The operator's per-session audit level (spec 069), by the ops id; -1 inherits. False = no such session.
	bool SetSessionAuditLevel(const string &id, int8_t level);
	//! A session's own level by handle, -1 when it inherits or the handle is unknown.
	int8_t SessionAuditLevel(const string &handle);
	//! The close event of a session being removed (spec 069); caller holds the lock.
	//! `note`: what the `closed` event's reason says (spec 181: a session a script refused) - `how` stays the
	//! observers' bounded reason
	void SessionClosed(const Session &session, const char *how, int64_t now, const string &note = string());
	//! The gauges the audit reads (spec 069): the policy version the caches are keyed by (-1 without a
	//! catalog), seconds since the last successful version check (-1 = never), and per issuer the
	//! seconds since its keys were last read successfully.
	int64_t PolicyVersion();
	//! spec 146: a principal's roles united into cells none of them reads - one `policy` event `role_union_widens`
	//! per object, capability and set of roles a minute (the object, the pairs, their items; never a value or a
	//! predicate), counted `acl.policy.role_union_widens{capability}` at every resolution that computes it
	void AuditRoleUnionWidens(const string &object, const string &capability, const vector<UnionWidening> &pairs);
	//! spec 205 step 4e: `count` keys of `kind` loaded from the policy store into the caches (`acl.policy.cache_loads`)
	//! spec 214: a source cache reset ran (acl.source.cache_resets)
	void CountSourceReset(const string &database, const string &level, const string &outcome);
	void CountCacheLoad(const char *kind, int64_t count);
	//! spec 249: a counter of the policy cache's without attributes (`acl.policy.cache_evictions`, `.memory_waits`)
	void CountCacheEvent(const char *counter, int64_t count);
	//! spec 249: a statement left a line (`memory`: the line for memory, `stream`: for a quack stream's room), what it
	//! asked for (read / compute / stream), how (admitted / refused / interrupted) and how long it waited
	void CountQueue(const char *line, const char *ask, const char *outcome, std::chrono::steady_clock::duration waited);
	//! spec 249: a statement's decision - its time, and what of it went to reading the policy store (PolicyReadClock's
	//! difference; no read: the caches answered it all)
	void CountCheck(int64_t check_us, int64_t reads, int64_t read_us);
	//! spec 219: a policy-store write tried its version row again after another writer's commit
	void CountWriteRetry(const char *version_key);
	//! spec 219: a policy-store write the store refused - `acl.policy.write_failures{stage, class, conflict}` and a
	//! `policy` event `write_failed` (stage and class, never the store's text)
	void AuditWriteFailed(const char *stage, const string &error_class, bool conflict);
	int64_t PolicyStalenessSeconds();
	vector<std::pair<string, int64_t>> JwksAges();
	//! The principal behind a handle, or false with `reason` saying which of "unknown" / "expired" it
	//! is - a client that reconnects needs to tell those apart.
	bool SessionPrincipal(const string &handle, Principal &out, string &reason);
	//! spec 229: a call on this live session came with `token`, just verified as the session's own principal, whose
	//! `exp` is `expires_at`. The session observers hear of it when it is newer than what they have and not past;
	//! returns once they did, also when another call is announcing it - before the caller runs anything.
	void SessionRenewed(const string &handle, const string &token, int64_t expires_at);
	//! Is this session live right now, without touching its idle clock. The door's connection sweep
	//! asks this for every held connection, and an observer must not keep the observed alive.
	bool SessionAlive(const string &handle);
	//! spec 070: a pull of a result stream is the session's activity - the same judgements as
	//! SessionAlive, plus the bump: true if the session is live (and now used), false if it is gone
	bool SessionTouch(const string &handle);
	//! Why a handle is not usable, judged read-only (no bump, no erase, like SessionAlive): one of
	//! "live", "expired" (the token's exp passed), "idle" (swept for inactivity) or "unknown" (no such
	//! session - closed, never opened, or already swept). Spec 054: a client that reconnects needs to
	//! tell "get a fresh token" (expired) from "reopen with the same one" (idle/unknown), which one
	//! NULL never told it. Read-only so it survives a prior SessionSql that returned NULL.
	string SessionReason(const string &handle);
	//! The statement a door should run instead of the client's: the same SQL with `ACL SESSION '<h>'`
	//! in front, or empty when the session is not usable. The whole outward contract of spec 040 in one
	//! call, so that a second door composes it the same way the first one does rather than similarly.
	string SessionSql(const string &handle, const string &sql);
	//! The same, carrying the statement's trace (spec 069): `TRACE '<correlation id>'` and
	//! `PARENT '<traceparent>'` ride between the handle and the SQL, so every event about the
	//! statement names the request it belongs to. Empty values write no marker.
	string SessionSql(const string &handle, const string &sql, const string &correlation_id, const string &traceparent);
	//! spec 107: the same, with the caller's lineage context (a Flight call's x-openlineage-* headers, a
	//! quack request's); each part the caller leaves empty falls back to what the client SET on the session
	string SessionSql(const string &handle, const string &sql, const string &correlation_id, const string &traceparent,
	                  const string &lineage_parent, const string &lineage_root_parent, const string &lineage_job);
	//! spec 200: what a session's record carries for its statements - the trace and lineage context the client SET
	struct SessionContext {
		string correlation_id;
		string traceparent;
		string lineage_parent;
		string lineage_root_parent;
		string lineage_job;
	};
	//! spec 200: a door's use of its session, judged as SessionSql judges it (a dead one left in place, a live one
	//! bumped) - false when it is not usable; `context`, when given, gets what its record carries
	bool SessionUse(const string &handle, SessionContext *context = nullptr);
	//! What the audit says about a session (spec 069): its ops id, the door that opened it and its
	//! own level. A lookup with no side effect - no idle bump, no erase - so an event can name a
	//! session without keeping it alive.
	struct SessionRef {
		string id;
		string door;
		int8_t audit_level = -1;
		Principal principal;
		string correlation_id;
		string traceparent;
		int8_t profile_override = -1;
		//! spec 078: what a statement's AclConnection says about the session
		int64_t opened_at = 0;
		int64_t expires_at = 0;
		//! spec 085: its resource groups' limits
		ResourceLimits limits;
		//! spec 222: traced until (unix microseconds; 0 = not traced)
		int64_t trace_until_us = 0;
	};
	bool SessionRefOf(const string &handle, SessionRef &out);
	//! spec 222: a session by its ops id - its principal, door and trace deadline; false when there is none
	bool SessionTraceOf(const string &id, Principal &principal, string &door, int64_t &until_us);
	//! spec 222: its trace deadline (0 = no longer traced); false when there is no such session
	bool SetSessionTrace(const string &id, int64_t until_us);
	//! spec 222: the traced sessions' records - the instance's, in its buffer pool
	TraceRegistry traces;
	//! spec 222: keep a traced statement's record - until its trace's end + acl_trace_keep_minutes, within the node's
	//! acl_trace_max_records / acl_trace_max_bytes; never throws (a record is never worth a statement)
	void RecordTrace(TraceRecord record, int64_t trace_until_us);
	//! A GLOBAL setting of the instance, the fallback when it is unset or the instance is gone - never throws
	int64_t InstanceInt64(const char *name, int64_t fallback);
	//! spec 207: the handle of a live session by its ops id, for acl's own call connection bound to it - never handed
	//! to SQL. False (and `why`) for an unknown session or one in view-as (a view-as session reads metadata only)
	bool SessionHandleForCall(const string &id, string &handle, string &door, string &why);
	//! spec 074 slice 3: the operator's profile level on a session by its ops id (-1 clears it);
	//! false for an unknown session.
	bool SetSessionProfile(const string &id, int8_t level);
	//! Record the trace a session's client SET (spec 069), by ops id: `name` is acl_correlation_id or
	//! acl_traceparent, an empty value is a RESET. False for an unknown session.
	bool SetSessionTrace(const string &id, const string &name, const string &value);
	//! Sessions per door (spec 069's acl.sessions.live gauge); the base's doors are listed at zero
	vector<std::pair<string, int64_t>> SessionCountsByDoor();
	//! The rewriter found the session's statement to drain `stream` (spec 042): remembered by ops id
	//! for the completion hook, which takes it by handle - once - and ignores any statement that left
	//! no note. What the audit calls an ingest is decided on the AST, never on a statement's text.
	void NoteSessionDrain(const string &id, const string &stream, uint64_t text_hash);
	//! The drain noted on the session (stream empty when none), taken: its stream and its text's hash
	std::pair<string, uint64_t> TakeSessionDrain(const string &handle);
	//! The audit's seams for what is not a statement decision (spec 069). Each emits one event -
	//! whatever the level: counted always, recorded where the level says - and never throws.
	//! An ingest drain completed on the session behind `handle`: the rows it wrote, or why it failed
	//! (`error` empty = it succeeded). A failure that carries our own prefix is the write policy
	//! refusing where the value is written (spec 024) or the door's own load check; any other is the
	//! physical source refusing the write.
	//! `reason_code` names the failure's code where the text alone cannot (a cancelled load is
	//! `unavailable`: the client was not there to finish it); null = classify from the text.
	void AuditIngest(const string &handle, int64_t rows, const string &error, const char *reason_code = nullptr);
	//! A door event: the password handshake (spec 064) or a ticket's fate (spec 047) - `detail` is
	//! `handshake` or `ticket_issued` / `ticket_redeemed` / `ticket_expired` / `ticket_foreign`.
	//! `handle` names the session when there is one; `principal` the one a handshake verified.
	void AuditDoor(const string &door, const string &detail, bool allowed, const string &reason_code,
	               const string &reason, const string &handle = string(), const Principal *principal = nullptr,
	               int64_t rows = -1);
	//! The policy source: `reloaded` (a version change adopted), `written` (a management write
	//! committed), `source_error` (the source did not answer - the statement was refused)
	void AuditPolicy(const string &detail, const string &reason);
	//! spec 154: a client's ROLLBACK left a record as its write made it - `reason` a bounded code (the counter's
	//! attribute), `why` a fixed sentence, never a value
	void AuditRecordNotUndone(const string &object, const string &reason, const string &why);
	//! spec 155: the principal's statements this instance decided (see PrincipalTextRegistry)
	PrincipalTextRegistry principal_texts;
	//! spec 157 / 159: the reads principals' statements bind alone first (see WriteGuardRegistry)
	WriteGuardRegistry write_guards;
	//! spec 095: an issuer's or a client's resolved connection changed through its secret
	void AuditConnection(const string &kind, const string &name, const string &fingerprint);
	//! An issuer's keys were re-read from their document (`refreshed`) or could not be (`refresh_failed`)
	//! `detail` and `reason_code` override the defaults (refreshed / refresh_failed, source_error) -
	//! spec 071's location_refused / policy_error is the one other shape
	void AuditKeys(const string &issuer, bool ok, const string &error, const char *detail = nullptr,
	               const char *reason_code = nullptr);
	//! spec 136: a listing could not read a source (`policy` / `source_unreadable`, the database and the
	//! exception's class - never its text). Recorded once per source and class a minute, counted each time
	//! (`acl.listing.sources_unreadable{class}`).
	void AuditSourceUnreadable(const string &database, const string &error_class);
	mutex unreadable_floor_lock;
	unordered_map<string, int64_t> unreadable_floor; // `<db lowered>\x1f<class>` -> last recorded, s
	mutex union_floor_lock;
	unordered_map<string, int64_t> union_floor; // spec 146: `<object lowered>\x1f<capability>\x1f<roles>` -> s
	//! The store of an instance, for code that holds a connection and nothing else (the embedded
	//! quack server's drain thread): registered in the object cache at load. Null before load.
	static shared_ptr<PolicyStore> Of(DatabaseInstance &db);
	//! End a session. Idempotent: closing an unknown handle is not an error, since a door may retry.
	void SessionClose(const string &handle, const string &note = string());
	//! Bind a door's connection id to a handle, and look one up. Binding an id that is already bound
	//! replaces it: a door that reconnects under the same id gets the session it just authenticated.
	void SessionBind(const string &external_id, const string &handle);
	bool SessionHandleFor(const string &external_id, string &handle);
	//! spec 120.3 addendum: whether the session bound to `external_id` ended in a view-as mode (a door then
	//! refuses to seat that id again), and whether the session `handle` is in one now
	bool SessionViewAsEnded(const string &external_id);
	bool SessionInViewAs(const string &handle);
	void SessionMarkPerCall(const string &handle);
	bool SessionPerCall(const string &id);
	//! Drop every session and binding, and say how many there were. What a door does when it closes:
	//! the connections it served will never come back, and nothing else can tell that they are gone.
	idx_t SessionCloseAll();

	//! Drop every session that has expired or gone idle, and the bindings pointing at them; returns how
	//! many went (spec 044). Runs on request through `acl_session_sweep()`, and by itself inside
	//! SessionOpen - the operation that grows the map is the one that pays to clean it, so there is no
	//! thread to own and no cost on a quiet instance.
	idx_t SessionSweep();
	//! spec 095: what the doors advertise and run - every issuer whose connection resolves, with its
	//! clients. `client_secret` (read from the secrets service) is for the password handshake alone:
	//! a caller surfaces chosen fields, never the struct.
	struct DoorClient {
		string name, client_id, client_secret;
		vector<string> flows;
		vector<string> audiences;
	};
	struct DoorIssuer {
		string name, url;
		bool kubernetes = false;
		vector<DoorClient> clients;
	};
	//! `with_client_secrets` only for the password handshake: discovery answers unauthenticated callers
	//! and has no use for a client secret, so it never holds one
	vector<DoorIssuer> DoorIssuers(bool with_client_secrets = false);
	//! The discovery document, cached briefly per policy version: unauthenticated callers must not make
	//! every request a read of the secrets service (spec 095 review)
	struct DoorDocumentCache {
		int64_t policy_version = -2;
		std::chrono::steady_clock::time_point at;
		string document;
	};
	DoorDocumentCache door_document; // guarded by `lock`
	//! spec 096: what the load report reads of the policy (the group known, the profile's target),
	//! cached a few seconds - its callers are not authenticated, and each read is a catalog query
	struct NodeLoadPolicy {
		std::chrono::steady_clock::time_point at;
		string group;
		bool group_known = false;
		bool group_default = false;
		string target = "null";
		uint64_t writes = 0; // the catalog's local_writes when read: a write here invalidates it at once
		bool valid = false;
	};
	NodeLoadPolicy node_load_policy; // guarded by `lock`
	//! the policy catalog's count of writes committed on this node (0 without a catalog)
	uint64_t CatalogLocalWrites();
	//! spec 095: the identity model in force (memory, catalog or function driver)
	shared_ptr<const IdentityModel> Identity();
	//! spec 095: an identity write. `edit` changes a copy of the model; the whole result is validated
	//! (secrets read, privileged roles judged) and stored. A function-driver source refuses.
	void EditIdentity(const char *function, const std::function<void(IdentityModel &)> &edit);
	//! spec 095: a secret of the node's secrets service (spec 082) by name, its fields as text. False
	//! when the service has no secret of that name and type. Read on a connection of the store's own,
	//! so the service sees the node as the caller - never a principal's session.
	bool ReadIdentitySecret(const string &service, const string &name, const string &type,
	                        case_insensitive_map_t<string> &fields);
	// spec 192: native users - a secret of type acl_user each, read on the store's own connection as the node
	//! Where users live: the secrets service attached (`named`, or the one), else - a standalone node - the node's
	//! persistent `local_file` storage; a cluster node without a service refuses
	string NativeUserStorage(const string &named);
	//! Where users are read: every secrets service attached, else - a standalone node keeping persistent secrets - its
	//! `local_file`; none on a cluster node without a service. No storage is no user, never a refusal of every sign-in
	vector<string> NativeUserStorages();
	vector<string> SecretServicesAttached();
	//! The user of `login` from where users live; false when there is none. Throws when the storage cannot answer.
	bool ReadNativeUser(const string &login, NativeUser &out);
	//! The same, kept 60 s in the instance's object cache (a ticket is verified on every Flight call). A miss is kept
	//! too, apart and a bounded number of them: whoever writes a ticket names the login (spec 273)
	bool CachedNativeUser(const string &login, NativeUser &out);
	//! Which key the user has (never the key), by CachedNativeUser; 0 when there is no such user
	uint64_t NativeUserKey(const string &login);
	//! spec 273: ends the session of a native user who was dropped or has a new password, on whatever node that was
	//! done. Looks at most each NATIVE_JUDGED_EVERY_SECONDS, at a session in use
	void JudgeNativeSession(const string &handle);
	static constexpr int64_t NATIVE_JUDGED_EVERY_SECONDS = 10;
	static constexpr idx_t NATIVE_MISSES = 1024;
	mutex native_misses_lock;
	unordered_map<string, int64_t> native_misses; // login -> when it was not found
	void ForgetNativeUser(const string &login);
	//! Writes the user's secret into `user.storage` (a replace keeps nothing of the old one but what `user` carries);
	//! `trace` is the calling statement's (spec 204), carried onto the write's own connection
	void WriteNativeUser(const NativeUser &user, bool replace, const AclStatementTrace *trace = nullptr);
	bool DropNativeUser(const string &login, const string &storage, const AclStatementTrace *trace = nullptr);
	//! Every user where users live, without verifiers or keys
	vector<NativeUser> NativeUsers();
	//! `acl_user_ticket_lifetime` (GLOBAL, seconds)
	int64_t NativeTicketLifetime();
	//! A ticket's principal (issuer `local`, the login, the ticket's roles and claims): the user's key, the mac, the
	//! expiry unless `ignore_exp` (a session's 'connect' binding). Throws `token rejected` as a JWT's check does.
	void VerifyTicketPrincipal(const string &ticket, Principal &out, bool ignore_exp, int64_t *expires_at = nullptr);
	//! A sign-in: the ticket and its principal, or the refusal; `outcome` is the counter's. With
	//! `unknown_falls_through` (a door whose IdP takes the password of a login the node does not know) an unknown login
	//! answers `unknown` - nothing counted, nothing audited - and the door goes on to its IdP.
	//! `check_wait_ms`: how long it may wait for its turn to check the password.
	struct SignInResult {
		string ticket;
		int64_t expires_at = 0;
		Principal principal;
		string outcome;
		string refusal;
	};
	//! `address`: the client's, as the door saw it (spec 269: failures count by it too)
	SignInResult NativeSignIn(const string &login, const string &password, const string &door, const string &address,
	                          bool unknown_falls_through = false, int64_t check_wait_ms = SignInLimits::CHECK_WAIT_MS);
	void AuditSignInRefused(const string &door, const string &login, const char *reason_code, const string &reason);
	//! Ends this node's sessions of one principal (a native user whose password changed or who was dropped)
	idx_t SessionKillPrincipal(const string &issuer, const string &subject);
	SignInLimits sign_in_limits;
	//! spec 273: the same for the passwords the Flight door passes on to an identity provider - apart, so they crowd
	//! out none of the native users' counts
	SignInLimits idp_sign_in_limits;
	//! spec 193: the override's grammars (its AclParserInfo's) - a door routes a client's text on the same rules
	shared_ptr<AclGrammarCache> grammar;
	//! The sweep proper; the caller holds the lock and has read the settings before taking it.
	idx_t SweepLocked(int64_t now, int64_t skew, int64_t idle, bool exp_binds);
	//! The node's sessions at one look: the live total (not expired, not idle), and every record per door and per
	//! charged group with that group's max
	struct SessionTally {
		idx_t live = 0;
		vector<std::pair<string, int64_t>> by_door;
		vector<std::pair<string, std::pair<idx_t, idx_t>>> by_group;
		//! spec 175: the latest `last_used` of the records counted (live or not yet swept), unix seconds
		int64_t last_used = 0;
	};
	//! Taken under one lock, `besides` (an ops id) left out of every count when it is a session of one call (spec
	//! 066's addendum: the calling call's own). Counted apart, a call's own session that ended between two looks was
	//! counted by the first and not found by the next to be left out (the drain e2e's `sessions_live 2`).
	SessionTally SessionTallyBesides(const string &besides);
	//! The same look; `judge_live` false leaves `live` 0 and reads no setting (the gauge's door counts: a setting is
	//! read through the policy catalog, which a gauge reader must not reach)
	SessionTally Tally(const string &besides, bool judge_live);
	//! A door refused a client before any session (spec 079: the node's seats): the `session refused`
	//! event, with nobody's principal, so the counters and the audit see it like any other refusal.
	void AuditSessionRefused(const string &door, const char *reason_code, const string &reason);
	//! The same, for a session the door already resolved: the event names its principal and ops id
	void AuditSessionRefused(const string &door, const string &handle, const char *reason_code, const string &reason);
	//! spec 135: a session a door seated for a client whose session this node did not know - `moved` (its context
	//! restored: `what` names the items, never their values) or `move_refused` (`what` is what was lost)
	//! spec 222: a `session` event `trace_on` / `trace_off` - that a session is traced, never what it ran
	void AuditSessionTrace(const Principal &principal, const string &door, const string &id, const string &detail);
	void AuditSessionMove(const string &door, const string &handle, bool refused, const char *reason_code,
	                      const string &what);
	void SessionMarkDeclaredViewAs(const string &handle);
	bool SessionDeclaredViewAs(const string &id);
	//! A door's connection is gone (spec 079: quack's DISCONNECT, or its heartbeat lease ran out): the
	//! session bound to it (SessionBind) ends now with `how`, instead of waiting out the idle timeout.
	void SessionEndBound(const string &external_id, const char *how, const string &note = string());
	//! One live session, for the admin ops surface (spec 050) - never the handle.
	struct SessionInfo {
		string id;
		string subject;
		vector<string> roles;
		int64_t expires_at = 0;
		int64_t idle_seconds = 0;
		//! spec 069 addendum: the door that opened it, the audit level IN FORCE (the session's own,
		//! or the instance's when it has none) and which of the three decided - `instance`,
		//! `policy` (the extended extension's rule) or `override` (the operator's).
		string door;
		string level;
		string level_source;
		//! spec 074 slice 3: the profile level IN FORCE and which of the three decided it
		string profile_level;
		string profile_source;
		//! spec 085: the resource groups its roles are in, and the one it is charged to
		vector<string> groups;
		string charged_group;
		//! spec 222: traced until (unix microseconds; 0 = not traced)
		int64_t trace_until_us = 0;
		//! spec 223: a pool's record of a user - the pool session's ops id ("" for every other session)
		string actor_session;
	};
	//! A snapshot of the live sessions - admin-only (the door's, not a principal's).
	vector<SessionInfo> SessionList();
	//! End the session with this ops id; true if one was found. Admin-only.
	bool SessionKill(const string &id);
	//! spec 114: a session's `USE`, by its ops id (Principal::session - never the handle)
	bool SessionUse(const string &id, const string &vcat, const string &schema);
	void SessionUseOf(const string &id, string &vcat, string &schema);
	//! spec 120.3: the session's view-as role (empty clears it); false when the session is gone
	bool SessionViewAs(const string &id, const string &role);
	string SessionViewAsOf(const string &id);
	//! The same by the session's handle: one lookup
	string SessionViewAsBy(const string &handle);
	//! the role is one the policy defines (a catalog's roles table; any name in memory mode)
	bool RoleDefined(const string &role);
	//! spec 117: the door a session was opened by, by its ops id ('' = none / unknown)
	string SessionDoorOf(const string &id);
	//! spec 114: the virtual catalogs the principal holds a grant on, and its MAIN one ('' when not
	//! unique); empty in memory mode
	vector<string> PrincipalCatalogs(const Principal &principal);
	string PrincipalMainCatalog(const Principal &principal);
	//! Settings behind the two rules (spec 044): seconds a session may go unused before it is dead
	//! (0 = never), and how many may live at once (0 = unlimited).
	int64_t SessionIdleTimeout();
	//! spec 059: true when acl_session_token_binding = every_use - the token exp is re-judged on every
	//! use of a live session; false (connect, the default) binds freshness to establishment only.
	bool SessionExpEveryUse();
	int64_t MaxIngestRows();
	//! spec 070: rows a statement may hand out through a door (0 = unlimited), and the seconds an open
	//! Flight result stream may sit unpulled before the session's next statement supersedes it
	//! spec 071: the prefixes a KEYS FROM location may start with (acl_jwks_locations), and the
	//! judgement of one location against them - `why` says which list refused it
	string JwksLocations();
	bool JwksLocationAllowed(const string &uri, string &why);
	//! spec 130: the CA bundle the OIDC core's own client trusts beside the system's roots on the doors' requests -
	//! the instance's GLOBAL `ca_cert_file` (httpfs's setting; "" without httpfs or when unset), never the policy's
	string CaBundle();
	//! spec 071: what the node trusts right now - one row per issuer that reads its keys
	struct JwksCacheRow {
		string issuer, location, error;
		bool allowed = false;
		int64_t fetched_at = 0, tried_at = 0; // seconds since epoch; 0 = never
		int64_t keys = -1;                    // -1 = nothing cached
		vector<string> kids;
	};
	vector<JwksCacheRow> JwksCacheRows();
	//! spec 071: drop the cached document of one issuer ("" = every issuer); the next token re-reads
	int64_t JwksDropCache(const string &issuer);
	int64_t MaxResultRows();
	//! spec 085: the row cap of a session's statements - its groups' `max_result_rows`, else the node's
	int64_t MaxResultRowsFor(const string &handle);
	//! spec 085: where a session's statements stand in the line for a stream - its groups' `queue_priority`
	int64_t QueuePriorityFor(const string &handle);
	int64_t FlightStreamIdleSeconds();
	//! spec 238: seconds a Flight prepared statement runs as it was decided before it is prepared again (0 = no limit)
	int64_t FlightPreparedLifetimeSeconds();
	//! spec 174: seconds a Flight ingest may wait for its next batch before the load rolls back (0 = no limit)
	int64_t FlightIngestIdleSeconds();
	int64_t MaxSessions();
	//! spec 223: acl_max_acting_records - the users one pool session may act for at once (0 = unlimited)
	int64_t MaxActingRecords();
	//! spec 270: how many calls in a user's context are open on the node at once (acl_max_user_calls; 0 = unlimited)
	idx_t MaxUserCalls();

	//! Is an ACL door serving on this instance (spec 043)? Set by `acl_quack_serve`, cleared when the
	//! last door stops. It gates the one thing we do to statements nobody prefixed: refusing a drained
	//! quack stream. That refusal exists because a client *we serve* caused the statement; where no
	//! door of ours is open, a plain quack server's own ingest is its business, and breaking it would
	//! be us disabling an unrelated feature for anyone who merely loads this extension. Measured, not
	//! supposed: the throughput benchmark's un-ACL'd baseline could not bulk-load at all.
	void SetDoorOpen(bool open);
	bool DoorOpen();

	//! Drain (spec 066): stop seating new clients while established sessions keep working, so an
	//! operator can rotate the node out gracefully. Runtime state, not configuration - a restarted
	//! node serves. SetDraining returns the previous value (acl_resume tells whether it did anything).
	bool SetDraining(bool value);
	bool Draining() const;
	//! spec 140: a served door's certificate - its watcher's report, or the pair read once at serve - and
	//! its stop forgetting it; DoorCertificates lists them, by door uri, for the load report.
	void NoteDoorCertificate(const string &uri, const DoorCertificateStatus &status);
	void ForgetDoorCertificate(const string &uri);
	vector<DoorCertificateStatus> DoorCertificates() const;

	//! Grant/revoke a GLOBAL ACL-administration bundle for a role (spec 009 / 117). Managing one catalog
	//! is not granted here - it is a capability of the catalog grant itself ({"manage": true}). A role
	//! holds several bundles; RevokeAdmin with no scope takes every one of them, the per-catalog manage
	//! capabilities and the point grants on `platform` - de-privileging a role takes all of it.
	void GrantAdmin(const string &role, AdminScope scope);
	void RevokeAdmin(const string &role, const string &scope = string());
	//! spec 117: a point grant on one object of the `platform` catalog (kind view | function), or a
	//! deny (allowed = false), and its revoke. Only a passthrough scope writes them (the authorizer).
	void GrantPlatform(const string &role, const string &kind, const string &object, bool allowed);
	void RevokePlatform(const string &role, const string &kind, const string &object);
	//! What a principal may do with the ACL - a SET of bundles, never an order (spec 117).
	//! `unrestricted_manage` is a separate flag rather than a sentinel inside `catalogs`: an empty/odd
	//! catalog name must never widen a grant (spec 009).
	//! spec 239: the kinds `platform_grants` holds a role's rights to a policy set under
	static constexpr const char *PLAN_SET_KIND = "plan_policy_set";
	static constexpr const char *SYNC_SET_KIND = "sync_policy_set";
	struct AdminRights {
		//! the break-glass: everything, `ACL NATIVE`, grants on `platform` and the bundles
		bool passthrough = false;
		//! the `policy` bundle - spec 009's unrestricted `manage`: the policy views and functions
		bool unrestricted_manage = false;
		//! spec 097: may read the load report and the metrics, and (spec 117) the node views - the
		//! `observe` bundle, or implied by passthrough and by a global `manage` row (a catalog-scoped
		//! manage and the `policy` bundle are not the node's)
		bool observe = false;
		//! spec 118: the `operate` bundle - observe + the node's runtime (kill, a session's audit level and
		//! profile, drain / resume); implied by passthrough
		bool operate = false;
		//! spec 118: the `cluster` bundle - operate + the cluster profile (ACL CLUSTER …), its views and the
		//! drift; never a physical source's data; implied by passthrough
		bool cluster = false;
		//! spec 097: an `admins` row whose scope this build does not know, or one that grants nothing
		//! here (an observe row scoped to a catalog). It grants nothing, but the role stays privileged
		//! (spec 095) - a later scope must not open its role to IdP group names
		bool unknown_scope = false;
		//! catalogs this principal may manage, compared case-insensitively (spec 116): the policy holds one
		//! spelling per catalog name and a write lands on it
		std::set<string> catalogs;
		//! spec 117: the point grants on `platform` - `<kind>:<object>` (lowercase) -> allowed; a deny
		//! (false) anywhere among the roles wins
		std::map<string, bool> platform;

		//! the policy bundle or the break-glass
		bool Policy() const {
			return passthrough || unrestricted_manage;
		}
		//! spec 239: GRANT PLAN | SYNC ON POLICY SET - `plan` is held with either
		bool PolicySetRight(const string &set, bool sync) const;
		//! a point grant: 1 granted, 0 denied, -1 none
		int PlatformGrant(const string &kind, const string &object) const;
		//! may run a management statement at all (spec 097's "may administer"): a bundle that writes, a
		//! catalog's manage, or a point grant on a platform function - never observe alone
		bool MayAdminister() const;
		//! spec 095 / 117: a role holding any of it is reached only through a client's own mapping
		bool Privileged() const;
		//! the bundles held, by name, for console_info
		vector<string> Bundles() const;
	};
	//! The principal's effective rights: the strongest over its roles and its catalog grants
	AdminRights AdminRightsOf(const Principal &principal);
	//! whether the principal holds this node's own rights - reads a view of the node's or calls one of its operations
	//! (`platform.node_load`, `sessions`, `KILL SESSION`, `RESUME NODE`, ...): the call a draining node seats (spec
	//! 066's addendum), so the person who watches a drain, ends its stragglers or resumes the node reaches it
	bool MayOperateNode(const Principal &principal);
	//! spec 120.3: why `rights` may not view the catalog as `role` (empty: it may) - the one judgment the authorizer
	//! (SET SESSION VIEW AS), every batch of a session in the mode and the Flight door's x-acl-view-as share
	string ViewAsRefusal(const AdminRights &rights, const string &role);
	//! spec 095 / 117: the role holds any administration (a bundle, a catalog's manage, a point grant on
	//! platform) - reached only through a client's own mapping, mapped only by passthrough
	bool RolePrivileged(const string &role);
	//! Whether a role exists (UNMAPPED AS ROLE, a native user's roles); RolePrivileged says whether it administers
	bool RoleKnown(const string &role);
	//! Whether an anonymous `ACL ADMIN` (no principal) is still permitted: always in the in-memory
	//! dev mode, and with a policy source only when acl_allow_anonymous_admin is on (spec 009).
	bool AnonymousAdminAllowed();

	//! spec 145: the policy of `capability` (a read's `select` by default, a DML target's verb) - the union of the
	//! principal's grant rows that hold it
	bool ResolveTable(const Principal &principal, const string &vname, TablePolicy &out,
	                  const string &capability = "select");
	//! spec 145: one role's own policy on an object, for the operator's screens - under `select` when it holds it, else
	//! under the first verb it holds (a role's policy is the same under each capability it holds; under one it lacks,
	//! none of it applies)
	bool ResolveTableOwnPolicy(const Principal &principal, const string &vname, TablePolicy &out);
	bool ResolveTableFunction(const Principal &principal, const string &vname, TablePolicy &out);
	bool ResolveScalarFunction(const Principal &principal, const string &vname, TablePolicy &out);

	//! spec 072: the resolver seam every non-virtual function flows through. The categories and the
	//! grants come from the policy source - the catalog's three tables, or the shipped seed in memory
	//! mode and for a function-driver source without the category slots - and the never set is code.
	//! `name` is the function as the principal wrote it, `kind` where it sits. A lookup in a model
	//! built when the policy loaded: nothing on the query path reads the source (spec 065).
	FunctionDecision ResolveFunction(const Principal &principal, const QualifiedName &name, FunctionKind kind);
	//! The model the resolver reads right now - a snapshot; a policy change swaps a new one in
	shared_ptr<const FunctionCategoryModel> FunctionModel();
	//! Memory mode's writers: edit a copy of the model and swap it in. With a catalog, write rows instead.
	void EditMemoryFunctions(const std::function<void(FunctionCategoryModel &)> &edit);

private:
	//! spec 269: how many quack clients the node seats (0 = the door counts none)
	idx_t QuackSeats() const;
	//! Everything SessionOpen does, including what can throw against the policy source. Split out so
	//! the caller is one try and this stays readable; `principal` is filled as far as verification
	//! got, so a refusal event can still name who was trying. PRIVATE on purpose: calling it
	//! directly is how the guard above would be bypassed, and a door must never be able to.
	string SessionOpenBody(const string &token, const string &door, Principal &principal, SessionOpenInfo &opened,
	                       const string &replacing, string *placement, vector<string> *placement_groups,
	                       bool despite_drain, bool per_call, string *refusal);
	//! A session's token verified as SessionOpenBody verifies it (spec 223 shares it): a native ticket, an IdP's JWT,
	//! the dev stub. "" = verified (`principal`, `expires_at`, `issuer` filled); else the refusal's code, `reason` its
	//! text. `role_claims`: the roles' default claims merged (an acting record merges them after its cut)
	string VerifySessionToken(const string &token, Principal &principal, int64_t &expires_at, string &issuer,
	                          bool role_claims, string &reason);
	//! Whether a session's `exp` is judged: on every use when acl_session_token_binding says so, and always for a
	//! pool's record (spec 223 - its token is the one a pool's call carried, and tresor's grant ends with it)
	//! spec 223: a record in use keeps its pool's session alive (caller holds the lock)
	void TouchPoolLocked(const Session &session, int64_t now);
	static bool ExpJudged(const Session &session, bool exp_binds) {
		return (exp_binds || !session.acting_for.empty()) && session.expires_at > 0;
	}

	bool Resolve(const case_insensitive_map_t<case_insensitive_map_t<TablePolicy>> &space, const Principal &principal,
	             const string &vname, TablePolicy &out);

	//! The real JWT path of VerifyPrincipal (spec 095): route `iss` to its issuer, verify against its
	//! keys, route the token to exactly one client, and make roles and attributes of it; throws on any
	//! failure with the reason noted. `expires_at` gets the token's exp.
	void VerifyJwtPrincipal(const string &token, const string &issuer, Principal &out, bool ignore_exp = false,
	                        int64_t *expires_at = nullptr);
	//! The memory-mode role-default claims of `out.roles`, merged under the explicit ones (the token's
	//! win). One helper for both principal paths - the prefix (VerifyJwtPrincipal) and the session
	//! (SessionOpen) - so the same token can never carry different claims through a door than through
	//! a gateway (spec 040's contract; the 2026-09-03 review finding).
	void MergeMemoryRoleDefaults(Principal &out);
	//! spec 095: an issuer's connection as resolved now - its URL, where its keys come from and which
	//! algorithms it signs with (the secret's, else discovery's)
	struct ResolvedIssuer {
		string name, url;
		string keys_json;  // pasted keys (a secret's KEYS)
		string keys_from;  // a secret's KEYS_FROM, or discovery's jwks_uri
		string key_source; // "secret <service>.<name>" | "discovery <location>"
		case_insensitive_set_t algs;
		bool kubernetes = false; // spec 225: its documents are read with the node's service account
	};
	//! The issuer's URL: its own, or its secret's; false when the secret cannot be read
	bool IssuerUrl(const IdentityIssuer &issuer, string &url);
	ResolvedIssuer ResolveIssuer(const IdentityIssuer &issuer, const string &url);
	//! A client's audiences, client id and secret: its own, or its secret's
	struct ResolvedClient {
		vector<string> audiences;
		string client_id, client_secret;
	};
	ResolvedClient ResolveClient(const IdentityClient &client);
	//! The keys to verify with: pasted, or a document read through duckdb's filesystem and cached by
	//! location (spec 023's rules); `kid` is the token's, so a key that rotated in triggers one re-read
	string IssuerKeys(ResolvedIssuer &issuer, const string &kid);
	//! A document by location through the cache - an issuer's discovery document or a JWKS. `kid`
	//! (JWKS only) forces one early re-read when the cached document lacks it.
	shared_ptr<const string> CachedDocument(const string &location, const ResolvedIssuer &issuer, const string &kid,
	                                        bool is_jwks);
	//! Read a document through duckdb: a local path out of the box, https with httpfs. Of a bounded size, no redirect
	bool ReadDocumentText(const string &uri, string &out, string &error);
	//! spec 225: read a cluster's own issuer - the node's service account token in the header, TLS verified by the
	//! cluster's CA alone, no redirect; `error` names the setting and the path, never the token
	bool ReadClusterDocument(const string &uri, string &out, string &error);
	//! spec 225: `acl_kubernetes_token_file` / `acl_kubernetes_ca_file`, this node's own
	string KubernetesFile(const char *setting, const char *name);
	//! A `connection_changed` policy event when an object's resolved connection differs from the last
	void NoteConnection(const string &kind, const string &name, const string &connection);
	//! acl_jwt_clock_skew setting (seconds); the memory mode uses the 60s default (no db handle)
	int64_t JwtClockSkew();
	int64_t JwksRefreshInterval();
	int64_t JwksMaxStale();
	// catalog-backend bridges, defined in acl_policy_catalog.cpp (the backend type stays private there)
	bool CatalogResolveTable(const Principal &principal, const string &vname, TablePolicy &out,
	                         const string &capability);
	bool CatalogResolveFunction(const Principal &principal, const string &vname, bool table_kind, TablePolicy &out);
	//! spec 072: the backend's model of the function categories; nullptr when the source has none (a
	//! function-driver source without the slots), which reads as the seed
	shared_ptr<const FunctionCategoryModel> CatalogFunctionModel();
	void CatalogLoadRoleClaims(Principal &principal);
	shared_ptr<const IdentityModel> CatalogIdentity();
	void CatalogKnownRoles(const vector<string> &values, case_insensitive_set_t &known_roles);
};

//! spec 095: the `oidc_issuer` and `oidc_client` secret types an issuer's and a client's connection
//! is kept in (acl_identity_store.cpp)
void RegisterIdentitySecretTypes(ExtensionLoader &loader);

//! spec 150 4a: a revoke that finds nothing to remove is refused, naming the role and what it held not
[[noreturn]] void ThrowNothingToRevoke(const string &role, const string &what);

//! The store's entry in the instance's object cache (spec 069): what `PolicyStore::Of(db)` reads.
//! A weak reference - the cache must not keep the store alive past the extension's own ownership.
//! Its destruction is also the audit's shutdown seam: the instance resets its object cache early in
//! its own teardown, while the file system and the sinks are still whole, so the pipeline drains
//! there - not from whatever destructor happens to release the store last.

//! Who a principal is (spec 227): the issuer, the subject within it, the sorted roles and claims, each after its
//! length. Two tokens of one principal (a reconnect, a refresh) are one identity, two principals never are. The one
//! answer to "is this the same caller": a session's owner, a ticket's, a moved state's, a pool's record. Never shown or
//! stored
string PrincipalIdentity(const Principal &principal);

//! spec 251: door names as the policy keeps them - folded, each once, in order. One that is no door is refused, `what`
//! naming who asks
vector<string> CanonicalDoors(const vector<string> &names, const string &what);
//! ... and those of acl_default_doors, a comma-separated list ('' is none)
vector<string> DoorsOfSetting(const string &text);
constexpr const char *DEFAULT_DOORS = "flight";

//! The code of a verification that threw `message`: the note it left (taken), else `principal` for a token the policy
//! refused and `source_error` for anything else - the node could not judge it
string TokenRefusalCode(const string &message);

//! spec 227: a temporary table under `x-acl-act-as`. acl-clients types a refusal as the session's by these words
constexpr const char *ACT_AS_NO_TEMP =
    "acl: act_as - a statement run for a user makes no temporary table: the session is the pool's";

class PolicyStoreHandle : public ObjectCacheEntry {
public:
	~PolicyStoreHandle() override;
	static string ObjectType() {
		return "acl_policy_store";
	}
	string GetObjectType() override {
		return ObjectType();
	}
	optional_idx GetEstimatedCacheMemory() const override {
		return optional_idx(); // never evicted: a handle, not a cache
	}
	weak_ptr<PolicyStore> store;
};

//! Carried on each admin setup scalar function (function_info); reaches the same store at execution.
struct AclScalarInfo : ScalarFunctionInfo {
	explicit AclScalarInfo(shared_ptr<PolicyStore> store_p) : store(std::move(store_p)) {
	}
	shared_ptr<PolicyStore> store;
};

//! What every acl_* scalar is registered with. Fallible: the function refuses at execution time - a
//! bad predicate, a name in use, a missing target - and an unmarked function turns those refusals
//! into INTERNAL errors. Volatile: the function changes per-instance state or reads state that
//! changes under it, so the optimizer may not fold it at plan time - a folded call runs while the
//! statement is planned and may run again when it executes, and the second call sees the world the
//! first one changed (`acl_quack_stop(uri) LIKE '%closed%'` stopped the door, then reported that
//! nobody served it).
//! spec 120.5: who a principal is as an object's `created_by` records it - `<issuer>|<subject>` for a token, the role
//! (roles, comma-joined) for a gateway's ACL ROLE
inline string AuthorOf(const Principal &principal) {
	if (!principal.subject.empty()) {
		return principal.issuer + "|" + principal.subject;
	}
	return StringUtil::Join(principal.roles, ",");
}

//! spec 120.5: the author an admin function writes as `created_by` (AuthorScope sets it around the call; empty outside)
string AuthorInScope();
//! spec 120.5: the writer's roles (joined by \x1f) when the source gate bound it - an administrator below policy
string AuthorRolesInScope();

inline void MarkAclScalar(ScalarFunction &function, const shared_ptr<PolicyStore> &store) {
	function.SetExtraFunctionInfo(make_shared_ptr<AclScalarInfo>(store));
	function.SetFallible();
	function.SetVolatile();
	// spec 264: a definition's probe runs what its author wrote on a connection of the node's own - none of acl's
	// functions is there to be called
	auto inner = function.GetFunctionCallback();
	if (inner) {
		function.SetFunctionCallback([inner](DataChunk &args, ExpressionState &state, Vector &result) {
			if (state.HasContext() && InProbe(state.GetContext())) {
				throw BinderException("acl: a definition calls none of acl's own functions");
			}
			inner(args, state, result);
		});
	}
}

} // namespace acl
} // namespace duckdb
