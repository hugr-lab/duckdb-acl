// The catalog-DB policy backend (spec 006), shared by the module's translation units: the SQL
// helpers, the grant-union policy types and the CatalogBackend declaration. The read path and the
// PolicyStore delegations are acl_policy_catalog.cpp, the writers acl_catalog_admin.cpp, the
// metadata listings acl_metadata_listing.cpp, the probe/bind validators acl_catalog_validation.cpp.

#pragma once

#include "acl_policy.hpp"
#include "acl_policy_chunks.hpp"

#include "duckdb/common/error_data.hpp"
#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/query_result.hpp"
#include "duckdb/main/database.hpp"
#include "yyjson.hpp"

#include <algorithm>
#include <set>

#include <atomic>
#include <mutex>
#include <chrono>
#include <condition_variable>

namespace duckdb {
namespace acl {

class ResultRows;
struct AclSchemaStatement; // acl_schema_sql.hpp, generated (spec 196)
namespace acl_detail {

inline string Ident(const string &value) {
	return "\"" + StringUtil::Replace(value, "\"", "\"\"") + "\"";
}

inline string Lit(const string &value) {
	return "'" + StringUtil::Replace(value, "'", "''") + "'";
}

inline string LitList(const vector<string> &values) {
	vector<string> quoted;
	for (auto &value : values) {
		quoted.push_back(Lit(value));
	}
	return StringUtil::Join(quoted, ", ");
}

//! The policy one role's grant chain imposes on one object (spec 011): the levels' predicates AND-ed, and - spec 158 -
//! the object grant's columns (a test on names) and masks. A catalog grant states no columns: a stored list there (an
//! older build's) refuses the read
struct GrantPolicy {
	bool unchecked = false;    // some level's predicate was never bound (spec 027)
	vector<string> predicates; // AND-ed together
	RoleColumns columns;       // the object grant's COLUMNS and MASK
	//! a catalog grant's stored COLUMNS (spec 158: none is written) - the read refuses on it
	string catalog_columns;
	//! a stored list or mask that does not read (spec 158) - the read refuses on it
	string unreadable;

	bool Restricts() const {
		return !columns.test.All() || !columns.masks.empty();
	}

	//! Fold one level of the chain in; empty strings mean "this level says nothing". `rls_checked`
	//! records whether that level's predicate was actually bound when it was written (spec 027).
	void Narrow(const string &rls, bool rls_checked = true) {
		if (!rls.empty()) {
			predicates.push_back(rls);
			if (!rls_checked) {
				unchecked = true;
			}
		}
	}
	//! The object grant's COLUMNS and MASK as stored
	void ReadColumns(const string &column_text, const string &mask_text) {
		try {
			columns.test = ReadColumnTest(column_text);
			columns.masks = ReadMasks(mask_text);
		} catch (std::exception &ex) {
			unreadable = ErrorData(ex).RawMessage();
		}
	}

	string Predicate() const {
		if (predicates.empty()) {
			return string();
		}
		if (predicates.size() == 1) {
			return predicates[0];
		}
		vector<string> wrapped;
		for (auto &predicate : predicates) {
			wrapped.push_back("(" + predicate + ")");
		}
		return StringUtil::Join(wrapped, " AND ");
	}
};

//! The union of what the principal's roles are granted on one object: a principal may do what any of
//! its roles may, so predicates are OR-ed (a role without one lifts the restriction entirely) and - spec 158 - the
//! columns united by `UniteRoleColumns`
struct GrantUnion {
	bool any = false;              // at least one role's grant was seen
	bool unrestricted_rls = false; // some role has no predicate -> no predicate at all
	bool unchecked = false;        // some contributing predicate was never bound (spec 027)
	vector<string> predicates;
	vector<RoleColumns> roles;
	//! why the read refuses, when a role's grant does not read (spec 158)
	string refusal;

	void Add(const GrantPolicy &policy) {
		any = true;
		auto predicate = policy.Predicate();
		if (predicate.empty()) {
			unrestricted_rls = true;
		} else {
			predicates.push_back(predicate);
			unchecked = unchecked || policy.unchecked;
		}
		if (!policy.catalog_columns.empty() && refusal.empty()) {
			refusal = "a catalog grant states COLUMNS (\"" + policy.catalog_columns +
			          "\"), which only an object grant states since spec 158";
		}
		if (!policy.unreadable.empty() && refusal.empty()) {
			refusal = policy.unreadable;
		}
		roles.push_back(policy.columns);
	}

	//! The roles' columns united (refuses two different masks of one column)
	RoleColumns Columns(const string &object) const {
		return UniteRoleColumns(roles, object);
	}

	//! Only meaningful together with a non-empty Predicate(): a role without one lifts the restriction
	//! entirely, and there is then no predicate left to have gone unchecked.
	bool Unchecked() const {
		return unchecked && !unrestricted_rls && !predicates.empty();
	}

	string Predicate() const {
		if (unrestricted_rls || predicates.empty()) {
			return string();
		}
		if (predicates.size() == 1) {
			return predicates[0];
		}
		vector<string> wrapped;
		for (auto &predicate : predicates) {
			wrapped.push_back("(" + predicate + ")");
		}
		return StringUtil::Join(wrapped, " OR ");
	}
};

//! spec 158 review: whether a mask over an object with its own column list reads those columns by plain name only -
//! no subquery, star or field path (they would read the physical row the projection is built over); `why` otherwise
bool MaskReadsColumnsPlainly(const string &mask, string &why);

//! spec 158: `SELECT <the test as a COLUMNS selector> FROM (SELECT * REPLACE (<masks>) FROM (<inner>))` - a grant
//! over a read whose columns are the object's
string GrantOverSql(const RoleColumns &columns, const string &inner);

//! spec 146: the union is per object - rows OR-ed, columns united independently (spec 011, 158) - so two roles that
//! narrow one object differently unite into cells neither reads: B's columns on A's rows. Every such pair, with the
//! columns it adds. A's rows are read whole by A and by every role whose filter is A's or none; a column of B is
//! theirs when one shows it as B does (unmasked, or masked where B masks it). B without a filter, or with A's, adds
//! nothing B does not read itself. `known` = the object's columns (empty: unknown - B's every column is `*`).
//! Predicates compare as given: the caller normalizes. One pair per set of rows (a filter, named by its first role)
//! and B; at most `max_pairs` + 1 (more = there are more).
inline vector<UnionWidening> RoleUnionWidens(const vector<std::pair<string, GrantPolicy>> &roles,
                                             const vector<string> &known, idx_t max_pairs) {
	vector<string> predicates;
	for (auto &role : roles) {
		predicates.push_back(role.second.Predicate());
	}
	auto everything = [&](idx_t c) {
		return !roles[c].second.Restricts();
	};
	// what the union reads of B's column, read by role c as well: c shows it, and unmasked unless B masks it
	auto covers = [&](idx_t c, const string &name, bool masked_item) {
		auto &columns = roles[c].second.columns;
		if (!columns.test.Admits(name)) {
			return false;
		}
		return !MaskOf(columns.masks, name) || masked_item;
	};
	vector<idx_t> open_readers;
	for (idx_t c = 0; c < roles.size(); c++) {
		if (predicates[c].empty()) {
			if (everything(c)) {
				return {}; // one role reads every cell of the object
			}
			open_readers.push_back(c);
		}
	}
	vector<UnionWidening> out;
	vector<string> classes;
	for (idx_t a = 0; a < roles.size(); a++) {
		if (std::find(classes.begin(), classes.end(), predicates[a]) != classes.end()) {
			continue;
		}
		classes.push_back(predicates[a]);
		vector<idx_t> readers = open_readers; // A's rows: the roles with A's filter, and those with none
		bool all = false;
		for (idx_t c = 0; c < roles.size(); c++) {
			if (predicates[c] == predicates[a]) {
				readers.push_back(c);
				all = all || everything(c);
			}
		}
		if (all) {
			continue; // every column of A's rows is read
		}
		auto covered = [&](const string &name, bool masked_item) {
			for (auto c : readers) {
				if (covers(c, name, masked_item)) {
					return true;
				}
			}
			return false;
		};
		for (idx_t b = 0; b < roles.size(); b++) {
			if (predicates[b].empty() || predicates[b] == predicates[a]) {
				continue;
			}
			auto &columns = roles[b].second.columns;
			vector<string> shown;
			if (columns.test.kind == ColumnTest::Kind::ONLY) {
				shown = columns.test.names;
			} else {
				for (auto &name : known) {
					if (columns.test.Admits(name)) {
						shown.push_back(name);
					}
				}
			}
			vector<string> extra;
			for (auto &name : shown) {
				if (!covered(name, MaskOf(columns.masks, name) != nullptr)) {
					extra.push_back(name);
				}
			}
			if (known.empty() && columns.test.kind != ColumnTest::Kind::ONLY) {
				extra.push_back("*");
			}
			if (!extra.empty()) {
				out.push_back(UnionWidening {roles[a].first, roles[b].first, std::move(extra)});
				if (out.size() > max_pairs) {
					return out; // enough to name: the caller says there are more
				}
			}
		}
	}
	return out;
}

//! spec 148: whether a policy expression's text (an RLS, a mask, a computed column) is exactly one expression - no
//! comment, no alias, nothing written after it (FROM, WHERE, a second statement). The node splices this text into
//! statements (the read, the probes), while a parse of its select list alone (ParseExpressionList, the gates' walk)
//! drops what follows it. `problem` says what is wrong.
bool OneExpression(const string &text, string &problem);
//! spec 148: every non-empty text of a stored policy is one expression (verdicts kept per text) - a probe pastes
//! stored text only then, and a read refuses a policy that holds one that is not
bool StoredExpressionsOk(DatabaseInstance &db, const vector<string> &texts);
//! spec 148: refuse, where it is written, a policy expression that is not one expression
void RequireOneExpression(const char *what, const string &text);

//! spec 158 stage 2: an object's own column list as stored (`relation_columns`, in its order) - (name, expression),
//! '' the source's column of that name; the one star item has no name and the star as duckdb prints it
using DeclaredList = vector<std::pair<string, string>>;
inline bool IsStarItem(const std::pair<string, string> &item) {
	return item.first.empty() && !item.second.empty();
}
inline bool HoldsStar(const DeclaredList &list) {
	for (auto &item : list) {
		if (IsStarItem(item)) {
			return true;
		}
	}
	return false;
}
//! The rows of `SELECT "name", "expr" FROM relation_columns … ORDER BY "pos"` (further columns ignored) as a list
DeclaredList DeclaredListFrom(QueryResult &rows);
//! The SELECT that reads an object's own list over `from` (` FROM <source> [WHERE …]`), each item as written
string ObjectListSelect(const DeclaredList &list, const string &from);
//! spec 158 stage 2: a read of the list that does not bind when two of its columns share a name (a star's and an
//! item's, or a star's own) - bound alone before a read runs (spec 157 / 159's guard), since a subquery suffixes a
//! duplicate (`ssn_1`) where a grant's test and masks name only the first
string DistinctNamesGuard(const DeclaredList &list, const string &from);
//! spec 148 for a stored list: each named item's expression one expression, the star one star and nothing more
bool StoredListOk(DatabaseInstance &db, const DeclaredList &list);
//! spec 148: a name the memory store pastes as it is written must be one column reference
void RequireColumnName(const char *what, const string &name);

//! Parse a caps JSON object ({"select": true, "insert": false, ...}) into the set of enabled
//! capability names, with duckdb's bundled yyjson. Anything but a flat object of booleans is refused. `strict` (where
//! caps are written, spec 150 stage 3d) also refuses what another reader would read otherwise than this one does: a
//! name that is not a word (ASCII letters, digits, `_` - a NUL this one reads up to, a `"` a rewrite pastes, a
//! character the listings' regex folds) and a name written twice (names compare case-insensitively; this one counts
//! any true, a JSON reader takes the last). A stored row keeps its reading - nothing is taken back by itself.
inline case_insensitive_set_t ParseCaps(const string &json, bool strict = false) {
	case_insensitive_set_t caps;
	auto trimmed = json;
	StringUtil::Trim(trimmed);
	if (trimmed.empty()) {
		return caps; // empty/NULL caps -> no capabilities
	}
	if (strict && trimmed.find('\\') != string::npos) {
		// a name is a word, so it needs no escape - an escaped one (`\u0069nsert`) reads as a word to this reader and
		// as text to the listings' match
		throw BinderException("acl catalog: caps JSON holds no escape - a capability's name is a word: %s", json);
	}
	auto doc = duckdb_yyjson::yyjson_read(trimmed.c_str(), trimmed.size(), 0);
	if (!doc) {
		throw BinderException("acl catalog: malformed caps JSON: %s", json);
	}
	string error;
	auto root = duckdb_yyjson::yyjson_doc_get_root(doc);
	if (!duckdb_yyjson::yyjson_is_obj(root)) {
		error = "caps must be a JSON object";
	} else {
		duckdb_yyjson::yyjson_obj_iter iter;
		duckdb_yyjson::yyjson_obj_iter_init(root, &iter);
		duckdb_yyjson::yyjson_val *key;
		case_insensitive_set_t named;
		while ((key = duckdb_yyjson::yyjson_obj_iter_next(&iter))) {
			auto value = duckdb_yyjson::yyjson_obj_iter_get_val(key);
			if (!duckdb_yyjson::yyjson_is_bool(value)) {
				error = "caps values must be true/false";
				break;
			}
			if (strict) {
				string name(duckdb_yyjson::yyjson_get_str(key), duckdb_yyjson::yyjson_get_len(key));
				bool word = !name.empty() && !StringUtil::CharacterIsDigit(name[0]);
				for (auto c : name) {
					word = word && (StringUtil::CharacterIsAlpha(c) || StringUtil::CharacterIsDigit(c) || c == '_');
				}
				if (!word) {
					error = "a capability's name is a word (letters, digits, _)";
					break;
				}
				if (!named.insert(name).second) {
					error = "caps name \"" + name + "\" twice";
					break;
				}
			}
			if (duckdb_yyjson::yyjson_get_bool(value)) {
				caps.insert(duckdb_yyjson::yyjson_get_str(key));
			}
		}
	}
	duckdb_yyjson::yyjson_doc_free(doc);
	if (!error.empty()) {
		throw BinderException("acl catalog: %s: %s", error, json);
	}
	return caps;
}

//! The capabilities of one grant row. An *absent* value (NULL, or the empty string a driver returns
//! for "not specified") means **every data capability**: a source that hands out a catalog without
//! saying what may be done with it has already made the access decision, and the caps are how that
//! decision is narrowed. An explicit `{}` is the opposite - "no capabilities" - so the two are never
//! conflated. `manage` is never part of the default: administering the ACL is granted explicitly and
//! only explicitly (spec 009).
inline case_insensitive_set_t EffectiveCaps(const Value &stored) {
	auto text = stored.IsNull() ? string() : stored.ToString();
	auto trimmed = text;
	StringUtil::Trim(trimmed);
	if (!trimmed.empty()) {
		return ParseCaps(text);
	}
	case_insensitive_set_t caps;
	for (auto capability : {"select", "insert", "update", "delete", "merge"}) {
		caps.insert(capability);
	}
	return caps;
}

//! Parse a flat JSON object of string values ({"slot": "function_name", ...})
inline case_insensitive_map_t<string> ParseStringMap(const string &json) {
	case_insensitive_map_t<string> map;
	auto doc = duckdb_yyjson::yyjson_read(json.c_str(), json.size(), 0);
	if (!doc) {
		throw BinderException("acl catalog: malformed JSON map: %s", json);
	}
	string error;
	auto root = duckdb_yyjson::yyjson_doc_get_root(doc);
	if (!duckdb_yyjson::yyjson_is_obj(root)) {
		error = "expected a JSON object";
	} else {
		duckdb_yyjson::yyjson_obj_iter iter;
		duckdb_yyjson::yyjson_obj_iter_init(root, &iter);
		duckdb_yyjson::yyjson_val *key;
		while ((key = duckdb_yyjson::yyjson_obj_iter_next(&iter))) {
			auto value = duckdb_yyjson::yyjson_obj_iter_get_val(key);
			if (!duckdb_yyjson::yyjson_is_str(value)) {
				error = "values must be strings";
				break;
			}
			map[duckdb_yyjson::yyjson_get_str(key)] = duckdb_yyjson::yyjson_get_str(value);
		}
	}
	duckdb_yyjson::yyjson_doc_free(doc);
	if (!error.empty()) {
		throw BinderException("acl catalog: %s: %s", error, json);
	}
	return map;
}

//! spec 220: how many names a write declares at most - past it, nothing (the full flush): a node reads them on a
//! statement's path
constexpr idx_t DECLARED_CHANGES_MAX = 1000;
//! spec 249: acl_policy_settle's default, milliseconds
constexpr int64_t POLICY_SETTLE_MS = 500;
//! spec 249: acl_listing_connections' default - each keeps one listing's plan, 2 to 6 MiB
constexpr int64_t LISTING_CONNECTIONS = 8;

//! spec 249: acl_policy_memory_wait's default
static constexpr int64_t POLICY_MEMORY_WAIT_MS = 5000;
//! spec 263: acl_policy_write_wait's default
static constexpr int64_t POLICY_WRITE_WAIT_MS = 30000;

struct CatalogBackend {
	CatalogBackend(DatabaseInstance &db_p, string db_name_p, string schema_p)
	    : db(db_p.shared_from_this()), db_name(std::move(db_name_p)), schema(std::move(schema_p)) {
	}
	//! function-driver mode (spec 008): sources are registered callbacks, not tables
	CatalogBackend(DatabaseInstance &db_p, case_insensitive_map_t<string> slots_p)
	    : db(db_p.shared_from_this()), function_mode(true), slots(std::move(slots_p)) {
	}

	weak_ptr<DatabaseInstance> db;
	string db_name;
	string schema;
	//! spec 234: on a load's copy of the policy, where the policy itself is - refused as a source beside this one
	string origin_db_name;
	string origin_schema;
	bool function_mode = false;
	case_insensitive_map_t<string> slots; // contract slot -> registered function name

	//! one grant row of the function mode's prefetch (the table mode joins the table directly)
	struct GrantRow {
		string role;
		string vcat;
		bool is_main;
		string caps;
	};

	mutex lock;
	//! spec 198: the node's writes to the policy catalog, one at a time. Each is a transaction that bumps the version
	//! row, and two at once - an acl_* call a statement runs on several threads - conflicted on it after some had
	//! committed. Held for the whole transaction, before `lock`; recursive, so a write's callback that writes again
	//! on its own thread fails as it did (a conflict), never waits on itself
	std::recursive_mutex write_lock;
	// version state
	int64_t version = -1;
	//! spec 213 D: the newest version the platform told of (PolicyNotice), under `lock`; with acl_policy_notices the
	//! store is read only while it is past the adopted version
	int64_t notified = -1;
	//! spec 249: when the platform told of the first version not adopted yet, and of the latest - a series of writes is
	//! applied at once, acl_policy_settle after its last, never later than acl_version_check_interval after its first
	std::chrono::steady_clock::time_point notified_first;
	std::chrono::steady_clock::time_point notified_last;
	//! spec 249: something changed, which version is not known (a notice of -1, a read that found the store ahead) -
	//! until the next check reads the store: a guessed number would leave the node behind for ever
	bool suspected = false;
	void Told(int64_t version_told); // under `lock`; below 0: suspected
	bool Behind() const {            // under `lock`
		return suspected || notified > version;
	}
	//! spec 214: versions whose 'source' rows this node's own DDL wrote - its extension reset as the DDL passed, so the
	//! apply runs no script for them (under `lock`; pruned as versions are adopted)
	std::set<int64_t> own_source_versions;
	//! spec 214: a source reset ran (database, level, outcome 'ok' | 'failed' | 'skipped') - the store counts it
	std::function<void(const string &database, const string &level, const string &outcome)> on_source_reset;
	//! spec 213 C: see NameGeneration (under `lock`; a full flush - a new epoch - clears them)
	std::unordered_map<string, uint64_t> name_generations;
	uint64_t objects_generation = 0;
	uint64_t catalogs_generation = 0; //! spec 249: a catalog's own row - which catalogs there are
	//! spec 220: see RoleGeneration (under `lock`; a full flush clears them) - by the role's name, exactly
	std::unordered_map<string, uint64_t> role_generations;
	//! spec 231: see GroupGeneration (under `lock`; a full flush clears them) - by the group's name, exactly
	std::unordered_map<string, uint64_t> group_generations;
	//! spec 220: an object's change counted by its catalog (folded) and its leaf - `name_generations` keeps a source's
	//! (spec 214: a physical table's change reaches every catalog over it). Under `lock`; a full flush clears it
	std::unordered_map<string, uint64_t> catalog_name_generations;
	//! spec 220: anything in a catalog (folded) - a schema, a catalog-wide refresh, the catalog's own row: every name
	//! of it. Under `lock`; a full flush clears it
	std::unordered_map<string, uint64_t> catalog_generations;
	//! spec 224 B: an object's change counted by its catalog (folded) and its schema (the folded key of its name's
	//! parent, `main` for a flat name) - the order of that schema's names (`acl_name_order`); and by its catalog alone
	//! - which schemas the catalog holds (`acl_schema_order`). Under `lock`; a full flush clears them
	std::unordered_map<string, uint64_t> schema_generations;
	//! spec 249: a catalog's names index is read again whole only when this moves - anything in the catalog, one of
	//! its functions, or more changed names than CHANGED_NAMES_MAX
	std::unordered_map<string, uint64_t> names_generations;
	//! spec 249: the relations written since, by their catalog and their name (both folded): the version that wrote
	//! them last and the names as stored
	struct ChangedName {
		int64_t version = -1;
		std::set<string> names;
	};
	std::unordered_map<string, std::unordered_map<string, ChangedName>> changed_names;
	static constexpr idx_t CHANGED_NAMES_MAX = 1024;
	std::unordered_map<string, uint64_t> catalog_object_generations;
	//! spec 220: the virtual functions and the function model (categories, members, grants to every role) - every
	//! function's resolution and callable set. Under `lock`; a full flush resets it
	uint64_t functions_generation = 0;
	//! spec 220: the catalogs a role set's reading of a name can answer in (ReadingCatalogs), by RoleSig - which
	//! carries the roles' generations, so a grant that changes them is a new entry. Under `lock`; a full flush clears
	//! it
	std::unordered_map<string, shared_ptr<const vector<string>>> held_catalogs;
	//! spec 213 D: called after a policy write committed, with the version it made - NodeTraits::policy_written, the
	//! platform's ear (hugr-node tells the other nodes). On the writer's thread, under the write lock: it must not
	//! block and must not write the policy
	std::function<void(int64_t version)> on_written;
	struct PolicyChange;
	//! spec 232: called once a later version is adopted, outside `lock` - NodeTraits::policy_adopted
	std::function<void(const vector<PolicyChange> &changes, bool everything)> on_adopted;
	//! what the checks and the notices are timed with; a test moves its own
	std::function<std::chrono::steady_clock::time_point()> clock {std::chrono::steady_clock::now};
	std::chrono::steady_clock::time_point last_check;
	bool checked_once = false;
	//! spec 272: the last check the store answered, and the error of the one it did not since (none - it answered).
	//! `must_answer`: no statement runs on the rights held until a check succeeds - none has yet, this node's own write
	//! is not adopted, or the store's schema is not this build's to read
	std::chrono::steady_clock::time_point last_answered;
	ErrorData unanswered;
	bool must_answer = true;
	//! Whether the rights held still serve though the store does not answer: `acl_policy_max_staleness` seconds from
	//! its last answer, or (acl_policy_notices: nothing is asked meanwhile) from what it was told since (under `lock`)
	bool ServesUnanswered(std::chrono::steady_clock::time_point now);
	//! spec 096: writes this node committed - a cache of what the catalog says is stale past one
	std::atomic<uint64_t> local_writes {0};
	//! spec 094: the catalog is newer than this build, inside the window it declares - served from,
	//! never written. Re-judged at every freshness check, so a catalog migrated under a running node
	//! moves it here (or out of service) without a restart.
	std::atomic<bool> compat_read_only {false};
	//! The audit's ear on the source (spec 069): `reloaded` when a version change is adopted, `written`
	//! when a write commits, `source_error` (with the reason) when the source did not answer. Set by
	//! the store that owns the backend; unset = nobody listens.
	std::function<void(const string &detail, const string &reason)> on_policy;
	//! spec 219: a write tried its version row again after another writer's commit (the version key); a write the
	//! store refused (its stage - begin | version | read | write | commit -, the error's class, whether a conflict)
	std::function<void(const char *version_key)> on_write_retry;
	std::function<void(const char *stage, const string &error_class, bool conflict)> on_write_failed;
	//! spec 146: the principal's roles united into cells none of them reads (RoleUnionWidens) - the object, the
	//! capability and the pairs, as an audit event the operator watches
	std::function<void(const string &object, const string &capability, const vector<UnionWidening> &pairs)>
	    on_union_widens;
	// result caches, invalidated on a version bump; the maps below are size-capped by ClearIfOversized().
	// keys carry the principal's sorted role set: the effective policy depends on it.
	static constexpr idx_t CACHE_CAPACITY = 4096;
	//! spec 189: the epoch of this policy version (NewCacheEpoch at every version adopted) - the first part of every
	//! key this backend keeps in duckdb's object cache, so an old version's entries are never read again. An
	//! object's policy (`acl_objects`: rolesig \x1f written name \x1f node settings \x1f capability), a function's
	//! (`acl_functions`: rolesig \x1f kind \x1f name) and a role set's callable functions (`acl_callable`) live there
	uint64_t cache_epoch = NewCacheEpoch();
	using CachedPolicy = std::pair<bool, TablePolicy>;
	//! this version's object-cache key for `key`; `epoch` is what a later Keep compares
	//! spec 242: an object of the policy, a physical object - its comment, its tags, its columns'
	shared_ptr<PolicyStore::ObjectDescription> DescribeRelation(const string &vcat, const string &vname);
	bool DescribePhysical(const string &key, PolicyStore::ObjectDescription &out);
	string CacheKey(const string &key, uint64_t &epoch);
	//! keep `value` under the key CacheKey made, unless the version changed since (computed across it: answered,
	//! not kept)
	//! spec 249: what an entry depends on - the rules Refresh moves the keys' generations by, one tag each
	class CacheTags {
	public:
		CacheTags &Role(const string &role) {
			return Add("role", role);
		}
		CacheTags &Roles(const vector<string> &roles) {
			for (auto &role : roles) {
				Role(role);
			}
			return *this;
		}
		//! a name in catalogs (folded), and as a source's table in any
		CacheTags &Name(const vector<string> &catalog_folds, const string &vname);
		CacheTags &NameIn(const string &catalog_fold, const string &vname);
		CacheTags &SourceName(const string &vname);
		//! anything in the catalog; one of its objects
		CacheTags &Catalog(const string &catalog_fold) {
			return Add("catalog", catalog_fold);
		}
		CacheTags &Objects(const string &catalog_fold) {
			return Add("objects", catalog_fold);
		}
		CacheTags &Schema(const string &catalog_fold, const string &schema_fold) {
			return Add("schema", catalog_fold + "\x1f" + schema_fold);
		}
		CacheTags &Names(const string &catalog_fold) {
			return Add("names", catalog_fold);
		}
		CacheTags &Functions() {
			return Add("functions", string());
		}
		//! the catalogs there are
		CacheTags &Catalogs() {
			return Add("catalogs", string());
		}
		//! any object of any catalog
		CacheTags &AnyObject() {
			return Add("any", string());
		}
		CacheTags &Group(const string &group) {
			return Add("group", group);
		}
		CacheTags &Epoch(uint64_t epoch) {
			return Add("epoch", std::to_string(epoch));
		}
		vector<string> tags;

	private:
		CacheTags &Add(const char *kind, const string &what) {
			tags.push_back(string(kind) + "\x1f" + what);
			return *this;
		}
	};
	//! drop what is held under them
	void DropCached(const CacheTags &tags);

	template <class T>
	void Keep(const char *type, const string &cache_key, uint64_t epoch, shared_ptr<const T> value, idx_t bytes,
	          CacheTags tags) {
		{
			lock_guard<mutex> guard(lock);
			if (cache_epoch != epoch) {
				return;
			}
		}
		tags.Epoch(epoch);
		auto evicted =
		    PoolCachePut<T>(Db()->GetObjectCache(), type, cache_key, std::move(value), bytes, std::move(tags.tags));
		if (evicted > 0 && on_cache_event) {
			on_cache_event("acl.policy.cache_evictions", NumericCast<int64_t>(evicted));
		}
	}
	//! spec 272: an answer about a name longer than this is not kept: the name is the client's, and an entry holds it
	//! several times
	static constexpr idx_t MAX_KEPT_NAME = 1024;
	//! `max_age_ms` 0 or more: an entry built longer ago is not answered (spec 203's TTL - CacheTtlMs())
	template <class T>
	shared_ptr<const T> Kept(const char *type, const string &cache_key, int64_t max_age_ms = -1) {
		return PoolCacheGet<T>(Db()->GetObjectCache(), type, cache_key, max_age_ms);
	}
	//! spec 249: a read of the policy store on this thread, or its wait for another's (PolicyReadClock)
	class ReadTimer {
	public:
		ReadTimer();
		~ReadTimer();

	private:
		std::chrono::steady_clock::time_point start;
	};
	//! spec 205 step 4e: one load per key at a time - the first asker of a key nothing keeps loads it, an asker of the
	//! same key meanwhile waits for that load and reads what it kept; an asker of another key never waits (a flight
	//! per key, the map's lock held only to look one up). The instance's (a member), never the process's
	class SingleFlight {
	public:
		struct Flight {
			mutex lock;
			std::condition_variable landed;
			bool done = false;
		};
		//! true: the caller loads `key` and must Finish it; false: `flight` is the load in flight to Wait for
		bool Claim(const string &key, shared_ptr<Flight> &flight) {
			lock_guard<mutex> guard(lock);
			auto &entry = flights[key];
			if (entry) {
				flight = entry;
				return false;
			}
			entry = make_shared_ptr<Flight>();
			flight = entry;
			return true;
		}
		void Finish(const string &key) {
			shared_ptr<Flight> flight;
			{
				lock_guard<mutex> guard(lock);
				auto found = flights.find(key);
				if (found == flights.end()) {
					return;
				}
				flight = std::move(found->second);
				flights.erase(found);
			}
			{
				lock_guard<mutex> guard(flight->lock);
				flight->done = true;
			}
			flight->landed.notify_all();
		}
		static void Wait(Flight &flight) {
			std::unique_lock<mutex> guard(flight.lock);
			flight.landed.wait(guard, [&]() { return flight.done; });
		}
		//! the claims a load holds, finished however it ends (a throw too: the waiters load for themselves)
		struct Claims {
			SingleFlight &flights;
			vector<string> keys;
			~Claims() {
				for (auto &key : keys) {
					flights.Finish(key);
				}
			}
		};

	private:
		mutex lock;
		std::unordered_map<string, shared_ptr<Flight>> flights;
	};
	SingleFlight flights;
	//! spec 205 step 4e: the kept `type` entry of `cache_key`, else `load`'s (which keeps it) - one load at a time per
	//! key; a waiter whose load kept nothing (another version, a failure, the pool evicted it) loads for itself
	template <class T>
	shared_ptr<const T> KeptOnce(const char *type, const string &cache_key, int64_t max_age_ms,
	                             const std::function<shared_ptr<const T>()> &load) {
		if (auto kept = Kept<T>(type, cache_key, max_age_ms)) {
			return kept;
		}
		auto flight_key = string(type) + "\x1e" + cache_key;
		shared_ptr<SingleFlight::Flight> flight;
		if (flights.Claim(flight_key, flight)) {
			SingleFlight::Claims claims {flights, {flight_key}};
			if (auto kept = Kept<T>(type, cache_key, max_age_ms)) { // kept between the look and the claim
				return kept;
			}
			return load();
		}
		{
			ReadTimer timer;
			SingleFlight::Wait(*flight);
		}
		if (auto kept = Kept<T>(type, cache_key, max_age_ms)) {
			return kept;
		}
		return load();
	}
	//! spec 205 step 4e: a batch's single flight - `load(keys)` reads the keys this caller claims in one read (keeping
	//! what it read), its claims finished BEFORE it waits for the keys others are loading (no caller holds a key while
	//! it waits: no two wait for each other); `kept(key)` takes a key from the cache (false: not kept), and a key
	//! another's load did not keep is loaded here after all. `flight_key` names a key's flight (type and cache key)
	template <class K>
	void LoadOnce(const vector<K> &keys, const std::function<string(const K &)> &flight_key,
	              const std::function<bool(const K &)> &kept, const std::function<void(const vector<K> &)> &load) {
		vector<K> mine;
		vector<std::pair<K, shared_ptr<SingleFlight::Flight>>> theirs;
		{
			SingleFlight::Claims claims {flights, {}};
			for (auto &key : keys) {
				shared_ptr<SingleFlight::Flight> flight;
				auto name = flight_key(key);
				if (flights.Claim(name, flight)) {
					claims.keys.push_back(name);
					if (!kept(key)) { // kept between the look and the claim: nothing to load
						mine.push_back(key);
					}
				} else {
					theirs.emplace_back(key, std::move(flight));
				}
			}
			if (!mine.empty()) {
				load(mine);
			}
		}
		vector<K> rest;
		for (auto &entry : theirs) {
			ReadTimer timer;
			SingleFlight::Wait(*entry.second);
			if (!kept(entry.first)) {
				rest.push_back(entry.first);
			}
		}
		if (!rest.empty()) {
			load(rest);
		}
	}
	//! spec 205 step 4e: a load from the policy store (or a listing's rows built from it) - `count` keys of `kind`
	//! (role, names, object, function, listing, callable): the counter `acl.policy.cache_loads`
	std::function<void(const char *kind, int64_t count)> on_cache_load;
	//! spec 249: the cache's own counters
	std::function<void(const char *counter, int64_t count)> on_cache_event;
	void CountLoad(const char *kind, int64_t count = 1) {
		if (on_cache_load && count > 0) {
			on_cache_load(kind, count);
		}
	}
	//! spec 203: `acl_policy_cache_ttl` in milliseconds - how old an entry that reads the source or the node may be,
	//! and how long one may go unread; -1 when it is 0 (the version alone bounds them)
	int64_t CacheTtlMs();
	//! spec 203: at most once a minute, the object cache's entries of acl's nobody read for the TTL are deleted
	void SweepCaches();
	//! spec 072: the function categories of this policy version, built from the three tables on first
	//! use and dropped on a version bump; nullptr until then (and always in function mode, for now)
	shared_ptr<const FunctionCategoryModel> function_model;
	//! spec 271: how many times the model was dropped - what was read before a drop is not kept after it
	uint64_t function_model_drops = 0;
	//! spec 095: the identity model of this policy version (issuers, clients, role mappings), read
	//! whole on first use and dropped on a version bump; nullptr until then
	shared_ptr<const IdentityModel> identity_model;
	//! rolesig -> (manage catalogs, acl.admins rows, platform grants); administration statements hit
	//! this per batch
	struct RightsRows {
		std::set<string> catalogs;
		vector<std::pair<string, string>> scopes;
		vector<std::pair<string, bool>> platform; // `<kind>:<object>` -> allowed (spec 117)
	};
	// spec 203: a role set's rights (`acl_rights`), whether the policy knows a role (`acl_known_role`, spec 147), a
	// role's default claims (`acl_role_claims`) and a role set's session scripts (`acl_session_scripts`, spec 181)
	// are entries of the object cache, weighed into the pool - no map of ours outside it
	std::map<string, vector<GrantRow>> fn_grants; // function mode: role (exactly as written) -> rows
	std::set<string> fn_grants_loaded;

	string Tbl(const char *table);

	shared_ptr<DatabaseInstance> Db();

	//! Run one read query on a fresh connection; throws on error
	unique_ptr<QueryResult> Query(const string &sql);
	//! spec 260: the store's own indexes choose how its connection `con` reads (PostgreSQL's scanner else reads by
	//! pages)
	void ReadByIndex(Connection &con);

	//! Run a read-modify-write as ONE transaction on ONE connection: `body` receives a query callback
	//! (its reads see the same snapshot the writes commit into) and the statement sink. Without this,
	//! two concurrent ALTERs of the same object read the same pre-image and the second whole-row
	//! rewrite silently discards the first - which can drop an RLS predicate or a column mask.
	void WriteWithReads(const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &,
	                                             vector<string> &)> &body);
	//! spec 213 C: what a policy write changed - an object of one catalog, by its virtual name. A writer that declares
	//! changes writes them to `policy_changes` in its own transaction, beside the version it bumps; a version with no
	//! row changed anything else (every node that adopts it drops every cache). Declared only by a writer whose every
	//! statement is an object's own (relations, relation_columns, relation_write_values, relation_types,
	//! object_columns, column_comments, keys, schema_dropped) - never a grant's, a role's, a schema's
	struct PolicyChange {
		string vcat;
		string vname;
		//! 'object' - an object of a virtual catalog, `vcat` / `vname`; spec 214's 'source' - an attached physical
		//! catalog's metadata changed: `vcat` the database, `vname` the key of `schema[.table]` ('' = the whole
		//! source); spec 220's 'role', 'catalog', 'function', 'function_grants'; spec 231's 'group' - a resource
		//! group's row, `vname` the group
		string kind = "object";
		int64_t version = -1; //! the version that wrote it (ReadChanges)
	};
	//! spec 154: the same, `after_writes` reading the transaction once the writes ran (what they did, for an undo);
	//! answers the policy version it committed. `changes` (spec 213 C): what the version changed, read once the body
	//! ran (a body may fill it) - none or empty: anything
	int64_t WriteWithReads(
	    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &)>
	        &body,
	    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &)> &after_writes,
	    const vector<PolicyChange> *changes = nullptr);
	//! spec 093: the same transaction, bumping `version_key` of meta instead of policy_version, running
	//! `before_commit` after the writes and before COMMIT (a throw there rolls the write back), and
	//! answering the counter's new value
	int64_t WriteWithReads(
	    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &, vector<string> &)>
	        &body,
	    const char *version_key, const std::function<void(int64_t)> &before_commit,
	    const std::function<void(const std::function<unique_ptr<QueryResult>(const string &)> &)> &after_writes =
	        nullptr,
	    const vector<PolicyChange> *changes = nullptr);
	//! spec 213 C: a name's generation (by its folded leaf, across catalogs) and the objects' - counted up when the log
	//! proves a version changed only objects. A key a written name shapes (`acl_objects`, `acl_object_chunk`,
	//! `acl_description`) carries its name's; the names index and the listings carry the objects'
	uint64_t NameGeneration(const string &vname);
	//! spec 220: a name's generation in one catalog - its leaf's (a source's change) and its own in that catalog
	uint64_t NameGeneration(const string &vcat, const string &vname);
	//! spec 220: a written name's generation for a role set's reading of it - its leaf's, and its own in every catalog
	//! the reading can answer in (`catalogs`, folded)
	uint64_t NameGeneration(const vector<string> &catalogs, const string &vname);
	//! spec 220: the catalogs (folded) a role set's reading of `vname` can answer in - every catalog its roles hold a
	//! grant on, and the name's first part; false when the role chunks were read past the adopted version (the answer
	//! is then computed, never kept)
	bool ReadingCatalogs(const Principal &principal, const string &sig, const string &vname, vector<string> &out);
	uint64_t ObjectsGeneration();
	uint64_t CatalogsGeneration();
	//! spec 224 B: a schema's generation in a catalog (both folded keys) - the catalog's and the schema's own, summed
	//! (each only grows within an epoch); and the catalog's objects' (its own and every object change in it)
	uint64_t SchemaGeneration(const string &catalog_fold, const string &schema_fold);
	uint64_t CatalogObjectsGeneration(const string &catalog_fold);
	//! spec 249: the generations of these catalogs' names (folded, sorted) as a part of a key
	string CatalogsSig(const std::set<string> &catalog_folds);
	//! spec 231: a resource group's own row (limits, comment, default, scripts) - in `acl_session_scripts` keys
	uint64_t GroupGeneration(const string &group);
	//! spec 220: see functions_generation - in `acl_functions`, `acl_callable` and `acl_function_chunk` keys
	uint64_t FunctionsGeneration();
	//! spec 220: a role's generation - counted up when the log proves a version changed that role's grants (and the
	//! names and objects it says, nothing else). Every key a role's grants shape carries it: the role's chunk, its
	//! being known (`acl_known_role`), and through RoleSig every role set's (`acl_objects`, `acl_functions`,
	//! `acl_rights`, `acl_callable`, `acl_description`, `acl_listing_objects`)
	uint64_t RoleGeneration(const string &role);
	//! spec 220: sorted roles, each length-prefixed (spec 147) with its generation where it has one - a role set's key
	string RoleSetSig(const vector<string> &sorted_roles);
	//! a name's folded leaf - what its generation is counted by
	static string NameLeaf(const string &vname);
	//! spec 213 D: the platform told this node a policy write made `version` - noted, applied by the next freshness
	//! check that is due (acl_policy_notices: at most once per interval, every version told meanwhile at once)
	void Notice(int64_t version);
	//! spec 213 C: the log's rows of the versions in (from, to] - true when every one of them has rows and all are
	//! objects' (into `out`); false for anything else, which a node answers with a full flush
	bool ReadChanges(int64_t from, int64_t to, vector<PolicyChange> &out);
	//! the most versions a node applies by their log rows
	static constexpr int64_t TARGETED_MAX = 1000;
	//! a source's row naming a schema or the whole source: no name's generation covers what it changed
	static bool WholeSource(const PolicyChange &change);
	//! spec 213: delete the log's rows older than the current version less `keep` (acl_prune_policy_changes); answers
	//! how many went. No bump: the policy is untouched
	int64_t PruneChanges(int64_t keep);
	//! spec 214: the highest version whose log rows may have been pruned (meta `changes_pruned`; -1 unreadable)
	int64_t PrunedThrough();
	//! spec 214: write 'source' rows in a policy write of their own (a version the other nodes apply); `own` - this
	//! node's own DDL wrote them, so its extension reset already and it runs no script for them. Answers the version
	int64_t WriteSourceChanges(const vector<PolicyChange> &changes, bool own);
	//! spec 214: run the bound reset scripts for 'source' rows (folded: 32 tables of a schema -> the schema, 8 schemas
	//! of a source -> the source), only for catalogs attached now; `every_source` resets every attached catalog's
	//! whole source (rows were lost to pruning). Never throws: a failure is counted and audited
	void RunSourceResets(const vector<PolicyChange> &rows, bool every_source);
	//! spec 215: the stored bindings - folded database -> level (TABLE / SCHEMA / SOURCE) -> (the database as written,
	//! its script as stored: `NONE` for a level set to nothing)
	std::map<string, std::map<string, std::pair<string, string>>> SourceResetBindings();

	//! Run admin write statements + the policy_version bump in one transaction
	void Write(const vector<string> &statements);

	//! spec 116: the stored spelling of a name among `names` (keys) - see PolicyStore::SpellName
	static string Spell(const string &key, const vector<string> &names, bool creating, const char *what);
	string StoredCatalog(const string &vcat, bool creating);
	string StoredName(const string &vcat, const string &key, bool creating);
	//! every stored name (key) of `vcat` under one first part - what Spell reads
	vector<string> NamesUnder(const string &vcat, const string &first_key);
	//! whether a NEW `key` would be a second spelling of a stored name
	static bool CaseSibling(const string &key, const vector<string> &names);
	string StoredReference(const string &vcat, const string &name, bool creating);

	int64_t CheckIntervalMs();

	//! Re-read policy_version at most once per interval; a bump clears every cache (fail-fresh)
	void EnsureFresh();
	//! ... `now`: without waiting for the interval or for a series of writes to end; `landed` runs once the version is
	//! adopted, before the sources' reset scripts
	void Refresh(bool now, const std::function<void()> &landed);

	template <class MAP>
	void ClearIfOversized(MAP &map) {
		if (map.size() > CACHE_CAPACITY) {
			map.clear(); // crude bound; an LRU can replace this when profiles ask for it
		}
	}

	string RoleSig(const Principal &principal);

	bool HasSlot(const char *slot);

	string Slot(const char *slot);

	//! A SQL list literal for callback arguments - the arguments ARE the pushdown (spec 008)
	static string ListLit(const vector<string> &values);

	//! Function mode: fetch (and cache) the principal's grant rows through the role_catalogs callback
	vector<GrantRow> Grants(const vector<string> &roles);

	//! The granted catalogs of the principal (function mode; callback arguments need them)
	vector<string> GrantedCatalogs(const Principal &principal);
	string MainCatalog(const Principal &principal);
	vector<string> HeldCatalogs(const Principal &principal); // spec 114, either source mode

	//! The shared query prelude: the principal's grants and the unique-main guard, computed in SQL.
	//! Table mode scans role_catalogs; function mode embeds the prefetched grants as VALUES.
	string GrantsCte(const Principal &principal);

	//! FROM-sources of the resolution queries: a table reference, or a callback invocation whose
	//! literal arguments carry the keys (both name interpretations, the granted catalogs)
	string RelationsSource(const Principal &principal, const vector<string> &names);
	//! spec 099: the casts a relation's read needs - its type facts (columns 14..16 of the lookup)
	//! under its own policy, else the node's; a view's are applied by ApplyGrantPolicy
	void ApplyTypeFacts(const PolicyRows &row, TablePolicy &out);
	//! spec 167: the versions the roles whose rows the policy united (`united`) read of object `vname` of `vcat` - each
	//! role's object grant's VERSIONS, else its catalog grant's, united (UniteVersions); a driver states none
	//! (`CURRENT`, spec 168)
	//! A role reading every version beside a limited one whose rows or columns differ unites into cells neither reads
	//! (the history of the limited role's slice): reported as spec 146's union widening, `object` / `capability` its
	//! `resolved`: the relation's rows when they came from chunks (the versions are read from the same role chunks),
	//! else nullptr (by SQL)
	void ApplyGrantVersions(const vector<std::pair<string, GrantPolicy>> &united, const string &vcat,
	                        const string &vname, const string &object, const string &capability, TablePolicy &out,
	                        const PolicyRows *resolved);
	string ColumnsSource(const Principal &principal, const vector<string> &names);
	string AliasesSource(const Principal &principal);
	string FunctionsSource(const Principal &principal, const vector<string> &names);
	bool FunctionMode() const;
	//! One value of the meta table ('schema_version', 'policy_version'); empty when absent
	string MetaValue(const char *key);
	//! the caps column of a resolution query; without an object_caps source there is no override
	bool HasObjectCaps();
	string ObjectCapsSource(const Principal &principal, const vector<string> &names);
	//! The capabilities of the longest schema prefix of `name` this role holds (spec 015). Inheritance
	//! is materialised on the write path, so this picks one row instead of composing a chain.
	string SchemaCapsExpr(const string &name_expr, const string &vcat_expr);
	//! The effective capabilities of one grant row: the most specific level that states them wins -
	//! object, then schema, then catalog - and a level that says nothing (NULL, empty or blank) is
	//! "unspecified", which is not "none" (spec 012).
	//! spec 147: `object_level` / `schema_level` false leave out a level no row of the principal's roles holds (a
	//! listing asks once) - the same chain, without a term that is NULL for every row
	string CapsExpr(const string &name_expr = "r.\"vname\"", const string &vcat_expr = "r.\"vcat\"",
	                bool object_level = true, bool schema_level = true);
	//! Spec 120.2: what decides one role's caps on one object, read with the resolver's own expressions
	//! (CapsExpr's terms, the grants CTE, the object-grant join by key) - never a second reading of the tables
	struct GrantDecisionRow {
		bool granted = false; // the role holds a grant on the catalog
		string level;         // object | schema <path> | catalog
		string schema_path;   // the role_schemas row that decided, when level is a schema
		bool schema_inherited = false;
		case_insensitive_set_t caps; // the effective caps (EffectiveCaps of the coalesce)
		bool main = false;           // MAIN and the role's only MAIN catalog (bare names resolve)
		string catalog_rls, object_rls;
		string catalog_columns, object_columns; // the grants' column lists as stated
		string object_masks;                    // spec 158: the object grant's MASK as stored
	};
	//! one per name of `vnames`, in that order - one query for all of them
	vector<GrantDecisionRow> GrantDecisions(const string &role, const string &vcat, const vector<string> &vnames);
	//! spec 098: a virtual function a principal can see - what its `duckdb_functions()` row is built of
	struct VisibleFunction {
		string vcat;
		string vname; // as stored: `name`, or `schema.name` in a nested virtual schema
		string kind;  // 'table' | 'scalar'
		string params;
		//! spec 194: `params` as duckdb reads a macro's - (name, type; '' untyped), read once where the row is built
		vector<std::pair<string, string>> parameters;
		Value comment;
		Value returns; // a scalar's declared result type
		//! spec 115: a bare call reaches it (a flat name of the one MAIN catalog) - it then shadows an
		//! engine function of its name and kind; any other is called qualified (`c.f`, `c.a.b.f`)
		bool bare = false;
		//! a table function's declared result columns, in order (spec 115: `acl_function_columns`)
		struct Column {
			string name;
			string type;
			Value nullable;
			Value comment;
		};
		vector<Column> columns;
	};
	vector<VisibleFunction> VisibleFunctions(const Principal &principal);
	//! spec 147: a role set's callable functions (CallableFunctions) are kept whole, apart from the per-name policies -
	//! spec 189: in the object cache, `acl_callable`

	//! The grant chain's policy columns (spec 011): the catalog grant's and the object grant's own RLS
	//! and column list. The function-driver's slots do not carry them, so it composes to no narrowing.
	string GrantPolicyExprs();
	//! Fold the six policy columns of one result row into the chain of one role. A NULL `rls_checked`
	//! is a row written before spec 027 existed, and counts as unchecked: `acl_refresh_schema` judges
	//! those and fills the verdict in.
	static GrantPolicy RowPolicy(const PolicyRows &result_rows, idx_t row, idx_t first_column);

	//! Split a written name into its qualified interpretation; empty head = no qualified branch
	static void SplitName(const string &vname, string &head, string &rest);

	//! spec 145: `capability` - the one a statement exercises on the object (`select` for a read, the verb for a DML
	//! target); the policy is the union of the grant rows that hold it, the caps the union of every row
	bool ResolveTable(const Principal &principal, const string &vname, TablePolicy &out,
	                  const string &capability = "select");

	//! One JOIN resolves the object: both name interpretations, the unique-main guard, the per-role
	//! effective caps (object override beats the catalog default) and the projected columns (as a
	//! list() aggregate) come back in a single result - the engine does the selection.
	bool LookupRelation(const Principal &principal, const string &vname, const PolicyRows &result_rows,
	                    TablePolicy &out, const string &capability);

	//! Compose the grant chain onto the object's own definition (spec 011). A grant only narrows: its
	//! predicate is AND-ed onto the object's, its column list intersects the object's, and on the
	//! write path its value columns become assignments - so a narrowed table stays writable.
	static void ApplyGrantPolicy(const string &vname, const GrantUnion &grants,
	                             vector<std::pair<string, string>> &object_columns, TablePolicy &out);

	//! The longest granted schema-alias prefix, picked by the query (ORDER BY prefix length);
	//! the matched prefix RENAMEs into the physical schema, the binder validates existence.
	bool LookupSchemaAlias(const Principal &principal, const string &vname, const PolicyRows &result_rows,
	                       TablePolicy &out, const string &capability);
	//! spec 203: the alias reading's rows - by SQL, or from the chunks a relation's rows were looked up in (the same
	//! epoch: no read of its own)
	PolicyRows AliasRowsFromSql(const Principal &principal, const string &vname);
	PolicyRows AliasRowsFromChunks(const Principal &principal, const string &vname, const PolicyRows &resolved);
	//! spec 205: a driver's answers for one resolution of `vname` - relations, columns and aliases, or the functions of
	//! `function_kind` - with its grants and object grants, shaped as chunks (`ChunkScope::driver`)
	shared_ptr<const DriverReads> DriverReadsFor(const Principal &principal, const string &vname,
	                                             const char *function_kind);
	//! a driver's live schema aliases (its `schema_aliases` callback over the principal's catalogs)
	vector<NameIndex::Alias> DriverAliases(const Principal &principal);
	//! spec 205 step 4: the relations (or the functions) a listing shows (`acl_principal_objects`) - per visible object
	//! in `scope`, the distinct (catalog list, object column test) pairs of the rows that read (else of every visible
	//! row), with whether some row reads / inserts and a function's bare reading: (vcat, vname, kind, bare, reads,
	//! inserts, cat_columns, obj_columns). At the version adopted now (spec 213 B: whatever `version` the listing's SQL
	//! names - a moved version refuses nothing). Kept per version, role set, scope and kind (`acl_listing_objects`): a
	//! tool lists again, a listing reads several surfaces
	shared_ptr<const vector<vector<Value>>> ListingObjectRows(const vector<string> &roles, const ListingScope &scope,
	                                                          int64_t version, bool functions);
	//! ListingObjectRows' build (kept under `key` when consistent)
	shared_ptr<const vector<vector<Value>>> BuildListingObjectRows(const vector<string> &roles,
	                                                               const ListingScope &listing, ChunkScope &scope,
	                                                               const string &key, bool functions);
	//! spec 224 B: the names of a level statement's page (ListingPage) - the relations of the catalog (and schema) in
	//! the order the tables listing shows them, from the page's start, each judged as ListingObjectRows judges it and
	//! dropped as the listing drops it (`probe`, in the statement's transaction), until `count` are listed (`names`:
	//! the tables as shown; a name the listing may drop is taken but not counted). False when the page cannot be walked
	//! (a live alias in the scope, more names than a page holds): the listing is built whole. Asked by the producers
	//! when they run, once an execution; nothing is kept per role set - the role chunks judge, the names' order is kept
	//! per schema (`acl_name_order`, `acl_schema_order`). `schemas`: the schemas the names sit in, as shown (spec 224
	//! C)
	bool ListingPageNames(const vector<string> &roles, const ListingPage &page, const PhysicalProbe &probe,
	                      vector<string> &names, vector<string> &schemas);
	//! ListingPageNames over `scope`'s chunks (its `consistent` says whether they were one version's); `probed` keeps
	//! the probe's answers across the attempts
	bool WalkListingPage(const vector<string> &roles, const ListingPage &page, ChunkScope &scope,
	                     const PhysicalProbe &probe, std::unordered_map<string, bool> &probed, vector<string> &names,
	                     vector<string> &schemas);
	//! spec 224 B: a page as the listing's SQL hands it to its producers - one VARCHAR[] literal (the catalog, the
	//! schema, the bound and its comparison, the prefix, the count, then the roles; NULL for what it does not state) -
	//! and back
	static string ListingPageArg(const ListingPage &page, const vector<string> &roles);
	static bool ListingPageFromArg(const Value &arg, ListingPage &page, vector<string> &roles);
	//! spec 224 B: one schema's relations of a catalog in the listing's order, and the schemas a catalog holds - kept
	//! per epoch and the catalog's / schema's generations (both folded keys)
	shared_ptr<const NameOrder> NameOrderOf(const string &catalog_fold, const string &schema_fold, ChunkScope &scope);
	shared_ptr<const SchemaOrder> SchemaOrderOf(const string &catalog_fold, ChunkScope &scope);
	//! spec 205 step 4: the live schema aliases a listing shows and the chains of the tables under them
	//! (`acl_principal_aliases`) - rows (kind 'alias' | 'object', vcat, path, phys_path, fvname - an object's folded
	//! name, role, cat_columns, obj_columns, shown, reads, inserts): an alias row per (alias, role row), an
	//! object row per object grant on a name directly under an alias that no relation names. At the version adopted now
	//! (spec 213 B, as ListingObjectRows)
	vector<vector<Value>> ListingAliasRows(const vector<string> &roles, const ListingScope &scope, int64_t version);
	//! spec 249: what a listing's SQL reads of the policy's own tables: the first two columns are vcat and vname
	struct ListingFactRead {
		const char *table;
		string columns; // as SQL
		vector<LogicalType> types;
		string beside; // the rest of the WHERE, or the order
	};
	struct ListingFactRows {
		vector<unique_ptr<ColumnDataCollection>> parts; // of each read
	};
	//! what ListingFacts is asked for the objects `listed` (ListingObjectRows): their names, or - past BY_NAME_MAX -
	//! their catalogs alone
	struct ListedObjects {
		explicit ListedObjects(const vector<vector<Value>> &listed);
		std::set<std::pair<string, string>> objects;
		std::set<string> catalogs;
		std::set<string> held; // the objects' catalogs, whichever is asked
	};
	//! the relations' facts every listing reads first (acl_platform_sources.cpp: ListingFactsParts): one read, whoever
	//! asks before the others - relations (vcat, vname, form, phys, ...), relation_types, relation_columns
	static constexpr const char *LISTING_RELATIONS = "relations";
	static vector<ListingFactRead> RelationFactReads();
	//! past about a thousand names the list costs more than the rest of the catalog (measured on 18,000 relations:
	//! 1,000 names 16 ms against 15 for all of them, 18,000 names 92; their columns 32 against 75, and 200)
	static constexpr idx_t BY_NAME_MAX = 1000;
	//! The rows of `objects` (vcat, vname as stored), each object's kept by itself (`acl_object_facts`): the store is
	//! asked for those nothing keeps, by name. Past BY_NAME_MAX objects - and of `catalogs`, asked for whole - the
	//! catalogs' rows, kept together (`acl_listing_facts`)
	shared_ptr<const ListingFactRows> ListingFacts(const string &kind, const vector<ListingFactRead> &reads,
	                                               const std::set<std::pair<string, string>> &objects,
	                                               std::set<string> catalogs);
	//! ListingAliasRows' build over `scope`'s chunks (its `consistent` says whether they were one version's)
	vector<vector<Value>> ListingAliasRowsAt(const vector<string> &roles, const ListingScope &listing,
	                                         ChunkScope &scope);
	//! spec 213 B: a listing's rows read again in one snapshot of the store (never kept), as ChunkRows reads a
	//! resolution's when a chunk was read past the adopted version - refused only by a store whose transaction showed
	//! writes in between three times
	template <class T>
	T ListingInSnapshot(const std::function<T(ChunkScope &)> &build);
	//! the role set's chunks, one version's (ChunkRows' rule); `version` the one they were read at
	void RoleSetChunks(const Principal &principal, vector<shared_ptr<const RoleChunk>> &out, int64_t &version);
	//! ACL_RESOLVER_COMPARE for a catalog-level read: its answer by SQL and from the chunks, as text
	void CompareText(const char *what, const string &name, const string &sql, const string &chunks, int64_t version);
	//! spec 146: report a union of roles that widens (RoleUnionWidens) through `on_union_widens` - the roles by name,
	//! their predicates normalized (parsed and printed); `known` = the object's columns, empty when unknown
	void NoteUnionWidens(const string &object, const string &capability,
	                     const vector<std::pair<string, GrantPolicy>> &united, const vector<string> &known);

	bool ResolveFunction(const Principal &principal, const string &vname, bool table_kind, TablePolicy &out);
	//! spec 147: many functions by their stored keys at once - ResolveFunction's verdict for each, one query a chunk
	struct VirtualFunctionKey {
		string vcat;
		string vname;
		bool table_kind = true;
	};
	struct ResolvedVirtualFunction {
		bool found = false;
		bool refused = false; // resolving it throws (ResolveFunction's BinderException)
		TablePolicy policy;
	};
	void ResolveFunctions(const Principal &principal, const vector<VirtualFunctionKey> &keys,
	                      vector<ResolvedVirtualFunction> &out);
	//! spec 205 step 4: the verdicts of `asked` (indexes into `keys`) from one version's chunks
	void ResolveFunctionsFromChunks(const Principal &principal, const vector<VirtualFunctionKey> &keys,
	                                const vector<idx_t> &asked, vector<ResolvedVirtualFunction> &out);
	//! the resolver's select list for a function's rows (prio as given), and the policy from one function's rows
	string FunctionRowColumns(const string &prio_expr, bool schema_level = true);
	void FunctionPolicyFrom(const PolicyRows &rows, idx_t begin, idx_t end, const string &vname, bool table_kind,
	                        TablePolicy &policy);

	//! A grant narrows a table function the same way it narrows a relation, only the result is not a
	//! table but the function's output: the rewriter wraps the expanded/retargeted call in
	//! `SELECT <columns> FROM (<call>) WHERE <predicate>`. A scalar function has neither rows nor
	//! columns, so a policy on one is refused rather than silently ignored (spec 011).
	static void ApplyFunctionGrantPolicy(const string &vname, bool table_kind, const GrantUnion &grants,
	                                     TablePolicy &out);

	//! Whether `capability` is written EXPLICITLY on the principal's MAIN catalog grant (spec 050).
	//! EffectiveCaps carries spec 012's rule for free: an unstated caps column defaults to the data
	//! capabilities, which never include `temp` - so anything beyond them is here only if granted.
	bool PrincipalMainCap(const Principal &principal, const string &capability);
	//! spec 129: the catalogs on whose grant (any of the principal's roles) `capability` is written explicitly
	vector<string> PrincipalCatalogsWithCap(const Principal &principal, const string &capability);

	//! Where a `CREATE`/`DROP` of `vname` lands for this principal (spec 016). One query: the longest
	//! virtual schema prefix of the name that the principal's roles hold, with the grant that states
	//! the capability - so a schema nobody granted, or granted without it, simply does not answer.
	bool DdlTarget(const Principal &principal, const string &vname, const string &capability, acl::DdlTarget &out);
	bool HeldSchema(const Principal &principal, const string &written, string &vcat, string &path);

	//! The SQL behind a metadata surface (spec 010 part 3): the principal's own catalog, in the shape
	//! duckdb's own metadata has. The shape is not rebuilt by hand - the physical row is joined and its
	//! identity columns are REPLACEd with the virtual ones, so every other column (types, nullability,
	//! whatever duckdb adds next) stays correct for free. Objects without a physical row (a view, a
	//! query-defined function) are added through UNION ALL BY NAME, which fills the rest with NULL.
	//! spec 117: `platform_objects` / `platform_columns` are the system catalog's share (constant CTE bodies,
	//! PlatformListingCtes) - empty when the principal holds nothing on it
	string MetadataListingSql(const Principal &principal, const string &surface,
	                          const string &platform_objects = string(), const string &platform_columns = string(),
	                          const ListingScope &scope = ListingScope());
	//! spec 224 A: the physical keys a listing of `scope` reads (spec 119 §2) - the sources (a relation's object when
	//! the scope narrows, else its schema; a live alias's schema, or the tables the scope names), the alias schemas,
	//! the relations that declare a column list. Kept per version and scope in the object cache: the listing's SQL
	//! names the scope and the readers (`acl_physical_*`) ask here, so no key is ever a literal of the SQL text.
	//! Spec 249: of the catalogs `roles` hold a grant on alone
	struct ListingKeys {
		vector<string> sources, aliases, declared;
		idx_t Bytes() const;
	};
	shared_ptr<const ListingKeys> ListingSourceKeys(const vector<string> &roles, const ListingScope &asked);
	//! spec 224 C: the relations a scope names by schema and name (and catalog, when it names one), looked up in
	//! `names` - never a walk of it. False when the scope leaves the schema or the name open. A schema's descendants
	//! are not looked up: a listing shows a relation under its own schema, and only the surfaces that do narrow by name
	//! (ScopeOf).
	static bool NamedRelations(const ListingScope &listing, const CatalogNames &names,
	                           vector<std::pair<string, string>> &out);
	//! ... the folded names it looks up; false: any name
	static bool ListedNames(const ListingScope &listing, std::set<string> &folds);
	//! the catalogs (as stored) the roles hold a grant on, of the listing's own when it names any
	static std::set<string> ListedCatalogs(const vector<shared_ptr<const RoleChunk>> &chunks,
	                                       const ListingScope &listing);
	//! spec 224 C: ListingSourceKeys' physical objects (`phys`) and declared-list sources (`declared`) of a scope that
	//! names its relations - their chunks at the version adopted now. False when the scope does not, or a chunk was
	//! read past that version: the store's query decides
	bool NamedRelationKeys(const ListingScope &listing, vector<string> &phys, vector<string> &declared);

	//! Targeted gate lookup: only the rows for this name and these roles leave the database ('' as
	//! role means a global row - NULL cannot be part of the primary key). Role-specific rows beat
	//! global rows; among role rows an explicit deny wins.
	//! spec 072: the model of the function categories, or nullptr when this source has none
	shared_ptr<const FunctionCategoryModel> FunctionModel();

	//! spec 085: the merged limits of the principal's resource groups (none in the driver contract)
	ResourceLimits ResourceLimitsOf(const Principal &principal, const string &node_group);
	//! spec 096 addendum: whether `group` is the policy's default group (false in the driver contract)
	bool GroupIsDefault(const string &group);
	//! spec 181: the session scripts of these roles on a node of `group`, in run order (none in the driver contract),
	//! cached per role set and group for the policy version
	vector<SessionScript> SessionScripts(const vector<string> &roles, const string &group, bool call = false);
	//! spec 223: the roles these roles may act for (role_act_for), sorted - per role set and policy version
	vector<string> ActForTargets(const vector<string> &roles);
	//! spec 251: the doors these roles state (role_doors), sorted - per role set and policy version. `unstated`: a role
	//! the policy knows states nothing, or it knows none of them
	struct StatedDoors {
		vector<string> doors;
		bool unstated = true;
	};
	StatedDoors DoorsOf(const vector<string> &roles);
	void LoadRoleClaims(Principal &principal);

	bool SettingBool(const char *name, bool fallback);

	string SettingString(const char *name, const char *fallback);
	int64_t SettingInt64(const char *name, int64_t fallback);

	//! spec 095: the identity model in force - the three tables, or the function driver's optional
	//! `issuers` / `clients` / `role_mappings` slots (no arguments, the tables' columns in order)
	shared_ptr<const IdentityModel> Identity();
	//! The model from rows already read (the write path reads them inside its own transaction)
	static IdentityModel IdentityFromRows(QueryResult *issuers, QueryResult *clients, QueryResult *mappings);

	//! Load (and cache) every administration source for the principal in one go
	void LoadRights(const Principal &principal, RightsRows &out);

	//! The catalogs the principal may MANAGE: a capability of the catalog grant itself, so a role can
	//! manage many catalogs (and manage one without being able to read it)
	void ManageCatalogs(const Principal &principal, std::set<string> &out);

	//! The admin scopes of the principal's roles; the function-driver may serve them through a slot
	void AdminScopes(const Principal &principal, vector<std::pair<string, string>> &out);
	//! spec 117: the point grants on `platform` of the principal's roles (none through a function driver)
	void PlatformGrants(const Principal &principal, vector<std::pair<string, bool>> &out);

	//! spec 095: which of these values exist as roles (UNMAPPED AS ROLE keeps only those)
	void KnownRoles(const vector<string> &values, case_insensitive_set_t &known_roles);

	//! Bind a template (markers baked to NULL) without reading data, and return its column schema.
	//! Runs on the write path, so introspection later costs nothing; a failure is not fatal - the
	//! object is stored with an unknown schema and `acl_refresh_schema` can try again.
	bool ProbeSchema(const string &sql, bool expression, const vector<string> &param_types,
	                 vector<std::pair<string, string>> &out);
	//! The same probe of a relation's SQL, answering the bound types themselves
	bool ProbeTypes(const string &sql, vector<std::pair<string, LogicalType>> &out);
	//! What both answer from: the template bound once, its columns and their types
	bool ProbeBound(const string &sql, bool expression, const vector<string> &param_types,
	                vector<std::pair<string, LogicalType>> &out);

	//! spec 099: the type facts of one relation - every column of its source (the physical relation,
	//! or a view's output) whose exposed type differs from its own under some policy, as the three
	//! exposed spellings (aliases stripped / enums as VARCHAR / both; NULL where the policy changes
	//! nothing). Deletes the old facts first; a source that does not bind leaves none - the read is then
	//! uncast and described uncast, and the catalog check names the source once it binds.
	vector<string> TypeFactStatements(const string &vcat, const string &vname, const string &form, const string &phys,
	                                  const string &view_sql);
	//! One column's facts: the exposed spellings, empty where the policy changes nothing
	struct TypeFact {
		string column, as_base, as_varchar, as_both;
	};
	//! The facts themselves, probed now; false when the source does not bind
	bool ProbeTypeFacts(const string &form, const string &phys, const string &view_sql, vector<TypeFact> &out);

	//! A projection entry that merely renames reads the physical column as it is; anything else is
	//! an expression whose NULL-capability the declaration cannot see (spec 048).
	static bool BareIdentifier(const string &expr);

	//! The declared key's rows (spec 048). `known` are the lowercased column names the caller could
	//! establish; empty means nothing checkable, and the key is stored as written - the same
	//! best-effort rule as an unbindable predicate. An explicitly nullable key column is a
	//! contradiction refused outright.
	//! The keys rows of one declaration. A stated key is validated strictly and a violation refused;
	//! a `carried` key - one an ALTER or a replace reads out of the store and passes back - lapses
	//! instead when the new shape no longer supports it (only the DELETE is written): the redefinition
	//! is the admin's decision, and blocking it over a key they did not state helps nobody.
	vector<string> KeyStatements(const string &vcat, const string &vname, const string &kind, const string &pk,
	                             const vector<string> &known, const case_insensitive_map_t<int8_t> &nullable_marks,
	                             const vector<std::pair<string, string>> *masked = nullptr, bool carried = false);

	//! Bind a grant's predicate against the object it filters, without reading data. Returns the
	//! binder's message when the predicate is at fault and an empty string when it binds.
	//!
	//! The target is bound on its own first: if *that* fails there is nothing to judge the predicate
	//! against - the source may simply not be attached yet - and the predicate is accepted, exactly as
	//! a schema probe that cannot bind is not fatal.
	string PredicateError(const string &source, const string &rls, bool *checked = nullptr);

	//! A catalog grant's predicate filters every object of the catalog, so there is no single object to
	//! bind it against: it is judged against all of them, and counts as checked only when every object
	//! that binds at all accepted it. Unlike an object's own predicate this never refuses the write - a
	//! catalog predicate that does not fit one object is a real (if questionable) configuration, and it
	//! was allowed before the flag existed.
	bool CatalogPredicateChecked(const std::function<unique_ptr<QueryResult>(const string &)> &read, const string &vcat,
	                             const string &rls);

	//! What an object exposes, in its own order: the column list it declares, or - when it declares
	//! none - the columns of the source it stands for. False when the source cannot be bound here, in
	//! which case the object is not ours to judge and a grant on it is left alone (spec 037).
	bool ExposedColumns(const string &source, const DeclaredList &declared, vector<string> &out);

	//! Bind a projection over a relation and return the columns it produces (spec 026). Never fatal: an
	//! unbindable projection leaves the listing as it was rather than refusing the grant.
	//! Returns the binder's message when the projection is at fault, and an empty string when it binds -
	//! or when the object itself does not bind, since then there is nothing to judge it against. The
	//! same two steps as a predicate's check (spec 021), for the same reason.
	//! spec 158: the grant's `columns` (test and masks) over the object's read - its own list (none = every column of
	//! the source)
	string ProjectionSchema(const string &source, const RoleColumns &columns, const DeclaredList &own,
	                        vector<std::pair<string, string>> &out, bool *checked = nullptr, bool binds = false);
	//! spec 158 stage 2: a name a list holding a star reads twice over `source` (the first such), '' when none or the
	//! source does not bind here; `error` gets why the list did not bind over a source that does
	string DuplicateName(const string &source, const DeclaredList &list, string *error = nullptr);
	//! spec 172: the object's ON INSERT / ON UPDATE values into `out` (by its canonical name, its renames applied)
	void ReadWriteValueRows(const PolicyRows &resolved, TablePolicy &out);
	PolicyRows WriteValueRowsFromSql(const string &vcat, const string &vname);

	//! spec 203 phase 2: the policy's chunks (acl_policy_chunks.hpp), built lazily per version, and the rows the
	//! resolver's SQL makes, made from them in C++ - the same columns, the same order (prio, then role)
	bool resolver_compare = ResolverCompareRequested();
	static bool ResolverCompareRequested();
	PolicyRows RelationRowsFromSql(const Principal &principal, const string &vname);
	PolicyRows RelationRowsFromChunks(const Principal &principal, const string &vname, ChunkScope &scope);
	PolicyRows FunctionRowsFromSql(const Principal &principal, const string &vname, const char *kind);
	PolicyRows FunctionRowsFromChunks(const Principal &principal, const string &vname, const char *kind,
	                                  ChunkScope &scope);
	PolicyRows GrantVersionRowsFromSql(const vector<string> &roles, const string &vcat, const string &vname);
	//! the versions' rows from the role chunks the relation's rows were made from (`resolved.roles`)
	PolicyRows GrantVersionRowsFromChunks(const PolicyRows &resolved, const vector<string> &roles, const string &vcat,
	                                      const string &vname);
	//! spec 205: the adopted version's scope (the epoch and the version, read together - a resolution takes them once)
	ChunkScope AdoptedScope();
	//! the rows `build` makes from the adopted version's chunks; when a chunk it needed was read past that version (the
	//! store moved), the node is asked to adopt the new one and the rows are made from ONE snapshot of the store, its
	//! chunks not kept - read again while a store whose transaction is no snapshot showed a write in between, and
	//! refused after three: no answer combines two versions
	PolicyRows ChunkRows(const std::function<PolicyRows(ChunkScope &scope)> &build);
	//! the next resolution reads the version first
	void Recheck();
	//! spec 213: a read found the store past the adopted version - adopt it at the next due check (under
	//! acl_policy_notices as a notice: no poll, but evidence is applied)
	void StoreMoved();
	//! `queries` read in ONE transaction with the policy version - the version they were read at
	int64_t ReadSnapshot(const vector<string> &queries, vector<PolicyRows> &out);
	//! spec 233: what the versions past a scope's changed, read from the log in the snapshot that read its rows. A row
	//! no such version touched stands at the scope's version too: it is used and kept, whatever else was written
	//! meanwhile
	struct MovedSince {
		bool known = false; //! the log proves what they changed - else everything counts as touched
		vector<PolicyChange> changes;
		int64_t read_at = -1; //! the version the rows were read at (-1: the store moved meanwhile)
		//! the rules EnsureFresh moves the keys' generations by
		bool Role(const string &role) const;
		bool Object(const string &vcat, const string &vname) const;
		//! the names of a catalog (folded): false when what changed there is not known by name (the catalog, a
		//! schema, a function), else the relations' folded names into `moved`, each with the last version that wrote it
		bool Names(const string &catalog_fold, std::unordered_map<string, int64_t> &moved) const;
		bool Functions() const;
	};
	//! ReadSnapshot for a scope: what moved between its version and the one the rows were read at
	MovedSince ReadSnapshotFor(const ChunkScope &scope, const vector<string> &queries, vector<PolicyRows> &out);
	//! `body` with every Query of this thread on ONE transaction of the store, given the policy version it reads first
	//! (-1: none); inside one already, the same transaction
	void InSnapshot(const std::function<void(int64_t version)> &body);
	//! spec 249: a read of the policy that found no memory is made again - other statements' buffers come and go in
	//! milliseconds - for up to acl_policy_memory_wait; `read` starts over each time
	void WaitForMemory(const std::function<void()> &read);
	//! ... without asking for the version: this thread's `Query`s inside are one connection's one transaction
	void ReadTogether(const std::function<void()> &body);
	//! the stored policy version (-1: none), read with Query
	int64_t StoredVersion();
	//! The loaders: in a cached scope, what its epoch keeps, and what is missing read in one snapshot - kept only when
	//! that is the scope's version (else `consistent` turns false); in a snapshot scope, read and never kept.
	//! The roles' chunks in the order given (a role holding nothing: an empty chunk)
	vector<shared_ptr<const RoleChunk>> RoleChunks(const vector<string> &roles, ChunkScope &scope);
	//! spec 249: the names of the asked catalogs (as stored), an index each - read and kept a catalog at a time. A
	//! write drops nothing of an index but the names it wrote (changed_names): one of them that `asked` holds is read
	//! by itself, when it is asked for - never by the write
	shared_ptr<const CatalogNames> Names(const std::set<string> &vcats, const AskedNames &asked, ChunkScope &scope);
	//! the asked names of `part`'s catalog written since its index was read, into its `patched`
	void PatchNames(const string &vcat, uint64_t generation, const AskedNames &asked, CatalogNames::Part &part,
	                ChunkScope &scope);
	//! the catalogs of the policy as stored, `asked` (folded) alone when it names any - a listing's, which knows no
	//! role
	std::set<string> StoredCatalogs(const std::set<string> &asked, ChunkScope &scope);
	//! spec 249: a chunk of `scope` was read past the adopted version - adopt the store's version now, one thread at a
	//! time, so the next try is answered by what the caches keep. False: nothing newer was adopted
	bool AdoptPast(const ChunkScope &scope);
	//! the relations by ChunkKey; one not in the policy is absent
	std::unordered_map<string, shared_ptr<const ObjectChunk>>
	ObjectChunks(const vector<std::pair<string, string>> &keys, ChunkScope &scope);
	std::unordered_map<string, shared_ptr<const FunctionChunk>>
	FunctionChunks(const vector<std::pair<string, string>> &keys, const string &kind, ChunkScope &scope);
	//! ACL_RESOLVER_COMPARE: the SQL's rows and the chunks' must be the same - rows compared whole (each value with its
	//! type), the run of (prio, role) in order, a list without an order (the type facts) as a set; a difference is
	//! written to stderr and fails the statement. Rows the chunks made at a version the store has moved past since
	//! are no difference (the SQL read the newer one).
	void CompareRows(const char *what, const string &name, const PolicyRows &sql, const PolicyRows &chunks);

	//! Whether a relation has a column of that name. False only when the relation itself binds and the
	//! column does not: a source that cannot be reached at all answers true, since it cannot answer.
	bool ColumnBinds(const string &source, const string &column);

	//! spec 194: a declared result (`RETURNS TABLE (…)`, a view's declared shape) as (name, type) pairs, read by
	//! duckdb's parser (`ReadDeclaredResult`; refused when it does not read); a NOT NULL column is marked 0 in `marks`
	static vector<std::pair<string, string>> DeclaredResult(const string &declaration,
	                                                        case_insensitive_map_t<int8_t> *marks = nullptr);

	//! spec 194: the types of a stored parameter list, in order ('' untyped), read as duckdb reads a macro's
	static vector<string> DeclaredTypes(const string &params);

	//! Statements replacing one object's stored column schema
	vector<string> ColumnSchemaStatements(const string &vcat, const string &vname, const string &kind,
	                                      const vector<std::pair<string, string>> &columns, bool derived,
	                                      const case_insensitive_map_t<int8_t> &nullable_marks = {});

	//! spec 196: a statement of the schema or a migration step (acl_schema_sql.hpp) as this catalog runs it - its
	//! parts joined, the schema / a table / the key-column type each as this catalog names it
	string RenderSchemaStatement(const AclSchemaStatement &statement);

	//! The catalog says which shape it is; this build knows one. A schema applied by hand (spec 034)
	//! is the case that makes them differ, and the failure without this check is a missing column in
	//! the middle of somebody's query rather than a word at the moment the catalog is chosen.
	void RequireSchemaVersion();
	//! spec 094: judge a stamp - this build's version, a newer one inside the window (read only), or
	//! one this build does not read (throws, naming what to do). `on` names the moment for the message.
	void JudgeSchema(int64_t stamped, int64_t min_reader, const char *on);
	//! spec 094: inside a write's transaction - the catalog must be exactly this build's version, or a
	//! whole-row rewrite of an older build drops what a newer step added
	void RequireWritableSchema(Connection &con);
	//! spec 219: begin a write transaction on `con` holding the version row - bumped (answers the version it made) or
	//! taken as it stands (answers it); a conflict there is tried again after a jittered pause, for up to
	//! acl_policy_write_wait from the first one (spec 263)
	int64_t BeginWrite(Connection &con, const char *version_key, bool bump);
	//! spec 219: a write the store refused - counted and audited (on_write_failed), then StoreFailed
	[[noreturn]] void FailWrite(const char *stage, const string &what, const ErrorData &error);
	//! spec 094: take this catalog forward to the build's version with the embedded steps, in one
	//! transaction; answers what it did
	string Migrate();

	//! What a key column is declared as, by the kind of catalog it lives in. Everywhere but SQL Server
	//! that is a plain VARCHAR; the mssql scanner maps every VARCHAR - length or not - to
	//! NVARCHAR(MAX), which SQL Server refuses to index, so key columns take its own bounded type.
	//! 255 characters is then a real limit on a name, a role or a schema path there (spec 033).
	string KeyColumnType();

	//! spec 249: in PostgreSQL, every primary key's columns indexed in the collation "C" too. The scanner writes a
	//! filter as `x = '…' COLLATE "C"`, which an index of another collation does not serve: without these a read of one
	//! name reads its table whole. A part of creating and migrating the schema, the one place acl speaks a source's own
	//! SQL; nothing for any other database. Answers why not ('' - done): the policy is served either way
	string IndexForScanner();

	//! Every table carries a primary key: sources without rowids need one for DELETE/UPDATE
	void InitSchema();
};

//! spec 214: a level's script when the catalog has no binding of its own - by the extension that attached it (`mssql`,
//! `postgres` - spec 216: that attachment cleared at every level -, `mysql`); '' for a level it has none at, and for
//! every other type
string DefaultSourceReset(const string &type, const string &level);

} // namespace acl_detail

} // namespace acl
} // namespace duckdb
