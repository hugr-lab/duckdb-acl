//===----------------------------------------------------------------------===//
// acl_policy_chunks.cpp
//
// Spec 203 phase 2: the policy's chunks and the resolver's rows made from them. A chunk is read in one transaction
// with the policy version the first time a resolution needs it, and kept for that version in duckdb's object cache
// (weighed into the pool, evicted by it, dropped by the idle sweep) only when it is the version the node adopted: a
// role's grants (only the roles that reach this node), the names of the relations and functions, an object, a
// function. A resolution takes one epoch and combines only that epoch's chunks - one version's rows, as the old
// resolver's one statement read one snapshot. The rows a role set needs are put together here - the same columns,
// values and order the resolver's SQL gives (RelationRowsFromSql, FunctionRowsFromSql), so the assembly reads them
// unchanged. ACL_RESOLVER_COMPARE=1 makes both and compares them.
//===----------------------------------------------------------------------===//

#include "acl_policy_catalog.hpp"
#include "acl_rewriter.hpp"
#include "acl_name_path.hpp"
#include "duckdb/common/printer.hpp"

#include <cstdlib>
#include <unordered_set>

namespace duckdb {
namespace acl {

namespace acl_detail {

namespace {

constexpr idx_t ENTRY_BYTES = 64; // a map entry's own bookkeeping, roughly

vector<string> SortedRoles(const vector<string> &roles) {
	auto sorted = roles; // by bytes: the order the SQL's ORDER BY g."role" gives
	std::sort(sorted.begin(), sorted.end());
	sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
	return sorted;
}

string Text(const Value &value) {
	return value.IsNull() ? string() : value.ToString();
}

//! SQL's trim: the Unicode space separators (Zs) at both ends - not C++'s whitespace (a tab stays, NBSP goes)
string SqlTrim(const string &text) {
	auto space_at = [&](idx_t at, bool backward) -> idx_t { // the length of a Zs code point there, else 0
		static const vector<string> spaces = {" ",           "\xc2\xa0", "\xe1\x9a\x80", "\xe2\x80\xaf", "\xe2\x81\x9f",
		                                      "\xe3\x80\x80"};
		for (auto &space : spaces) {
			if (backward ? (at >= space.size() && text.compare(at - space.size(), space.size(), space) == 0)
			             : text.compare(at, space.size(), space) == 0) {
				return space.size();
			}
		}
		// U+2000..U+200A: e2 80 80..8a
		if (backward ? (at >= 3 && static_cast<uint8_t>(text[at - 3]) == 0xe2 &&
		                static_cast<uint8_t>(text[at - 2]) == 0x80 && static_cast<uint8_t>(text[at - 1]) <= 0x8a &&
		                static_cast<uint8_t>(text[at - 1]) >= 0x80)
		             : (at + 3 <= text.size() && static_cast<uint8_t>(text[at]) == 0xe2 &&
		                static_cast<uint8_t>(text[at + 1]) == 0x80 && static_cast<uint8_t>(text[at + 2]) >= 0x80 &&
		                static_cast<uint8_t>(text[at + 2]) <= 0x8a)) {
			return 3;
		}
		return 0;
	};
	idx_t begin = 0, end = text.size();
	while (begin < end) {
		auto length = space_at(begin, false);
		if (!length) {
			break;
		}
		begin += length;
	}
	while (end > begin) {
		auto length = space_at(end, true);
		if (!length) {
			break;
		}
		end -= length;
	}
	return text.substr(begin, end - begin);
}

//! KeyPrefixSql in C++: `key` lies strictly under `path` - a byte check equal to the SQL's character one for any
//! valid UTF-8, since the fold changes only ASCII letters
bool KeyUnder(const string &key, const string &path) {
	return key.size() > path.size() && key[path.size()] == '.' && KeyFold(key.substr(0, path.size())) == KeyFold(path);
}

//! a stored text as VARCHAR - already one (the common case) without the cast machinery a cast builds each call
Value AsText(const Value &value) {
	return value.type().id() == LogicalTypeId::VARCHAR ? value : value.DefaultCastAs(LogicalType::VARCHAR);
}

//! the role's schema caps for an object: its schema grant of the catalog with the LONGEST path the name lies under,
//! that row's own caps (`nullif(trim(caps), '')`) - a blank longest row is NULL, never a shorter row's caps
Value SchemaCaps(const RoleChunk &chunk, const string &vcat, const string &vname) {
	const RoleChunk::Schema *best = nullptr;
	for (auto &schema : chunk.schemas) {
		if (schema.vcat == vcat && KeyUnder(vname, schema.path) && (!best || schema.length > best->length)) {
			best = &schema;
		}
	}
	return best ? best->caps : Value(LogicalType::VARCHAR);
}

//! the role's object grant rows on (vcat, vname), both exact (the policy's joins compare exactly) - one row each, as
//! the SQL's LEFT JOIN gives (a table store has one, its key; a driver may answer more); none: one null
vector<const RoleChunk::Object *> ObjectGrants(const RoleChunk &chunk, const string &vcat, const string &vname) {
	vector<const RoleChunk::Object *> out;
	auto range = chunk.objects_by_name.equal_range(RoleChunk::ObjectKey(vcat, vname));
	for (auto it = range.first; it != range.second; ++it) {
		auto &object = chunk.objects[it->second];
		if (object.vname == vname) {
			out.push_back(&object);
		}
	}
	if (out.empty()) {
		out.push_back(nullptr);
	}
	return out;
}

//! the resolver's `unique_main`: the role set's MAIN grants name exactly one catalog
bool UniqueMain(const vector<shared_ptr<const RoleChunk>> &chunks) {
	std::set<string> mains;
	for (auto &chunk : chunks) {
		for (auto &grant : chunk->catalogs) {
			if (grant.is_main) {
				mains.insert(grant.vcat);
			}
		}
	}
	return mains.size() == 1;
}

//! the six policy columns of GrantPolicyExprs for one role's catalog grant and object grant (absent: NULLs, the
//! columns struct of two NULLs - what the LEFT JOIN gives)
void AppendGrantPolicy(vector<Value> &row, const RoleChunk &chunk, const RoleChunk::Catalog &grant,
                       const RoleChunk::Object *object) {
	row.push_back(grant.rls);
	row.push_back(grant.columns);
	row.push_back(grant.rls_checked);
	if (object) {
		row.push_back(object->rls);
		row.push_back(object->ocols);
		row.push_back(object->rls_checked);
	} else if (chunk.driver) {
		row.push_back(Value()); // a driver's GrantPolicyExprs: NULL, NULL, false
		row.push_back(Value());
		row.push_back(Value::BOOLEAN(false));
	} else {
		child_list_t<Value> none;
		none.emplace_back("c", Value(LogicalType::VARCHAR));
		none.emplace_back("m", Value(LogicalType::VARCHAR));
		row.push_back(Value(LogicalType::VARCHAR));
		row.push_back(Value::STRUCT(std::move(none)));
		row.push_back(Value(LogicalType::BOOLEAN));
	}
}

//! CapsExpr: the object grant's caps, else the longest schema grant's, else the catalog grant's as stored
Value RowCaps(const RoleChunk &chunk, const RoleChunk::Catalog &grant, const RoleChunk::Object *object,
              const string &vcat, const string &vname) {
	if (object && !object->caps.IsNull()) {
		return object->caps;
	}
	auto schema = SchemaCaps(chunk, vcat, vname);
	return schema.IsNull() ? grant.caps : schema;
}

//! spec 205: a listing's judgment of a caps chain's value, once per text: shown unless it is the explicit nothing
//! '{}' (spec 012 - a grant holding no capability true still shows the object: spec 035 / 136; trimmed as SQL's trim
//! does), what it holds by EffectiveCaps (the resolver's). Keyed by the text itself: a listing judges objects x roles,
//! the texts are few
class CapsJudge {
public:
	struct Judgment {
		bool shown;
		bool reads;
		bool inserts;
	};
	const Judgment &Of(const Value &caps) {
		if (caps.IsNull()) {
			return null_caps; // every data capability (spec 012)
		}
		auto &text = StringValue::Get(caps);
		auto found = judged.find(text);
		if (found != judged.end()) {
			return found->second;
		}
		auto trimmed = SqlTrim(text);
		Judgment judgment {trimmed.empty() || trimmed != "{}", false, false};
		try {
			auto effective = EffectiveCaps(caps);
			judgment.reads = effective.count("select") > 0;
			judgment.inserts = effective.count("insert") > 0;
		} catch (std::exception &) { // NOLINT: a caps that does not read holds nothing (the read refuses it)
		}
		return judged.emplace(text, judgment).first->second;
	}

private:
	std::unordered_map<string, Judgment> judged;
	Judgment null_caps {true, true, true};
};

//! each role's catalog grants by catalog - looked up once an object, never scanned
vector<std::unordered_map<string, vector<std::reference_wrapper<const RoleChunk::Catalog>>>>
GrantsByCatalog(const vector<shared_ptr<const RoleChunk>> &chunks) {
	vector<std::unordered_map<string, vector<std::reference_wrapper<const RoleChunk::Catalog>>>> out(chunks.size());
	for (idx_t r = 0; r < chunks.size(); r++) {
		for (auto &grant : chunks[r]->catalogs) {
			out[r][grant.vcat].push_back(std::cref(grant));
		}
	}
	return out;
}

//! spec 205 / 224 B: how a role set sees one name of a listing - the rule BuildListingObjectRows applies to every name
//! of its scope and the page walk to every name it visits, one code so the two cannot drift. Per role holding the
//! catalog, each catalog grant x object grant row whose caps chain (RowCaps: the object grant's, else the longest
//! schema grant's, else the catalog grant's) is not the explicit nothing '{}' (spec 012) is a visible row
class ListingJudge {
public:
	struct Visible {
		std::reference_wrapper<const Value> cat_columns;
		std::reference_wrapper<const Value> obj_columns;
		bool reads;
	};
	explicit ListingJudge(const vector<shared_ptr<const RoleChunk>> &chunks_p)
	    : chunks(chunks_p), grants_of(GrantsByCatalog(chunks_p)), unique_main(UniqueMain(chunks_p)),
	      no_columns(LogicalType::VARCHAR) {
	}
	//! (vcat, vname) judged: `rows` the visible rows, whether one reads / inserts, a function's bare reading (a flat
	//! name of the one MAIN catalog - VisibleFunctions' `bare`); false when no row shows it
	bool Judge(const string &vcat, const string &vname) {
		// a key with no '.' is one part; one with a '.' is parsed (a quoted part may hold one) - only when asked
		int flat = vname.find('.') == string::npos ? 1 : -1;
		bare = false;
		any_reads = false;
		any_inserts = false;
		rows.clear();
		string object_key; // once an object, when a role holds object grants
		for (idx_t r = 0; r < chunks.size(); r++) {
			auto held_grants = grants_of[r].find(vcat);
			if (held_grants == grants_of[r].end()) {
				continue;
			}
			auto &chunk = *chunks[r];
			// the role's object grant rows on the name (exact), else none
			objects.clear();
			if (!chunk.objects_by_name.empty()) {
				if (object_key.empty()) {
					object_key = RoleChunk::ObjectKey(vcat, vname);
				}
				auto range = chunk.objects_by_name.equal_range(object_key);
				for (auto it = range.first; it != range.second; ++it) {
					if (chunk.objects[it->second].vname == vname) {
						objects.push_back(&chunk.objects[it->second]);
					}
				}
			}
			if (objects.empty()) {
				objects.push_back(nullptr);
			}
			// the longest schema grant's caps, read only when an object grant leaves it to them
			bool schema_read = false;
			Value schema_caps;
			for (auto &grant_ref : held_grants->second) {
				auto &grant = grant_ref.get();
				for (auto &oc : objects) {
					bool own = oc && !oc->caps.IsNull();
					if (!own && !schema_read) {
						schema_caps = SchemaCaps(chunk, vcat, vname);
						schema_read = true;
					}
					// RowCaps: the object grant's caps, else the longest schema grant's, else the catalog grant's
					auto &judgment = judge.Of(own ? oc->caps : (schema_caps.IsNull() ? grant.caps : schema_caps));
					if (!judgment.shown) {
						continue; // the explicit nothing '{}': not shown (spec 012)
					}
					any_reads = any_reads || judgment.reads;
					any_inserts = any_inserts || judgment.inserts;
					if (!bare && grant.is_main && unique_main) {
						if (flat < 0) {
							flat = NamePath::KeySize(vname) <= 1 ? 1 : 0;
						}
						bare = flat == 1;
					}
					auto &obj_columns = oc && !oc->ocols.IsNull() && oc->ocols.type().id() == LogicalTypeId::STRUCT
					                        ? StructValue::GetChildren(oc->ocols)[0]
					                        : no_columns;
					rows.push_back(Visible {std::cref(grant.columns), std::cref(obj_columns), judgment.reads});
				}
			}
		}
		return !rows.empty();
	}

	vector<Visible> rows;
	bool any_reads = false;
	bool any_inserts = false;
	bool bare = false;

private:
	const vector<shared_ptr<const RoleChunk>> &chunks;
	vector<std::unordered_map<string, vector<std::reference_wrapper<const RoleChunk::Catalog>>>> grants_of;
	bool unique_main;
	Value no_columns;
	CapsJudge judge;
	vector<optional_ptr<const RoleChunk::Object>> objects; // a role's object grant rows on one name, reused
};

struct BuiltRow {
	int64_t prio;
	idx_t role; // the index in the sorted roles: their byte order
	vector<Value> values;
};

PolicyRows Ordered(vector<BuiltRow> built, idx_t columns) {
	// ORDER BY prio, g."role"
	std::stable_sort(built.begin(), built.end(), [](const BuiltRow &a, const BuiltRow &b) {
		return a.prio != b.prio ? a.prio < b.prio : a.role < b.role;
	});
	PolicyRows out;
	out.columns = columns;
	for (auto &row : built) {
		out.rows.push_back(std::move(row.values));
	}
	return out;
}

} // namespace

bool CatalogBackend::ResolverCompareRequested() {
	auto requested = std::getenv("ACL_RESOLVER_COMPARE");
	return requested && string(requested) == "1";
}

ChunkScope CatalogBackend::AdoptedScope() {
	ChunkScope scope;
	lock_guard<mutex> guard(lock);
	scope.epoch = cache_epoch;
	scope.version = version;
	return scope;
}

void CatalogBackend::Recheck() {
	// a listing's "read the store's version now" - with acl_policy_notices there is no poll: a listing lists at the
	// adopted version (spec 213 B made that safe), and only a notice or this node's own write reads the store
	if (SettingBool("acl_policy_notices", false)) {
		return;
	}
	lock_guard<mutex> guard(lock);
	checked_once = false;
}

void CatalogBackend::StoreMoved() {
	// a read found the store past the adopted version: adopt it soon - under notices as if the platform told of it
	// (applied at the next due check), else at the next check
	lock_guard<mutex> guard(lock);
	Told(-1);
	checked_once = false;
}

bool CatalogBackend::AdoptPast(const ChunkScope &scope) {
	auto key = "adopt\x1e" + std::to_string(scope.epoch) + "\x1f" + std::to_string(scope.version);
	shared_ptr<SingleFlight::Flight> flight;
	if (flights.Claim(key, flight)) {
		SingleFlight::Claims claims {flights, {key}};
		if (AdoptedScope().version == scope.version) {
			// those waiting go on once the version is adopted, not once the sources' reset scripts ran
			Refresh(true, [&]() { flights.Finish(key); });
		}
	} else {
		ReadTimer timer;
		SingleFlight::Wait(*flight);
	}
	return AdoptedScope().version != scope.version;
}

PolicyRows CatalogBackend::ChunkRows(const std::function<PolicyRows(ChunkScope &scope)> &build) {
	static constexpr idx_t ATTEMPTS = 3;
	PolicyRows rows;
	for (idx_t attempt = 0; attempt < ATTEMPTS; attempt++) {
		auto scope = AdoptedScope();
		rows = build(scope);
		if (scope.consistent) {
			return rows;
		}
		// spec 249: what it needs was written past the adopted version - adopt it and try again: what the write did
		// not touch is still kept, what this try reads is kept for the next statement
		if (!AdoptPast(scope)) {
			break;
		}
	}
	// a store that is written faster than it is adopted: answer from one snapshot, nothing kept
	StoreMoved();
	for (idx_t attempt = 0; attempt < ATTEMPTS; attempt++) {
		bool read = false;
		InSnapshot([&](int64_t at) {
			ChunkScope snapshot;
			snapshot.version = at;
			snapshot.cached = false;
			rows = build(snapshot);
			rows.from_snapshot = true;
			read = at >= 0 && snapshot.consistent;
		});
		if (read) {
			return rows;
		}
	}
	// a store whose transaction is no snapshot kept showing writes in between: refused rather than mixed
	NoteDenyReason(Reason::SOURCE_ERROR);
	throw BinderException("acl: the policy changed while it was read - run the statement again");
}

int64_t CatalogBackend::ReadSnapshot(const vector<string> &queries, vector<PolicyRows> &out) {
	// the old resolver read the grants and the object in ONE statement - one snapshot; a chunk's tables are read in one
	// transaction for the same reason (a revoke or a drop deletes rows of several tables in one commit). The version is
	// read before and after: a store whose transaction is no snapshot (READ COMMITTED - SQL Server's default) shows a
	// write committed in between as a moved version (every writer bumps it in its own transaction)
	int64_t read_at = -1;
	InSnapshot([&](int64_t before) {
		out.clear(); // spec 249: a read that found no memory starts over
		for (auto &sql : queries) {
			out.emplace_back(*Query(sql));
		}
		read_at = before == StoredVersion() ? before : -1;
	});
	return read_at;
}

CatalogBackend::MovedSince CatalogBackend::ReadSnapshotFor(const ChunkScope &scope, const vector<string> &queries,
                                                           vector<PolicyRows> &out) {
	// spec 233: under a policy that is written all the time the store is ahead of the adopted version at nearly every
	// read. Refusing such a read made each statement read all its roles again, and keep nothing, until the next check
	MovedSince moved;
	int64_t at = -1;
	bool known = true;
	InSnapshot([&](int64_t before) {
		out.clear(); // spec 249: a read that found no memory starts over
		for (auto &sql : queries) {
			out.emplace_back(*Query(sql));
		}
		if (before > scope.version && scope.version >= 0 && before - scope.version <= TARGETED_MAX) {
			moved.changes.clear();
			known = ReadChanges(scope.version, before, moved.changes);
			for (auto &change : moved.changes) {
				known = known && !WholeSource(change);
			}
		} else {
			known = before == scope.version;
		}
		at = before == StoredVersion() ? before : -1;
	});
	moved.read_at = at;
	moved.known = known && at >= 0;
	return moved;
}

bool CatalogBackend::MovedSince::Role(const string &role) const {
	if (!known) {
		return true;
	}
	for (auto &change : changes) {
		if ((change.kind == "role" || change.kind == "function_grants") && change.vname == role) {
			return true;
		}
	}
	return false;
}

bool CatalogBackend::MovedSince::Object(const string &vcat, const string &vname) const {
	if (!known) {
		return true;
	}
	auto catalog_fold = KeyFold(vcat);
	auto leaf = NameLeaf(vname);
	for (auto &change : changes) {
		if (change.kind == "source" && NameLeaf(change.vname) == leaf) {
			return true; // a physical table's: every catalog over it
		}
		if (change.kind == "catalog" && KeyFold(change.vcat) == catalog_fold) {
			return true;
		}
		if (change.kind == "object" && KeyFold(change.vcat) == catalog_fold && NameLeaf(change.vname) == leaf) {
			return true;
		}
	}
	return false;
}

bool CatalogBackend::MovedSince::Names(const string &catalog_fold, std::unordered_map<string, int64_t> &moved) const {
	if (!known) {
		return false;
	}
	for (auto &change : changes) {
		if (KeyFold(change.vcat) != catalog_fold) {
			continue;
		}
		if (change.kind == "catalog" || change.kind == "function" ||
		    (change.kind == "object" && change.vname.empty())) {
			return false;
		}
		if (change.kind == "object") {
			auto &version = moved.emplace(KeyFold(change.vname), change.version).first->second;
			version = MaxValue(version, change.version);
		}
	}
	return true;
}

bool CatalogBackend::MovedSince::Functions() const {
	if (!known) {
		return true;
	}
	for (auto &change : changes) {
		if (change.kind == "function" || (change.kind == "function_grants" && change.vname.empty())) {
			return true;
		}
	}
	return false;
}

vector<shared_ptr<const RoleChunk>> CatalogBackend::RoleChunks(const vector<string> &roles, ChunkScope &scope) {
	vector<shared_ptr<const RoleChunk>> out(roles.size());
	if (scope.driver) {
		auto &reads = *scope.driver;
		for (idx_t i = 0; i < roles.size(); i++) {
			auto at = std::find(reads.roles.begin(), reads.roles.end(), roles[i]);
			out[i] = at == reads.roles.end() ? make_shared_ptr<RoleChunk>()
			                                 : reads.chunks[NumericCast<idx_t>(at - reads.roles.begin())];
		}
		return out;
	}
	// spec 220: a role's chunk carries the role's generation - a version that changed its grants drops it. Each key is
	// taken once, before anything is read: a chunk read at the scope's version must never be kept under a generation
	// a change adopted since gave the name (it would answer the old grants as the new ones)
	std::unordered_map<string, string> keys;
	auto key_of = [&](const string &role) -> const string & {
		auto found = keys.find(role);
		if (found == keys.end()) {
			found = keys.emplace(role, std::to_string(scope.epoch) + "\x1f" + "role\x1f" + role + "\x1f" +
			                               std::to_string(RoleGeneration(role)))
			            .first;
		}
		return found->second;
	};
	std::unordered_map<string, shared_ptr<RoleChunk>> missing;
	vector<string> wanted;
	for (idx_t i = 0; i < roles.size(); i++) {
		if (scope.cached) {
			out[i] = Kept<RoleChunk>("acl_role_chunk", key_of(roles[i]));
		}
		if (!out[i] && !missing.count(roles[i])) {
			missing[roles[i]] = make_shared_ptr<RoleChunk>();
			wanted.push_back(roles[i]);
		}
	}
	if (missing.empty()) {
		return out;
	}
	// spec 205 step 4e: a role another statement is loading is waited for and taken from the cache (`landed`)
	std::unordered_map<string, shared_ptr<const RoleChunk>> landed;
	auto load = [&](const vector<string> &names) {
		CountLoad("role", NumericCast<int64_t>(names.size()));
		auto in = " WHERE \"role\" IN (" + LitList(names) + ")";
		vector<PolicyRows> read;
		auto moved = ReadSnapshotFor(
		    scope,
		    {"SELECT \"role\", \"vcat\", \"is_main\", \"caps\", \"rls\", \"columns\", \"rls_checked\", \"versions\" "
		     "FROM " +
		         Tbl("role_catalogs") + in,
		     "SELECT \"role\", \"vcat\", \"schema_path\", length(\"schema_path\"), nullif(trim(\"caps\"), '') FROM " +
		         Tbl("role_schemas") + in,
		     "SELECT \"role\", \"vcat\", \"vname\", nullif(trim(\"caps\"), ''), \"rls\", struct_pack(c := \"columns\", "
		     "m "
		     ":= "
		     "\"masks\"), \"rls_checked\", \"versions\" FROM " +
		         Tbl("role_object_caps") + in},
		    read);
		// a row whose role is not one asked for as written (a store comparing names in another collation) is not this
		// role's: roles compare exactly
		std::unordered_set<string> asked(names.begin(), names.end());
		auto chunk_of = [&](const Value &role) -> RoleChunk * {
			auto entry = asked.count(Text(role)) ? missing.find(Text(role)) : missing.end();
			return entry == missing.end() ? nullptr : entry->second.get();
		};
		for (auto &row : read[0].rows) {
			if (auto chunk = chunk_of(row[0])) {
				RoleChunk::Catalog grant;
				grant.vcat = Text(row[1]);
				grant.is_main = !row[2].IsNull() && row[2].GetValue<bool>();
				grant.caps = row[3];
				grant.rls = row[4];
				grant.columns = row[5];
				grant.rls_checked = row[6];
				grant.versions = row[7];
				chunk->catalogs.push_back(std::move(grant));
			}
		}
		for (auto &row : read[1].rows) {
			if (auto chunk = chunk_of(row[0])) {
				RoleChunk::Schema schema;
				schema.vcat = Text(row[1]);
				schema.path = Text(row[2]);
				schema.length = row[3].IsNull() ? 0 : row[3].GetValue<int64_t>();
				schema.caps = row[4];
				chunk->schemas.push_back(std::move(schema));
			}
		}
		for (auto &row : read[2].rows) {
			if (auto chunk = chunk_of(row[0])) {
				RoleChunk::Object object;
				object.vcat = Text(row[1]);
				object.vname = Text(row[2]);
				object.caps = row[3];
				object.rls = row[4];
				object.ocols = row[5];
				object.rls_checked = row[6];
				object.versions = row[7];
				chunk->objects.push_back(std::move(object));
			}
		}
		for (auto &name : names) {
			auto stands = !moved.Role(name);
			if (!stands) {
				scope.consistent = false; // written since the scope's version: neither kept nor used
			}
			auto entry = missing.find(name);
			auto &chunk = *entry->second;
			idx_t bytes = sizeof(RoleChunk) + entry->first.size();
			for (auto &grant : chunk.catalogs) {
				bytes += sizeof(grant) + grant.vcat.size() + ValueBytes(grant.caps) + ValueBytes(grant.rls) +
				         ValueBytes(grant.columns) + ValueBytes(grant.versions);
			}
			for (auto &schema : chunk.schemas) {
				bytes += sizeof(schema) + schema.vcat.size() + schema.path.size() + ValueBytes(schema.caps);
			}
			for (idx_t i = 0; i < chunk.objects.size(); i++) {
				auto &object = chunk.objects[i];
				chunk.objects_by_name.emplace(RoleChunk::ObjectKey(object.vcat, object.vname), i);
				bytes += sizeof(object) + ENTRY_BYTES + 2 * (object.vcat.size() + object.vname.size()) +
				         ValueBytes(object.caps) + ValueBytes(object.rls) + ValueBytes(object.ocols) +
				         ValueBytes(object.versions);
			}
			chunk.bytes = bytes;
			if (scope.cached && stands) {
				Keep<RoleChunk>("acl_role_chunk", key_of(entry->first), scope.epoch, entry->second, bytes,
				                CacheTags().Role(entry->first));
			}
		}
	};
	if (!scope.cached) {
		load(wanted); // one snapshot's read: nothing kept, nothing to wait for
	} else {
		LoadOnce<string>(
		    wanted, [&](const string &role) { return "acl_role_chunk\x1e" + key_of(role); },
		    [&](const string &role) {
			    auto kept = Kept<RoleChunk>("acl_role_chunk", key_of(role));
			    if (kept) {
				    landed[role] = kept;
			    }
			    return kept != nullptr;
		    },
		    load);
	}
	for (idx_t i = 0; i < roles.size(); i++) {
		if (!out[i]) {
			auto found = landed.find(roles[i]);
			out[i] = found != landed.end() ? found->second : missing[roles[i]];
		}
	}
	return out;
}

shared_ptr<const CatalogNames> CatalogBackend::Names(const std::set<string> &vcats, const AskedNames &asked,
                                                     ChunkScope &scope) {
	auto out = make_shared_ptr<CatalogNames>();
	if (scope.driver) {
		out->parts.push_back({scope.driver->names, {}});
		return out;
	}
	// spec 249: a catalog's names carry a generation of that catalog's own, which a relation's write does not move: the
	// index stays and the name is read by itself (PatchNames). A key is taken once, before the read
	std::unordered_map<string, string> keys;
	std::unordered_map<string, uint64_t> generations; // the ones the keys were made of
	auto key_of = [&](const string &vcat) -> const string & {
		auto found = keys.find(vcat);
		if (found == keys.end()) {
			auto &generation = generations[vcat];
			{
				lock_guard<mutex> guard(lock);
				auto own = names_generations.find(KeyFold(vcat));
				generation = own == names_generations.end() ? 0 : own->second;
			}
			found = keys.emplace(vcat, std::to_string(scope.epoch) + "\x1f" + std::to_string(generation) + "\x1f" +
			                               "names\x1f" + vcat)
			            .first;
		}
		return found->second;
	};
	std::map<string, shared_ptr<const NameIndex>> held;
	auto kept = [&](const string &vcat) {
		auto index = Kept<NameIndex>("acl_name_index", key_of(vcat));
		if (index) {
			held[vcat] = index;
		}
		return index != nullptr;
	};
	vector<string> wanted;
	for (auto &vcat : vcats) {
		if (!scope.cached || !kept(vcat)) {
			wanted.push_back(vcat);
		}
	}
	auto load = [&](const vector<string> &missing) {
		CountLoad("names", NumericCast<int64_t>(missing.size()));
		auto in = " WHERE \"vcat\" IN (" + LitList(missing) + ")";
		vector<PolicyRows> read;
		auto moved = ReadSnapshotFor(scope,
		                             {"SELECT \"vcat\", \"vname\" FROM " + Tbl("relations") + in,
		                              "SELECT \"vcat\", \"vname\", \"kind\" FROM " + Tbl("functions") + in,
		                              "SELECT \"vcat\", \"path\", length(\"path\"), \"phys_path\" FROM " +
		                                  Tbl("schemas") + in + " AND \"phys_path\" IS NOT NULL"},
		                             read);
		std::unordered_map<string, shared_ptr<NameIndex>> loaded;
		for (auto &vcat : missing) {
			loaded[vcat] = make_shared_ptr<NameIndex>();
			loaded[vcat]->read_at = moved.read_at;
			loaded[vcat]->bytes = sizeof(NameIndex) + vcat.size();
		}
		// a row of a catalog not asked for as written (a store comparing names in another collation) is not its
		auto index_of = [&](const string &vcat) -> optional_ptr<NameIndex> {
			auto found = loaded.find(vcat);
			return found == loaded.end() ? nullptr : found->second.get();
		};
		for (auto &row : read[0].rows) {
			auto vcat = Text(row[0]);
			if (auto index = index_of(vcat)) {
				auto vname = Text(row[1]);
				index->bytes += ENTRY_BYTES + vcat.size() + 2 * vname.size();
				index->relations[KeyFold(vname)].emplace_back(std::move(vcat), std::move(vname));
			}
		}
		for (auto &row : read[1].rows) {
			auto vcat = Text(row[0]);
			if (auto index = index_of(vcat)) {
				auto vname = Text(row[1]);
				auto kind = Text(row[2]);
				index->bytes += ENTRY_BYTES + vcat.size() + 2 * vname.size() + kind.size();
				index->functions[KeyFold(vname) + "\x1f" + kind].emplace_back(std::move(vcat), std::move(vname));
			}
		}
		for (auto &row : read[2].rows) {
			NameIndex::Alias alias;
			alias.vcat = Text(row[0]);
			if (auto index = index_of(alias.vcat)) {
				alias.path = Text(row[1]);
				alias.length = row[2].IsNull() ? 0 : row[2].GetValue<int64_t>();
				alias.phys = row[3];
				index->bytes += ENTRY_BYTES + alias.vcat.size() + alias.path.size() + ValueBytes(alias.phys);
				index->aliases.push_back(std::move(alias));
			}
		}
		for (auto &vcat : missing) {
			auto &index = loaded[vcat];
			bool named = moved.Names(KeyFold(vcat), index->moved);
			for (auto &name : index->moved) {
				index->bytes += ENTRY_BYTES + name.first.size();
			}
			if (!named) {
				scope.consistent = false;
			} else if (scope.cached) {
				Keep<NameIndex>("acl_name_index", key_of(vcat), scope.epoch, index, index->bytes,
				                CacheTags().Names(KeyFold(vcat)));
			}
			held[vcat] = index;
		}
	};
	if (!wanted.empty() && !scope.cached) {
		load(wanted);
	} else if (!wanted.empty()) {
		// spec 205 step 4e: a catalog's names another statement is loading are waited for and taken from the cache
		LoadOnce<string>(
		    wanted, [&](const string &vcat) { return "acl_name_index\x1e" + key_of(vcat); }, kept, load);
	}
	for (auto &entry : held) {
		CatalogNames::Part part;
		part.index = entry.second;
		if (scope.cached) {
			PatchNames(entry.first, generations[entry.first], asked, part, scope);
		}
		out->parts.push_back(std::move(part));
	}
	return out;
}

void CatalogBackend::PatchNames(const string &vcat, uint64_t generation, const AskedNames &asked,
                                CatalogNames::Part &part, ChunkScope &scope) {
	auto &index = *part.index;
	// an asked name the index read past this scope's version: another version's answer - the caller adopts it
	auto ahead = [&](const string &fold) {
		auto found = index.moved.find(fold);
		return found != index.moved.end() && found->second > scope.version;
	};
	for (auto &fold : asked.folds) {
		scope.consistent = scope.consistent && !ahead(fold);
	}
	for (auto it = index.moved.begin(); asked.whole && it != index.moved.end(); ++it) {
		scope.consistent = scope.consistent && it->second <= scope.version;
	}
	std::map<string, ChangedName> changed;
	{
		lock_guard<mutex> guard(lock);
		// the marks are of the generation the index was asked by: one adopted since dropped them, and an index without
		// its marks would answer that a name written meanwhile does not exist
		auto own = names_generations.find(KeyFold(vcat));
		if (cache_epoch != scope.epoch || (own == names_generations.end() ? 0 : own->second) != generation) {
			scope.consistent = false;
			return;
		}
		auto written = changed_names.find(KeyFold(vcat));
		if (written == changed_names.end()) {
			return;
		}
		auto take = [&](const string &fold, const ChangedName &name) {
			if (name.version > index.read_at) {
				changed.emplace(fold, name);
			}
		};
		if (asked.whole) {
			for (auto &entry : written->second) {
				take(entry.first, entry.second);
			}
		} else {
			for (auto &fold : asked.folds) {
				auto found = written->second.find(fold);
				if (found != written->second.end()) {
					take(fold, found->second);
				}
			}
		}
	}
	vector<string> wanted;
	auto key_of = [&](const string &fold) {
		return std::to_string(scope.epoch) + "\x1f" + std::to_string(changed[fold].version) + "\x1f" +
		       ChunkKey(vcat, fold);
	};
	// what the name's relations are now, beside the index's of the same folded name that nobody wrote
	auto put = [&](const string &fold, const NameIndex &read) {
		vector<std::pair<string, string>> names;
		auto &written = changed[fold].names;
		auto before = index.relations.find(fold);
		if (before != index.relations.end()) {
			for (auto &named : before->second) {
				if (!written.count(named.second)) {
					names.push_back(named);
				}
			}
		}
		auto now = read.relations.find(fold);
		if (now != read.relations.end()) {
			names.insert(names.end(), now->second.begin(), now->second.end());
		}
		part.patched[fold] = std::move(names);
	};
	auto kept = [&](const string &fold) {
		auto read = Kept<NameIndex>("acl_changed_name", key_of(fold));
		if (read) {
			put(fold, *read);
		}
		return read != nullptr;
	};
	for (auto &entry : changed) {
		if (entry.second.version > scope.version) {
			scope.consistent = false; // adopted since this scope was taken
		} else if (!kept(entry.first)) {
			wanted.push_back(entry.first);
		}
	}
	if (wanted.empty() || !scope.consistent) {
		return;
	}
	auto load = [&](const vector<string> &folds) {
		CountLoad("name", NumericCast<int64_t>(folds.size()));
		std::unordered_map<string, shared_ptr<NameIndex>> loaded;
		vector<string> names;
		for (auto &fold : folds) {
			loaded[fold] = make_shared_ptr<NameIndex>();
			loaded[fold]->bytes = sizeof(NameIndex) + fold.size();
			names.insert(names.end(), changed[fold].names.begin(), changed[fold].names.end());
		}
		vector<PolicyRows> read;
		auto moved = ReadSnapshotFor(scope,
		                             {"SELECT \"vcat\", \"vname\" FROM " + Tbl("relations") +
		                              " WHERE \"vcat\" = " + Lit(vcat) + " AND \"vname\" IN (" + LitList(names) + ")"},
		                             read);
		for (auto &row : read[0].rows) {
			auto row_vcat = Text(row[0]);
			auto vname = Text(row[1]);
			auto fold = KeyFold(vname);
			auto found = loaded.find(fold);
			// a store that compares names in another collation answers others too: only the names written, exactly
			if (row_vcat != vcat || found == loaded.end() || !changed[fold].names.count(vname)) {
				continue;
			}
			found->second->bytes += ENTRY_BYTES + row_vcat.size() + 2 * vname.size();
			found->second->relations[fold].emplace_back(std::move(row_vcat), std::move(vname));
		}
		for (auto &fold : folds) {
			bool stands = true;
			for (auto &name : changed[fold].names) {
				stands = stands && !moved.Object(vcat, name);
			}
			if (!stands) {
				scope.consistent = false;
				continue;
			}
			Keep<NameIndex>("acl_changed_name", key_of(fold), scope.epoch, loaded[fold], loaded[fold]->bytes,
			                CacheTags().Name({KeyFold(vcat)}, *changed[fold].names.begin()));
			put(fold, *loaded[fold]);
		}
	};
	LoadOnce<string>(
	    wanted, [&](const string &fold) { return "acl_changed_name\x1e" + key_of(fold); }, kept, load);
}

std::set<string> CatalogBackend::StoredCatalogs(const std::set<string> &asked, ChunkScope &scope) {
	auto cache_key = std::to_string(scope.epoch) + "\x1f" + std::to_string(CatalogsGeneration()) + "\x1f" + "catalogs";
	auto stored = KeptOnce<vector<string>>("acl_stored_catalogs", cache_key, -1, [&]() {
		vector<PolicyRows> read;
		auto moved = ReadSnapshotFor(scope, {"SELECT \"vcat\" FROM " + Tbl("catalogs")}, read);
		auto names = make_shared_ptr<vector<string>>();
		idx_t bytes = sizeof(*names);
		for (auto &row : read[0].rows) {
			names->push_back(Text(row[0]));
			bytes += sizeof(string) + names->back().size();
		}
		bool stands = moved.known;
		for (auto &change : moved.changes) {
			stands = stands && change.kind != "catalog";
		}
		if (!stands) {
			scope.consistent = false;
		} else {
			Keep<vector<string>>("acl_stored_catalogs", cache_key, scope.epoch, names, bytes, CacheTags().Catalogs());
		}
		return shared_ptr<const vector<string>>(names);
	});
	std::set<string> out;
	for (auto &vcat : *stored) {
		if (asked.empty() || asked.count(KeyFold(vcat))) {
			out.insert(vcat);
		}
	}
	return out;
}

std::unordered_map<string, shared_ptr<const ObjectChunk>>
CatalogBackend::ObjectChunks(const vector<std::pair<string, string>> &keys, ChunkScope &scope) {
	std::unordered_map<string, shared_ptr<const ObjectChunk>> out;
	if (scope.driver) {
		for (auto &key : keys) {
			auto found = scope.driver->objects.find(ChunkKey(key.first, key.second));
			if (found != scope.driver->objects.end()) {
				out[found->first] = found->second;
			}
		}
		return out;
	}
	// spec 213 C: an object's chunk carries its name's generation - a change the log proves is this name's drops it.
	// Spec 220: each key taken once, before anything is read - a chunk read at the scope's version is never kept under
	// a generation a change adopted meanwhile gave the name
	std::unordered_map<string, string> chunk_keys;
	auto key_of = [&](const string &vcat, const string &vname) -> const string & {
		auto object = ChunkKey(vcat, vname);
		auto found = chunk_keys.find(object);
		if (found == chunk_keys.end()) {
			found =
			    chunk_keys
			        .emplace(object, std::to_string(scope.epoch) + "\x1f" +
			                             std::to_string(NameGeneration(vcat, vname)) + "\x1f" + "object\x1f" + object)
			        .first;
		}
		return found->second;
	};
	std::set<string> missing;
	vector<std::pair<string, string>> wanted;
	for (auto &key : keys) {
		auto object = ChunkKey(key.first, key.second);
		auto kept = scope.cached ? Kept<ObjectChunk>("acl_object_chunk", key_of(key.first, key.second)) : nullptr;
		if (kept) {
			out[object] = kept;
		} else if (missing.insert(object).second) {
			wanted.push_back(key);
		}
	}
	if (missing.empty()) {
		return out;
	}
	auto load = [&](const vector<std::pair<string, string>> &asked) {
		static constexpr idx_t NAMED_MAX = 64;
		CountLoad("object", NumericCast<int64_t>(asked.size()));
		string where;
		std::set<string> loading;
		std::set<string> vcats;
		std::set<string> vnames;
		for (auto &key : asked) {
			loading.insert(ChunkKey(key.first, key.second));
			vcats.insert(key.first);
			vnames.insert(key.second);
		}
		if (asked.size() <= NAMED_MAX) {
			for (auto &key : asked) {
				where += (where.empty() ? "" : " OR ") + string("(r.\"vcat\" = ") + Lit(key.first) +
				         " AND r.\"vname\" = " + Lit(key.second) + ")";
			}
		} else {
			// spec 241: a pair each is one OR of thousands - the optimizer walks it by recursion, again and again. The
			// two lists hold more pairs than the asked: the rest is dropped below
			where = "r.\"vcat\" IN (" + LitList(vector<string>(vcats.begin(), vcats.end())) + ") AND r.\"vname\" IN (" +
			        LitList(vector<string>(vnames.begin(), vnames.end())) + ")";
		}
		// spec 233: the asked names said to each table by themselves - a correlation or an OR of pairs is no filter a
		// scanner sends, and the tables were read whole for every object. A listing's thousands are read as before
		auto named = [&](const string &alias) {
			if (asked.size() > NAMED_MAX) {
				return string();
			}
			return " AND " + alias + ".\"vcat\" IN (" + LitList(vector<string>(vcats.begin(), vcats.end())) + ") AND " +
			       alias + ".\"vname\" IN (" + LitList(vector<string>(vnames.begin(), vnames.end())) + ")";
		};
		// LookupRelation's object columns, the same expressions (the type facts ordered here: the SQL's list is not)
		auto sql =
		    "SELECT r.\"form\", r.\"phys\", r.\"view_sql\", r.\"rls\","
		    " (SELECT list(struct_pack(cname := c.\"name\", cexpr := c.\"expr\") ORDER BY c.\"pos\") FROM " +
		    Tbl("relation_columns") + " c WHERE c.\"vcat\" = r.\"vcat\" AND c.\"vname\" = r.\"vname\"" + named("c") +
		    "),"
		    " r.\"rls_checked\", r.\"alias_types\", r.\"enum_types\","
		    " (SELECT list(struct_pack(tcol := t.\"column\", tbase := t.\"as_base\", tvarchar := t.\"as_varchar\","
		    " tboth := t.\"as_both\") ORDER BY t.\"column\") FROM " +
		    Tbl("relation_types") + " t WHERE t.\"vcat\" = r.\"vcat\" AND t.\"vname\" = r.\"vname\"" + named("t") +
		    "),"
		    " r.\"query\", r.\"vcat\", r.\"vname\","
		    // ReadWriteValueRows' rows: the object's computed values, matched as names compare - among those written
		    // under the object's own spelling, as every writer of acl's does (else the scanner reads the table whole)
		    " (SELECT list(struct_pack(verb := w.\"verb\", wcol := w.\"column\", wexpr := w.\"expr\") ORDER BY "
		    "w.\"verb\","
		    " w.\"pos\") FROM " +
		    Tbl("relation_write_values") + " w WHERE " + KeyEqSql("w.\"vcat\"", "r.\"vcat\"") + " AND " +
		    KeyEqSql("w.\"vname\"", "r.\"vname\"") + named("w") + ") FROM " + Tbl("relations") + " r WHERE (" + where +
		    ")" + named("r");
		vector<PolicyRows> read;
		auto moved = ReadSnapshotFor(scope, {sql}, read);
		for (auto &key : asked) {
			if (moved.Object(key.first, key.second)) {
				scope.consistent = false; // one of them gone or written since: read again
			}
		}
		for (auto &row : read[0].rows) {
			auto row_vcat = Text(row[ObjectChunk::VCAT]);
			auto row_vname = Text(row[ObjectChunk::VNAME]);
			auto object = ChunkKey(row_vcat, row_vname);
			if (!loading.count(object)) {
				continue;
			}
			auto chunk = make_shared_ptr<ObjectChunk>();
			chunk->bytes = sizeof(ObjectChunk) + object.size();
			for (auto &value : row) {
				chunk->bytes += ValueBytes(value);
			}
			chunk->row = std::move(row);
			if (scope.cached && !moved.Object(row_vcat, row_vname)) {
				Keep<ObjectChunk>("acl_object_chunk", key_of(row_vcat, row_vname), scope.epoch, chunk, chunk->bytes,
				                  CacheTags().Name({KeyFold(row_vcat)}, row_vname));
			}
			out[object] = chunk;
		}
	};
	// spec 205 step 4e: an object another statement is loading is waited for and taken from the cache
	if (!scope.cached) {
		load(wanted);
	} else {
		LoadOnce<std::pair<string, string>>(
		    wanted,
		    [&](const std::pair<string, string> &key) {
			    return "acl_object_chunk\x1e" + key_of(key.first, key.second);
		    },
		    [&](const std::pair<string, string> &key) {
			    auto object = ChunkKey(key.first, key.second);
			    auto kept = Kept<ObjectChunk>("acl_object_chunk", key_of(key.first, key.second));
			    if (kept) {
				    out[object] = kept;
			    }
			    return kept != nullptr;
		    },
		    load);
	}
	return out;
}

std::unordered_map<string, shared_ptr<const FunctionChunk>>
CatalogBackend::FunctionChunks(const vector<std::pair<string, string>> &keys, const string &kind, ChunkScope &scope) {
	std::unordered_map<string, shared_ptr<const FunctionChunk>> out;
	if (scope.driver) {
		for (auto &key : keys) {
			auto found = scope.driver->functions.find(ChunkKey(key.first, key.second));
			if (found != scope.driver->functions.end()) {
				out[found->first] = found->second;
			}
		}
		return out;
	}
	// spec 220: the functions' generation, taken once before anything is read - a chunk read before a function's
	// change is never kept under the generation that followed
	auto generation = std::to_string(FunctionsGeneration());
	auto key_of = [&](const string &function) {
		return std::to_string(scope.epoch) + "\x1f" + generation + "\x1f" + "function\x1f" + kind + "\x1f" + function;
	};
	std::set<string> missing;
	vector<std::pair<string, string>> wanted;
	for (auto &key : keys) {
		auto function = ChunkKey(key.first, key.second);
		auto kept = scope.cached ? Kept<FunctionChunk>("acl_function_chunk", key_of(function)) : nullptr;
		if (kept) {
			out[function] = kept;
		} else if (missing.insert(function).second) {
			wanted.push_back(key);
		}
	}
	if (missing.empty()) {
		return out;
	}
	auto load = [&](const vector<std::pair<string, string>> &asked) {
		CountLoad("function", NumericCast<int64_t>(asked.size()));
		std::set<string> loading;
		vector<string> wheres; // the asked ones, a batch a query (a listing asks for thousands)
		static constexpr idx_t BATCH = 256;
		idx_t in_batch = 0;
		for (auto &key : asked) {
			loading.insert(ChunkKey(key.first, key.second));
			if (wheres.empty() || in_batch == BATCH) {
				wheres.emplace_back();
				in_batch = 0;
			}
			auto &where = wheres.back();
			where += (where.empty() ? "" : " OR ") + string("(f.\"vcat\" = ") + Lit(key.first) +
			         " AND f.\"vname\" = " + Lit(key.second) + ")";
			in_batch++;
		}
		vector<string> queries;
		auto select = "SELECT f.\"vcat\", f.\"form\", f.\"target\", f.\"template\", f.\"vname\" FROM " +
		              Tbl("functions") + " f WHERE f.\"kind\" = " + Lit(kind);
		if (wheres.size() > 1) {
			queries.push_back(
			    select); // many (a listing's): every function of the kind in one read, the asked ones kept
		} else {
			queries.push_back(select + " AND (" + wheres[0] + ")");
		}
		vector<PolicyRows> read;
		auto moved = ReadSnapshotFor(scope, queries, read);
		auto stands = !moved.Functions();
		if (!stands) {
			scope.consistent = false;
		}
		vector<vector<Value>> rows;
		for (auto &batch : read) {
			for (auto &row : batch.rows) {
				rows.push_back(std::move(row));
			}
		}
		for (auto &row : rows) {
			auto function = ChunkKey(Text(row[FunctionChunk::VCAT]), Text(row[FunctionChunk::VNAME]));
			if (!loading.count(function)) {
				continue;
			}
			auto chunk = make_shared_ptr<FunctionChunk>();
			chunk->bytes = sizeof(FunctionChunk) + function.size();
			for (auto &value : row) {
				chunk->bytes += ValueBytes(value);
			}
			chunk->row = std::move(row);
			if (scope.cached && stands) {
				Keep<FunctionChunk>("acl_function_chunk", key_of(function), scope.epoch, chunk, chunk->bytes,
				                    CacheTags().Functions());
			}
			out[function] = chunk;
		}
	};
	// spec 205 step 4e: a function another statement is loading is waited for and taken from the cache
	if (!scope.cached) {
		load(wanted);
	} else {
		LoadOnce<std::pair<string, string>>(
		    wanted,
		    [&](const std::pair<string, string> &key) {
			    return "acl_function_chunk\x1e" + key_of(ChunkKey(key.first, key.second));
		    },
		    [&](const std::pair<string, string> &key) {
			    auto function = ChunkKey(key.first, key.second);
			    auto kept = Kept<FunctionChunk>("acl_function_chunk", key_of(function));
			    if (kept) {
				    out[function] = kept;
			    }
			    return kept != nullptr;
		    },
		    load);
	}
	return out;
}

shared_ptr<const DriverReads> CatalogBackend::DriverReadsFor(const Principal &principal, const string &vname,
                                                             const char *function_kind) {
	auto reads = make_shared_ptr<DriverReads>();
	auto names = make_shared_ptr<NameIndex>();
	reads->names = names;
	// its grants: GrantsCte's VALUES - the rows Grants answers, a role as the driver spelled it
	std::map<string, shared_ptr<RoleChunk>> by_role; // by bytes: the order its rows take
	for (auto &grant : Grants(principal.roles)) {
		auto &chunk = by_role[grant.role];
		if (!chunk) {
			chunk = make_shared_ptr<RoleChunk>();
			chunk->driver = true;
		}
		RoleChunk::Catalog row;
		row.vcat = grant.vcat;
		row.is_main = grant.is_main;
		row.caps = Value(grant.caps); // a NULL caps is '' there
		row.rls_checked = Value::BOOLEAN(false);
		chunk->catalogs.push_back(std::move(row));
	}
	auto finish = [&]() {
		for (auto &entry : by_role) {
			auto &chunk = *entry.second;
			for (idx_t i = 0; i < chunk.objects.size(); i++) {
				chunk.objects_by_name.emplace(RoleChunk::ObjectKey(chunk.objects[i].vcat, chunk.objects[i].vname), i);
			}
			reads->roles.push_back(entry.first);
			reads->chunks.push_back(entry.second);
		}
		return reads;
	};
	if (by_role.empty() || vname.empty()) {
		return finish(); // no grant, or the grants alone were asked for
	}
	// the written names its callbacks take: RelationRowsFromSql's (`main.x` read as `x` too) or FunctionRowsFromSql's
	string head, rest;
	SplitName(vname, head, rest);
	vector<string> written = head.empty() ? vector<string> {vname} : vector<string> {vname, rest};
	// (RelationRowsFromSql adds `rest` again for `main.x`; asked once here - a driver answers a name, not a list)
	if (HasObjectCaps()) {
		PolicyRows rows(*Query("SELECT oc.\"role\", oc.\"vcat\", oc.\"vname\", nullif(trim(oc.\"caps\"), '') FROM " +
		                       ObjectCapsSource(principal, written) + " oc"));
		for (auto &row : rows.rows) {
			auto owner = by_role.find(Text(row[0])); // its SQL joined oc.role = g.role: exactly
			if (owner == by_role.end()) {
				continue;
			}
			RoleChunk::Object object;
			object.vcat = Text(row[1]);
			object.vname = Text(row[2]);
			object.caps = row[3];
			object.rls_checked = Value::BOOLEAN(false);
			owner->second->objects.push_back(std::move(object));
		}
	}
	if (function_kind) {
		PolicyRows rows(*Query("SELECT f.\"vcat\", f.\"form\", f.\"target\", f.\"template\", f.\"vname\" FROM " +
		                       FunctionsSource(principal, written) + " f WHERE f.\"kind\" = " + Lit(function_kind)));
		for (auto &row : rows.rows) {
			auto vcat = Text(row[FunctionChunk::VCAT]);
			auto fname = Text(row[FunctionChunk::VNAME]);
			auto key = ChunkKey(vcat, fname);
			if (reads->functions.count(key)) {
				continue;
			}
			auto chunk = make_shared_ptr<FunctionChunk>();
			chunk->row = std::move(row);
			reads->functions[key] = chunk;
			names->functions[KeyFold(fname) + "\x1f" + function_kind].emplace_back(vcat, fname);
		}
		return finish();
	}
	// relations with their columns - RelationRowsFromSql's object columns (a driver states no type facts, no view
	// query, no write values)
	PolicyRows relations(*Query(
	    "SELECT r.\"form\", r.\"phys\", r.\"view_sql\", r.\"rls\", (SELECT list(struct_pack(cname := c.\"name\", "
	    "cexpr := c.\"expr\") ORDER BY c.\"pos\") FROM " +
	    ColumnsSource(principal, written) +
	    " c WHERE c.\"vcat\" = r.\"vcat\" AND c.\"vname\" = r.\"vname\"), NULL, NULL, NULL, NULL, NULL, r.\"vcat\", "
	    "r.\"vname\", NULL FROM " +
	    RelationsSource(principal, written) + " r"));
	for (auto &row : relations.rows) {
		auto vcat = Text(row[ObjectChunk::VCAT]);
		auto rname = Text(row[ObjectChunk::VNAME]);
		auto key = ChunkKey(vcat, rname);
		if (reads->objects.count(key)) {
			continue;
		}
		auto chunk = make_shared_ptr<ObjectChunk>();
		chunk->row = std::move(row);
		reads->objects[key] = chunk;
		names->relations[KeyFold(rname)].emplace_back(vcat, rname);
	}
	names->aliases_read = false; // its schema_aliases callback is called when no relation answers (AliasRowsFromChunks)
	return finish();
}

vector<NameIndex::Alias> CatalogBackend::DriverAliases(const Principal &principal) {
	vector<NameIndex::Alias> out;
	PolicyRows rows(*Query("SELECT sa.\"vcat\", sa.\"alias_path\", length(sa.\"alias_path\"), sa.\"phys_path\" FROM " +
	                       AliasesSource(principal) + " sa"));
	for (auto &row : rows.rows) {
		NameIndex::Alias alias;
		alias.vcat = Text(row[0]);
		alias.path = Text(row[1]);
		alias.length = row[2].IsNull() ? 0 : row[2].GetValue<int64_t>();
		alias.phys = row[3]; // as answered: a NULL is refused where the alias is read, never an empty prefix
		out.push_back(std::move(alias));
	}
	return out;
}

PolicyRows CatalogBackend::RelationRowsFromChunks(const Principal &principal, const string &vname, ChunkScope &scope) {
	static constexpr idx_t COLUMNS = 21; // RelationRowsFromSql's select list
	// one scope for the whole resolution: every chunk it reads is the scope's version
	string head, rest;
	SplitName(vname, head, rest);
	// `main.orders` names what `orders` does (RelationRowsFromSql)
	auto unqualified = StringUtil::CIEquals(head, "main") && !rest.empty() ? rest : vname;
	// a chunk read past the scope's version: no rows - ChunkRows makes them again from one snapshot
	PolicyRows stale;
	stale.columns = COLUMNS;
	// a driver's rows name the roles its grants answered with (its GrantsCte's VALUES)
	auto roles = scope.driver ? scope.driver->roles : SortedRoles(principal.roles);
	auto chunks = RoleChunks(roles, scope);
	if (!scope.consistent) {
		return stale;
	}
	PolicyRows out;
	out.columns = COLUMNS;
	out.from_chunks = true;
	out.version = scope.version;
	for (idx_t r = 0; r < roles.size(); r++) {
		out.roles[roles[r]] = chunks[r];
	}
	std::set<string> held; // a relation answers only in a catalog one of the roles holds (JOIN grants)
	bool unique_main = UniqueMain(chunks);
	auto folded_head = KeyFold(head);
	for (auto &chunk : chunks) {
		for (auto &grant : chunk->catalogs) {
			// spec 249: only where a reading can answer - the catalog the name's first part names, the MAIN one: no
			// other catalog's names are read
			if (scope.driver || (grant.is_main && unique_main) ||
			    (!head.empty() && KeyFold(grant.vcat) == folded_head)) {
				held.insert(grant.vcat);
			}
		}
	}
	if (held.empty()) {
		return out;
	}
	AskedNames asked;
	asked.folds.insert(KeyFold(unqualified));
	asked.folds.insert(KeyFold(vname));
	if (!head.empty()) {
		asked.folds.insert(KeyFold(rest));
	}
	auto names = Names(held, asked, scope);
	if (!scope.consistent) {
		return stale;
	}
	out.names = names;
	vector<std::pair<string, string>> candidates;
	auto add = [&](const string &name) {
		names->Relations(KeyFold(name), [&](const std::pair<string, string> &candidate) {
			if (held.count(candidate.first) &&
			    std::find(candidates.begin(), candidates.end(), candidate) == candidates.end()) {
				candidates.push_back(candidate);
			}
		});
	};
	if (!head.empty()) {
		add(rest);
	}
	add(vname);
	add(unqualified);
	if (candidates.empty()) {
		return out;
	}
	auto objects = ObjectChunks(candidates, scope);
	if (!scope.consistent) {
		return stale;
	}
	auto folded_rest = KeyFold(rest);
	auto folded_unqualified = KeyFold(unqualified);
	auto folded_whole = KeyFold(vname);
	vector<BuiltRow> built;
	for (auto &candidate : candidates) {
		auto found = objects.find(ChunkKey(candidate.first, candidate.second));
		if (found == objects.end()) {
			continue; // not in the policy (the names are this version's: a row gone mid-read is not)
		}
		auto &object = found->second->row;
		auto folded_name = KeyFold(candidate.second);
		bool qualified = !head.empty() && KeyFold(candidate.first) == folded_head && folded_name == folded_rest;
		bool whole_name = folded_name == folded_whole; // spec 268: before the bare name `main.` may stand for
		bool main_name = whole_name || folded_name == folded_unqualified;
		int32_t reading = qualified ? 1 : (whole_name ? 2 : 3);
		for (idx_t r = 0; r < roles.size(); r++) {
			auto &chunk = *chunks[r];
			for (auto &grant : chunk.catalogs) {
				if (grant.vcat != candidate.first || !(qualified || (grant.is_main && unique_main && main_name))) {
					continue;
				}
				for (auto oc : ObjectGrants(chunk, candidate.first, candidate.second)) {
					BuiltRow row {reading, r, {}};
					auto &values = row.values;
					values.reserve(COLUMNS);
					values.push_back(object[ObjectChunk::FORM]);
					values.push_back(object[ObjectChunk::PHYS]);
					values.push_back(object[ObjectChunk::VIEW_SQL]);
					values.push_back(object[ObjectChunk::RLS]);
					values.push_back(RowCaps(chunk, grant, oc, candidate.first, candidate.second));
					AppendGrantPolicy(values, chunk, grant, oc);
					values.push_back(Value::INTEGER(reading));
					values.push_back(object[ObjectChunk::COLS]);
					values.push_back(object[ObjectChunk::RLS_CHECKED]);
					values.push_back(object[ObjectChunk::ALIAS_TYPES]);
					values.push_back(object[ObjectChunk::ENUM_TYPES]);
					values.push_back(object[ObjectChunk::FACTS]);
					values.push_back(object[ObjectChunk::QUERY]);
					values.push_back(object[ObjectChunk::VCAT]);
					values.push_back(object[ObjectChunk::VNAME]);
					values.push_back(Value(roles[r]));
					built.push_back(std::move(row));
				}
			}
		}
	}
	auto ordered = Ordered(std::move(built), COLUMNS);
	out.rows = std::move(ordered.rows);
	out.objects = std::move(objects);
	return out;
}

PolicyRows CatalogBackend::FunctionRowsFromChunks(const Principal &principal, const string &vname, const char *kind,
                                                  ChunkScope &scope) {
	static constexpr idx_t COLUMNS = 14; // FunctionRowColumns
	string head, rest;
	SplitName(vname, head, rest);
	PolicyRows stale; // a chunk read past the scope's version: ChunkRows makes the rows again from one snapshot
	stale.columns = COLUMNS;
	// a driver's rows name the roles its grants answered with (its GrantsCte's VALUES)
	auto roles = scope.driver ? scope.driver->roles : SortedRoles(principal.roles);
	auto chunks = RoleChunks(roles, scope);
	if (!scope.consistent) {
		return stale;
	}
	PolicyRows out;
	out.columns = COLUMNS;
	out.from_chunks = true;
	out.version = scope.version;
	std::set<string> held;
	bool unique_main = UniqueMain(chunks);
	auto folded_head = KeyFold(head);
	for (auto &chunk : chunks) {
		for (auto &grant : chunk->catalogs) {
			// spec 249: only where a reading can answer - the catalog the name's first part names, the MAIN one: no
			// other catalog's names are read
			if (scope.driver || (grant.is_main && unique_main) ||
			    (!head.empty() && KeyFold(grant.vcat) == folded_head)) {
				held.insert(grant.vcat);
			}
		}
	}
	if (held.empty()) {
		return out;
	}
	auto names = Names(held, AskedNames(), scope);
	if (!scope.consistent) {
		return stale;
	}
	vector<std::pair<string, string>> candidates;
	auto add = [&](const string &name) {
		names->Functions(KeyFold(name) + "\x1f" + kind, [&](const std::pair<string, string> &candidate) {
			if (held.count(candidate.first) &&
			    std::find(candidates.begin(), candidates.end(), candidate) == candidates.end()) {
				candidates.push_back(candidate);
			}
		});
	};
	if (!head.empty()) {
		add(rest);
	}
	add(vname); // the MAIN reading of a function is the whole written name
	if (candidates.empty()) {
		return out;
	}
	auto functions = FunctionChunks(candidates, kind, scope);
	if (!scope.consistent) {
		return stale;
	}
	auto folded_rest = KeyFold(rest);
	auto folded_vname = KeyFold(vname);
	vector<BuiltRow> built;
	for (auto &candidate : candidates) {
		auto found = functions.find(ChunkKey(candidate.first, candidate.second));
		if (found == functions.end()) {
			continue;
		}
		auto &function = found->second->row;
		auto folded_name = KeyFold(candidate.second);
		bool qualified = !head.empty() && KeyFold(candidate.first) == folded_head && folded_name == folded_rest;
		bool main_name = folded_name == folded_vname;
		for (idx_t r = 0; r < roles.size(); r++) {
			auto &chunk = *chunks[r];
			for (auto &grant : chunk.catalogs) {
				if (grant.vcat != candidate.first || !(qualified || (grant.is_main && unique_main && main_name))) {
					continue;
				}
				// a function's object grant is its name's: the join has no kind
				for (auto oc : ObjectGrants(chunk, candidate.first, candidate.second)) {
					BuiltRow row {qualified ? 1 : 2, r, {}};
					auto &values = row.values;
					values.reserve(COLUMNS);
					values.push_back(function[FunctionChunk::VCAT]);
					values.push_back(function[FunctionChunk::FORM]);
					values.push_back(function[FunctionChunk::TARGET]);
					values.push_back(function[FunctionChunk::TEMPLATE]);
					values.push_back(RowCaps(chunk, grant, oc, candidate.first, candidate.second));
					AppendGrantPolicy(values, chunk, grant, oc);
					values.push_back(Value::INTEGER(qualified ? 1 : 2));
					values.push_back(function[FunctionChunk::VNAME]);
					values.push_back(Value(roles[r]));
					built.push_back(std::move(row));
				}
			}
		}
	}
	auto ordered = Ordered(std::move(built), COLUMNS);
	out.rows = std::move(ordered.rows);
	return out;
}

PolicyRows CatalogBackend::AliasRowsFromChunks(const Principal &principal, const string &vname,
                                               const PolicyRows &resolved) {
	static constexpr idx_t COLUMNS = 12; // AliasRowsFromSql's select list
	PolicyRows out;
	out.columns = COLUMNS;
	out.from_chunks = true;
	out.version = resolved.version;
	out.roles = resolved.roles;
	if (!resolved.names) {
		return out; // no role holds a catalog: no alias answers (JOIN grants)
	}
	string head, rest;
	SplitName(vname, head, rest);
	vector<string> roles; // the roles the relation's rows were made with, by bytes
	for (auto &entry : resolved.roles) {
		roles.push_back(entry.first);
	}
	std::sort(roles.begin(), roles.end());
	vector<shared_ptr<const RoleChunk>> chunks;
	for (auto &role : roles) {
		chunks.push_back(resolved.roles.at(role));
	}
	bool unique_main = UniqueMain(chunks);
	auto folded_head = KeyFold(head);
	struct AliasRow {
		BuiltRow row;
		int64_t length;
	};
	vector<AliasRow> built;
	// a driver's aliases are read now: no relation answered the name
	vector<std::reference_wrapper<const NameIndex::Alias>> aliases;
	vector<NameIndex::Alias> driver_aliases;
	if (!resolved.names->AliasesRead()) {
		driver_aliases = DriverAliases(principal);
		aliases.assign(driver_aliases.begin(), driver_aliases.end());
	} else {
		for (auto &part : resolved.names->parts) {
			aliases.insert(aliases.end(), part.index->aliases.begin(), part.index->aliases.end());
		}
	}
	for (auto &alias_ref : aliases) {
		auto &alias = alias_ref.get();
		auto folded_vcat = KeyFold(alias.vcat);
		// AliasRowsFromSql's readings: `rest` under the alias of the catalog `head` names, or the whole name under an
		// alias of the MAIN catalog; the object and schema grants are read on `path_case`
		bool qualified = !head.empty() && folded_vcat == folded_head && KeyUnder(rest, alias.path);
		bool main_under = KeyUnder(vname, alias.path);
		auto &path_case = qualified ? rest : vname; // spec 268: the reading that matched, not the head's look alone
		for (idx_t r = 0; r < roles.size(); r++) {
			auto &chunk = *chunks[r];
			for (auto &grant : chunk.catalogs) {
				if (grant.vcat != alias.vcat || !(qualified || (grant.is_main && unique_main && main_under))) {
					continue;
				}
				auto add = [&](const RoleChunk::Object *oc) {
					AliasRow entry {{qualified ? 1 : 2, r, {}}, alias.length};
					auto &values = entry.row.values;
					values.reserve(COLUMNS);
					values.push_back(Value(alias.vcat));
					values.push_back(Value(alias.path));
					values.push_back(alias.phys);
					values.push_back(RowCaps(chunk, grant, oc, alias.vcat, path_case));
					AppendGrantPolicy(values, chunk, grant, oc);
					values.push_back(Value::INTEGER(qualified ? 1 : 2));
					values.push_back(Value(roles[r]));
					built.push_back(std::move(entry));
				};
				// the object grant on the name under the alias, matched as names compare (the SQL's join folds here)
				bool matched = false;
				auto range = chunk.objects_by_name.equal_range(RoleChunk::ObjectKey(alias.vcat, path_case));
				for (auto it = range.first; it != range.second; ++it) {
					add(&chunk.objects[it->second]);
					matched = true;
				}
				if (!matched) {
					add(nullptr);
				}
			}
		}
	}
	// ORDER BY prio, length(alias_path) DESC, g."role"
	std::stable_sort(built.begin(), built.end(), [](const AliasRow &a, const AliasRow &b) {
		if (a.row.prio != b.row.prio) {
			return a.row.prio < b.row.prio;
		}
		if (a.length != b.length) {
			return a.length > b.length;
		}
		return a.row.role < b.row.role;
	});
	for (auto &entry : built) {
		out.rows.push_back(std::move(entry.row.values));
	}
	return out;
}

void CatalogBackend::RoleSetChunks(const Principal &principal, vector<shared_ptr<const RoleChunk>> &out,
                                   int64_t &version) {
	if (function_mode) {
		out = DriverReadsFor(principal, string(), nullptr)->chunks; // its grants alone (cached per role, as before)
		version = -1;
		return;
	}
	auto roles = SortedRoles(principal.roles);
	// ChunkRows' rule, for the role chunks alone: the adopted version's, else one snapshot's
	ChunkRows([&](ChunkScope &scope) {
		out = RoleChunks(roles, scope);
		version = scope.version;
		PolicyRows read;
		read.from_chunks = scope.consistent;
		return read;
	});
}

void CatalogBackend::CompareText(const char *what, const string &name, const string &sql, const string &chunks,
                                 int64_t version) {
	if (sql == chunks) {
		return;
	}
	int64_t now = -1;
	if (!function_mode) { // a driver has no stored version: its callbacks answer as they are
		try {
			now = std::stoll(MetaValue("policy_version"));
		} catch (...) {
			now = -1;
		}
	}
	if (now >= 0 && now != version) {
		return; // the store moved past the chunks' version since: the SQL read the newer one
	}
	Printer::Print(OutputStream::STREAM_STDERR, "ACL_RESOLVER_COMPARE mismatch: " + string(what) + " \"" + name +
	                                                "\"\n  sql:    " + sql + "\n  chunks: " + chunks + "\n");
	throw BinderException("acl: ACL_RESOLVER_COMPARE - the policy's chunks answer %s for \"%s\" otherwise than the "
	                      "resolver's SQL",
	                      what, name);
}

void CatalogBackend::ResolveFunctionsFromChunks(const Principal &principal, const vector<VirtualFunctionKey> &keys,
                                                const vector<idx_t> &asked, vector<ResolvedVirtualFunction> &out) {
	// spec 205 step 4: ResolveFunction's verdict for each stored key - the qualified reading (prio 1), the rows each
	// role holding the key's catalog makes (an object grant row each, else one) - from one version's chunks
	static constexpr idx_t COLUMNS = 14; // FunctionRowColumns
	ChunkRows([&](ChunkScope &scope) {
		PolicyRows read;
		auto roles = SortedRoles(principal.roles);
		auto chunks = RoleChunks(roles, scope);
		vector<std::pair<string, string>> tables, scalars;
		for (auto i : asked) {
			(keys[i].table_kind ? tables : scalars).emplace_back(keys[i].vcat, keys[i].vname);
		}
		auto table_rows = FunctionChunks(tables, "table", scope);
		auto scalar_rows = FunctionChunks(scalars, "scalar", scope);
		read.from_chunks = scope.consistent;
		if (!scope.consistent) {
			return read; // ChunkRows reads them again from one snapshot
		}
		auto grants_of = GrantsByCatalog(chunks);
		for (auto i : asked) {
			auto &key = keys[i];
			auto &functions = key.table_kind ? table_rows : scalar_rows;
			auto found = functions.find(ChunkKey(key.vcat, key.vname));
			auto &answer = out[i];
			answer = ResolvedVirtualFunction();
			if (found == functions.end()) {
				continue;
			}
			auto &function = found->second->row;
			PolicyRows rows;
			rows.columns = COLUMNS;
			for (idx_t r = 0; r < roles.size(); r++) {
				auto held = grants_of[r].find(key.vcat);
				if (held == grants_of[r].end()) {
					continue;
				}
				auto &chunk = *chunks[r];
				for (auto &grant_ref : held->second) {
					auto &grant = grant_ref.get();
					for (auto oc : ObjectGrants(chunk, key.vcat, key.vname)) {
						vector<Value> values;
						values.reserve(COLUMNS);
						values.push_back(function[FunctionChunk::VCAT]);
						values.push_back(function[FunctionChunk::FORM]);
						values.push_back(function[FunctionChunk::TARGET]);
						values.push_back(function[FunctionChunk::TEMPLATE]);
						values.push_back(RowCaps(chunk, grant, oc, key.vcat, key.vname));
						AppendGrantPolicy(values, chunk, grant, oc);
						values.push_back(Value::INTEGER(1));
						values.push_back(function[FunctionChunk::VNAME]);
						values.push_back(Value(roles[r]));
						rows.rows.push_back(std::move(values));
					}
				}
			}
			if (rows.rows.empty()) {
				continue;
			}
			try {
				// not put in the per-name cache: a listing of more functions than it holds would empty it of the
				// ones calls use (the listing keeps its own, callable_cache)
				FunctionPolicyFrom(rows, 0, rows.Count(), key.vcat + "." + key.vname, key.table_kind, answer.policy);
				answer.found = true;
			} catch (BinderException &) {
				// what refuses the call (a scalar under a grant that carries a policy) - as ResolveFunction throws it
				answer.refused = true;
				answer.policy = TablePolicy();
			}
		}
		return read;
	});
}

PolicyRows CatalogBackend::GrantVersionRowsFromChunks(const PolicyRows &resolved, const vector<string> &roles,
                                                      const string &vcat, const string &vname) {
	// ApplyGrantVersions' rows: each role's catalog grant of the catalog and its object grant on the name, both
	// matched as names compare - from the role chunks the relation's rows were made from
	PolicyRows out;
	out.columns = 3;
	out.from_chunks = true;
	out.version = resolved.version;
	auto folded_vcat = KeyFold(vcat);
	for (auto &role : SortedRoles(roles)) {
		auto found = resolved.roles.find(role);
		if (found == resolved.roles.end()) {
			continue; // not a role of the principal: it has no row in the SQL's either
		}
		auto &chunk = *found->second;
		for (auto &grant : chunk.catalogs) {
			if (KeyFold(grant.vcat) != folded_vcat) {
				continue;
			}
			bool matched = false;
			auto range = chunk.objects_by_name.equal_range(RoleChunk::ObjectKey(grant.vcat, vname));
			for (auto it = range.first; it != range.second; ++it) {
				out.rows.push_back({Value(role), chunk.objects[it->second].versions, grant.versions});
				matched = true;
			}
			if (!matched) {
				out.rows.push_back({Value(role), Value(LogicalType::VARCHAR), grant.versions});
			}
		}
	}
	return out;
}

template <class T>
T CatalogBackend::ListingInSnapshot(const std::function<T(ChunkScope &)> &build) {
	StoreMoved(); // the store moved past the adopted version: adopt it soon
	static constexpr idx_t ATTEMPTS = 3;
	for (idx_t attempt = 0; attempt < ATTEMPTS; attempt++) {
		T rows;
		bool read = false;
		InSnapshot([&](int64_t at) {
			ChunkScope snapshot;
			snapshot.version = at;
			snapshot.cached = false;
			rows = build(snapshot);
			read = at >= 0 && snapshot.consistent;
		});
		if (read) {
			return rows;
		}
	}
	// a store whose transaction is no snapshot kept showing writes in between: refused rather than mixed
	NoteDenyReason(Reason::SOURCE_ERROR);
	throw BinderException("acl: the policy changed while the listing was read - run it again");
}

bool CatalogBackend::ListedNames(const ListingScope &listing, std::set<string> &folds) {
	if (listing.schemas.empty() || listing.tables.empty()) {
		return false;
	}
	// a schema as shown, a table one part; a relation's folded name is its schema's key and its own part - a flat name
	// sits in main
	for (auto &schema : listing.schemas) {
		auto schema_key = KeyFold(NamePath::FromDisplay(schema));
		for (auto &table : listing.tables) {
			auto table_key = KeyFold(NamePath::QuotePart(table));
			folds.insert(schema_key + "." + table_key);
			if (schema_key == "main") {
				folds.insert(table_key);
			}
		}
	}
	return true;
}

bool CatalogBackend::NamedRelations(const ListingScope &listing, const CatalogNames &names,
                                    vector<std::pair<string, string>> &out) {
	std::set<string> keys;
	if (!ListedNames(listing, keys)) {
		return false;
	}
	// the scope as the listing's SQL reads it (ListingSourceKeys' in_list): a catalog one part
	std::set<string> catalogs;
	for (auto &catalog : listing.catalogs) {
		catalogs.insert(KeyFold(NamePath::QuotePart(catalog)));
	}
	for (auto &key : keys) {
		names.Relations(key, [&](const std::pair<string, string> &relation) {
			if (catalogs.empty() || catalogs.count(KeyFold(relation.first))) {
				out.push_back(relation);
			}
		});
	}
	return true;
}

bool CatalogBackend::NamedRelationKeys(const ListingScope &listing, vector<string> &phys, vector<string> &declared) {
	if (listing.schemas.empty() || listing.tables.empty()) {
		return false; // no name to look up: the index is not even read
	}
	auto scope = AdoptedScope();
	std::set<string> asked;
	for (auto &catalog : listing.catalogs) {
		asked.insert(KeyFold(NamePath::QuotePart(catalog)));
	}
	AskedNames asked_names;
	ListedNames(listing, asked_names.folds);
	auto names = Names(StoredCatalogs(asked, scope), asked_names, scope);
	vector<std::pair<string, string>> named;
	if (!scope.consistent || !NamedRelations(listing, *names, named)) {
		return false;
	}
	auto chunks = ObjectChunks(named, scope);
	if (!scope.consistent) {
		return false;
	}
	// the store's query's answers: the distinct physical objects; the declared-list sources - an alias or a subquery
	// over a physical object that declares a column
	std::set<string> phys_seen, declared_seen;
	for (auto &relation : named) {
		auto found = chunks.find(ChunkKey(relation.first, relation.second));
		if (found == chunks.end()) {
			continue; // gone at this version
		}
		auto &row = found->second->row;
		if (row[ObjectChunk::PHYS].IsNull()) {
			continue;
		}
		auto object = Text(row[ObjectChunk::PHYS]);
		if (phys_seen.insert(object).second) {
			phys.push_back(object);
		}
		auto form = Text(row[ObjectChunk::FORM]);
		auto &columns = row[ObjectChunk::COLS];
		if ((form == "alias" || form == "subquery") && !columns.IsNull() && !ListValue::GetChildren(columns).empty() &&
		    declared_seen.insert(object).second) {
			declared.push_back(object);
		}
	}
	return true;
}

shared_ptr<const vector<vector<Value>>> CatalogBackend::ListingObjectRows(const vector<string> &principal_roles,
                                                                          const ListingScope &listing, int64_t,
                                                                          bool functions) {
	// spec 205 step 4: what a listing shows of the relations (or the functions) - which the principal's roles see,
	// whether one reads or writes, a function's bare reading, and the column lists that narrow its columns - by the
	// resolver's rule over the chunks: only the objects in the query's scope, only the principal's roles (never the
	// policy's). Spec 213 B: at the version adopted now, whatever version the listing's SQL names - a version that
	// moved since it was built refuses nothing
	auto roles = SortedRoles(principal_roles);
	string listing_sig;
	for (auto list : {&listing.catalogs, &listing.schemas, &listing.tables}) {
		listing_sig += "\x1f";
		for (auto &item : *list) {
			listing_sig += std::to_string(item.size()) + ":" + item + ";";
		}
	}
	static constexpr idx_t ATTEMPTS = 3;
	for (idx_t attempt = 0; attempt < ATTEMPTS; attempt++) {
		auto scope = AdoptedScope();
		auto held = ListedCatalogs(RoleChunks(roles, scope), listing);
		shared_ptr<const vector<vector<Value>>> rows;
		if (scope.consistent) {
			std::set<string> folds;
			for (auto &vcat : held) {
				folds.insert(KeyFold(vcat));
			}
			// kept per version - the epoch, each role with its generation (spec 220) and (spec 249) the generations of
			// the catalogs it lists, no other's: a write elsewhere leaves it - role set, scope and kind; each part
			// length-prefixed, as RoleSig writes roles
			auto key = std::to_string(scope.epoch) + "\x1f" + CatalogsSig(folds) + "\x1f" +
			           (functions ? "f" + std::to_string(FunctionsGeneration()) : string("r")) + "\x1f" +
			           RoleSetSig(roles) + listing_sig;
			// spec 205 step 4e: one build of a key at a time; a listing asked meanwhile takes what it kept
			rows = KeptOnce<vector<vector<Value>>>("acl_listing_objects", key, -1, [&]() {
				return BuildListingObjectRows(roles, listing, scope, key, functions);
			});
		}
		if (rows) {
			return rows;
		}
		// spec 249: what it lists was written past the adopted version - adopt it and build again
		if (!AdoptPast(scope)) {
			break;
		}
	}
	// spec 213 B: a store written faster than it is adopted - one snapshot, never kept
	return ListingInSnapshot<shared_ptr<const vector<vector<Value>>>>(
	    [&](ChunkScope &snapshot) { return BuildListingObjectRows(roles, listing, snapshot, string(), functions); });
}

std::set<string> CatalogBackend::ListedCatalogs(const vector<shared_ptr<const RoleChunk>> &chunks,
                                                const ListingScope &listing) {
	std::set<string> asked, out;
	for (auto &catalog : listing.catalogs) {
		asked.insert(KeyFold(NamePath::QuotePart(catalog)));
	}
	for (auto &chunk : chunks) {
		for (auto &grant : chunk->catalogs) {
			if (asked.empty() || asked.count(KeyFold(grant.vcat))) {
				out.insert(grant.vcat);
			}
		}
	}
	return out;
}

shared_ptr<const vector<vector<Value>>> CatalogBackend::BuildListingObjectRows(const vector<string> &roles,
                                                                               const ListingScope &listing,
                                                                               ChunkScope &scope, const string &key,
                                                                               bool functions) {
	CountLoad("listing");
	auto chunks = RoleChunks(roles, scope);
	auto held = ListedCatalogs(chunks, listing);
	auto built = make_shared_ptr<vector<vector<Value>>>();
	auto &out = *built;
	if (!scope.consistent) {
		return nullptr; // a role read past the scope's version: the caller builds again
	}
	if (held.empty()) {
		return built;
	}
	AskedNames asked; // a function's listing: no relation's name
	asked.whole = !functions && !ListedNames(listing, asked.folds);
	auto names = Names(held, asked, scope);
	vector<std::pair<string, string>> named;
	bool by_name = !functions && NamedRelations(listing, *names, named);
	if (!scope.consistent) {
		return nullptr;
	}
	// the scope as the listing's SQL reads it: a catalog and a table as one part (quoted when it must be), a schema as
	// shown - here with its descendants too, so a schema that exists only above a nested one stays listed
	auto folded = [](const vector<string> &values, bool schema) {
		std::set<string> out;
		for (auto &value : values) {
			out.insert(KeyFold(schema ? NamePath::FromDisplay(value) : NamePath::QuotePart(value)));
		}
		return out;
	};
	auto catalogs = folded(listing.catalogs, false);
	auto schemas = folded(listing.schemas, true);
	auto tables = folded(listing.tables, false);
	auto in_scope = [&](const string &vcat, const string &vname) {
		if (!catalogs.empty() && !catalogs.count(KeyFold(vcat))) {
			return false;
		}
		if (schemas.empty() && tables.empty()) {
			return true;
		}
		string parent, leaf;
		if (!NamePath::SplitLeaf(vname, parent, leaf)) {
			return true; // a name that is no key narrows nothing (the listing's own filter decides)
		}
		if (!tables.empty() && !tables.count(KeyFold(NamePath::QuotePart(leaf)))) { // the leaf as a key part
			return false;
		}
		if (!schemas.empty()) {
			auto schema = KeyFold(parent.empty() ? string("main") : parent);
			bool under = schemas.count(schema) > 0;
			for (auto &asked : schemas) {
				under = under || (schema.size() > asked.size() && schema[asked.size()] == '.' &&
				                  schema.compare(0, asked.size(), asked) == 0);
			}
			if (!under) {
				return false;
			}
		}
		return true;
	};
	auto text_of = [](const Value &value) {
		return value.IsNull() ? string("\x01") : StringValue::Get(value);
	};
	ListingJudge judge(chunks);                                 // spec 224 B: the page walk judges by the same code
	std::unordered_map<string, Value> vcat_values, kind_values; // one VARCHAR value each, shared by the rows
	auto visit = [&](const string &kind, const string &vcat, const string &vname) {
		if (!held.count(vcat) || !in_scope(vcat, vname)) {
			return;
		}
		if (!judge.Judge(vcat, vname)) {
			return;
		}
		auto &rows = judge.rows;
		auto any_reads = judge.any_reads;
		auto any_inserts = judge.any_inserts;
		auto bare = judge.bare;
		// spec 145: the rows that read narrow the listing; none does (write-only) - every visible row's lists
		std::set<std::pair<string, string>> seen; // the distinct pairs (one row - the common case - is distinct)
		Value vname_value(vname);
		auto &vcat_value = vcat_values.emplace(vcat, Value(vcat)).first->second;
		auto &kind_value = kind_values.emplace(kind, Value(kind)).first->second;
		for (auto &row : rows) {
			if (any_reads && !row.reads) {
				continue;
			}
			auto &cat_columns = row.cat_columns.get();
			auto &obj_columns = row.obj_columns.get();
			if (rows.size() > 1 && !seen.insert({text_of(cat_columns), text_of(obj_columns)}).second) {
				continue;
			}
			out.push_back({vcat_value, vname_value, kind_value, Value::BOOLEAN(bare), Value::BOOLEAN(any_reads),
			               Value::BOOLEAN(any_inserts), AsText(cat_columns), AsText(obj_columns)});
		}
	};
	// spec 224 C: a scope that names its relations' schema and name visits those - a table's columns, a page -
	// never every name of the version
	if (by_name) {
		for (auto &relation : named) {
			visit("relation", relation.first, relation.second);
		}
	} else {
		if (!functions) {
			names->EachRelation(
			    [&](const std::pair<string, string> &relation) { visit("relation", relation.first, relation.second); });
		}
		for (idx_t i = 0; functions && i < names->parts.size(); i++) {
			for (auto &entry : names->parts[i].index->functions) {
				// a function's index key is its folded name and its kind
				auto kind = entry.first.substr(entry.first.rfind('\x1f') + 1);
				for (auto &function : entry.second) {
					visit(kind, function.first, function.second);
				}
			}
		}
	}
	idx_t bytes = key.size();
	for (auto &row : out) {
		bytes += sizeof(row);
		for (auto &value : row) {
			bytes += ValueBytes(value);
		}
	}
	if (scope.cached) {
		CacheTags tags;
		tags.Roles(roles);
		for (auto &vcat : held) {
			tags.Catalog(KeyFold(vcat)).Objects(KeyFold(vcat));
		}
		if (functions) {
			tags.Functions();
		}
		Keep<vector<vector<Value>>>("acl_listing_objects", key, scope.epoch, built, bytes, std::move(tags));
	}
	return built;
}

namespace {

//! spec 224 B: past this many names a page is not walked - its names are literals of the listing's SQL
constexpr idx_t LISTING_PAGE_MAX = 1000;

//! a schema as the objects CTE of the listing takes it from a stored name: its parent key, `main` for a flat name
string ListingSchemaSql(const string &vname) {
	return "CASE WHEN " + KeyNestedSql(vname) + " THEN " + KeyParentSql(vname) + " ELSE 'main' END";
}

} // namespace

shared_ptr<const NameOrder> CatalogBackend::NameOrderOf(const string &catalog_fold, const string &schema_fold,
                                                        ChunkScope &scope) {
	// spec 224 B: kept per epoch and the schema's generation in its catalog (an object change in it, anything in the
	// catalog); the key taken once, before the read (spec 220)
	auto cache_key = std::to_string(scope.epoch) + "\x1f" +
	                 std::to_string(SchemaGeneration(catalog_fold, schema_fold)) + "\x1f" + "order\x1f" +
	                 std::to_string(catalog_fold.size()) + ":" + catalog_fold + schema_fold;
	auto load = [&](ChunkScope &at) -> shared_ptr<const NameOrder> {
		CountLoad("listing_order");
		// the names as the tables listing shows them - its own SQL fragments (the objects CTE and `named`): the catalog
		// and the leaf unquoted, the schema displayed; only the relations that listing can show (a view, or one over a
		// physical object of three parts)
		auto parts = KeyPartsSql("\"phys\"");
		vector<PolicyRows> read;
		auto read_at = ReadSnapshot(
		    {"SELECT \"vcat\", \"vname\", \"form\", \"phys\", " + parts + ", " + KeyUnquoteSql("\"vcat\"") + ", " +
		         KeyDisplaySql("s") + ", " + KeyUnquoteSql(KeyLeafSql("\"vname\"")) +
		         " FROM (SELECT \"vcat\", \"vname\", \"form\", \"phys\", " + ListingSchemaSql("\"vname\"") +
		         " AS s FROM " + Tbl("relations") + " WHERE " + KeyFoldSql("\"vcat\"") + " = " + Lit(catalog_fold) +
		         ") WHERE " + KeyFoldSql("s") + " = " + Lit(schema_fold) + " AND (\"form\" = 'view' OR len(" + parts +
		         ") = 3)",
		     "SELECT count(*) FROM " + Tbl("schemas") + " WHERE \"phys_path\" IS NOT NULL AND " +
		         KeyFoldSql("\"vcat\"") + " = " + Lit(catalog_fold) + " AND " + KeyFoldSql("\"path\"") + " = " +
		         Lit(schema_fold)},
		    read);
		auto order = make_shared_ptr<NameOrder>();
		idx_t bytes = sizeof(NameOrder);
		for (auto &row : read[0].rows) {
			NameOrder::Entry entry;
			entry.vcat = Text(row[0]);
			entry.vname = Text(row[1]);
			entry.catalog = Text(row[5]);
			entry.schema = Text(row[6]);
			entry.name = Text(row[7]);
			if (Text(row[2]) == "view") {
				entry.listed = NameOrder::Entry::Listed::VIEW;
			} else {
				// the parts the listing joins its physical row on; a stored phys that is no key is read by no reader -
				// maybe listed (another key's schema read), never counted
				if (!row[4].IsNull()) {
					for (auto &part : ListValue::GetChildren(row[4])) {
						entry.phys.push_back(Text(part));
					}
				}
				NamePath path;
				string error;
				bool key = NamePath::TryFromKey(Text(row[3]), path, error) && path.Parts() == entry.phys;
				entry.listed = key ? NameOrder::Entry::Listed::PHYSICAL : NameOrder::Entry::Listed::DOUBTFUL;
			}
			bytes += sizeof(entry) + entry.catalog.size() + entry.schema.size() + entry.name.size() +
			         entry.vcat.size() + entry.vname.size();
			for (auto &part : entry.phys) {
				bytes += sizeof(string) + part.size();
			}
			order->entries.push_back(std::move(entry));
		}
		// duckdb's ORDER BY on VARCHAR: bytes (no collation - the walk is taken only without one)
		std::sort(
		    order->entries.begin(), order->entries.end(), [](const NameOrder::Entry &a, const NameOrder::Entry &b) {
			    return std::tie(a.schema, a.name, a.catalog, a.vname) < std::tie(b.schema, b.name, b.catalog, b.vname);
		    });
		order->alias =
		    !read[1].rows.empty() && !read[1].rows[0][0].IsNull() && read[1].rows[0][0].GetValue<int64_t>() > 0;
		order->bytes = bytes;
		if (read_at < 0 || read_at != at.version) {
			at.consistent = false; // a write since the scope's version: neither kept nor used
		} else if (at.cached) {
			Keep<NameOrder>("acl_name_order", cache_key, at.epoch, order, bytes,
			                CacheTags().Catalog(catalog_fold).Schema(catalog_fold, schema_fold));
		}
		return order;
	};
	if (!scope.cached) {
		return load(scope);
	}
	bool consistent = true;
	auto order = KeptOnce<NameOrder>("acl_name_order", cache_key, -1, [&]() {
		ChunkScope own = scope;
		auto loaded = load(own);
		consistent = own.consistent;
		return loaded;
	});
	scope.consistent = scope.consistent && consistent;
	return order;
}

shared_ptr<const SchemaOrder> CatalogBackend::SchemaOrderOf(const string &catalog_fold, ChunkScope &scope) {
	// spec 224 B: kept per epoch and the catalog's objects' generation (any object change in it, anything in it)
	auto cache_key = std::to_string(scope.epoch) + "\x1f" + std::to_string(CatalogObjectsGeneration(catalog_fold)) +
	                 "\x1f" + "schemas\x1f" + catalog_fold;
	auto load = [&](ChunkScope &at) -> shared_ptr<const SchemaOrder> {
		CountLoad("listing_schemas");
		vector<PolicyRows> read;
		auto read_at =
		    ReadSnapshot({"SELECT DISTINCT " + KeyDisplaySql("s") + ", " + KeyFoldSql("s") + " FROM (SELECT " +
		                      ListingSchemaSql("\"vname\"") + " AS s FROM " + Tbl("relations") + " WHERE " +
		                      KeyFoldSql("\"vcat\"") + " = " + Lit(catalog_fold) + ")",
		                  "SELECT count(*) FROM " + Tbl("schemas") + " WHERE \"phys_path\" IS NOT NULL AND " +
		                      KeyFoldSql("\"vcat\"") + " = " + Lit(catalog_fold)},
		                 read);
		auto order = make_shared_ptr<SchemaOrder>();
		idx_t bytes = sizeof(SchemaOrder);
		for (auto &row : read[0].rows) {
			order->schemas.emplace_back(Text(row[0]), Text(row[1]));
			bytes += 2 * sizeof(string) + order->schemas.back().first.size() + order->schemas.back().second.size();
		}
		std::sort(order->schemas.begin(), order->schemas.end());
		order->alias =
		    !read[1].rows.empty() && !read[1].rows[0][0].IsNull() && read[1].rows[0][0].GetValue<int64_t>() > 0;
		order->bytes = bytes;
		if (read_at < 0 || read_at != at.version) {
			at.consistent = false;
		} else if (at.cached) {
			Keep<SchemaOrder>("acl_schema_order", cache_key, at.epoch, order, bytes,
			                  CacheTags().Catalog(catalog_fold).Objects(catalog_fold));
		}
		return order;
	};
	if (!scope.cached) {
		return load(scope);
	}
	bool consistent = true;
	auto order = KeptOnce<SchemaOrder>("acl_schema_order", cache_key, -1, [&]() {
		ChunkScope own = scope;
		auto loaded = load(own);
		consistent = own.consistent;
		return loaded;
	});
	scope.consistent = scope.consistent && consistent;
	return order;
}

bool CatalogBackend::ListingPageNames(const vector<string> &principal_roles, const ListingPage &page,
                                      const PhysicalProbe &probe, vector<string> &names, vector<string> &schemas) {
	// spec 213 B: at the version adopted now; chunks read past it are read again in one snapshot
	auto roles = SortedRoles(principal_roles);
	std::unordered_map<string, bool> probed; // the probe's answers, kept across the attempts
	auto scope = AdoptedScope();
	auto walked = WalkListingPage(roles, page, scope, probe, probed, names, schemas);
	if (scope.consistent) {
		return walked;
	}
	struct Walk {
		bool walked = false;
		vector<string> names, schemas;
	};
	auto again = ListingInSnapshot<Walk>([&](ChunkScope &snapshot) {
		Walk walk;
		walk.walked = WalkListingPage(roles, page, snapshot, probe, probed, walk.names, walk.schemas);
		return walk;
	});
	names = std::move(again.names);
	schemas = std::move(again.schemas);
	return again.walked;
}

bool CatalogBackend::WalkListingPage(const vector<string> &roles, const ListingPage &page, ChunkScope &scope,
                                     const PhysicalProbe &probe, std::unordered_map<string, bool> &probed,
                                     vector<string> &names, vector<string> &page_schemas) {
	using Listed = NameOrder::Entry::Listed;
	names.clear();
	page_schemas.clear();
	auto catalog_fold = KeyFold(NamePath::QuotePart(page.catalog));
	// the schemas in the order shown: the one the WHERE names (its key, as the listing reads a shown schema), else the
	// catalog's - and a live alias among them leaves the page to the whole listing (its tables are a source's)
	vector<std::pair<string, string>> schemas;
	if (page.has_schema) {
		schemas.emplace_back(page.schema, KeyFold(NamePath::FromDisplay(page.schema)));
	} else {
		auto order = SchemaOrderOf(catalog_fold, scope);
		if (!scope.consistent || order->alias) {
			return false;
		}
		schemas = order->schemas;
	}
	if (page.count == 0) {
		return true;
	}
	auto chunks = RoleChunks(roles, scope);
	if (!scope.consistent) {
		return false;
	}
	ListingJudge judge(chunks);
	// visible names wait here until enough of them could make the count; then the physical ones are probed at once. A
	// batch that came back short is followed by bigger ones (twice what is missing, at most PROBE_BATCH_MAX): a schema
	// whose physical tables are mostly gone costs a few probes, not one a name
	static constexpr idx_t PROBE_BATCH_MAX = 256;
	vector<std::reference_wrapper<const NameOrder::Entry>> pending;
	idx_t pending_counts = 0; // the pending ones that may count (a view, a physical one)
	idx_t counted = 0;
	idx_t batch = page.count; // the first batch: what could make the count
	auto listed = [&](const NameOrder::Entry &entry) {
		auto found = probed.find(NamePath(entry.phys).ToKey());
		return found != probed.end() && found->second;
	};
	auto settle = [&]() {
		vector<std::reference_wrapper<const vector<string>>> asked;
		for (auto &entry : pending) {
			auto &phys = entry.get().phys;
			if (entry.get().listed == Listed::PHYSICAL && !probed.count(NamePath(phys).ToKey())) {
				asked.push_back(std::cref(phys));
			}
		}
		if (!asked.empty()) {
			auto answers = probe(asked);
			for (idx_t i = 0; i < asked.size(); i++) {
				probed[NamePath(asked[i].get()).ToKey()] = i < answers.size() && answers[i];
			}
		}
		bool full = false;
		for (auto &pending_entry : pending) {
			auto &entry = pending_entry.get();
			names.push_back(entry.name);
			if (page_schemas.empty() || page_schemas.back() != entry.schema) {
				page_schemas.push_back(entry.schema); // the walk visits a schema's names together
			}
			// a name the listing may drop is taken, never counted: the page holds the true first rows either way
			bool counts = entry.listed == Listed::VIEW || (entry.listed == Listed::PHYSICAL && listed(entry));
			if (counts && ++counted >= page.count) {
				full = true;
				break;
			}
		}
		pending.clear();
		pending_counts = 0;
		if (!full) {
			batch = MinValue<idx_t>(2 * (page.count - counted), PROBE_BATCH_MAX);
		}
		return full;
	};
	vector<shared_ptr<const NameOrder>> orders; // the entries `pending` points into
	auto by_name = [](const NameOrder::Entry &entry, const string &name) {
		return entry.name < name;
	};
	auto name_below = [](const string &name, const NameOrder::Entry &entry) {
		return name < entry.name;
	};
	for (auto &schema : schemas) {
		auto order = NameOrderOf(catalog_fold, schema.second, scope);
		if (!scope.consistent || order->alias) {
			return false;
		}
		orders.push_back(order);
		auto &entries = order->entries;
		// the shown schema's run (a folded key may hold spellings that show apart), from the page's start
		auto first =
		    std::lower_bound(entries.begin(), entries.end(), schema.first,
		                     [](const NameOrder::Entry &entry, const string &shown) { return entry.schema < shown; });
		auto last =
		    std::upper_bound(first, entries.end(), schema.first,
		                     [](const string &shown, const NameOrder::Entry &entry) { return shown < entry.schema; });
		auto start = first;
		if (page.has_bound) {
			start = page.inclusive ? std::lower_bound(first, last, page.bound, by_name)
			                       : std::upper_bound(first, last, page.bound, name_below);
		}
		if (page.has_prefix) {
			auto at = std::lower_bound(first, last, page.prefix, by_name);
			if (at > start) {
				start = at;
			}
		}
		for (auto it = start; it != last; ++it) {
			if (page.has_prefix && !StringUtil::StartsWith(it->name, page.prefix)) {
				break; // past the names the prefix holds
			}
			if (it->catalog != page.catalog || !judge.Judge(it->vcat, it->vname)) {
				continue;
			}
			pending.push_back(std::cref(*it));
			if (it->listed != Listed::DOUBTFUL) {
				pending_counts++;
			}
			if (names.size() + pending.size() > LISTING_PAGE_MAX) {
				return false;
			}
			if (pending_counts >= batch && settle()) {
				return true;
			}
		}
	}
	settle();
	return true;
}

vector<vector<Value>> CatalogBackend::ListingAliasRows(const vector<string> &principal_roles,
                                                       const ListingScope &listing, int64_t) {
	// spec 213 B: at the version adopted now; chunks read past it are read again in one snapshot
	auto roles = SortedRoles(principal_roles);
	static constexpr idx_t ATTEMPTS = 3;
	for (idx_t attempt = 0; attempt < ATTEMPTS; attempt++) {
		auto scope = AdoptedScope();
		auto rows = ListingAliasRowsAt(roles, listing, scope);
		if (scope.consistent) {
			return rows;
		}
		if (!AdoptPast(scope)) { // spec 249: adopt what was written and build again from what is kept
			break;
		}
	}
	return ListingInSnapshot<vector<vector<Value>>>(
	    [&](ChunkScope &snapshot) { return ListingAliasRowsAt(roles, listing, snapshot); });
}

namespace {

//! spec 249: one object's rows of a listing's facts, a list of rows for each part
struct ObjectFacts {
	vector<vector<vector<Value>>> parts;
	idx_t Bytes() const {
		idx_t bytes = sizeof(ObjectFacts);
		for (auto &part : parts) {
			bytes += sizeof(part);
			for (auto &row : part) {
				bytes += sizeof(row);
				for (auto &value : row) {
					bytes += ValueBytes(value);
				}
			}
		}
		return bytes;
	}
};

} // namespace

CatalogBackend::ListedObjects::ListedObjects(const vector<vector<Value>> &listed) {
	bool by_name = listed.size() <= BY_NAME_MAX;
	optional_ptr<const string> last; // the rows come a catalog at a time
	for (auto &row : listed) {
		auto &vcat = StringValue::Get(row[0]);
		if (by_name) {
			objects.emplace(vcat, StringValue::Get(row[1]));
		}
		if (!last || *last != vcat) {
			held.insert(vcat);
			last = vcat;
		}
	}
	if (!by_name) {
		catalogs = held;
	}
}

shared_ptr<const CatalogBackend::ListingFactRows>
CatalogBackend::ListingFacts(const string &kind, const vector<ListingFactRead> &reads,
                             const std::set<std::pair<string, string>> &objects, std::set<string> catalogs) {
	for (auto &object : objects) {
		catalogs.insert(object.first);
	}
	auto read_rows = [&](const ListingFactRead &read, const string &where) {
		return Query("SELECT " + read.columns + " FROM " + Tbl(read.table) + " WHERE " + where + read.beside);
	};
	auto empty = [&]() {
		auto rows = make_shared_ptr<ListingFactRows>();
		for (auto &read : reads) {
			rows->parts.push_back(make_uniq<ColumnDataCollection>(Allocator::DefaultAllocator(), read.types));
		}
		return rows;
	};
	auto in_catalogs = [](const std::set<string> &names) {
		return "\"vcat\" IN (" + LitList(vector<string>(names.begin(), names.end())) + ")";
	};
	// a function's write moves the functions' generation, not its name's
	bool functions = kind == "functions";
	auto of_kind = kind + (functions ? "@" + std::to_string(FunctionsGeneration()) : string()) + "\x1f";
	if (objects.empty() || objects.size() > BY_NAME_MAX) {
		// the catalogs whole, kept under their generations - taken before the read, so rows read across a change are
		// never found after it
		std::set<string> folds;
		for (auto &vcat : catalogs) {
			folds.insert(KeyFold(vcat));
		}
		CacheTags tags;
		for (auto &fold : folds) {
			tags.Catalog(fold).Objects(fold);
		}
		if (functions) {
			tags.Functions();
		}
		uint64_t epoch;
		auto cache_key = CacheKey(of_kind + CatalogsSig(folds), epoch);
		return KeptOnce<ListingFactRows>("acl_listing_facts", cache_key, -1, [&]() {
			CountLoad("listing_facts");
			shared_ptr<ListingFactRows> built;
			InSnapshot([&](int64_t) {
				built = empty(); // a read that starts over
				for (idx_t i = 0; i < reads.size(); i++) {
					// a copy: the result holds its connection, and with it the instance that holds this cache
					auto result = read_rows(reads[i], in_catalogs(catalogs));
					for (auto &chunk : result->Collection().Chunks()) {
						built->parts[i]->Append(chunk);
					}
				}
			});
			idx_t bytes = sizeof(ListingFactRows);
			for (auto &part : built->parts) {
				bytes += part->AllocationSize();
			}
			shared_ptr<const ListingFactRows> answer = built;
			Keep<ListingFactRows>("acl_listing_facts", cache_key, epoch, answer, bytes, std::move(tags));
			return answer;
		});
	}
	// an object at a time under its generation: the store is asked for the names nothing keeps, and a write of one
	// object reads that one again
	using Object = std::pair<string, string>;
	static constexpr const char *TYPE = "acl_object_facts";
	struct ObjectKey {
		string key;
		uint64_t epoch;
	};
	std::map<Object, ObjectKey> keys;
	std::map<Object, shared_ptr<const ObjectFacts>> held;
	auto kept = [&](const Object &object) {
		auto found = Kept<ObjectFacts>(TYPE, keys[object].key);
		if (found) {
			held[object] = std::move(found);
		}
		return held.count(object) > 0;
	};
	vector<Object> missing;
	for (auto &object : objects) {
		auto &key = keys[object];
		key.key = CacheKey(of_kind + std::to_string(object.first.size()) + ":" + object.first + object.second + "@" +
		                       std::to_string(NameGeneration(object.first, object.second)),
		                   key.epoch);
		if (!kept(object)) {
			missing.push_back(object);
		}
	}
	LoadOnce<Object>(
	    missing, [&](const Object &object) { return string(TYPE) + "\x1e" + keys[object].key; }, kept,
	    [&](const vector<Object> &asked) {
		    CountLoad("listing_facts", NumericCast<int64_t>(asked.size()));
		    std::set<string> vcats, names;
		    for (auto &object : asked) {
			    vcats.insert(object.first);
			    names.insert(object.second);
		    }
		    auto where =
		        in_catalogs(vcats) + " AND \"vname\" IN (" + LitList(vector<string>(names.begin(), names.end())) + ")";
		    std::map<Object, shared_ptr<ObjectFacts>> read;
		    InSnapshot([&](int64_t) {
			    read.clear(); // a read that starts over
			    for (auto &object : asked) {
				    read[object] = make_shared_ptr<ObjectFacts>();
				    read[object]->parts.resize(reads.size());
			    }
			    for (idx_t i = 0; i < reads.size(); i++) {
				    auto result = read_rows(reads[i], where);
				    ResultRows rows(*result);
				    for (idx_t row = 0; row < rows.Count(); row++) {
					    auto found = read.find({rows.GetValue(0, row).ToString(), rows.GetValue(1, row).ToString()});
					    if (found == read.end()) {
						    continue; // one catalog's name in another: not asked
					    }
					    vector<Value> values;
					    for (idx_t column = 0; column < reads[i].types.size(); column++) {
						    values.push_back(rows.GetValue(column, row).DefaultCastAs(reads[i].types[column]));
					    }
					    found->second->parts[i].push_back(std::move(values));
				    }
			    }
		    });
		    for (auto &entry : read) {
			    shared_ptr<const ObjectFacts> facts = entry.second;
			    CacheTags tags;
			    tags.Catalog(KeyFold(entry.first.first)).NameIn(KeyFold(entry.first.first), entry.first.second);
			    if (functions) {
				    tags.Functions();
			    }
			    auto &key = keys[entry.first];
			    Keep<ObjectFacts>(TYPE, key.key, key.epoch, facts, facts->Bytes(), std::move(tags));
			    held[entry.first] = std::move(facts);
		    }
	    });
	auto answer = empty();
	for (idx_t i = 0; i < reads.size(); i++) {
		DataChunk chunk;
		chunk.Initialize(Allocator::DefaultAllocator(), reads[i].types);
		idx_t filled = 0;
		auto flush = [&]() {
			chunk.SetChildCardinality(filled);
			answer->parts[i]->Append(chunk);
			chunk.Reset();
			filled = 0;
		};
		for (auto &entry : held) {
			for (auto &row : entry.second->parts[i]) {
				for (idx_t column = 0; column < row.size(); column++) {
					chunk.SetValue(column, filled, row[column]);
				}
				if (++filled == STANDARD_VECTOR_SIZE) {
					flush();
				}
			}
		}
		if (filled) {
			flush();
		}
	}
	return std::move(answer);
}

vector<vector<Value>> CatalogBackend::ListingAliasRowsAt(const vector<string> &roles, const ListingScope &listing,
                                                         ChunkScope &scope) {
	// spec 205 step 4: what a listing shows of the live schema aliases and the tables under them - per (alias, role
	// row) the chain a name directly under the alias reads (the longest schema grant, else the catalog's), and per
	// object grant on a name directly under an alias that no relation names its own chain - by the resolver's rule over
	// the chunks of `scope`; only the principal's roles
	auto chunks = RoleChunks(roles, scope);
	vector<vector<Value>> out;
	AskedNames asked; // the names object grants are on: whether a relation has one now
	for (auto &chunk : chunks) {
		for (auto &object : chunk->objects) {
			asked.folds.insert(KeyFold(object.vname));
		}
	}
	auto names = Names(ListedCatalogs(chunks, listing), asked, scope);
	if (!scope.consistent) {
		return out; // the caller reads again in one snapshot
	}
	std::set<string> catalogs, schemas;
	for (auto &value : listing.catalogs) {
		catalogs.insert(KeyFold(NamePath::QuotePart(value)));
	}
	for (auto &value : listing.schemas) {
		schemas.insert(KeyFold(NamePath::FromDisplay(value)));
	}
	auto in_scope = [&](const string &vcat, const string &path) {
		if (!catalogs.empty() && !catalogs.count(KeyFold(vcat))) {
			return false;
		}
		if (schemas.empty()) {
			return true;
		}
		auto folded = KeyFold(path);
		for (auto &asked : schemas) {
			if (folded == asked || (folded.size() > asked.size() && folded[asked.size()] == '.' &&
			                        folded.compare(0, asked.size(), asked) == 0)) {
				return true;
			}
		}
		return false;
	};
	CapsJudge judge;
	auto grants_of = GrantsByCatalog(chunks);
	Value none(LogicalType::VARCHAR);
	// the aliases by catalog and folded path, for the object grants under them
	std::unordered_map<string, std::reference_wrapper<const NameIndex::Alias>> alias_at;
	vector<std::reference_wrapper<const NameIndex::Alias>> aliases;
	for (auto &part : names->parts) {
		aliases.insert(aliases.end(), part.index->aliases.begin(), part.index->aliases.end());
	}
	for (auto &alias_ref : aliases) {
		auto &alias = alias_ref.get();
		alias_at.emplace(ChunkKey(alias.vcat, KeyFold(alias.path)), std::cref(alias));
	}
	auto emit = [&](const char *kind, const NameIndex::Alias &alias, const Value &fvname, const string &role,
	                const RoleChunk::Catalog &grant, const Value &obj_columns, const CapsJudge::Judgment &judgment) {
		out.push_back({Value(kind), Value(alias.vcat), Value(alias.path), alias.phys, fvname, Value(role),
		               AsText(grant.columns), AsText(obj_columns), Value::BOOLEAN(judgment.shown),
		               Value::BOOLEAN(judgment.reads), Value::BOOLEAN(judgment.inserts)});
	};
	for (auto &alias_ref : aliases) {
		auto &alias = alias_ref.get();
		if (!in_scope(alias.vcat, alias.path)) {
			continue;
		}
		auto probe = alias.path + ".x"; // a name directly under the alias: what its tables' schema term reads
		for (idx_t r = 0; r < roles.size(); r++) {
			auto held = grants_of[r].find(alias.vcat);
			if (held == grants_of[r].end()) {
				continue;
			}
			auto schema_caps = SchemaCaps(*chunks[r], alias.vcat, probe);
			for (auto &grant_ref : held->second) {
				auto &grant = grant_ref.get();
				emit("alias", alias, none, roles[r], grant, none,
				     judge.Of(schema_caps.IsNull() ? grant.caps : schema_caps));
			}
		}
	}
	// the object grants on a name directly under an alias that no relation names (a relation wins the read)
	for (idx_t r = 0; r < roles.size(); r++) {
		auto &chunk = *chunks[r];
		for (auto &object : chunk.objects) {
			string parent, leaf;
			if (!NamePath::SplitLeaf(object.vname, parent, leaf) || parent.empty()) {
				continue;
			}
			auto at = alias_at.find(ChunkKey(object.vcat, KeyFold(parent)));
			if (at == alias_at.end() || !in_scope(object.vcat, parent)) {
				continue;
			}
			if (names->HasRelation(object.vcat, KeyFold(object.vname))) {
				continue;
			}
			auto held = grants_of[r].find(object.vcat);
			if (held == grants_of[r].end()) {
				continue;
			}
			// the object's chain: its own caps, else the longest schema grant over it, else the catalog's
			Value schema_caps;
			if (object.caps.IsNull()) {
				schema_caps = SchemaCaps(chunk, object.vcat, object.vname);
			}
			auto obj_columns = !object.ocols.IsNull() && object.ocols.type().id() == LogicalTypeId::STRUCT
			                       ? StructValue::GetChildren(object.ocols)[0]
			                       : none;
			for (auto &grant_ref : held->second) {
				auto &grant = grant_ref.get();
				auto &caps = !object.caps.IsNull() ? object.caps : (schema_caps.IsNull() ? grant.caps : schema_caps);
				emit("object", at->second.get(), Value(KeyFold(object.vname)), roles[r], grant, obj_columns,
				     judge.Of(caps));
			}
		}
	}
	return out;
}

void CatalogBackend::CompareRows(const char *what, const string &name, const PolicyRows &sql,
                                 const PolicyRows &chunks) {
	string kind(what);
	bool relation = kind == "relation";
	bool alias = kind == "alias";
	bool ordered = relation || kind == "function" || alias;
	auto cell = [&](const Value &value, idx_t column) {
		if (value.IsNull()) {
			return string("\x01NULL");
		}
		auto text = value.ToString();
		if (relation && column == 16 && value.type().id() == LogicalTypeId::LIST) {
			vector<string> items; // the type facts: the SQL's list has no order
			for (auto &item : ListValue::GetChildren(value)) {
				items.push_back(item.ToString());
			}
			std::sort(items.begin(), items.end());
			text = "[" + StringUtil::Join(items, ", ") + "]";
		}
		return value.type().ToString() + ":" + text;
	};
	auto lines = [&](const PolicyRows &rows) {
		vector<string> out;
		for (auto &row : rows.rows) {
			string line;
			for (idx_t column = 0; column < row.size(); column++) {
				line += (column ? " | " : "") + cell(row[column], column);
			}
			out.push_back(line);
		}
		return out;
	};
	auto runs = [&](const PolicyRows &rows) {
		vector<string> out; // the (prio, [the alias,] role) of each row, in order: the assembly unites in it
		for (auto &row : rows.rows) {
			if (alias) {
				idx_t length = 0; // length(alias_path): characters, as the SQL orders by
				for (auto c : row[1].ToString()) {
					length += (static_cast<uint8_t>(c) & 0xC0) != 0x80;
				}
				out.push_back(row[10].ToString() + "/" + std::to_string(length) + "/" + row.back().ToString());
			} else {
				out.push_back(row[11].ToString() + "/" + row.back().ToString());
			}
		}
		return out;
	};
	auto a = lines(sql);
	auto b = lines(chunks);
	bool same = a.size() == b.size();
	if (same && ordered) {
		same = runs(sql) == runs(chunks);
	}
	if (same && kind != "write values") {
		std::sort(a.begin(), a.end());
		std::sort(b.begin(), b.end());
	}
	if (same) {
		same = a == b;
	}
	if (same) {
		return;
	}
	if (!function_mode) {
		// the chunks are one version's (the one the node adopted); the SQL read the store as it is now - a write that
		// moved the version since is no difference
		auto stored = MetaValue("policy_version");
		int64_t now = -1;
		try {
			now = std::stoll(stored);
		} catch (...) {
			now = -1; // unreadable: reported below
		}
		if (now >= 0 && now != chunks.version) {
			return;
		}
	}
	string report = "ACL_RESOLVER_COMPARE mismatch: " + kind + " \"" + name + "\"\n  sql:\n";
	for (auto &line : lines(sql)) {
		report += "    " + line + "\n";
	}
	report += "  chunks:\n";
	for (auto &line : lines(chunks)) {
		report += "    " + line + "\n";
	}
	Printer::Print(OutputStream::STREAM_STDERR, report);
	throw BinderException("acl: ACL_RESOLVER_COMPARE - the policy's chunks answer the %s \"%s\" otherwise than the "
	                      "resolver's SQL",
	                      kind, name);
}

} // namespace acl_detail
} // namespace acl
} // namespace duckdb
