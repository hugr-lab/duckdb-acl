//===----------------------------------------------------------------------===//
// acl_policy_chunks.hpp
//
// Spec 203 phase 2: the policy the resolver reads, kept per policy version in duckdb's object cache and built
// lazily - a role's grants, the names, an object, a function - so a role set is answered in C++ instead of by a
// query planned for it. The values are the ones the resolver's SQL computes from the same rows (the caps terms'
// `nullif(trim(caps), '')`, an object grant's columns and masks as one struct, the lists of columns and type
// facts), so the rows the assembly reads are the same whichever path made them.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_name_path.hpp"
#include "acl_pool_cache.hpp"
#include "acl_result_rows.hpp"
#include "duckdb/common/types/value.hpp"
#include "duckdb/main/query_result.hpp"

#include <functional>
#include <unordered_map>

namespace duckdb {
namespace acl {

struct ObjectChunk;
struct RoleChunk;
struct NameIndex;
struct CatalogNames;
struct DriverReads;

//! a chunk's key for (vcat, vname): the catalog length-prefixed, so no character of a name can make two keys one
inline string ChunkKey(const string &vcat, const string &vname) {
	return std::to_string(vcat.size()) + ":" + vcat + vname;
}

//! spec 205: where a resolution's chunks come from - the object cache's entries of the version the node adopted
//! (`cached`), or one snapshot of the store read past it (read, never kept); `consistent` turns false when a read was
//! not at `version`
//! spec 249: which names of the catalogs a reading asks for: the folded `folds`, or every one (`whole` - a listing's)
struct AskedNames {
	std::set<string> folds;
	bool whole = false;
};

struct ChunkScope {
	uint64_t epoch = 0;
	int64_t version = -1;
	bool cached = true;
	bool consistent = true;
	//! a driver's answers for this resolution (spec 008): the loaders answer from them, nothing is read or kept
	shared_ptr<const DriverReads> driver;
};

//! The rows a resolution's assembly reads: a query's (copied once) or the chunks' (built in C++) - the same columns
struct PolicyRows {
	PolicyRows() = default;
	explicit PolicyRows(QueryResult &result) : columns(result.ColumnCount()) {
		ResultRows read(result);
		rows.reserve(read.Count());
		for (idx_t row = 0; row < read.Count(); row++) {
			vector<Value> values;
			values.reserve(columns);
			for (idx_t column = 0; column < columns; column++) {
				values.push_back(read.GetValue(column, row));
			}
			rows.push_back(std::move(values));
		}
	}
	const Value &GetValue(idx_t column, idx_t row) const {
		return rows[row][column];
	}
	idx_t Count() const {
		return rows.size();
	}
	idx_t ColumnCount() const {
		return columns;
	}

	idx_t columns = 0;
	vector<vector<Value>> rows;
	//! the chunk path: the rows were made from chunks, all read at `version` (the version the node had adopted);
	//! the roles' chunks and the objects' they were made from - the versions and the write values are read from them
	bool from_chunks = false;
	//! made from a snapshot read past the adopted version (ChunkRows): one version's, answered, never kept
	bool from_snapshot = false;
	int64_t version = -1;
	std::unordered_map<string, shared_ptr<const RoleChunk>> roles;
	shared_ptr<const CatalogNames> names; // the names the rows were looked up in (none: no role holds a catalog)
	std::unordered_map<string, shared_ptr<const ObjectChunk>> objects; // by ChunkKey (exact)
};

//! A role's grants: its rows of role_catalogs, role_schemas and role_object_caps (object-cache type
//! `acl_role_chunk`, key the role)
struct RoleChunk {
	struct Catalog {
		string vcat;
		bool is_main = false; // `is_main = true` (a NULL is false)
		Value caps;           // as stored: the catalog term is never trimmed
		Value rls;
		Value columns;
		Value rls_checked;
		Value versions;
	};
	struct Schema {
		string vcat;
		string path;
		int64_t length = 0; // length(schema_path): the longest path wins
		Value caps;         // nullif(trim(caps), '')
	};
	struct Object {
		string vcat;
		string vname;
		Value caps; // nullif(trim(caps), '')
		Value rls;
		Value ocols; // struct_pack(c := columns, m := masks)
		Value rls_checked;
		Value versions;
	};
	vector<Catalog> catalogs;
	vector<Schema> schemas;
	vector<Object> objects;
	//! a driver's (spec 008): its grants carry no policy - an absent object grant is no struct of NULLs but NULLs, and
	//! the checked flags false, as its SQL gave them
	bool driver = false;
	//! objects by ObjectKey: the catalog exact (as the policy's joins compare it), the name folded
	std::unordered_multimap<string, idx_t> objects_by_name;
	idx_t bytes = 0;

	static string ObjectKey(const string &vcat, const string &vname) {
		return ChunkKey(vcat, KeyFold(vname));
	}
};

//! The relations and functions of a version by folded name (type `acl_name_index`, one a version)
struct NameIndex {
	//! folded vname -> (vcat, vname) of every relation so named
	std::unordered_map<string, vector<std::pair<string, string>>> relations;
	//! folded vname \x1f kind -> (vcat, vname) of every function so named
	std::unordered_map<string, vector<std::pair<string, string>>> functions;
	//! the live schema aliases (`schemas` rows with a phys_path)
	struct Alias {
		string vcat;
		string path;
		int64_t length = 0; // length(path): the longest alias wins
		Value phys;         // as answered (a driver's may be NULL - refused where it is read)
	};
	vector<Alias> aliases;
	//! a driver's names leave the aliases unread until a relation is not found (its callback is a call of its own)
	bool aliases_read = true;
	//! spec 249: the store's version it was read at, and the folded names of the relations written between the version
	//! asked for and that one, each with the version that wrote it: a reader still at an older version asks again
	int64_t read_at = -1;
	std::unordered_map<string, int64_t> moved;
	idx_t bytes = 0;
};

//! spec 249: the names of the catalogs a reading can answer in - an index a catalog, each kept by itself, so a write
//! in one catalog leaves the others'; a relation written since its index was read is `patched`, read by its name (a
//! driver's: one index, whatever it answered)
struct CatalogNames {
	struct Part {
		shared_ptr<const NameIndex> index;
		std::unordered_map<string, vector<std::pair<string, string>>> patched; // folded name -> what it names now
	};
	vector<Part> parts;

	//! every relation of the folded name
	template <class F>
	void Relations(const string &fold, F &&visit) const {
		for (auto &part : parts) {
			auto patch = part.patched.find(fold);
			auto found = part.index->relations.find(fold);
			if (patch == part.patched.end() && found == part.index->relations.end()) {
				continue;
			}
			for (auto &named : patch != part.patched.end() ? patch->second : found->second) {
				visit(named);
			}
		}
	}
	template <class F>
	void EachRelation(F &&visit) const {
		for (auto &part : parts) {
			for (auto &entry : part.index->relations) {
				if (!part.patched.count(entry.first)) {
					for (auto &named : entry.second) {
						visit(named);
					}
				}
			}
			for (auto &entry : part.patched) {
				for (auto &named : entry.second) {
					visit(named);
				}
			}
		}
	}
	//! every function of `fold` \x1f kind
	template <class F>
	void Functions(const string &fold, F &&visit) const {
		for (auto &part : parts) {
			auto found = part.index->functions.find(fold);
			if (found != part.index->functions.end()) {
				for (auto &named : found->second) {
					visit(named);
				}
			}
		}
	}
	bool HasRelation(const string &vcat, const string &fold) const {
		bool found = false;
		Relations(fold, [&](const std::pair<string, string> &named) { found = found || named.first == vcat; });
		return found;
	}
	bool AliasesRead() const {
		for (auto &part : parts) {
			if (!part.index->aliases_read) {
				return false;
			}
		}
		return true;
	}
};

//! spec 224 B: one schema's relations of a catalog in the order the tables listing shows them (type `acl_name_order`,
//! per epoch, the catalog's generation and the schema's: a write in another schema keeps it). Only the relations that
//! listing can show: a view, or one over a physical object of three parts
struct NameOrder {
	struct Entry {
		string catalog; // table_catalog as shown
		string schema;  // table_schema as shown
		string name;    // table_name as shown
		string vcat;    // as stored
		string vname;
		//! VIEW: listed; PHYSICAL: listed when its physical row is (`phys` - the parts the listing joins it on);
		//! DOUBTFUL: maybe (a stored phys that is no key) - taken, never counted
		enum class Listed : uint8_t { VIEW, PHYSICAL, DOUBTFUL } listed = Listed::VIEW;
		vector<string> phys;
	};
	vector<Entry> entries; // by (schema, name), bytes - duckdb's ORDER BY on VARCHAR
	//! a live alias schema of the catalog is this schema: its tables are listed beside the relations
	bool alias = false;
	idx_t bytes = 0;
};

//! spec 224 B: the schemas a catalog's relations sit in (type `acl_schema_order`), by the shown name - (shown, folded
//! key) - and whether the catalog holds a live alias schema
struct SchemaOrder {
	vector<std::pair<string, string>> schemas;
	bool alias = false;
	idx_t bytes = 0;
};

//! spec 224 B: whether the tables listing lists each relation by its physical row (three parts each) - looked up in the
//! statement's own transaction, as the listing's reader looks it up (ProbeListedRelations, acl_platform_sources.cpp)
using PhysicalProbe = std::function<vector<bool>(const vector<std::reference_wrapper<const vector<string>>> &)>;

//! A relation (type `acl_object_chunk`, key ChunkKey): its row, the columns `Column` names
struct ObjectChunk {
	enum Column : idx_t {
		FORM,
		PHYS,
		VIEW_SQL,
		RLS,
		COLS,
		RLS_CHECKED,
		ALIAS_TYPES,
		ENUM_TYPES,
		FACTS,
		QUERY,
		VCAT,
		VNAME,
		WRITE_VALUES,
		COUNT
	};
	vector<Value> row;
	idx_t bytes = 0;
};

//! A function (type `acl_function_chunk`, key ChunkKey and its kind)
struct FunctionChunk {
	enum Column : idx_t { VCAT, FORM, TARGET, TEMPLATE, VNAME, COUNT };
	vector<Value> row;
	idx_t bytes = 0;
};

//! spec 205: a driver's answers for one resolution, shaped as the chunks - its grants (`role_catalogs`, cached per role
//! as before), its object grants, relations with their columns, aliases or functions for the written names (its
//! callbacks take the names: nothing beyond the grants is kept)
struct DriverReads {
	vector<string> roles; // the grant rows' roles, sorted: the order its rows take
	vector<shared_ptr<const RoleChunk>> chunks;
	shared_ptr<const NameIndex> names;
	std::unordered_map<string, shared_ptr<const ObjectChunk>> objects;
	std::unordered_map<string, shared_ptr<const FunctionChunk>> functions;
};

} // namespace acl
} // namespace duckdb
