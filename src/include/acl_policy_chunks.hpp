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

#include <unordered_map>

namespace duckdb {
namespace acl {

struct ObjectChunk;
struct RoleChunk;
struct NameIndex;

//! a chunk's key for (vcat, vname): the catalog length-prefixed, so no character of a name can make two keys one
inline string ChunkKey(const string &vcat, const string &vname) {
	return std::to_string(vcat.size()) + ":" + vcat + vname;
}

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
	int64_t version = -1;
	std::unordered_map<string, shared_ptr<const RoleChunk>> roles;
	shared_ptr<const NameIndex> names; // the names the rows were looked up in (none: no role holds a catalog)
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
		string phys;
	};
	vector<Alias> aliases;
	idx_t bytes = 0;
};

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

} // namespace acl
} // namespace duckdb
