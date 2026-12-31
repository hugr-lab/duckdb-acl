//===----------------------------------------------------------------------===//
// acl_tds_door.hpp - spec 250: the door for SQL Server's clients
//
// duckdb-tsql, compiled into acl, serves TDS and translates T-SQL. Who a client is, what it may do and when its
// session ends is acl's: it is the platform of tsql's contract (third_party/tsql/src/include/tds_platform.hpp).
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/shared_ptr.hpp"
#include "duckdb/common/string.hpp"
#include "duckdb/common/vector.hpp"

namespace duckdb {
class DatabaseInstance;
class ExtensionLoader;
class SQLStatement;

namespace acl {
struct PolicyStore;

//! What the TDS doors do now
struct TdsLoad {
	struct Door {
		string address;
		uint64_t connections = 0;
		uint64_t running = 0;
		uint64_t bytes_held = 0;
		//! acl looks for its renewed certificate, and reports it as the other doors' (spec 140). Else what the door
		//! says
		bool followed = false;
		//! The door looks for it itself, in a secret
		bool from_secret = false;
		string not_after;
		int64_t taken_at = 0;
		string certificate_error;
	};
	vector<Door> doors;
};
TdsLoad TdsLoadOf(const PolicyStore &store);

//! Throws when the database has tsql already, loaded by itself: two of them do not fit into one
void RefuseBesideTsql(DatabaseInstance &db);

//! spec 276: whether tsql itself put this BEGIN before a text of the client's (`ATOMIC ...`) - never one a client wrote
bool BeginsAtomicText(const SQLStatement &statement);

//! tsql with acl as its platform, and acl_tds_serve / acl_tds_stop
void RegisterAclTdsDoor(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

} // namespace acl
} // namespace duckdb
