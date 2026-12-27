//===----------------------------------------------------------------------===//
// acl_tds_door.hpp - spec 250: the door for SQL Server's clients
//
// duckdb-tsql, compiled into acl, serves TDS and translates T-SQL. Who a client is, what it may do and when its
// session ends is acl's: it is the platform of tsql's contract (third_party/tsql/src/include/tds_platform.hpp).
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/common/shared_ptr.hpp"

namespace duckdb {
class DatabaseInstance;
class ExtensionLoader;

namespace acl {
struct PolicyStore;

//! Throws when the database has tsql already, loaded by itself: two of them do not fit into one
void RefuseBesideTsql(DatabaseInstance &db);

//! tsql with acl as its platform, and acl_tds_serve / acl_tds_stop
void RegisterAclTdsDoor(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

} // namespace acl
} // namespace duckdb
