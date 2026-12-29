//===----------------------------------------------------------------------===//
//                         duckdb-acl
//
// acl_lineage_functions.hpp
//
// Spec 261: what a statement calls, given to the scratch database its lineage is bound in. The functions come from the
// node's own catalog, never from what is linked beside acl: a loadable acl carries a duckdb of its own, where
// core_functions is not.
//===----------------------------------------------------------------------===//

#pragma once

namespace duckdb {
class DatabaseInstance;

namespace acl {

//! Register in `scratch` every scalar, aggregate and window function, macro, type and collation of the node's system
//! catalog that a principal may call and `scratch` lacks. duckdb's own (core_functions, json and icu among
//! them) come as they are; anyone else's as a stand-in with the same signature: none of an extension's code runs there.
//! Table functions do not come: only their bind knows their columns, and it opens the source.
void CopyFunctionsForLineage(DatabaseInstance &node, DatabaseInstance &scratch);

} // namespace acl
} // namespace duckdb
