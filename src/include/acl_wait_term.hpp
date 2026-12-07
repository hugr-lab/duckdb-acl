//===----------------------------------------------------------------------===//
// acl_wait_term.hpp - spec 199: PRAGMA acl_wait_term, the last line of a node's file
//
// A node is a CLI reading one file (`duckdb -init node.sql`); the file ends by waiting until the process is
// asked to stop - SIGTERM, or Ctrl-C - and the rest of the file runs after it.
//===----------------------------------------------------------------------===//
#pragma once

namespace duckdb {
class ExtensionLoader;

namespace acl {

void RegisterAclWaitTerm(ExtensionLoader &loader);

} // namespace acl
} // namespace duckdb
