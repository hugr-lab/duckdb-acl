//===----------------------------------------------------------------------===//
// acl_door_port.hpp — a door's port is its own (spec 273)
//===----------------------------------------------------------------------===//
#pragma once

#include "duckdb/common/string.hpp"

namespace duckdb {
namespace acl {

//! Refuses (IOException, in the words of `fn`) a port that is taken on any address `host` stands for. A server given a
//! name binds whichever of its addresses it can and says nothing of the others: with `localhost` taken on ::1 it would
//! serve 127.0.0.1 alone, and a client that tries ::1 first would meet the other server
void RequirePortFree(const string &host, int port, const char *fn);

} // namespace acl
} // namespace duckdb
