//===----------------------------------------------------------------------===//
// acl_flight_door.hpp - the Arrow Flight SQL door (spec 045)
//
// Built by default (ACL_NO_FLIGHT=1 opts out): it links Arrow C++ and gRPC, which a fast local loop has no reason
// to pay for. Everything the rest of the extension needs to know is the one registration below, so
// no other translation unit sees an Arrow header.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_policy.hpp"
#include "duckdb.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

namespace duckdb {
namespace acl {

//! acl_flight_batch_bytes' default (spec 256)
static constexpr int64_t FLIGHT_BATCH_BYTES_DEFAULT = 2LL * 1024 * 1024;
//! A larger batch goes out in pieces: under the 4 MiB gRPC takes in one message unless a client raises it
static constexpr int64_t FLIGHT_MESSAGE_BYTES = 3LL * 1024 * 1024;

//! Register `acl_flight_serve(uri[, options])` and `acl_flight_stop(uri)`. Both are the door's, not a
//! principal's - the `acl_` prefix keeps them out of a rewritten statement by construction.
void RegisterAclFlightDoor(ExtensionLoader &loader, shared_ptr<PolicyStore> store);

} // namespace acl
} // namespace duckdb
