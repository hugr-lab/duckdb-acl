//===----------------------------------------------------------------------===//
// acl_probe.hpp — the connection a definition is probed on (spec 264)
//
// A definition is judged by binding it: a SELECT over its source with `WHERE false`, on a connection of the node's own,
// with nobody's policy on it. What stands in the probe was written by whoever wrote the definition, and duckdb
// evaluates a table function's arguments while it binds. So a probe is one SELECT, and acl's own functions refuse to
// run in one: a name or a body that carries a call finds nothing to call.
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/main/client_context.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/parser/parser.hpp"

namespace duckdb {
namespace acl {

struct ProbeState : public ClientContextState {
	static constexpr const char *KEY = "acl_probe";
};

inline bool InProbe(ClientContext &context) {
	return context.registered_state->Get<ProbeState>(ProbeState::KEY) != nullptr;
}

class ProbeConnection : public Connection {
public:
	explicit ProbeConnection(DatabaseInstance &db) : Connection(db) {
		context->registered_state->Insert(ProbeState::KEY, make_shared_ptr<ProbeState>());
	}

	//! One SELECT; a text of anything else is an error, and none of it runs
	unique_ptr<QueryResult> Query(const string &sql) {
		try {
			Parser parser(ParserOptions::Builtin());
			parser.ParseQuery(sql);
			if (parser.statements.size() != 1 || parser.statements[0]->type != StatementType::SELECT_STATEMENT) {
				throw InvalidInputException("acl: a definition is probed by one SELECT");
			}
		} catch (std::exception &ex) {
			return make_uniq<QueryResult>(ErrorData(ex));
		}
		return Connection::Query(sql);
	}
};

} // namespace acl
} // namespace duckdb
