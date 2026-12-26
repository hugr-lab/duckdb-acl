//===----------------------------------------------------------------------===//
// acl_listing_run.hpp — spec 249: metadata listings kept prepared
//
// A listing's SQL is large and its answer small: planning it is most of its time. Its text differs between principals
// only in the roles and in what is asked about, so those are said to its producers when it runs (ListingRun, a state of
// the connection it runs on) and one prepared statement answers whoever asks. The prepared listings are kept with a
// connection each (a prepared statement lives in one), taken for one run at a time.
//
// A connection holds its database, so the pool is never the policy store's: it lives in the client connections that
// listed something and in the doors that serve, and goes with the last of them - the store keeps a weak reference.
//===----------------------------------------------------------------------===//

#pragma once

#include "acl_policy.hpp"
#include "duckdb/main/client_context_state.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/prepared_statement.hpp"

#include <functional>
#include <list>
#include <map>
#include <mutex>

namespace duckdb {
namespace acl {

//! Who a prepared listing runs for and what it was asked about; set before each run
struct ListingRun : ClientContextState {
	static constexpr const char *KEY = "acl_listing_run";
	vector<string> roles;
	ListingScope scope;
	//! what the asking statement's readers learned of the sources: read once a statement, however many listings it has
	shared_ptr<ClientContextState> reads;
};

//! A listing prepared on a connection of its own
struct ReadyListing {
	string sql;
	int64_t used_ms = 0;
	unique_ptr<Connection> con;
	shared_ptr<ListingRun> run;
	unique_ptr<PreparedStatement> statement;
};

class ListingPool {
public:
	//! The listing `sql` ready to run: a kept one, else prepared now. Nobody waits for another's run
	unique_ptr<ReadyListing> Take(DatabaseInstance &db, const string &sql);
	//! Keep it for the next: at most `most`, none unused for `idle_ms` (0 or less: any time)
	void Give(unique_ptr<ReadyListing> listing, idx_t most, int64_t idle_ms);
	//! A surface's columns: the same whoever asks (`sql` is asked for the first time)
	void Shape(DatabaseInstance &db, const string &surface, const std::function<string()> &sql,
	           vector<Identifier> &names, vector<LogicalType> &types);

private:
	std::mutex lock;
	std::list<unique_ptr<ReadyListing>> ready; // the last used first
	std::map<string, std::pair<vector<Identifier>, vector<LogicalType>>> shapes;
};

} // namespace acl
} // namespace duckdb
