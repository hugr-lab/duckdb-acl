//===----------------------------------------------------------------------===//
// acl_policy_export.hpp — a policy written as the entries a load reads (spec 239 stage 3)
//
// `EXPORT POLICY` answers what the policy holds as the files that would state it. The things are those of a set's plan
// (PolicyFactsSql), their fields are read from the policy's rows, and what comes out is an entry of the load's own
// document: the SQL form is that entry read by the load (acl_policy_load.cpp), never a second writer of statements.
//===----------------------------------------------------------------------===//
#pragma once

#include "acl_policy.hpp"
#include "acl_policy_sets.hpp"
#include "acl_policy_things.hpp"
#include "acl_result_rows.hpp"

#include <functional>

namespace duckdb {
namespace acl {

struct ExportEntry {
	//! where it would stand among the files, without an extension: `sales/eu/orders`
	string file;
	string kind;
	string catalog;
	string name;
	string role;
	//! the entry, a JSON object; '' - none, and `note` says why
	string json;
	//! ... or statements, where the document has no kind for the thing (the cluster profile)
	string sql;
	string note;
	//! statements the entry makes that the export does not state: a role's scripts without the role
	std::set<PolicyStep> unstated;
};

//! The rows of a policy table; `order` in SQL, '' for none
using ReadPolicyRows = std::function<unique_ptr<QueryResult>(const string &table, const string &order)>;
//! The statement of an item of the cluster profile, '' when this node does not write one
using ProfileSql = std::function<string(const PolicyStore::ClusterItem &item)>;

//! The things as entries, a grant apart from what it is on; `things` in the order they are answered
vector<ExportEntry> ExportEntries(const vector<HeldThing> &things, const ReadPolicyRows &read,
                                  const ProfileSql &profile);

} // namespace acl
} // namespace duckdb
