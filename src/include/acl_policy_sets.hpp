//===----------------------------------------------------------------------===//
// acl_policy_sets.hpp — the sets of files a policy is kept in (spec 239)
//
// A set says which part of the policy its files may hold, and remembers what it wrote (`policy_sets`,
// `policy_set_items`). PLAN answers what its files would create, change and remove; SYNC writes exactly that. Both run
// on the copy a load runs on (acl_policy_load.cpp). What the policy holds of a thing is asked of its rows, in one form
// for every kind: a fact - the thing, a label, a value.
//===----------------------------------------------------------------------===//
#pragma once

#include "acl_policy.hpp"

#include <functional>

namespace duckdb {
namespace acl {

struct PolicySet {
	string name;
	//! what its files may hold: resource_groups, functions, roles, scripts, objects, grants
	std::set<string> parts;
	//! the catalogs and schemas its objects and grants lie in, as folded keys; empty - anywhere
	vector<string> within;
	string repository;
	//! the caller writes it by a right to the set (GRANT PLAN | SYNC ON POLICY SET), not by what each statement needs
	bool by_right = false;

	//! May the set hold a thing of this kind and name? `why` says what it lacks
	bool Holds(const string &space, const string &id, const string &role, string &why) const;
};

//! hugr-node spec 074: a thing of the cluster profile (`cluster_items`), written by the platform part's functions
bool IsProfileSpace(const string &space);

//! `CONTAINS (...)` and `IN (...)` as stored, read back. Throws for a part there is not
std::set<string> ReadSetParts(const string &json);
vector<string> ReadSetPlaces(const string &json);

//! `"set" = <name>`: sets are named in any case, and a right to one is held by its folded name - two sets never share
//! it
string SetNamedSql(const string &name);

//! The facts of a policy as a SELECT over its tables: "key" (PolicyThing::KeyOf), "space", "id", "vcat", "vname",
//! "role", "pieces" (what a name of several parts is made of, chr(31) between), "label", "value", "ord", "probed" (read
//! from the source when the object was written, so no change by hand). A thing has one fact without a label. `columns`
//! answers a table's columns, `at` its name in SQL
string PolicyFactsSql(const std::function<vector<string>(const string &)> &columns,
                      const std::function<string(const string &)> &at);

//! A thing the policy holds, as its facts name it
struct HeldThing {
	string space;
	string vcat;
	string vname;
	string role;
	string pieces;
	bool denied = false;
};
//! The management statement that takes it away, with what hangs on it
string RemovalOf(const HeldThing &thing);
//! The place of a kind among the others: a thing goes before what it needs
idx_t SpaceOrder(const string &space);

} // namespace acl
} // namespace duckdb
