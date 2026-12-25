//===----------------------------------------------------------------------===//
// acl_policy_things.hpp — what a management statement of a policy file says, and of which thing (spec 239)
//
// A policy file holds statements that say what there is. Each compiles to one acl_* call, and the call names the thing:
// a role, a table, a grant. A file of SQL and the JSON entries of spec 234 come to the same calls, so what two files
// say twice, what order the statements run in and what a file may not hold are asked here, of the call.
//===----------------------------------------------------------------------===//
#pragma once

#include "duckdb/common/string.hpp"
#include "duckdb/parser/sql_statement.hpp"

namespace duckdb {
namespace acl {

//! The order the entries of a load run in: one may name what an earlier step makes
enum class PolicyStep : uint8_t {
	CATEGORY,
	GROUP,
	ROLE,
	//! the cluster profile's (hugr-node spec 074)
	EXTENSION,
	SOURCE,
	NODE_SETTING,
	NODE_SCRIPT,
	SOURCE_SET,
	CATALOG,
	SCHEMA,
	TABLE,
	VIEW,
	TABLE_FUNCTION,
	SCALAR_FUNCTION,
	REFERENCE,
	GRANT_CATALOG,
	GRANT_SCHEMA,
	GRANT_OBJECT,
	LINK,
	SCRIPT
};

struct PolicyThing {
	PolicyStep step = PolicyStep::ROLE;
	string kind;
	string name;
	string role;
	//! what of the thing the statement says: '' - the thing itself, else one part of it (its comment, a script)
	string facet;
	//! what makes it one thing beside its role, as the policy's rows say it too (acl_policy_sets.cpp): the kind of
	//! thing ('relation' for a table and a view, which share their names) and its name, folded where names compare so
	string space;
	string id;

	//! One thing has one key, however its name is spelled and whichever statement speaks of it
	string Key() const {
		return KeyOf(space, id, role);
	}
	static string KeyOf(const string &space, const string &id, const string &role) {
		return space + "\x1f" + id + "\x1f" + role;
	}
	//! The statement speaks of a role's own entry, not of a grant to it
	bool DefinesRole() const {
		return !role.empty() && step >= PolicyStep::LINK;
	}
};

//! The thing a JSON entry speaks of when no statement of it does (an empty `act_for`, a script taken off)
PolicyThing NamedThing(PolicyStep step, const string &name, const string &role);

//! A session script, or (`call`) a user context script: of a resource group, a role, or a role's grant of the group
PolicyThing ScriptThing(bool call, const string &group, const string &role);

//! What the statement of a policy file says. A CREATE is made one of `CREATE OR REPLACE` (a file is read again and
//! again). Throws for a statement a file may not hold: it removes, or it is not the policy's
PolicyThing DescribeFileStatement(SQLStatement &statement);

//! The comment a CREATE says, '' when it says none
string StatedComment(SQLStatement &statement);

} // namespace acl
} // namespace duckdb
