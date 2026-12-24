//===----------------------------------------------------------------------===//
// acl_policy_load.hpp — many objects, roles and grants written as one policy version (spec 234)
//
// `ACL ADMIN LOAD POLICY '<json>' | FROM (<query>)` and `CHECK POLICY LOAD …` compile to the table functions
// acl_load_policy / acl_check_policy_load. Each entry of the document stands for the management statements that would
// write it. They run by the same grammar, the same authorizer and the same writers as ever - over a copy of the policy
// in the node's memory (PolicyWorkingCopy). What differs between the copy before and after is what the load writes to
// the real store: one transaction, one version.
//===----------------------------------------------------------------------===//
#pragma once

#include "acl_policy.hpp"

#include "duckdb/main/client_context_state.hpp"

namespace duckdb {
class ExtensionLoader;

namespace acl {

//! On the connection a load runs its statements on, never on another: the store its acl_* functions write to
//! (`StoreOf`), and who the statements are judged and signed as
struct WorkingCopyState : ClientContextState {
	static constexpr const char *KEY = "acl_working_copy";
	shared_ptr<PolicyStore> store;
	//! the loading principal; none for the operator's own connection and the anonymous administrator
	bool has_principal = false;
	Principal principal;

	//! The state of `context`, or nullptr
	static shared_ptr<WorkingCopyState> Of(ClientContext &context);
};

//! acl_load_policy(document[, query[, judged]]) and acl_check_policy_load(…)
void RegisterAclPolicyLoad(ExtensionLoader &loader, const shared_ptr<PolicyStore> &store);

} // namespace acl
} // namespace duckdb
