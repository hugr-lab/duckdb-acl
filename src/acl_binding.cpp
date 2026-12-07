#include "acl_binding.hpp"

#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/main/client_context.hpp"

namespace duckdb {
namespace acl {

AclBinding::AclBinding(Kind kind_p, string value_p, string door_p, case_insensitive_map_t<string> claims_p,
                       string door_connection_p)
    : kind(kind_p), value(std::move(value_p)), door(std::move(door_p)), claims(std::move(claims_p)),
      door_connection(std::move(door_connection_p)) {
}

BoundCall AclBinding::Call() const {
	lock_guard<mutex> guard(lock);
	return call;
}

void AclBinding::SetCall(BoundCall call_p) {
	lock_guard<mutex> guard(lock);
	call = std::move(call_p);
}

shared_ptr<AclBinding> AclBinding::Get(ClientContext &context) {
	return context.registered_state->Get<AclBinding>(KEY);
}

namespace {

void Bind(ClientContext &context, shared_ptr<AclBinding> binding) {
	if (AclBinding::Get(context)) {
		throw BinderException("acl: this connection is bound to a principal already - a binding is never changed; "
		                      "open a new connection for another principal");
	}
	context.registered_state->Insert(AclBinding::KEY, std::move(binding));
}

} // namespace

void BindSession(ClientContext &context, const string &handle, const string &door, const string &door_connection) {
	Bind(context, make_shared_ptr<AclBinding>(AclBinding::Kind::SESSION, handle, door, case_insensitive_map_t<string>(),
	                                          door_connection));
}

void BindRole(ClientContext &context, const string &role, case_insensitive_map_t<string> claims) {
	Bind(context, make_shared_ptr<AclBinding>(AclBinding::Kind::ROLE, role, "gateway", std::move(claims)));
}

BoundCallScope::BoundCallScope(ClientContext &context, BoundCall call) : binding(AclBinding::Get(context)) {
	if (binding) {
		binding->SetCall(std::move(call));
	}
}

BoundCallScope::~BoundCallScope() {
	if (binding) {
		binding->SetCall(BoundCall());
	}
}

DoorInternalScope::DoorInternalScope(ClientContext &context) : binding(AclBinding::Get(context)) {
	if (binding) {
		binding->EnterInternal();
	}
}

DoorInternalScope::~DoorInternalScope() {
	if (binding) {
		binding->LeaveInternal();
	}
}

} // namespace acl
} // namespace duckdb
