#include "acl_binding.hpp"
#include "acl_grammar.hpp"
#include "acl_policy.hpp"

#include "duckdb/common/exception/binder_exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/main/client_config.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/parser/peg/compiled_grammar.hpp"

#include <algorithm>

namespace duckdb {
namespace acl {

AclBinding::AclBinding(Kind kind_p, string value_p, string door_p, case_insensitive_map_t<string> claims_p,
                       string door_connection_p, bool user_call_p, int64_t user_call_statement_p)
    : kind(kind_p), value(std::move(value_p)), door(std::move(door_p)), claims(std::move(claims_p)),
      door_connection(std::move(door_connection_p)), user_call(user_call_p),
      user_call_statement(user_call_statement_p) {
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

string BoundViewAs(PolicyStore &store, const AclBinding &binding) {
	return binding.kind == AclBinding::Kind::SESSION ? store.SessionViewAsBy(binding.value) : string();
}

//! spec 223: a text decided for a user a pool acts for is decided for that user alone on the pool's connection
static uint64_t DecidedKey(uint64_t text_hash, const BoundCall &call, const string &mode) {
	if (!mode.empty()) {
		text_hash ^= std::hash<string>()(StringUtil::Lower(mode)) * 0xC2B2AE3D27D4EB4FULL + 0x165667B19E3779F9ULL;
	}
	if (call.acting_key.empty()) {
		return text_hash;
	}
	return text_hash ^ (std::hash<string>()(call.acting_key) * 0x9E3779B97F4A7C15ULL + 0x7F4A7C15ULL);
}

void AclBinding::NoteDecided(uint64_t text_hash_p, const string &mode) {
	lock_guard<mutex> guard(lock);
	auto text_hash = DecidedKey(text_hash_p, call, mode);
	if (!decided.insert(text_hash).second) {
		return;
	}
	decided_order.push_back({text_hash_p, text_hash});
	if (decided_order.size() > MAX_DECIDED) {
		decided.erase(decided_order.front().key);
		decided_order.pop_front();
	}
}

void AclBinding::NoteUndecided(uint64_t text_hash) {
	lock_guard<mutex> guard(lock);
	auto undecided = std::remove_if(decided_order.begin(), decided_order.end(), [&](const DecidedText &entry) {
		if (entry.text != text_hash) {
			return false;
		}
		decided.erase(entry.key);
		return true;
	});
	decided_order.erase(undecided, decided_order.end());
}

bool AclBinding::Decided(uint64_t text_hash, const string &mode) const {
	lock_guard<mutex> guard(lock);
	return decided.count(DecidedKey(text_hash, call, mode)) > 0;
}

namespace {

void Bind(ClientContext &context, shared_ptr<AclBinding> binding) {
	if (AclBinding::Get(context)) {
		throw BinderException("acl: this connection is bound to a principal already - a binding is never changed; "
		                      "open a new connection for another principal");
	}
	context.registered_state->Insert(AclBinding::KEY, std::move(binding));
	// spec 200 stage 4: the connection parses with our rule around each statement from now on - every statement is
	// decided when duckdb reaches it, a batch's next one after the one before it ran. The completion grammar (`acl`)
	// goes: its prefix rules are in ours
	auto &config = ClientConfig::GetConfig(context);
	vector<string> names;
	for (auto &name : config.active_grammar_extensions) {
		if (!StringUtil::CIEquals(name, "acl") && !StringUtil::CIEquals(name, AclBinding::GRAMMAR)) {
			names.push_back(name);
		}
	}
	names.push_back(AclBinding::GRAMMAR);
	config.cached_grammar = CompiledGrammar::Create(context, names);
	config.active_grammar_extensions = std::move(names);
}

} // namespace

void ActivateAclGrammar(ClientContext &context) {
	if (AclBinding::Get(context)) {
		return; // a bound connection parses with its own (acl_bound)
	}
	auto &config = ClientConfig::GetConfig(context);
	for (auto &name : config.active_grammar_extensions) {
		if (StringUtil::CIEquals(name, "acl")) {
			return;
		}
	}
	// not before the load that registered the grammar ended (a module's rules come after LoadAclCore)
	auto store = PolicyStore::Of(*context.db);
	if (!store || !store->grammar || !store->grammar->Loaded()) {
		return;
	}
	auto names = config.active_grammar_extensions;
	names.push_back("acl");
	config.cached_grammar = CompiledGrammar::Create(context, names);
	config.active_grammar_extensions = std::move(names);
}

void BindSession(ClientContext &context, const string &handle, const string &door, const string &door_connection) {
	Bind(context, make_shared_ptr<AclBinding>(AclBinding::Kind::SESSION, handle, door, case_insensitive_map_t<string>(),
	                                          door_connection));
}

void BindUserCall(ClientContext &context, const string &handle, const string &door, int64_t statement) {
	Bind(context, make_shared_ptr<AclBinding>(AclBinding::Kind::SESSION, handle, door, case_insensitive_map_t<string>(),
	                                          string(), true, statement));
}

bool IsUserCallConnection(const ClientContext &context) {
	auto binding = context.registered_state->Get<AclBinding>(AclBinding::KEY);
	return binding && binding->user_call;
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
