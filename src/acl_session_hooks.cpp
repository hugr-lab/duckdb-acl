//===----------------------------------------------------------------------===//
// acl_session_hooks.cpp — acl's side of the acl_connection contract (spec 078)
//===----------------------------------------------------------------------===//

#include "acl_session_hooks.hpp"

#include <chrono>

namespace duckdb {
namespace acl {

namespace {

int64_t ElapsedMs(std::chrono::steady_clock::time_point since) {
	return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - since).count();
}

} // namespace

void SessionNotifier::Attach(shared_ptr<AclSessionHooks> hooks_p) {
	hooks = std::move(hooks_p);
}

void SessionNotifier::BeginOpen(const string &session_id) {
	if (!hooks) {
		return;
	}
	lock_guard<mutex> guard(lock);
	opening.insert(session_id);
}

template <class CALL>
void SessionNotifier::Tell(CALL &&call) {
	auto started = std::chrono::steady_clock::now();
	try {
		call();
	} catch (...) {
		// an observer never fails what it hears of: counted, and the open, the call or the close goes on (spec 078)
		failures++;
	}
	if (ElapsedMs(started) > SLOW_CALL_MS) {
		slow++;
	}
}

void SessionNotifier::ReleaseCloseLocked(const string &session_id) {
	if (opening.count(session_id) || renewing.count(session_id)) {
		return;
	}
	auto waiting = deferred.find(session_id);
	if (waiting != deferred.end()) {
		closes.emplace_back(waiting->first, waiting->second);
		deferred.erase(waiting);
	}
}

void SessionNotifier::Opened(const SessionOpenInfo &info, const string &access_token) {
	if (!hooks) {
		return;
	}
	for (auto &observer : hooks->Observers()) {
		Tell([&] { observer->OnSessionOpen(info, access_token); });
	}
	{
		lock_guard<mutex> guard(lock);
		opening.erase(info.session_id);
		ReleaseCloseLocked(info.session_id);
	}
	Flush();
}

idx_t SessionNotifier::BeginRenewal(const string &session_id) {
	lock_guard<mutex> guard(lock);
	return renewing[session_id].given++;
}

void SessionNotifier::Renewed(const SessionOpenInfo &info, const string &access_token, idx_t turn) {
	{
		unique_lock<mutex> guard(lock);
		turned.wait(guard, [&] { return renewing[info.session_id].done == turn; });
	}
	if (hooks) {
		for (auto &observer : hooks->Observers()) {
			Tell([&] { observer->OnSessionRenewed(info, access_token); });
		}
	}
	{
		lock_guard<mutex> guard(lock);
		auto entry = renewing.find(info.session_id);
		if (++entry->second.done == entry->second.given) {
			renewing.erase(entry);
		}
		ReleaseCloseLocked(info.session_id);
	}
	turned.notify_all();
	Flush();
}

void SessionNotifier::AwaitRenewals(const string &session_id) {
	unique_lock<mutex> guard(lock);
	auto entry = renewing.find(session_id);
	if (entry == renewing.end()) {
		return;
	}
	auto given = entry->second.given;
	turned.wait(guard, [&] {
		auto now = renewing.find(session_id);
		return now == renewing.end() || now->second.done >= given;
	});
}

void SessionNotifier::QueueClose(const string &session_id, const string &reason) {
	if (!hooks) {
		return;
	}
	lock_guard<mutex> guard(lock);
	if (opening.count(session_id) || renewing.count(session_id)) {
		deferred[session_id] = reason; // its open or a renewal is being delivered: the close follows it
		return;
	}
	closes.emplace_back(session_id, reason);
}

void SessionNotifier::Flush() {
	if (!hooks) {
		return;
	}
	std::deque<std::pair<string, string>> due;
	{
		lock_guard<mutex> guard(lock);
		due.swap(closes);
	}
	if (due.empty()) {
		return;
	}
	auto observers = hooks->Observers();
	for (auto &close : due) {
		for (auto &observer : observers) {
			Tell([&] { observer->OnSessionClose(close.first, close.second); });
		}
	}
}

int64_t SessionNotifier::ObserverCount() const {
	if (refused) {
		return -1;
	}
	return hooks ? NumericCast<int64_t>(hooks->Observers().size()) : 0;
}

bool PublishStatementSession(ClientContext &context, AclSessionView view) {
	string why;
	auto state = AclConnection::Reach(context, why);
	if (!state) {
		return false;
	}
	state->Publish(std::move(view));
	return true;
}

bool PublishStatementTrace(ClientContext &context, AclStatementTrace trace) {
	string why;
	auto state = AclConnection::Reach(context, why);
	if (!state) {
		return false;
	}
	state->PublishTrace(std::move(trace));
	return true;
}

bool CurrentStatementTrace(ClientContext &context, AclStatementTrace &out) {
	auto state = context.registered_state->Get<AclConnection>(AclConnection::StateKey());
	if (!state || state->contract_magic != AclConnectionContract::MAGIC ||
	    state->contract_version != AclConnectionContract::VERSION) {
		return false;
	}
	return state->CurrentTrace(out);
}

bool WellFormedTraceparent(const string &text) {
	// 00-<32 hex>-<16 hex>-<2 hex>: lowercase hex, neither id all zeros (W3C trace context, version 00)
	if (text.size() != 55 || text.compare(0, 3, "00-") != 0 || text[35] != '-' || text[52] != '-') {
		return false;
	}
	auto hex = [&](idx_t from, idx_t count, bool nonzero) {
		bool any = false;
		for (idx_t i = from; i < from + count; i++) {
			auto c = text[i];
			if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
				return false;
			}
			any = any || c != '0';
		}
		return any || !nonzero;
	};
	return hex(3, 32, true) && hex(36, 16, true) && hex(53, 2, false);
}

string MintTraceparent(RandomEngine &random) {
	uint64_t trace_high;
	uint64_t trace_low;
	uint64_t span;
	{
		lock_guard<mutex> guard(random.lock);
		do {
			trace_high = random.NextRandomInteger64();
			trace_low = random.NextRandomInteger64();
		} while (trace_high == 0 && trace_low == 0); // W3C: an all-zero id is invalid
		do {
			span = random.NextRandomInteger64();
		} while (span == 0);
	}
	auto hex = [](uint64_t value) {
		static constexpr const char *DIGITS = "0123456789abcdef"; // lowercase, as W3C writes it
		string out(16, '0');
		for (idx_t i = 16; i > 0; i--, value >>= 4) {
			out[i - 1] = DIGITS[value & 0x0F];
		}
		return out;
	};
	return "00-" + hex(trace_high) + hex(trace_low) + "-" + hex(span) + "-00";
}

StatementTraceScope::StatementTraceScope(ClientContext &context_p, const AclStatementTrace *trace)
    : context(context_p) {
	if (trace && (!trace->traceparent.empty() || !trace->correlation_id.empty())) {
		published = PublishStatementTrace(context, *trace);
	}
}

StatementTraceScope::~StatementTraceScope() {
	if (published) {
		WithdrawStatementSession(context);
	}
}

void WithdrawStatementSession(ClientContext &context) {
	auto state = context.registered_state->Get<AclConnection>(AclConnection::StateKey());
	if (!state || state->contract_magic != AclConnectionContract::MAGIC ||
	    state->contract_version != AclConnectionContract::VERSION) {
		return; // never published here, or not ours to touch
	}
	state->Withdraw();
}

} // namespace acl
} // namespace duckdb
