//===----------------------------------------------------------------------===//
// acl_wait_term.cpp - spec 199: PRAGMA acl_wait_term
//
// A PRAGMA that answers a query runs where duckdb expands statements, on the calling connection's own thread -
// never a scheduler worker, which `SET threads` joins (hugr-node #6). The expansion's transaction touches the
// default database and the system catalog only: a node starts in memory and attaches its databases, so the wait
// holds nothing they checkpoint or clean up.
//===----------------------------------------------------------------------===//
#include "acl_wait_term.hpp"

#include "duckdb/common/exception.hpp"
#include "duckdb/common/string_util.hpp"
#include "duckdb/function/pragma_function.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/extension/extension_loader.hpp"

#include <atomic>
#include <chrono>
#include <thread>

#ifdef _WIN32
#include "duckdb/common/windows.hpp"
#else
#include <signal.h>
#endif

namespace duckdb {
namespace acl {
namespace {

//! set by the handler, read by the wait - lock-free, so the handler does nothing but store
std::atomic<bool> stop_asked {false};
//! one wait at a time: one signal ends one wait
std::atomic<bool> waiting {false};

#ifdef _WIN32
constexpr const char *STOP_REASON = "console";

//! no SIGTERM on Windows: the console's Ctrl-C and Ctrl-Break end the wait; a close or a shutdown terminates the
//! process as before (its handler would only delay that)
BOOL WINAPI StopOnConsole(DWORD event) {
	if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT) {
		stop_asked.store(true);
		return TRUE;
	}
	return FALSE;
}

//! the handler is the wait's alone: installed when it begins, removed when it ends
struct StopHandler {
	StopHandler() {
		SetConsoleCtrlHandler(StopOnConsole, TRUE);
	}
	~StopHandler() {
		SetConsoleCtrlHandler(StopOnConsole, FALSE);
	}
};
#else
constexpr const char *STOP_REASON = "sigterm";

void StopOnTerm(int) {
	stop_asked.store(true);
}

//! the handler is the wait's alone: installed when it begins, the previous one put back when it ends, so SIGTERM
//! outside the wait does what it did
struct StopHandler {
	StopHandler() {
		struct sigaction action {};
		action.sa_handler = StopOnTerm;
		sigemptyset(&action.sa_mask);
		sigaction(SIGTERM, &action, &previous);
	}
	~StopHandler() {
		sigaction(SIGTERM, &previous, nullptr);
	}
	struct sigaction previous {};
};
#endif

//! the slot of the one wait, given back however the wait ends
struct WaitSlot {
	WaitSlot() {
		bool expected = false;
		if (!waiting.compare_exchange_strong(expected, true)) {
			throw InvalidInputException("acl_wait_term: another statement of this process is waiting - one signal "
			                            "ends one wait");
		}
	}
	~WaitSlot() {
		waiting.store(false);
	}
};

string WaitTerm(ClientContext &context, const FunctionParameters &) {
	WaitSlot slot;
	stop_asked.store(false);
	StopHandler handler;
	while (!stop_asked.load()) {
		// Ctrl-C in the CLI interrupts the statement: it ends as an interrupted statement does
		context.BlockingInterruptCheck();
		std::this_thread::sleep_for(std::chrono::milliseconds(100));
	}
	return StringUtil::Format("SELECT '%s' AS ended", STOP_REASON);
}

} // namespace

void RegisterAclWaitTerm(ExtensionLoader &loader) {
	loader.RegisterFunction(PragmaFunction::PragmaStatement(Identifier("acl_wait_term"), WaitTerm));
}

} // namespace acl
} // namespace duckdb
