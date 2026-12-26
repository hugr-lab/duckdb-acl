//===----------------------------------------------------------------------===//
// acl_interrupt.hpp — a statement acl runs on a connection of its own for a client's: the client's interrupt reaches it
//===----------------------------------------------------------------------===//

#pragma once

#include "duckdb/main/client_context.hpp"

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace duckdb {
namespace acl {

//! While it lives, an interrupt of `caller` interrupts `call`. The caller outlives it
class InterruptCarrier {
public:
	InterruptCarrier(ClientContext &caller, shared_ptr<ClientContext> call) {
		watcher = std::thread([this, &caller, call] {
			std::unique_lock<std::mutex> guard(lock);
			while (!disarmed) {
				if (caller.IsInterrupted()) {
					call->Interrupt();
					return;
				}
				wake.wait_for(guard, std::chrono::milliseconds(20));
			}
		});
	}
	void Disarm() {
		{
			std::lock_guard<std::mutex> guard(lock);
			disarmed = true;
		}
		wake.notify_all();
		if (watcher.joinable() && watcher.get_id() != std::this_thread::get_id()) {
			watcher.join();
		}
	}
	~InterruptCarrier() {
		Disarm();
	}

private:
	std::mutex lock;
	std::condition_variable wake;
	bool disarmed = false;
	std::thread watcher;
};

} // namespace acl
} // namespace duckdb
