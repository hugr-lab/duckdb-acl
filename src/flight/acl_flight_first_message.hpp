//===----------------------------------------------------------------------===//
// acl_flight_first_message.hpp — a call that waits for its client's first message (spec 269)
//
// A Handshake, DoPut or DoExchange holds a thread of the server from its headers on, and Arrow reads the first message
// with no bound of its own. The door ends such a call when nothing came within WAIT_SECONDS; what comes after the first
// message is the handler's to wait for.
//===----------------------------------------------------------------------===//

#pragma once

#include <grpcpp/server_context.h>
#include <grpcpp/support/server_interceptor.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

namespace duckdb {
namespace acl {

//! The calls whose first message is awaited, and the thread that ends the overdue ones
class FlightFirstMessages {
public:
	static constexpr int64_t WAIT_SECONDS = 10;

	FlightFirstMessages() : worker([this] { Run(); }) {
	}
	~FlightFirstMessages() {
		{
			std::lock_guard<std::mutex> guard(lock);
			stopping = true;
		}
		changed.notify_all();
		worker.join();
	}
	FlightFirstMessages(const FlightFirstMessages &) = delete;
	FlightFirstMessages &operator=(const FlightFirstMessages &) = delete;

	uint64_t Await(grpc::ServerContextBase &call) {
		std::lock_guard<std::mutex> guard(lock);
		auto id = next++;
		awaited.emplace(id, Call {&call, std::chrono::steady_clock::now() + std::chrono::seconds(WAIT_SECONDS)});
		if (awaited.size() == 1) {
			changed.notify_all();
		}
		return id;
	}
	//! It came, or the call is over: from here on the call is not touched
	void Forget(uint64_t id) {
		std::lock_guard<std::mutex> guard(lock);
		awaited.erase(id);
	}

private:
	struct Call {
		grpc::ServerContextBase *context;
		std::chrono::steady_clock::time_point until;
	};

	void Run() {
		std::unique_lock<std::mutex> guard(lock);
		while (!stopping) {
			if (awaited.empty()) {
				changed.wait(guard);
				continue;
			}
			// the wait is the same for all, so the first is the next one due
			auto first = awaited.begin();
			auto until = first->second.until;
			if (std::chrono::steady_clock::now() < until) {
				changed.wait_until(guard, until);
				continue;
			}
			first->second.context->TryCancel(); // alive: its interceptor forgets it before it goes
			awaited.erase(first);
		}
	}

	std::mutex lock;
	std::condition_variable changed;
	std::map<uint64_t, Call> awaited;
	uint64_t next = 0;
	bool stopping = false;
	std::thread worker; // last: it uses the rest
};

class FlightFirstMessageInterceptor : public grpc::experimental::Interceptor {
public:
	FlightFirstMessageInterceptor(std::shared_ptr<FlightFirstMessages> calls_p, grpc::ServerContextBase &call)
	    : calls(std::move(calls_p)), id(calls->Await(call)) {
	}
	~FlightFirstMessageInterceptor() override {
		Forget();
	}
	void Intercept(grpc::experimental::InterceptorBatchMethods *methods) override {
		// a cancel comes here too, from under FlightFirstMessages's lock: nothing of it is asked then
		if (methods->QueryInterceptionHookPoint(grpc::experimental::InterceptionHookPoints::POST_RECV_MESSAGE)) {
			Forget();
		}
		methods->Proceed();
	}

private:
	void Forget() {
		if (!forgotten) {
			forgotten = true;
			calls->Forget(id);
		}
	}
	std::shared_ptr<FlightFirstMessages> calls;
	uint64_t id;
	bool forgotten = false; // a call's reads come one after another, its end after them
};

class FlightFirstMessageFactory : public grpc::experimental::ServerInterceptorFactoryInterface {
public:
	explicit FlightFirstMessageFactory(std::shared_ptr<FlightFirstMessages> calls_p) : calls(std::move(calls_p)) {
	}
	grpc::experimental::Interceptor *CreateServerInterceptor(grpc::experimental::ServerRpcInfo *info) override {
		if (info->type() != grpc::experimental::ServerRpcInfo::Type::BIDI_STREAMING) {
			return nullptr; // the other calls start with their request read
		}
		return new FlightFirstMessageInterceptor(calls, *info->server_context()); // NOLINT: gRPC owns it
	}

private:
	std::shared_ptr<FlightFirstMessages> calls;
};

} // namespace acl
} // namespace duckdb
