// A Flight door nobody stopped does not crash the process at exit (spec 084's addendum). The process serves
// the door and leaves without acl_flight_stop - the shape that ended in `libc++abi: terminating` (SIGABRT)
// when the static registry of doors destroyed a serving thread still joinable. The scenario runs in a child
// process (this binary, `--child`), because what is judged is how that process ends.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>

using namespace duckdb;
using namespace acl_test;

namespace {

//! the child's answer when the build has no Flight door: the scenario is skipped
constexpr int NO_DOOR = 77;

//! Serve the door and leave - no acl_flight_stop
int Child(const std::string &extension) {
	DBConfig config;
	config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
	DuckDB db(nullptr, &config);
	Connection con(db);
	auto loaded = con.Query("LOAD '" + extension + "'");
	if (loaded->HasError()) {
		std::cerr << "child: " << loaded->GetError() << "\n";
		return 2;
	}
	auto door = con.Query("SELECT count(*) FROM duckdb_functions() WHERE function_name = 'acl_flight_serve'");
	if (door->HasError() || door->Collection().GetValue(0, 0).GetValue<int64_t>() == 0) {
		return NO_DOOR;
	}
	for (auto &sql : std::vector<std::string> {"ATTACH ':memory:' AS store", "SELECT acl_use_db('store','acl',true)",
	                                           "SELECT acl_flight_serve('grpc://localhost:31613')"}) {
		auto result = con.Query(sql);
		if (result->HasError()) {
			std::cerr << "child: " << sql << ": " << result->GetError() << "\n";
			return 2;
		}
	}
	return 0; // the DuckDB goes out of scope here; the door is left serving until the process ends
}

//! spec 273: the same, and then a call to the door that outlived its database
int CallAfter(const std::string &extension) {
	auto served = Child(extension);
	if (served != 0) {
		return served;
	}
	// an empty gRPC message (GetFlightInfo), and ListActions: what the door answers is in the response's headers
	auto command = std::string("printf '\\0\\0\\0\\0\\0' | curl -s -m 10 -D - -o /dev/null --http2-prior-knowledge "
	                           "-H 'content-type: application/grpc' -H 'te: trailers' --data-binary @- "
	                           "http://localhost:31613/arrow.flight.protocol.FlightService/");
	for (auto call : {"GetFlightInfo", "ListActions", "GetFlightInfo"}) {
		auto pipe = popen((command + call).c_str(), "r");
		std::string answer;
		char buffer[1024];
		while (pipe && fgets(buffer, sizeof(buffer), pipe)) {
			answer += buffer;
		}
		if (pipe) {
			pclose(pipe);
		}
		if (answer.find("grpc-status: 14") == std::string::npos ||
		    answer.find("the database is closed") == std::string::npos) {
			std::cerr << call << " answered: " << answer << "\n";
			return 3;
		}
	}
	return 0;
}

} // namespace

int main(int argc, char *argv[]) {
	if (argc > 1 && std::string(argv[1]) == "--child") {
		return Child(argc > 2 ? argv[2] : "build/release/extension/acl/acl.duckdb_extension");
	}
	if (argc > 1 && std::string(argv[1]) == "--call-after") {
		return CallAfter(argc > 2 ? argv[2] : "build/release/extension/acl/acl.duckdb_extension");
	}
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("a Flight door nobody stopped, at exit (spec 084)", [&] {
		Scenario("serve the Flight door, exit without acl_flight_stop: a clean exit", [&] {
			for (int run = 0; run < 3; run++) {
				auto status = std::system((std::string(argv[0]) + " --child '" + extension + "'").c_str());
				if (status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == NO_DOOR) {
					std::cout << "  note: no Flight door in this build, skipped\n";
					return;
				}
				bool clean = status != -1 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
				Check(clean, "run " + std::to_string(run + 1) + ": the process exited cleanly (status " +
				                 std::to_string(status) + ")");
			}
		});

		Scenario("a call to a door whose database is closed is answered so (spec 273)", [&] {
			if (std::system("curl --version 2>/dev/null | grep -q HTTP2") != 0) {
				std::cout << "  note: no curl with HTTP/2, skipped\n";
				return;
			}
			auto status = std::system((std::string(argv[0]) + " --call-after '" + extension + "'").c_str());
			auto code = status != -1 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
			Check(code == 0 || code == NO_DOOR, "UNAVAILABLE, and the process goes on (" + std::to_string(code) + ")");
		});
	});
}
