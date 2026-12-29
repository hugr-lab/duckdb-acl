// PRAGMA acl_wait_term (spec 199): a node's file ends by waiting until the process is asked to stop. SIGTERM ends the
// wait and the rest of the file runs; outside the wait SIGTERM does what it did; Ctrl-C (an interrupt) ends it as an
// interrupted statement; one wait at a time; and the wait holds nothing an attached database checkpoints.
// The signal scenarios run in a child process (this binary, `--child <mode>`), because what is judged is the process.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_clock.hpp"
#include "acl_test_util.hpp"

#include <chrono>
#include <csignal>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

using namespace duckdb;
using namespace acl_test;

namespace {

//! The wait is there once its handler is
bool TermIsCaught() {
	struct sigaction now {};
	return sigaction(SIGTERM, nullptr, &now) == 0 && now.sa_handler != SIG_DFL;
}

void Say(const std::string &line) {
	std::cout << line << "\n" << std::flush; // the parent reads it while the child waits
}

//! wait, then the rest: `wait` answers and runs a statement after it; `sleep` sleeps after the wait instead
int Child(const std::string &mode, const std::string &extension) {
	DBConfig config;
	config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
	DuckDB db(nullptr, &config);
	Connection con(db);
	if (con.Query("LOAD '" + extension + "'")->HasError()) {
		return 2;
	}
	std::thread announce([] {
		if (Eventually(TermIsCaught)) {
			Say("waiting");
		}
	});
	auto ended = con.Query("PRAGMA acl_wait_term");
	announce.join();
	if (ended->HasError()) {
		Say("error=" + ended->GetError());
		return 3;
	}
	Say("ended=" + ended->Collection().GetValue(0, 0).ToString());
	if (mode == "sleep") {
		Say("sleeping");
		std::this_thread::sleep_for(std::chrono::seconds(10));
		Say("woke");
		return 0;
	}
	auto after = con.Query("SELECT 'after' AS marker");
	Say(after->HasError() ? "error" : after->Collection().GetValue(0, 0).ToString());
	return 0;
}

struct ChildRun {
	pid_t pid = -1;
	FILE *out = nullptr;
	std::string seen;

	//! read the child's lines until one equals `line` (false at its end)
	bool ReadUntil(const std::string &line) {
		char buffer[4096];
		while (fgets(buffer, sizeof(buffer), out)) {
			std::string text(buffer);
			seen += text;
			if (!text.empty() && text.back() == '\n') {
				text.pop_back();
			}
			if (text == line) {
				return true;
			}
		}
		return false;
	}
	int Finish() {
		char buffer[4096];
		while (fgets(buffer, sizeof(buffer), out)) {
			seen += buffer;
		}
		fclose(out);
		int status = 0;
		waitpid(pid, &status, 0);
		return status;
	}
};

ChildRun Spawn(const char *self, const std::string &mode, const std::string &extension) {
	int fds[2];
	ChildRun run;
	if (pipe(fds) != 0) {
		return run;
	}
	run.pid = fork();
	if (run.pid == 0) {
		dup2(fds[1], STDOUT_FILENO);
		close(fds[0]);
		close(fds[1]);
		execl(self, self, "--child", mode.c_str(), extension.c_str(), static_cast<char *>(nullptr));
		_exit(127);
	}
	close(fds[1]);
	run.out = fdopen(fds[0], "r");
	return run;
}

int64_t FileSize(const std::string &path) {
	std::ifstream file(path, std::ios::binary | std::ios::ate);
	return file.good() ? static_cast<int64_t>(file.tellg()) : 0;
}

} // namespace

int main(int argc, char *argv[]) {
	if (argc > 2 && std::string(argv[1]) == "--child") {
		return Child(argv[2], argc > 3 ? argv[3] : "build/release/extension/acl/acl.duckdb_extension");
	}
	std::string extension = argc > 1 ? argv[1] : "build/release/extension/acl/acl.duckdb_extension";
	return RunMain("PRAGMA acl_wait_term (spec 199)", [&] {
		Scenario("SIGTERM ends the wait: it answers sigterm, the rest runs, the process exits 0", [&] {
			auto run = Spawn(argv[0], "wait", extension);
			Check(run.ReadUntil("waiting"), "the child loaded acl and waits: " + run.seen);
			kill(run.pid, SIGTERM);
			auto status = run.Finish();
			Check(run.seen.find("ended=sigterm") != std::string::npos, "the wait answered sigterm: " + run.seen);
			Check(run.seen.find("after") != std::string::npos, "the statement after it ran: " + run.seen);
			Check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "exit 0 (status " + std::to_string(status) + ")");
		});

		Scenario("outside the wait SIGTERM does what it did: the handler was put back", [&] {
			auto run = Spawn(argv[0], "sleep", extension);
			Check(run.ReadUntil("waiting"), "the child loaded acl and waits: " + run.seen);
			kill(run.pid, SIGTERM);
			Check(run.ReadUntil("sleeping"), "the wait ended: " + run.seen);
			kill(run.pid, SIGTERM);
			auto status = run.Finish();
			Check(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM,
			      "the second SIGTERM terminated the process (status " + std::to_string(status) + ")");
			Check(run.seen.find("woke") == std::string::npos, "it never woke from its sleep: " + run.seen);
		});

		DBConfig config;
		config.SetOptionByName("allow_unsigned_extensions", Value::BOOLEAN(true));
		DuckDB db(nullptr, &config);
		Connection con(db);
		Check(!con.Query("LOAD '" + extension + "'")->HasError(), "acl loads");

		Scenario("Ctrl-C (an interrupt) ends the wait as an interrupted statement", [&] {
			Connection waiter(db);
			std::string error;
			std::thread thread([&] {
				auto result = waiter.Query("PRAGMA acl_wait_term");
				error = result->HasError() ? result->GetError() : "no error";
			});
			Check(Eventually(TermIsCaught), "it waits");
			waiter.Interrupt();
			thread.join();
			Check(error.find("Interrupted") != std::string::npos, "the wait was interrupted: " + error);
		});

		Scenario("one wait at a time; the wait holds nothing an attached database checkpoints", [&] {
			Connection waiter(db);
			std::string ended;
			std::thread thread([&] {
				auto result = waiter.Query("PRAGMA acl_wait_term");
				ended = result->HasError() ? result->GetError() : result->Collection().GetValue(0, 0).ToString();
			});
			Check(Eventually(TermIsCaught), "it waits");

			Connection other(db);
			Exec(other, "SET max_execution_time = 3000"); // a wait it should not get ends here, never hangs the test
			auto second = other.Query("PRAGMA acl_wait_term");
			Check(second->HasError() && second->GetError().find("another statement") != std::string::npos,
			      "a second wait is refused: " + (second->HasError() ? second->GetError() : string("it waited")));
			Exec(other, "RESET max_execution_time");

			auto file =
			    (std::filesystem::temp_directory_path() / ("acl_wait_term_" + std::to_string(getpid()) + ".duckdb"))
			        .string();
			std::remove(file.c_str());
			std::remove((file + ".wal").c_str());
			Exec(other, "SET checkpoint_threshold = '1KB'");
			Exec(other, "ATTACH '" + file + "' AS f");
			Exec(other, "CREATE TABLE f.t AS SELECT range AS i, range::VARCHAR AS s FROM range(10000)");
			Exec(other, "CHECKPOINT f");
			// the control: a transaction open on f keeps an updating commit from checkpointing
			Connection reader(db);
			Exec(reader, "BEGIN");
			Exec(reader, "SELECT count(*) FROM f.t");
			Exec(other, "UPDATE f.t SET s = s || 'x'");
			Check(FileSize(file + ".wal") > 0, "with a transaction open on f, the update's commit kept its WAL");
			Exec(reader, "COMMIT");
			Exec(other, "CHECKPOINT f");
			// the subject: only the wait is open - on the default database, not on f
			Exec(other, "UPDATE f.t SET s = s || 'y'");
			Check(FileSize(file + ".wal") == 0, "while the wait waits, the update's commit checkpointed f (WAL " +
			                                        std::to_string(FileSize(file + ".wal")) + " bytes)");
			Exec(other, "DETACH f");
			Exec(other, "RESET checkpoint_threshold");

			raise(SIGTERM); // the wait's handler takes it
			thread.join();
			Check(ended == "sigterm", "the wait ended by the signal: " + ended);
			std::remove(file.c_str());
			std::remove((file + ".wal").c_str());
		});
	});
}
