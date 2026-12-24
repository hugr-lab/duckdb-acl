// The container's memory in the load report (spec 236): what ReadContainerMemory reads of the cgroup's files, v2 and
// v1, and that no container, no limit and no file are "none" - never a share of zero.
// Build + run via `GEN=ninja make test-cpp`.

#include "acl_test_util.hpp"

#include "acl_node_load.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>

using namespace acl_test;
using duckdb::acl::ReadContainerMemory;

static void Write(const std::filesystem::path &path, const std::string &text) {
	std::filesystem::create_directories(path.parent_path());
	std::ofstream(path) << text;
}

int main(int argc, char *argv[]) {
	return RunMain("the container's memory in the load report (spec 236)", [&] {
		auto root = std::filesystem::temp_directory_path() / "acl_container_memory";
		std::filesystem::remove_all(root);
		auto read = [&](const char *name) {
			return ReadContainerMemory((root / name).string());
		};

		Write(root / "v2" / "memory.max", "10737418240\n");
		Write(root / "v2" / "memory.stat", "file 13000000\nanon 10690000000\nkernel 1\n");
		Check(read("v2").limit == 10737418240ULL, "read(v2).limit == 10737418240ULL");
		Check(read("v2").used == 10690000000ULL,
		      "read(v2).used == 10690000000ULL"); // the page cache is the kernel's to take back

		Write(root / "v2_free" / "memory.max", "max\n");
		Write(root / "v2_free" / "memory.stat", "anon 5\n");
		Check(read("v2_free").limit == 0, "read(v2_free).limit == 0");
		Check(read("v2_free").used == 0, "read(v2_free).used == 0");

		Write(root / "v1" / "memory" / "memory.limit_in_bytes", "2147483648\n");
		Write(root / "v1" / "memory" / "memory.stat", "cache 7\nrss 1\ntotal_cache 7\ntotal_rss 1500000000\n");
		Check(read("v1").limit == 2147483648ULL, "read(v1).limit == 2147483648ULL");
		Check(read("v1").used == 1500000000ULL, "read(v1).used == 1500000000ULL");

		Write(root / "v1_free" / "memory" / "memory.limit_in_bytes", "9223372036854771712\n");
		Write(root / "v1_free" / "memory" / "memory.stat", "total_rss 5\n");
		Check(read("v1_free").limit == 0, "read(v1_free).limit == 0");

		Check(read("nothing").limit == 0, "read(nothing).limit == 0");
		// the reserve: a node of 10 GiB takes nobody new from 8.5 GiB on, the cache duckdb drops left out
		duckdb::acl::ContainerMemory node;
		node.limit = 10ULL << 30;
		auto reserve = node.Reserve(0.15);
		node.used = 8703ULL << 20;
		Check(!node.Past(0, reserve), "below the reserve");
		node.used = 8705ULL << 20;
		Check(node.Past(0, reserve), "in the reserve");
		Check(!node.Past(1ULL << 30, reserve), "in it by the cache alone");
		Check(!node.Past(0, node.Reserve(0)), "no reserve: the limit itself");
		Check(!duckdb::acl::ContainerMemory().Past(0, 0), "no container");
		std::filesystem::remove_all(root);
	});
}
