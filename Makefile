PROJ_DIR := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))

# Configuration of extension
EXT_NAME=acl
EXT_CONFIG=${PROJ_DIR}extension_config.cmake

# Local integration-test environment config (specs/005); see .env.example
-include .env

# Integration builds (ACL_INTEGRATION=1) add the source scanners, and ACL_QUACK=1 adds the quack
# extension the door is tested against. Their build dependencies come from
# vcpkg, like every duckdb extension: the merged-manifest step collects the vcpkg.json of each loaded
# extension (libpq/openssl from duckdb-postgres, roaring from ducklake, ...), so nothing is listed
# here by hand. Bootstrap once with `make vcpkg-setup`, or point VCPKG_TOOLCHAIN_PATH at an existing
# vcpkg checkout.
#
# The Flight SQL door is part of the extension, not an option - it is what a client with an ADBC or
# JDBC driver connects to, and it ships through community-extensions like any other feature. So Arrow
# is an ordinary dependency and every build installs it, the way `airport` does.
#
# ACL_NO_FLIGHT=1 is the way out, for a fast local loop: it drops the door *and* the vcpkg step with
# it, since nothing else in a plain build needs vcpkg.
ifeq ($(ACL_NO_FLIGHT),)
ACL_NEEDS_VCPKG := 1
endif
ifneq ($(or $(ACL_INTEGRATION),$(ACL_QUACK),$(ACL_INTEGRATION_ICEBERG)),)
ACL_NEEDS_VCPKG := 1
endif
ifneq ($(ACL_NEEDS_VCPKG),)
USE_MERGED_VCPKG_MANIFEST := 1
VCPKG_TOOLCHAIN_PATH ?= $(PROJ_DIR)vcpkg/scripts/buildsystems/vcpkg.cmake
GOALS := $(if $(MAKECMDGOALS),$(MAKECMDGOALS),all)
# Only the goals that actually configure cmake need a toolchain, and naming those is a short, closed
# list. The guard used to name the exceptions instead, and that list was wrong twice in one day: the
# distribution workflow runs `make set_duckdb_version` in its checkout phase and `make configure_ci`
# (a documented no-op in extension-ci-tools) in its setup phase, both before any vcpkg exists - and on
# linux one never exists beside the source at all, because the build runs inside a container carrying
# its own. An $(error) at parse time failed the build on both. What needs vcpkg is ours to enumerate;
# what does not is somebody else's list, and it grows without telling us (specs/045).
ACL_VCPKG_GOALS := all release debug reldebug relassert wasm_mvp wasm_eh wasm_threads
ifeq ($(wildcard $(VCPKG_TOOLCHAIN_PATH)),)
ifneq ($(filter $(ACL_VCPKG_GOALS),$(GOALS)),)
$(error this build needs vcpkg: run 'make vcpkg-setup' first, or set VCPKG_TOOLCHAIN_PATH)
endif
endif
endif

# Include the Makefile from extension-ci-tools
# Spec 133: extension-ci-tools a90d6d4 (2026-10-15) hands the distribution build a prebuilt static duckdb
# (DUCKDB_PREBUILT_LIBRARY / _EXTENSIONS). That leaves no libduckdb to link test-cpp against, and the distribution
# build is the only place it runs on Windows and macOS. acl builds duckdb from the pinned source as before.
override DUCKDB_PREBUILT_LIBRARY :=
override DUCKDB_PREBUILT_EXTENSIONS :=
include extension-ci-tools/makefiles/duckdb_extension.Makefile

# --- Standalone C++ invariant tests (specs/002-cpp-invariant-tests) ---------
# Style of hugr-lab/mssql-extension: each test/cpp/test_*.cpp is its own program built from the
# already-compiled release tree. Uses the release build, so run with the same generator as the main
# build (GEN=ninja make test-cpp).

TEST_CPP_SOURCES := $(wildcard test/cpp/test_*.cpp)

# match the release archives (-O2 -DNDEBUG), so D_ASSERT is compiled out of the test TUs too.
# SANITIZE=1 (release plan 3.1) builds them under ASan+UBSan instead - -O1 with frame pointers, no
# -DNDEBUG so the asserts ARE the checks, first report fatal - into their own directory so the two
# flavours never share a stale binary. The binaries link the uninstrumented release libduckdb, which
# is fine: the instrumented executable puts the sanitizer runtime first. LSan stays off: libduckdb's
# static initialisers hold allocations for the process lifetime and would report as leaks.
# Linux only in practice: on current macOS (Darwin 25.6 observed, 25.5 in mssql-extension's notes)
# an ASan-instrumented binary hangs at process init before main - so CI's linux job is where this
# runs, and a dev box on macOS gets the plain flavour.
ifeq ($(SANITIZE),1)
TEST_CPP_FLAGS := -std=c++17 -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -pthread \
	-DDUCKDB_EXT_COMMON_OIDC_NAMESPACE=acl
TEST_CPP_DIR := build/test-sanitized
TEST_CPP_RUN_ENV := ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1
else
TEST_CPP_FLAGS := -std=c++17 -O2 -DNDEBUG -pthread -DDUCKDB_EXT_COMMON_OIDC_NAMESPACE=acl
TEST_CPP_DIR := build/test
TEST_CPP_RUN_ENV :=
endif
# after the flavour is chosen: `:=` expands TEST_CPP_DIR here and now
TEST_CPP_BINS := $(patsubst test/cpp/%.cpp,$(TEST_CPP_DIR)/%,$(TEST_CPP_SOURCES))
# `src/include` so a test can reach a seam the extension exposes to itself - spec 046's catalog
# statement composition is a free function, and checking the text it produces needs its header.
# utf8proc for the PEG parser's headers (spec 132's grammar extension: its transform sees a ParseResult).
TEST_CPP_INCLUDES := -I duckdb/src/include -I duckdb/third_party/fmt/include -I src/include \
	-I src/quack_embed/include \
	-I duckdb-ext-common/contracts -I duckdb-ext-common/oidc/include \
	-I duckdb/third_party/httplib -I duckdb/third_party/yyjson/include \
	-I duckdb/third_party/utf8proc/include

# Link against the shared libduckdb, exactly like duckdb's own unittest: it already carries the
# statically linked extensions (acl, core_functions, ... and the scanners of an integration build)
# together with their resolved third-party dependencies, so the link line never has to track them.
ifeq ($(shell uname -s),Darwin)
TEST_CPP_DUCKDB_LIB := build/release/src/libduckdb.dylib
else
TEST_CPP_DUCKDB_LIB := build/release/src/libduckdb.so
endif
TEST_CPP_LINK = -L build/release/src -lduckdb -Wl,-rpath,$(abspath build/release/src)

# A test may need one of the extension's own translation units compiled into it. The extension's
# internals are not exported from libduckdb, and widening their visibility so a test could reach them
# would be the wrong way round - the test links the source instead. (spec 046)
$(TEST_CPP_DIR)/test_acl_catalog_rpc: src/acl_catalog_rpc.cpp
$(TEST_CPP_DIR)/test_acl_catalog_rpc: TEST_CPP_EXTRA := src/acl_catalog_rpc.cpp

# spec 095: the identity model's decisions are a translation unit of their own, compiled into their test
$(TEST_CPP_DIR)/test_acl_identity_routing: src/acl_identity.cpp src/include/acl_identity.hpp
$(TEST_CPP_DIR)/test_acl_identity_routing: TEST_CPP_EXTRA := src/acl_identity.cpp duckdb/third_party/yyjson/yyjson.cpp

# spec 135: the session-state cookie's codec is its own translation unit, with the bundled yyjson
$(TEST_CPP_DIR)/test_acl_session_state: src/acl_session_state.cpp src/include/acl_session_state.hpp
$(TEST_CPP_DIR)/test_acl_session_state: TEST_CPP_EXTRA := src/acl_session_state.cpp duckdb/third_party/yyjson/yyjson.cpp

# spec 229: the session notifier's turns, run without a door
$(TEST_CPP_DIR)/test_acl_session_renewed: src/acl_session_hooks.cpp src/include/acl_session_hooks.hpp
$(TEST_CPP_DIR)/test_acl_session_renewed: TEST_CPP_EXTRA := src/acl_session_hooks.cpp

# spec 250: the door's contract is a header of the tsql submodule
$(TEST_CPP_DIR)/test_acl_tds_sign_in: third_party/tsql/src/include/tds_platform.hpp
$(TEST_CPP_DIR)/test_acl_tds_sign_in: TEST_CPP_EXTRA := -I third_party/tsql/src/include

# specs 150 4e / 195: the list readers and duckdb's tokens, run beside duckdb's parser
$(TEST_CPP_DIR)/test_acl_list_items: src/acl_list_items.cpp src/include/acl_list_items.hpp
$(TEST_CPP_DIR)/test_acl_list_items: TEST_CPP_EXTRA := src/acl_list_items.cpp

# spec 192: the threads that check a password, compiled in
$(TEST_CPP_DIR)/test_acl_sign_in_limits: src/acl_sign_in_limits.cpp src/include/acl_sign_in_limits.hpp
$(TEST_CPP_DIR)/test_acl_sign_in_limits: TEST_CPP_EXTRA := src/acl_sign_in_limits.cpp

# spec 247: what a plan asks of the memory, read off plans made from SQL
$(TEST_CPP_DIR)/test_acl_memory_line: src/acl_memory_ask.cpp src/include/acl_memory_ask.hpp src/include/acl_memory_line.hpp
$(TEST_CPP_DIR)/test_acl_memory_line: TEST_CPP_EXTRA := src/acl_memory_ask.cpp

# spec 107: the lineage walker is its own translation unit, run over plans bound from SQL
$(TEST_CPP_DIR)/test_acl_lineage_walker: src/acl_lineage_walker.cpp src/include/acl_lineage_walker.hpp
$(TEST_CPP_DIR)/test_acl_lineage_walker: TEST_CPP_EXTRA := src/acl_lineage_walker.cpp

# the OIDC core lives in duckdb-ext-common (spec 076) and its own test runs there; the embedded-door
# test drives discovery through the core's HttpGet (spec 063), so it compiles the module from the
# submodule - under our namespace - plus the bundled yyjson, the way the extension does
OIDC_CORE := duckdb-ext-common/oidc/src/oidc_core.cpp duckdb-ext-common/oidc/include/oidc_core.hpp
$(TEST_CPP_DIR)/test_acl_quack_embed: $(OIDC_CORE) src/oidc/acl_quack_auth.cpp src/include/acl_quack_auth.hpp
$(TEST_CPP_DIR)/test_acl_quack_embed: TEST_CPP_EXTRA := duckdb-ext-common/oidc/src/oidc_core.cpp src/oidc/acl_quack_auth.cpp \
	duckdb/third_party/yyjson/yyjson.cpp

# spec 245: a load's batch is read by code the library keeps to itself, so the test compiles it with quack's message code
QUACK_LOAD := src/quack_embed/acl_quack_load.cpp src/quack_embed/acl_quack_batch.cpp \
	third_party/quack/src/quack_message.cpp third_party/quack/src/serialize_quack_message.cpp
$(TEST_CPP_DIR)/test_acl_quack_load: $(QUACK_LOAD) src/quack_embed/include/acl_quack_load.hpp \
	src/quack_embed/include/acl_quack_wire.hpp src/include/acl_value_check.hpp
# spec 266: with simdutf when the build took it from vcpkg, as the extension itself is built
TEST_CPP_SIMDUTF := $(firstword $(wildcard build/release/vcpkg_installed/*/lib/libsimdutf.a))
$(TEST_CPP_DIR)/test_acl_quack_load: TEST_CPP_EXTRA := -I third_party/quack/src/include $(QUACK_LOAD) \
	$(if $(TEST_CPP_SIMDUTF),-DACL_TSQL_ENABLED -isystem $(dir $(TEST_CPP_SIMDUTF))../include $(TEST_CPP_SIMDUTF))

# spec 225: the cluster-issuer test serves https itself, with the OpenSSL the build took from vcpkg. A tree without it
# (no Flight door) still compiles the test, which then checks the refusal alone
TEST_CPP_OPENSSL := $(patsubst %/lib/libssl.a,%,$(firstword $(wildcard build/release/vcpkg_installed/*/lib/libssl.a)))
ifneq ($(TEST_CPP_OPENSSL),)
$(TEST_CPP_DIR)/test_acl_cluster_issuer: TEST_CPP_EXTRA := -DACL_TEST_OPENSSL -I $(TEST_CPP_OPENSSL)/include \
	$(TEST_CPP_OPENSSL)/lib/libssl.a $(TEST_CPP_OPENSSL)/lib/libcrypto.a \
	$(if $(filter Darwin,$(shell uname -s)),-framework CoreFoundation -framework Security,-ldl)
endif

$(TEST_CPP_DIR)/%: test/cpp/%.cpp test/cpp/acl_test_util.hpp $(TEST_CPP_DUCKDB_LIB)
	@mkdir -p $(TEST_CPP_DIR)
	$(CXX) $(TEST_CPP_FLAGS) $(TEST_CPP_INCLUDES) $< $(TEST_CPP_EXTRA) $(TEST_CPP_LINK) -o $@

# Deliberately NOT depending on `release`: in the distribution CI the build runs inside a docker
# container and the tests on the host, so re-triggering cmake against the container-made cache fails
# on the path change. Guard on the built library instead (mssql-extension does the same).
.PHONY: test-cpp test-cpp-run
test-cpp:
	@test -f $(TEST_CPP_DUCKDB_LIB) || { \
		echo "test-cpp: $(TEST_CPP_DUCKDB_LIB) missing - run 'GEN=ninja make' first" >&2; exit 1; }
	@$(MAKE) --no-print-directory test-cpp-run

test-cpp-run: $(TEST_CPP_BINS)
	@test -n "$(TEST_CPP_BINS)" || { echo "test-cpp: no test/cpp/test_*.cpp sources found" >&2; exit 1; }
	@fail=0; out=$$(mktemp); \
	for b in $(TEST_CPP_BINS); do \
		if $(TEST_CPP_RUN_ENV) $$b >$$out 2>&1; then echo "  PASS $$(basename $$b)"; \
		else echo "  FAIL $$(basename $$b)"; cat $$out; fail=1; fi; \
	done; \
	rm -f $$out; \
	exit $$fail

# CI runs `make test_release` (extension-ci-tools); chain the C++ tests into it on the platforms
# that can build and run them (not Windows, not wasm cross-builds).
#
# On linux the distribution build runs `make test_release` twice against the same mounted tree: once
# inside the container that built it, then again on the host. The second run is theirs to make - it
# exercises the extension outside the container - but our C++ binaries cannot join it. They were
# linked in the container with an rpath naming a container path, and the tree they would have to
# relink into belongs to root. So the container's run is the one that counts, and LINUX_CI_IN_DOCKER=0
# (which is set only for that host pass) means step aside.
ifneq ($(OS),Windows_NT)
ifeq ($(findstring wasm,$(DUCKDB_PLATFORM)),)
ifneq ($(LINUX_CI_IN_DOCKER),0)
test_release: test-cpp
endif
endif
endif

# --- Integration environment (specs/005-integration-env) --------------------
# Real databases in docker (postgres, mysql, sqlserver) + DuckLake on the postgres catalog.
# Copy .env.example to .env first. Scenarios live in test/sql/integration/ and skip themselves
# when their scanner or DSN is absent (require / require-env).

ACL_PG_HOST ?= localhost
ACL_PG_PORT ?= 6432
ACL_PG_USER ?= acl
ACL_PG_PASS ?= aclpass
ACL_PG_DB ?= acltest
ACL_DUCKLAKE_CATALOG_DB ?= ducklake_catalog
ACL_MYSQL_HOST ?= localhost
ACL_MYSQL_PORT ?= 6433
ACL_MYSQL_USER ?= acl
ACL_MYSQL_PASS ?= aclpass
ACL_MYSQL_DB ?= acltest
ACL_MSSQL_HOST ?= localhost
ACL_MSSQL_PORT ?= 6434
ACL_ICEBERG_PORT ?= 6435
ACL_ICEBERG_S3_PORT ?= 6436
ACL_ICEBERG_S3_KEY ?= admin
ACL_ICEBERG_S3_SECRET ?= password
ACL_MSSQL_USER ?= sa
ACL_MSSQL_PASS ?= TestPassword1
ACL_MSSQL_DB ?= acltest

# -p matches the `name:` in the compose file: belt and braces, so no invocation can pick up the
# directory-derived project name and adopt an unrelated project's containers (spec 033)
DOCKER_COMPOSE := docker compose -p duckdb-acl -f docker/docker-compose.yml

.PHONY: docker-up docker-up-iceberg docker-down docker-status test-integration test-e2e
# --wait would treat the one-shot sqlserver-init container as a failure; wait on the servers, then
# run the init separately (it only starts once sqlserver is healthy anyway)
docker-up:
	$(DOCKER_COMPOSE) up -d --wait postgres mysql sqlserver
	$(DOCKER_COMPOSE) up -d sqlserver-init

# spec 209: the Iceberg REST catalog and its S3 store, apart: only the iceberg build reads them
docker-up-iceberg:
	$(DOCKER_COMPOSE) up -d iceberg-s3 iceberg-rest

docker-down:
	$(DOCKER_COMPOSE) down

docker-status:
	$(DOCKER_COMPOSE) ps

# Runs the integration scenarios against the docker databases. Needs an integration build first:
#   ACL_INTEGRATION=1 GEN=ninja make
test-integration:
	@test -x build/release/test/unittest || { \
		echo "test-integration: no unittest binary - run 'ACL_INTEGRATION=1 GEN=ninja make' first" >&2; exit 1; }
	ACL_PG_DSN="dbname=$(ACL_PG_DB) user=$(ACL_PG_USER) password=$(ACL_PG_PASS) host=$(ACL_PG_HOST) port=$(ACL_PG_PORT)" \
	ACL_DUCKLAKE_DSN="ducklake:postgres:dbname=$(ACL_DUCKLAKE_CATALOG_DB) user=$(ACL_PG_USER) password=$(ACL_PG_PASS) host=$(ACL_PG_HOST) port=$(ACL_PG_PORT)" \
	ACL_MYSQL_DSN="host=$(ACL_MYSQL_HOST) port=$(ACL_MYSQL_PORT) user=$(ACL_MYSQL_USER) passwd=$(ACL_MYSQL_PASS) db=$(ACL_MYSQL_DB)" \
	ACL_MSSQL_DSN="Server=$(ACL_MSSQL_HOST),$(ACL_MSSQL_PORT);Database=$(ACL_MSSQL_DB);User Id=$(ACL_MSSQL_USER);Password=$(ACL_MSSQL_PASS);TrustServerCertificate=true" \
	ACL_ICEBERG_ENDPOINT="http://localhost:$(ACL_ICEBERG_PORT)" ACL_ICEBERG_S3_ENDPOINT="localhost:$(ACL_ICEBERG_S3_PORT)" \
	ACL_ICEBERG_S3_KEY="$(ACL_ICEBERG_S3_KEY)" ACL_ICEBERG_S3_SECRET="$(ACL_ICEBERG_S3_SECRET)" \
	build/release/test/unittest "test/sql/integration/*"

# The Flight SQL door's dependency check (specs/045): does the built extension carry everything it
# needs, or did it pick something up from the machine? Run it after a build with the door in (the
# default; ACL_NO_FLIGHT=1 leaves it out) - it is the only thing standing between us and an artifact
# that works here and nowhere else.
.PHONY: check-flight-deps test-flight
check-flight-deps:
	./scripts/check_flight_deps.sh

# The e2e scripts read the CLI's own output. In an agent's shell the CLI switches to its agent output mode (duckdb's
# shell.cpp lists the markers: AI_AGENT, AGENT, CLAUDECODE, CODEX_*, CURSOR_AGENT, GEMINI_CLI, COPILOT_*), whose layout
# none of them parses - at the f702a1f pin (spec 128) the Flight door's last check and the door e2e's probes stopped
# matching. None of them is passed on to a recipe here
unexport AI_AGENT AGENT CLAUDECODE CODEX_CI CODEX_SANDBOX CODEX_THREAD_ID CURSOR_AGENT GEMINI_CLI COPILOT_AGENT \
	COPILOT_CLI COPILOT_AGENT_SESSION_ID

# The Flight SQL door end to end (specs/045): one duckdb serves, a third-party pyarrow client reads its
# own slice through it. Needs a build with the door in (GEN=ninja make, without ACL_NO_FLIGHT=1) and
# pyarrow; skips itself, saying why, when either is missing.
test-flight:
	test/e2e/flight/run.sh
	test/e2e/flight/adbc.sh
	test/e2e/flight/tls.sh
	test/e2e/flight/certificate_reload.sh
	test/e2e/flight/auth.sh
	test/e2e/flight/ca_bundle.sh
	test/e2e/flight/drain.sh
	test/e2e/flight/stream.sh
	test/e2e/flight/prepared.sh
	test/e2e/flight/checked.sh
	test/e2e/flight/admin.sh

# The TDS door end to end (specs/250): Microsoft's ODBC driver and FreeTDS. Skips itself without the door or the
# clients of test/e2e/tds/requirements.txt
.PHONY: test-tds
test-tds:
	test/e2e/tds/run.sh
	test/e2e/tds/memory.sh
	test/e2e/tds/certificate.sh

# --- libFuzzer over the OIDC core's parsers (release plan 3.6) -----------------------------------
# The bytes an IdP or a door answers are the node's pre-authentication network input. The module
# takes nothing from duckdb but its bundled httplib and yyjson (spec 060), so the target is one TU
# plus the bundled yyjson and test/fuzz/fuzz_quack_auth_parse.cpp, under -fsanitize=fuzzer,address,undefined
# - clang only. It links the built libduckdb for the few helpers httplib itself reaches for (re2);
# like the sanitized C++ tests, the instrumented executable puts the sanitizer runtime first.
# FUZZ_SECONDS bounds the run; the seed corpus in test/fuzz/corpus grows in place. CI runs it on
# every PR after the build (the linux job).
FUZZ_SECONDS ?= 30
# clang-tidy over our own sources with the repo's config (duckdb's .clang-tidy, symlinked), read
# through the compile database a build leaves in build/release. Needs LLVM's clang-tidy (brew's is
# fine: `brew install llvm`); on macOS the SDK path must be handed over, or every <system> header is
# "not found". Findings in duckdb's and arrow's headers are not ours and are filtered out.
LLVM_BIN ?= $(shell ls -d /opt/homebrew/opt/llvm/bin 2>/dev/null || echo /usr/bin)
TIDY_SOURCES := $(wildcard src/*.cpp src/flight/*.cpp src/oidc/*.cpp src/tds/*.cpp) src/quack_embed/acl_quack_door.cpp
TIDY_SYSROOT := $(shell xcrun --show-sdk-path 2>/dev/null)
.PHONY: tidy
tidy:
	@test -f build/release/compile_commands.json || { echo "tidy: no compile database - run 'GEN=ninja make' first" >&2; exit 1; }
	@$(LLVM_BIN)/run-clang-tidy -clang-tidy-binary $(LLVM_BIN)/clang-tidy -p build/release -quiet \
		-header-filter='.*/duckdb-acl/src/include/.*' \
		$(if $(TIDY_SYSROOT),-extra-arg=-isysroot -extra-arg=$(TIDY_SYSROOT),) \
		$(abspath $(TIDY_SOURCES)) 2>/dev/null \
		| grep -E '^$(CURDIR)/src/[^ ]+:[0-9]+:[0-9]+: (warning|error)' | sort -u \
		| sed 's|^$(CURDIR)/||' ; true

.PHONY: fuzz-oidc
fuzz-oidc:
	@test -f $(TEST_CPP_DUCKDB_LIB) || { \
		echo "fuzz-oidc: $(TEST_CPP_DUCKDB_LIB) missing - run 'GEN=ninja make' first" >&2; exit 1; }
	@mkdir -p build/fuzz
	$(CXX) -std=c++17 -g -O1 -pthread -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all \
		-DDUCKDB_EXT_COMMON_OIDC_NAMESPACE=acl \
		-I src/include -I duckdb/src/include -I duckdb/third_party/fmt/include \
		-I duckdb-ext-common/oidc/include -I duckdb/third_party/httplib -I duckdb/third_party/yyjson/include \
		test/fuzz/fuzz_quack_auth_parse.cpp src/oidc/acl_quack_auth.cpp duckdb-ext-common/oidc/src/oidc_core.cpp \
		duckdb/third_party/yyjson/yyjson.cpp \
		$(TEST_CPP_LINK) -o build/fuzz/fuzz_quack_auth_parse
	build/fuzz/fuzz_quack_auth_parse -max_total_time=$(FUZZ_SECONDS) -max_len=4096 -print_final_stats=1 test/fuzz/corpus

# The live-validation node (spec 057): one seeded server for real client tools, held until Ctrl+C.
# The VS Code tasks in .vscode/tasks.json run the same commands.
.PHONY: serve-flight serve-quack serve-live
serve-flight:
	test/live/serve.sh flight
serve-quack:
	test/live/serve.sh quack
serve-live:
	test/live/serve.sh all

# The door end-to-end (specs/043): a served instance with real sources and several client processes.
# Needs the same docker databases plus a quack build:
#   ACL_INTEGRATION=1 ACL_QUACK=1 GEN=ninja make      (add ACL_INTEGRATION_MSSQL=1 for the mssql leg)
# Each source is a leg that skips itself, with the reason, when it cannot run - and the run fails if
# no leg ran at all, so "everything skipped" can never read as a pass.
test-e2e:
	ACL_PG_DSN="dbname=$(ACL_PG_DB) user=$(ACL_PG_USER) password=$(ACL_PG_PASS) host=$(ACL_PG_HOST) port=$(ACL_PG_PORT)" \
	ACL_DUCKLAKE_DSN="ducklake:postgres:dbname=$(ACL_DUCKLAKE_CATALOG_DB) user=$(ACL_PG_USER) password=$(ACL_PG_PASS) host=$(ACL_PG_HOST) port=$(ACL_PG_PORT)" \
	ACL_MSSQL_DSN="Server=$(ACL_MSSQL_HOST),$(ACL_MSSQL_PORT);Database=$(ACL_MSSQL_DB);User Id=$(ACL_MSSQL_USER);Password=$(ACL_MSSQL_PASS);TrustServerCertificate=true" \
	test/e2e/door/run.sh
	ACL_MSSQL_DSN="Server=$(ACL_MSSQL_HOST),$(ACL_MSSQL_PORT);Database=$(ACL_MSSQL_DB);User Id=$(ACL_MSSQL_USER);Password=$(ACL_MSSQL_PASS);TrustServerCertificate=true" \
	test/e2e/door/types.sh

# --- The managed policy schema (spec 034) ---------------------------------
# schema/policy_schema.sql is the source of truth; everything else is rendered from it, so what an
# operator applies by hand and what the extension creates are the same statements.
.PHONY: schema schema-check
schema:
	python3 scripts/gen_schema.py

schema-check:
	./scripts/check_schema.sh

# Bootstrap a local vcpkg checkout for integration builds (the standard duckdb-extension dependency
# manager; dependencies themselves come from the merged manifests of the loaded extensions). The
# checkout is the commit duckdb's merged manifest names as its builtin-baseline - the one
# extension-ci-tools checks out too: an overlay port that includes the checkout's own port must find
# the version it was written for (postgres_scanner's vcpkg-tool-meson 1.9.0 took the head's 1.12.1
# portfile and downloaded 1.9.0 against 1.12.1's hash, 2026-10-23)
VCPKG_COMMIT ?= $(shell sed -n 's/.*"builtin-baseline": "\([0-9a-f]*\)".*/\1/p' duckdb/scripts/merge_vcpkg_deps.py)
.PHONY: vcpkg-setup
vcpkg-setup:
	@test -n "$(VCPKG_COMMIT)" || (echo "vcpkg-setup: no builtin-baseline in duckdb/scripts/merge_vcpkg_deps.py" && exit 1)
	@test -d vcpkg || git clone https://github.com/microsoft/vcpkg.git vcpkg
	@git -C vcpkg cat-file -e $(VCPKG_COMMIT)^{commit} 2>/dev/null || git -C vcpkg fetch origin
	git -C vcpkg checkout -q --detach $(VCPKG_COMMIT)
	./vcpkg/bootstrap-vcpkg.sh -disableMetrics
