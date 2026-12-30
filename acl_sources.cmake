# acl_sources.cmake - what duckdb-acl compiles and links, for its own build and for an extension that builds acl
# into itself (spec 127: hugr-node's hugr_node). Paths are this repository's (ACL_ROOT); duckdb's are the build's
# own source tree (CMAKE_SOURCE_DIR - the duckdb a build runs from), never this repository's submodule by path.
#
#   include(<duckdb-acl>/acl_sources.cmake)            -> EXTENSION_SOURCES, the include directories, the packages
#   build_static_extension / build_loadable_extension   (the including build's own targets)
#   acl_configure_targets(<static> <loadable>)          -> acl's compile definitions and libraries on them

set(ACL_ROOT ${CMAKE_CURRENT_LIST_DIR})

include_directories(${ACL_ROOT}/src/include)
# vendored P-256 ECDSA (ES256 verify; duckdb's trimmed mbedtls carries no ECDSA)
include_directories(${ACL_ROOT}/third_party/p256-m)
# the shared repository (duckdb-ext-common, spec 076): the audit contract and Principal come from
# its contracts/ (header-only, the same header acl-otel compiles), and the OIDC client core (spec 060,
# moved there by its spec 002) is compiled into this extension from its source list, under OUR
# namespace - `duckdb::acl::oidc`, exactly the names the call sites always had - with duckdb's
# bundled httplib and yyjson from our own tree
include(${ACL_ROOT}/duckdb-ext-common/oidc/oidc.cmake)
include_directories(${ACL_ROOT}/duckdb-ext-common/contracts ${DUCKDB_EXT_COMMON_OIDC_INCLUDE}
                    ${CMAKE_SOURCE_DIR}/third_party/httplib ${CMAKE_SOURCE_DIR}/third_party/yyjson/include)

set(EXTENSION_SOURCES
    ${ACL_ROOT}/src/acl_admin_functions.cpp
    ${ACL_ROOT}/src/acl_audit.cpp
    ${ACL_ROOT}/src/acl_body_walk.cpp
    ${ACL_ROOT}/src/acl_statement_depth.cpp
    ${ACL_ROOT}/src/acl_profile.cpp
    ${ACL_ROOT}/src/acl_session_hooks.cpp
    ${ACL_ROOT}/src/acl_session_scripts.cpp
    ${ACL_ROOT}/src/acl_trace.cpp
    ${ACL_ROOT}/src/acl_session_state.cpp
    ${ACL_ROOT}/src/acl_node_load.cpp
    ${ACL_ROOT}/src/acl_memory_ask.cpp
    ${ACL_ROOT}/src/acl_memory_guard.cpp
    ${ACL_ROOT}/src/acl_stream_place.cpp
    ${ACL_ROOT}/src/acl_wait_term.cpp
    ${ACL_ROOT}/src/acl_user_call.cpp
    ${ACL_ROOT}/src/acl_catalog_rpc.cpp
    ${ACL_ROOT}/src/acl_extension.cpp
    ${ACL_ROOT}/src/acl_introspection.cpp
    ${ACL_ROOT}/src/acl_admin_sql.cpp
    ${ACL_ROOT}/src/acl_mgmt_answer.cpp
    ${ACL_ROOT}/src/acl_grammar.cpp
    ${ACL_ROOT}/src/acl_mgmt_grammar.cpp
    ${ACL_ROOT}/src/acl_parser_override.cpp
    ${ACL_ROOT}/src/acl_binding.cpp
    ${ACL_ROOT}/src/acl_door_auth.cpp
    ${ACL_ROOT}/src/acl_door_common.cpp
    ${ACL_ROOT}/src/acl_door_port.cpp
    ${ACL_ROOT}/src/oidc/acl_quack_auth.cpp
    ${ACL_ROOT}/src/oidc/acl_oidc_secret.cpp
    ${ACL_ROOT}/src/acl_function_categories.cpp
    ${ACL_ROOT}/src/acl_list_items.cpp
    ${ACL_ROOT}/src/acl_policy.cpp
    ${ACL_ROOT}/src/acl_policy_catalog.cpp
    ${ACL_ROOT}/src/acl_policy_chunks.cpp
    ${ACL_ROOT}/src/acl_policy_load.cpp
    ${ACL_ROOT}/src/acl_policy_sets.cpp
    ${ACL_ROOT}/src/acl_policy_backup.cpp
    ${ACL_ROOT}/src/acl_policy_export.cpp
    ${ACL_ROOT}/src/acl_policy_things.cpp
    ${ACL_ROOT}/src/acl_catalog_admin.cpp
    ${ACL_ROOT}/src/acl_catalog_maintenance.cpp
    ${ACL_ROOT}/src/acl_sql_text.cpp
    ${ACL_ROOT}/src/acl_types.cpp
    ${ACL_ROOT}/src/acl_versions.cpp
    ${ACL_ROOT}/src/acl_lineage_walker.cpp
    ${ACL_ROOT}/src/acl_lineage.cpp
    ${ACL_ROOT}/src/acl_lineage_functions.cpp
    ${ACL_ROOT}/src/acl_lineage_runtime.cpp
    ${ACL_ROOT}/src/acl_metadata_listing.cpp
    ${ACL_ROOT}/src/acl_principal_functions.cpp
    ${ACL_ROOT}/src/acl_platform.cpp
    ${ACL_ROOT}/src/acl_platform_sources.cpp
    ${ACL_ROOT}/src/acl_platform_rights.cpp
    ${ACL_ROOT}/src/acl_catalog_validation.cpp
    ${ACL_ROOT}/src/acl_rewriter.cpp
    ${ACL_ROOT}/src/acl_token.cpp
    ${ACL_ROOT}/src/acl_identity.cpp
    ${ACL_ROOT}/src/acl_identity_store.cpp
    ${ACL_ROOT}/src/acl_sign_in_limits.cpp
    ${ACL_ROOT}/src/acl_users.cpp
    ${ACL_ROOT}/third_party/p256-m/p256-m.c)
# spec 182: GCC 14.2.1 (el8's gcc-toolset-14, the Linux build images) on aarch64 miscompiles p256-m at -O2 and up -
# every valid ES256 signature is refused; -fexpensive-optimizations is the pass, and without it the file is right.
if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
    set_source_files_properties(${ACL_ROOT}/third_party/p256-m/p256-m.c PROPERTIES COMPILE_OPTIONS
                                -fno-expensive-optimizations)
endif()

# The Arrow Flight SQL door (specs/045): built by default, because it is what a client with an ADBC or
# JDBC driver connects to - a feature of the extension rather than an option for people who build it
# themselves. Static targets, as the airport extension does: a loadable extension is dlopen'd
# RTLD_LOCAL, so what it needs has to be inside it.
#
# Excluded on WASM, and only there. The door is a gRPC server and there is nothing in WASM for it to
# listen on; community-extensions is told the same thing through `excluded_platforms` in
# packaging/community-extensions/description.yml. MinGW is *not* excluded: `airport` ships Arrow Flight
# through the same pipeline with only WASM excluded, so it builds there.
#
# ACL_NO_FLIGHT=1 leaves it out, for a fast local build; it drops the vcpkg step with it.
if(NOT ${WASM_ENABLED} AND NOT DEFINED ENV{ACL_NO_FLIGHT})
    # Arrow, its Flight libraries and gRPC come from the build's own vcpkg manifest tree, found the
    # way every other vcpkg dependency in this repo is found - the toolchain's own wrapper, nothing
    # hand-steered. Steering it by hand was tried at length and each attempt broke something else: a
    # classic-mode tree cannot be mixed with the manifest one, `CMAKE_FIND_PACKAGE_PREFER_CONFIG` makes
    # `find_package(OpenSSL)` miss vcpkg's wrapper, and pinning `<Pkg>_DIR` only moves the problem to
    # Arrow's own dependency lookups.
    #
    # Excluding the machine's prefixes below is the mechanism; `scripts/check_flight_deps.sh` is the
    # guarantee, and both are needed. Arrow's FindOpenSSLAlt.cmake on macOS *shells out to `brew`* when
    # OPENSSL_ROOT_DIR is unset, so reaching for the system is behaviour of the dependency rather than
    # an accident of our configuration - which is why the artifact gets read afterwards rather than
    # trusted.
    set(OPENSSL_USE_STATIC_LIBS ON)
    # The machine's own libraries are taken out of the search. Not belt-and-braces: without this the
    # artifact came out linked against homebrew's brotli and c-ares as *shared* objects, while the
    # static ones sat unused in the vcpkg tree - an extension that would not load on a machine without
    # homebrew. Arrow's Alt modules go looking on their own, so the exclusion has to be here rather
    # than in how we call find_package.
    foreach(system_prefix "/opt/homebrew" "/usr/local")
        if(EXISTS "${system_prefix}")
            list(APPEND CMAKE_IGNORE_PREFIX_PATH "${system_prefix}")
        endif()
    endforeach()
    find_package(Arrow CONFIG REQUIRED)
    find_package(ArrowFlight CONFIG REQUIRED)
    find_package(ArrowFlightSql CONFIG REQUIRED)
    # Named outright: Arrow's Flight libraries use gRPC's C core beyond what their own config carries
    # over, so leaving it implicit ends in unresolved grpc_* symbols at the very last step.
    find_package(gRPC CONFIG REQUIRED)
    # the OIDC core's https client (spec 060): the same vcpkg tree that feeds Arrow/gRPC carries
    # OpenSSL, so the TLS variant of the client exists exactly when the flight door does
    find_package(OpenSSL REQUIRED)

    add_subdirectory(${ACL_ROOT}/src/flight ${CMAKE_CURRENT_BINARY_DIR}/acl_flight)
    list(APPEND EXTENSION_SOURCES ${ACL_FLIGHT_SOURCES})
endif()

# The embedded quack door (specs/063): quack's own server, compiled INTO acl rather than reached
# through a loopback proxy (the spec-062 front it replaces). The server graph comes from the pinned
# `third_party/quack` submodule; only the httplib-facing files are acl-owned adapted copies
# (src/quack_embed/) - the namespace-alias shim plus the TLS + /.well-known listener. Everything acl
# registers is `acl_quack_*`-named (spec 063), so a standalone quack loaded alongside never collides.
# WASM is the only exclusion - it has nothing to listen on (there a WASM duckdb is a quack CLIENT, not
# a server). The graph is portable std/httplib, so it builds on every other target incl. MinGW, which
# only needs winsock linked by hand below (its GCC ignores httplib's MSVC `#pragma comment` link).
if(NOT ${WASM_ENABLED} AND NOT DEFINED ENV{ACL_NO_QUACK_EMBED})
    set(QUACK_SRC ${ACL_ROOT}/third_party/quack/src)
    set(QUACK_EMBED ${ACL_ROOT}/src/quack_embed)
    include_directories(
        ${QUACK_EMBED}/include
        ${QUACK_SRC}/include
        ${CMAKE_SOURCE_DIR}/third_party/httplib
        ${CMAKE_SOURCE_DIR}/extension/autocomplete/include
        ${CMAKE_SOURCE_DIR}/third_party/mbedtls/include)
    # The embedded server = quack's protocol machinery, split two ways. PRISTINE from the submodule:
    # the transport-agnostic files that need no change. VENDORED under src/quack_embed/: the listener
    # (acl-owned: TLS + /.well-known + public bind), the registration, and the few TUs that read the
    # acl_quack_* settings / drain through acl_quack_scan_data (regenerated by src/quack_embed/sync.py).
    # The client/storage half, the extension entrypoint, quack_start_stop and the client admin table
    # functions are all excluded.
    # NB: the acl-owned copies carry an `acl_embed_` basename, NOT quack's original - a same-named .cpp
    # in two targets of one build (here and the FetchContent quack loadable) is asking for a compiler-
    # cache / build-graph mixup (a stale ccache handed quack the acl-renamed object, so the quack
    # loadable tried to register acl_quack_scan_data). Unique names make that impossible.
    set(ACL_QUACK_EMBED_SOURCES
        ${QUACK_EMBED}/acl_quack_http_server.cpp
        ${QUACK_EMBED}/acl_quack_door.cpp
        ${QUACK_EMBED}/acl_quack_embed.cpp
        ${QUACK_EMBED}/acl_quack_batch.cpp
        ${QUACK_EMBED}/acl_quack_load.cpp
        ${QUACK_EMBED}/acl_quack_fetch_window.cpp
        ${QUACK_EMBED}/acl_embed_server.cpp
        ${QUACK_EMBED}/acl_embed_settings.cpp
        ${QUACK_EMBED}/acl_embed_result_cache.cpp
        ${QUACK_EMBED}/acl_embed_fetch_collector.cpp
        ${QUACK_EMBED}/acl_embed_rebalancer_sink.cpp
        ${QUACK_EMBED}/acl_embed_scan_from_client.cpp
        ${QUACK_SRC}/quack_message.cpp
        ${QUACK_SRC}/serialize_quack_message.cpp
        ${QUACK_SRC}/quack_rebalancer_core.cpp
        ${QUACK_SRC}/quack_random.cpp
        ${QUACK_SRC}/quack_uri.cpp
        ${QUACK_SRC}/quack_log.cpp)
    # quack hardcodes `duckdb_httplib::` — force-include the namespace bridge into every embed TU so
    # those names resolve onto the OpenSSL namespace when TLS is compiled in (see the shim header). The
    # force-include flag is compiler-specific: MSVC spells it /FI, GCC/Clang (incl. MinGW) -include.
    #
    # -fvisibility=hidden on GCC/Clang is the load-bearing part: the embed graph defines quack's own
    # C++ symbols (duckdb::QuackServer, QuackScanFromClientFunction::GetFunction, ...). Statically
    # linked into libduckdb they would be EXPORTED, and on Linux's flat dynamic namespace a co-loaded
    # stock `quack.duckdb_extension` binds ITS calls to those exported acl copies - so quack's init ran
    # acl's GetFunction and tried to register acl_quack_scan_data (macOS's two-level namespace hides
    # this, which is why it only failed on the Linux CI). Hiding the embed symbols keeps each image
    # bound to its own. MSVC/Windows exports only the extension entrypoint, so it needs neither.
    if(MSVC)
        set(ACL_QUACK_EMBED_COMPILE_OPTS "/FI${QUACK_EMBED}/include/acl_quack_httplib_ns.hpp")
    else()
        set(ACL_QUACK_EMBED_COMPILE_OPTS
            "-include;${QUACK_EMBED}/include/acl_quack_httplib_ns.hpp;-fvisibility=hidden;-fvisibility-inlines-hidden")
    endif()
    # TLS is compiled in exactly when the flight build's OpenSSL is present (same gate as DUCKDB_EXT_COMMON_OIDC_TLS).
    if(NOT DEFINED ENV{ACL_NO_FLIGHT})
        set(ACL_QUACK_EMBED_DEFS "CPPHTTPLIB_OPENSSL_SUPPORT")
    endif()
    set_source_files_properties(${ACL_QUACK_EMBED_SOURCES} PROPERTIES
        COMPILE_OPTIONS "${ACL_QUACK_EMBED_COMPILE_OPTS}"
        COMPILE_DEFINITIONS "${ACL_QUACK_EMBED_DEFS}")
    list(APPEND EXTENSION_SOURCES ${ACL_QUACK_EMBED_SOURCES})
    set(ACL_QUACK_EMBED_ENABLED 1)
endif()

list(APPEND EXTENSION_SOURCES ${DUCKDB_EXT_COMMON_OIDC_SOURCES})

# the OIDC core's namespace is the consumer's (duckdb-ext-common charter R13): ours is `acl`, so the module's names
# are `duckdb::acl::oidc::...` in this image and nobody else's. A property of acl's own sources (EXTENSION_SOURCES is
# exactly those here), not of a target: an embedder's one target may compile another consumer's copy of the core
# too - hugr_node builds tresor in, whose copy is `duckdb::tresor::oidc` (tresor spec 024) - and a target-wide
# definition would reach its sources. TLS, the flight build's (its OpenSSL), the same way
set(ACL_OIDC_DEFINITIONS DUCKDB_EXT_COMMON_OIDC_NAMESPACE=acl)
if(NOT ${WASM_ENABLED} AND NOT DEFINED ENV{ACL_NO_FLIGHT})
    list(APPEND ACL_OIDC_DEFINITIONS DUCKDB_EXT_COMMON_OIDC_TLS=1)
endif()
set_property(SOURCE ${EXTENSION_SOURCES} APPEND PROPERTY COMPILE_DEFINITIONS ${ACL_OIDC_DEFINITIONS})

# The TDS door (specs/250): duckdb-tsql - the T-SQL dialect and the server SQL Server's clients speak to - compiled into
# acl by its own list of sources, with acl as its platform (src/tds/). It is under the BSL, not acl's MIT:
# ACL_NO_TSQL=1 builds without it. Its headers and libraries go to its own files and to the targets.
if(NOT ${WASM_ENABLED} AND NOT DEFINED ENV{ACL_NO_FLIGHT} AND NOT DEFINED ENV{ACL_NO_TSQL})
    set(TSQL_EMBEDDED ON)
    include(${ACL_ROOT}/third_party/tsql/tsql_sources.cmake)
    list(APPEND EXTENSION_SOURCES ${TSQL_SOURCES} ${ACL_ROOT}/src/tds/acl_tds_door.cpp)
    set(ACL_TSQL_ENABLED 1)
endif()

# acl's compile definitions and link libraries, on the targets the including build made
function(acl_configure_targets)
    if(DEFINED ACL_TSQL_ENABLED)
        foreach(target ${ARGN})
            target_compile_definitions(${target} PRIVATE ACL_TSQL_ENABLED=1)
        endforeach()
        tsql_configure_targets(${ARGN})
    endif()
    if(NOT ${WASM_ENABLED} AND NOT DEFINED ENV{ACL_NO_FLIGHT})
        foreach(target ${ARGN})
            target_compile_definitions(${target} PRIVATE ACL_FLIGHT_ENABLED=1)
            target_link_libraries(${target}
                ArrowFlightSql::arrow_flight_sql_static
                ArrowFlight::arrow_flight_static
                Arrow::arrow_static
                gRPC::grpc++
                gRPC::grpc
                OpenSSL::SSL
                OpenSSL::Crypto)
            # duckdb's bundled httplib >=0.53 loads the OS trust store in its OpenSSL TLS path
            # (tls::load_system_certs), which on macOS calls the Security framework - link it, and
            # CoreFoundation it leans on. Both the OIDC client (spec 060) and the embedded door pull it in.
            if(APPLE)
                target_link_libraries(${target} "-framework Security" "-framework CoreFoundation")
            endif()
        endforeach()
    endif()

    # The embedded quack door (specs/063): tell acl's own TUs (serve/stop, the extension entrypoint) that
    # the embedded server is compiled in, so they call it rather than the removed spec-062 front. Off only
    # under ACL_NO_QUACK_EMBED (or WASM/MinGW), where acl_quack_serve reports the door was left out.
    if(DEFINED ACL_QUACK_EMBED_ENABLED)
        foreach(target ${ARGN})
            target_compile_definitions(${target} PRIVATE ACL_QUACK_EMBED_ENABLED=1)
            # The embedded httplib server needs winsock on Windows. MSVC gets it from httplib's own
            # `#pragma comment(lib, "ws2_32.lib")`, but GCC (MinGW) ignores that pragma, so link it by hand;
            # crypt32 is OpenSSL's Windows dependency for the RNG. Harmless duplicates under MSVC.
            if(WIN32)
                target_link_libraries(${target} ws2_32 crypt32)
            endif()
        endforeach()
    endif()

    # JWT verification uses duckdb's bundled mbedtls (RSA/SHA-256/HMAC); link it into the loadable too,
    # so the artifact stays self-contained (the host binary does not export mbedtls symbols)
    foreach(target ${ARGN})
        target_link_libraries(${target} duckdb_mbedtls)
    endforeach()
endfunction()
