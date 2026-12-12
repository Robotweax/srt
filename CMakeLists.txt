cmake_minimum_required(VERSION 3.20)
project(robotweax_srt VERSION 0.4.0 LANGUAGES C CXX)

include(CMakePackageConfigHelpers)
include(GNUInstallDirs)

set(ROBOTWEAX_SRT_INSTALL_LAYOUT "namespaced" CACHE STRING
    "Installation layout: namespaced (coinstallable) or legacy (libsrt paths)")
set_property(CACHE ROBOTWEAX_SRT_INSTALL_LAYOUT PROPERTY STRINGS namespaced legacy)
if(ROBOTWEAX_SRT_INSTALL_LAYOUT STREQUAL "namespaced")
    set(ROBOTWEAX_SRT_LIBRARY_NAME robotweax-srt)
    set(ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}/robotweax-srt")
elseif(ROBOTWEAX_SRT_INSTALL_LAYOUT STREQUAL "legacy")
    set(ROBOTWEAX_SRT_LIBRARY_NAME srt)
    set(ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR "${CMAKE_INSTALL_INCLUDEDIR}")
else()
    message(FATAL_ERROR "ROBOTWEAX_SRT_INSTALL_LAYOUT must be namespaced or legacy")
endif()

set(ROBOTWEAX_SRT_ABI_VERSION
    "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}")
set(ROBOTWEAX_SRT_COMPATIBLE_SRT_VERSION "1.5.7")
set(ROBOTWEAX_SRT_INSTALL_CMAKEDIR
    "${CMAKE_INSTALL_LIBDIR}/cmake/RobotweaxSRT"
    CACHE STRING "Install directory for the Robotweax Transport CMake package")

option(ROBOTWEAX_SRT_BUILD_TESTS "Build unit tests" ON)
set(ROBOTWEAX_SRT_MAX_GROUP_MEMBERS "64" CACHE STRING
    "Maximum retained members per group, including pending members")
if(NOT ROBOTWEAX_SRT_MAX_GROUP_MEMBERS MATCHES "^[1-9][0-9]*$"
    OR ROBOTWEAX_SRT_MAX_GROUP_MEMBERS GREATER 65536)
    message(FATAL_ERROR "ROBOTWEAX_SRT_MAX_GROUP_MEMBERS must be in 1..65536")
endif()
set(ROBOTWEAX_SRT_NATIVE_PROGRAMS_DEFAULT ON)
if(BUILD_SHARED_LIBS)
    set(ROBOTWEAX_SRT_NATIVE_PROGRAMS_DEFAULT OFF)
endif()
option(ROBOTWEAX_SRT_BUILD_BENCHMARKS "Build microbenchmarks"
    ${ROBOTWEAX_SRT_NATIVE_PROGRAMS_DEFAULT})
option(ROBOTWEAX_SRT_BUILD_FUZZERS "Build libFuzzer targets" OFF)
option(ROBOTWEAX_SRT_BUILD_TOOLS "Build protocol development tools"
    ${ROBOTWEAX_SRT_NATIVE_PROGRAMS_DEFAULT})
option(ROBOTWEAX_SRT_BUILD_EXAMPLES "Build public API examples" OFF)
option(ROBOTWEAX_SRT_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ON)
option(ROBOTWEAX_SRT_ENABLE_LTO
    "Build the library with interprocedural optimization when supported" OFF)
set(ROBOTWEAX_SRT_MOBILE_PACING "timer" CACHE STRING
    "Android/iOS pacing policy: timer (default, waits on timers) or legacy (previous spinning policy)")
set_property(CACHE ROBOTWEAX_SRT_MOBILE_PACING PROPERTY STRINGS timer legacy)
set(ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS "0" CACHE STRING
    "Experimental, mobile timer pacing only: serve a Live pacing wait up to this many microseconds late to batch sends (0 to 10000, 0 disables)")
option(ROBOTWEAX_SRT_SENDER_DROP_TRACE
    "Enable the Linux sender-drop JSONL diagnostic" OFF)
option(ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT
    "Install opt-in srt.pc metadata for libsrt-compatible consumers" OFF)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING
    "Linux only: move datagrams with recvmmsg and sendmmsg (experimental)" OFF)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_SEGMENTATION
    "Linux only: send equal-length DATA runs with UDP_SEGMENT (experimental)" OFF)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1
    "Enable experimental authenticated runtime controls" OFF)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH
    "Enable experimental pinned-key caller/listener authentication (unreviewed)" OFF)
option(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1
    "Build the private AG1 proof profile for synthetic verification" OFF)
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1 AND
    (NOT ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH OR NOT (ROBOTWEAX_SRT_BUILD_TESTS OR ROBOTWEAX_SRT_BUILD_FUZZERS)))
    message(FATAL_ERROR "Private AG1-P1 requires peer authentication and tests or fuzzers")
endif()
option(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE
    "Build the private live AG1 member work (synthetic verification)" OFF)
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
    if(NOT ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1)
        message(FATAL_ERROR "Private live AG1 requires the private AG1 proof gate")
    endif()
    if(NOT CMAKE_SYSTEM_NAME MATCHES "^(Darwin|Linux)$")
        message(FATAL_ERROR "Private live AG1 requires macOS or Linux")
    endif()
endif()
option(ROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES
    "Build synthetic live AG1 receipt and race fixtures" OFF)
if(ROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES AND NOT ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
    message(FATAL_ERROR "AG1 r6 fixtures require the private live AG1 build")
endif()
option(ROBOTWEAX_SRT_WINDOWS_TIMER_PERIOD
    "On Windows, hold a one millisecond timer period while the runtime scheduler exists" ON)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_HYBRID_CONTROL
    "Build staged hybrid control authentication components (no socket activation)" OFF)
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_HYBRID_CONTROL AND NOT ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1)
    message(FATAL_ERROR "Experimental hybrid control requires experimental ACP1 explicitly enabled")
endif()
option(ROBOTWEAX_SRT_ENABLE_AG1_LOCK_DIAGNOSTICS
    "Enable test-only AG1 lock-depth assertions (not performance qualification)" OFF)
if(ROBOTWEAX_SRT_ENABLE_AG1_LOCK_DIAGNOSTICS AND NOT ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
    message(FATAL_ERROR "AG1 lock diagnostics require experimental PEERAUTH")
endif()
option(ROBOTWEAX_SRT_BUILD_EXTENSION_PROTOTYPES
    "Build private controller components and contract tests (no socket integration)" OFF)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS
    "Enable bilateral experimental Live controller selection" OFF)
set(ROBOTWEAX_SRT_CONTROLLER_PROVIDER
    "${CMAKE_CURRENT_SOURCE_DIR}/experimental/transport_extensions/fixed_controller.cpp"
    CACHE FILEPATH "Compiled controller provider source (trusted local C++ code)")
option(ROBOTWEAX_SRT_BUILD_FILTER_CONTRACTS
    "Build private packet-filter contracts and tests (no transport integration)" OFF)
option(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_FILTERS
    "Enable bilateral experimental cleartext member filters" OFF)
set(ROBOTWEAX_SRT_FILTER_PROVIDER
    "${CMAKE_CURRENT_SOURCE_DIR}/experimental/packet_filters/duplicate_filter.cpp"
    CACHE FILEPATH "Compiled packet-filter provider source (trusted local C++ code)")
option(ENABLE_MAXREXMITBW "Enable optional retransmission bandwidth limit" OFF)
option(ENABLE_AEAD_API_PREVIEW
    "Enable the version-pinned AES-GCM extension API" OFF)

if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1 AND NOT ENABLE_AEAD_API_PREVIEW)
    message(FATAL_ERROR "Experimental ACP1 requires ENABLE_AEAD_API_PREVIEW=ON")
endif()

if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH AND NOT ENABLE_AEAD_API_PREVIEW)
    message(FATAL_ERROR "Experimental peer authentication requires ENABLE_AEAD_API_PREVIEW=ON")
endif()

if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH AND NOT ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1)
    message(FATAL_ERROR "Experimental peer authentication requires ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON")
endif()

if(ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT AND NOT BUILD_SHARED_LIBS)
    message(FATAL_ERROR
        "ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT currently requires "
        "BUILD_SHARED_LIBS=ON. FFmpeg's C-only configure probe cannot link "
        "the Robotweax static C++ archive without toolchain-specific C++ "
        "runtime flags.")
endif()

if(BUILD_SHARED_LIBS AND
        (ROBOTWEAX_SRT_BUILD_BENCHMARKS OR ROBOTWEAX_SRT_BUILD_TOOLS))
    message(FATAL_ERROR
        "Native C++ benchmarks and protocol tools use private implementation "
        "symbols. Build them in a separate static development tree; the "
        "shared artifact deliberately exports only the public C ABI.")
endif()

set(ROBOTWEAX_SRT_CRYPTO_BACKEND "openssl" CACHE STRING "Crypto backend: openssl, mbedtls (3.6.x), or bcrypt (Windows, supported opt-in on x64)")
set_property(CACHE ROBOTWEAX_SRT_CRYPTO_BACKEND PROPERTY STRINGS openssl bcrypt mbedtls)
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH
        AND NOT ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "openssl"
        AND NOT ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "bcrypt")
    message(WARNING
        "Experimental peer authentication has P-256 support only with the "
        "OpenSSL and Windows BCrypt backends. With ${ROBOTWEAX_SRT_CRYPTO_BACKEND} the key options "
        "return SRT_EINVOP and no connection can use it.")
endif()
if(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "openssl")
    set(ROBOTWEAX_SRT_CRYPTO_BACKEND_ID 1)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    set(ROBOTWEAX_SRT_CRYPTO_SOURCE src/crypto_openssl.cpp)
    set(ROBOTWEAX_SRT_CRYPTO_LIBRARY OpenSSL::Crypto)
    set(ROBOTWEAX_SRT_PC_CRYPTO_REQUIRES "libcrypto >= 3.0")
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
        include(CheckCXXSourceCompiles)
        include(CMakePushCheckState)
        cmake_push_check_state(RESET)
        set(CMAKE_REQUIRED_LIBRARIES OpenSSL::Crypto)
        check_cxx_source_compiles("#include <openssl/ec.h>
            #include <openssl/evp.h>
            #ifdef OPENSSL_NO_EC
            #error OpenSSL elliptic curve support is required
            #endif
            int main() {
                auto* group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
                EC_GROUP_free(group);
                auto* ctx = EVP_PKEY_CTX_new_from_name(nullptr, \"EC\", nullptr);
                EVP_PKEY_CTX_free(ctx);
                return 0;
            }" ROBOTWEAX_SRT_OPENSSL_PEERAUTH_SUPPORTED)
        cmake_pop_check_state()
        if(NOT ROBOTWEAX_SRT_OPENSSL_PEERAUTH_SUPPORTED)
            message(FATAL_ERROR "Experimental peer authentication requires OpenSSL P-256 support")
        endif()
    endif()
elseif(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "mbedtls")
    list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
    find_package(MbedTLS 3.6.7 REQUIRED MODULE)
    set(ROBOTWEAX_SRT_CRYPTO_BACKEND_ID 3)
    set(ROBOTWEAX_SRT_CRYPTO_SOURCE src/crypto_mbedtls.cpp)
    set(ROBOTWEAX_SRT_CRYPTO_LIBRARY MbedTLS::mbedcrypto)
    set(ROBOTWEAX_SRT_PC_CRYPTO_REQUIRES "mbedcrypto >= 3.6.7")
    include(CheckCXXSourceCompiles)
    include(CMakePushCheckState)
    cmake_push_check_state(RESET)
    set(CMAKE_REQUIRED_LIBRARIES MbedTLS::mbedcrypto)
    set(CMAKE_REQUIRED_INCLUDES "${CMAKE_CURRENT_SOURCE_DIR}/src")
    check_cxx_source_compiles("#include <crypto_mbedtls_config.hpp>
        #include <mbedtls/aes.h>
        #include <mbedtls/gcm.h>
        #include <mbedtls/nist_kw.h>
        #include <mbedtls/ctr_drbg.h>
        #include <mbedtls/pkcs5.h>
        int main() {
            mbedtls_aes_context aes; mbedtls_aes_init(&aes); mbedtls_aes_free(&aes);
            mbedtls_gcm_context gcm; mbedtls_gcm_init(&gcm); mbedtls_gcm_free(&gcm);
            mbedtls_nist_kw_context kw; mbedtls_nist_kw_init(&kw); mbedtls_nist_kw_free(&kw);
            mbedtls_ctr_drbg_context rng; mbedtls_ctr_drbg_init(&rng); mbedtls_ctr_drbg_free(&rng);
            return 0;
        }" ROBOTWEAX_SRT_MBEDTLS_CONFIGURATION_SUPPORTED)
    cmake_pop_check_state()
    if(NOT ROBOTWEAX_SRT_MBEDTLS_CONFIGURATION_SUPPORTED)
        message(FATAL_ERROR "Unsupported Mbed TLS configuration; see docs/crypto-backends.md for required modules")
    endif()
    install(FILES cmake/FindMbedTLS.cmake DESTINATION "${ROBOTWEAX_SRT_INSTALL_CMAKEDIR}")
elseif(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "bcrypt" AND WIN32)
    set(ROBOTWEAX_SRT_CRYPTO_BACKEND_ID 2)
    set(ROBOTWEAX_SRT_CRYPTO_SOURCE src/crypto_bcrypt.cpp)
    set(ROBOTWEAX_SRT_CRYPTO_LIBRARY bcrypt)
    set(ROBOTWEAX_SRT_PC_CRYPTO_REQUIRES "")
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
        include(CheckCXXSourceCompiles)
        include(CMakePushCheckState)
        cmake_push_check_state(RESET)
        set(CMAKE_REQUIRED_LIBRARIES bcrypt)
        check_cxx_source_compiles("#include <windows.h>
            #include <bcrypt.h>
            int main() {
                BCRYPT_ALG_HANDLE alg = nullptr;
                (void)BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0);
                (void)BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
                BCRYPT_ECCKEY_BLOB blob {BCRYPT_ECDH_PRIVATE_P256_MAGIC, 32U};
                (void)blob;
                (void)BCRYPT_KDF_RAW_SECRET;
                return 0;
            }" ROBOTWEAX_SRT_BCRYPT_PEERAUTH_SUPPORTED)
        cmake_pop_check_state()
        if(NOT ROBOTWEAX_SRT_BCRYPT_PEERAUTH_SUPPORTED)
            message(FATAL_ERROR "Experimental peer authentication requires Windows BCrypt P-256 support")
        endif()
    endif()
else()
    message(FATAL_ERROR "Unsupported crypto backend/platform: ${ROBOTWEAX_SRT_CRYPTO_BACKEND}; bcrypt requires Windows")
endif()
find_package(Threads REQUIRED)

get_property(ROBOTWEAX_SRT_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT ROBOTWEAX_SRT_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
    # The default is left to the caller: an empty build type keeps assertions
    # and whatever flags a packager supplies. It is also unoptimized, which is
    # not a meaningful basis for throughput or CPU measurements.
    message(STATUS
        "Robotweax Transport: CMAKE_BUILD_TYPE is not set; the library is built "
        "without optimization unless the supplied flags enable it. Use "
        "-DCMAKE_BUILD_TYPE=Release for deployment and measurements.")
endif()

add_library(robotweax_srt
    src/compat/file_destination.cpp
    src/compat/caller_handshake_events.cpp
    src/compat/caller_handshake_exchange.cpp
    src/compat/caller_handshake_sources.cpp
    src/compat/caller_handshake_steps.cpp
    src/compat/connection.cpp
    src/compat/epoll.cpp
    src/compat/error_state.cpp
    src/compat/file_io.cpp
    src/compat/group_api.cpp
    src/compat/group_config.cpp
    src/compat/group_prepared_admission.cpp
    src/compat/group_receive_retention.cpp
    src/compat/group_replay_buffer.cpp
    src/compat/group_registry.cpp
    src/compat/listener_accept_queue.cpp
    src/compat/listener_connection_setup.cpp
    src/compat/listener_connection_setup_sources.cpp
    src/compat/listener_handshake_router.cpp
    src/compat/listener_handshake_sources.cpp
    src/compat/logging.cpp
    src/compat/message_io.cpp
    src/compat/platform_networking.cpp
    src/compat/platform_timer.cpp
    src/compat/process_state.cpp
    src/compat/readiness.cpp
    src/compat/socket_readiness.cpp
    src/compat/runtime_scheduler.cpp
    src/compat/runtime_scheduler_service.cpp
    src/compat/connect_callback_executor.cpp
    src/compat/runtime_work_executor.cpp
    src/compat/runtime_work_executor_service.cpp
    src/compat/socket_io.cpp
    src/compat/socket_options.cpp
    src/compat/random_identity.cpp
    src/compat/socket_registry.cpp
    src/compat/statistics.cpp
    src/compat/srt_api.cpp
    src/compat/transport_runtime.cpp
    src/compat/group_multicast_emitter.cpp
    src/compat/group_packet_encoder.cpp
    src/compat/group_runtime_admission.cpp
    src/compat/group_send_coordinator.cpp
    src/compat/hybrid/hybrid_control.cpp
    src/compat/hybrid/hybrid_admission.cpp
    src/compat/hybrid/hybrid_exchange.cpp
    src/compat/hybrid/hybrid_conclusions.cpp
    src/compat/hybrid/hybrid_native.cpp
    src/compat/hybrid/hybrid_bridge.cpp
    src/compat/hybrid/hybrid_receiver.cpp
    src/compat/hybrid/hybrid_return.cpp
    src/compat/hybrid/hybrid_automatic.cpp
    src/compat/hybrid/hybrid_automatic_return.cpp
    src/compat/hybrid/hybrid_membership.cpp
    src/compat/hybrid/hybrid_setup.cpp
    src/compat/hybrid/hybrid_detector.cpp
    src/compat/hybrid/hybrid_reporting.cpp
    src/compat/hybrid/hybrid_progress.cpp
    src/compat/standby_rtt_service.cpp
    src/control.cpp
    src/connection_group.cpp
    src/codec.cpp
    src/crypto.cpp
    src/session_authentication.cpp
    ${ROBOTWEAX_SRT_CRYPTO_SOURCE}
    src/fec.cpp
    src/file.cpp
    src/handshake.cpp
    src/handshake_datagram.cpp
    src/handshake_extensions.cpp
    src/implementation_identity.cpp
    src/live.cpp
    src/null_packet_deletion.cpp
    src/packet_filter.cpp
    src/payload_pool.cpp
    src/receive_buffer.cpp
    src/reliability.cpp
    src/rendezvous.cpp
    src/rtt.cpp
    src/standby_rtt.cpp
    src/send_buffer.cpp
    src/session.cpp
    src/socket_options.cpp
    src/timing.cpp
    src/simulation.cpp
    src/udp.cpp
    src/c_api.cpp)
add_library(RobotweaxSRT::srt ALIAS robotweax_srt)

if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS)
    get_filename_component(ROBOTWEAX_SRT_CONTROLLER_PROVIDER_SOURCE
        "${ROBOTWEAX_SRT_CONTROLLER_PROVIDER}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    if(NOT EXISTS "${ROBOTWEAX_SRT_CONTROLLER_PROVIDER_SOURCE}")
        message(FATAL_ERROR "Compiled controller provider source does not exist")
    endif()
    target_sources(robotweax_srt PRIVATE
        experimental/transport_extensions/congestion.cpp
        experimental/transport_extensions/compiled_congestion.cpp
        "${ROBOTWEAX_SRT_CONTROLLER_PROVIDER_SOURCE}")
    target_include_directories(robotweax_srt PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/experimental/transport_extensions")
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_EXPERIMENTAL_CONTROLLERS>)
endif()

if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_FILTERS)
    get_filename_component(ROBOTWEAX_SRT_FILTER_PROVIDER_SOURCE
        "${ROBOTWEAX_SRT_FILTER_PROVIDER}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    if(NOT EXISTS "${ROBOTWEAX_SRT_FILTER_PROVIDER_SOURCE}")
        message(FATAL_ERROR "Compiled packet-filter provider source does not exist")
    endif()
    target_sources(robotweax_srt PRIVATE
        experimental/packet_filters/filter.cpp
        experimental/packet_filters/filter_dispatch.cpp
        experimental/packet_filters/compiled_filter.cpp
        experimental/packet_filters/member_filter.cpp
        "${ROBOTWEAX_SRT_FILTER_PROVIDER_SOURCE}")
    target_include_directories(robotweax_srt PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/experimental/packet_filters")
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_EXPERIMENTAL_FILTERS>)
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
    target_sources(robotweax_srt PRIVATE src/peer_authentication.cpp
        src/peer_authentication_object_id.cpp
        src/peer_authentication_admission.cpp
        src/compat/peer_authentication_handshake.cpp
        src/compat/ag1_channel_lease.cpp
        src/compat/ag1_observer.cpp
        src/compat/ag1_configuration.cpp)
    target_compile_definitions(robotweax_srt PUBLIC ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH)
endif()
if(ROBOTWEAX_SRT_ENABLE_AG1_LOCK_DIAGNOSTICS)
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_AG1_LOCK_DIAGNOSTICS>)
endif()
if(ROBOTWEAX_SRT_BUILD_TESTS AND NOT ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING)
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_PROTOCOL_LOCK_TEST_HOOK
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_PROTOCOL_LOCK_TEST_HOOK>)
endif()
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1)
    target_compile_definitions(robotweax_srt PRIVATE ROBOTWEAX_SRT_PRIVATE_AG1_P1)
endif()
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
    target_sources(robotweax_srt PRIVATE
        src/compat/ag1_live_member_abi.cpp
        src/compat/ag1_live_member_api.cpp
        src/compat/ag1_live_prepared.cpp)
    # Source-private headers change class layouts under this gate. Every
    # in-tree target that includes them must see the same definition, or it
    # disagrees with the library about object sizes. BUILD_INTERFACE keeps the
    # definition out of the installed package.
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_PRIVATE_AG1_LIVE
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_PRIVATE_AG1_LIVE>)
endif()
if(ROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES)
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_AG1_R6_FIXTURES
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_AG1_R6_FIXTURES>)
endif()
target_compile_definitions(robotweax_srt PRIVATE ROBOTWEAX_SRT_BUILDING)
target_compile_definitions(robotweax_srt PRIVATE
    ROBOTWEAX_SRT_MAX_GROUP_MEMBERS=${ROBOTWEAX_SRT_MAX_GROUP_MEMBERS})
if(NOT ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS MATCHES "^(0|[1-9][0-9]*)$"
    OR ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS GREATER 10000)
    message(FATAL_ERROR
        "ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS must be an integer from 0 to 10000")
endif()
# ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_MOBILE_PACING selected the timer policy
# before it became the default. Honour an explicit value, including one kept
# in an existing build cache, and say what it now means.
if(DEFINED ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_MOBILE_PACING)
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_MOBILE_PACING)
        set(_robotweax_srt_legacy_pacing_request timer)
    else()
        set(_robotweax_srt_legacy_pacing_request legacy)
    endif()
    if(NOT ROBOTWEAX_SRT_MOBILE_PACING STREQUAL _robotweax_srt_legacy_pacing_request
        AND NOT ROBOTWEAX_SRT_MOBILE_PACING STREQUAL "timer")
        message(FATAL_ERROR
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_MOBILE_PACING conflicts with ROBOTWEAX_SRT_MOBILE_PACING=${ROBOTWEAX_SRT_MOBILE_PACING}; remove the former")
    endif()
    message(DEPRECATION
        "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_MOBILE_PACING is replaced by ROBOTWEAX_SRT_MOBILE_PACING; using ROBOTWEAX_SRT_MOBILE_PACING=${_robotweax_srt_legacy_pacing_request}")
    set(ROBOTWEAX_SRT_MOBILE_PACING "${_robotweax_srt_legacy_pacing_request}")
endif()
if(NOT ROBOTWEAX_SRT_MOBILE_PACING MATCHES "^(timer|legacy)$")
    message(FATAL_ERROR
        "ROBOTWEAX_SRT_MOBILE_PACING must be timer or legacy, not '${ROBOTWEAX_SRT_MOBILE_PACING}'")
endif()
if(ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS GREATER 0
    AND ROBOTWEAX_SRT_MOBILE_PACING STREQUAL "legacy")
    message(FATAL_ERROR
        "ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS requires ROBOTWEAX_SRT_MOBILE_PACING=timer")
endif()
if(ROBOTWEAX_SRT_MOBILE_PACING STREQUAL "legacy")
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_MOBILE_LEGACY_PACING
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_MOBILE_LEGACY_PACING>)
elseif(ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS GREATER 0)
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS=${ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS}
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS=${ROBOTWEAX_SRT_MOBILE_PACING_COALESCE_MICROSECONDS}>)
endif()
target_compile_definitions(robotweax_srt PRIVATE
    ROBOTWEAX_SRT_COMPILED_CRYPTO_BACKEND=${ROBOTWEAX_SRT_CRYPTO_BACKEND_ID})
if(ROBOTWEAX_SRT_SENDER_DROP_TRACE)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR
            "ROBOTWEAX_SRT_SENDER_DROP_TRACE is a Linux-only diagnostic")
    endif()
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_SENDER_DROP_TRACE)
endif()
if(ENABLE_MAXREXMITBW)
    target_compile_definitions(robotweax_srt PUBLIC ENABLE_MAXREXMITBW)
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING requires Linux")
    endif()
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_EXPERIMENTAL_UDP_BATCHING>)
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_SEGMENTATION)
    if(NOT ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING)
        message(FATAL_ERROR
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_SEGMENTATION requires "
            "ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_UDP_BATCHING")
    endif()
    target_compile_definitions(robotweax_srt
        PRIVATE ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION
        INTERFACE $<BUILD_INTERFACE:ROBOTWEAX_SRT_EXPERIMENTAL_UDP_SEGMENTATION>)
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1)
    target_compile_definitions(robotweax_srt PUBLIC ROBOTWEAX_SRT_EXPERIMENTAL_ACP1)
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_HYBRID_CONTROL)
    target_compile_definitions(robotweax_srt PUBLIC ROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL)
endif()
if(ENABLE_AEAD_API_PREVIEW)
    target_compile_definitions(robotweax_srt
        PUBLIC ENABLE_AEAD_API_PREVIEW)
endif()
if(BUILD_SHARED_LIBS)
    target_compile_definitions(robotweax_srt
        PUBLIC ROBOTWEAX_SRT_SHARED SRT_DYNAMIC
        PRIVATE SRT_EXPORTS)
endif()

if(WIN32)
    target_compile_definitions(robotweax_srt
        PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN
        INTERFACE $<BUILD_INTERFACE:NOMINMAX> $<BUILD_INTERFACE:WIN32_LEAN_AND_MEAN>)
    target_link_libraries(robotweax_srt PRIVATE ws2_32)
    if(ROBOTWEAX_SRT_WINDOWS_TIMER_PERIOD)
        target_link_libraries(robotweax_srt PRIVATE winmm)
    else()
        target_compile_definitions(robotweax_srt
            PRIVATE ROBOTWEAX_SRT_NO_WINDOWS_TIMER_PERIOD)
    endif()
endif()
target_link_libraries(
    robotweax_srt PRIVATE ${ROBOTWEAX_SRT_CRYPTO_LIBRARY} Threads::Threads)

target_compile_features(robotweax_srt
    PRIVATE cxx_std_20
    INTERFACE $<BUILD_INTERFACE:cxx_std_20>)
if(ROBOTWEAX_SRT_ENABLE_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT ROBOTWEAX_SRT_LTO_SUPPORTED
        OUTPUT ROBOTWEAX_SRT_LTO_DIAGNOSTIC LANGUAGES CXX)
    if(NOT ROBOTWEAX_SRT_LTO_SUPPORTED)
        message(FATAL_ERROR
            "ROBOTWEAX_SRT_ENABLE_LTO is ON but the toolchain does not "
            "support interprocedural optimization: "
            "${ROBOTWEAX_SRT_LTO_DIAGNOSTIC}")
    endif()
    set_property(TARGET robotweax_srt
        PROPERTY INTERPROCEDURAL_OPTIMIZATION ON)
endif()
target_include_directories(robotweax_srt
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

set(ROBOTWEAX_SRT_PUBLIC_SYMBOLS_FILE
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/public-symbols.txt")
# Development can add C entry points without rewriting a published snapshot.
set(ROBOTWEAX_SRT_ABI_BASELINE_FILE
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/abi/robotweax-srt-development.txt")
set(ROBOTWEAX_SRT_RELEASE_ABI_BASELINE_FILE
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/abi/robotweax-srt-${PROJECT_VERSION}.txt")
file(STRINGS
    "${ROBOTWEAX_SRT_PUBLIC_SYMBOLS_FILE}"
    ROBOTWEAX_SRT_PUBLIC_SYMBOLS
    REGEX "^[A-Za-z_][A-Za-z0-9_]*$")

set(ROBOTWEAX_SRT_EXPORTED_SYMBOLS ${ROBOTWEAX_SRT_PUBLIC_SYMBOLS})
set(ROBOTWEAX_SRT_EXPORT_MANIFEST "${ROBOTWEAX_SRT_PUBLIC_SYMBOLS_FILE}")
set(ROBOTWEAX_SRT_EXPORT_TEST_HEADERS
    --header "${CMAKE_CURRENT_SOURCE_DIR}/include/robotweax_srt.h"
    --header "${CMAKE_CURRENT_SOURCE_DIR}/include/srt/srt.h")
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
    file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/private-ag1-live-symbols.txt"
        ROBOTWEAX_SRT_PRIVATE_AG1_LIVE_SYMBOLS)
    list(APPEND ROBOTWEAX_SRT_EXPORTED_SYMBOLS ${ROBOTWEAX_SRT_PRIVATE_AG1_LIVE_SYMBOLS})
    list(SORT ROBOTWEAX_SRT_EXPORTED_SYMBOLS)
    string(JOIN "\n" _robotweax_srt_live_exports ${ROBOTWEAX_SRT_EXPORTED_SYMBOLS})
    set(ROBOTWEAX_SRT_EXPORT_MANIFEST "${CMAKE_CURRENT_BINARY_DIR}/private-ag1-live-exports.txt")
    file(WRITE "${ROBOTWEAX_SRT_EXPORT_MANIFEST}" "${_robotweax_srt_live_exports}\n")
    list(APPEND ROBOTWEAX_SRT_EXPORT_TEST_HEADERS
        --header "${CMAKE_CURRENT_SOURCE_DIR}/include/robotweax/srt/private/ag1_live_member_v1.h")
endif()

set(ROBOTWEAX_SRT_ELF_EXPORTS "{\n  global:\n")
set(ROBOTWEAX_SRT_MACHO_EXPORTS "")
foreach(ROBOTWEAX_SRT_PUBLIC_SYMBOL IN LISTS ROBOTWEAX_SRT_EXPORTED_SYMBOLS)
    string(APPEND ROBOTWEAX_SRT_ELF_EXPORTS
        "    ${ROBOTWEAX_SRT_PUBLIC_SYMBOL};\n")
    string(APPEND ROBOTWEAX_SRT_MACHO_EXPORTS
        "_${ROBOTWEAX_SRT_PUBLIC_SYMBOL}\n")
endforeach()
string(APPEND ROBOTWEAX_SRT_ELF_EXPORTS "  local:\n    *;\n};\n")

set(ROBOTWEAX_SRT_EXPORTS_DIRECTORY
    "${CMAKE_CURRENT_BINARY_DIR}/generated/exports")
file(MAKE_DIRECTORY "${ROBOTWEAX_SRT_EXPORTS_DIRECTORY}")
file(WRITE
    "${ROBOTWEAX_SRT_EXPORTS_DIRECTORY}/robotweax-srt.map"
    "${ROBOTWEAX_SRT_ELF_EXPORTS}")
file(WRITE
    "${ROBOTWEAX_SRT_EXPORTS_DIRECTORY}/robotweax-srt.exports"
    "${ROBOTWEAX_SRT_MACHO_EXPORTS}")

if(BUILD_SHARED_LIBS)
    if(WIN32)
        # Windows exports are opt-in through the public API headers'
        # __declspec(dllexport) declarations. The manifest test below proves
        # that the resulting PE export table remains exact.
        set_target_properties(robotweax_srt PROPERTIES
            WINDOWS_EXPORT_ALL_SYMBOLS OFF)
    elseif(APPLE)
        target_link_options(robotweax_srt PRIVATE
            "LINKER:-exported_symbols_list,${ROBOTWEAX_SRT_EXPORTS_DIRECTORY}/robotweax-srt.exports")
    elseif(UNIX)
        target_link_options(robotweax_srt PRIVATE
            "LINKER:--version-script=${ROBOTWEAX_SRT_EXPORTS_DIRECTORY}/robotweax-srt.map")
    endif()
endif()

set_target_properties(robotweax_srt PROPERTIES
    EXPORT_NAME srt
    OUTPUT_NAME ${ROBOTWEAX_SRT_LIBRARY_NAME}
    VERSION ${PROJECT_VERSION}
    SOVERSION ${ROBOTWEAX_SRT_ABI_VERSION}
    CXX_EXTENSIONS OFF
    C_VISIBILITY_PRESET hidden
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES)

if(ROBOTWEAX_SRT_BUILD_EXAMPLES)
    add_subdirectory(examples/applications)
    add_executable(robotweax_srt_udp_bridge examples/srt_udp_bridge.cpp)
    target_link_libraries(robotweax_srt_udp_bridge PRIVATE RobotweaxSRT::srt)
    if(WIN32)
        target_link_libraries(robotweax_srt_udp_bridge PRIVATE ws2_32)
    endif()
    target_compile_features(robotweax_srt_udp_bridge PRIVATE cxx_std_20)
    set_target_properties(robotweax_srt_udp_bridge PROPERTIES CXX_EXTENSIONS OFF)

    add_executable(robotweax_srt_message_demo
        examples/srt_message_demo.cpp)
    target_link_libraries(robotweax_srt_message_demo
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_message_demo PRIVATE cxx_std_20)
    set_target_properties(robotweax_srt_message_demo PROPERTIES
        CXX_EXTENSIONS OFF)

    add_executable(robotweax_srt_file_demo
        examples/srt_file_demo.cpp)
    target_link_libraries(robotweax_srt_file_demo
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_file_demo PRIVATE cxx_std_20)
    set_target_properties(robotweax_srt_file_demo PROPERTIES
        CXX_EXTENSIONS OFF)

    add_executable(robotweax_srt_group_demo
        examples/srt_group_demo.cpp)
    target_link_libraries(robotweax_srt_group_demo
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_group_demo PRIVATE cxx_std_20)
    set_target_properties(robotweax_srt_group_demo PROPERTIES
        CXX_EXTENSIONS OFF)
endif()

if(MSVC)
    target_compile_options(robotweax_srt PRIVATE /W4 /permissive-)
    if(ROBOTWEAX_SRT_WARNINGS_AS_ERRORS)
        target_compile_options(robotweax_srt PRIVATE /WX)
    endif()
else()
    if(BUILD_SHARED_LIBS AND CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        # STB_GNU_UNIQUE symbols make glibc mark a DSO NODELETE, preventing
        # real dlclose/dlopen runtime generations.
        target_compile_options(robotweax_srt PRIVATE -fno-gnu-unique)
    endif()
    target_compile_options(robotweax_srt PRIVATE
        -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion
        -Wshadow -Wold-style-cast -Wnull-dereference)
    if(ROBOTWEAX_SRT_WARNINGS_AS_ERRORS)
        target_compile_options(robotweax_srt PRIVATE -Werror)
    endif()
endif()

include(CTest)
if(ROBOTWEAX_SRT_BUILD_EXTENSION_PROTOTYPES OR ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS)
    add_subdirectory(experimental/transport_extensions)
endif()
if(ROBOTWEAX_SRT_BUILD_FILTER_CONTRACTS OR ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_FILTERS)
    add_subdirectory(experimental/packet_filters)
endif()
if(ROBOTWEAX_SRT_BUILD_TESTS)
    # Deterministic ownership model only; excluded from the runtime and install.
    add_executable(robotweax_srt_connection_affinity_model_tests
        tests/test_main.cpp
        tests/test_connection_affinity_model.cpp
        src/compat/connection_affinity_model.cpp)
    target_link_libraries(robotweax_srt_connection_affinity_model_tests PRIVATE Threads::Threads)
    target_include_directories(robotweax_srt_connection_affinity_model_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(robotweax_srt_connection_affinity_model_tests PRIVATE cxx_std_20)
    add_test(NAME robotweax_srt_connection_affinity_model_tests
        COMMAND robotweax_srt_connection_affinity_model_tests)
    set_tests_properties(robotweax_srt_connection_affinity_model_tests PROPERTIES
        TIMEOUT 30 LABELS "runtime;model")
    # Allocation interposition is isolated from the model's sanitizer binary.
    add_executable(robotweax_srt_connection_affinity_allocation_tests
        tests/test_main.cpp
        tests/test_connection_affinity_allocations.cpp
        src/compat/connection_affinity_model.cpp)
    target_link_libraries(robotweax_srt_connection_affinity_allocation_tests PRIVATE Threads::Threads)
    target_include_directories(robotweax_srt_connection_affinity_allocation_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(robotweax_srt_connection_affinity_allocation_tests PRIVATE cxx_std_20)
    add_test(NAME robotweax_srt_connection_affinity_allocation_tests
        COMMAND robotweax_srt_connection_affinity_allocation_tests)
    set_tests_properties(robotweax_srt_connection_affinity_allocation_tests PROPERTIES
        TIMEOUT 30 LABELS "runtime;model;allocation")
    # Explicit CI-only negative probe: uses this build's compiler and global
    # flags, but is not built by default, installed, or registered with CTest.
    add_executable(robotweax_srt_ubsan_canary EXCLUDE_FROM_ALL
        tests/sanitizers/ubsan_canary.cpp)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Isolate syscall-failure injection from the transport and sanitizer
        # allocation interceptors. Exercise portable fallbacks without changing
        # process-wide VM policy or exhausting the host's address space.
        add_executable(robotweax_srt_payload_storage_fallback_tests
            tests/test_main.cpp tests/test_payload_storage_fallback.cpp
            src/payload_pool.cpp)
        target_include_directories(robotweax_srt_payload_storage_fallback_tests
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_compile_features(robotweax_srt_payload_storage_fallback_tests
            PRIVATE cxx_std_20)
        target_link_options(robotweax_srt_payload_storage_fallback_tests PRIVATE
            "LINKER:--wrap=mmap" "LINKER:--wrap=madvise" "LINKER:--wrap=munmap")
        add_test(NAME robotweax_srt_payload_storage_fallback_tests
            COMMAND robotweax_srt_payload_storage_fallback_tests)
        set_tests_properties(robotweax_srt_payload_storage_fallback_tests
            PROPERTIES TIMEOUT 10 LABELS "memory;allocation")
    endif()
    if(NOT BUILD_SHARED_LIBS)
    # Allocation gates must not interpose on the general transport tests.
    add_executable(robotweax_srt_connection_publication_tests
        tests/test_main.cpp tests/test_connection_publication.cpp)
    target_compile_features(robotweax_srt_connection_publication_tests PRIVATE cxx_std_20)
    target_include_directories(robotweax_srt_connection_publication_tests
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(robotweax_srt_connection_publication_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    add_test(NAME robotweax_srt_connection_publication_tests
        COMMAND robotweax_srt_connection_publication_tests)
    set_tests_properties(robotweax_srt_connection_publication_tests PROPERTIES
        TIMEOUT 30 LABELS "connection;lifecycle;allocation")
    add_executable(robotweax_srt_tests
        tests/test_main.cpp
        tests/test_caller_handshake_events.cpp
        tests/test_caller_handshake_exchange.cpp
        tests/test_caller_handshake_sources.cpp
        tests/test_caller_handshake_steps.cpp
        tests/test_sequence.cpp
        tests/test_control.cpp
        tests/test_connection_group.cpp
        tests/test_connect_variants.cpp
        tests/test_demo_text.cpp
        tests/test_crypto.cpp
        tests/test_acp1.cpp
        tests/test_acp1_group_rendezvous.cpp
        tests/test_acp1_groups.cpp
        tests/test_acp1_rendezvous.cpp
        tests/test_fec.cpp
        tests/test_file.cpp
        tests/test_file_io.cpp
        tests/test_private_temp_directory.cpp
        tests/test_group_replay_buffer.cpp
        tests/test_codec.cpp
        tests/test_handshake.cpp
        tests/test_handshake_datagram.cpp
        tests/test_handshake_extensions.cpp
        tests/test_path_identifier.cpp
        tests/test_npd_transport.cpp
        tests/test_null_packet_deletion.cpp
        tests/test_standby_rtt.cpp
        tests/test_listener_admission.cpp
        tests/test_listener_accept_queue.cpp
        tests/test_listener_connection_setup.cpp
        tests/test_listener_connection_setup_sources.cpp
        tests/test_listener_handshake_router.cpp
        tests/test_listener_handshake_sources.cpp
        tests/test_live.cpp
        tests/test_logging.cpp
        tests/test_packet_filter.cpp
        tests/test_parity_policy.cpp
        tests/test_receive_buffer.cpp
        tests/test_reliability.cpp
        tests/test_rendezvous.cpp
        tests/test_socket_readiness.cpp
        tests/test_runtime_scheduler.cpp
        tests/test_thread_names.cpp
        tests/test_connect_callback_executor.cpp
        tests/test_connect_callback_lifecycle.cpp
        tests/test_runtime_work_executor.cpp
        tests/test_send_buffer.cpp
        tests/test_payload_pool.cpp
        tests/test_session.cpp
        tests/test_acknowledged_source_drop.cpp
        tests/test_srt_compat.cpp
        tests/test_string_option_reset.cpp
        tests/test_peer_handshake_metadata.cpp
        tests/test_implementation_identity.cpp
        tests/test_shared_handshake_key.cpp
        tests/test_compat_key_negotiation.cpp
        tests/test_profile_admission.cpp
        tests/test_session_authentication_admission.cpp
        tests/test_kmreq_long_horizon_replay.cpp
        tests/test_socket_options.cpp
        tests/test_simulation.cpp
        tests/test_statistics.cpp
        tests/test_timing.cpp
        tests/test_tsbpd_rtt.cpp
        tests/test_udp.cpp
        tests/test_compat_epoll.cpp
        tests/test_group_acquire.cpp
        tests/test_compat_groups.cpp
        tests/test_multicast_dispatch.cpp
        tests/test_group_multicast_emitter.cpp
        tests/test_group_packet_encoder.cpp
        tests/test_group_admission.cpp
        tests/test_group_emission_outcomes.cpp
        tests/test_group_runtime_admission.cpp
        tests/test_group_send_coordinator.cpp
        tests/test_group_unicast_budget.cpp
        tests/test_hybrid_control.cpp
        tests/test_hybrid_admission.cpp
        tests/test_hybrid_exchange.cpp
        tests/test_hybrid_conclusions.cpp
        tests/test_hybrid_native.cpp
        tests/test_hybrid_setup.cpp
        tests/test_hybrid_fault_link.cpp
        tests/test_hybrid_return.cpp
        tests/test_hybrid_detector.cpp
        tests/test_hybrid_reporting.cpp
        tests/test_hybrid_progress.cpp
        tests/test_arq_transport.cpp
        tests/test_compat_runtime.cpp
        tests/test_standby_rtt_runtime.cpp
        tests/test_compat_message_attempts.cpp)
    add_executable(robotweax_srt_ag1_configuration_tests
        tests/test_main.cpp tests/test_ag1_configuration.cpp)
    target_compile_features(robotweax_srt_ag1_configuration_tests PRIVATE cxx_std_20)
    target_include_directories(robotweax_srt_ag1_configuration_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(robotweax_srt_ag1_configuration_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
    add_test(NAME robotweax_srt_ag1_configuration_tests COMMAND robotweax_srt_ag1_configuration_tests)
    set_tests_properties(robotweax_srt_ag1_configuration_tests PROPERTIES TIMEOUT 15 LABELS "ag1;configuration")
    add_executable(robotweax_srt_ag1_profile_tests
        tests/test_main.cpp tests/test_ag1_profile.cpp)
    target_compile_features(robotweax_srt_ag1_profile_tests PRIVATE cxx_std_20)
    target_include_directories(robotweax_srt_ag1_profile_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(robotweax_srt_ag1_profile_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
    add_test(NAME robotweax_srt_ag1_profile_tests COMMAND robotweax_srt_ag1_profile_tests)
    set_tests_properties(robotweax_srt_ag1_profile_tests PROPERTIES TIMEOUT 15 LABELS "ag1;profile")
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
        # Allocation interposition is confined to the privacy fixture; ordinary
        # ownership tests retain the native allocator/sanitizer interception.
        add_executable(robotweax_srt_ag1_privacy_tests
            tests/test_main.cpp tests/test_ag1_privacy.cpp tests/ag1_allocation_probe.cpp)
        target_compile_features(robotweax_srt_ag1_privacy_tests PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_ag1_privacy_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(robotweax_srt_ag1_privacy_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
        add_test(NAME robotweax_srt_ag1_privacy_tests COMMAND robotweax_srt_ag1_privacy_tests)
        set_tests_properties(robotweax_srt_ag1_privacy_tests PROPERTIES TIMEOUT 15 LABELS "ag1;privacy")
        # Missing private object-label allocation: fixture-only static-link override.
        if(NOT BUILD_SHARED_LIBS)
            add_executable(robotweax_srt_ag1_missing_id_tests tests/test_main.cpp tests/test_ag1_missing_id.cpp)
            target_compile_features(robotweax_srt_ag1_missing_id_tests PRIVATE cxx_std_20)
            target_include_directories(robotweax_srt_ag1_missing_id_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
            target_link_libraries(robotweax_srt_ag1_missing_id_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
            add_test(NAME robotweax_srt_ag1_missing_id_tests COMMAND robotweax_srt_ag1_missing_id_tests)
            set_tests_properties(robotweax_srt_ag1_missing_id_tests PROPERTIES TIMEOUT 15 LABELS "ag1;observer")
        endif()
        add_executable(robotweax_srt_ag1_observer_tests tests/test_main.cpp tests/test_ag1_observer.cpp)
        target_compile_features(robotweax_srt_ag1_observer_tests PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_ag1_observer_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(robotweax_srt_ag1_observer_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
        add_test(NAME robotweax_srt_ag1_observer_tests COMMAND robotweax_srt_ag1_observer_tests)
        set_tests_properties(robotweax_srt_ag1_observer_tests PROPERTIES TIMEOUT 15 LABELS "ag1;observer")
        add_executable(robotweax_srt_ag1_seam_tests
            tests/test_main.cpp tests/test_ag1_submission_gate.cpp
            tests/test_ag1_channel_lease.cpp tests/test_ag1_lock_diagnostics.cpp)
        target_compile_features(robotweax_srt_ag1_seam_tests PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_ag1_seam_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(robotweax_srt_ag1_seam_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
        add_test(NAME robotweax_srt_ag1_seam_tests COMMAND robotweax_srt_ag1_seam_tests)
        set_tests_properties(robotweax_srt_ag1_seam_tests PROPERTIES TIMEOUT 15 LABELS "ag1;seam")
        if(UNIX)
            # A separately compiled UDP object redirects only this fixture's
            # sendto boundary. Production library objects and hooks are unchanged.
            add_library(robotweax_srt_ag1_udp_fixture OBJECT src/udp.cpp)
            target_link_libraries(robotweax_srt_ag1_udp_fixture PRIVATE RobotweaxSRT::srt)
            target_compile_definitions(robotweax_srt_ag1_udp_fixture PRIVATE sendto=ag1_test_sendto)
            add_executable(robotweax_srt_ag1_would_block_tests
                tests/test_main.cpp tests/test_ag1_would_block.cpp
                $<TARGET_OBJECTS:robotweax_srt_ag1_udp_fixture>)
            target_compile_features(robotweax_srt_ag1_would_block_tests PRIVATE cxx_std_20)
            target_include_directories(robotweax_srt_ag1_would_block_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
            target_link_libraries(robotweax_srt_ag1_would_block_tests PRIVATE RobotweaxSRT::srt Threads::Threads)
            add_test(NAME robotweax_srt_ag1_would_block_tests COMMAND robotweax_srt_ag1_would_block_tests)
            set_tests_properties(robotweax_srt_ag1_would_block_tests PROPERTIES TIMEOUT 15 LABELS "ag1;seam;injected")
        endif()
        target_sources(robotweax_srt_tests PRIVATE tests/test_peer_authentication.cpp
            tests/test_peer_authentication_p256.cpp
            tests/test_peer_authentication_exchange.cpp
            tests/test_m2_gate1_crypto_replay.cpp
            tests/test_m2_group_bound_handshake.cpp
            tests/test_m4_peerauth_flood_hardening.cpp)
        # These objects satisfy the test executable's references before the
        # linker looks in the static library. The installed archive always
        # uses the fixed refresh floor, even when built alongside the tests.
        target_sources(robotweax_srt_tests PRIVATE
            src/crypto.cpp src/peer_authentication.cpp)
        target_compile_definitions(robotweax_srt_tests PRIVATE
            ROBOTWEAX_SRT_PEERAUTH_TEST_HOOKS)
        if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
            target_sources(robotweax_srt_tests PRIVATE
                tests/test_ag1_live_prepared.cpp tests/test_ag1_live_member_api.cpp)
            target_compile_definitions(robotweax_srt_tests PRIVATE ROBOTWEAX_SRT_PRIVATE_AG1_LIVE)
        endif()
        if(ROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES)
            target_compile_definitions(robotweax_srt_tests PRIVATE ROBOTWEAX_SRT_AG1_R6_FIXTURES)
        endif()
        if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1)
            target_compile_definitions(robotweax_srt_tests PRIVATE ROBOTWEAX_SRT_PRIVATE_AG1_P1)
        endif()
    endif()
    target_compile_definitions(robotweax_srt_tests PRIVATE
        ROBOTWEAX_SRT_MAX_GROUP_MEMBERS=${ROBOTWEAX_SRT_MAX_GROUP_MEMBERS}
        ROBOTWEAX_SRT_EXPECT_CRYPTO_BACKEND=${ROBOTWEAX_SRT_CRYPTO_BACKEND_ID})
    target_link_libraries(robotweax_srt_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    if(WIN32)
        target_link_libraries(robotweax_srt_tests PRIVATE advapi32)
        if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
            target_link_libraries(robotweax_srt_tests PRIVATE psapi)
        endif()
    endif()
    target_include_directories(robotweax_srt_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS)
        target_sources(robotweax_srt_tests PRIVATE
            experimental/transport_extensions/test_session_controller.cpp
            experimental/transport_extensions/test_socket_controller.cpp)
        target_include_directories(robotweax_srt_tests PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/transport_extensions")
    endif()
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_FILTERS)
        target_sources(robotweax_srt_tests PRIVATE
            experimental/packet_filters/test_member_filter.cpp
            experimental/packet_filters/test_xor_filter.cpp
            experimental/packet_filters/test_socket_filter.cpp)
        target_include_directories(robotweax_srt_tests PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/packet_filters")
        # Keep allocation interposition out of transport/sanitizer test binaries.
        add_executable(robotweax_srt_filter_allocation_tests
            tests/test_main.cpp experimental/packet_filters/test_filter_allocations.cpp)
        target_compile_features(robotweax_srt_filter_allocation_tests PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_filter_allocation_tests PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/packet_filters")
        target_link_libraries(robotweax_srt_filter_allocation_tests PRIVATE RobotweaxSRT::srt)
        add_test(NAME robotweax_srt_filter_allocation_tests
            COMMAND robotweax_srt_filter_allocation_tests)
        set_tests_properties(robotweax_srt_filter_allocation_tests PROPERTIES
            TIMEOUT 30 LABELS "experimental;extensions;allocation")
        add_executable(robotweax_srt_extension_filter_mutations
            fuzz/extension_mutation_driver.cpp fuzz/fuzz_extension_filter.cpp)
        target_compile_features(robotweax_srt_extension_filter_mutations PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_extension_filter_mutations PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/packet_filters")
        target_link_libraries(robotweax_srt_extension_filter_mutations PRIVATE RobotweaxSRT::srt)
        add_test(NAME robotweax_srt_extension_filter_mutations
            COMMAND robotweax_srt_extension_filter_mutations --runs 1000 --seed 1)
        set_tests_properties(robotweax_srt_extension_filter_mutations PROPERTIES
            TIMEOUT 30 LABELS "experimental;extensions;mutation")
    endif()
    target_compile_features(robotweax_srt_tests PRIVATE cxx_std_20)
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS)
        add_executable(robotweax_srt_extension_controller_mutations
            fuzz/extension_mutation_driver.cpp fuzz/fuzz_extension_controller.cpp)
        target_compile_features(robotweax_srt_extension_controller_mutations PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_extension_controller_mutations PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/transport_extensions")
        target_link_libraries(robotweax_srt_extension_controller_mutations PRIVATE RobotweaxSRT::srt)
        add_test(NAME robotweax_srt_extension_controller_mutations
            COMMAND robotweax_srt_extension_controller_mutations --runs 1000 --seed 1)
        set_tests_properties(robotweax_srt_extension_controller_mutations
            PROPERTIES TIMEOUT 30 LABELS "experimental;extensions;mutation")
    endif()
    # Keep transport-runtime, expensive encryption and retention regressions in
    # separate bounded runs. Every native case runs in exactly one partition.
    add_test(NAME robotweax_srt_tests
        COMMAND robotweax_srt_tests --exclude acp1 srt_compat_ compat_runtime_
            compat_group_closed_member_retains_bounded_copy key_length
            srt_compat_gcm_ srt_compat_sensor_gcm_bounded_sample_stream_
            srt_compat_bind_acquire srt_compat_group_acquire_ srt_compat_connection_local_name_
            srt_compat_group_pathid_
            compat_runtime_keeps_live_data_flowing_while_a_key_response_is_late
            stale_drop_coverage stale_nak standby_rtt_native_runtime_ compat_group_connect_joins_with_unread_messages_across_rollover
            tsbpd_rtt multicast_dispatch hybrid_ hybrid_network_ hybrid_key_network_ hybrid_load_network_ hybrid_soak_network_ hybrid_harness_network_ compat_idle_readiness_ arq_transport_ npd_
            kmreq_long_horizon_
            compat_group_ platform_timing_report
            peer_auth_ parallel_listener_setup_ g1_ g2_ ag1_ m2_gate1_ m2_group_bound_)
    # Reports sleep and timed-wait granularity of the host. Its own gate so a
    # workflow can print it with `ctest -V -R` without repeating other cases.
    add_test(NAME robotweax_srt_platform_timing_report
        COMMAND robotweax_srt_tests --include platform_timing_report)
    set_tests_properties(robotweax_srt_platform_timing_report
        PROPERTIES LABELS "unit;diagnostic")
    # The canonical group unit cases are a third of the aggregate's time; they
    # run in their own bounded process so neither sits near its budget on a
    # slow Debug or instrumented runner. Same ownership rules as above.
    add_test(NAME robotweax_srt_group_unit_tests
        COMMAND robotweax_srt_tests --include compat_group_ --exclude srt_compat_
            tsbpd_rtt compat_group_closed_member_retains_bounded_copy
            compat_group_connect_joins_with_unread_messages_across_rollover)
    set_tests_properties(robotweax_srt_group_unit_tests PROPERTIES LABELS "unit;group")
    add_test(NAME robotweax_srt_hybrid_model_tests
        COMMAND robotweax_srt_tests --include hybrid_ --exclude multicast_dispatch
            investigation_hybrid_ hybrid_network_ hybrid_key_network_
            hybrid_load_network_ hybrid_soak_network_ hybrid_harness_network_
            hybrid_return_lag_network_ srt_compat_ compat_runtime_ acp1 m2_group_bound_)
    set_tests_properties(robotweax_srt_hybrid_model_tests PROPERTIES LABELS "unit;hybrid")
    add_test(NAME robotweax_srt_hybrid_investigation_tests
        COMMAND robotweax_srt_tests --include investigation_hybrid_)
    set_tests_properties(robotweax_srt_hybrid_investigation_tests PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid")
    add_test(NAME robotweax_srt_npd_tests
        COMMAND robotweax_srt_tests --include npd_ --exclude peer_auth_)
    set_tests_properties(robotweax_srt_npd_tests PROPERTIES
        TIMEOUT 120 LABELS "network;integration;fec;npd")
    add_test(NAME robotweax_srt_arq_transport_tests
        COMMAND robotweax_srt_tests --include arq_transport_)
    set_tests_properties(robotweax_srt_arq_transport_tests
        PROPERTIES TIMEOUT 30 LABELS "network;integration;fec")
    # Real multicast and idle-watcher waits have their own bounded budgets;
    # do not charge all platform setup costs to the aggregate unit timeout.
    add_test(NAME robotweax_srt_multicast_dispatch_tests
        COMMAND robotweax_srt_tests --include multicast_dispatch --exclude
            multicast_dispatch_independent_ multicast_dispatch_coordinated_
            multicast_dispatch_native_)
    # Each serial partition owns complete cases and its own 30-second process
    # budget. The full direct selector remains available to qualification tools.
    set_tests_properties(robotweax_srt_multicast_dispatch_tests PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;multicast")
    add_test(NAME robotweax_srt_multicast_independent_tests
        COMMAND robotweax_srt_tests --include multicast_dispatch_independent_)
    set_tests_properties(robotweax_srt_multicast_independent_tests PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;multicast")
    # The two slow-receiver lifecycle cases deliberately wait for sequential
    # live playout and detachment. Give them separate bounded processes so
    # their cumulative waits cannot consume the other coordinated cases' budget.
    # Each native case still runs exactly once, with the same assertions.
    add_test(NAME robotweax_srt_multicast_coordinated_tests
        COMMAND robotweax_srt_tests --include multicast_dispatch_coordinated_
            --exclude multicast_dispatch_coordinated_slow_receiver_
            multicast_dispatch_coordinated_detached_member_)
    set_tests_properties(robotweax_srt_multicast_coordinated_tests PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;multicast")
    add_test(NAME robotweax_srt_multicast_slow_receiver_tests
        COMMAND robotweax_srt_tests --include multicast_dispatch_coordinated_slow_receiver_)
    set_tests_properties(robotweax_srt_multicast_slow_receiver_tests PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;multicast")
    add_test(NAME robotweax_srt_multicast_detachment_tests
        COMMAND robotweax_srt_tests --include multicast_dispatch_coordinated_detached_member_)
    set_tests_properties(robotweax_srt_multicast_detachment_tests PROPERTIES
        TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;multicast")
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_HYBRID_CONTROL)
        add_test(NAME robotweax_srt_multicast_startup_tests
            COMMAND robotweax_srt_tests --include multicast_dispatch_native_startup_)
        set_tests_properties(robotweax_srt_multicast_startup_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;multicast")
        add_test(NAME robotweax_srt_multicast_conclusions_tests
            COMMAND robotweax_srt_tests --include multicast_dispatch_native_conclusions_)
        set_tests_properties(robotweax_srt_multicast_conclusions_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;multicast")
        add_test(NAME robotweax_srt_multicast_control_tests
            COMMAND robotweax_srt_tests --include multicast_dispatch_native_ --exclude
                multicast_dispatch_native_startup_ multicast_dispatch_native_conclusions_
                multicast_dispatch_native_source_error_ multicast_dispatch_native_rejoin_)
        set_tests_properties(robotweax_srt_multicast_control_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;multicast")
        add_test(NAME robotweax_srt_multicast_source_error_tests
            COMMAND robotweax_srt_tests --include multicast_dispatch_native_source_error_)
        set_tests_properties(robotweax_srt_multicast_source_error_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;multicast")
        add_test(NAME robotweax_srt_multicast_rejoin_tests
            COMMAND robotweax_srt_tests --include multicast_dispatch_native_rejoin_)
        set_tests_properties(robotweax_srt_multicast_rejoin_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;multicast")
        add_test(NAME robotweax_srt_hybrid_harness_tests
            COMMAND robotweax_srt_tests --include hybrid_harness_network_)
        set_tests_properties(robotweax_srt_hybrid_harness_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;fault-injection;lifecycle"
            ENVIRONMENT "ROBOTWEAX_TEST_HYBRID_SOAK_SECONDS=4")
        add_test(NAME robotweax_srt_hybrid_network_tests
            COMMAND robotweax_srt_tests --include hybrid_network_ --exclude hybrid_network_multi_receiver_)
        set_tests_properties(robotweax_srt_hybrid_network_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;fault-injection")
        add_test(NAME robotweax_srt_hybrid_multi_control_tests
            COMMAND robotweax_srt_tests --include hybrid_network_multi_receiver_control_loss_)
        set_tests_properties(robotweax_srt_hybrid_multi_control_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;fault-injection")
        add_test(NAME robotweax_srt_hybrid_multi_quota_tests
            COMMAND robotweax_srt_tests --include hybrid_network_multi_receiver_stale_control_)
        set_tests_properties(robotweax_srt_hybrid_multi_quota_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;fault-injection")
        add_test(NAME robotweax_srt_hybrid_key_timing_tests
            COMMAND robotweax_srt_tests --include hybrid_key_network_delayed_reordered_requests_)
        set_tests_properties(robotweax_srt_hybrid_key_timing_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;key-management;fault-injection")
        add_test(NAME robotweax_srt_hybrid_key_response_tests
            COMMAND robotweax_srt_tests --include hybrid_key_network_old_response_)
        set_tests_properties(robotweax_srt_hybrid_key_response_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;key-management;fault-injection")
        add_test(NAME robotweax_srt_hybrid_key_multi_receiver_tests
            COMMAND robotweax_srt_tests --include hybrid_key_network_multi_receiver_pending_response_)
        set_tests_properties(robotweax_srt_hybrid_key_multi_receiver_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;key-management;fault-injection")
        add_test(NAME robotweax_srt_hybrid_key_admission_tests
            COMMAND robotweax_srt_tests --include hybrid_key_network_multi_receiver_late_admission_)
        set_tests_properties(robotweax_srt_hybrid_key_admission_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;key-management;fault-injection")
        add_test(NAME robotweax_srt_hybrid_return_lag_tests
            COMMAND robotweax_srt_tests --include hybrid_return_lag_network_)
        set_tests_properties(robotweax_srt_hybrid_return_lag_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;fault-injection")
        add_test(NAME robotweax_srt_hybrid_load_tests
            COMMAND robotweax_srt_tests --include hybrid_load_network_)
        set_tests_properties(robotweax_srt_hybrid_load_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;load;fault-injection")
        add_test(NAME robotweax_srt_hybrid_soak_tests
            COMMAND robotweax_srt_tests --include hybrid_soak_network_)
        set_tests_properties(robotweax_srt_hybrid_soak_tests PROPERTIES
            TIMEOUT 30 RUN_SERIAL TRUE LABELS "network;integration;hybrid;soak;fault-injection"
            ENVIRONMENT "ROBOTWEAX_TEST_HYBRID_SOAK_SECONDS=4")
    endif()
    add_test(NAME robotweax_srt_idle_readiness_tests
        COMMAND robotweax_srt_tests --include compat_idle_readiness_)
    set_tests_properties(robotweax_srt_multicast_dispatch_tests
        robotweax_srt_idle_readiness_tests PROPERTIES LABELS "network;integration")
    # Keep the deterministic multi-RTT simulation matrices independently
    # bounded instead of charging them to the general unit-test run.
    add_test(NAME robotweax_srt_tsbpd_rtt_tests
        COMMAND robotweax_srt_tests --include tsbpd_rtt)
    # Public socket API integration cases have their own bounded run.
    add_test(NAME robotweax_srt_socket_api_tests
        COMMAND robotweax_srt_tests --include srt_compat_
            --exclude acp1 key_length srt_compat_gcm_ srt_compat_session_auth_admission_
            srt_compat_sensor_gcm_bounded_sample_stream_
            srt_compat_bind_acquire srt_compat_group_acquire_ srt_compat_connection_local_name_
            srt_compat_group_pathid_)
    add_test(NAME robotweax_srt_session_auth_admission_tests
        COMMAND robotweax_srt_tests --include srt_compat_session_auth_admission_)
    set_tests_properties(robotweax_srt_session_auth_admission_tests PROPERTIES
        TIMEOUT 30 LABELS "encryption;integration;admission")
    add_test(NAME robotweax_srt_kmreq_long_horizon_tests
        COMMAND robotweax_srt_tests --include kmreq_long_horizon_
            --exclude acp1_ peer_auth_)
    set_tests_properties(robotweax_srt_kmreq_long_horizon_tests PROPERTIES
        TIMEOUT 30 LABELS "encryption;integration;key-management")
    # ACP1's socket and group scenario matrices have independent wall-clock
    # costs. Keep each mode bounded rather than charging them to one timeout.
    add_test(NAME robotweax_srt_acp1_tests
        COMMAND robotweax_srt_tests --include acp1
            --exclude acp1_rendezvous acp1_groups acp1_group_rendezvous
            acp1_kmreq_long_horizon)
    set_tests_properties(robotweax_srt_acp1_tests
        PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;acp1")
    # This partition also covers the Group Rendezvous gate in default builds.
    add_test(NAME robotweax_srt_acp1_group_rendezvous_tests
        COMMAND robotweax_srt_tests --include acp1_group_rendezvous)
    set_tests_properties(robotweax_srt_acp1_group_rendezvous_tests
        PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;acp1")
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1)
        add_test(NAME robotweax_srt_acp1_rendezvous_tests
            COMMAND robotweax_srt_tests --include acp1_rendezvous)
        set_tests_properties(robotweax_srt_acp1_rendezvous_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;acp1")
        add_test(NAME robotweax_srt_acp1_groups_tests
            COMMAND robotweax_srt_tests --include acp1_groups)
        set_tests_properties(robotweax_srt_acp1_groups_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;acp1")
        add_test(NAME robotweax_srt_acp1_kmreq_long_horizon_tests
            COMMAND robotweax_srt_tests --include acp1_kmreq_long_horizon)
        set_tests_properties(robotweax_srt_acp1_kmreq_long_horizon_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;acp1;key-management")
    endif()
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
        add_test(NAME robotweax_srt_peer_auth_unit_tests
            COMMAND robotweax_srt_tests --include peer_auth_
                --exclude peer_auth_public_ peer_auth_transport_
                peer_auth_admission_ peer_auth_kmreq_ peer_auth_flood_)
        set_tests_properties(robotweax_srt_peer_auth_unit_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_flood_tests
            COMMAND robotweax_srt_tests --include peer_auth_flood_)
        set_tests_properties(robotweax_srt_peer_auth_flood_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_m2_gate1_tests
            COMMAND robotweax_srt_tests --include m2_gate1_)
        set_tests_properties(robotweax_srt_peer_auth_m2_gate1_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_m2_group_tests
            COMMAND robotweax_srt_tests --include m2_group_bound_)
        set_tests_properties(robotweax_srt_peer_auth_m2_group_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_public_tests
            COMMAND robotweax_srt_tests --include peer_auth_public_)
        set_tests_properties(robotweax_srt_peer_auth_public_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_transport_tests
            COMMAND robotweax_srt_tests --include peer_auth_transport_)
        set_tests_properties(robotweax_srt_peer_auth_transport_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_admission_tests
            COMMAND robotweax_srt_tests --include peer_auth_admission_)
        set_tests_properties(robotweax_srt_peer_auth_admission_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_kmreq_long_horizon_tests
            COMMAND robotweax_srt_tests --include peer_auth_kmreq_)
        set_tests_properties(robotweax_srt_peer_auth_kmreq_long_horizon_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth;key-management")
        add_test(NAME robotweax_srt_parallel_listener_setup_tests
            COMMAND robotweax_srt_tests --include parallel_listener_setup_)
        set_tests_properties(robotweax_srt_parallel_listener_setup_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth")
        add_test(NAME robotweax_srt_peer_auth_g1_tests
            COMMAND robotweax_srt_tests --include g1_ --exclude ag1_)
        set_tests_properties(robotweax_srt_peer_auth_g1_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth;ag1")
        add_test(NAME robotweax_srt_peer_auth_g2_tests
            COMMAND robotweax_srt_tests --include g2_)
        set_tests_properties(robotweax_srt_peer_auth_g2_tests
            PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth;ag1")
        if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1)
            add_test(NAME robotweax_srt_ag1_child_profile_tests
                COMMAND robotweax_srt_tests --include ag1_child_profile_)
            set_tests_properties(robotweax_srt_ag1_child_profile_tests
                PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth;ag1")
        endif()
        if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
            add_test(NAME robotweax_srt_ag1_live_tests
                COMMAND robotweax_srt_tests --include ag1_
                    --exclude g2_ag1_ ag1_child_profile_ ag1_key_lifetime_)
            set_tests_properties(robotweax_srt_ag1_live_tests
                PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth;ag1")
            if(ROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES)
                add_test(NAME robotweax_srt_ag1_key_lifetime_tests
                    COMMAND robotweax_srt_tests --include ag1_key_lifetime_)
                set_tests_properties(robotweax_srt_ag1_key_lifetime_tests
                    PROPERTIES TIMEOUT 60 LABELS "encryption;experimental;peerauth;ag1")
            endif()
        endif()
    endif()
    # Native standby profiles each retain their own bounded 7s measurement
    # window; do not charge all profiles to the existing 30s unit partition.
    add_test(NAME robotweax_srt_standby_rtt_plain_group_tests
        COMMAND robotweax_srt_tests
            --include standby_rtt_native_runtime_plain_group)
    set_tests_properties(robotweax_srt_standby_rtt_plain_group_tests
        PROPERTIES TIMEOUT 30 LABELS "network;integration;standby-rtt")
    add_test(NAME robotweax_srt_standby_rtt_ctr_group_tests
        COMMAND robotweax_srt_tests
            --include standby_rtt_native_runtime_ctr_group)
    set_tests_properties(robotweax_srt_standby_rtt_ctr_group_tests
        PROPERTIES TIMEOUT 30 LABELS "network;integration;standby-rtt")
    add_test(NAME robotweax_srt_standby_rtt_session_auth_group_tests
        COMMAND robotweax_srt_tests
            --include standby_rtt_native_runtime_session_auth_group)
    set_tests_properties(robotweax_srt_standby_rtt_session_auth_group_tests
        PROPERTIES TIMEOUT 30 LABELS "network;integration;standby-rtt")
    add_test(NAME robotweax_srt_standby_rtt_one_sided_opt_in_rejects_without_downgrade_tests
        COMMAND robotweax_srt_tests
            --include standby_rtt_native_runtime_one_sided_opt_in_rejects_without_downgrade)
    set_tests_properties(robotweax_srt_standby_rtt_one_sided_opt_in_rejects_without_downgrade_tests
        PROPERTIES TIMEOUT 30 LABELS "network;integration;standby-rtt")
    if(ENABLE_AEAD_API_PREVIEW)
        add_test(NAME robotweax_srt_standby_rtt_gcm_group_tests
            COMMAND robotweax_srt_tests
                --include standby_rtt_native_runtime_gcm_group)
        set_tests_properties(robotweax_srt_standby_rtt_gcm_group_tests
            PROPERTIES TIMEOUT 30 LABELS "network;integration;standby-rtt")
    endif()
    add_test(NAME robotweax_srt_group_join_rollover_tests
        COMMAND robotweax_srt_tests --include compat_group_connect_joins_with_unread_messages_across_rollover)
    add_test(NAME robotweax_srt_transport_runtime_tests
        COMMAND robotweax_srt_tests --include compat_runtime_
            --exclude compat_runtime_rotation_ key_length
            compat_runtime_keeps_live_data_flowing_while_a_key_response_is_late
            stale_drop_coverage stale_nak)
    add_test(NAME robotweax_srt_stale_drop_coverage_tests
        COMMAND robotweax_srt_tests stale_drop_coverage)
    add_test(NAME robotweax_srt_stale_nak_tests
        COMMAND robotweax_srt_tests stale_nak)
    # The 64-caller IPv4/IPv6 continuity checks include deliberate live latency.
    # Keep their network waits outside the aggregate unit-runner deadline.
    add_test(NAME robotweax_srt_native_reuseport_tests
        COMMAND robotweax_srt_tests --include srt_compat_bind_acquire)
    set_tests_properties(robotweax_srt_native_reuseport_tests PROPERTIES
        TIMEOUT 30 LABELS "network;integration")
    add_test(NAME robotweax_srt_group_acquire_tests
        COMMAND robotweax_srt_tests --include srt_compat_group_acquire_)
    set_tests_properties(robotweax_srt_group_acquire_tests PROPERTIES
        TIMEOUT 30 LABELS "network;integration;group")
    # Address qualification opens several real connections with live delivery
    # waits. Keep it outside the aggregate native-runner deadline as well.
    add_test(NAME robotweax_srt_local_address_tests
        COMMAND robotweax_srt_tests --include srt_compat_connection_local_name_)
    add_test(NAME robotweax_srt_group_pathid_tests
        COMMAND robotweax_srt_tests --include srt_compat_group_pathid_)
    set_tests_properties(robotweax_srt_group_pathid_tests PROPERTIES
        TIMEOUT 30 LABELS "network;integration")
    set_tests_properties(robotweax_srt_local_address_tests PROPERTIES
        TIMEOUT 30 LABELS "network;integration")
    set_tests_properties(
        robotweax_srt_stale_drop_coverage_tests robotweax_srt_stale_nak_tests
        PROPERTIES TIMEOUT 30 LABELS "nak")
    if(ENABLE_AEAD_API_PREVIEW)
        # Paced public profile scenarios have a separate aggregate budget.
        add_test(NAME robotweax_srt_gcm_profile_tests
            COMMAND robotweax_srt_tests srt_compat_gcm_)
        set_tests_properties(robotweax_srt_gcm_profile_tests PROPERTIES
            TIMEOUT 30 LABELS "encryption;integration;profile")
        add_test(NAME robotweax_srt_sensor_gcm_aes128_tests
            COMMAND robotweax_srt_tests srt_compat_sensor_gcm_bounded_sample_stream_aes128)
        set_tests_properties(robotweax_srt_sensor_gcm_aes128_tests PROPERTIES
            TIMEOUT 30 LABELS "encryption;integration;profile")
        add_test(NAME robotweax_srt_sensor_gcm_aes192_tests
            COMMAND robotweax_srt_tests srt_compat_sensor_gcm_bounded_sample_stream_aes192)
        set_tests_properties(robotweax_srt_sensor_gcm_aes192_tests PROPERTIES
            TIMEOUT 30 LABELS "encryption;integration;profile")
        add_test(NAME robotweax_srt_sensor_gcm_aes256_tests
            COMMAND robotweax_srt_tests srt_compat_sensor_gcm_bounded_sample_stream_aes256)
        set_tests_properties(robotweax_srt_sensor_gcm_aes256_tests PROPERTIES
            TIMEOUT 30 LABELS "encryption;integration;profile")
    endif()
    add_test(NAME robotweax_srt_key_length_tests
        COMMAND robotweax_srt_tests --include key_length --exclude peer_auth_ g2_)
    add_test(NAME robotweax_srt_delayed_key_response_tests
        COMMAND robotweax_srt_tests
            compat_runtime_keeps_live_data_flowing_while_a_key_response_is_late)
    # Clock-driven rotation matrices are pure CPU work; sanitizer builds ran
    # the combined set close to the 30-second budget, so each matrix is its
    # own partition. The exclusions in the aggregates above still cover all.
    add_test(NAME robotweax_srt_rotation_ctr_tests
        COMMAND robotweax_srt_tests compat_runtime_rotation_loss_ctr_)
    add_test(NAME robotweax_srt_rotation_gcm_tests
        COMMAND robotweax_srt_tests compat_runtime_rotation_loss_gcm_)
    add_test(NAME robotweax_srt_rotation_transition_tests
        COMMAND robotweax_srt_tests compat_runtime_rotation_transitions_)
    add_test(NAME robotweax_srt_rotation_blackout_tests
        COMMAND robotweax_srt_tests compat_runtime_rotation_control_blackout_)
    add_test(NAME robotweax_srt_group_retention_prefix_tests
        COMMAND robotweax_srt_tests
            compat_group_closed_member_retains_bounded_copy_prefix)
    add_test(NAME robotweax_srt_group_retention_oversized_tests
        COMMAND robotweax_srt_tests
            compat_group_closed_member_retains_bounded_copy_after_oversized_message)
    set_tests_properties(
        robotweax_srt_tests robotweax_srt_group_unit_tests
        robotweax_srt_tsbpd_rtt_tests robotweax_srt_socket_api_tests
        robotweax_srt_hybrid_model_tests robotweax_srt_idle_readiness_tests
        robotweax_srt_transport_runtime_tests
        robotweax_srt_group_join_rollover_tests
        robotweax_srt_rotation_ctr_tests robotweax_srt_rotation_gcm_tests
        robotweax_srt_rotation_transition_tests
        robotweax_srt_rotation_blackout_tests robotweax_srt_key_length_tests
        robotweax_srt_delayed_key_response_tests
        robotweax_srt_group_retention_prefix_tests
        robotweax_srt_group_retention_oversized_tests
        robotweax_srt_platform_timing_report PROPERTIES TIMEOUT 30)
    set_tests_properties(robotweax_srt_delayed_key_response_tests PROPERTIES LABELS "encryption")
    set_tests_properties(robotweax_srt_rotation_ctr_tests
        robotweax_srt_rotation_gcm_tests robotweax_srt_rotation_transition_tests
        robotweax_srt_rotation_blackout_tests PROPERTIES LABELS "encryption")
    set_tests_properties(robotweax_srt_key_length_tests PROPERTIES LABELS "encryption")
    add_test(NAME robotweax_srt_rejects_empty_test_selection
        COMMAND robotweax_srt_tests robotweax_nonexistent_test_filter)
    add_test(NAME robotweax_srt_rejects_empty_exclusion_selection
        COMMAND robotweax_srt_tests --exclude "")
    add_test(NAME robotweax_srt_rejects_invalid_test_arguments
        COMMAND robotweax_srt_tests --unknown)
    add_test(NAME robotweax_srt_rejects_incomplete_include_selection
        COMMAND robotweax_srt_tests --include)
    add_test(NAME robotweax_srt_rejects_empty_include_exclusion_selection
        COMMAND robotweax_srt_tests --include compat_runtime_ --exclude compat_runtime_)
    set_tests_properties(robotweax_srt_rejects_empty_test_selection
        robotweax_srt_rejects_empty_exclusion_selection
        robotweax_srt_rejects_invalid_test_arguments
        robotweax_srt_rejects_incomplete_include_selection
        robotweax_srt_rejects_empty_include_exclusion_selection PROPERTIES WILL_FAIL TRUE)


    add_executable(robotweax_srt_scheduler_tests
        tests/test_main.cpp
        tests/test_caller_handshake_events.cpp
        tests/test_caller_handshake_sources.cpp
        tests/test_listener_connection_setup_sources.cpp
        tests/test_listener_handshake_sources.cpp
        tests/test_runtime_scheduler.cpp
        tests/test_thread_names.cpp
        tests/test_runtime_work_executor.cpp)
    target_link_libraries(robotweax_srt_scheduler_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    target_include_directories(robotweax_srt_scheduler_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(
        robotweax_srt_scheduler_tests PRIVATE cxx_std_20)

    # Environment and service-generation changes require an isolated process.
    add_executable(robotweax_srt_scheduler_service_tests
        tests/test_main.cpp
        tests/test_runtime_scheduler_service.cpp)
    target_link_libraries(robotweax_srt_scheduler_service_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    target_include_directories(robotweax_srt_scheduler_service_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(robotweax_srt_scheduler_service_tests PRIVATE cxx_std_20)
    add_test(NAME robotweax_srt_scheduler_service_tests
        COMMAND robotweax_srt_scheduler_service_tests)
    set_tests_properties(robotweax_srt_scheduler_service_tests PROPERTIES TIMEOUT 30)

    # Lifecycle tests intentionally manipulate process-wide startup and
    # cleanup state. Keep them in a separate process so their reference-count
    # assertions cannot be affected by other compatibility tests.
    set_property(SOURCE src/compat/socket_registry.cpp APPEND PROPERTY
        COMPILE_DEFINITIONS ROBOTWEAX_SRT_REGISTRY_TEST_HOOKS)
    add_executable(robotweax_srt_lifecycle_tests
        tests/test_main.cpp
        tests/test_lifecycle.cpp)
    target_link_libraries(robotweax_srt_lifecycle_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    target_include_directories(robotweax_srt_lifecycle_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(robotweax_srt_lifecycle_tests PRIVATE cxx_std_20)
    add_test(
        NAME robotweax_srt_lifecycle_tests
        COMMAND robotweax_srt_lifecycle_tests)
    set_tests_properties(
        robotweax_srt_lifecycle_tests
        PROPERTIES TIMEOUT 30)

    add_executable(
        robotweax_srt_process_exit_tests
        tests/process_exit_probe.cpp)
    target_link_libraries(
        robotweax_srt_process_exit_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    target_include_directories(
        robotweax_srt_process_exit_tests
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(
        robotweax_srt_process_exit_tests PRIVATE cxx_std_20)
    add_test(
        NAME robotweax_srt_process_exit_tests
        COMMAND robotweax_srt_process_exit_tests)
    set_tests_properties(
        robotweax_srt_process_exit_tests
        PROPERTIES TIMEOUT 5)
    endif()

    # A thread of the application keeps calling the library while exit()
    # runs static finalization without srt_cleanup().
    add_executable(robotweax_srt_exit_finalization_tests
        tests/exit_finalization_probe.cpp)
    target_link_libraries(robotweax_srt_exit_finalization_tests
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    target_compile_features(
        robotweax_srt_exit_finalization_tests PRIVATE cxx_std_20)
    set(exit_finalization_modes epoll-wait epoll-wait-socket socket-calls)
    if(NOT BUILD_SHARED_LIBS)
        list(APPEND exit_finalization_modes after-retirement)
    endif()
    foreach(mode IN LISTS exit_finalization_modes)
        add_test(NAME robotweax_srt_exit_finalization_${mode}
            COMMAND robotweax_srt_exit_finalization_tests ${mode})
        set_tests_properties(robotweax_srt_exit_finalization_${mode}
            PROPERTIES TIMEOUT 10)
    endforeach()

    if(NOT BUILD_SHARED_LIBS)
        add_executable(robotweax_srt_crypto_provider_exit_tests
            tests/crypto_provider_exit_probe.cpp)
        target_link_libraries(robotweax_srt_crypto_provider_exit_tests
            PRIVATE RobotweaxSRT::srt Threads::Threads)
        if(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "openssl")
            target_link_libraries(robotweax_srt_crypto_provider_exit_tests
                PRIVATE OpenSSL::Crypto)
            target_compile_definitions(robotweax_srt_crypto_provider_exit_tests
                PRIVATE ROBOTWEAX_SRT_PROBE_OPENSSL)
        elseif(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "mbedtls")
            target_compile_definitions(robotweax_srt_crypto_provider_exit_tests
                PRIVATE ROBOTWEAX_SRT_PROBE_MBEDTLS)
        endif()
        target_compile_features(
            robotweax_srt_crypto_provider_exit_tests PRIVATE cxx_std_20)
        add_test(NAME robotweax_srt_crypto_provider_exit
            COMMAND robotweax_srt_crypto_provider_exit_tests)
        set_tests_properties(robotweax_srt_crypto_provider_exit
            PROPERTIES TIMEOUT 10)
    endif()

    add_executable(
        robotweax_srt_global_lifecycle_tests
        tests/global_lifecycle_probe.cpp)
    target_link_libraries(
        robotweax_srt_global_lifecycle_tests
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(
        robotweax_srt_global_lifecycle_tests PRIVATE cxx_std_20)
    add_test(
        NAME robotweax_srt_global_lifecycle_tests
        COMMAND robotweax_srt_global_lifecycle_tests)
    set_tests_properties(
        robotweax_srt_global_lifecycle_tests
        PROPERTIES TIMEOUT 5)

    add_executable(robotweax_srt_late_cleanup_tests
        tests/late_cleanup_main.cpp tests/late_cleanup_probe.cpp)
    target_link_libraries(robotweax_srt_late_cleanup_tests PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_late_cleanup_tests PRIVATE cxx_std_20)
    set(ROBOTWEAX_SRT_LATE_CLEANUP_MODES
        socket startup-only retained epoll group restart explicit
        implicit-socket implicit-group implicit-epoll)
    foreach(mode IN LISTS ROBOTWEAX_SRT_LATE_CLEANUP_MODES)
        add_test(NAME robotweax_srt_late_cleanup_${mode}
            COMMAND robotweax_srt_late_cleanup_tests ${mode})
        set_tests_properties(robotweax_srt_late_cleanup_${mode} PROPERTIES TIMEOUT 10)
        if(BUILD_SHARED_LIBS)
            set_tests_properties(robotweax_srt_late_cleanup_${mode}
                PROPERTIES LABELS "shared-library")
        endif()
    endforeach()
    if(NOT BUILD_SHARED_LIBS)
        # Exercise a static libsrt embedded in a downstream shared library.
        set_property(TARGET robotweax_srt PROPERTY POSITION_INDEPENDENT_CODE ON)
        add_library(robotweax_srt_late_cleanup_wrapper SHARED tests/late_cleanup_probe.cpp)
        target_link_libraries(robotweax_srt_late_cleanup_wrapper PRIVATE RobotweaxSRT::srt)
        target_compile_features(robotweax_srt_late_cleanup_wrapper PRIVATE cxx_std_20)
        set_property(TARGET robotweax_srt_late_cleanup_wrapper PROPERTY WINDOWS_EXPORT_ALL_SYMBOLS ON)
        add_executable(robotweax_srt_embedded_cleanup_tests tests/late_cleanup_main.cpp)
        target_link_libraries(robotweax_srt_embedded_cleanup_tests PRIVATE robotweax_srt_late_cleanup_wrapper)
        foreach(mode IN LISTS ROBOTWEAX_SRT_LATE_CLEANUP_MODES)
            add_test(NAME robotweax_srt_embedded_cleanup_${mode}
                COMMAND robotweax_srt_embedded_cleanup_tests ${mode})
            set_tests_properties(robotweax_srt_embedded_cleanup_${mode} PROPERTIES TIMEOUT 10)
        endforeach()
    endif()

    if(BUILD_SHARED_LIBS)
        if(WIN32)
            add_executable(robotweax_srt_windows_dll_exit_tests tests/windows_dll_exit_probe.cpp)
            target_link_libraries(robotweax_srt_windows_dll_exit_tests PRIVATE RobotweaxSRT::srt ws2_32)
            target_compile_features(robotweax_srt_windows_dll_exit_tests PRIVATE cxx_std_20)
            foreach(mode IN ITEMS cleanup active)
                add_test(NAME robotweax_srt_windows_dll_exit_${mode}
                    COMMAND robotweax_srt_windows_dll_exit_tests ${mode})
                set_tests_properties(robotweax_srt_windows_dll_exit_${mode}
                    PROPERTIES TIMEOUT 15 LABELS "shared-library")
            endforeach()
        endif()

        # This probe must not link against Robotweax Transport: it loads only the
        # produced shared object and resolves the compatible C ABI at runtime.
        add_executable(
            robotweax_srt_shared_lifecycle_tests
            tests/shared_library_lifecycle_probe.cpp)
        add_dependencies(
            robotweax_srt_shared_lifecycle_tests robotweax_srt)
        target_include_directories(
            robotweax_srt_shared_lifecycle_tests
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        target_compile_features(
            robotweax_srt_shared_lifecycle_tests PRIVATE cxx_std_20)
        if(CMAKE_DL_LIBS)
            target_link_libraries(
                robotweax_srt_shared_lifecycle_tests
                PRIVATE ${CMAKE_DL_LIBS})
        endif()
        add_test(
            NAME robotweax_srt_shared_lifecycle_tests
            COMMAND robotweax_srt_shared_lifecycle_tests
                $<TARGET_FILE:robotweax_srt>)
        set_tests_properties(
            robotweax_srt_shared_lifecycle_tests
            PROPERTIES TIMEOUT 30)
    endif()

    if(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "openssl"
        AND UNIX AND NOT BUILD_SHARED_LIBS AND NOT OPENSSL_USE_STATIC_LIBS
        AND NOT OPENSSL_CRYPTO_LIBRARY MATCHES "\\.a$")
        # RAND_bytes interposition is confined to this separate test process.
        # RTLD_NEXT requires dynamic libcrypto; static-provider builds still
        # exercise the portable CryptoSession failure-policy unit tests.
        add_executable(robotweax_srt_crypto_setup_failure_tests
            tests/crypto_setup_failure_probe.cpp)
        target_link_libraries(robotweax_srt_crypto_setup_failure_tests
            PRIVATE RobotweaxSRT::srt Threads::Threads ${CMAKE_DL_LIBS})
        target_include_directories(robotweax_srt_crypto_setup_failure_tests
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        target_compile_features(robotweax_srt_crypto_setup_failure_tests
            PRIVATE cxx_std_20)
        set(crypto_setup_modes 0)
        if(ENABLE_AEAD_API_PREVIEW)
            list(APPEND crypto_setup_modes 1)
        endif()
        foreach(crypto_mode IN LISTS crypto_setup_modes)
            foreach(rendezvous IN ITEMS 0 1)
                # Calls 1/2 generate initial material; 3 and 4 draw the
                # independent responder and initiator DATA keys.
                foreach(failure_index IN ITEMS 0 3 4)
                    set(probe_name robotweax_srt_crypto_setup_${crypto_mode}_${rendezvous}_${failure_index})
                    add_test(NAME ${probe_name}
                        COMMAND robotweax_srt_crypto_setup_failure_tests
                            ${rendezvous} ${failure_index} ${crypto_mode})
                    set_tests_properties(${probe_name}
                        PROPERTIES TIMEOUT 15 LABELS "encryption")
                endforeach()
            endforeach()
        endforeach()
        add_test(NAME robotweax_srt_crypto_setup_optional_fallback
            COMMAND robotweax_srt_crypto_setup_failure_tests 0 99 0)
        set_tests_properties(robotweax_srt_crypto_setup_optional_fallback
            PROPERTIES TIMEOUT 15 LABELS "encryption")

        add_executable(robotweax_srt_random_identity_failure_tests
            tests/random_identity_failure_probe.cpp)
        target_link_libraries(robotweax_srt_random_identity_failure_tests
            PRIVATE RobotweaxSRT::srt ${CMAKE_DL_LIBS})
        target_compile_features(robotweax_srt_random_identity_failure_tests
            PRIVATE cxx_std_20)
        add_test(NAME robotweax_srt_random_identity_failure_tests
            COMMAND robotweax_srt_random_identity_failure_tests)
        set_tests_properties(robotweax_srt_random_identity_failure_tests
            PROPERTIES TIMEOUT 15)
    endif()

    if(UNIX AND NOT BUILD_SHARED_LIBS)
        add_executable(
            robotweax_srt_fork_tests
            tests/fork_probe.cpp)
        target_link_libraries(
            robotweax_srt_fork_tests
            PRIVATE RobotweaxSRT::srt Threads::Threads)
        target_include_directories(
            robotweax_srt_fork_tests
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        target_compile_features(
            robotweax_srt_fork_tests PRIVATE cxx_std_20)
        if(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "mbedtls")
            target_compile_definitions(robotweax_srt_fork_tests PRIVATE
                ROBOTWEAX_SRT_TEST_MBEDTLS_FORK_RNG)
        endif()
        add_test(
            NAME robotweax_srt_fork_tests
            COMMAND robotweax_srt_fork_tests)
        set_tests_properties(
            robotweax_srt_fork_tests
            PROPERTIES TIMEOUT 15)
    endif()

    add_executable(robotweax_srt_c_api_test tests/test_c_api.c)
    target_link_libraries(robotweax_srt_c_api_test PRIVATE RobotweaxSRT::srt)
    set_target_properties(robotweax_srt_c_api_test PROPERTIES LINKER_LANGUAGE CXX)
    add_test(NAME robotweax_srt_c_api_test COMMAND robotweax_srt_c_api_test)

    add_executable(robotweax_srt_compatible_header_test tests/test_srt_header.c)
    target_link_libraries(
        robotweax_srt_compatible_header_test PRIVATE RobotweaxSRT::srt)
    target_compile_features(
        robotweax_srt_compatible_header_test PRIVATE c_std_11)
    set_target_properties(
        robotweax_srt_compatible_header_test PROPERTIES LINKER_LANGUAGE CXX)
    add_test(
        NAME robotweax_srt_compatible_header_test
        COMMAND robotweax_srt_compatible_header_test)

    if(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "mbedtls")
        add_executable(robotweax_srt_mbedtls_provider_failures tests/mbedtls_provider_failures.cpp)
        target_compile_features(robotweax_srt_mbedtls_provider_failures PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_mbedtls_provider_failures PRIVATE include)
        target_link_libraries(robotweax_srt_mbedtls_provider_failures PRIVATE MbedTLS::mbedcrypto Threads::Threads)
        add_test(NAME robotweax_srt_mbedtls_provider_failures COMMAND robotweax_srt_mbedtls_provider_failures)
    endif()

    find_package(Python3 3.10 REQUIRED COMPONENTS Interpreter)
    if(ROBOTWEAX_SRT_BUILD_EXAMPLES)
        add_executable(robotweax_srt_application_statistics_tests
            examples/applications/test_statistics.cpp)
        target_compile_features(robotweax_srt_application_statistics_tests PRIVATE cxx_std_20)
        target_include_directories(robotweax_srt_application_statistics_tests
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)
        add_dependencies(robotweax_srt_contribution robotweax_srt_application_statistics_tests)
        add_test(NAME robotweax_srt_application_statistics
            COMMAND robotweax_srt_application_statistics_tests)
        set_tests_properties(robotweax_srt_application_statistics
            PROPERTIES TIMEOUT 5 LABELS "example;application")
        add_test(NAME robotweax_srt_application_process_support
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_process_support.py)
        # Allow interpreter startup/imports on loaded hosted Windows runners;
        # the mocked port-planning assertions and retry bounds remain unchanged.
        set_tests_properties(robotweax_srt_application_process_support
            PROPERTIES TIMEOUT 20 LABELS "example;application")
        add_test(NAME robotweax_srt_application_delivery_contracts
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_delivery_contracts.py)
        set_tests_properties(robotweax_srt_application_delivery_contracts
            PROPERTIES TIMEOUT 20 LABELS "example;application")
        add_test(NAME robotweax_srt_application_console_api
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_console.py)
        set_tests_properties(robotweax_srt_application_console_api
            PROPERTIES TIMEOUT 20 LABELS "example;application;security")
        set(ROBOTWEAX_SRT_SAMPLE_FFMPEG "" CACHE FILEPATH
            "Optional FFmpeg executable for application media tests (requires libx264)")
        if(ROBOTWEAX_SRT_SAMPLE_FFMPEG)
            add_test(NAME robotweax_srt_application_media
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_media.py
                    --binary $<TARGET_FILE:robotweax_srt_contribution>
                    --ffmpeg ${ROBOTWEAX_SRT_SAMPLE_FFMPEG})
            set_tests_properties(robotweax_srt_application_media
                PROPERTIES TIMEOUT 45 LABELS "example;application;media;integration")
        endif()
        set(application_crypto_modes ctr)
        if(ENABLE_AEAD_API_PREVIEW)
            list(APPEND application_crypto_modes gcm)
        endif()
        foreach(application_crypto IN LISTS application_crypto_modes)
            foreach(application_scenario IN ITEMS recovery recovery-arq recovery-fec
                    recovery-matrix-always recovery-arqfirst
                    contribution-backup contribution-broadcast device device-impaired)
                add_test(NAME robotweax_srt_application_${application_scenario}_${application_crypto}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_applications.py
                        --binary-dir $<TARGET_FILE_DIR:robotweax_srt_recovery>
                        --scenario ${application_scenario} --crypto ${application_crypto})
                set_tests_properties(robotweax_srt_application_${application_scenario}_${application_crypto}
                    PROPERTIES TIMEOUT 50 LABELS "example;integration;application")
            endforeach()
        endforeach()
        set(multicast_example_modes plain ctr)
        if(ENABLE_AEAD_API_PREVIEW)
            list(APPEND multicast_example_modes gcm)
        endif()
        foreach(multicast_mode IN LISTS multicast_example_modes)
            add_test(NAME robotweax_srt_multicast_example_${multicast_mode}
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_multicast.py
                    --binary $<TARGET_FILE:robotweax_srt_multicast>
                    --crypto ${multicast_mode})
            set_tests_properties(robotweax_srt_multicast_example_${multicast_mode}
                PROPERTIES TIMEOUT 35 LABELS "example;application;multicast;integration")
            if(ROBOTWEAX_SRT_SAMPLE_FFMPEG)
                add_test(NAME robotweax_srt_multicast_media_${multicast_mode}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_multicast.py
                        --binary $<TARGET_FILE:robotweax_srt_multicast>
                        --crypto ${multicast_mode}
                        --ffmpeg ${ROBOTWEAX_SRT_SAMPLE_FFMPEG})
                set_tests_properties(robotweax_srt_multicast_media_${multicast_mode}
                    PROPERTIES TIMEOUT 45 LABELS "example;application;multicast;media;integration")
            endif()
        endforeach()
        if(TARGET robotweax_srt_multicast_test)
            foreach(mode IN LISTS multicast_example_modes)
                add_test(NAME robotweax_srt_hybrid_multicast_sample_${mode}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_hybrid_multicast.py
                        --binary $<TARGET_FILE:robotweax_srt_multicast_test> --crypto ${mode})
                set_tests_properties(robotweax_srt_hybrid_multicast_sample_${mode}
                    PROPERTIES TIMEOUT 40 RUN_SERIAL TRUE LABELS "example;hybrid;network;multicast")
            endforeach()
            add_test(NAME robotweax_srt_hybrid_multicast_sample_buffered
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_hybrid_multicast.py
                    --binary $<TARGET_FILE:robotweax_srt_multicast_test> --latency-ms 1000)
            add_test(NAME robotweax_srt_hybrid_multicast_sample_wrong_key
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_hybrid_multicast.py
                    --binary $<TARGET_FILE:robotweax_srt_multicast> --wrong-key)
            set_tests_properties(robotweax_srt_hybrid_multicast_sample_buffered
                robotweax_srt_hybrid_multicast_sample_wrong_key
                PROPERTIES TIMEOUT 40 RUN_SERIAL TRUE LABELS "example;hybrid;network;multicast")
            set(hybrid_sample_validation enabled)
        else()
            set(hybrid_sample_validation disabled)
        endif()
        add_test(NAME robotweax_srt_hybrid_multicast_sample_options
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/applications/test_hybrid_multicast.py
                --binary $<TARGET_FILE:robotweax_srt_multicast> --validation ${hybrid_sample_validation})
        set_tests_properties(robotweax_srt_hybrid_multicast_sample_options
            PROPERTIES TIMEOUT 20 LABELS "example;hybrid;security")
        add_test(NAME robotweax_srt_demo_terminal_output
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_demo_terminal_output.py
                --message-demo $<TARGET_FILE:robotweax_srt_message_demo>
                --file-demo $<TARGET_FILE:robotweax_srt_file_demo>)
        set_tests_properties(robotweax_srt_demo_terminal_output
            PROPERTIES TIMEOUT 30 LABELS "example;integration;security")
        add_test(NAME robotweax_srt_udp_bridge_loopback
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_udp_bridge.py
                --demo $<TARGET_FILE:robotweax_srt_udp_bridge>)
        set_tests_properties(robotweax_srt_udp_bridge_loopback
            PROPERTIES TIMEOUT 120 LABELS "example;integration")
        add_test(NAME robotweax_srt_udp_bridge_arqfirst
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_udp_bridge.py
                --demo $<TARGET_FILE:robotweax_srt_udp_bridge> --arq-first-only)
        set_tests_properties(robotweax_srt_udp_bridge_arqfirst
            PROPERTIES TIMEOUT 30 LABELS "example;integration")
        foreach(message_demo_scenario IN ITEMS
                caller-listener
                rendezvous)
            add_test(
                NAME robotweax_srt_message_demo_${message_demo_scenario}
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_message_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_message_demo>
                    --scenario ${message_demo_scenario})
            set_tests_properties(
                robotweax_srt_message_demo_${message_demo_scenario}
                PROPERTIES TIMEOUT 20 LABELS "example;integration")
        endforeach()
        add_test(NAME robotweax_srt_message_demo_arqfirst
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_message_demo.py
                --demo $<TARGET_FILE:robotweax_srt_message_demo>
                --scenario caller-listener --arq-first)
        set_tests_properties(robotweax_srt_message_demo_arqfirst
            PROPERTIES TIMEOUT 20 LABELS "example;integration")
        add_test(NAME robotweax_srt_message_demo_arqfirst_listener
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_message_demo.py
                --demo $<TARGET_FILE:robotweax_srt_message_demo>
                --scenario caller-listener --arq-first-listener)
        set_tests_properties(robotweax_srt_message_demo_arqfirst_listener
            PROPERTIES TIMEOUT 20 LABELS "example;integration")
        add_test(NAME robotweax_srt_demo_fec_options
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_fec_options.py
                --message $<TARGET_FILE:robotweax_srt_message_demo>
                --recovery $<TARGET_FILE:robotweax_srt_recovery>
                --bridge $<TARGET_FILE:robotweax_srt_udp_bridge>)
        set_tests_properties(robotweax_srt_demo_fec_options
            PROPERTIES TIMEOUT 20 LABELS "example;application")
        set(control_demo_crypto_modes ctr)
        if(ENABLE_AEAD_API_PREVIEW)
            list(APPEND control_demo_crypto_modes gcm)
        endif()
        foreach(message_profile IN ITEMS control sensor)
            foreach(control_demo_crypto IN LISTS control_demo_crypto_modes)
                add_test(NAME robotweax_srt_${message_profile}_demo_${control_demo_crypto}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_message_demo.py
                        --demo $<TARGET_FILE:robotweax_srt_message_demo>
                        --scenario caller-listener --profile ${message_profile}
                        --crypto ${control_demo_crypto})
                set_tests_properties(robotweax_srt_${message_profile}_demo_${control_demo_crypto}
                    PROPERTIES TIMEOUT 20 LABELS "example;integration")
            endforeach()
        endforeach()
        foreach(file_demo_scenario IN ITEMS
                caller-listener
                rendezvous)
            add_test(
                NAME robotweax_srt_file_demo_${file_demo_scenario}
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_file_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_file_demo>
                    --scenario ${file_demo_scenario})
            set_tests_properties(
                robotweax_srt_file_demo_${file_demo_scenario}
                PROPERTIES TIMEOUT 30 LABELS "example;integration;file")
        endforeach()
        foreach(group_demo_scenario IN ITEMS
                broadcast
                backup-failover)
            add_test(
                NAME robotweax_srt_group_demo_${group_demo_scenario}
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_group_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_group_demo>
                    --scenario ${group_demo_scenario})
            set_tests_properties(
                robotweax_srt_group_demo_${group_demo_scenario}
                PROPERTIES TIMEOUT 35 LABELS "example;integration;group")
        endforeach()
        if(ENABLE_AEAD_API_PREVIEW)
            add_test(
                NAME robotweax_srt_message_demo_caller-listener_gcm
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_message_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_message_demo>
                    --scenario caller-listener
                    --crypto gcm)
            set_tests_properties(
                robotweax_srt_message_demo_caller-listener_gcm
                PROPERTIES TIMEOUT 20
                    LABELS "example;integration;encryption")
            add_test(
                NAME robotweax_srt_file_demo_caller-listener_gcm
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_file_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_file_demo>
                    --scenario caller-listener
                    --crypto gcm)
            set_tests_properties(
                robotweax_srt_file_demo_caller-listener_gcm
                PROPERTIES TIMEOUT 30
                    LABELS "example;integration;file;encryption")
            add_test(
                NAME robotweax_srt_group_demo_broadcast_gcm
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_group_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_group_demo>
                    --scenario broadcast
                    --crypto gcm)
            set_tests_properties(
                robotweax_srt_group_demo_broadcast_gcm
                PROPERTIES TIMEOUT 35
                    LABELS "example;integration;group;encryption")
            add_test(
                NAME robotweax_srt_group_demo_backup-failover_gcm
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_group_demo.py
                    --demo $<TARGET_FILE:robotweax_srt_group_demo>
                    --scenario backup-failover
                    --crypto gcm)
            set_tests_properties(
                robotweax_srt_group_demo_backup-failover_gcm
                PROPERTIES TIMEOUT 35
                    LABELS "example;integration;group;encryption")
            foreach(demo_crypto_kind IN ITEMS
                    message file group-broadcast group-backup)
                if(demo_crypto_kind MATCHES "^group-")
                    set(demo_crypto_target robotweax_srt_group_demo)
                else()
                    set(demo_crypto_target robotweax_srt_${demo_crypto_kind}_demo)
                endif()
                add_test(
                    NAME robotweax_srt_demo_crypto_mismatch_${demo_crypto_kind}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/examples/test_crypto_modes.py
                        --demo $<TARGET_FILE:${demo_crypto_target}>
                        --kind ${demo_crypto_kind})
                set_tests_properties(
                    robotweax_srt_demo_crypto_mismatch_${demo_crypto_kind}
                    PROPERTIES TIMEOUT 35 LABELS "example;integration;encryption")
            endforeach()
        endif()
    endif()
    if(BUILD_SHARED_LIBS)
        if(WIN32)
            get_filename_component(
                ROBOTWEAX_SRT_LINKER_DIRECTORY
                "${CMAKE_LINKER}"
                DIRECTORY)
            set(ROBOTWEAX_SRT_SYMBOL_INSPECTION_TOOL
                "${ROBOTWEAX_SRT_LINKER_DIRECTORY}/dumpbin.exe")
            if(NOT EXISTS "${ROBOTWEAX_SRT_SYMBOL_INSPECTION_TOOL}")
                message(FATAL_ERROR
                    "dumpbin.exe was not found next to the MSVC linker")
            endif()
        else()
            set(ROBOTWEAX_SRT_SYMBOL_INSPECTION_TOOL ${CMAKE_NM})
        endif()
        add_test(
            NAME robotweax_srt_export_manifest_tests
            COMMAND
                ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/verify_shared_library_exports.py
                --library $<TARGET_FILE:robotweax_srt>
                --manifest ${ROBOTWEAX_SRT_EXPORT_MANIFEST}
                ${ROBOTWEAX_SRT_EXPORT_TEST_HEADERS}
                --tool ${ROBOTWEAX_SRT_SYMBOL_INSPECTION_TOOL})
    endif()

    if(BUILD_SHARED_LIBS)
        set(ROBOTWEAX_SRT_SHARED_LIBRARY_TESTS
            robotweax_srt_shared_lifecycle_tests
            robotweax_srt_global_lifecycle_tests
            robotweax_srt_c_api_test
            robotweax_srt_compatible_header_test)
        list(APPEND ROBOTWEAX_SRT_SHARED_LIBRARY_TESTS
            robotweax_srt_export_manifest_tests)
        set_tests_properties(
            ${ROBOTWEAX_SRT_SHARED_LIBRARY_TESTS}
            PROPERTIES LABELS "shared-library")
    endif()

    if(UNIX)
        add_test(
            NAME robotweax_srt_remote_harness_tests
            COMMAND ${Python3_EXECUTABLE} -m unittest discover
                -s interop/tests -p test_*.py)
        set_tests_properties(
            robotweax_srt_remote_harness_tests
            PROPERTIES
                WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
                ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
    endif()
endif()

if(ROBOTWEAX_SRT_BUILD_BENCHMARKS)
    add_executable(robotweax_srt_nak_work_benchmark
        benchmarks/nak_work_benchmark.cpp)
    target_link_libraries(robotweax_srt_nak_work_benchmark PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_nak_work_benchmark PRIVATE cxx_std_20)

    add_executable(robotweax_srt_send_buffer_benchmark
        benchmarks/send_buffer_benchmark.cpp)
    target_link_libraries(robotweax_srt_send_buffer_benchmark
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_send_buffer_benchmark
        PRIVATE cxx_std_20)

    add_executable(robotweax_srt_send_buffer_probe_benchmark
        benchmarks/send_buffer_probe_benchmark.cpp)
    target_link_libraries(robotweax_srt_send_buffer_probe_benchmark
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_send_buffer_probe_benchmark
        PRIVATE cxx_std_20)

    # Diagnostic: a coordinated sender against loopback receivers; reads the
    # coordinator's counters through the private registry like the tests do.
    add_executable(robotweax_srt_coordinated_sender_benchmark
        benchmarks/coordinated_sender_benchmark.cpp)
    target_link_libraries(robotweax_srt_coordinated_sender_benchmark
        PRIVATE RobotweaxSRT::srt)
    target_include_directories(robotweax_srt_coordinated_sender_benchmark
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_features(robotweax_srt_coordinated_sender_benchmark
        PRIVATE cxx_std_20)

    add_executable(robotweax_srt_codec_benchmark benchmarks/codec_benchmark.cpp)
    target_link_libraries(robotweax_srt_codec_benchmark PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_codec_benchmark PRIVATE cxx_std_20)

    add_executable(robotweax_srt_fec_benchmark
        benchmarks/fec_benchmark.cpp)
    target_link_libraries(robotweax_srt_fec_benchmark
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_fec_benchmark
        PRIVATE cxx_std_20)

    add_executable(robotweax_srt_scalability_peer
        benchmarks/scalability_peer.cpp)
    target_link_libraries(robotweax_srt_scalability_peer
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_scalability_peer
        PRIVATE cxx_std_17)

    if(UNIX AND ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "openssl")
        add_executable(robotweax_srt_group_throughput_peer
            benchmarks/group_throughput_peer.cpp)
        target_link_libraries(robotweax_srt_group_throughput_peer
            PRIVATE RobotweaxSRT::srt OpenSSL::Crypto)
        target_compile_features(robotweax_srt_group_throughput_peer
            PRIVATE cxx_std_17)
    endif()

    add_executable(robotweax_srt_timer_wake_probe
        benchmarks/timer_wake_probe.cpp)
    target_link_libraries(robotweax_srt_timer_wake_probe
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_timer_wake_probe
        PRIVATE cxx_std_20)
    target_include_directories(robotweax_srt_timer_wake_probe
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

    if(TARGET robotweax_srt_group_throughput_peer
            AND ROBOTWEAX_SRT_BUILD_TESTS AND Python3_Interpreter_FOUND)
        add_test(
            NAME robotweax_srt_group_throughput_smoke
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/group_throughput_smoke.py
                --peer $<TARGET_FILE:robotweax_srt_group_throughput_peer>
                --output ${CMAKE_CURRENT_BINARY_DIR}/group-throughput-smoke.json)
        set_tests_properties(robotweax_srt_group_throughput_smoke
            PROPERTIES TIMEOUT 40 LABELS "benchmark;integration;group")
    endif()

    if(ROBOTWEAX_SRT_BUILD_TESTS AND Python3_Interpreter_FOUND)
        add_test(
            NAME robotweax_srt_many_socket_scalability_smoke
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/scalability_scorecard.py
                --topology many-socket
                --robotweax-peer
                    $<TARGET_FILE:robotweax_srt_scalability_peer>
                --profile robotweax-self
                --connections 1,4
                --message-sizes 188,1316
                --bytes-per-connection 131600
                --warmup 0
                --iterations 1
                --timeout-seconds 15
                --output
                    ${CMAKE_CURRENT_BINARY_DIR}/many-socket-smoke.json)
        set_tests_properties(
            robotweax_srt_many_socket_scalability_smoke
            PROPERTIES TIMEOUT 30 LABELS "benchmark;integration")
    endif()
endif()

# Synthetic caller for the private live AG1 profile. It uses source-private
# entry points, so it exists only in a static gate-ON build and is never
# installed.
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE AND NOT BUILD_SHARED_LIBS AND UNIX)
    add_executable(robotweax_srt_ag1_caller_fixture tools/ag1_caller_fixture.cpp)
    target_include_directories(robotweax_srt_ag1_caller_fixture
        PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(robotweax_srt_ag1_caller_fixture
        PRIVATE RobotweaxSRT::srt Threads::Threads)
    target_compile_features(robotweax_srt_ag1_caller_fixture PRIVATE cxx_std_20)
    if(TARGET robotweax_srt_tests)
        add_dependencies(robotweax_srt_tests robotweax_srt_ag1_caller_fixture)
        target_compile_definitions(robotweax_srt_tests PRIVATE
            ROBOTWEAX_SRT_AG1_CALLER_FIXTURE_PATH="$<TARGET_FILE:robotweax_srt_ag1_caller_fixture>")
    endif()
endif()

if(ROBOTWEAX_SRT_BUILD_TOOLS)
    add_executable(robotweax_srt_handshake_probe tools/handshake_probe.cpp)
    target_link_libraries(robotweax_srt_handshake_probe PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_handshake_probe PRIVATE cxx_std_20)

    add_executable(robotweax_srt_rejection_probe interop/rejection_probe.cpp)
    target_link_libraries(robotweax_srt_rejection_probe PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_rejection_probe PRIVATE cxx_std_20)

    add_executable(robotweax_srt_interop_peer interop/api_peer.cpp)
    target_link_libraries(
        robotweax_srt_interop_peer PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_interop_peer PRIVATE cxx_std_17)
    target_compile_definitions(robotweax_srt_interop_peer
        PRIVATE ROBOTWEAX_SRT_INTEROP_PEER=1)
    # This fixture belongs to the test executable, never to the library or
    # its exported API. Shared builds cannot access private registry state.
    if(ROBOTWEAX_SRT_BUILD_TESTS AND NOT BUILD_SHARED_LIBS)
        target_sources(robotweax_srt_interop_peer
            PRIVATE interop/initial_sequence_fixture.cpp)
        target_include_directories(robotweax_srt_interop_peer PRIVATE src)
        target_compile_features(robotweax_srt_interop_peer PRIVATE cxx_std_20)
        target_compile_definitions(robotweax_srt_interop_peer
            PRIVATE ROBOTWEAX_SRT_TEST_ISN_FIXTURE=1)
    endif()

    add_executable(robotweax_srt_timing_peer interop/timing_peer.cpp)
    target_link_libraries(
        robotweax_srt_timing_peer PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_timing_peer PRIVATE cxx_std_17)

    add_executable(robotweax_srt_group_timing_sender
        interop/group_timing_sender.cpp)
    target_link_libraries(
        robotweax_srt_group_timing_sender PRIVATE RobotweaxSRT::srt)
    target_compile_features(
        robotweax_srt_group_timing_sender PRIVATE cxx_std_17)

    add_executable(robotweax_srt_group_peer interop/group_peer.cpp)
    target_link_libraries(
        robotweax_srt_group_peer PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_group_peer PRIVATE cxx_std_17)

    if(ROBOTWEAX_SRT_BUILD_TESTS AND Python3_Interpreter_FOUND AND UNIX)
        add_test(NAME robotweax_srt_group_peer_version_syntax
            COMMAND ${CMAKE_COMMAND} -E env
                "ROBOTWEAX_SRT_TEST_GROUP_PEER=$<TARGET_FILE:robotweax_srt_group_peer>"
                ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/interop/tests/test_reference_version.py)
        add_test(NAME robotweax_srt_npd_interop_self
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_npd_interop.py
                --robotweax-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                --output ${CMAKE_CURRENT_BINARY_DIR}/npd-interop)
        set_tests_properties(robotweax_srt_npd_interop_self
            PROPERTIES TIMEOUT 90 LABELS "integration;handshake;npd")
        add_test(NAME robotweax_srt_identity_interop
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_identity_interop.py
                --robotweax-peer $<TARGET_FILE:robotweax_srt_interop_peer>)
        set_tests_properties(robotweax_srt_identity_interop
            PROPERTIES TIMEOUT 90 LABELS "integration;handshake;identity")

        add_test(
            NAME robotweax_srt_live_nak_gap_recovery
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_recovery_interop.py
                --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                --receiver-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                --loss-packets 3)
        set_tests_properties(robotweax_srt_live_nak_gap_recovery
            PROPERTIES TIMEOUT 40 LABELS "integration;live;reliability")

        add_test(
            NAME robotweax_srt_live_delayed_ack_no_retransmission
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_recovery_interop.py
                --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                --receiver-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                --scenario delayed-ack)
        set_tests_properties(robotweax_srt_live_delayed_ack_no_retransmission
            PROPERTIES TIMEOUT 40 LABELS "integration;live;reliability")

        add_test(
            NAME robotweax_srt_live_timing_smoke
            COMMAND ${Python3_EXECUTABLE}
                ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                --profile ts-1316 --messages 16 --latency-ms 40
                --timeout-seconds 10)
        set_tests_properties(
            robotweax_srt_live_timing_smoke
            PROPERTIES TIMEOUT 20 LABELS "timing")

        foreach(timing_profile IN ITEMS binary-1200 ts-1316)
            string(REPLACE "-" "_" timing_test_suffix ${timing_profile})
            add_test(
                NAME robotweax_srt_live_timing_encrypted_${timing_test_suffix}
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                    --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                    --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                    --profile ${timing_profile} --messages 384
                    --bitrate-bps 7520000 --latency-ms 120
                    --timeout-seconds 10 --pbkeylen 32
                    --km-refresh-rate 64 --km-preannounce 20
                    --minimum-key-transitions 3
                CONFIGURATIONS Release)
            set_tests_properties(
                robotweax_srt_live_timing_encrypted_${timing_test_suffix}
                PROPERTIES TIMEOUT 20 LABELS "timing;encryption")
        endforeach()

        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            foreach(timing_profile IN ITEMS binary-1200 ts-1316)
                string(REPLACE "-" "_" timing_test_suffix ${timing_profile})
                set(timing_kernel_pcr_limit)
                if(timing_profile STREQUAL "ts-1316")
                    set(timing_kernel_pcr_limit
                        --maximum-pcr-span-rate-error-ppm 5000)
                endif()
                add_test(
                    NAME robotweax_srt_live_timing_linux_software_timestamp_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --profile ${timing_profile} --messages 96
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 10
                        --udp-timestamp-source linux-software
                        --maximum-egress-p99-9-us 20000
                        --maximum-burst-depth 8
                        ${timing_kernel_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_linux_software_timestamp_${timing_test_suffix}
                    PROPERTIES TIMEOUT 20
                        LABELS "timing;kernel-timestamp;linux")

                add_test(
                    NAME robotweax_srt_live_timing_backup_group_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_group_timing_sender>
                        --connection-mode backup-group
                        --group-failover-after 48
                        --profile ${timing_profile} --messages 96
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 10
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_backup_group_${timing_test_suffix}
                    PROPERTIES TIMEOUT 20 LABELS "timing;group")

                add_test(
                    NAME robotweax_srt_live_timing_backup_group_encrypted_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_group_timing_sender>
                        --connection-mode backup-group
                        --group-failover-after 192
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 15 --pbkeylen 32
                        --km-refresh-rate 64 --km-preannounce 20
                        --minimum-key-transitions 3
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_backup_group_encrypted_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;group;encryption")

                set(timing_replay_pcr_limit)
                if(timing_profile STREQUAL "ts-1316")
                    set(timing_replay_pcr_limit
                        --maximum-pcr-span-rate-error-ppm 5000)
                endif()
                add_test(
                    NAME robotweax_srt_live_timing_backup_group_encrypted_replay_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_group_timing_sender>
                        --connection-mode backup-group
                        --group-failover-after 96
                        --group-unacknowledged-replay
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 500
                        --timeout-seconds 15 --pbkeylen 32
                        --km-refresh-rate 32 --km-preannounce 10
                        --minimum-key-transitions 3
                        --maximum-egress-p99-9-us 20000
                        --maximum-tsbpd-phase-range-us 2000
                        --maximum-burst-depth 8
                        ${timing_replay_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_backup_group_encrypted_replay_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;group;encryption")

                set(timing_outage_pcr_limit)
                if(timing_profile STREQUAL "ts-1316")
                    set(timing_outage_pcr_limit
                        --maximum-pcr-span-rate-error-ppm 5000)
                endif()
                add_test(
                    NAME robotweax_srt_live_timing_backup_group_encrypted_path_outage_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_group_timing_sender>
                        --connection-mode backup-group
                        --group-failover-after 48
                        --group-path-outage
                        --group-maximum-failover-delay-ms 1500
                        --profile ${timing_profile} --messages 320
                        --bitrate-bps 7520000 --latency-ms 300
                        --timeout-seconds 15 --pbkeylen 32
                        --km-refresh-rate 32 --km-preannounce 10
                        --minimum-key-transitions 3
                        --maximum-egress-p99-9-us 20000
                        --maximum-burst-depth 8
                        ${timing_outage_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_backup_group_encrypted_path_outage_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;group;encryption;fault")

                add_test(
                    NAME robotweax_srt_live_timing_backup_group_encrypted_path_outage_ipv6_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_group_timing_sender>
                        --connection-mode backup-group
                        --group-failover-after 48
                        --group-path-outage
                        --group-maximum-failover-delay-ms 1500
                        --profile ${timing_profile} --messages 320
                        --bitrate-bps 7520000 --latency-ms 300
                        --timeout-seconds 15 --host ::1 --udp-host ::1
                        --pbkeylen 32 --km-refresh-rate 32
                        --km-preannounce 10 --minimum-key-transitions 3
                        --maximum-egress-p99-9-us 20000
                        --maximum-burst-depth 8
                        ${timing_outage_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_backup_group_encrypted_path_outage_ipv6_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;group;encryption;fault;ipv6")

                add_test(
                    NAME robotweax_srt_live_timing_rendezvous_clear_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --connection-mode rendezvous
                        --profile ${timing_profile} --messages 96
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 10
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_rendezvous_clear_${timing_test_suffix}
                    PROPERTIES TIMEOUT 20 LABELS "timing;rendezvous")

                add_test(
                    NAME robotweax_srt_live_timing_rendezvous_encrypted_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --connection-mode rendezvous
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 10 --pbkeylen 32
                        --km-refresh-rate 64 --km-preannounce 20
                        --minimum-key-transitions 3
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_rendezvous_encrypted_${timing_test_suffix}
                    PROPERTIES TIMEOUT 20
                        LABELS "timing;rendezvous;encryption")

                set(timing_rendezvous_fec_pcr_limit)
                if(timing_profile STREQUAL "ts-1316")
                    set(timing_rendezvous_fec_pcr_limit
                        --maximum-pcr-span-rate-error-ppm 5000)
                endif()
                add_test(
                    NAME robotweax_srt_live_timing_rendezvous_encrypted_fec_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --connection-mode rendezvous
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 300
                        --timeout-seconds 15 --pbkeylen 32
                        --km-refresh-rate 64 --km-preannounce 20
                        --minimum-key-transitions 3
                        --fault-profile fec-source-drop
                        --fec-profile matrix
                        --maximum-egress-p99-9-us 20000
                        --maximum-burst-depth 8
                        ${timing_rendezvous_fec_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_rendezvous_encrypted_fec_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;rendezvous;encryption;fec;fault")

                add_test(
                    NAME robotweax_srt_live_timing_ipv6_clear_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --profile ${timing_profile} --messages 96
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 10 --host ::1 --udp-host ::1
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_ipv6_clear_${timing_test_suffix}
                    PROPERTIES TIMEOUT 20 LABELS "timing;ipv6")

                add_test(
                    NAME robotweax_srt_live_timing_ipv6_encrypted_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 120
                        --timeout-seconds 10 --host ::1 --udp-host ::1
                        --pbkeylen 32 --km-refresh-rate 64
                        --km-preannounce 20 --minimum-key-transitions 3
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_ipv6_encrypted_${timing_test_suffix}
                    PROPERTIES TIMEOUT 20
                        LABELS "timing;ipv6;encryption")

                set(timing_ipv6_fault_pcr_limit)
                if(timing_profile STREQUAL "ts-1316")
                    set(timing_ipv6_fault_pcr_limit
                        --maximum-pcr-span-rate-error-ppm 5000)
                endif()
                add_test(
                    NAME robotweax_srt_live_timing_ipv6_encrypted_fault_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 300
                        --timeout-seconds 15 --host ::1 --udp-host ::1
                        --pbkeylen 32 --km-refresh-rate 64
                        --km-preannounce 20 --minimum-key-transitions 3
                        --fault-profile loss-delay-reorder
                        --maximum-egress-p99-9-us 20000
                        --maximum-burst-depth 8
                        ${timing_ipv6_fault_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_ipv6_encrypted_fault_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;ipv6;encryption;fault")

                add_test(
                    NAME robotweax_srt_live_timing_encrypted_fault_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 300
                        --timeout-seconds 15 --pbkeylen 32
                        --km-refresh-rate 64 --km-preannounce 20
                        --minimum-key-transitions 3
                        --fault-profile loss-delay-reorder
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_encrypted_fault_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25 LABELS "timing;encryption;fault")

                set(timing_fec_pcr_limit)
                if(timing_profile STREQUAL "ts-1316")
                    set(timing_fec_pcr_limit
                        --maximum-pcr-span-rate-error-ppm 5000)
                endif()
                foreach(timing_fec_profile IN ITEMS row column)
                    add_test(
                        NAME robotweax_srt_live_timing_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --pbkeylen 32
                            --km-refresh-rate 64 --km-preannounce 20
                            --minimum-key-transitions 3
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;encryption;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_ipv6_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --host ::1 --udp-host ::1
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_ipv6_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;ipv6;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_ipv6_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --host ::1 --udp-host ::1
                            --pbkeylen 32 --km-refresh-rate 64
                            --km-preannounce 20 --minimum-key-transitions 3
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_ipv6_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;ipv6;encryption;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_rendezvous_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --connection-mode rendezvous
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_rendezvous_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;rendezvous;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_rendezvous_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --connection-mode rendezvous
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --pbkeylen 32
                            --km-refresh-rate 64 --km-preannounce 20
                            --minimum-key-transitions 3
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_rendezvous_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;rendezvous;encryption;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_ipv6_rendezvous_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --connection-mode rendezvous
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --host ::1 --udp-host ::1
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_ipv6_rendezvous_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;ipv6;rendezvous;fec;fault")

                    add_test(
                        NAME robotweax_srt_live_timing_ipv6_rendezvous_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --connection-mode rendezvous
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --host ::1 --udp-host ::1
                            --pbkeylen 32 --km-refresh-rate 64
                            --km-preannounce 20 --minimum-key-transitions 3
                            --fault-profile fec-source-drop
                            --fec-profile ${timing_fec_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_ipv6_rendezvous_encrypted_fec_${timing_fec_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;ipv6;rendezvous;encryption;fec;fault")
                endforeach()

                add_test(
                    NAME robotweax_srt_live_timing_encrypted_fec_${timing_test_suffix}
                    COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                        --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                        --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                        --profile ${timing_profile} --messages 384
                        --bitrate-bps 7520000 --latency-ms 300
                        --timeout-seconds 15 --pbkeylen 32
                        --km-refresh-rate 64 --km-preannounce 20
                        --minimum-key-transitions 3
                        --fault-profile fec-source-drop
                        --fec-profile matrix
                        --maximum-egress-p99-9-us 20000
                        --maximum-burst-depth 8
                        ${timing_fec_pcr_limit}
                    CONFIGURATIONS Release)
                set_tests_properties(
                    robotweax_srt_live_timing_encrypted_fec_${timing_test_suffix}
                    PROPERTIES TIMEOUT 25
                        LABELS "timing;encryption;fec;fault")

                foreach(timing_fec_burst_profile IN ITEMS column matrix)
                    add_test(
                        NAME robotweax_srt_live_timing_fec_burst_${timing_fec_burst_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15
                            --fault-profile fec-burst-drop
                            --fec-profile ${timing_fec_burst_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_fec_burst_${timing_fec_burst_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;fec;fault;burst")

                    add_test(
                        NAME robotweax_srt_live_timing_encrypted_fec_burst_${timing_fec_burst_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --pbkeylen 32
                            --km-refresh-rate 64 --km-preannounce 20
                            --minimum-key-transitions 3
                            --fault-profile fec-burst-drop
                            --fec-profile ${timing_fec_burst_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_encrypted_fec_burst_${timing_fec_burst_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;encryption;fec;fault;burst")
                endforeach()

                foreach(timing_fec_compound_profile IN ITEMS column matrix)
                    add_test(
                        NAME robotweax_srt_live_timing_ipv6_rendezvous_fec_compound_${timing_fec_compound_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --connection-mode rendezvous
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --host ::1 --udp-host ::1
                            --fault-profile fec-burst-delay-reorder
                            --fec-profile ${timing_fec_compound_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_ipv6_rendezvous_fec_compound_${timing_fec_compound_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;ipv6;rendezvous;fec;fault;compound")

                    add_test(
                        NAME robotweax_srt_live_timing_ipv6_rendezvous_encrypted_fec_compound_${timing_fec_compound_profile}_${timing_test_suffix}
                        COMMAND ${Python3_EXECUTABLE}
                            ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                            --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                            --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                            --connection-mode rendezvous
                            --profile ${timing_profile} --messages 384
                            --bitrate-bps 7520000 --latency-ms 300
                            --timeout-seconds 15 --host ::1 --udp-host ::1
                            --pbkeylen 32 --km-refresh-rate 64
                            --km-preannounce 20 --minimum-key-transitions 3
                            --fault-profile fec-burst-delay-reorder
                            --fec-profile ${timing_fec_compound_profile}
                            --maximum-egress-p99-9-us 20000
                            --maximum-burst-depth 8
                            ${timing_fec_pcr_limit}
                        CONFIGURATIONS Release)
                    set_tests_properties(
                        robotweax_srt_live_timing_ipv6_rendezvous_encrypted_fec_compound_${timing_fec_compound_profile}_${timing_test_suffix}
                        PROPERTIES TIMEOUT 25
                            LABELS "timing;ipv6;rendezvous;encryption;fec;fault;compound")
                endforeach()
            endforeach()

            add_test(
                NAME robotweax_srt_live_timing_fault_smoke
                COMMAND ${Python3_EXECUTABLE}
                    ${CMAKE_CURRENT_SOURCE_DIR}/interop/run_live_timing_interop.py
                    --timing-peer $<TARGET_FILE:robotweax_srt_timing_peer>
                    --sender-peer $<TARGET_FILE:robotweax_srt_interop_peer>
                    --profile ts-1316 --messages 4096
                    --bitrate-bps 7520000 --latency-ms 600
                    --timeout-seconds 20
                    --fault-profile loss-delay-reorder
                    --maximum-egress-p99-9-us 20000
                    --maximum-burst-depth 8
                    --maximum-pcr-span-rate-error-ppm 5000
                CONFIGURATIONS Release)
            set_tests_properties(
                robotweax_srt_live_timing_fault_smoke
                PROPERTIES TIMEOUT 30 LABELS "timing")
        endif()
    endif()

    add_executable(robotweax_srt_crypto_soak tools/crypto_soak.cpp)
    target_link_libraries(robotweax_srt_crypto_soak
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_crypto_soak PRIVATE cxx_std_20)
    add_executable(robotweax_srt_fec_chain_soak
        tools/fec_chain_soak.cpp)
    target_link_libraries(robotweax_srt_fec_chain_soak
        PRIVATE RobotweaxSRT::srt)
    target_compile_features(robotweax_srt_fec_chain_soak PRIVATE cxx_std_20)
    if(ROBOTWEAX_SRT_BUILD_TESTS)
        add_test(
            NAME robotweax_srt_crypto_soak_smoke
            COMMAND robotweax_srt_crypto_soak
                --rotations 32 --seed 1)
        set_tests_properties(
            robotweax_srt_crypto_soak_smoke
            PROPERTIES LABELS "soak")
        add_test(
            NAME robotweax_srt_fec_chain_soak_smoke
            COMMAND robotweax_srt_fec_chain_soak
                --iterations 16 --seed 1)
        set_tests_properties(
            robotweax_srt_fec_chain_soak_smoke
            PROPERTIES TIMEOUT 30 LABELS "soak;fec")
    endif()
endif()

if(ROBOTWEAX_SRT_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "Fuzz targets require Clang")
    endif()
    target_compile_options(robotweax_srt PRIVATE -fsanitize=fuzzer-no-link,address,undefined)
    # Ordinary tests and installed consumers also link this instrumented library.
    # Supply sanitizer runtimes without introducing libFuzzer's main function.
    target_link_options(robotweax_srt PUBLIC -fsanitize=fuzzer-no-link,address,undefined)
    add_executable(fuzz_packet_decode fuzz/fuzz_packet_decode.cpp)
    target_link_libraries(fuzz_packet_decode PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_packet_decode PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_packet_decode PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_handshake_decode fuzz/fuzz_handshake_decode.cpp)
    target_link_libraries(fuzz_handshake_decode PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_handshake_decode PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_handshake_decode PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_key_material_decode
        fuzz/fuzz_key_material_decode.cpp)
    target_link_libraries(fuzz_key_material_decode
        PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_key_material_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_key_material_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_group_membership_decode
        fuzz/fuzz_group_membership_decode.cpp)
    target_link_libraries(fuzz_group_membership_decode
        PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_group_membership_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_group_membership_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_fec_control_decode
        fuzz/fuzz_fec_control_decode.cpp)
    target_link_libraries(fuzz_fec_control_decode
        PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_fec_control_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_fec_control_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)

    add_executable(fuzz_null_packet_deletion fuzz/fuzz_null_packet_deletion.cpp)
    target_include_directories(fuzz_null_packet_deletion PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(fuzz_null_packet_deletion PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_null_packet_deletion
        PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_null_packet_deletion
        PRIVATE -fsanitize=fuzzer,address,undefined)

    # The hybrid control codecs are compiled into every build; only their
    # use is behind the experimental option.
    add_executable(fuzz_hybrid_control_decode
        fuzz/fuzz_hybrid_control_decode.cpp)
    target_include_directories(fuzz_hybrid_control_decode PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(fuzz_hybrid_control_decode
        PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_hybrid_control_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_hybrid_control_decode
        PRIVATE -fsanitize=fuzzer,address,undefined)

    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS)
        add_executable(fuzz_extension_controller fuzz/fuzz_extension_controller.cpp)
        target_include_directories(fuzz_extension_controller PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/transport_extensions")
        target_link_libraries(fuzz_extension_controller PRIVATE RobotweaxSRT::srt)
        target_compile_options(fuzz_extension_controller PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_extension_controller PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_FILTERS)
        add_executable(fuzz_extension_filter fuzz/fuzz_extension_filter.cpp)
        target_include_directories(fuzz_extension_filter PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/experimental/packet_filters")
        target_link_libraries(fuzz_extension_filter PRIVATE RobotweaxSRT::srt)
        target_compile_options(fuzz_extension_filter PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_extension_filter PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1)
        add_executable(fuzz_acp1_control_open fuzz/fuzz_acp1_control_open.cpp)
        target_link_libraries(fuzz_acp1_control_open PRIVATE RobotweaxSRT::srt)
        target_compile_options(fuzz_acp1_control_open PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_acp1_control_open PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
    if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
        add_executable(fuzz_peer_authentication fuzz/fuzz_peer_authentication.cpp)
        target_include_directories(fuzz_peer_authentication PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(fuzz_peer_authentication PRIVATE RobotweaxSRT::srt)
        if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1)
            target_compile_definitions(fuzz_peer_authentication PRIVATE ROBOTWEAX_SRT_PRIVATE_AG1_P1)
        endif()
        target_compile_options(fuzz_peer_authentication PRIVATE -fsanitize=fuzzer,address,undefined)
        target_link_options(fuzz_peer_authentication PRIVATE -fsanitize=fuzzer,address,undefined)
    endif()
    add_executable(fuzz_aead_packet_open
        fuzz/fuzz_aead_packet_open.cpp)
    target_link_libraries(fuzz_aead_packet_open
        PRIVATE RobotweaxSRT::srt)
    target_compile_options(fuzz_aead_packet_open
        PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(fuzz_aead_packet_open
        PRIVATE -fsanitize=fuzzer,address,undefined)
endif()

configure_package_config_file(
    cmake/RobotweaxSRTConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/RobotweaxSRTConfig.cmake"
    INSTALL_DESTINATION "${ROBOTWEAX_SRT_INSTALL_CMAKEDIR}")
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/RobotweaxSRTConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMinorVersion)

if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
    set(ROBOTWEAX_SRT_PC_PREFIX "${CMAKE_INSTALL_PREFIX}")
    set(ROBOTWEAX_SRT_PC_LIBDIR "${CMAKE_INSTALL_LIBDIR}")
else()
    # Compute the relocatable prefix from native absolute paths.  Using
    # Unix-rooted placeholders (for example, "/lib/pkgconfig" and "/")
    # is not portable to CMake running on Windows.
    set(ROBOTWEAX_SRT_PC_LAYOUT_ROOT
        "${CMAKE_CURRENT_BINARY_DIR}/robotweax-srt-pc-layout")
    set(ROBOTWEAX_SRT_PC_LAYOUT_DIRECTORY
        "${ROBOTWEAX_SRT_PC_LAYOUT_ROOT}/${CMAKE_INSTALL_LIBDIR}/pkgconfig")
    file(RELATIVE_PATH ROBOTWEAX_SRT_PC_PREFIX_RELATIVE
        "${ROBOTWEAX_SRT_PC_LAYOUT_DIRECTORY}"
        "${ROBOTWEAX_SRT_PC_LAYOUT_ROOT}")
    set(ROBOTWEAX_SRT_PC_PREFIX
        "\${pcfiledir}/${ROBOTWEAX_SRT_PC_PREFIX_RELATIVE}")
    set(ROBOTWEAX_SRT_PC_LIBDIR
        "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
if(IS_ABSOLUTE "${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}")
    set(ROBOTWEAX_SRT_PC_INCLUDEDIR "${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}")
else()
    set(ROBOTWEAX_SRT_PC_INCLUDEDIR
        "\${prefix}/${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}")
endif()
set(ROBOTWEAX_SRT_PC_PRIVATE_LIBS "${CMAKE_THREAD_LIBS_INIT}")
if(ROBOTWEAX_SRT_CRYPTO_BACKEND STREQUAL "bcrypt")
    string(APPEND ROBOTWEAX_SRT_PC_PRIVATE_LIBS " -lbcrypt")
endif()
if(NOT BUILD_SHARED_LIBS AND NOT MSVC)
    set(ROBOTWEAX_SRT_PKGCONFIG_CXX_LIBS "" CACHE STRING
        "Override the static pkg-config C++ runtime flags (space-separated)")
    include(cmake/StaticPkgConfigRuntime.cmake)
    robotweax_srt_static_pkgconfig_runtime(ROBOTWEAX_SRT_PC_CXX_RUNTIME)
    string(APPEND ROBOTWEAX_SRT_PC_PRIVATE_LIBS " ${ROBOTWEAX_SRT_PC_CXX_RUNTIME}")
endif()
set(ROBOTWEAX_SRT_PC_LINK_OPTIONS "")
if(ROBOTWEAX_SRT_BUILD_FUZZERS)
    # pkg-config consumers need the same runtimes as CMake consumers, including
    # when the instrumented library is shared.
    set(ROBOTWEAX_SRT_PC_LINK_OPTIONS " -fsanitize=fuzzer-no-link,address,undefined")
endif()
set(ROBOTWEAX_SRT_PC_CFLAGS "")
if(WIN32 AND BUILD_SHARED_LIBS)
    string(APPEND ROBOTWEAX_SRT_PC_CFLAGS " -DROBOTWEAX_SRT_SHARED -DSRT_DYNAMIC")
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1)
    string(APPEND ROBOTWEAX_SRT_PC_CFLAGS " -DROBOTWEAX_SRT_EXPERIMENTAL_ACP1")
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH)
    string(APPEND ROBOTWEAX_SRT_PC_CFLAGS " -DROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH")
endif()
if(ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_HYBRID_CONTROL)
    string(APPEND ROBOTWEAX_SRT_PC_CFLAGS " -DROBOTWEAX_SRT_EXPERIMENTAL_HYBRID_CONTROL")
endif()
if(ENABLE_AEAD_API_PREVIEW)
    string(APPEND ROBOTWEAX_SRT_PC_CFLAGS " -DENABLE_AEAD_API_PREVIEW")
endif()
if(ENABLE_MAXREXMITBW)
    string(APPEND ROBOTWEAX_SRT_PC_CFLAGS " -DENABLE_MAXREXMITBW")
endif()
string(STRIP "${ROBOTWEAX_SRT_PC_CFLAGS}" ROBOTWEAX_SRT_PC_CFLAGS)
if(WIN32)
    string(APPEND ROBOTWEAX_SRT_PC_PRIVATE_LIBS " -lws2_32")
    if(ROBOTWEAX_SRT_WINDOWS_TIMER_PERIOD)
        string(APPEND ROBOTWEAX_SRT_PC_PRIVATE_LIBS " -lwinmm")
    endif()
endif()
string(STRIP
    "${ROBOTWEAX_SRT_PC_PRIVATE_LIBS}"
    ROBOTWEAX_SRT_PC_PRIVATE_LIBS)
configure_file(
    cmake/robotweax-srt.pc.in
    "${CMAKE_CURRENT_BINARY_DIR}/robotweax-srt.pc"
    @ONLY)
configure_file(
    cmake/srt.pc.in
    "${CMAKE_CURRENT_BINARY_DIR}/srt.pc"
    @ONLY)

install(TARGETS robotweax_srt EXPORT RobotweaxSRTTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    INCLUDES DESTINATION ${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR})
install(FILES
    include/robotweax_srt.h
    include/srt.h
    DESTINATION ${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR})
install(FILES
    include/srt/access_control.h
    include/srt/logging_api.h
    include/srt/srt.h
    include/srt/version.h
    DESTINATION ${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}/srt)
if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
    install(FILES include/robotweax/srt/private/ag1_live_member_v1.h
        DESTINATION ${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}/robotweax/srt/private)
endif()
set(ROBOTWEAX_SRT_PUBLIC_COMPATIBILITY_MANIFESTS
    compat/robotweax-0.2-aead-fixtures.json
    compat/robotweax-0.2-aead.json
    compat/srt-1.5.7-api.json)
install(FILES
    LICENSE
    README.md
    CHANGELOG.md
    CONTRIBUTING.md
    SECURITY.md
    THIRD_PARTY.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt
    COMPONENT documentation)
install(DIRECTORY docs/
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/docs
    COMPONENT documentation
    FILES_MATCHING PATTERN "*.md")
install(FILES examples/ios/README.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/examples/ios
    COMPONENT documentation)
install(FILES examples/ios/pacing/README.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/examples/ios/pacing
    COMPONENT documentation)
install(FILES examples/README.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/examples
    COMPONENT documentation)
install(FILES examples/applications/README.md
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/examples/applications
    COMPONENT documentation)
install(FILES
    examples/installed-consumer/CMakeLists.txt
    examples/installed-consumer/main.cpp
    examples/installed-consumer/README.md
    DESTINATION
        ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/examples/installed-consumer
    COMPONENT documentation)
install(FILES ${ROBOTWEAX_SRT_PUBLIC_COMPATIBILITY_MANIFESTS}
    DESTINATION ${CMAKE_INSTALL_DATADIR}/doc/robotweax_srt/compat
    COMPONENT documentation)
install(FILES ${ROBOTWEAX_SRT_ABI_BASELINE_FILE}
    ${ROBOTWEAX_SRT_RELEASE_ABI_BASELINE_FILE}
    DESTINATION ${CMAKE_INSTALL_DATADIR}/robotweax_srt/abi)
install(EXPORT RobotweaxSRTTargets
    NAMESPACE RobotweaxSRT::
    DESTINATION ${ROBOTWEAX_SRT_INSTALL_CMAKEDIR})
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/RobotweaxSRTConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/RobotweaxSRTConfigVersion.cmake"
    DESTINATION ${ROBOTWEAX_SRT_INSTALL_CMAKEDIR})
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/robotweax-srt.pc"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
if(ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT)
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/srt.pc"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endif()

if(ROBOTWEAX_SRT_BUILD_TESTS)
    find_program(ROBOTWEAX_SRT_PKG_CONFIG_EXECUTABLE pkg-config)
    # Published version snapshots remain frozen. Development exports must match
    # the current inventory exactly; the contract harness separately preserves
    # the released inventory and checks the declared additive extension.
    add_test(
        NAME robotweax_srt_abi_baseline_tests
        COMMAND ${CMAKE_COMMAND} -E compare_files
            ${ROBOTWEAX_SRT_PUBLIC_SYMBOLS_FILE}
            ${ROBOTWEAX_SRT_ABI_BASELINE_FILE})
    set_tests_properties(
        robotweax_srt_abi_baseline_tests
        PROPERTIES LABELS "abi;package")

    add_test(
        NAME robotweax_srt_package_consumer_tests
        COMMAND ${CMAKE_COMMAND}
            -DROBOTWEAX_SRT_SOURCE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}
            -DROBOTWEAX_SRT_CONSUMER_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/package_consumer
            -DROBOTWEAX_SRT_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/package-consumer
            -DROBOTWEAX_SRT_BUILD_CONFIG=$<CONFIG>
            -DROBOTWEAX_SRT_GENERATOR=${CMAKE_GENERATOR}
            -DROBOTWEAX_SRT_MAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}
            -DROBOTWEAX_SRT_GENERATOR_PLATFORM=${CMAKE_GENERATOR_PLATFORM}
            -DROBOTWEAX_SRT_GENERATOR_TOOLSET=${CMAKE_GENERATOR_TOOLSET}
            -DROBOTWEAX_SRT_MBEDTLS_ROOT=${MbedTLS_ROOT}
            -DROBOTWEAX_SRT_OPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR}
            -DROBOTWEAX_SRT_INSTALL_BINDIR=${CMAKE_INSTALL_BINDIR}
            -DROBOTWEAX_SRT_INSTALL_DATADIR=${CMAKE_INSTALL_DATADIR}
            -DROBOTWEAX_SRT_INSTALL_INCLUDEDIR=${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}
            -DROBOTWEAX_SRT_INSTALL_LAYOUT=${ROBOTWEAX_SRT_INSTALL_LAYOUT}
            -DROBOTWEAX_SRT_BASE_INCLUDEDIR=${CMAKE_INSTALL_INCLUDEDIR}
            -DROBOTWEAX_SRT_INSTALL_LIBDIR=${CMAKE_INSTALL_LIBDIR}
            -DROBOTWEAX_SRT_INSTALL_CMAKEDIR=${ROBOTWEAX_SRT_INSTALL_CMAKEDIR}
            -DROBOTWEAX_SRT_C_COMPILER=${CMAKE_C_COMPILER}
            -DROBOTWEAX_SRT_CXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DROBOTWEAX_SRT_PYTHON_EXECUTABLE=${Python3_EXECUTABLE}
            "-DROBOTWEAX_SRT_C_FLAGS=${CMAKE_C_FLAGS}"
            "-DROBOTWEAX_SRT_CXX_FLAGS=${CMAKE_CXX_FLAGS}"
            "-DROBOTWEAX_SRT_EXE_LINKER_FLAGS=${CMAKE_EXE_LINKER_FLAGS}"
            -DROBOTWEAX_SRT_PKG_CONFIG_EXECUTABLE=${ROBOTWEAX_SRT_PKG_CONFIG_EXECUTABLE}
            -DROBOTWEAX_SRT_SYSTEM_NAME=${CMAKE_SYSTEM_NAME}
            -DROBOTWEAX_SRT_BUILD_SHARED_LIBS=${BUILD_SHARED_LIBS}
            -DROBOTWEAX_SRT_MAXREXMITBW=${ENABLE_MAXREXMITBW}
            -DROBOTWEAX_SRT_AEAD_API_PREVIEW=${ENABLE_AEAD_API_PREVIEW}
            -DROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT=${ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT}
            -DROBOTWEAX_SRT_PACKAGE_VERSION=${PROJECT_VERSION}
            -DROBOTWEAX_SRT_COMPATIBLE_SRT_VERSION=${ROBOTWEAX_SRT_COMPATIBLE_SRT_VERSION}
            -DROBOTWEAX_SRT_PRIVATE_AG1_LIVE=${ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/package_consumer/run.cmake)
    # Negative control for the installed private boundary. With the live gate
    # OFF nothing may appear under robotweax/; with it ON only the one header.
    if(ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE)
        set(ROBOTWEAX_SRT_PACKAGE_PLANTED_HEADER "robotweax/srt/private/other_v1.h")
        set(ROBOTWEAX_SRT_PACKAGE_PLANTED_REFUSAL
            "unexpected private header in the package: robotweax/srt/private/other_v1.h")
    else()
        set(ROBOTWEAX_SRT_PACKAGE_PLANTED_HEADER "robotweax/srt/private/ag1_live_member_v1.h")
        set(ROBOTWEAX_SRT_PACKAGE_PLANTED_REFUSAL
            "private native C\\+\\+ headers were installed as public package headers")
    endif()
    add_test(
        NAME robotweax_srt_package_consumer_refuses_other_private_headers
        COMMAND ${CMAKE_COMMAND}
            -DROBOTWEAX_SRT_SOURCE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}
            -DROBOTWEAX_SRT_CONSUMER_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/tests/package_consumer
            -DROBOTWEAX_SRT_TEST_ROOT=${CMAKE_CURRENT_BINARY_DIR}/package-consumer-planted
            -DROBOTWEAX_SRT_BUILD_CONFIG=$<CONFIG>
            -DROBOTWEAX_SRT_GENERATOR=${CMAKE_GENERATOR}
            -DROBOTWEAX_SRT_MAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}
            -DROBOTWEAX_SRT_GENERATOR_PLATFORM=${CMAKE_GENERATOR_PLATFORM}
            -DROBOTWEAX_SRT_GENERATOR_TOOLSET=${CMAKE_GENERATOR_TOOLSET}
            -DROBOTWEAX_SRT_MBEDTLS_ROOT=${MbedTLS_ROOT}
            -DROBOTWEAX_SRT_OPENSSL_ROOT_DIR=${OPENSSL_ROOT_DIR}
            -DROBOTWEAX_SRT_INSTALL_BINDIR=${CMAKE_INSTALL_BINDIR}
            -DROBOTWEAX_SRT_INSTALL_DATADIR=${CMAKE_INSTALL_DATADIR}
            -DROBOTWEAX_SRT_INSTALL_INCLUDEDIR=${ROBOTWEAX_SRT_PUBLIC_INCLUDEDIR}
            -DROBOTWEAX_SRT_INSTALL_LAYOUT=${ROBOTWEAX_SRT_INSTALL_LAYOUT}
            -DROBOTWEAX_SRT_BASE_INCLUDEDIR=${CMAKE_INSTALL_INCLUDEDIR}
            -DROBOTWEAX_SRT_INSTALL_LIBDIR=${CMAKE_INSTALL_LIBDIR}
            -DROBOTWEAX_SRT_INSTALL_CMAKEDIR=${ROBOTWEAX_SRT_INSTALL_CMAKEDIR}
            -DROBOTWEAX_SRT_C_COMPILER=${CMAKE_C_COMPILER}
            -DROBOTWEAX_SRT_CXX_COMPILER=${CMAKE_CXX_COMPILER}
            -DROBOTWEAX_SRT_PYTHON_EXECUTABLE=${Python3_EXECUTABLE}
            "-DROBOTWEAX_SRT_C_FLAGS=${CMAKE_C_FLAGS}"
            "-DROBOTWEAX_SRT_CXX_FLAGS=${CMAKE_CXX_FLAGS}"
            "-DROBOTWEAX_SRT_EXE_LINKER_FLAGS=${CMAKE_EXE_LINKER_FLAGS}"
            -DROBOTWEAX_SRT_PKG_CONFIG_EXECUTABLE=${ROBOTWEAX_SRT_PKG_CONFIG_EXECUTABLE}
            -DROBOTWEAX_SRT_SYSTEM_NAME=${CMAKE_SYSTEM_NAME}
            -DROBOTWEAX_SRT_BUILD_SHARED_LIBS=${BUILD_SHARED_LIBS}
            -DROBOTWEAX_SRT_MAXREXMITBW=${ENABLE_MAXREXMITBW}
            -DROBOTWEAX_SRT_AEAD_API_PREVIEW=${ENABLE_AEAD_API_PREVIEW}
            -DROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT=${ROBOTWEAX_SRT_INSTALL_LIBSRT_PKGCONFIG_COMPAT}
            -DROBOTWEAX_SRT_PACKAGE_VERSION=${PROJECT_VERSION}
            -DROBOTWEAX_SRT_COMPATIBLE_SRT_VERSION=${ROBOTWEAX_SRT_COMPATIBLE_SRT_VERSION}
            -DROBOTWEAX_SRT_PRIVATE_AG1_LIVE=${ROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE}
            -DROBOTWEAX_SRT_PLANT_HEADER=${ROBOTWEAX_SRT_PACKAGE_PLANTED_HEADER}
            -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/package_consumer/run.cmake)
    set_tests_properties(robotweax_srt_package_consumer_refuses_other_private_headers
        PROPERTIES
            LABELS "package"
            PASS_REGULAR_EXPRESSION "${ROBOTWEAX_SRT_PACKAGE_PLANTED_REFUSAL}"
            TIMEOUT 120)
    set(ROBOTWEAX_SRT_PACKAGE_TEST_LABELS "package")
    if(BUILD_SHARED_LIBS)
        list(APPEND ROBOTWEAX_SRT_PACKAGE_TEST_LABELS "shared-library")
    endif()
    set_tests_properties(robotweax_srt_package_consumer_tests
        PROPERTIES
            LABELS "${ROBOTWEAX_SRT_PACKAGE_TEST_LABELS}"
            TIMEOUT 120)
endif()
