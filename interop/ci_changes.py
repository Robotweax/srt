#!/usr/bin/env python3
"""Conservative path classifier for Robotweax SRT CI jobs."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, fields
from pathlib import PurePosixPath


CPP_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"}
DOCUMENTATION_FILES = {
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "SECURITY.md",
}
FORMAT_TOOLING_FILES = {
    ".clang-format",
    ".clang-format-ignore",
    "tools/clang_format.py",
    "interop/tests/test_clang_format_tool.py",
}
PROVERIF_TOOLING_FILES = {
    "tools/build_proverif.py",
    "tools/run_proverif.py",
}
PYTHON_TOOLING_FILES = {
    "tools/mobile_configure.py",
    "interop/tests/test_mobile_configure.py",
    "tools/check_dco.py",
    "tools/python",
    "interop/tests/test_dco.py",
    "interop/tests/test_python_launcher.py",
    "interop/tests/test_ci_gate.py",
    "interop/tests/test_ci_artifact_license.py",
    "interop/tests/test_ci_build_scope.py",
    "tools/build_proverif.py",
    "tools/run_proverif.py",
    "tools/verify_release_tag.py",
    "interop/tests/test_build_proverif.py",
    "interop/tests/test_macos_ci_batches.py",
    "interop/tests/test_release_tag.py",
    "tools/tests/test_action_pins.py",
}
# The macOS batch driver is only executed by the macOS Release and Debug test
# steps. Its unit tests mock ctest, so a change must also run those jobs.
MACOS_TEST_DRIVER_FILES = {
    "tools/run_macos_ci_tests.py",
}
MBEDTLS_TOOLING_FILES = {
    "tools/build_mbedtls.py",
    "tools/qualify_mbedtls_reference.py",
    "interop/run_mbedtls_peers.py",
    "tests/test_mbedtls_configuration.py",
}
MULTICAST_TOOLING_FILES = {
    "tools/qualify_multicast.py",
    "interop/tests/test_multicast_qualification.py",
}
HYBRID_TOOLING_FILES = {
    "tools/qualify_hybrid_soak.py",
    "interop/tests/test_hybrid_soak_qualification.py",
}
PEERAUTH_COMPAT_FILES = {
    "interop/run_peer_authentication_compat.py",
}
GOSRT_TOOLING_FILES = {
    "interop/run_gosrt_interop.py",
    "interop/tests/test_gosrt_interop.py",
}
SRTGO_TOOLING_FILES = {
    "interop/run_srtgo_interop.py",
    "interop/tests/test_srtgo_interop.py",
}
DOCUMENTATION_TOOLING_FILES = {
    "tests/package_consumer/check_documentation.py",
}
STANDALONE_WORKFLOW_FILES = {
    ".github/workflows/packaging.yml",
    ".github/workflows/release-integrations.yml",
    ".github/workflows/timing-diagnostics.yml",
    ".github/workflows/windows-sdk.yml",
}
# Only known package inputs bypass the broad build-system fallback. New files
# and the top-level CMakeLists remain conservative until classified explicitly.
PACKAGE_FILES = {
    "cmake/RobotweaxSRTConfig.cmake.in",
    "cmake/srt.pc.in",
    "cmake/robotweax-srt.pc.in",
    "cmake/public-symbols.txt",
    "tests/package_consumer/CMakeLists.txt",
    "tests/package_consumer/run.cmake",
    "tests/package_consumer/c_consumer.c",
    "tests/package_consumer/native_c_consumer.c",
    "tests/package_consumer/cpp_consumer.cpp",
    "tests/package_consumer/pkgconfig_consumer.cpp",
    "tests/package_consumer/ffmpeg_configure_probe.c",
}
# Every ABI baseline, including ones added by future releases.
ABI_BASELINE_PREFIX = "cmake/abi/robotweax-srt-"
AEAD_CONTRACT_FILES = {
    "compat/robotweax-0.2-aead-fixtures.json",
    "compat/robotweax-0.2-aead.json",
}
API_CONTRACT_FILES = {
    "compat/srt-1.5.7-api.json",
}
SHARED_LIBRARY_INPUTS = {
    "src/c_api.cpp",
    "tests/global_lifecycle_probe.cpp",
    "tests/late_cleanup_main.cpp",
    "tests/late_cleanup_probe.cpp",
    "tests/shared_library_lifecycle_probe.cpp",
    "tests/test_c_api.c",
    "tests/test_srt_header.c",
    "tests/verify_shared_library_exports.py",
    "tests/windows_dll_exit_probe.cpp",
}
THREAD_TOKENS = {
    "compat_groups",
    "connection",
    "dispatcher",
    "epoll",
    "group_api",
    "group_io_snapshot",
    "group_multicast_emitter",
    "group_packet_encoder",
    "group_send_coordinator",
    "group_unicast_budget",
    "lifecycle",
    "listener",
    "message_io",
    "process_exit",
    "readiness",
    "registry",
    "runtime",
    "socket",
    "thread",
    "udp",
}
FUZZ_TOKENS = {
    "acp1",
    "ag1",
    "codec",
    "connection_group",
    "crypto",
    "extension",
    "fec",
    "handshake",
    "hybrid_control",
    "hybrid_exchange",
    "hybrid_native",
    "implementation_identity",
    "key_material",
    "npd",
    "packet",
    "peer_authentication",
    "peerauth",
    "session_authentication",
    "socket_options",
    "standby_rtt",
}
CRYPTO_TOKENS = (
    "crypto",
    "encrypt",
    "key_material",
    "bcrypt",
    "mbedtls",
    "openssl",
    "aead",
    "aes",
    "gcm",
    "ctr",
    "authentication",
    "passphrase",
    "acp1",
    "peerauth",
    "p256",
)
UDP_BATCHING_TOKENS = (
    "udp",
    "socket",
    "channel",
    "transport_runtime",
    "multicast",
    "epoll",
)
MULTICAST_TOKENS = (
    "multicast",
    "group",
    "udp",
    "channel",
    "transport_runtime",
    "crypto",
)
GOSRT_TOKENS = (
    "handshake",
    "crypto",
    "encrypt",
    "key_material",
    "session",
    "connection",
    "packet",
    "codec",
    "srt_api",
    "socket_options",
)
SRTGO_TOKENS = GOSRT_TOKENS + ("rendezvous",)
ACP1_TOKENS = (
    "acp1",
    "session_authentication",
)
PEERAUTH_TOKENS = (
    "peer_authentication",
    "peerauth",
    "ag1",
)
HYBRID_TOKENS = (
    "hybrid",
    "platform_timer",
    "runtime_scheduler",
)
# Sources whose names carry none of the tokens above but which contain code
# behind an experimental or private build option (ACP1, PEERAUTH, hybrid
# control, AG1). Only the experimental qualification job compiles that code,
# so a change to one of these files selects it, on Linux.
# interop/tests/test_ci_changes.py checks this list against the tree.
EXPERIMENTAL_BUILD_MACRO_PATTERN = (
    r"ROBOTWEAX_SRT_(PRIVATE_AG1|EXPERIMENTAL_(ACP1|PEERAUTH|HYBRID))"
)
EXPERIMENTAL_GATED_SOURCES = frozenset((
    "include/robotweax/srt/crypto.hpp",
    "include/robotweax/srt/crypto_provider.hpp",
    "include/robotweax/srt/handshake.hpp",
    "include/robotweax/srt/handshake_datagram.hpp",
    "include/robotweax/srt/handshake_extensions.hpp",
    "include/robotweax/srt/socket_options.hpp",
    "src/compat/connection.cpp",
    "src/compat/connection.hpp",
    "src/compat/group_api.cpp",
    "src/compat/group_config.cpp",
    "src/compat/group_prepared_admission.cpp",
    "src/compat/group_prepared_admission.hpp",
    "src/compat/group_registry.cpp",
    "src/compat/group_registry.hpp",
    "src/compat/group_runtime_admission.cpp",
    "src/compat/group_runtime_admission.hpp",
    "src/compat/group_send_coordinator.cpp",
    "src/compat/group_send_coordinator.hpp",
    "src/compat/handshake_flight_assembler.hpp",
    "src/compat/listener_connection_setup.hpp",
    "src/compat/listener_connection_setup_sources.cpp",
    "src/compat/listener_connection_setup_sources.hpp",
    "src/compat/listener_handshake_router.cpp",
    "src/compat/message_io.cpp",
    "src/compat/peer_credentials.hpp",
    "src/compat/peer_setup_observation.hpp",
    "src/compat/public_socket_options.hpp",
    "src/compat/socket_options.cpp",
    "src/compat/socket_registry.cpp",
    "src/compat/socket_registry.hpp",
    "src/compat/srt_api.cpp",
    "src/compat/transport_runtime.cpp",
    "src/compat/transport_runtime.hpp",
    "src/crypto.cpp",
    "src/crypto_bcrypt.cpp",
    "src/crypto_bcrypt_p256.hpp",
    "src/crypto_mbedtls.cpp",
    "src/crypto_openssl.cpp",
    "src/crypto_openssl_p256.hpp",
    "src/handshake.cpp",
    "src/handshake_datagram.cpp",
    "src/handshake_extensions.cpp",
    "src/p256_math.hpp",
    "src/rendezvous.cpp",
    "src/session.cpp",
    "src/socket_options.cpp",
))
BROAD_INTEROP_TOKENS = {
    "connection",
    "handshake",
    "packet",
    "reliability",
    "session",
    "socket_io",
    "socket_options",
    "srt_api",
    "transport_runtime",
    "udp",
}

REFERENCE_PROFILE_FIELDS = (
    ("handshake", "handshake_interop"),
    ("encrypted", "encrypted_interop"),
    ("aead", "aead_interop"),
    ("aead-ipv6", "aead_interop"),
    ("aead-file", "aead_interop"),
    ("aead-file-ipv6", "aead_interop"),
    ("aead-fec", "aead_fec_interop"),
    ("aead-group", "aead_group_interop"),
    ("aead-timing", "aead_timing_interop"),
    ("file-base", "file_base_interop"),
    ("file-encrypted-base", "file_encrypted_base_interop"),
    (
        "file-encrypted-rendezvous",
        "file_encrypted_rendezvous_interop",
    ),
    ("file-encrypted-faults", "file_encrypted_faults_interop"),
    (
        "file-encrypted-rollover",
        "file_encrypted_rollover_interop",
    ),
    ("file-peer-error", "file_peer_error_interop"),
    ("file-rollover", "file_rollover_interop"),
    ("file-resilience", "file_resilience_interop"),
    ("file-rendezvous", "file_rendezvous_interop"),
    ("fec", "fec_interop"),
    ("rendezvous", "rendezvous_interop"),
    ("scalability", "benchmark"),
)

REFERENCE_SHARD_GROUPS = (
    ("handshake-rendezvous", ("handshake", "rendezvous")),
    ("encrypted", ("encrypted",)),
    (
        "aead",
        (
            "aead",
            "aead-ipv6",
            "aead-file",
            "aead-file-ipv6",
            "aead-fec",
            "aead-group",
            "aead-timing",
        ),
    ),
    (
        "file-encrypted",
        (
            "file-encrypted-base",
            "file-encrypted-rendezvous",
            "file-encrypted-faults",
            "file-encrypted-rollover",
        ),
    ),
    (
        "file-fec-scalability",
        (
            "file-base",
            "file-peer-error",
            "file-rollover",
            "file-resilience",
            "file-rendezvous",
            "fec",
            "scalability",
        ),
    ),
)


@dataclass
class ChangeSet:
    docs_only: bool = True
    documentation: bool = False
    code: bool = False
    cpp: bool = False
    core_tests: bool = False
    package: bool = False
    mbedtls: bool = False
    mbedtls_macos: bool = False
    bcrypt: bool = False
    python: bool = False
    examples: bool = False
    format: bool = False
    portable: bool = False
    debug: bool = False
    shared: bool = False
    ffmpeg: bool = False
    live_transmit: bool = False
    live_transmit_macos_windows: bool = False
    gstreamer: bool = False
    vlc: bool = False
    obs: bool = False
    obs_platforms: bool = False
    aead_platform: bool = False
    udp_batching: bool = False
    multicast: bool = False
    sanitizers: bool = False
    thread_sanitizer: bool = False
    fuzz: bool = False
    formal: bool = False
    experimental: bool = False
    experimental_macos: bool = False
    experimental_windows: bool = False
    experimental_interop: bool = False
    gosrt: bool = False
    srtgo: bool = False
    benchmark: bool = False
    timing: bool = False
    interop: bool = False
    handshake_interop: bool = False
    encrypted_interop: bool = False
    aead_interop: bool = False
    aead_fec_interop: bool = False
    aead_group_interop: bool = False
    aead_timing_interop: bool = False
    file_interop: bool = False
    file_base_interop: bool = False
    file_encrypted_base_interop: bool = False
    file_encrypted_rendezvous_interop: bool = False
    file_encrypted_faults_interop: bool = False
    file_encrypted_rollover_interop: bool = False
    file_peer_error_interop: bool = False
    file_rollover_interop: bool = False
    file_resilience_interop: bool = False
    file_rendezvous_interop: bool = False
    fec_interop: bool = False
    rendezvous_interop: bool = False
    full: bool = False

    def enable_all(self) -> None:
        self.docs_only = False
        for field in fields(self):
            if field.name not in {"docs_only", "obs_platforms"}:
                setattr(self, field.name, True)

    def enable_broad_validation(self, *, include_formal: bool = False) -> None:
        """Enable all Tier 1 + Tier 2 build/package/interop gates on broad PR edits
        without forcing Tier 3 schedule/release-only matrices (debug, mbedtls_macos,
        experimental_macos/windows, full).
        """
        self.docs_only = False
        self.documentation = True
        self.code = True
        self.cpp = True
        self.core_tests = True
        self.package = True
        self.mbedtls = True
        self.bcrypt = True
        self.python = True
        self.examples = True
        self.format = True
        self.portable = True
        self.shared = True
        self.ffmpeg = True
        self.live_transmit = True
        self.live_transmit_macos_windows = True
        self.gstreamer = True
        self.vlc = True
        self.obs = True
        self.aead_platform = True
        self.udp_batching = True
        self.multicast = True
        self.sanitizers = True
        self.thread_sanitizer = True
        self.fuzz = True
        self.experimental = True
        self.experimental_interop = True
        self.gosrt = True
        self.srtgo = True
        self.benchmark = True
        self.timing = True
        if include_formal:
            self.formal = True
        self.enable_all_interop()

    def enable_all_interop(self) -> None:
        self.interop = True
        self.handshake_interop = True
        self.encrypted_interop = True
        self.aead_interop = True
        self.aead_fec_interop = True
        self.aead_group_interop = True
        self.aead_timing_interop = True
        self.enable_all_file_interop()
        self.fec_interop = True
        self.rendezvous_interop = True

    def enable_all_file_interop(self) -> None:
        self.interop = True
        self.file_interop = True
        self.file_base_interop = True
        self.enable_all_encrypted_file_interop()
        self.file_peer_error_interop = True
        self.file_rollover_interop = True
        self.file_resilience_interop = True
        self.file_rendezvous_interop = True

    def enable_all_encrypted_file_interop(self) -> None:
        self.interop = True
        self.file_interop = True
        self.file_encrypted_base_interop = True
        self.file_encrypted_rendezvous_interop = True
        self.file_encrypted_faults_interop = True
        self.file_encrypted_rollover_interop = True

    def reference_shards(self) -> tuple[dict[str, str], ...]:
        active = set(self.reference_profiles())
        return tuple(
            {
                "shard": shard_name,
                "profiles": " ".join(p for p in group_profiles if p in active),
            }
            for shard_name, group_profiles in REFERENCE_SHARD_GROUPS
            if any(p in active for p in group_profiles)
        )

    def output_lines(self) -> list[str]:
        lines = [
            f"{field.name}="
            f"{str(bool(getattr(self, field.name))).lower()}"
            for field in fields(self)
        ]
        lines.append(
            "reference_matrix="
            + json.dumps(
                {
                    "include": list(self.reference_shards())
                    or [{"shard": "none", "profiles": ""}]
                },
                separators=(",", ":"),
            )
        )
        lines.append(
            "mbedtls_platforms="
            + json.dumps(
                ["ubuntu-26.04", "macos-latest"]
                if self.mbedtls_macos else ["ubuntu-26.04"],
                separators=(",", ":"),
            )
        )
        lines.append(
            "live_transmit_platforms="
            + json.dumps(
                ["ubuntu-26.04", "macos-latest", "windows-latest"]
                if (self.live_transmit_macos_windows or self.obs_platforms)
                else ["ubuntu-26.04"],
                separators=(",", ":"),
            )
        )
        experimental_os = ["ubuntu-26.04"]
        if self.experimental_macos:
            experimental_os.append("macos-latest")
        if self.experimental_windows:
            experimental_os.append("windows-latest")
        lines.append(
            "experimental_platforms="
            + json.dumps(experimental_os, separators=(",", ":"))
        )
        return lines

    def reference_profiles(self) -> tuple[str, ...]:
        profiles = tuple(
            profile
            for profile, field_name in REFERENCE_PROFILE_FIELDS
            if bool(getattr(self, field_name))
        )
        if self.interop and not profiles:
            # Fail closed if a future classifier path enables reference
            # interoperability without assigning a narrower profile.
            return tuple(
                profile
                for profile, _ in REFERENCE_PROFILE_FIELDS
                if profile != "scalability"
            )
        return profiles


def is_documentation(path: str) -> bool:
    return (
        path in DOCUMENTATION_FILES
        or path.startswith("docs/")
        or path.startswith(".github/ISSUE_TEMPLATE/")
        or path == ".github/PULL_REQUEST_TEMPLATE.md"
        or path.endswith(".md")
    )


def is_schedule_validation_path(path: str) -> bool:
    return path in {
        "interop/ci_schedule.py",
        "interop/tests/test_ci_schedule.py",
    }


def is_broad_build_or_ci_path(path: str) -> bool:
    return (
        path == "CMakeLists.txt"
        or path.startswith("cmake/")
        or path.startswith("tests/package_consumer/")
        or path.startswith(".github/workflows/")
        or path.startswith(".github/actions/")
        or path in {
            "interop/ci_changes.py",
            "interop/tests/test_ci_changes.py",
            "tools/check_action_pins.rb",
        }
    )


def enable_mbedtls(change_set: ChangeSet, path: str) -> None:
    normalized = path.lower()
    known_root = path.startswith(
        (
            "src/",
            "include/",
            "tests/",
            "experimental/",
            "fuzz/",
            "benchmarks/",
            "examples/",
            "interop/",
            "tools/",
        )
    )
    if not known_root:
        change_set.mbedtls = True
        change_set.mbedtls_macos = True
        change_set.bcrypt = True
    elif "fork_probe" in normalized:
        change_set.mbedtls = True
    elif any(token in normalized for token in CRYPTO_TOKENS):
        if "mbedtls" in normalized and "bcrypt" not in normalized:
            change_set.mbedtls = True
        elif "bcrypt" in normalized and "mbedtls" not in normalized:
            change_set.bcrypt = True
        else:
            change_set.mbedtls = True
            change_set.bcrypt = True


def enable_cpp(change_set: ChangeSet, path: str) -> None:
    enable_mbedtls(change_set, path)
    change_set.code = True
    change_set.cpp = True
    change_set.core_tests = True
    change_set.format = True
    change_set.portable = True
    change_set.sanitizers = True
    normalized = path.lower()

    if path.startswith(("src/", "include/")):
        change_set.ffmpeg = True
        change_set.gstreamer = True
        change_set.vlc = True
        change_set.obs = True
    if path.startswith("include/"):
        change_set.examples = True
        change_set.shared = True
        change_set.aead_platform = True
        change_set.live_transmit_macos_windows = True

    if any(token in normalized for token in THREAD_TOKENS):
        change_set.thread_sanitizer = True
    if path.startswith("fuzz/") or any(
        token in normalized for token in FUZZ_TOKENS
    ):
        change_set.fuzz = True
    if path.startswith("src/compat/"):
        change_set.shared = True

    if any(
        token in normalized
        for token in (
            "crypto",
            "aead",
            "gcm",
            "ctr",
            "key_material",
            "socket_options",
            "srt_api",
            "transport_runtime",
        )
    ):
        change_set.aead_platform = True

    if any(token in normalized for token in UDP_BATCHING_TOKENS):
        change_set.udp_batching = True

    if any(token in normalized for token in MULTICAST_TOKENS):
        change_set.multicast = True

    if any(
        token in normalized
        for token in ACP1_TOKENS + PEERAUTH_TOKENS + HYBRID_TOKENS
    ):
        change_set.experimental = True
    if any(token in normalized for token in ACP1_TOKENS + PEERAUTH_TOKENS):
        change_set.experimental_interop = True
    if path in EXPERIMENTAL_GATED_SOURCES:
        change_set.experimental = True
    if any(token in normalized for token in ("platform_timer", "runtime_scheduler")):
        change_set.experimental_windows = True

    production = path.startswith(("src/", "include/"))
    change_set.live_transmit |= production
    if not production:
        return

    if path.startswith("include/") or any(
        token in normalized for token in GOSRT_TOKENS
    ):
        change_set.gosrt = True
    if path.startswith("include/") or any(
        token in normalized for token in SRTGO_TOKENS
    ):
        change_set.srtgo = True

    if normalized.startswith(
        (
            "src/compat/caller_handshake_events.",
            "src/compat/caller_handshake_sources.",
            "src/compat/caller_handshake_steps.",
            "src/compat/caller_handshake_exchange.",
            "src/compat/listener_connection_setup.",
            "src/compat/listener_connection_setup_sources.",
            "src/compat/listener_handshake_sources.",
            "src/compat/runtime_scheduler.",
            "src/compat/runtime_scheduler_service.",
        )
    ):
        # These bounded steps, readiness/timer sources, and scheduler adapters
        # advance only Caller/Listener establishment, while Rendezvous and
        # post-establishment FileCC recovery use independent paths.
        change_set.interop = True
        change_set.handshake_interop = True
        change_set.encrypted_interop = True
        change_set.aead_interop = True
        change_set.aead_fec_interop = True
        change_set.aead_group_interop = True
        change_set.aead_timing_interop = True
        change_set.file_interop = True
        change_set.file_base_interop = True
        change_set.file_encrypted_base_interop = True
        change_set.fec_interop = True
        return
    if any(
        token in normalized for token in ("fec", "packet_filter")
    ):
        change_set.interop = True
        change_set.fec_interop = True
        change_set.aead_fec_interop = True
        return
    if any(token in normalized for token in BROAD_INTEROP_TOKENS):
        change_set.enable_all_interop()
        return

    matched_domain = False
    if any(
        token in normalized
        for token in ("crypto", "encrypt", "key_material")
    ):
        change_set.interop = True
        change_set.encrypted_interop = True
        change_set.aead_interop = True
        change_set.aead_fec_interop = True
        change_set.aead_group_interop = True
        change_set.aead_timing_interop = True
        change_set.rendezvous_interop = True
        change_set.enable_all_encrypted_file_interop()
        matched_domain = True
    if "rendezvous" in normalized:
        change_set.interop = True
        change_set.rendezvous_interop = True
        matched_domain = True
    if any(
        token in normalized
        for token in ("file", "congestion", "send_buffer", "receive_buffer")
    ):
        change_set.enable_all_file_interop()
        matched_domain = True
    if not matched_domain:
        change_set.enable_all_interop()


def enable_file_interop_profiles(
    change_set: ChangeSet,
    path: str,
) -> None:
    normalized = path.lower()
    change_set.interop = True
    change_set.file_interop = True
    if "encrypted_file" in normalized:
        change_set.enable_all_encrypted_file_interop()
        return
    if "peer_error" in normalized:
        change_set.file_peer_error_interop = True
        return
    if "file_interop" in normalized:
        # The common FileCC harness owns the baseline, rollover, dynamic-rate,
        # and Rendezvous resilience command paths. A change to that shared
        # runner must exercise each of those entry points, but does not need
        # the independent encryption or PEERERROR harnesses.
        change_set.file_base_interop = True
        change_set.file_rollover_interop = True
        change_set.file_resilience_interop = True
        change_set.file_rendezvous_interop = True
        return
    change_set.enable_all_file_interop()


def enable_interop_profiles(change_set: ChangeSet, path: str) -> None:
    normalized = path.lower()
    if any(token in normalized for token in
           ("scalability_scorecard", "throughput_diagnostics", "retransmission_trace")):
        # The scorecard uses existing public-API peers. Its own deterministic
        # unit tests validate orchestration and aggregation; comparative runs
        # belong on an explicitly controlled benchmark host, not shared CI.
        return
    if any(
        token in normalized
        for token in ("live_timing", "timing_peer", "timing_sender")
    ):
        change_set.timing = True
        change_set.interop = True
        change_set.aead_group_interop = True
        change_set.aead_timing_interop = True
        return
    if any(
        token in normalized
        for token in ("interop_common", "api_peer", "handshake_trace")
    ):
        change_set.enable_all_interop()
        if any(token in normalized for token in ("interop_common", "api_peer")):
            change_set.gosrt = True
        change_set.srtgo = True
        return
    if any(token in normalized for token in ("ipv6_mtu", "statistics")):
        change_set.interop = True
        change_set.handshake_interop = True
        return
    if "aead_fec" in normalized:
        change_set.interop = True
        change_set.aead_fec_interop = True
        return
    if "aead_group" in normalized:
        change_set.interop = True
        change_set.aead_group_interop = True
        return
    if "aead_timing" in normalized:
        change_set.interop = True
        change_set.aead_timing_interop = True
        return
    if "aead" in normalized:
        change_set.interop = True
        change_set.aead_interop = True
        return
    if any(
        token in normalized
        for token in ("binding_interop", "binding_peer")
    ):
        change_set.interop = True
        change_set.handshake_interop = True
        return
    if "tlpktdrop" in normalized:
        change_set.interop = True
        change_set.handshake_interop = True
        return
    if "receive_contract" in normalized:
        change_set.interop = True
        change_set.handshake_interop = True
        return
    if "group" in normalized:
        change_set.interop = True
        change_set.handshake_interop = True
        change_set.aead_group_interop = True
        return
    if "rendezvous" in normalized:
        change_set.interop = True
        change_set.rendezvous_interop = True
        return
    if "file" in normalized or "peer_error" in normalized:
        enable_file_interop_profiles(change_set, path)
        return
    if "fec" in normalized:
        change_set.interop = True
        change_set.fec_interop = True
        change_set.aead_fec_interop = True
        return
    if any(token in normalized for token in ("encrypted", "encryption")):
        change_set.interop = True
        change_set.encrypted_interop = True
        if "encrypted_interop" in normalized:
            change_set.aead_interop = True
        return
    if any(token in normalized for token in ("handshake", "reference_peer")):
        change_set.interop = True
        change_set.handshake_interop = True
        return
    change_set.enable_all_interop()


# Interop scripts that the Windows BCrypt job runs. Their names select the
# reference profiles only, so the job is named here. A test checks that every
# interop script a workflow job runs selects that job.
BCRYPT_INTEROP_SCRIPTS = frozenset({
    "interop/run_aead_interop.py",
    "interop/run_encrypted_file_interop.py",
    "interop/run_encrypted_interop.py",
    "interop/run_peer_authentication_compat.py",
})


def enable_python_interop(change_set: ChangeSet, path: str) -> None:
    change_set.code = True
    change_set.python = True
    if path in BCRYPT_INTEROP_SCRIPTS:
        change_set.bcrypt = True
    enable_interop_profiles(change_set, path)


def classify(
    paths: list[str],
    *,
    force_full: bool = False,
) -> ChangeSet:
    change_set = ChangeSet()
    normalized_paths = sorted(
        {
            path.strip().replace("\\", "/").removeprefix("./")
            for path in paths
            if path.strip()
        }
    )
    if force_full:
        change_set.enable_all()
        change_set.obs_platforms = True
        return change_set

    for path in normalized_paths:
        if path == "tests/srt_provider.py":
            change_set.docs_only = False
            change_set.code = True
            change_set.python = True
            change_set.live_transmit = True
            change_set.live_transmit_macos_windows = True
            change_set.ffmpeg = True
            continue
        if path.startswith("tests/live_transmit/") or path == "interop/tests/test_live_transmit.py":
            change_set.docs_only = False
            change_set.documentation = True
            change_set.code = True
            change_set.live_transmit = True
            change_set.live_transmit_macos_windows = True
            change_set.python = True
            change_set.format |= PurePosixPath(path).suffix.lower() in CPP_SUFFIXES
            continue
        if path.startswith(".github/reviews/hybrid-multicast/"):
            change_set.docs_only = False
            change_set.code = True
            change_set.experimental = True
            if is_documentation(path):
                change_set.documentation = True
            continue
        if is_documentation(path):
            change_set.documentation = True
            continue
        change_set.docs_only = False
        if path.startswith("formal/"):
            change_set.code = True
            change_set.formal = True
            continue
        if path in API_CONTRACT_FILES:
            # The installed public API inventory is both documentation and a
            # machine-readable contract. Validate its JSON layout and its
            # semantic invariants without broadening runtime test selection.
            change_set.documentation = True
            change_set.code = True
            change_set.python = True
            continue
        if path in AEAD_CONTRACT_FILES:
            # The extension manifest is normative input for the Python
            # contract tests and every AES-GCM runtime profile. It does not
            # affect the default build, unrelated FileCC profiles, or the
            # legacy interoperability matrix.
            change_set.documentation = True
            change_set.code = True
            change_set.python = True
            change_set.mbedtls = True
            change_set.bcrypt = True
            change_set.interop = True
            change_set.aead_interop = True
            change_set.aead_fec_interop = True
            change_set.aead_group_interop = True
            change_set.aead_timing_interop = True
            change_set.aead_platform = True
            continue
        if path in FORMAT_TOOLING_FILES:
            change_set.code = True
            change_set.format = True
            if path.endswith(".py"):
                change_set.python = True
            continue
        if path in PYTHON_TOOLING_FILES:
            change_set.code = True
            change_set.python = True
            if path in PROVERIF_TOOLING_FILES:
                change_set.formal = True
            continue
        if path in MACOS_TEST_DRIVER_FILES:
            change_set.code = True
            change_set.python = True
            change_set.core_tests = True
            change_set.portable = True
            change_set.debug = True
            continue
        if path in MBEDTLS_TOOLING_FILES:
            change_set.code = True
            change_set.python = True
            change_set.mbedtls = True
            change_set.mbedtls_macos = True
            if path == "interop/run_mbedtls_peers.py":
                change_set.experimental = True
                change_set.experimental_interop = True
            continue
        if path in MULTICAST_TOOLING_FILES:
            change_set.code = True
            change_set.python = True
            change_set.multicast = True
            continue
        if path in HYBRID_TOOLING_FILES:
            change_set.code = True
            change_set.python = True
            change_set.experimental = True
            continue
        if path in PEERAUTH_COMPAT_FILES:
            change_set.code = True
            change_set.python = True
            change_set.experimental = True
            change_set.experimental_interop = True
            change_set.aead_platform = True
            change_set.bcrypt = True
            continue
        if path.startswith("tests/peer_authentication_peer/"):
            suffix = PurePosixPath(path).suffix.lower()
            change_set.code = True
            change_set.experimental = True
            change_set.experimental_interop = True
            change_set.aead_platform = True
            change_set.bcrypt = True
            change_set.format |= suffix in CPP_SUFFIXES
            continue
        if path.startswith("interop/gosrt/") or path in GOSRT_TOOLING_FILES:
            change_set.code = True
            change_set.gosrt = True
            if path.endswith(".py"):
                change_set.python = True
            continue
        if path.startswith("interop/srtgo/") or path in SRTGO_TOOLING_FILES:
            change_set.code = True
            change_set.srtgo = True
            if path.endswith(".py"):
                change_set.python = True
            continue
        if path in DOCUMENTATION_TOOLING_FILES:
            change_set.code = True
            change_set.python = True
            change_set.documentation = True
            continue
        if path.startswith("packaging/") or path in STANDALONE_WORKFLOW_FILES:
            # Standalone workflows and immutable release recipes run their own
            # path-scoped workflows plus Python workflow/action-pin contracts.
            change_set.code = True
            change_set.python = True
            continue
        if path in PACKAGE_FILES or (
            path.startswith(ABI_BASELINE_PREFIX) and path.endswith(".txt")
        ):
            change_set.live_transmit = True
            change_set.live_transmit_macos_windows = True
            change_set.code = True
            change_set.package = True
            change_set.mbedtls = True
            change_set.bcrypt = True
            change_set.portable = True
            change_set.shared = True
            change_set.aead_platform = True
            change_set.ffmpeg = True
            change_set.gstreamer = True
            change_set.documentation = True
            change_set.vlc = True
            change_set.obs = True
            change_set.python = True
            change_set.format |= PurePosixPath(path).suffix.lower() in CPP_SUFFIXES
            continue
        if is_schedule_validation_path(path):
            change_set.enable_all()
            continue
        if is_broad_build_or_ci_path(path):
            include_formal = path in {
                ".github/workflows/ci.yml",
                "interop/ci_changes.py",
                "interop/tests/test_ci_changes.py",
            }
            change_set.enable_broad_validation(include_formal=include_formal)
            if path == "cmake/FindMbedTLS.cmake":
                change_set.mbedtls_macos = True
            continue
        if path in SHARED_LIBRARY_INPUTS:
            change_set.shared = True
            if path.endswith(".py"):
                change_set.code = True
                change_set.python = True
            else:
                enable_cpp(change_set, path)
            continue
        if path.startswith("tests/ffmpeg/"):
            change_set.code = True
            change_set.shared = True
            change_set.ffmpeg = True
            change_set.gstreamer = True
            change_set.vlc = True
            continue
        if path in {"tests/check_source_revision.py",
                    "interop/tests/test_integration_source_revision.py"}:
            change_set.code = True
            change_set.python = True
            change_set.gstreamer = True
            change_set.vlc = True
            continue
        if path.startswith("tests/gstreamer/"):
            change_set.code = True
            change_set.gstreamer = True
            change_set.vlc = True
            change_set.obs = True
            change_set.format = path.endswith((".c", ".h")) or change_set.format
            continue
        if path.startswith("tests/obs/") or path == "interop/tests/test_obs_harness.py":
            change_set.code = True
            change_set.obs = True
            change_set.python = path.endswith(".py") or change_set.python
            change_set.format = path.endswith((".c", ".h")) or change_set.format
            continue
        if path.startswith("tests/vlc/"):
            change_set.code = True
            change_set.vlc = True
            change_set.python = path.endswith(".py") or change_set.python
            change_set.format = path.endswith((".c", ".h")) or change_set.format
            continue
        suffix = PurePosixPath(path).suffix.lower()
        if path.startswith("interop/"):
            if suffix in CPP_SUFFIXES:
                enable_cpp(change_set, path)
                enable_interop_profiles(change_set, path)
            else:
                enable_python_interop(change_set, path)
            continue
        if path.startswith("benchmarks/"):
            if suffix == ".py":
                change_set.code = True
                change_set.python = True
            elif suffix in CPP_SUFFIXES:
                enable_cpp(change_set, path)
                change_set.benchmark = True
                if "scalability_peer" in path.lower():
                    change_set.thread_sanitizer = True
            else:
                change_set.enable_broad_validation()
            continue
        if path.startswith("examples/"):
            change_set.code = True
            change_set.examples = True
            change_set.portable = True
            if "multicast" in path.lower():
                change_set.multicast = True
            if suffix in CPP_SUFFIXES:
                change_set.cpp = True
                enable_mbedtls(change_set, path)
                change_set.format = True
            elif suffix == ".py":
                change_set.python = True
            else:
                change_set.enable_broad_validation()
            continue
        if suffix in CPP_SUFFIXES or path.startswith(
            ("src/", "include/", "tests/", "tools/", "fuzz/")
        ):
            enable_cpp(change_set, path)
            continue
        # Unknown non-documentation paths are deliberately broad.
        change_set.enable_broad_validation(include_formal=True)
        change_set.mbedtls_macos = True

    # The Linux experimental job owns the cross-provider ACP1 checks.
    change_set.experimental |= change_set.mbedtls
    return change_set


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "paths",
        nargs="*",
        help="changed paths, or a single '-' to read newline-delimited stdin",
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--full", action="store_true")
    selection.add_argument("--integrations-only", action="store_true")
    selection.add_argument("--multicast-only", action="store_true")
    parser.add_argument("--without-integrations", action="store_true",
                        help="exclude heavyweight media jobs from automatic CI")
    parser.add_argument("--without-live-transmit", action="store_true",
                        help="exclude the lightweight external application consumer")
    arguments = parser.parse_args()
    paths = (
        [line.rstrip("\n") for line in sys.stdin]
        if arguments.paths == ["-"]
        else arguments.paths
    )
    if arguments.multicast_only:
        result = ChangeSet(docs_only=False, multicast=True)
    elif arguments.integrations_only:
        result = ChangeSet(
            docs_only=False, ffmpeg=True, live_transmit=True, gstreamer=True, vlc=True,
            obs=True, obs_platforms=True,
        )
    else:
        result = classify(paths, force_full=arguments.full)
    if arguments.without_integrations:
        result.ffmpeg = False
        result.gstreamer = False
        result.vlc = False
        result.obs = False
        result.obs_platforms = False
    if arguments.without_live_transmit:
        result.live_transmit = False
        result.live_transmit_macos_windows = False
        result.gosrt = False
        result.srtgo = False
    print("\n".join(result.output_lines()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
