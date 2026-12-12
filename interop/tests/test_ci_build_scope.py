from __future__ import annotations

import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[2]


def preparation_script() -> str:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text()
    preparation = workflow.split("  reference_interop_prepare:\n", 1)[1]
    step = preparation.split("      - name: Build Robotweax SRT\n", 1)[1]
    step = step.split("      - name:", 1)[0]
    return textwrap.dedent(step.split("        run: |\n", 1)[1])


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"),
                     "reference preparation runs in POSIX bash")
class CiBuildScopeTests(unittest.TestCase):
    def test_mbedtls_backend_builds_and_runs_the_fork_probe(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  mbedtls_backend:\n", 1)[1]
        step = body.split("- name: Static backend and provider contracts without OpenSSL discovery", 1)[1]
        step = step.split("      - name:", 1)[0]
        self.assertIn("--target robotweax_srt_tests", step)
        self.assertIn("robotweax_srt_fork_tests\n", step)
        selection = re.search(r'-R "([^"]+)"', step)
        self.assertIsNotNone(selection)
        self.assertTrue(re.fullmatch(selection.group(1), "robotweax_srt_fork_tests"))

    def test_portable_release_compiles_win32_and_arm64_on_cpp_changes(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  portable_release:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        step = body.split("- name: Compile Win32 and ARM64 library targets with warnings as errors\n", 1)[1]
        step = step.split("      - name:", 1)[0]
        self.assertIn("runner.os == 'Windows' && needs.changes.outputs.cpp == 'true'", step)
        self.assertIn("'Win32', 'ARM64'", step)
        self.assertIn("-DROBOTWEAX_SRT_WARNINGS_AS_ERRORS=ON", step)
        self.assertIn("--target robotweax_srt", step)

    def test_experimental_provider_sources_compile_with_their_own_backend(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for job, provider in (("mbedtls_backend", "mbedtls"), ("windows_bcrypt", "bcrypt")):
            with self.subTest(provider=provider):
                body = workflow.split(f"  {job}:\n", 1)[1]
                body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
                step = body.split(f"- name: Compile experimental peer authentication with {provider}\n", 1)[1]
                step = step.split("      - name:", 1)[0]
                self.assertIn("needs.changes.outputs.experimental == 'true'", step)
                self.assertIn(f"-DROBOTWEAX_SRT_CRYPTO_BACKEND={provider}", step)
                self.assertIn("-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON", step)
                self.assertIn(f"cmake --build {provider}-peerauth", step)
                self.assertIn("--target robotweax_srt", step)

    def test_provider_execution_contracts_run_in_thread_sanitizer_job(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  thread_sanitizer:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        self.assertIn("-DROBOTWEAX_SRT_BUILD_EXTENSION_PROTOTYPES=ON", body)
        self.assertIn("          robotweax_srt_extension_contract_tests\n", body)
        self.assertIn(
            "&& ./build/experimental/transport_extensions/robotweax_srt_extension_contract_tests",
            body,
        )
        self.assertIn("TSAN_OPTIONS: halt_on_error=1", body)

    def test_group_send_and_readiness_run_in_thread_sanitizer_job(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  thread_sanitizer:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        build = body.split("- name: Build lifecycle stress suite", 1)[1]
        build = build.split("      - name:", 1)[0]
        self.assertIn("\n          robotweax_srt_tests\n", build)
        step = body.split("- name: Run group send and readiness stress cases", 1)[1]
        self.assertIn("TSAN_OPTIONS: halt_on_error=1", step)
        for selection in (
            "compat_group_coordinator_",
            "compat_group_encoder_",
            "compat_group_budget_concurrent_transitions_",
            "compat_group_close_unblocks_a_send_",
            "compat_group_epoll_",
            "compat_group_member_identity_updates_",
            "compat_epoll_racing_source_bind_sees_publication_or_wake",
            "compat_readiness_signal_wakes_all_registered_waiters",
            "compat_channel_fairness_releases_route_lock_before_udp_submission",
            "compat_channel_receive_slice_invalidates_cache_when_route_changes",
        ):
            with self.subTest(selection=selection):
                self.assertIn(f"./build/robotweax_srt_tests --include {selection}\n", step)

    def test_extension_fuzzers_are_built_and_run_in_required_fuzz_job(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  fuzz_smoke:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        for flag in ("CONTROLLERS", "FILTERS", "ACP1", "PEERAUTH"):
            self.assertIn(f"-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_{flag}=ON", body)
        self.assertIn("-DROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1=ON", body)
        for target in ("fuzz_extension_controller", "fuzz_null_packet_deletion"):
            self.assertIn(f"          {target}\n", body)
            self.assertIn(f"./build/{target} -runs=10000", body)
        self.assertIn("name: Retain fuzz failure inputs", body)
        self.assertIn("if: failure()", body)
        self.assertIn("crash-*", body)

    def test_fuzz_smoke_builds_every_fuzzer(self) -> None:
        cmake = (ROOT / "CMakeLists.txt").read_text()
        fuzz_targets = set(re.findall(r"add_executable\((fuzz_\w+)\b", cmake))
        self.assertEqual(len(fuzz_targets), 12)
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  fuzz_smoke:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        for target in sorted(fuzz_targets):
            with self.subTest(target=target):
                self.assertIn(target, body)
                runs = re.search(
                    rf"\./build/{target}\b[^\n]*-runs=(\d+)", body
                )
                self.assertIsNotNone(runs)
                self.assertGreaterEqual(int(runs.group(1)), 10000)
        # The peer-authentication fuzzer keeps the depth and the fixed seed
        # of its former qualification job.
        self.assertRegex(
            body,
            r"\./build/fuzz_peer_authentication\b[^\n]*-runs=50000 -seed=385\b",
        )

    def test_sanitizers_job_enables_all_experimental_subsystems(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  sanitizers:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        for flag in (
            "-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON",
            "-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_HYBRID_CONTROL=ON",
            "-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON",
            "-DROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1=ON",
            "-DROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE=ON",
            "-DROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES=ON",
        ):
            self.assertIn(flag, body)
        # The one partition excluded from CTest still runs, from the binary.
        self.assertIn('-E "^robotweax_srt_ag1_key_lifetime_tests$"', body)
        self.assertIn(
            "./build/robotweax_srt_tests --include ag1_key_lifetime_\n", body
        )

    def test_experimental_job_runs_acp1_on_mbedtls_and_group_rendezvous(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  experimental_qualification:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        mbedtls = body.split("cmake -S . -B build-acp1-mbedtls", 1)[1]
        configure = mbedtls.split("cmake --build", 1)[0]
        self.assertIn("-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON", configure)
        self.assertIn("-DROBOTWEAX_SRT_BUILD_TESTS=ON", configure)
        self.assertRegex(
            mbedtls,
            r"ctest --test-dir build-acp1-mbedtls[^\n]*\\\n[^\n]*-R acp1\n",
        )
        self.assertIn('--acp1 --rendezvous --group "$group"', body)

    def test_shared_library_is_checked_by_default_and_with_peer_authentication(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        body = workflow.split("  aead_platform:\n", 1)[1]
        body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
        default = body.split("cmake -S . -B build-default-shared", 1)[1]
        default = default.split("cmake --build", 1)[0]
        self.assertIn("-DBUILD_SHARED_LIBS=ON", default)
        self.assertNotIn("ENABLE_AEAD_API_PREVIEW", default)
        self.assertNotIn("EXPERIMENTAL", default)
        self.assertIn("for mode in ON OFF; do", body)
        self.assertIn('"-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=$mode"', body)
        self.assertIn("tests/verify_shared_library_exports.py", body)
        self.assertIn("caller 0 unavailable", body)

    def test_default_off_extensions_are_exercised_by_required_ci_jobs(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        flag = "-DROBOTWEAX_SRT_BUILD_EXTENSION_PROTOTYPES=ON"
        for job in ("linux_release", "portable_release", "sanitizers"):
            with self.subTest(job=job):
                body = workflow.split(f"  {job}:\n", 1)[1]
                body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
                if job != "portable_release":
                    self.assertIn(flag, body)
                self.assertIn("-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_CONTROLLERS=ON", body)
                self.assertIn("ctest --test-dir build", body)
                self.assertIn("cmake --build build", body)

    def test_filter_contracts_run_in_required_platform_and_sanitizer_jobs(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for job in ("linux_release", "portable_release", "sanitizers", "thread_sanitizer"):
            with self.subTest(job=job):
                body = workflow.split(f"  {job}:\n", 1)[1]
                body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
                self.assertIn("-DROBOTWEAX_SRT_BUILD_FILTER_CONTRACTS=ON", body)
                if job == "thread_sanitizer":
                    self.assertIn("          robotweax_srt_filter_contract_tests\n", body)
                    self.assertIn("&& ./build/experimental/packet_filters/robotweax_srt_filter_contract_tests", body)
                    self.assertIn("TSAN_OPTIONS: halt_on_error=1", body)
                else:
                    self.assertIn("ctest --test-dir build", body)

    def test_filter_runtime_runs_in_required_release_sanitizer_and_fuzz_jobs(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        for job in ("linux_release", "portable_release", "sanitizers", "fuzz_smoke"):
            with self.subTest(job=job):
                body = workflow.split(f"  {job}:\n", 1)[1]
                body = re.split(r"\n  [a-z_]+:\n", body, maxsplit=1)[0]
                self.assertIn("-DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_FILTERS=ON", body)
                if job == "fuzz_smoke":
                    self.assertIn("          fuzz_extension_filter\n", body)
                    self.assertIn("./build/fuzz_extension_filter -runs=10000", body)
                else:
                    self.assertIn("ctest --test-dir build", body)

    def test_group_receive_workaround_is_reference_only(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        macro = "-DROBOTWEAX_SRT_REFERENCE_GROUP_RECEIVE=1"
        self.assertEqual(workflow.count(macro), 1)
        step = workflow.split(
            "      - name: Build reference connection-group peer locally\n", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn(macro, step)
        self.assertIn("reference-build/libsrt.a", step)
        self.assertNotIn("ROBOTWEAX_SRT_REFERENCE_GROUP_RECEIVE",
                         (ROOT / "CMakeLists.txt").read_text())

    def run_preparation(self, handshake: bool, benchmark: bool,
                        configure_fails: bool = False) -> tuple[int, list]:
        with tempfile.TemporaryDirectory(prefix="srt-build-scope-") as directory:
            root = Path(directory)
            log = root / "calls.jsonl"
            cmake = root / "cmake"
            cmake.write_text(
                f"#!{sys.executable}\n"
                "import json, os, sys\n"
                "with open(os.environ['CALL_LOG'], 'a') as output:\n"
                "    output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                "if '-S' in sys.argv and os.environ['CONFIGURE_FAILS'] == '1':\n"
                "    sys.exit(1)\n"
            )
            cmake.chmod(0o755)
            result = subprocess.run(
                ["bash", "-c", preparation_script()], cwd=root,
                capture_output=True, text=True, timeout=10,
                env={
                    **os.environ,
                    "PATH": str(root) + os.pathsep + os.environ["PATH"],
                    "CALL_LOG": str(log),
                    "HANDSHAKE": str(handshake).lower(),
                    "BENCHMARK": str(benchmark).lower(),
                    "CONFIGURE_FAILS": "1" if configure_fails else "0",
                },
            )
            calls = [json.loads(line) for line in log.read_text().splitlines()]
            return result.returncode, calls

    def test_only_needed_peers_are_built_for_each_selection(self) -> None:
        for handshake in (False, True):
            for benchmark in (False, True):
                with self.subTest(handshake=handshake, benchmark=benchmark):
                    status, calls = self.run_preparation(handshake, benchmark)
                    self.assertEqual(status, 0)
                    self.assertEqual(len(calls), 2)
                    self.assertIn("-DROBOTWEAX_SRT_BUILD_TESTS=ON", calls[0])
                    self.assertIn("-DBUILD_SHARED_LIBS=OFF", calls[0])
                    self.assertIn("-DROBOTWEAX_SRT_BUILD_TOOLS=ON", calls[0])
                    self.assertIn(
                        "-DROBOTWEAX_SRT_BUILD_BENCHMARKS=" + str(benchmark).lower(),
                        calls[0],
                    )
                    expected = ["robotweax_srt_interop_peer"]
                    if handshake:
                        expected += ["robotweax_srt_handshake_probe",
                                     "robotweax_srt_group_peer"]
                    if benchmark:
                        expected += ["robotweax_srt_scalability_peer",
                                     "robotweax_srt_group_throughput_peer"]
                    self.assertEqual(calls[1],
                                     ["--build", "build", "--parallel", "--target"]
                                     + expected)

    def test_failed_configuration_does_not_build_stale_targets(self) -> None:
        status, calls = self.run_preparation(True, True, configure_fails=True)
        self.assertNotEqual(status, 0)
        self.assertEqual(len(calls), 1)


class CiTestRegistrationTests(unittest.TestCase):
    def test_native_partitions_do_not_duplicate_or_omit_cases(self) -> None:
        cmake = (ROOT / "CMakeLists.txt").read_text()
        registrations = re.findall(
            r"add_test\(NAME\s+(\w+)\s+COMMAND\s+robotweax_srt_tests\b([^)]*)\)",
            cmake,
        )
        commands = {name: arguments.split() for name, arguments in registrations}
        empty_selection_checks = {
            "robotweax_srt_rejects_empty_test_selection": ["robotweax_nonexistent_test_filter"],
            "robotweax_srt_rejects_empty_exclusion_selection": ["--exclude", '""'],
            "robotweax_srt_rejects_invalid_test_arguments": ["--unknown"],
            "robotweax_srt_rejects_incomplete_include_selection": ["--include"],
            "robotweax_srt_rejects_empty_include_exclusion_selection": [
                "--include", "compat_runtime_", "--exclude", "compat_runtime_"],
        }
        partitions = {
            "robotweax_srt_hybrid_model_tests",
            "robotweax_srt_hybrid_investigation_tests",
            "robotweax_srt_multicast_independent_tests",
            "robotweax_srt_multicast_coordinated_tests",
            "robotweax_srt_multicast_slow_receiver_tests",
            "robotweax_srt_multicast_detachment_tests",
            "robotweax_srt_multicast_startup_tests",
            "robotweax_srt_multicast_conclusions_tests",
            "robotweax_srt_multicast_control_tests",
            "robotweax_srt_multicast_source_error_tests",
            "robotweax_srt_multicast_rejoin_tests",
            "robotweax_srt_hybrid_multi_control_tests",
            "robotweax_srt_hybrid_multi_quota_tests",
            "robotweax_srt_hybrid_key_response_tests",
            "robotweax_srt_hybrid_key_multi_receiver_tests",
            "robotweax_srt_hybrid_key_admission_tests",
            "robotweax_srt_tests", "robotweax_srt_group_unit_tests",
            "robotweax_srt_platform_timing_report",
            "robotweax_srt_tsbpd_rtt_tests", "robotweax_srt_socket_api_tests",
            "robotweax_srt_multicast_dispatch_tests", "robotweax_srt_idle_readiness_tests",
            "robotweax_srt_hybrid_network_tests", "robotweax_srt_hybrid_key_timing_tests", "robotweax_srt_hybrid_load_tests", "robotweax_srt_hybrid_soak_tests", "robotweax_srt_hybrid_harness_tests",
            "robotweax_srt_hybrid_return_lag_tests",
            "robotweax_srt_arq_transport_tests", "robotweax_srt_npd_tests",
            "robotweax_srt_transport_runtime_tests",
            "robotweax_srt_session_auth_admission_tests",
            "robotweax_srt_kmreq_long_horizon_tests",
            "robotweax_srt_acp1_tests",
            "robotweax_srt_acp1_rendezvous_tests",
            "robotweax_srt_acp1_groups_tests",
            "robotweax_srt_acp1_group_rendezvous_tests",
            "robotweax_srt_acp1_kmreq_long_horizon_tests",
            "robotweax_srt_peer_auth_unit_tests",
            "robotweax_srt_peer_auth_flood_tests",
            "robotweax_srt_peer_auth_m2_gate1_tests",
            "robotweax_srt_peer_auth_m2_group_tests",
            "robotweax_srt_peer_auth_public_tests",
            "robotweax_srt_peer_auth_transport_tests",
            "robotweax_srt_peer_auth_admission_tests",
            "robotweax_srt_peer_auth_kmreq_long_horizon_tests",
            "robotweax_srt_parallel_listener_setup_tests",
            "robotweax_srt_peer_auth_g1_tests",
            "robotweax_srt_peer_auth_g2_tests",
            "robotweax_srt_ag1_child_profile_tests",
            "robotweax_srt_ag1_live_tests",
            "robotweax_srt_ag1_key_lifetime_tests",
            "robotweax_srt_group_join_rollover_tests",
            "robotweax_srt_rotation_ctr_tests", "robotweax_srt_rotation_gcm_tests",
            "robotweax_srt_rotation_transition_tests", "robotweax_srt_rotation_blackout_tests",
            "robotweax_srt_delayed_key_response_tests",
            "robotweax_srt_key_length_tests", "robotweax_srt_gcm_profile_tests",
            "robotweax_srt_sensor_gcm_aes128_tests",
            "robotweax_srt_sensor_gcm_aes192_tests",
            "robotweax_srt_sensor_gcm_aes256_tests",
            "robotweax_srt_group_retention_prefix_tests",
            "robotweax_srt_group_retention_oversized_tests",
            "robotweax_srt_stale_drop_coverage_tests",
            "robotweax_srt_stale_nak_tests",
            "robotweax_srt_native_reuseport_tests",
            "robotweax_srt_local_address_tests",
            "robotweax_srt_group_pathid_tests",
            "robotweax_srt_group_acquire_tests",
            "robotweax_srt_standby_rtt_plain_group_tests",
            "robotweax_srt_standby_rtt_ctr_group_tests",
            "robotweax_srt_standby_rtt_session_auth_group_tests",
            "robotweax_srt_standby_rtt_one_sided_opt_in_rejects_without_downgrade_tests",
            "robotweax_srt_standby_rtt_gcm_group_tests",
        }
        self.assertEqual(
            len(registrations), len(partitions) + len(empty_selection_checks),
        )
        self.assertEqual(set(commands), {
            *partitions, *empty_selection_checks,
        })
        for name, arguments in empty_selection_checks.items():
            self.assertEqual(commands[name], arguments)
        properties = re.search(
            r"set_tests_properties\((robotweax_srt_rejects_empty_test_selection.*?)\)",
            cmake, re.DOTALL,
        )
        self.assertIsNotNone(properties)
        for name in empty_selection_checks:
            self.assertIn(name, properties.group(1))
        self.assertIn("PROPERTIES WILL_FAIL TRUE", properties.group(1))
        self.assertEqual(commands["robotweax_srt_tests"], [
            "--exclude", "acp1", "srt_compat_", "compat_runtime_",
            "compat_group_closed_member_retains_bounded_copy",
            "key_length", "srt_compat_gcm_",
            "srt_compat_sensor_gcm_bounded_sample_stream_",
            "srt_compat_bind_acquire", "srt_compat_group_acquire_", "srt_compat_connection_local_name_",
            "srt_compat_group_pathid_",
            "compat_runtime_keeps_live_data_flowing_while_a_key_response_is_late",
            "stale_drop_coverage", "stale_nak", "standby_rtt_native_runtime_", "compat_group_connect_joins_with_unread_messages_across_rollover",
            "tsbpd_rtt", "multicast_dispatch", "hybrid_", "hybrid_network_", "hybrid_key_network_", "hybrid_load_network_", "hybrid_soak_network_", "hybrid_harness_network_", "compat_idle_readiness_", "arq_transport_", "npd_",
            "kmreq_long_horizon_",
            "compat_group_", "platform_timing_report",
            "peer_auth_", "parallel_listener_setup_", "g1_", "g2_", "ag1_",
            "m2_gate1_", "m2_group_bound_",
        ])
        self.assertEqual(commands["robotweax_srt_platform_timing_report"], [
            "--include", "platform_timing_report",
        ])
        self.assertEqual(commands["robotweax_srt_group_unit_tests"], [
            "--include", "compat_group_", "--exclude", "srt_compat_", "tsbpd_rtt",
            "compat_group_closed_member_retains_bounded_copy",
            "compat_group_connect_joins_with_unread_messages_across_rollover",
        ])
        multicast_filters = {
            "multicast_dispatch": ["--include", "multicast_dispatch", "--exclude",
                "multicast_dispatch_independent_", "multicast_dispatch_coordinated_",
                "multicast_dispatch_native_"],
            "multicast_independent": ["--include", "multicast_dispatch_independent_"],
            "multicast_coordinated": ["--include", "multicast_dispatch_coordinated_",
                "--exclude", "multicast_dispatch_coordinated_slow_receiver_",
                "multicast_dispatch_coordinated_detached_member_"],
            "multicast_slow_receiver": ["--include", "multicast_dispatch_coordinated_slow_receiver_"],
            "multicast_detachment": ["--include", "multicast_dispatch_coordinated_detached_member_"],
            "multicast_startup": ["--include", "multicast_dispatch_native_startup_"],
            "multicast_conclusions": ["--include", "multicast_dispatch_native_conclusions_"],
            "multicast_control": ["--include", "multicast_dispatch_native_", "--exclude",
                "multicast_dispatch_native_startup_", "multicast_dispatch_native_conclusions_",
                "multicast_dispatch_native_source_error_", "multicast_dispatch_native_rejoin_"],
            "multicast_source_error": ["--include", "multicast_dispatch_native_source_error_"],
            "multicast_rejoin": ["--include", "multicast_dispatch_native_rejoin_"],
            "hybrid_multi_control": ["--include", "hybrid_network_multi_receiver_control_loss_"],
            "hybrid_multi_quota": ["--include", "hybrid_network_multi_receiver_stale_control_"],
            "hybrid_key_response": ["--include", "hybrid_key_network_old_response_"],
            "hybrid_key_multi_receiver": ["--include", "hybrid_key_network_multi_receiver_pending_response_"],
            "hybrid_key_admission": ["--include", "hybrid_key_network_multi_receiver_late_admission_"],
            "hybrid_investigation": ["--include", "investigation_hybrid_"],
        }
        for suffix, arguments in multicast_filters.items():
            name = "robotweax_srt_" + suffix + "_tests"
            self.assertEqual(commands[name], arguments)
            properties = re.search(
                r"set_tests_properties\(" + name + r"\s+PROPERTIES\s+([^)]*)\)", cmake,
            )
            self.assertIsNotNone(properties)
            self.assertIn("RUN_SERIAL TRUE", properties.group(1))
            self.assertIn("TIMEOUT 30", properties.group(1))
        self.assertEqual(commands["robotweax_srt_hybrid_model_tests"], [
            "--include", "hybrid_", "--exclude", "multicast_dispatch",
            "investigation_hybrid_", "hybrid_network_", "hybrid_key_network_",
            "hybrid_load_network_", "hybrid_soak_network_", "hybrid_harness_network_",
            "hybrid_return_lag_network_", "srt_compat_", "compat_runtime_", "acp1",
            "m2_group_bound_",
        ])
        self.assertEqual(commands["robotweax_srt_hybrid_return_lag_tests"], [
            "--include", "hybrid_return_lag_network_",
        ])
        return_lag_properties = re.search(
            r"set_tests_properties\(robotweax_srt_hybrid_return_lag_tests\s+PROPERTIES\s+([^)]*)\)",
            cmake,
        )
        self.assertIsNotNone(return_lag_properties)
        self.assertIn("RUN_SERIAL TRUE", return_lag_properties.group(1))
        self.assertIn("TIMEOUT 30", return_lag_properties.group(1))
        self.assertEqual(commands["robotweax_srt_hybrid_harness_tests"], [
            "--include", "hybrid_harness_network_",
        ])
        harness_properties = re.search(
            r"set_tests_properties\(robotweax_srt_hybrid_harness_tests\s+PROPERTIES\s+([^)]*)\)",
            cmake,
        )
        self.assertIsNotNone(harness_properties)
        self.assertIn("RUN_SERIAL TRUE", harness_properties.group(1))
        self.assertIn("TIMEOUT 30", harness_properties.group(1))
        self.assertIn("ROBOTWEAX_TEST_HYBRID_SOAK_SECONDS=4", harness_properties.group(1))
        self.assertEqual(commands["robotweax_srt_hybrid_network_tests"], [
            "--include", "hybrid_network_", "--exclude", "hybrid_network_multi_receiver_",
        ])
        hybrid_network_properties = re.search(
            r"set_tests_properties\(robotweax_srt_hybrid_network_tests\s+PROPERTIES\s+([^)]*)\)",
            cmake,
        )
        self.assertIsNotNone(hybrid_network_properties)
        self.assertIn("RUN_SERIAL TRUE", hybrid_network_properties.group(1))
        self.assertEqual(commands["robotweax_srt_hybrid_key_timing_tests"], [
            "--include", "hybrid_key_network_delayed_reordered_requests_",
        ])
        key_timing_properties = re.search(
            r"set_tests_properties\(robotweax_srt_hybrid_key_timing_tests\s+PROPERTIES\s+([^)]*)\)",
            cmake,
        )
        self.assertIsNotNone(key_timing_properties)
        self.assertIn("RUN_SERIAL TRUE", key_timing_properties.group(1))
        self.assertIn("TIMEOUT 30", key_timing_properties.group(1))
        self.assertEqual(commands["robotweax_srt_hybrid_load_tests"], [
            "--include", "hybrid_load_network_",
        ])
        load_properties = re.search(
            r"set_tests_properties\(robotweax_srt_hybrid_load_tests\s+PROPERTIES\s+([^)]*)\)",
            cmake,
        )
        self.assertIsNotNone(load_properties)
        self.assertIn("RUN_SERIAL TRUE", load_properties.group(1))
        self.assertIn("TIMEOUT 30", load_properties.group(1))
        self.assertEqual(commands["robotweax_srt_hybrid_soak_tests"], [
            "--include", "hybrid_soak_network_",
        ])
        soak_properties = re.search(
            r"set_tests_properties\(robotweax_srt_hybrid_soak_tests\s+PROPERTIES\s+([^)]*)\)",
            cmake,
        )
        self.assertIsNotNone(soak_properties)
        self.assertIn("RUN_SERIAL TRUE", soak_properties.group(1))
        self.assertIn("TIMEOUT 30", soak_properties.group(1))
        self.assertIn("ROBOTWEAX_TEST_HYBRID_SOAK_SECONDS=4", soak_properties.group(1))
        self.assertEqual(
            commands["robotweax_srt_npd_tests"],
            ["--include", "npd_", "--exclude", "peer_auth_"],
        )
        self.assertEqual(
            commands["robotweax_srt_key_length_tests"],
            ["--include", "key_length", "--exclude", "peer_auth_", "g2_"],
        )
        self.assertEqual(commands["robotweax_srt_tsbpd_rtt_tests"], [
            "--include", "tsbpd_rtt",
        ])
        self.assertEqual(commands["robotweax_srt_socket_api_tests"], [
            "--include", "srt_compat_", "--exclude", "acp1", "key_length",
            "srt_compat_gcm_", "srt_compat_session_auth_admission_",
            "srt_compat_sensor_gcm_bounded_sample_stream_",
            "srt_compat_bind_acquire", "srt_compat_group_acquire_", "srt_compat_connection_local_name_",
            "srt_compat_group_pathid_",
        ])
        self.assertEqual(commands["robotweax_srt_session_auth_admission_tests"], [
            "--include", "srt_compat_session_auth_admission_",
        ])
        self.assertEqual(commands["robotweax_srt_kmreq_long_horizon_tests"], [
            "--include", "kmreq_long_horizon_", "--exclude", "acp1_", "peer_auth_",
        ])
        self.assertEqual(commands["robotweax_srt_transport_runtime_tests"], [
            "--include", "compat_runtime_", "--exclude", "compat_runtime_rotation_",
            "key_length", "compat_runtime_keeps_live_data_flowing_while_a_key_response_is_late",
            "stale_drop_coverage", "stale_nak",
        ])
        bounded_properties = re.search(
            r"set_tests_properties\(\s*(robotweax_srt_tests.*?)\)",
            cmake, re.DOTALL,
        )
        self.assertIsNotNone(bounded_properties)
        profile_partitions = {
            "robotweax_srt_session_auth_admission_tests",
            "robotweax_srt_kmreq_long_horizon_tests",
            "robotweax_srt_gcm_profile_tests",
            "robotweax_srt_sensor_gcm_aes128_tests",
            "robotweax_srt_sensor_gcm_aes192_tests",
            "robotweax_srt_sensor_gcm_aes256_tests",
        }
        stale_partitions = {
            "robotweax_srt_stale_drop_coverage_tests",
            "robotweax_srt_stale_nak_tests",
        }
        network_partitions = {
            "robotweax_srt_hybrid_investigation_tests",
            "robotweax_srt_multicast_independent_tests",
            "robotweax_srt_multicast_coordinated_tests",
            "robotweax_srt_multicast_slow_receiver_tests",
            "robotweax_srt_multicast_detachment_tests",
            "robotweax_srt_multicast_startup_tests",
            "robotweax_srt_multicast_conclusions_tests",
            "robotweax_srt_multicast_control_tests",
            "robotweax_srt_multicast_source_error_tests",
            "robotweax_srt_multicast_rejoin_tests",
            "robotweax_srt_hybrid_multi_control_tests",
            "robotweax_srt_hybrid_multi_quota_tests",
            "robotweax_srt_hybrid_key_response_tests",
            "robotweax_srt_hybrid_key_multi_receiver_tests",
            "robotweax_srt_hybrid_key_admission_tests",
            "robotweax_srt_multicast_dispatch_tests",
            "robotweax_srt_hybrid_network_tests", "robotweax_srt_hybrid_key_timing_tests", "robotweax_srt_hybrid_load_tests", "robotweax_srt_hybrid_soak_tests", "robotweax_srt_hybrid_harness_tests",
            "robotweax_srt_hybrid_return_lag_tests",
            "robotweax_srt_arq_transport_tests", "robotweax_srt_npd_tests",
            "robotweax_srt_native_reuseport_tests", "robotweax_srt_local_address_tests",
            "robotweax_srt_group_pathid_tests",
            "robotweax_srt_group_acquire_tests",
            "robotweax_srt_standby_rtt_plain_group_tests",
            "robotweax_srt_standby_rtt_ctr_group_tests",
            "robotweax_srt_standby_rtt_session_auth_group_tests",
            "robotweax_srt_standby_rtt_one_sided_opt_in_rejects_without_downgrade_tests",
            "robotweax_srt_standby_rtt_gcm_group_tests",
        }
        acp1_partitions = {
            "robotweax_srt_acp1_tests",
            "robotweax_srt_acp1_rendezvous_tests",
            "robotweax_srt_acp1_groups_tests",
            "robotweax_srt_acp1_group_rendezvous_tests",
            "robotweax_srt_acp1_kmreq_long_horizon_tests",
        }
        peerauth_partitions = {
            "robotweax_srt_peer_auth_unit_tests",
            "robotweax_srt_peer_auth_flood_tests",
            "robotweax_srt_peer_auth_m2_gate1_tests",
            "robotweax_srt_peer_auth_m2_group_tests",
            "robotweax_srt_peer_auth_public_tests",
            "robotweax_srt_peer_auth_transport_tests",
            "robotweax_srt_peer_auth_admission_tests",
            "robotweax_srt_peer_auth_kmreq_long_horizon_tests",
            "robotweax_srt_parallel_listener_setup_tests",
            "robotweax_srt_peer_auth_g1_tests",
            "robotweax_srt_peer_auth_g2_tests",
            "robotweax_srt_ag1_child_profile_tests",
            "robotweax_srt_ag1_live_tests",
            "robotweax_srt_ag1_key_lifetime_tests",
        }
        for name in partitions - profile_partitions - stale_partitions - network_partitions - acp1_partitions - peerauth_partitions:
            self.assertIn(name, bounded_properties.group(1))
        for name in peerauth_partitions:
            peerauth_properties = re.search(
                r"set_tests_properties\(" + name + r"\s+PROPERTIES\s+([^)]*)\)", cmake,
            )
            self.assertIsNotNone(peerauth_properties)
            self.assertIn("TIMEOUT 60", peerauth_properties.group(1))
            self.assertIn("experimental;peerauth", peerauth_properties.group(1))
        self.assertEqual(commands["robotweax_srt_acp1_tests"], [
            "--include", "acp1", "--exclude", "acp1_rendezvous",
            "acp1_groups", "acp1_group_rendezvous",
            "acp1_kmreq_long_horizon",
        ])
        for name in acp1_partitions:
            if name != "robotweax_srt_acp1_tests":
                self.assertEqual(commands[name], [
                    "--include", name.removeprefix("robotweax_srt_").removesuffix("_tests"),
                ])
            acp1_properties = re.search(
                r"set_tests_properties\(" + name + r"\s+PROPERTIES\s+([^)]*)\)", cmake,
            )
            self.assertIsNotNone(acp1_properties)
            self.assertIn("TIMEOUT 60", acp1_properties.group(1))
            self.assertIn("experimental;acp1", acp1_properties.group(1))
        stale_properties = re.search(
            r"set_tests_properties\(\s*(robotweax_srt_stale_drop_coverage_tests.*?)\)",
            cmake, re.DOTALL,
        )
        self.assertIsNotNone(stale_properties)
        for name in stale_partitions:
            self.assertIn(name, stale_properties.group(1))
        self.assertIn("TIMEOUT 30", stale_properties.group(1))
        self.assertIn('LABELS "nak"', stale_properties.group(1))
        self.assertEqual(commands["robotweax_srt_native_reuseport_tests"],
                         ["--include", "srt_compat_bind_acquire"])
        self.assertEqual(commands["robotweax_srt_local_address_tests"],
                         ["--include", "srt_compat_connection_local_name_"])
        self.assertEqual(commands["robotweax_srt_group_pathid_tests"],
                         ["--include", "srt_compat_group_pathid_"])
        self.assertEqual(commands["robotweax_srt_group_acquire_tests"],
                         ["--include", "srt_compat_group_acquire_"])
        for name in profile_partitions | network_partitions:
            profile_properties = re.search(
                r"set_tests_properties\(" + name + r"\s+PROPERTIES\s+([^)]*)\)",
                cmake,
            )
            self.assertIsNotNone(profile_properties)
            self.assertIn("TIMEOUT 120" if name == "robotweax_srt_npd_tests" else "TIMEOUT 30", profile_properties.group(1))
            self.assertIn("integration", profile_properties.group(1))
            self.assertIn("network" if name in network_partitions else "encryption",
                          profile_properties.group(1))
        self.assertIn("PROPERTIES TIMEOUT 30", bounded_properties.group(1))
        workflow = (ROOT / ".github/workflows/ci.yml").read_text()
        native_labels = re.findall(r'LABELS\s+"([^"]+)"', stale_properties.group(1))
        thin_consumer_labels = re.findall(r'-L "([^"]*(?:abi|package)[^"]*)"', workflow)
        self.assertTrue(thin_consumer_labels)
        for labels in native_labels:
            for label in labels.split(";"):
                for selection in thin_consumer_labels:
                    self.assertIsNone(re.search(selection, label),
                                      f"unbuilt native partition selected by {selection}: {label}")
        optional_step = workflow.split("- name: Test optional retransmission limit", 1)[1]
        optional_step = optional_step.split("\n  sanitizers:", 1)[0]
        selection = re.search(r'-R "([^"]+)"', optional_step)
        self.assertIsNotNone(selection)
        self.assertIsNotNone(re.search(selection.group(1), "robotweax_srt_tests"))
        self.assertIsNotNone(re.search(selection.group(1), "robotweax_srt_socket_api_tests"))
        self.assertIsNotNone(re.search(selection.group(1), "robotweax_srt_transport_runtime_tests"))
        self.assertIsNotNone(re.search(selection.group(1), "robotweax_srt_key_length_tests"))
        for name in profile_partitions | stale_partitions | {"robotweax_srt_hybrid_model_tests", "robotweax_srt_hybrid_investigation_tests", "robotweax_srt_delayed_key_response_tests", "robotweax_srt_local_address_tests", "robotweax_srt_group_pathid_tests", "robotweax_srt_group_acquire_tests"}:
            self.assertIsNotNone(re.search(selection.group(1), name))
        target = re.search(
            r"add_executable\(robotweax_srt_tests\s+([^)]*)\)", cmake,
        )
        self.assertIsNotNone(target)
        base_cases = []
        for source in target.group(1).split():
            base_cases.extend(re.findall(
                r"\bTEST\s*\(\s*(\w+)\s*\)",
                (ROOT / source).read_text(),
            ))
        self.assertTrue(base_cases)
        peerauth_sources = [
            "tests/test_peer_authentication.cpp",
            "tests/test_peer_authentication_p256.cpp",
            "tests/test_peer_authentication_exchange.cpp",
            "tests/test_m2_gate1_crypto_replay.cpp",
            "tests/test_m2_group_bound_handshake.cpp",
            "tests/test_m4_peerauth_flood_hardening.cpp",
            "tests/test_ag1_live_prepared.cpp",
            "tests/test_ag1_live_member_api.cpp",
        ]
        peerauth_cases = []
        for source in peerauth_sources:
            self.assertIn(source, cmake)
            peerauth_cases.extend(re.findall(
                r"\bTEST\s*\(\s*(\w+)\s*\)",
                (ROOT / source).read_text(),
            ))
        self.assertTrue(peerauth_cases)

        def assert_one_to_one_coverage(cases: list[str], active_partitions: set[str]) -> None:
            coverage = {case: [] for case in cases}
            for name in active_partitions:
                arguments = commands[name]
                included_cases = cases
                if arguments[0] == "--include":
                    self.assertGreaterEqual(len(arguments), 2)
                    included_cases = [case for case in cases if arguments[1] in case]
                    arguments = arguments[2:]
                if not arguments:
                    selected = included_cases
                elif arguments[0] == "--exclude":
                    self.assertGreater(len(arguments), 1)
                    selected = [case for case in included_cases
                                if not any(value in case for value in arguments[1:])]
                else:
                    self.assertEqual(len(arguments), 1)
                    self.assertTrue(arguments[0])
                    selected = [case for case in included_cases if arguments[0] in case]
                self.assertTrue(selected, f"empty native partition: {name}")
                for case in selected:
                    coverage[case].append(name)
            for case, owners in coverage.items():
                self.assertEqual(len(owners), 1, f"{case}: {owners}")

        # Verify 1-to-1 coverage both when PEERAUTH=OFF and when PEERAUTH+AG1=ON.
        assert_one_to_one_coverage(base_cases, partitions - peerauth_partitions)
        assert_one_to_one_coverage(base_cases + peerauth_cases, partitions)
        self.assertNotIn("NAME robotweax_srt_compat_tests", cmake)
        # Process/lifetime probes are independent coverage, not duplicates.
        for name in ("robotweax_srt_lifecycle_tests",
                     "robotweax_srt_process_exit_tests"):
            self.assertIn("NAME " + name, cmake)


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"),
                     "selected consumer steps use bash on each runner")
class CiConsumerScopeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.workflow = (ROOT / ".github/workflows/ci.yml").read_text()

    def job(self, name: str) -> str:
        block = self.workflow.split("\n  " + name + ":\n", 1)[1]
        return re.split(r"\n  [a-z_]+:\n", block, maxsplit=1)[0]

    def step(self, job: str, name: str) -> str:
        return self.job(job).split("      - name: " + name + "\n", 1)[1].split(
            "      - name:", 1)[0]

    def execute(self, step: str, examples: bool, package: bool) -> tuple[int, list]:
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory(prefix="srt-consumer-scope-") as directory:
            root = Path(directory)
            log = root / "calls.jsonl"
            for name in ("cmake", "ctest"):
                program = root / name
                program.write_text(
                    f"#!{sys.executable}\n"
                    "import json, os, sys\n"
                    "with open(os.environ['CALL_LOG'], 'a') as output:\n"
                    "    output.write(json.dumps(sys.argv[1:]) + '\\n')\n"
                )
                program.chmod(0o755)
            result = subprocess.run(
                ["bash", "-c", script], cwd=root, text=True,
                capture_output=True, timeout=10,
                env={**os.environ, "CALL_LOG": str(log),
                     "PATH": str(root) + os.pathsep + os.environ["PATH"],
                     "EXAMPLES": str(examples).lower(),
                     "PACKAGE": str(package).lower()},
            )
            return result.returncode, (
                [json.loads(line) for line in log.read_text().splitlines()]
                if log.exists() else []
            )

    def test_demo_package_and_mixed_steps_select_exact_targets_and_labels(self) -> None:
        for job in ("linux_release", "portable_release"):
            for examples, package, labels in ((True, False, "example"),
                                              (False, True, "abi|package"),
                                              (True, True, "example|abi|package")):
                with self.subTest(job=job, examples=examples, package=package):
                    build = self.step(job, "Build selected public consumers")
                    status, calls = self.execute(build, examples, package)
                    self.assertEqual(status, 0)
                    targets = ["robotweax_srt"]
                    if examples:
                        targets += ["robotweax_srt_message_demo", "robotweax_srt_file_demo",
                                    "robotweax_srt_group_demo", "robotweax_srt_udp_bridge",
                                    "robotweax_srt_contribution", "robotweax_srt_recovery",
                                    "robotweax_srt_device", "robotweax_srt_multicast"]
                    self.assertEqual(calls, [["--build", "build", "--config", "Release",
                                             "--parallel", "--target"] + targets])
                    test = self.step(job, "Test selected public consumers")
                    status, calls = self.execute(test, examples, package)
                    self.assertEqual(status, 0)
                    self.assertEqual(calls, [["--test-dir", "build", "-C", "Release",
                                             "-L", labels, "--parallel", "1",
                                             "--no-tests=error", "--output-on-failure"]])

    def test_empty_selection_fails_instead_of_running_zero_tests(self) -> None:
        for job in ("linux_release", "portable_release"):
            status, calls = self.execute(
                self.step(job, "Test selected public consumers"), False, False)
            self.assertNotEqual(status, 0)
            self.assertEqual(calls, [])

    def test_full_release_and_aead_conditions_remain_explicit(self) -> None:
        for job in ("linux_release", "portable_release"):
            for step in ("Build", "Test"):
                self.assertIn("if: needs.changes.outputs.core_tests == 'true'",
                              self.step(job, step))
            self.assertIn("-DROBOTWEAX_SRT_BUILD_TOOLS=${{ needs.changes.outputs.core_tests }}",
                          self.step(job, "Configure"))
        for step in (
            "Test static ABI and package consumers",
            "Configure static retransmission limit profile",
            "Build static retransmission limit tests",
            "Test optional retransmission limit",
        ):
            self.assertIn(
                "if: needs.changes.outputs.aead_platform == 'true' && runner.os == 'Linux'",
                self.step("aead_platform", step),
            )
        for step in (
            "Configure shared AES-GCM preview",
            "Build shared AES-GCM preview",
            "Test shared ABI, exports, and package consumers",
            "Configure legacy packaging",
            "Relink legacy library",
            "Test legacy package consumer",
        ):
            self.assertIn(
                "if: needs.changes.outputs.aead_platform == 'true' || needs.changes.outputs.shared == 'true'",
                self.step("aead_platform", step),
            )
        for step in ("Build AES-GCM public demos", "Test explicit CTR and GCM demo modes"):
            self.assertIn("if: needs.changes.outputs.examples == 'true'",
                          self.step("aead_platform", step))


if __name__ == "__main__":
    unittest.main()
