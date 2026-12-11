from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import sys
import unittest
from pathlib import Path


INTEROP_DIRECTORY = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INTEROP_DIRECTORY))

import ci_changes  # noqa: E402


class CiChangeClassifierTests(unittest.TestCase):
    def test_fuzz_target_dependencies_select_fuzz_smoke(self) -> None:
        for stem in (
            "src/compat/hybrid/hybrid_control",
            "src/compat/hybrid/hybrid_exchange",
            "src/compat/hybrid/hybrid_native",
            "src/connection_group",
            "src/implementation_identity",
            "src/socket_options",
            "src/standby_rtt",
        ):
            header = stem if "/compat/" in stem else stem.replace(
                "src/", "include/robotweax/srt/", 1
            )
            for path in (stem + ".cpp", header + ".hpp"):
                with self.subTest(path=path):
                    self.assertTrue((INTEROP_DIRECTORY.parent / path).is_file())
                    self.assertTrue(ci_changes.classify([path]).fuzz)
        self.assertFalse(ci_changes.classify(["src/file.cpp"]).fuzz)

    def test_shared_library_inputs_select_abi_job(self) -> None:
        for path in (
            "src/c_api.cpp",
            "tests/global_lifecycle_probe.cpp",
            "tests/late_cleanup_main.cpp",
            "tests/late_cleanup_probe.cpp",
            "tests/shared_library_lifecycle_probe.cpp",
            "tests/test_c_api.c",
            "tests/test_srt_header.c",
            "tests/verify_shared_library_exports.py",
            "tests/windows_dll_exit_probe.cpp",
        ):
            with self.subTest(path=path):
                self.assertTrue((INTEROP_DIRECTORY.parent / path).is_file())
                result = ci_changes.classify([path])
                self.assertTrue(result.shared)
                self.assertTrue(result.code)
                self.assertFalse(result.full)
                if path.endswith(".py"):
                    self.assertTrue(result.python)
                else:
                    self.assertTrue(result.cpp)
        self.assertFalse(ci_changes.classify(["src/file.cpp"]).shared)

    def test_group_send_and_readiness_select_thread_sanitizer(self) -> None:
        for path in (
            "src/compat/group_api.cpp",
            "src/compat/group_io_snapshot_buffer.hpp",
            "src/compat/group_multicast_emitter.cpp",
            "src/compat/group_packet_encoder.cpp",
            "src/compat/group_send_coordinator.cpp",
            "src/compat/group_unicast_budget.hpp",
            "src/compat/message_io.cpp",
            "src/compat/readiness.cpp",
            "tests/process_exit_probe.cpp",
            "tests/test_compat_groups.cpp",
            "tests/test_group_packet_encoder.cpp",
        ):
            with self.subTest(path=path):
                self.assertTrue((INTEROP_DIRECTORY.parent / path).is_file())
                self.assertTrue(ci_changes.classify([path]).thread_sanitizer)
        self.assertFalse(ci_changes.classify(["src/file.cpp"]).thread_sanitizer)

    def mbedtls_platforms(self, result: ci_changes.ChangeSet) -> list[str]:
        output = dict(line.split("=", 1) for line in result.output_lines())
        return json.loads(output["mbedtls_platforms"])

    def test_mbedtls_unrelated_cpp_changes_skip_backend(self) -> None:
        for path in (
            "src/fec.cpp",
            "src/receive_buffer.cpp",
            "src/compat/epoll.cpp",
            "src/file.cpp",
            "tests/test_receive_buffer.cpp",
            "experimental/packet_filters/test_socket_filter.cpp",
            "experimental/packet_filters/member_filter.hpp",
            "fuzz/fuzz_extension_filter.cpp",
            "benchmarks/scalability_peer.cpp",
            "examples/srt_hello.cpp",
            "interop/api_peer.cpp",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.cpp)
                self.assertFalse(result.mbedtls)
                self.assertFalse(result.mbedtls_macos)
                self.assertEqual(self.mbedtls_platforms(result), ["ubuntu-26.04"])

    def test_mbedtls_crypto_and_package_changes_select_linux_while_tooling_and_full_keep_macos(self) -> None:
        for path in (
            "src/crypto.cpp",
            "src/crypto_mbedtls.cpp",
            "src/session_authentication.cpp",
            "include/robotweax/srt/crypto.hpp",
            "tests/fork_probe.cpp",
            "tests/test_crypto.cpp",
            "tests/test_aead.cpp",
            "tests/test_gcm.cpp",
            "tests/test_ctr.cpp",
            "tests/test_authentication.cpp",
            "tests/mbedtls_provider_failures.cpp",
            "compat/robotweax-0.2-aead.json",
            "tests/mbedtls_qualification/main.cpp",
            "experimental/new_crypto/provider.cpp",
            "tests/package_consumer/c_consumer.c",
            "cmake/RobotweaxSRTConfig.cmake.in",
            "CMakeLists.txt",
            ".github/workflows/ci.yml",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.mbedtls)
                self.assertFalse(result.mbedtls_macos)
                self.assertEqual(self.mbedtls_platforms(result), ["ubuntu-26.04"])

        for path in (
            "cmake/FindMbedTLS.cmake",
            "new_cpp_root/provider.cpp",
            "unknown-future-input",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.mbedtls)
                self.assertTrue(result.mbedtls_macos)
                self.assertEqual(
                    self.mbedtls_platforms(result),
                    ["ubuntu-26.04", "macos-latest"],
                )

    def test_mbedtls_python_runners_select_their_backend_jobs(self) -> None:
        for path in ci_changes.MBEDTLS_TOOLING_FILES:
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.python)
                self.assertTrue(result.mbedtls)
                self.assertTrue(result.mbedtls_macos)
                self.assertFalse(result.cpp)
                self.assertFalse(result.interop)
                self.assertFalse(result.full)

    def test_mbedtls_documentation_tooling_and_empty_changes_skip_backend(self) -> None:
        for paths in ([], ["docs/crypto-backends.md"], ["tools/python"],
                      ["packaging/homebrew/robotweax-srt.rb"]):
            with self.subTest(paths=paths):
                result = ci_changes.classify(paths)
                self.assertFalse(result.mbedtls)
                self.assertFalse(result.mbedtls_macos)
                # A skipped job still receives a valid nonempty matrix.
                self.assertEqual(self.mbedtls_platforms(result), ["ubuntu-26.04"])
        result = ci_changes.classify([], force_full=True)
        self.assertTrue(result.mbedtls)
        self.assertEqual(self.mbedtls_platforms(result),
                         ["ubuntu-26.04", "macos-latest"])

    def test_mbedtls_mixed_changes_cannot_narrow_crypto_coverage(self) -> None:
        narrow = "experimental/packet_filters/test_socket_filter.cpp"
        for broad, expected_platforms in (
            ("src/crypto_mbedtls.cpp", ["ubuntu-26.04"]),
            ("tools/qualify_mbedtls_reference.py", ["ubuntu-26.04", "macos-latest"]),
            ("unknown-future-input", ["ubuntu-26.04", "macos-latest"]),
        ):
            for paths in ([narrow, broad], [broad, narrow]):
                with self.subTest(paths=paths):
                    result = ci_changes.classify(paths)
                    self.assertTrue(result.mbedtls)
                    self.assertEqual(self.mbedtls_platforms(result), expected_platforms)

    def test_mbedtls_workflow_consumes_selected_platforms(self) -> None:
        workflow = (INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml").read_text()
        self.assertIn("mbedtls: ${{ steps.classify.outputs.mbedtls }}", workflow)
        self.assertIn("mbedtls_platforms: ${{ steps.classify.outputs.mbedtls_platforms }}",
                      workflow)
        job = workflow.split("\n  mbedtls_backend:\n", 1)[1].split("\n  ci_gate:\n", 1)[0]
        self.assertIn("if: needs.changes.outputs.mbedtls == 'true'", job)
        self.assertIn("os: ${{ fromJSON(needs.changes.outputs.mbedtls_platforms) }}", job)
        self.assertIn("EXPECT_mbedtls_backend: ${{ needs.changes.outputs.mbedtls == 'true' }}",
                      workflow)

    def test_openssl_floor_job_pins_oldest_openssl_and_follows_crypto_changes(self) -> None:
        workflow = (INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml").read_text()
        job = workflow.split("\n  openssl_floor:\n", 1)[1].split("\n  ci_gate:\n", 1)[0]
        self.assertIn("if: needs.changes.outputs.mbedtls == 'true'", job)
        self.assertRegex(job, r"ubuntu:22\.04@sha256:[0-9a-f]{64}")
        # The job must fail, not pass on a newer library, if the image changes.
        self.assertIn('openssl version | grep -F "OpenSSL 3.0.2 "', job)
        self.assertIn("--include session_authentication", job)
        self.assertIn("--include acp1", job)
        self.assertIn("EXPECT_openssl_floor: ${{ needs.changes.outputs.mbedtls == 'true' }}",
                      workflow)

    def test_package_manager_recipes_do_not_select_application_builds(self) -> None:
        for path in ("packaging/homebrew/robotweax-srt.rb",
                     "packaging/vcpkg/ports/robotweax-srt/portfile.cmake",
                     "packaging/tests/CMakeLists.txt",
                     ".github/workflows/packaging.yml"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertFalse(result.docs_only)
                self.assertTrue(result.python)
                self.assertFalse(result.obs)
                self.assertFalse(result.obs_platforms)
                self.assertFalse(result.vlc)
                self.assertFalse(result.gstreamer)
                self.assertFalse(result.interop)

    def test_new_fuzz_targets_select_fuzz_without_name_keywords(self) -> None:
        for path in ("fuzz/fuzz_control.cpp", "fuzz/fuzz_session.cpp",
                     "fuzz/helpers/input_cursor.hpp"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.fuzz)
                self.assertTrue(result.sanitizers)

    def test_workflow_keeps_security_relevant_rename_source(self) -> None:
        workflow = (INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml").read_text()
        command = re.search(r'^\s*(git diff --name-only[^\n]+) > "\$changed_file"$',
                            workflow, re.MULTILINE)
        self.assertIsNotNone(command)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args: str) -> str:
                return subprocess.check_output(
                    ["git", *args], cwd=root, text=True,
                    stderr=subprocess.PIPE).strip()

            git("init", "-q")
            git("config", "user.name", "CI fixture")
            git("config", "user.email", "ci@example.invalid")
            git("config", "commit.gpgsign", "false")
            git("config", "diff.renames", "true")
            (root / "src").mkdir()
            (root / "src/crypto.cpp").write_text("retired implementation\n" * 20)
            git("add", ".")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (root / "docs").mkdir()
            git("mv", "src/crypto.cpp", "docs/retired.md")
            git("commit", "-qm", "rename")
            head = git("rev-parse", "HEAD")
            # Exercise the actual workflow command, including Git rename detection.
            paths = subprocess.check_output(
                ["bash", "-c", command[1]], cwd=root, text=True,
                env={**os.environ, "BASE_SHA": base, "HEAD_SHA": head}).splitlines()
            self.assertIn("src/crypto.cpp", paths)
            self.assertIn("docs/retired.md", paths)
            selected = ci_changes.classify(paths)
            self.assertTrue(selected.sanitizers)
            self.assertTrue(selected.fuzz)
            self.assertFalse(selected.docs_only)

    def test_python_ci_tooling_does_not_start_protocol_builds(self) -> None:
        for path in (
            "tools/mobile_configure.py",
            "interop/tests/test_mobile_configure.py",
            "tools/python",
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
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.code)
                self.assertTrue(result.python)
                self.assertFalse(result.cpp)
                self.assertFalse(result.portable)
                self.assertFalse(result.sanitizers)
                self.assertFalse(result.interop)
                self.assertFalse(result.full)
                self.assertEqual(result.reference_profiles(), ())

    def test_macos_batch_driver_selects_the_jobs_that_execute_it(self) -> None:
        result = ci_changes.classify(["tools/run_macos_ci_tests.py"])
        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.core_tests)
        self.assertTrue(result.portable)
        self.assertTrue(result.debug)
        self.assertFalse(result.cpp)
        self.assertFalse(result.sanitizers)
        self.assertFalse(result.interop)
        self.assertFalse(result.full)
        self.assertEqual(result.reference_profiles(), ())

    def test_null_packet_deletion_sources_select_fuzz(self) -> None:
        for path in (
            "src/null_packet_deletion.cpp",
            "tests/test_null_packet_deletion.cpp",
            "tests/test_npd_transport.cpp",
        ):
            with self.subTest(path=path):
                self.assertTrue(ci_changes.classify([path]).fuzz)

    def test_abi_baselines_select_package_validation_only(self) -> None:
        for version in ("0.3.7", "0.4.0", "development"):
            with self.subTest(version=version):
                result = ci_changes.classify(
                    [f"cmake/abi/robotweax-srt-{version}.txt"]
                )
                self.assertTrue(result.package)
                self.assertTrue(result.shared)
                self.assertFalse(result.full)
                self.assertFalse(result.interop)

    def test_documentation_checker_selects_its_actual_execution(self) -> None:
        result = ci_changes.classify(
            ["tests/package_consumer/check_documentation.py"]
        )
        self.assertTrue(result.documentation)
        self.assertTrue(result.python)
        self.assertFalse(result.cpp)
        self.assertFalse(result.interop)
        self.assertFalse(result.full)

    def test_tooling_exceptions_do_not_weaken_other_changed_paths(self) -> None:
        for production_path in (
            "src/connection.cpp",
            ".github/workflows/ci.yml",
            "interop/ci_changes.py",
            "interop/tests/test_ci_changes.py",
            "tests/package_consumer/c_consumer.c",
            "interop/tests/test_unknown_future_harness.py",
        ):
            with self.subTest(path=production_path):
                expected = ci_changes.classify([production_path])
                for paths in (
                    ["tools/python", production_path],
                    [production_path, "tools/python"],
                ):
                    actual = ci_changes.classify(paths)
                    for name, enabled in vars(expected).items():
                        if enabled:
                            self.assertTrue(getattr(actual, name), name)
                    self.assertEqual(actual.reference_profiles(),
                                     expected.reference_profiles())

    def test_dco_tooling_selects_only_python_contract_tests(self) -> None:
        for path in ("tools/check_dco.py", "interop/tests/test_dco.py"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])

                self.assertTrue(result.code)
                self.assertTrue(result.python)
                self.assertFalse(result.cpp)
                self.assertFalse(result.full)
                self.assertFalse(result.interop)

    def test_documentation_changes_run_no_code_jobs(self) -> None:
        result = ci_changes.classify(
            [
                "README.md",
                "docs/rendezvous.md",
            ]
        )

        self.assertTrue(result.docs_only)
        self.assertTrue(result.documentation)
        self.assertFalse(result.code)
        self.assertFalse(result.format)
        self.assertFalse(result.interop)

    def test_api_manifest_selects_documentation_and_python_contracts(
        self,
    ) -> None:
        result = ci_changes.classify(["compat/srt-1.5.7-api.json"])

        self.assertFalse(result.docs_only)
        self.assertTrue(result.documentation)
        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertFalse(result.cpp)
        self.assertFalse(result.full)
        self.assertFalse(result.interop)

    def test_aead_fixtures_select_aead_contract_gates(self) -> None:
        result = ci_changes.classify(
            ["compat/robotweax-0.2-aead-fixtures.json"]
        )

        self.assertTrue(result.documentation)
        self.assertTrue(result.python)
        self.assertTrue(result.aead_interop)
        self.assertFalse(result.full)

    def test_cpp_change_selects_format_guard(self) -> None:
        result = ci_changes.classify(["src/session.cpp"])

        self.assertTrue(result.cpp)
        self.assertTrue(result.format)
        self.assertTrue(result.ffmpeg)
        self.assertFalse(result.examples)
        self.assertTrue(result.gstreamer)
        self.assertTrue(result.vlc)
        self.assertTrue(ci_changes.classify(["include/srt/srt.h"]).examples)

    def test_public_example_changes_select_release_smoke_tests(self) -> None:
        source = ci_changes.classify(["examples/srt_message_demo.cpp"])

        self.assertTrue(source.code)
        self.assertTrue(source.cpp)
        self.assertFalse(source.core_tests)
        self.assertFalse(source.aead_platform)
        self.assertFalse(source.package)
        self.assertTrue(source.examples)
        self.assertTrue(source.format)
        self.assertTrue(source.portable)
        self.assertFalse(source.sanitizers)
        self.assertFalse(source.interop)
        self.assertFalse(source.full)

        harness = ci_changes.classify(["examples/test_message_demo.py"])

        self.assertTrue(harness.code)
        self.assertTrue(harness.python)
        self.assertTrue(harness.examples)
        self.assertTrue(harness.portable)
        self.assertFalse(harness.cpp)
        self.assertFalse(harness.interop)
        self.assertFalse(harness.full)

    def test_udp_bridge_changes_remain_in_public_example_scope(self) -> None:
        for path in ("examples/srt_udp_bridge.cpp", "examples/test_udp_bridge.py"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.examples)
                self.assertTrue(result.portable)
                self.assertFalse(result.core_tests)
                self.assertFalse(result.interop)
                self.assertFalse(result.full)

    def test_runtime_scheduler_selects_caller_establishment_profiles(
        self,
    ) -> None:
        result = ci_changes.classify(
            [
                "src/compat/runtime_scheduler.cpp",
                "src/compat/runtime_scheduler.hpp",
                "tests/test_runtime_scheduler.cpp",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.cpp)
        self.assertTrue(result.portable)
        self.assertTrue(result.shared)
        self.assertTrue(result.sanitizers)
        self.assertTrue(result.thread_sanitizer)
        self.assertTrue(result.interop)
        self.assertEqual(
            result.reference_profiles(),
            (
                "handshake",
                "encrypted",
                "aead",
                "aead-ipv6",
                "aead-file",
                "aead-file-ipv6",
                "aead-fec",
                "aead-group",
                "aead-timing",
                "file-base",
                "file-encrypted-base",
                "fec",
            ),
        )

    def test_runtime_scheduler_test_only_change_skips_reference_interop(
        self,
    ) -> None:
        result = ci_changes.classify(["tests/test_runtime_scheduler.cpp"])

        self.assertTrue(result.thread_sanitizer)
        self.assertFalse(result.interop)
        self.assertEqual(result.reference_profiles(), ())

    def test_listener_source_selects_only_establishment_profiles(self) -> None:
        for path in (
            "src/compat/listener_handshake_sources.cpp",
            "src/compat/listener_connection_setup.cpp",
            "src/compat/listener_connection_setup_sources.cpp",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])

                self.assertTrue(result.thread_sanitizer)
                self.assertEqual(
                    result.fuzz,
                    path.endswith("listener_handshake_sources.cpp"),
                )
                self.assertEqual(
                    result.reference_profiles(),
                    (
                        "handshake",
                        "encrypted",
                        "aead",
                        "aead-ipv6",
                        "aead-file",
                        "aead-file-ipv6",
                        "aead-fec",
                        "aead-group",
                        "aead-timing",
                        "file-base",
                        "file-encrypted-base",
                        "fec",
                    ),
                )

    def test_caller_listener_handshake_runtime_selects_establishment_profiles(
        self,
    ) -> None:
        result = ci_changes.classify(
            [
                "src/compat/caller_handshake_events.cpp",
                "src/compat/caller_handshake_events.hpp",
                "src/compat/caller_handshake_sources.cpp",
                "src/compat/caller_handshake_sources.hpp",
                "src/compat/caller_handshake_exchange.cpp",
                "src/compat/caller_handshake_exchange.hpp",
                "src/compat/caller_handshake_steps.cpp",
                "src/compat/caller_handshake_steps.hpp",
                "src/compat/listener_connection_setup.cpp",
                "src/compat/listener_connection_setup.hpp",
                "src/compat/listener_connection_setup_sources.cpp",
                "src/compat/listener_connection_setup_sources.hpp",
                "src/compat/listener_handshake_sources.cpp",
                "src/compat/listener_handshake_sources.hpp",
                "src/compat/runtime_scheduler_service.cpp",
                "src/compat/runtime_scheduler_service.hpp",
                "tests/test_caller_handshake_events.cpp",
                "tests/test_caller_handshake_exchange.cpp",
                "tests/test_caller_handshake_sources.cpp",
                "tests/test_caller_handshake_steps.cpp",
                "tests/test_listener_connection_setup.cpp",
                "tests/test_listener_connection_setup_sources.cpp",
                "tests/test_listener_handshake_sources.cpp",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.cpp)
        self.assertTrue(result.portable)
        self.assertTrue(result.shared)
        self.assertTrue(result.sanitizers)
        self.assertTrue(result.fuzz)
        self.assertTrue(result.interop)
        self.assertEqual(
            result.reference_profiles(),
            (
                "handshake",
                "encrypted",
                "aead",
                "aead-ipv6",
                "aead-file",
                "aead-file-ipv6",
                "aead-fec",
                "aead-group",
                "aead-timing",
                "file-base",
                "file-encrypted-base",
                "fec",
            ),
        )

    def test_format_tooling_change_is_targeted(self) -> None:
        for path in (
            ".clang-format",
            ".clang-format-ignore",
            "tools/clang_format.py",
            "interop/tests/test_clang_format_tool.py",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.code)
                self.assertTrue(result.format)
                self.assertFalse(result.cpp)
                self.assertFalse(result.interop)
                self.assertFalse(result.full)
                self.assertEqual(result.python, path.endswith(".py"))

    def test_api_manifest_does_not_broaden_source_validation(self) -> None:
        result = ci_changes.classify(
            [
                "compat/srt-1.5.7-api.json",
                "interop/run_ipv6_mtu_interop.py",
            ]
        )

        self.assertTrue(result.python)
        self.assertTrue(result.handshake_interop)
        self.assertFalse(result.full)
        self.assertFalse(result.debug)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_aead_manifest_selects_only_aead_contract_gates(self) -> None:
        result = ci_changes.classify(
            ["compat/robotweax-0.2-aead.json"]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.aead_platform)
        self.assertFalse(result.cpp)
        self.assertFalse(result.full)
        self.assertEqual(
            result.reference_profiles(),
            (
                "aead",
                "aead-ipv6",
                "aead-file",
                "aead-file-ipv6",
                "aead-fec",
                "aead-group",
                "aead-timing",
            ),
        )

    def test_rendezvous_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_rendezvous_interop.py",
                "interop/tests/test_rendezvous_interop.py",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.rendezvous_interop)
        self.assertFalse(result.cpp)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertEqual(result.reference_profiles(), ("rendezvous",))

    def test_file_harness_change_is_targeted(self) -> None:
        cases = {
            "interop/run_file_interop.py": (
                "file-base",
                "file-rollover",
                "file-resilience",
                "file-rendezvous",
            ),
            "interop/tests/test_file_interop.py": (
                "file-base",
                "file-rollover",
                "file-resilience",
                "file-rendezvous",
            ),
            "interop/run_encrypted_file_interop.py": (
                "file-encrypted-base",
                "file-encrypted-rendezvous",
                "file-encrypted-faults",
                "file-encrypted-rollover",
            ),
            "interop/tests/test_encrypted_file_interop.py": (
                "file-encrypted-base",
                "file-encrypted-rendezvous",
                "file-encrypted-faults",
                "file-encrypted-rollover",
            ),
            "interop/run_file_peer_error_interop.py": (
                "file-peer-error",
            ),
            "interop/run_peer_error_interop.py": (
                "file-peer-error",
            ),
        }
        for path, expected_profiles in cases.items():
            with self.subTest(path=path):
                result = ci_changes.classify([path])

                self.assertTrue(result.file_interop)
                self.assertFalse(result.rendezvous_interop)
                self.assertFalse(result.handshake_interop)
                self.assertEqual(
                    result.reference_profiles(),
                    expected_profiles,
                )

    def test_fec_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_fec_interop.py",
                "interop/tests/test_fec_interop.py",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.fec_interop)
        self.assertFalse(result.full)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.rendezvous_interop)
        self.assertFalse(result.handshake_interop)
        self.assertEqual(result.reference_profiles(), ("aead-fec", "fec"))

    def test_aead_fec_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_aead_fec_interop.py",
                "interop/tests/test_aead_fec_interop.py",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.aead_fec_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.full)
        self.assertEqual(result.reference_profiles(), ("aead-fec",))

    def test_fec_core_change_selects_only_fec_interop(self) -> None:
        result = ci_changes.classify(["src/fec.cpp"])

        self.assertTrue(result.cpp)
        self.assertTrue(result.fuzz)
        self.assertTrue(result.fec_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.rendezvous_interop)
        self.assertEqual(result.reference_profiles(), ("aead-fec", "fec"))

    def test_ipv6_mtu_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            ["interop/run_ipv6_mtu_interop.py"]
        )

        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_binding_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            [
                "interop/binding_peer.cpp",
                "interop/run_binding_interop.py",
                "interop/tests/test_binding_interop.py",
            ]
        )

        self.assertTrue(result.cpp)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_group_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            ["interop/run_group_interop.py"]
        )

        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_tlpktdrop_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_tlpktdrop_interop.py",
                "interop/tests/test_tlpktdrop_interop.py",
            ]
        )

        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_receive_contract_harness_change_is_targeted(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_receive_contract_interop.py",
                "interop/tests/test_receive_contract_interop.py",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_live_timing_changes_select_the_dedicated_gate(self) -> None:
        for path in (
            "interop/run_live_timing_interop.py",
            "interop/tests/test_live_timing_interop.py",
            "interop/timing_peer.cpp",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.code)
                self.assertTrue(result.timing)
                self.assertTrue(result.interop)
                self.assertEqual(
                    result.reference_profiles(),
                    ("aead-group", "aead-timing"),
                )
                self.assertFalse(result.handshake_interop)
                self.assertFalse(result.encrypted_interop)
                self.assertFalse(result.file_interop)
                self.assertFalse(result.fec_interop)
                self.assertFalse(result.rendezvous_interop)

    def test_cpp_interop_peers_select_cpp_and_reference_gates(self) -> None:
        cases = {
            "interop/api_peer.cpp": {
                "handshake_interop",
                "encrypted_interop",
                "file_interop",
                "fec_interop",
                "rendezvous_interop",
            },
            "interop/reference_peer.cpp": {"handshake_interop"},
            "interop/group_peer.cpp": {"handshake_interop"},
        }
        profiles = {
            "handshake_interop",
            "encrypted_interop",
            "file_interop",
            "fec_interop",
            "rendezvous_interop",
        }

        for path, expected_profiles in cases.items():
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.code)
                self.assertTrue(result.cpp)
                self.assertTrue(result.portable)
                self.assertTrue(result.sanitizers)
                self.assertFalse(result.python)
                self.assertTrue(result.interop)
                for profile in profiles:
                    self.assertEqual(
                        getattr(result, profile),
                        profile in expected_profiles,
                    )
                self.assertEqual(
                    result.aead_group_interop,
                    path
                    in {
                        "interop/api_peer.cpp",
                        "interop/group_peer.cpp",
                    },
                )
                self.assertEqual(
                    result.aead_timing_interop,
                    path == "interop/api_peer.cpp",
                )

    def test_unknown_cpp_interop_peer_selects_every_reference_gate(
        self,
    ) -> None:
        result = ci_changes.classify(["interop/future_peer.cpp"])

        self.assertTrue(result.cpp)
        self.assertFalse(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertTrue(result.encrypted_interop)
        self.assertTrue(result.file_interop)
        self.assertTrue(result.fec_interop)
        self.assertTrue(result.rendezvous_interop)

    def test_encrypted_harness_selects_the_encrypted_profile(self) -> None:
        result = ci_changes.classify(
            ["interop/run_encrypted_interop.py"]
        )

        self.assertTrue(result.encrypted_interop)
        self.assertTrue(result.aead_interop)

    def test_aead_harness_selects_only_the_aead_profile(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_aead_interop.py",
                "interop/tests/test_aead_interop.py",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.aead_interop)
        self.assertFalse(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)
        self.assertEqual(
            result.reference_profiles(),
            ("aead", "aead-ipv6", "aead-file", "aead-file-ipv6"),
        )

    def test_aead_timing_harness_selects_only_its_profile(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_aead_timing_interop.py",
                "interop/tests/test_aead_timing_interop.py",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertTrue(result.interop)
        self.assertTrue(result.aead_timing_interop)
        self.assertFalse(result.aead_group_interop)
        self.assertFalse(result.full)
        self.assertEqual(result.reference_profiles(), ("aead-timing",))

    def test_group_timing_sender_selects_public_and_aead_timing(self) -> None:
        result = ci_changes.classify(
            ["interop/group_timing_sender.cpp"]
        )

        self.assertTrue(result.cpp)
        self.assertTrue(result.timing)
        self.assertTrue(result.interop)
        self.assertTrue(result.aead_group_interop)
        self.assertTrue(result.aead_timing_interop)
        self.assertEqual(
            result.reference_profiles(),
            ("aead-group", "aead-timing"),
        )

    def test_scalability_scorecard_runs_only_python_validation(self) -> None:
        result = ci_changes.classify(
            [
                "benchmarks/scalability_scorecard.py",
                "interop/tests/test_scalability_scorecard.py",
                "benchmarks/throughput_diagnostics.py",
                "benchmarks/prepare_throughput.py",
                "interop/tests/test_throughput_diagnostics.py",
                "benchmarks/retransmission_trace.py",
                "benchmarks/run_retransmission_ab.py",
                "interop/tests/test_retransmission_trace.py",
                "docs/performance.md",
            ]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.python)
        self.assertFalse(result.full)
        self.assertFalse(result.cpp)
        self.assertFalse(result.portable)
        self.assertFalse(result.interop)
        self.assertFalse(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)

    def test_scalability_peer_selects_only_reference_scalability(
        self,
    ) -> None:
        result = ci_changes.classify(
            ["benchmarks/scalability_peer.cpp", "docs/performance.md"]
        )

        self.assertTrue(result.code)
        self.assertTrue(result.cpp)
        self.assertTrue(result.format)
        self.assertTrue(result.portable)
        self.assertTrue(result.sanitizers)
        self.assertTrue(result.thread_sanitizer)
        self.assertTrue(result.benchmark)
        self.assertFalse(result.python)
        self.assertFalse(result.full)
        self.assertFalse(result.interop)
        self.assertFalse(result.handshake_interop)
        self.assertFalse(result.encrypted_interop)
        self.assertFalse(result.file_interop)
        self.assertFalse(result.fec_interop)
        self.assertFalse(result.rendezvous_interop)
        self.assertEqual(result.reference_profiles(), ("scalability",))

    def test_central_connection_change_is_conservative(self) -> None:
        result = ci_changes.classify(
            ["src/compat/connection.cpp"]
        )

        self.assertTrue(result.cpp)
        self.assertTrue(result.portable)
        self.assertTrue(result.shared)
        self.assertTrue(result.sanitizers)
        self.assertTrue(result.thread_sanitizer)
        self.assertFalse(result.fuzz)
        self.assertTrue(result.interop)
        self.assertTrue(result.handshake_interop)
        self.assertTrue(result.encrypted_interop)
        self.assertTrue(result.file_interop)
        self.assertTrue(result.rendezvous_interop)
        self.assertTrue(result.file_base_interop)
        self.assertTrue(result.file_encrypted_base_interop)
        self.assertTrue(result.file_encrypted_rendezvous_interop)
        self.assertTrue(result.file_encrypted_faults_interop)
        self.assertTrue(result.file_encrypted_rollover_interop)
        self.assertTrue(result.file_peer_error_interop)
        self.assertTrue(result.file_rollover_interop)
        self.assertTrue(result.file_resilience_interop)
        self.assertTrue(result.file_rendezvous_interop)

    def test_specific_rendezvous_cpp_change_keeps_targeted_interop(
        self,
    ) -> None:
        result = ci_changes.classify(["src/rendezvous.cpp"])

        self.assertTrue(result.cpp)
        self.assertTrue(result.rendezvous_interop)
        self.assertFalse(result.handshake_interop)
        self.assertFalse(result.file_interop)

    def test_shared_crypto_change_selects_supported_security_profiles(
        self,
    ) -> None:
        result = ci_changes.classify(["src/crypto.cpp"])

        self.assertTrue(result.aead_platform)
        self.assertTrue(result.encrypted_interop)
        self.assertTrue(result.rendezvous_interop)
        self.assertTrue(result.file_interop)
        self.assertTrue(result.file_encrypted_base_interop)
        self.assertTrue(result.file_encrypted_rendezvous_interop)
        self.assertTrue(result.file_encrypted_faults_interop)
        self.assertTrue(result.file_encrypted_rollover_interop)
        self.assertFalse(result.file_base_interop)
        self.assertFalse(result.file_peer_error_interop)
        self.assertFalse(result.handshake_interop)

    def test_file_runtime_change_selects_every_file_profile(self) -> None:
        result = ci_changes.classify(["src/compat/file_io.cpp"])

        self.assertEqual(
            result.reference_profiles(),
            (
                "file-base",
                "file-encrypted-base",
                "file-encrypted-rendezvous",
                "file-encrypted-faults",
                "file-encrypted-rollover",
                "file-peer-error",
                "file-rollover",
                "file-resilience",
                "file-rendezvous",
            ),
        )

    def test_public_unknown_header_uses_all_interop_profiles(self) -> None:
        result = ci_changes.classify(
            ["include/robotweax/srt/new_feature.hpp"]
        )

        self.assertTrue(result.shared)
        self.assertTrue(result.handshake_interop)
        self.assertTrue(result.encrypted_interop)
        self.assertTrue(result.file_interop)
        self.assertTrue(result.rendezvous_interop)

    def test_workflow_and_classifier_changes_select_broad_tier1_and_tier2_without_tier3(
        self,
    ) -> None:
        for path in (
            ".github/workflows/ci.yml",
            "CMakeLists.txt",
            "cmake/new-build-logic.cmake",
            "tests/package_consumer/new-unknown-probe.cpp",
            "interop/ci_changes.py",
            "interop/tests/test_ci_changes.py",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertFalse(result.full)
                self.assertFalse(result.debug)
                self.assertTrue(result.format)
                self.assertTrue(result.shared)
                self.assertTrue(result.aead_platform)
                self.assertTrue(result.udp_batching)
                self.assertTrue(result.multicast)
                self.assertTrue(result.experimental)
                self.assertTrue(result.gosrt)
                self.assertTrue(result.srtgo)
                self.assertTrue(result.interop)

    def test_known_package_inputs_select_all_package_variants_not_protocols(self) -> None:
        for path in ci_changes.PACKAGE_FILES:
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                for flag in ("package", "portable", "shared", "aead_platform",
                             "ffmpeg", "gstreamer", "vlc", "documentation", "python"):
                    self.assertTrue(getattr(result, flag), flag)
                for flag in ("core_tests", "cpp", "examples", "interop", "full",
                             "debug", "sanitizers", "fuzz", "thread_sanitizer"):
                    self.assertFalse(getattr(result, flag), flag)
                self.assertEqual(result.reference_profiles(), ())

    def test_mixed_selections_keep_production_and_timing_coverage(self) -> None:
        package = "cmake/RobotweaxSRTConfig.cmake.in"
        example = "examples/srt_message_demo.cpp"
        combined = ci_changes.classify([package, example])
        self.assertTrue(combined.package)
        self.assertTrue(combined.examples)
        self.assertFalse(combined.core_tests)
        for path in ("src/compat/runtime_scheduler.cpp", "src/crypto.cpp",
                     "include/srt/srt.h", "tests/test_connection_group.cpp"):
            with self.subTest(path=path):
                expected = ci_changes.classify([path])
                actual = ci_changes.classify([example, package, path])
                self.assertTrue(actual.core_tests)
                for flag, enabled in vars(expected).items():
                    if enabled:
                        self.assertTrue(getattr(actual, flag), flag)
                self.assertEqual(actual.reference_profiles(), expected.reference_profiles())
        timing = ci_changes.classify([example, "interop/run_live_timing_interop.py"])
        self.assertTrue(timing.timing)
        self.assertFalse(timing.core_tests)

    def test_interop_script_selects_every_job_that_runs_it(self) -> None:
        workflow = (INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml").read_text()
        jobs = re.split(r"\n  (?=[a-z_0-9]+:\n)", workflow.split("\njobs:\n", 1)[1])
        checked = 0
        for job in jobs:
            name = job.split(":", 1)[0].strip()
            condition = re.search(
                r"needs\.changes\.outputs\.([a-z_]+) == 'true'",
                job.split("steps:", 1)[0])
            if condition is None:
                continue
            flag = condition.group(1)
            for script in sorted(set(re.findall(r"interop/run_[a-z_]+\.py", job))):
                with self.subTest(job=name, script=script):
                    result = ci_changes.classify([script])
                    self.assertIs(getattr(result, flag), True)
                    checked += 1
        self.assertGreater(checked, 10)
        for script in ci_changes.BCRYPT_INTEROP_SCRIPTS:
            self.assertTrue((INTEROP_DIRECTORY.parent / script).is_file(), script)

    def test_narrow_internal_sources_skip_redundant_platform_matrices(self) -> None:
        for path in ("src/statistics.cpp", "src/fec.cpp", "src/compat/error_state.cpp"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.core_tests)
                self.assertFalse(result.examples)
                self.assertFalse(result.aead_platform)
                self.assertFalse(result.mbedtls)
                self.assertFalse(result.bcrypt)
                self.assertFalse(result.multicast)
                self.assertFalse(result.udp_batching)
                self.assertFalse(result.experimental)
                self.assertFalse(result.formal)
        for path in ("include/srt/srt.h", "src/crypto.cpp", "src/compat/socket_options.cpp",
                     "src/compat/transport_runtime.cpp"):
            with self.subTest(path=path):
                self.assertTrue(ci_changes.classify([path]).aead_platform)

    def test_mbedtls_changes_select_the_parent_of_the_acp1_provider_step(self) -> None:
        for path in ("src/crypto_mbedtls_config.hpp", "tools/build_mbedtls.py",
                     "tests/test_mbedtls_configuration.py"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.mbedtls)
                self.assertTrue(result.experimental)

    def test_sources_with_gated_experimental_code_select_the_experimental_build(self) -> None:
        for path in (
            "src/compat/transport_runtime.cpp",
            "src/compat/connection.cpp",
            "src/compat/message_io.cpp",
            "src/crypto.cpp",
            "include/robotweax/srt/handshake.hpp",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.experimental)
                self.assertFalse(result.experimental_interop)
                output = dict(line.split("=", 1) for line in result.output_lines())
                self.assertEqual(
                    json.loads(output["experimental_platforms"]), ["ubuntu-26.04"]
                )

    def test_gated_source_list_matches_the_tree(self) -> None:
        root = INTEROP_DIRECTORY.parent
        pattern = re.compile(ci_changes.EXPERIMENTAL_BUILD_MACRO_PATTERN)
        tokens = (
            ci_changes.ACP1_TOKENS
            + ci_changes.PEERAUTH_TOKENS
            + ci_changes.HYBRID_TOKENS
        )
        gated = set()
        for directory in ("src", "include"):
            for file in sorted((root / directory).rglob("*")):
                if not file.is_file():
                    continue
                relative = file.relative_to(root).as_posix()
                if any(token in relative.lower() for token in tokens):
                    continue
                if pattern.search(file.read_text(encoding="utf-8", errors="replace")):
                    gated.add(relative)
        self.assertEqual(
            gated,
            set(ci_changes.EXPERIMENTAL_GATED_SOURCES),
            "update EXPERIMENTAL_GATED_SOURCES in interop/ci_changes.py",
        )

    def test_formal_experimental_and_gosrt_gates_are_strictly_path_scoped(self) -> None:
        formal = ci_changes.classify(["formal/acp1_session_auth.pv"])
        self.assertTrue(formal.formal)
        self.assertFalse(formal.cpp)
        self.assertFalse(formal.portable)
        self.assertFalse(formal.sanitizers)

        for path in ("tools/build_proverif.py", "tools/run_proverif.py"):
            proverif_tool = ci_changes.classify([path])
            self.assertTrue(proverif_tool.formal)
            self.assertTrue(proverif_tool.python)
            self.assertFalse(proverif_tool.cpp)

        for path in (
            "src/session_authentication.cpp",
            "src/peer_authentication.cpp",
            "src/compat/hybrid/hybrid_coordinator.cpp",
            "tools/qualify_hybrid_soak.py",
            "interop/run_peer_authentication_compat.py",
        ):
            with self.subTest(path=path):
                exp = ci_changes.classify([path])
                self.assertTrue(exp.experimental)
                output = dict(line.split("=", 1) for line in exp.output_lines())
                self.assertEqual(json.loads(output["experimental_platforms"]), ["ubuntu-26.04"])

        for path in (
            "src/crypto_bcrypt_p256.hpp",
            "src/p256_math.hpp",
            "interop/run_peer_authentication_compat.py",
            "tests/peer_authentication_peer/peer.cpp",
        ):
            with self.subTest(path=path):
                selected = ci_changes.classify([path])
                self.assertTrue(selected.bcrypt)
                self.assertTrue(selected.experimental)

        win_timer = ci_changes.classify(["src/compat/runtime_scheduler.cpp"])
        self.assertTrue(win_timer.experimental)
        win_output = dict(line.split("=", 1) for line in win_timer.output_lines())
        self.assertEqual(
            json.loads(win_output["experimental_platforms"]),
            ["ubuntu-26.04", "windows-latest"],
        )

        full_output = dict(
            line.split("=", 1)
            for line in ci_changes.classify([], force_full=True).output_lines()
        )
        self.assertEqual(
            json.loads(full_output["experimental_platforms"]),
            ["ubuntu-26.04", "macos-latest", "windows-latest"],
        )

        gosrt = ci_changes.classify(["interop/gosrt/main.go"])
        self.assertTrue(gosrt.gosrt)
        self.assertFalse(gosrt.srtgo)
        self.assertFalse(gosrt.cpp)
        self.assertFalse(gosrt.interop)

        srtgo = ci_changes.classify(["interop/srtgo/main.go"])
        self.assertTrue(srtgo.srtgo)
        self.assertFalse(srtgo.gosrt)
        self.assertFalse(srtgo.cpp)
        self.assertFalse(srtgo.interop)

        srtgo_runner = ci_changes.classify(["interop/run_srtgo_interop.py"])
        self.assertTrue(srtgo_runner.srtgo)
        self.assertTrue(srtgo_runner.python)
        self.assertFalse(srtgo_runner.cpp)
        self.assertFalse(srtgo_runner.interop)

        rendezvous_cpp = ci_changes.classify(["src/rendezvous.cpp"])
        self.assertTrue(rendezvous_cpp.srtgo)
        self.assertFalse(rendezvous_cpp.gosrt)

        bcrypt_only = ci_changes.classify(["src/crypto_bcrypt.cpp"])
        self.assertTrue(bcrypt_only.bcrypt)
        self.assertTrue(bcrypt_only.experimental)
        self.assertFalse(bcrypt_only.mbedtls)

        mbedtls_only = ci_changes.classify(["src/crypto_mbedtls.cpp"])
        self.assertTrue(mbedtls_only.mbedtls)
        self.assertTrue(mbedtls_only.experimental)
        self.assertFalse(mbedtls_only.bcrypt)

        shared_crypto = ci_changes.classify(["src/crypto.cpp"])
        self.assertTrue(shared_crypto.bcrypt)
        self.assertTrue(shared_crypto.mbedtls)

    def test_obs_platforms_require_explicit_full_selection(self) -> None:
        for paths in (["tests/obs/run_macos_desktop_smoke.py"],
                      ["src/session.cpp"], ["CMakeLists.txt"],
                      [".github/workflows/ci.yml"], ["unknown-input"]):
            with self.subTest(paths=paths):
                result = ci_changes.classify(paths)
                self.assertFalse(result.obs_platforms)
                self.assertTrue(ci_changes.classify(paths, force_full=True).obs_platforms)
        self.assertTrue(ci_changes.classify([], force_full=True).obs_platforms)

    def test_explicit_full_run_needs_no_paths(self) -> None:
        result = ci_changes.classify([], force_full=True)

        self.assertFalse(result.docs_only)
        self.assertTrue(result.full)
        self.assertTrue(result.cpp)
        self.assertTrue(result.ffmpeg)
        self.assertTrue(result.aead_platform)
        self.assertTrue(result.interop)
        self.assertEqual(
            result.reference_profiles(),
            (
                "handshake",
                "encrypted",
                "aead",
                "aead-ipv6",
                "aead-file",
                "aead-file-ipv6",
                "aead-fec",
                "aead-group",
                "aead-timing",
                "file-base",
                "file-encrypted-base",
                "file-encrypted-rendezvous",
                "file-encrypted-faults",
                "file-encrypted-rollover",
                "file-peer-error",
                "file-rollover",
                "file-resilience",
                "file-rendezvous",
                "fec",
                "rendezvous",
                "scalability",
            ),
        )

    def test_source_revision_guard_selects_both_integration_consumers(self) -> None:
        for path in ("tests/check_source_revision.py",
                     "interop/tests/test_integration_source_revision.py"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.python)
                self.assertTrue(result.gstreamer)
                self.assertTrue(result.vlc)

    def test_gstreamer_harness_selects_integration_and_c_formatting(self) -> None:
        for path in (
            "tests/gstreamer/configure.sh",
            "tests/gstreamer/run_smoke.py",
            "tests/gstreamer/peer.c",
        ):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.code)
                self.assertTrue(result.gstreamer)
                self.assertTrue(result.vlc)
                self.assertEqual(result.format, path.endswith(".c"))
                self.assertFalse(result.full)
                self.assertFalse(result.interop)

    def test_gstreamer_result_is_included_in_required_gate(self) -> None:
        workflow = (
            INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml"
        ).read_text(encoding="utf-8")
        required_gate = workflow.split("  ci_gate:\n", 1)[1]
        self.assertIn("      - gstreamer_integration\n", required_gate)
        self.assertIn("${{ needs.gstreamer_integration.result }}", required_gate)
        self.assertIn('"gstreamer-integration=$GSTREAMER_INTEGRATION"', required_gate)
        self.assertTrue(ci_changes.classify([], force_full=True).gstreamer)

    def test_vlc_harness_selects_integration_and_c_formatting(self) -> None:
        for path in ("tests/vlc/configure.sh", "tests/vlc/build_and_test.sh",
                     "tests/vlc/run_smoke.py", "tests/vlc/peer.c"):
            with self.subTest(path=path):
                result = ci_changes.classify([path])
                self.assertTrue(result.vlc)
                self.assertTrue(result.code)
                self.assertEqual(result.format, path.endswith(".c"))
                self.assertEqual(result.python, path.endswith(".py"))
                self.assertFalse(result.full)
                self.assertFalse(result.gstreamer)
                self.assertFalse(result.ffmpeg)
        self.assertTrue(ci_changes.classify([], force_full=True).vlc)

    def test_linux_release_matrices_use_explicit_ubuntu26_baseline(self) -> None:
        root = INTEROP_DIRECTORY.parent
        # Hosted runners stay on the Ubuntu 26.04 baseline. Package
        # qualification may also target older Ubuntu LTS releases, but only as
        # container images in the Linux package matrix.
        # Match complete runner labels in scalars and YAML lists. Matrix job
        # names such as ubuntu-24.04-amd64 have a different suffix.
        runner_label = re.compile(r"(?<![\w-])ubuntu-\d+\.\d+(?:-arm)?(?![\w.-])")
        for workflow in (root / ".github/workflows").glob("*.yml"):
            with self.subTest(workflow=workflow.name):
                content = workflow.read_text()
                for label in runner_label.findall(content):
                    self.assertIn(label, {"ubuntu-26.04", "ubuntu-26.04-arm"})
                self.assertNotIn("ubuntu-latest", content)
                self.assertNotIn("ubuntu:26.10", content)
                if workflow.name != "packaging.yml":
                    self.assertNotIn("ubuntu:24.04", content)
        packages = (root / ".github/workflows/packaging.yml").read_text()
        self.assertIn("image: 'ubuntu:26.04'", packages)
        for line in packages.splitlines():
            if "ubuntu:24.04" in line:
                self.assertIn("image: 'ubuntu:24.04', script: qualify-deb.sh", line)
        changelog = (root / "packaging/debian/changelog").read_text()
        self.assertRegex(changelog, r"^robotweax-srt \([0-9]+\.[0-9]+\.[0-9]+-[0-9]+\) resolute;")

    def test_vlc_artifact_is_diagnostics_only(self) -> None:
        workflow = (INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml").read_text()
        job = workflow.split("  vlc_integration:\n", 1)[1].split("  aead_platform:\n", 1)[0]
        paths = job.split("          path: |\n", 1)[1].split("          retention-days:", 1)[0]
        self.assertEqual([line.strip() for line in paths.splitlines()], [
            "${{ runner.temp }}/vlc-qualification/evidence/*.log",
            "${{ runner.temp }}/vlc-qualification/evidence/*.txt",
            "${{ runner.temp }}/vlc-qualification/evidence/*.frames",
            "${{ runner.temp }}/vlc-qualification/evidence/*.ts",
            "${{ runner.temp }}/vlc-qualification/evidence/*.m2v",
            "${{ runner.temp }}/vlc-qualification/vlc-build/config.log",
            "${{ runner.temp }}/vlc-qualification/gst-build/meson-logs/",
        ])

    def test_ffmpeg_harness_selects_dependent_media_gates(self) -> None:
        result = ci_changes.classify(["tests/ffmpeg/run_smoke.sh"])

        self.assertFalse(result.docs_only)
        self.assertTrue(result.code)
        self.assertTrue(result.shared)
        self.assertTrue(result.ffmpeg)
        self.assertTrue(result.gstreamer)
        self.assertTrue(result.vlc)
        self.assertFalse(result.full)
        self.assertFalse(result.interop)

    def test_reference_matrix_is_safe_when_no_profile_is_selected(
        self,
    ) -> None:
        result = ci_changes.classify(["docs/roadmap.md"])
        output = dict(
            line.split("=", 1) for line in result.output_lines()
        )

        self.assertEqual(
            json.loads(output["reference_matrix"]),
            {"include": [{"shard": "none", "profiles": ""}]},
        )

    def test_reference_matrix_contains_only_selected_profiles(self) -> None:
        result = ci_changes.classify(
            [
                "interop/run_encrypted_file_interop.py",
                "interop/run_fec_interop.py",
            ]
        )
        output = dict(
            line.split("=", 1) for line in result.output_lines()
        )

        self.assertEqual(
            result.reference_profiles(),
            (
                "aead-fec",
                "file-encrypted-base",
                "file-encrypted-rendezvous",
                "file-encrypted-faults",
                "file-encrypted-rollover",
                "fec",
            ),
        )
        self.assertEqual(
            json.loads(output["reference_matrix"]),
            {
                "include": [
                    {"shard": "aead", "profiles": "aead-fec"},
                    {
                        "shard": "file-encrypted",
                        "profiles": (
                            "file-encrypted-base "
                            "file-encrypted-rendezvous "
                            "file-encrypted-faults "
                            "file-encrypted-rollover"
                        ),
                    },
                    {"shard": "file-fec-scalability", "profiles": "fec"},
                ]
            },
        )
        full_shards = ci_changes.classify([], force_full=True).reference_shards()
        self.assertLessEqual(len(full_shards), 5)
        packed_profiles = [p for s in full_shards for p in s["profiles"].split()]
        self.assertCountEqual(
            packed_profiles,
            ci_changes.classify([], force_full=True).reference_profiles(),
        )

    def test_unassigned_reference_change_fails_closed(self) -> None:
        result = ci_changes.ChangeSet(docs_only=False, interop=True)

        self.assertEqual(
            result.reference_profiles(),
            (
                "handshake",
                "encrypted",
                "aead",
                "aead-ipv6",
                "aead-file",
                "aead-file-ipv6",
                "aead-fec",
                "aead-group",
                "aead-timing",
                "file-base",
                "file-encrypted-base",
                "file-encrypted-rendezvous",
                "file-encrypted-faults",
                "file-encrypted-rollover",
                "file-peer-error",
                "file-rollover",
                "file-resilience",
                "file-rendezvous",
                "fec",
                "rendezvous",
            ),
        )

    def test_reference_workflow_uses_prepared_dynamic_shards(self) -> None:
        workflow = (
            INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml"
        ).read_text(encoding="utf-8")

        self.assertIn("  reference_interop_prepare:\n", workflow)
        self.assertIn("  reference_interop_shard:\n", workflow)
        self.assertIn("  reference_interop:\n", workflow)
        self.assertIn(
            "matrix: ${{ fromJSON(needs.changes.outputs.reference_matrix) }}",
            workflow,
        )
        self.assertEqual(
            workflow.count("Run many-socket scalability functional profiles"),
            1,
        )
        self.assertNotIn("matrix.profile == 'file'", workflow)
        for profile in (
            "aead-fec",
            "aead-group",
            "aead-timing",
            "file-base",
            "file-encrypted-base",
            "file-encrypted-rendezvous",
            "file-encrypted-faults",
            "file-encrypted-rollover",
            "file-peer-error",
            "file-rollover",
            "file-resilience",
            "file-rendezvous",
        ):
            with self.subTest(profile=profile):
                self.assertIn(
                    f"contains(format(' {{0}} ', matrix.profiles), ' {profile} ')",
                    workflow,
                )
        for profile in ("base", "rendezvous", "faults", "rollover"):
            with self.subTest(encrypted_file_profile=profile):
                self.assertIn(f"--profile {profile}", workflow)

    def test_dco_job_checks_pr_range_and_is_required(self) -> None:
        workflow = (
            INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml"
        ).read_text(encoding="utf-8")
        dco_job = workflow.split("  dco:\n", 1)[1].split(
            "\n  documentation:\n", 1
        )[0]
        required_gate = workflow.split("  ci_gate:\n", 1)[1]

        self.assertIn("fetch-depth: 0", dco_job)
        self.assertIn("github.event.pull_request.base.sha", dco_job)
        self.assertIn("github.event.pull_request.head.sha", dco_job)
        self.assertIn("github.actor == 'dependabot[bot]'", dco_job)
        self.assertIn(
            "github.event.pull_request.user.login == 'dependabot[bot]'",
            dco_job,
        )
        self.assertIn(
            "startsWith(github.event.pull_request.head.ref, 'dependabot/')",
            dco_job,
        )
        self.assertIn("arguments+=(--allow-dependabot)", dco_job)
        self.assertIn("python3 tools/check_dco.py", dco_job)
        self.assertIn("      - dco\n", required_gate)
        self.assertIn("DCO: ${{ needs.dco.result }}", required_gate)
        self.assertIn('"dco=$DCO"', required_gate)

    def test_reference_artifact_contains_only_robotweax_tools(self) -> None:
        workflow = (
            INTEROP_DIRECTORY.parent / ".github/workflows/ci.yml"
        ).read_text(encoding="utf-8")

        # Both macOS OBS jobs upload text diagnostics only; fuzz smoke,
        # ProVerif, and experimental qualification preserve JSON/text logs only.
        self.assertEqual(workflow.count("uses: actions/upload-artifact@"), 16)
        timing_evidence = workflow.split(
            "      - name: Preserve AES-GCM timing failure diagnostics\n", 1
        )[1].split("      - name:", 1)[0]
        self.assertIn(
            "failure() && contains(format(' {0} ', matrix.profiles), ' aead-timing ')",
            timing_evidence,
        )
        self.assertIn("steps.aead_timing.outcome == 'failure'", timing_evidence)
        self.assertIn("retention-days: 3", timing_evidence)
        evidence_paths = timing_evidence.split("          path: |\n", 1)[1].split(
            "          retention-days:", 1
        )[0]
        self.assertEqual(
            [line.strip() for line in evidence_paths.splitlines()],
            ["${{ runner.temp }}/aead-timing-failures/run-*/*." + suffix
             for suffix in ("json", "log")],
        )
        ffmpeg_job = workflow.split("  ffmpeg_integration:\n", 1)[1].split(
            "  gstreamer_integration:\n", 1
        )[0]
        self.assertEqual(ffmpeg_job.count("uses: actions/upload-artifact@"), 1)
        self.assertIn("name: ffmpeg-smoke-failure", ffmpeg_job)
        self.assertIn("steps.ffmpeg_smoke.outcome == 'failure'", ffmpeg_job)
        evidence_paths = ffmpeg_job.split("          path: |\n", 1)[1].split(
            "          if-no-files-found:", 1
        )[0]
        self.assertEqual(
            [line.strip() for line in evidence_paths.splitlines()],
            [
                "${{ runner.temp }}/ffmpeg-smoke/robotweax-ffmpeg.*/*." + suffix
                for suffix in ("log", "out", "ts", "m2v")
            ],
        )
        self.assertIn("name: robotweax-interop-tools", workflow)
        self.assertNotIn("name: reference-interop-tools", workflow)

        package_step = workflow.split(
            "- name: Package Robotweax interoperability tools", 1
        )[1].split(
            "- name: Upload Robotweax interoperability tools", 1
        )[0]
        self.assertIn("Refusing non-Robotweax artifact entry", package_step)
        for forbidden_entry in (
            "reference-build/",
            "reference-peer",
            "reference-api-peer",
            "reference-security-api-peer",
            "reference-aead-api-peer",
            "reference-group-peer",
            "reference-scalability-peer",
            "libsrt.so",
            "libsrt.dylib",
        ):
            with self.subTest(forbidden_entry=forbidden_entry):
                self.assertNotIn(forbidden_entry, package_step)

        self.assertIn("Restore pinned Haivision build locally", workflow)
        self.assertIn("Fetch primary Haivision SRT v1.5.7 locally", workflow)
        self.assertIn(
            "Fetch Haivision SRT v1.5.5 backward profile locally", workflow
        )
        self.assertIn(
            "Run Haivision v1.5.5 encrypted backward baseline", workflow
        )
        self.assertIn("Build exact-message reference helper locally", workflow)
        self.assertIn("Build reference API peer locally", workflow)

        prepare_job = workflow.split(
            "  reference_interop_prepare:\n", 1
        )[1].split("  reference_interop_shard:\n", 1)[0]
        shard_job = workflow.split("  reference_interop_shard:\n", 1)[1]
        self.assertEqual(prepare_job.count("lookup-only: true"), 4)
        self.assertNotIn("lookup-only: true", shard_job)


class AutomaticIntegrationPolicyTests(unittest.TestCase):
    def test_automatic_ci_excludes_ecosystem_even_for_broad_changes(self):
        for args in (["src/crypto.cpp"], [".github/workflows/ci.yml"], ["--full"]):
            output = subprocess.check_output(
                [sys.executable, str(INTEROP_DIRECTORY / "ci_changes.py"),
                 "--without-integrations", *args], text=True)
            values = dict(line.split("=", 1) for line in output.splitlines())
            for name in ("ffmpeg", "gstreamer", "vlc", "obs", "obs_platforms"):
                self.assertEqual(values[name], "false")

    def test_explicit_runs_keep_complete_ecosystem(self):
        for mode in ("--full", "--integrations-only"):
            output = subprocess.check_output(
                [sys.executable, str(INTEROP_DIRECTORY / "ci_changes.py"), mode], text=True)
            values = dict(line.split("=", 1) for line in output.splitlines())
            for name in ("ffmpeg", "gstreamer", "vlc", "obs", "obs_platforms"):
                self.assertEqual(values[name], "true")


if __name__ == "__main__":
    unittest.main()
