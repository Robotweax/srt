from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_srtgo_interop as harness  # noqa: E402


class SrtgoInteropTests(unittest.TestCase):
    def test_matrix_covers_caller_listener_symmetry_and_rendezvous(self) -> None:
        scenarios = harness.scenario_matrix()
        every_cl = {
            ("caller", True),
            ("caller", False),
            ("listener", True),
            ("listener", False),
        }

        def cl_combinations(key_length: int) -> set[tuple[str, bool]]:
            return {
                (scenario.robotweax_role, scenario.robotweax_sends)
                for scenario in scenarios
                if scenario.robotweax_role != "rendezvous"
                and scenario.key_length == key_length
            }

        self.assertEqual(cl_combinations(0), every_cl)
        self.assertEqual(cl_combinations(16), every_cl)
        self.assertEqual(cl_combinations(32), every_cl)

        rendezvous = [
            scenario
            for scenario in scenarios
            if scenario.robotweax_role == "rendezvous"
        ]
        self.assertEqual(
            {(s.robotweax_sends, s.start_order) for s in rendezvous},
            {
                (True, "receiver-first"),
                (True, "sender-first"),
                (False, "receiver-first"),
                (False, "sender-first"),
            },
        )
        # zsiec/srtgo v0.4.0 DialRendezvous is plaintext-only; keep traced.
        for scenario in rendezvous:
            self.assertEqual(scenario.key_length, 0)
            self.assertTrue(scenario.trace_roles)

        seeds = [scenario.seed for scenario in scenarios]
        self.assertEqual(len(seeds), len(set(seeds)))
        names = [scenario.name for scenario in scenarios]
        self.assertEqual(len(names), len(set(names)))

    def test_encryption_reaches_both_peers_without_the_passphrase(self) -> None:
        options = harness.RunOptions()
        for scenario in harness.scenario_matrix():
            with self.subTest(scenario=scenario.name):
                kwargs = (
                    {"local_port": 4_001}
                    if scenario.robotweax_role == "rendezvous"
                    else {}
                )
                robotweax = harness.robotweax_command(
                    Path("robotweax"), scenario, 4_000, Path("r"), options, **kwargs
                )
                srtgo = harness.srtgo_command(
                    Path("srtgo"), scenario, 4_000, Path("s"), options, **kwargs
                )
                encrypted = scenario.key_length != 0
                self.assertEqual("--passphrase-env" in robotweax, encrypted)
                self.assertEqual("-passphrase-env" in srtgo, encrypted)
                self.assertNotIn("--shared-handshake-key", robotweax)
                self.assertNotIn(harness.PASSPHRASE, robotweax + srtgo)
                if encrypted:
                    self.assertEqual(
                        robotweax[robotweax.index("--passphrase-env") + 1],
                        harness.PASSPHRASE_VARIABLE,
                    )
                    self.assertEqual(
                        robotweax[robotweax.index("--pbkeylen") + 1],
                        str(scenario.key_length),
                    )
                    self.assertEqual(
                        srtgo[srtgo.index("-passphrase-env") + 1],
                        harness.PASSPHRASE_VARIABLE,
                    )
                    self.assertEqual(
                        srtgo[srtgo.index("-pbkeylen") + 1],
                        str(scenario.key_length),
                    )

    def test_peers_take_complementary_roles_and_directions(self) -> None:
        options = harness.RunOptions()
        for scenario in harness.scenario_matrix():
            with self.subTest(scenario=scenario.name):
                is_rv = scenario.robotweax_role == "rendezvous"
                kwargs = {"local_port": 4_001} if is_rv else {}
                robotweax = harness.robotweax_command(
                    Path("robotweax"), scenario, 4_000, Path("r"), options, **kwargs
                )
                srtgo = harness.srtgo_command(
                    Path("srtgo"), scenario, 4_000, Path("s"), options, **kwargs
                )
                if is_rv:
                    self.assertEqual(
                        robotweax[1],
                        "rendezvous-sender"
                        if scenario.robotweax_sends
                        else "rendezvous-receiver",
                    )
                    self.assertEqual(
                        robotweax[robotweax.index("--local-port") + 1], "4001"
                    )
                    self.assertEqual(
                        srtgo[srtgo.index("-role") + 1], "rendezvous"
                    )
                    self.assertEqual(
                        srtgo[srtgo.index("-local-address") + 1],
                        "127.0.0.1:4001",
                    )
                else:
                    self.assertEqual(robotweax[1], scenario.robotweax_role)
                    self.assertNotEqual(
                        srtgo[srtgo.index("-role") + 1], scenario.robotweax_role
                    )
                    self.assertNotIn("-local-address", srtgo)
                    self.assertEqual(
                        robotweax[robotweax.index("--data-role") + 1],
                        "sender" if scenario.robotweax_sends else "receiver",
                    )
                self.assertEqual(
                    srtgo[srtgo.index("-data") + 1],
                    "receive" if scenario.robotweax_sends else "send",
                )
                self.assertEqual(
                    "--input" in robotweax, scenario.robotweax_sends
                )
                self.assertEqual(
                    "--source-pacing" in robotweax, scenario.robotweax_sends
                )
                self.assertEqual(
                    srtgo[srtgo.index("-address") + 1], "127.0.0.1:4000"
                )
                self.assertEqual(
                    srtgo[srtgo.index("-bytes") + 1], str(options.byte_count)
                )

    def test_role_probe_alternates_direction_and_start_order(self) -> None:
        probes = [harness.role_probe_scenario(i) for i in range(4)]
        self.assertEqual(
            {(p.robotweax_sends, p.start_order) for p in probes},
            {
                (True, "receiver-first"),
                (False, "receiver-first"),
                (True, "sender-first"),
                (False, "sender-first"),
            },
        )
        self.assertTrue(all(p.trace_roles for p in probes))


if __name__ == "__main__":
    unittest.main()
