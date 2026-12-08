from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_gosrt_interop as harness  # noqa: E402


class GosrtInteropTests(unittest.TestCase):
    def test_matrix_covers_both_orientations_and_directions(self) -> None:
        every_combination = {
            ("caller", True),
            ("caller", False),
            ("listener", True),
            ("listener", False),
        }

        def combinations(encryption: str) -> set[tuple[str, bool]]:
            return {
                (scenario.robotweax_role, scenario.robotweax_sends)
                for scenario in harness.scenario_matrix()
                if scenario.encryption == encryption
            }

        self.assertEqual(combinations("none"), every_combination)
        self.assertEqual(combinations("shared"), every_combination)
        self.assertEqual(combinations("default"), every_combination)
        scenarios = harness.scenario_matrix()
        self.assertEqual(
            {scenario.encryption for scenario in scenarios},
            {"none", "shared", "default"},
        )
        seeds = [scenario.seed for scenario in scenarios]
        self.assertEqual(len(seeds), len(set(seeds)))
        names = [scenario.name for scenario in scenarios]
        self.assertEqual(len(names), len(set(names)))

    def test_encryption_reaches_both_peers_without_the_passphrase(self) -> None:
        options = harness.RunOptions()
        for scenario in harness.scenario_matrix():
            with self.subTest(scenario=scenario.name):
                robotweax = harness.robotweax_command(
                    Path("robotweax"), scenario, 4_000, Path("r"), options
                )
                gosrt = harness.gosrt_command(
                    Path("gosrt"), scenario, 4_000, Path("g"), options
                )
                encrypted = scenario.encryption != "none"
                self.assertEqual("--passphrase-env" in robotweax, encrypted)
                self.assertEqual("-passphrase-env" in gosrt, encrypted)
                self.assertEqual(
                    "--shared-handshake-key" in robotweax,
                    scenario.encryption == "shared",
                )
                # The value travels in the environment, never in arguments.
                self.assertNotIn(harness.PASSPHRASE, robotweax + gosrt)
                if encrypted:
                    self.assertEqual(
                        robotweax[robotweax.index("--passphrase-env") + 1],
                        harness.PASSPHRASE_VARIABLE,
                    )
                    self.assertEqual(
                        gosrt[gosrt.index("-passphrase-env") + 1],
                        harness.PASSPHRASE_VARIABLE,
                    )

    def test_peers_take_opposite_roles_and_directions(self) -> None:
        options = harness.RunOptions()
        for scenario in harness.scenario_matrix():
            with self.subTest(scenario=scenario.name):
                robotweax = harness.robotweax_command(
                    Path("robotweax"), scenario, 4_000, Path("r"), options
                )
                gosrt = harness.gosrt_command(
                    Path("gosrt"), scenario, 4_000, Path("g"), options
                )
                self.assertEqual(robotweax[1], scenario.robotweax_role)
                self.assertNotEqual(
                    gosrt[gosrt.index("-role") + 1], scenario.robotweax_role
                )
                self.assertEqual(
                    gosrt[gosrt.index("-data") + 1],
                    "receive" if scenario.robotweax_sends else "send",
                )
                self.assertEqual(
                    "--input" in robotweax, scenario.robotweax_sends
                )
                self.assertEqual(
                    robotweax[robotweax.index("--data-role") + 1],
                    "sender" if scenario.robotweax_sends else "receiver",
                )
                self.assertEqual(
                    "--source-pacing" in robotweax, scenario.robotweax_sends
                )
                self.assertEqual(
                    gosrt[gosrt.index("-address") + 1], "127.0.0.1:4000"
                )
                self.assertEqual(
                    gosrt[gosrt.index("-bytes") + 1], str(options.byte_count)
                )


if __name__ == "__main__":
    unittest.main()
