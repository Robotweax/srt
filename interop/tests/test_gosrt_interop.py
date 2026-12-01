from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_gosrt_interop as harness  # noqa: E402


class GosrtInteropTests(unittest.TestCase):
    def test_matrix_covers_both_orientations_and_directions(self) -> None:
        combinations = {
            (scenario.robotweax_role, scenario.robotweax_sends)
            for scenario in harness.scenario_matrix()
        }
        self.assertEqual(
            combinations,
            {
                ("caller", True),
                ("caller", False),
                ("listener", True),
                ("listener", False),
            },
        )
        seeds = [scenario.seed for scenario in harness.scenario_matrix()]
        self.assertEqual(len(seeds), len(set(seeds)))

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
