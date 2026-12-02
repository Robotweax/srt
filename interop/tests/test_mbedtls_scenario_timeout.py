"""Exercise the scenario deadline with real local subprocesses."""
import os
from pathlib import Path
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_mbedtls_peers as peers


def peer(script):
    return [sys.executable, '-u', '-c', script]


class MbedTlsScenarioTimeoutTests(unittest.TestCase):
    def failure(self, listener, caller, expected_processes, timeout=1):
        children = []
        popen = subprocess.Popen

        def spawn(*args, **kwargs):
            child = popen(*args, **kwargs)
            children.append(child)
            return child

        with patch.object(peers.subprocess, 'Popen', spawn), self.assertRaises(RuntimeError) as raised:
            peers.run_scenario(peer(caller), peer(listener), os.environ, timeout)
        self.assertEqual(len(children), expected_processes)
        for child in children:
            self.assertIsNotNone(child.returncode, 'peer was not reaped')
        # Commands also appear in the report. Check the actual stream sections.
        return str(raised.exception)

    def test_listener_never_reports_ready(self):
        message = self.failure(
            "import sys,time; print('partial', end=''); "
            "sys.stderr.write('x' * 131072 + 'startup warning\\n'); time.sleep(8)",
            "raise AssertionError('caller should never start')", 1)
        self.assertIn('listener readiness did not finish within 1 seconds', message)
        self.assertIn('listener stdout:\npartial', message)
        self.assertIn('listener stderr:\n' + 'x' * 131072 + 'startup warning', message)
        self.assertIn('listener_exit=still running', message)
        self.assertIn('caller_exit=not started', message)

    def test_unexpected_ready_line_does_not_wait_for_listener_eof(self):
        message = self.failure("import time; print('unexpected'); time.sleep(8)", '', 1)
        self.assertIn('unexpected listener readiness line', message)
        self.assertIn('listener stdout:\nunexpected', message)
        self.assertIn('listener_exit=still running', message)

    def test_caller_timeout_reports_both_peers(self):
        for listener_tail, status in [("time.sleep(8)", "still running"), ("", "0")]:
            with self.subTest(listener_exit=status):
                message = self.failure(
                    "import sys,time; print('ready'); print('listener output'); "
                    "print('listener warning', file=sys.stderr); " + listener_tail,
                    "import sys,time; print('caller output'); "
                    "print('caller warning', file=sys.stderr); time.sleep(8)", 2)
                self.assertIn('caller completion did not finish', message)
                self.assertIn('caller_exit=still running', message)
                self.assertIn('listener_exit=' + status, message)
                self.assertIn('listener stdout:\nready\nlistener output', message)
                self.assertIn('listener stderr:\nlistener warning', message)
                self.assertIn('caller stdout:\ncaller output', message)
                self.assertIn('caller stderr:\ncaller warning', message)

    def test_listener_timeout_after_caller_finishes(self):
        message = self.failure("import time; print('ready'); time.sleep(8)",
                               "print('caller finished')", 2)
        self.assertIn('listener completion did not finish', message)
        self.assertIn('caller_exit=0', message)
        self.assertIn('caller stdout:\ncaller finished', message)
        self.assertIn('listener_exit=still running', message)

    def test_startup_and_both_waits_share_one_budget(self):
        # Account for spawn and transfer time without depending on host speed.
        now = 0
        waits = []
        popen = subprocess.Popen

        def spawn(*args, **kwargs):
            nonlocal now
            child = popen(*args, **kwargs)
            now += 10
            wait = child.wait

            def timed_wait(timeout=None):
                nonlocal now
                if timeout is not None:
                    waits.append(timeout)
                    now += 20
                return wait(timeout=timeout)

            child.wait = timed_wait
            return child

        clock = SimpleNamespace(monotonic=lambda: now, sleep=time.sleep)
        with patch.object(peers, 'time', clock), patch.object(peers.subprocess, 'Popen', spawn):
            result = peers.run_scenario(peer("print(1)"), peer("print('ready'); print(3)"),
                                        os.environ, timeout=100)
        self.assertEqual(result, (1, 3))
        self.assertEqual(waits, [80, 60])

    def test_limit_leaves_room_for_a_slow_host(self):
        self.assertGreaterEqual(peers.SCENARIO_TIMEOUT_SECONDS, 90)


if __name__ == '__main__':
    unittest.main()
