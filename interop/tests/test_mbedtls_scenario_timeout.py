"""A scenario that outlasts its limit must report what both peers said."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import run_mbedtls_peers as peers


class MbedTlsScenarioTimeoutTests(unittest.TestCase):
    def run_with(self, listener_exit):
        killed = []

        class Server:
            def __init__(self, command, **_kwargs):
                self.stdout = io.StringIO('ready\n')
                self.returncode = listener_exit

            def poll(self):
                return self.returncode

            def kill(self):
                killed.append(True)
                self.returncode = -9

            def communicate(self, **_kwargs):
                return 'listener said this\n', 'listener warned\n'

        def client(command, **kwargs):
            self.assertEqual(kwargs['timeout'], peers.SCENARIO_TIMEOUT_SECONDS)
            # subprocess reports captured output as bytes on a timeout.
            raise subprocess.TimeoutExpired(command, kwargs['timeout'],
                                            output=b'caller said this\n',
                                            stderr=b'caller warned\n')

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            argv = ['run_mbedtls_peers.py', '--acp1',
                    '--openssl-peer', str(root/'openssl-peer/peer'),
                    '--mbedtls-peer', str(root/'mbedtls-peer/peer'),
                    '--output', str(root/'result.json')]
            with patch.object(sys, 'argv', argv), \
                    patch.object(peers.subprocess, 'Popen', Server), \
                    patch.object(peers.subprocess, 'run', client), \
                    redirect_stdout(io.StringIO()), \
                    self.assertRaises(RuntimeError) as raised:
                peers.main()
            self.assertFalse((root/'result.json').exists())
        return str(raised.exception), killed

    def test_timeout_reports_both_peers_and_stops_a_running_listener(self):
        message, killed = self.run_with(listener_exit=None)
        self.assertEqual(killed, [True])
        self.assertIn(f'within {peers.SCENARIO_TIMEOUT_SECONDS} seconds', message)
        self.assertIn('listener_exit=still running', message)
        for expected in ('caller said this', 'caller warned',
                         'listener said this', 'listener warned', "'caller'"):
            self.assertIn(expected, message)

    def test_timeout_reports_a_listener_that_had_already_finished(self):
        message, killed = self.run_with(listener_exit=0)
        self.assertEqual(killed, [])
        self.assertIn('listener_exit=0', message)

    def test_limit_leaves_room_for_a_slow_host(self):
        # Hosted macOS runners need about 14 seconds for one scenario.
        self.assertGreaterEqual(peers.SCENARIO_TIMEOUT_SECONDS, 90)


if __name__ == '__main__':
    unittest.main()
