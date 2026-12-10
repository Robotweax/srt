#!/usr/bin/env python3
"""Bounded loopback qualification of the external Robotweax-backed application."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tests'))
from srt_provider import verify_pair

PASSPHRASE = 'synthetic-local-test-only'


class Smoke:
    def __init__(self, binary: Path, artifacts: Path, reference_binary: Path | None = None):
        self.binary = binary.resolve()
        self.reference_binary = reference_binary.resolve() if reference_binary else None
        self.artifacts = artifacts.resolve()
        self.artifacts.mkdir(parents=True, exist_ok=True)
        self.allocated: set[int] = set()
        self.results: list[dict] = []

    def port(self) -> int:
        # Plan ports below the usual dynamic ranges (Linux from 32768, macOS
        # and Windows from 49152). A port taken from the dynamic range by
        # binding to 0 is released before the application binds it, and the
        # system can hand the same number to another socket in between: the
        # proxy, a peer's outgoing socket or an unrelated process (issue 407).
        for _ in range(128):
            value = 10000 + secrets.randbelow(20000)
            if value in self.allocated:
                continue
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.bind(('127.0.0.1', value))
            except OSError:
                continue
            self.allocated.add(value)
            return value
        raise RuntimeError('unable to allocate distinct loopback ports')

    @staticmethod
    def wait(process: subprocess.Popen, log: Path, marker: str) -> None:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if marker in log.read_text(errors='replace'):
                return
            if process.poll() is not None:
                break
            time.sleep(.02)
        raise RuntimeError(f'missing readiness marker {marker!r}; see {log.name}')

    def case(self, name: str, enabled: bool = True, encrypted: bool = False,
             listener_sender: bool = False, drop: int = 0) -> None:
        children: list[subprocess.Popen] = []
        streams = []
        feed = None
        stop = threading.Event()
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(('127.0.0.1', 0))
        sink.settimeout(.1)
        udp_in, srt_in, relay = self.port(), self.port(), self.port()
        secret = f'&passphrase={PASSPHRASE}&pbkeylen=32' if encrypted else ''
        fec = '&packetfilter=fec,cols:8,rows:8,layout:even,arq:always'
        receiver = (f'srt://127.0.0.1:{relay if listener_sender else srt_in}'
                    f'?mode={"caller" if listener_sender else "listener"}&latency=120'
                    + secret + (fec if listener_sender else ''))
        sender = (f'srt://127.0.0.1:{srt_in if listener_sender else relay}'
                  f'?mode={"listener" if listener_sender else "caller"}&latency=120'
                  f'&arqfirst={"yes" if enabled else "no"}' + secret + ('' if enabled else fec))
        if name == 'always-control':
            receiver += '&groupconnect=0'
            sender += '&groupconnect=0'
        common = [str(self.binary), '-v', '-a:no', '-c:1316']
        udp_source = f'udp://127.0.0.1:{udp_in}'
        udp_target = f'udp://127.0.0.1:{sink.getsockname()[1]}'

        def start(label, args):
            log = self.artifacts / f'{name}-{label}.log'
            stream = log.open('w')
            streams.append(stream)
            process = subprocess.Popen(args, stdout=stream, stderr=subprocess.STDOUT)
            children.append(process)
            return process, log

        try:
            first, first_log = start('sender' if listener_sender else 'receiver',
                [*common, udp_source, sender] if listener_sender else [*common, receiver, udp_target])
            self.wait(first, first_log, 'Opening SRT target listener' if listener_sender else 'Opening SRT source listener')
            proxy, proxy_log = start('proxy', [sys.executable,
                str(ROOT / 'examples/applications/impairment_proxy.py'),
                '--listen', f'127.0.0.1:{relay}', '--target', f'127.0.0.1:{srt_in}',
                '--duration', '8', '--drop-every', str(drop), '--impair-direction',
                'reverse' if listener_sender else 'forward'])
            self.wait(proxy, proxy_log, '"ready"')
            second, second_log = start('receiver' if listener_sender else 'sender',
                [*common, receiver, udp_target] if listener_sender else [*common, udp_source, sender])
            sender_process, sender_log = (first, first_log) if listener_sender else (second, second_log)
            self.wait(sender_process, sender_log,
                'Accepted SRT target connection' if listener_sender else 'SRT target connected')
            assert f'Robotweax ARQ-first={"on" if enabled else "off"} tail-probe=off' in sender_log.read_text()
            payloads = [i.to_bytes(4, 'big') + bytes((i + j) % 256 for j in range(1312)) for i in range(128)]
            received = []

            def send():
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
                    for payload in payloads:
                        if stop.is_set():
                            return
                        source.sendto(payload, ('127.0.0.1', udp_in))
                        stop.wait(.005)

            feed = threading.Thread(target=send)
            feed.start()
            deadline = time.monotonic() + 8
            while len(received) < len(payloads) and time.monotonic() < deadline:
                try:
                    received.append(sink.recv(2048))
                except socket.timeout:
                    pass
            feed.join(timeout=2)
            assert not feed.is_alive(), 'UDP feeder did not finish'
            assert received == payloads, f'{name}: received {len(received)}/128 exact ordered datagrams'
            assert proxy.wait(timeout=10) == 0, 'impairment proxy failed'
            summary = next(json.loads(line) for line in proxy_log.read_text().splitlines()
                           if '"proxy_summary"' in line)
            assert summary['dropped'] == (8 if drop else 0), summary
            assert summary['queue_dropped'] == 0, summary
            self.results.append({'name': name, 'received': 128, 'expected': 128,
                'exact_payloads': True, 'arq_first': enabled, 'tail_probe': False,
                'encrypted': encrypted, 'listener_sender': listener_sender,
                'dropped_originals': summary['dropped']})
        except Exception:
            # Keep failure diagnosis in the job console, never in CI artifacts.
            for process, stream in zip(children, streams):
                stream.flush()
                log = Path(stream.name)
                diagnostic = log.read_text(errors='replace')[-6000:].replace(PASSPHRASE, '<redacted>')
                print(f'Failure diagnostic: {log.name}; exit={process.poll()}\n{diagnostic}',
                      file=sys.stderr, flush=True)
            raise
        finally:
            stop.set()
            if feed:
                feed.join(timeout=2)
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            for stream in streams:
                stream.close()
            sink.close()
        for log in self.artifacts.glob(f'{name}-*.log'):
            assert PASSPHRASE not in log.read_text(errors='replace'), 'application exposed a fixture passphrase'
        print(f'PASS {name}', flush=True)

    def rendezvous_case(self, name: str, *, encrypted: bool = False,
                        sender_first: bool = False,
                        sender_binary: Path | None = None,
                        receiver_binary: Path | None = None) -> None:
        children: list[subprocess.Popen] = []
        streams = []
        feed = None
        stop = threading.Event()
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(('127.0.0.1', 0))
        sink.settimeout(.1)
        udp_in, tx_port, rx_port = self.port(), self.port(), self.port()
        secret = f'&passphrase={PASSPHRASE}&pbkeylen=32' if encrypted else ''
        sender_uri = (f'srt://127.0.0.1:{rx_port}?mode=rendezvous&adapter=127.0.0.1'
                      f'&port={tx_port}&latency=120' + secret)
        receiver_uri = (f'srt://127.0.0.1:{tx_port}?mode=rendezvous&adapter=127.0.0.1'
                        f'&port={rx_port}&latency=120' + secret)
        tx_bin = sender_binary or self.binary
        rx_bin = receiver_binary or self.binary
        udp_source = f'udp://127.0.0.1:{udp_in}'
        udp_target = f'udp://127.0.0.1:{sink.getsockname()[1]}'

        def start(label, args):
            log = self.artifacts / f'{name}-{label}.log'
            stream = log.open('w')
            streams.append(stream)
            process = subprocess.Popen(args, stdout=stream, stderr=subprocess.STDOUT)
            children.append(process)
            return process, log

        tx_args = [str(tx_bin), '-v', '-a:no', '-c:1316', udp_source, sender_uri]
        rx_args = [str(rx_bin), '-v', '-a:no', '-c:1316', receiver_uri, udp_target]

        try:
            if sender_first:
                sender_proc, sender_log = start('sender', tx_args)
                time.sleep(0.15)
                receiver_proc, receiver_log = start('receiver', rx_args)
            else:
                receiver_proc, receiver_log = start('receiver', rx_args)
                time.sleep(0.15)
                sender_proc, sender_log = start('sender', tx_args)
            self.wait(sender_proc, sender_log, 'SRT target connected')
            payloads = [i.to_bytes(4, 'big') + bytes((i + j) % 256 for j in range(1312)) for i in range(128)]
            received = []

            def send():
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
                    for payload in payloads:
                        if stop.is_set():
                            return
                        source.sendto(payload, ('127.0.0.1', udp_in))
                        stop.wait(.005)

            feed = threading.Thread(target=send)
            feed.start()
            deadline = time.monotonic() + 8
            while len(received) < len(payloads) and time.monotonic() < deadline:
                try:
                    received.append(sink.recv(2048))
                except socket.timeout:
                    pass
            feed.join(timeout=2)
            assert not feed.is_alive(), 'UDP feeder did not finish'
            assert received == payloads, f'{name}: received {len(received)}/128 exact ordered datagrams'
            self.results.append({'name': name, 'mode': 'rendezvous', 'received': 128,
                'expected': 128, 'exact_payloads': True, 'encrypted': encrypted,
                'sender_first': sender_first})
        except Exception:
            for process, stream in zip(children, streams):
                stream.flush()
                log = Path(stream.name)
                diagnostic = log.read_text(errors='replace')[-6000:].replace(PASSPHRASE, '<redacted>')
                print(f'Failure diagnostic: {log.name}; exit={process.poll()}\n{diagnostic}',
                      file=sys.stderr, flush=True)
            raise
        finally:
            stop.set()
            if feed:
                feed.join(timeout=2)
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            for stream in streams:
                stream.close()
            sink.close()
        for log in self.artifacts.glob(f'{name}-*.log'):
            # Check Robotweax logs for passphrase redaction (unmodified upstream
            # Haivision srt-live-transmit prints raw URIs in verbose mode).
            if ((log.name.endswith('-sender.log') and tx_bin == self.binary) or
                    (log.name.endswith('-receiver.log') and rx_bin == self.binary)):
                assert PASSPHRASE not in log.read_text(errors='replace'), 'application exposed a fixture passphrase'
        print(f'PASS {name}', flush=True)

    def cross_caller_listener_case(self, name: str, *, listener_sender: bool,
                                   encrypted: bool, sender_binary: Path,
                                   receiver_binary: Path) -> None:
        children: list[subprocess.Popen] = []
        streams = []
        feed = None
        stop = threading.Event()
        sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sink.bind(('127.0.0.1', 0))
        sink.settimeout(.1)
        udp_in, srt_port = self.port(), self.port()
        secret = f'&passphrase={PASSPHRASE}&pbkeylen=32' if encrypted else ''
        sender_uri = (f'srt://127.0.0.1:{srt_port}'
                      f'?mode={"listener" if listener_sender else "caller"}&latency=120' + secret)
        receiver_uri = (f'srt://127.0.0.1:{srt_port}'
                        f'?mode={"caller" if listener_sender else "listener"}&latency=120' + secret)
        udp_source = f'udp://127.0.0.1:{udp_in}'
        udp_target = f'udp://127.0.0.1:{sink.getsockname()[1]}'

        def start(label, args):
            log = self.artifacts / f'{name}-{label}.log'
            stream = log.open('w')
            streams.append(stream)
            process = subprocess.Popen(args, stdout=stream, stderr=subprocess.STDOUT)
            children.append(process)
            return process, log

        tx_args = [str(sender_binary), '-v', '-a:no', '-c:1316', udp_source, sender_uri]
        rx_args = [str(receiver_binary), '-v', '-a:no', '-c:1316', receiver_uri, udp_target]

        try:
            if listener_sender:
                sender_proc, sender_log = start('sender', tx_args)
                self.wait(sender_proc, sender_log, 'Opening SRT target listener')
                receiver_proc, receiver_log = start('receiver', rx_args)
                self.wait(sender_proc, sender_log, 'Accepted SRT target connection')
            else:
                receiver_proc, receiver_log = start('receiver', rx_args)
                self.wait(receiver_proc, receiver_log, 'Opening SRT source listener')
                sender_proc, sender_log = start('sender', tx_args)
                self.wait(sender_proc, sender_log, 'SRT target connected')
            payloads = [i.to_bytes(4, 'big') + bytes((i + j) % 256 for j in range(1312)) for i in range(128)]
            received = []

            def send():
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
                    for payload in payloads:
                        if stop.is_set():
                            return
                        source.sendto(payload, ('127.0.0.1', udp_in))
                        stop.wait(.005)

            feed = threading.Thread(target=send)
            feed.start()
            deadline = time.monotonic() + 8
            while len(received) < len(payloads) and time.monotonic() < deadline:
                try:
                    received.append(sink.recv(2048))
                except socket.timeout:
                    pass
            feed.join(timeout=2)
            assert not feed.is_alive(), 'UDP feeder did not finish'
            assert received == payloads, f'{name}: received {len(received)}/128 exact ordered datagrams'
            self.results.append({'name': name, 'mode': 'caller-listener', 'received': 128,
                'expected': 128, 'exact_payloads': True, 'encrypted': encrypted,
                'listener_sender': listener_sender, 'cross_implementation': True})
        except Exception:
            for process, stream in zip(children, streams):
                stream.flush()
                log = Path(stream.name)
                diagnostic = log.read_text(errors='replace')[-6000:].replace(PASSPHRASE, '<redacted>')
                print(f'Failure diagnostic: {log.name}; exit={process.poll()}\n{diagnostic}',
                      file=sys.stderr, flush=True)
            raise
        finally:
            stop.set()
            if feed:
                feed.join(timeout=2)
            for child in reversed(children):
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            for stream in streams:
                stream.close()
            sink.close()
        for log in self.artifacts.glob(f'{name}-*.log'):
            if ((log.name.endswith('-sender.log') and sender_binary == self.binary) or
                    (log.name.endswith('-receiver.log') and receiver_binary == self.binary)):
                assert PASSPHRASE not in log.read_text(errors='replace'), 'application exposed a fixture passphrase'
        print(f'PASS {name}', flush=True)

    def negative(self) -> list[dict]:
        results = []
        cases = [
            ('value', 'arqfirst=invalid', 'arqfirst must be'),
            ('file', 'arqfirst=yes&transtype=file', 'arqfirst requires'),
            ('rendezvous', 'arqfirst=yes&mode=rendezvous', 'arqfirst requires'),
            ('implicit-rendezvous', 'arqfirst=yes&adapter=127.0.0.1', 'arqfirst requires'),
            ('tsbpd', 'arqfirst=yes&tsbpdmode=no', 'ConfigurePre'),
            ('row-filter', 'arqfirst=yes&packetfilter=fec,cols:8,rows:1,arq:always', 'ConfigurePre'),
        ]
        for name, options, marker in cases:
            result = subprocess.run([str(self.binary), '-a:no',
                f'udp://127.0.0.1:{self.port()}', f'srt://127.0.0.1:{self.port()}?{options}'],
                capture_output=True, text=True, timeout=5)
            output = result.stdout + result.stderr
            (self.artifacts / f'invalid-{name}.log').write_text(output)
            assert result.returncode != 0, name
            assert 'TIMEOUT: INTERRUPT' not in output, name
            if marker:
                assert marker in output, name
            results.append({'name': name, 'rejected': True})
        for value in ('yes', 'no'):
            result = subprocess.run([str(self.binary), '-a:no',
                f'srt://127.0.0.1:{self.port()}?mode=listener&arqfirst={value}',
                f'udp://127.0.0.1:{self.port()}'], capture_output=True, text=True, timeout=5)
            assert result.returncode != 0 and 'arqfirst is an SRT output option' in result.stderr
            results.append({'name': f'input-{value}', 'rejected': True})
        for side in ('source', 'target'):
            for query in ('groupconnect=1', 'groupconnect=invalid', 'groupconnect=',
                          'groupconnect', 'groupconnect=false', 'arqfirst=yes&groupconnect=1'):
                # Even a bad target must fail before the valid listener source opens.
                endpoints = [f'srt://127.0.0.1:{self.port()}?mode=listener',
                             f'srt://127.0.0.1:{self.port()}?mode=caller']
                endpoints[0 if side == 'source' else 1] += '&' + query
                result = subprocess.run([str(self.binary), '-v', '-a:no', *endpoints],
                                        capture_output=True, text=True, timeout=5)
                output = result.stdout + result.stderr
                assert result.returncode != 0 and 'groupconnect must be 0' in output, output
                assert 'Media path:' not in output and 'Opening SRT' not in output, output
                results.append({'name': f'{side}-{query}', 'rejected': True})
        return results

    @staticmethod
    def hung_process_state(pid: int) -> str:
        """Describe a process that has not exited: CPU time, threads, modules."""
        if sys.platform == 'win32':
            script = (
                f'$p = Get-Process -Id {pid}; '
                '$p | Format-List Id,StartTime,TotalProcessorTime,Responding,HandleCount | Out-String; '
                '"threads: " + $p.Threads.Count; '
                '$p.Threads | Format-Table Id,ThreadState,WaitReason,TotalProcessorTime | Out-String; '
                '"modules: " + $p.Modules.Count; '
                '$p.Modules | ForEach-Object { $_.FileName }')
            command = ['powershell', '-NoProfile', '-NonInteractive', '-Command', script]
        else:
            command = ['ps', '-o', 'pid,stat,time,etime,nlwp,command', '-p', str(pid)]
            if sys.platform == 'darwin':
                command = ['ps', '-M', '-p', str(pid)]
        try:
            result = subprocess.run(command, capture_output=True, text=True, timeout=30)
            return (result.stdout + result.stderr).strip() or f'no output (exit {result.returncode})'
        except (OSError, subprocess.SubprocessError) as error:
            return f'process state unavailable: {error!r}'

    def version(self) -> dict:
        # The version run covers process start (loading the fresh executable
        # and its libraries), srt_startup, the print and srt_cleanup. On hosted
        # Windows runners it has exceeded a five-second budget now and then
        # (review finding BL-4), and a bare timeout cannot tell a slow cold
        # start from a hang. The probe therefore times each run against a
        # generous bound, repeats once when the cold start was slow, and
        # records the durations as evidence. A run that does not exit within
        # the bound still fails.
        # Owner decision of 2026-11-10: the 60-second bound is a temporary
        # relaxation of the original five seconds. Restore five seconds once
        # a slow start has been captured and explained, or after 50 hosted
        # Windows runs without one.
        bound = 60.0
        seconds = []
        output = ''
        for _ in range(2):
            started = time.monotonic()
            process = subprocess.Popen([str(self.binary), '-version'], stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
            try:
                stdout, stderr = process.communicate(timeout=bound)
            except subprocess.TimeoutExpired:
                # A run past the bound is a hang (issue 407). Record what the
                # process was doing before it is killed, then fail as before.
                state = self.hung_process_state(process.pid)
                process.kill()
                stdout, stderr = process.communicate()
                (self.artifacts / 'version-hang.log').write_text(
                    f'version run exceeded {bound:g} seconds; earlier runs: {seconds}\n'
                    f'--- process state before kill ---\n{state}\n'
                    f'--- stdout ---\n{stdout}\n--- stderr ---\n{stderr}\n')
                print(f'version run exceeded {bound:g} seconds; process state before kill:\n{state}',
                      file=sys.stderr)
                raise
            seconds.append(round(time.monotonic() - started, 3))
            output = stdout + stderr
            assert process.returncode == 0 and 'Transport provider: Robotweax SRT' in output, output
            if seconds[-1] <= 5.0:
                break
        (self.artifacts / 'version.log').write_text(
            output + f'\nversion run seconds: {seconds} (bound {bound:g})\n')
        return {'seconds': seconds, 'bound': bound, 'slow_cold_start': seconds[0] > 5.0}

    def run(self) -> None:
        version = self.version()
        providers = (verify_pair(self.binary, self.reference_binary)
                     if self.reference_binary is not None else [])
        self.case('always-control', enabled=False)
        self.case('arqfirst-clear-loss', drop=16)
        self.case('arqfirst-ctr-loss', encrypted=True, drop=16)
        self.case('arqfirst-listener-loss', listener_sender=True, drop=16)
        self.rendezvous_case('rendezvous-clear-receiver-first', sender_first=False)
        self.rendezvous_case('rendezvous-clear-sender-first', sender_first=True)
        self.rendezvous_case('rendezvous-ctr', encrypted=True, sender_first=False)
        if self.reference_binary is not None:
            for encrypted in (False, True):
                enc = 'ctr' if encrypted else 'clear'
                self.cross_caller_listener_case(
                    f'rw-caller-to-ref-listener-{enc}', listener_sender=False,
                    encrypted=encrypted, sender_binary=self.binary,
                    receiver_binary=self.reference_binary)
                self.cross_caller_listener_case(
                    f'rw-listener-to-ref-caller-{enc}', listener_sender=True,
                    encrypted=encrypted, sender_binary=self.binary,
                    receiver_binary=self.reference_binary)
                self.cross_caller_listener_case(
                    f'ref-caller-to-rw-listener-{enc}', listener_sender=False,
                    encrypted=encrypted, sender_binary=self.reference_binary,
                    receiver_binary=self.binary)
                self.cross_caller_listener_case(
                    f'ref-listener-to-rw-caller-{enc}', listener_sender=True,
                    encrypted=encrypted, sender_binary=self.reference_binary,
                    receiver_binary=self.binary)
                self.rendezvous_case(
                    f'rw-to-ref-rendezvous-{enc}', encrypted=encrypted,
                    sender_binary=self.binary, receiver_binary=self.reference_binary)
                self.rendezvous_case(
                    f'ref-to-rw-rendezvous-{enc}', encrypted=encrypted,
                    sender_binary=self.reference_binary, receiver_binary=self.binary)
        negative = self.negative()
        (self.artifacts / 'results.json').write_text(json.dumps(
            {'version': version, 'providers': providers, 'positive': self.results,
             'negative': negative, 'passed': True},
            indent=2) + '\n')
        print(f'PASS: {len(self.results)} payload cases; {len(negative)} invalid configurations rejected')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--artifacts', type=Path, required=True)
    parser.add_argument('--reference-binary', type=Path)
    args = parser.parse_args()
    Smoke(args.binary, args.artifacts, reference_binary=args.reference_binary).run()


if __name__ == '__main__':
    main()
