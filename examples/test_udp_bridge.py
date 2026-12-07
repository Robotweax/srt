#!/usr/bin/env python3
"""Public-API UDP/SRT/UDP datagram-integrity and rejection smoke tests."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import errno
import os
from pathlib import Path
import queue
import signal
import socket
import subprocess
import sys
import threading
import time


class Peer:
    def __init__(self, command: list[str], environment: dict[str, str],
                 interruptible: bool = False) -> None:
        self.program = command[0]
        # Windows has no SIGTERM: terminate() kills the process outright.
        # Its console stop request is Ctrl+Break, which can only be addressed
        # to a child that leads its own process group.
        self.console_break = interruptible and os.name == "nt"
        self.process = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, env=environment,
            creationflags=(subprocess.CREATE_NEW_PROCESS_GROUP
                           if self.console_break else 0),
        )
        self.lines: list[str] = []
        self.events: queue.Queue[str] = queue.Queue()
        self.reader = threading.Thread(target=self.read, daemon=True)
        self.reader.start()

    def read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.append(line)
            self.events.put(line)
        self.events.put("EOF")

    def wait_for(self, prefix: str, contains: str = "") -> str:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                line = self.events.get(timeout=max(0.01, deadline - time.monotonic()))
            except queue.Empty:
                break
            if line.startswith(prefix) and contains in line:
                return line
            if line == "EOF":
                break
        raise AssertionError(
            f"missing {prefix}: program={self.program}, "
            f"pid={self.process.pid}, exit_code={self.process.poll()}\n"
            f"{''.join(self.lines)}"
        )

    def close(self) -> None:
        if self.process.poll() is None:
            if self.console_break:
                self.process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                self.process.terminate()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            raise AssertionError("bridge failed to stop")
        finally:
            self.reader.join(timeout=2)
            if self.process.stdout is not None:
                self.process.stdout.close()


def free_port(excluded: set[int]) -> int:
    for _ in range(30):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as candidate:
            candidate.bind(("127.0.0.1", 0))
            port = candidate.getsockname()[1]
            if port not in excluded:
                return int(port)
    raise RuntimeError("cannot allocate distinct loopback ports")


def reserve_port(stack):
    reservation = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    reservation.bind(("127.0.0.1", 0))
    return reservation


def close_peers(peers):
    original_failure = sys.exc_info()[0] is not None
    errors = []
    for peer in reversed(peers):
        try:
            peer.close()
        except Exception as error:
            errors.append(str(error))
    if errors:
        message = "bridge cleanup: " + "; ".join(errors)
        if original_failure:
            print(message, file=sys.stderr)
        else:
            raise AssertionError(message)


def run_bridge(demo: Path, reverse: bool = False, encrypted: bool = False,
               invalid: bytes | None = None, rendezvous: bool = False,
               multicast: bool = False, restart_sender: bool | None = None,
               arq_first: bool = False) -> None:
    environment = os.environ.copy()
    secret_name = "ROBOTWEAX_BRIDGE_TEST_SECRET"
    environment[secret_name] = "public-loopback-fixture-only"
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source, ExitStack() as reservations:
        input_host = "239.255.42.1" if multicast else "127.0.0.1"
        output_host = "239.255.42.2" if multicast else "127.0.0.1"
        sink.bind(("0.0.0.0" if multicast else "127.0.0.1", 0))
        if multicast:
            sink.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(output_host) + socket.inet_aton("127.0.0.1"))
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                              socket.inet_aton("127.0.0.1"))
            source.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sink.settimeout(5)
        output_port = int(sink.getsockname()[1])
        input_reservation = reserve_port(reservations)
        srt_reservation = reserve_port(reservations)
        input_port = input_reservation.getsockname()[1]
        srt_port = srt_reservation.getsockname()[1]
        common = ["--srt-host", "127.0.0.1",
                  "--latency-ms", "40", "--stats-interval-ms", "200",
                  "--input-idle-ms", "400"]
        if restart_sender is not None or invalid is not None:
            common += ["--reconnect", "on", "--reconnect-delay-ms", "200",
                       "--connect-timeout-ms", "2000", "--peer-idle-timeout-ms", "1000"]
        if encrypted:
            common += ["--passphrase-env", secret_name]
        sender_command = [str(demo), "send", "--udp-port", str(input_port),
                          "--srt-mode", "listener" if reverse else "caller",
                          "--srt-port", str(srt_port), *common]
        receiver_command = [str(demo), "receive", "--udp-port", str(output_port),
                            "--srt-mode", "caller" if reverse else "listener",
                            "--srt-port", str(srt_port), *common]
        if rendezvous:
            second_reservation = reserve_port(reservations)
            second_port = second_reservation.getsockname()[1]
            rv_common = [*common, "--srt-mode", "rendezvous",
                         "--srt-bind-host", "127.0.0.1"]
            sender_command = [str(demo), "send", "--udp-port", str(input_port),
                              "--srt-port", str(second_port), "--srt-local-port",
                              str(srt_port), *rv_common]
            receiver_command = [str(demo), "receive", "--udp-port", str(output_port),
                                "--srt-port", str(srt_port), "--srt-local-port",
                                str(second_port), *rv_common]
        sender_command += ["--udp-host", input_host]
        if arq_first:
            sender_command += ["--arq-first"]
            if reverse:
                receiver_command += ["--packet-filter", "fec,cols:8,rows:8,layout:even,arq:always"]
        receiver_command += ["--udp-host", output_host]
        if multicast:
            sender_command += ["--udp-interface", "127.0.0.1"]
            receiver_command += ["--udp-interface", "127.0.0.1", "--udp-ttl", "3"]
        try:
            # Start the input owner first. Other endpoints stay reserved until
            # their owner launches, so an earlier peer cannot acquire them.
            input_reservation.close()
            if reverse or rendezvous:
                srt_reservation.close()
            sender = Peer(sender_command, environment)
            peers.append(sender)
            sender.wait_for("INPUT RESERVED")
            sender.wait_for("READY" if reverse and not rendezvous else "CONNECTING")
            if rendezvous:
                second_reservation.close()
            elif not reverse:
                srt_reservation.close()
            receiver = Peer(receiver_command, environment)
            peers.append(receiver)
            sender.wait_for("CONNECTED")
            receiver.wait_for("CONNECTED")
            if invalid is not None:
                source.sendto(invalid, (input_host, input_port))
                if sender.process.wait(timeout=5) != 1:
                    raise AssertionError("invalid UDP payload was not rejected")
                sender.reader.join(timeout=2)
                if "invalid MPEG-TS" not in "".join(sender.lines):
                    raise AssertionError(f"wrong rejection: {sender.lines}")
                sink.settimeout(0.15)
                try:
                    sink.recv(65536)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError("invalid payload reached UDP output")
            else:
                # All supported datagram sizes, distinct payloads, exact ordering.
                # Receive each datagram before sending the next: no dependence on
                # host UDP receive-buffer capacity or a fixed startup sleep.
                for index in range(28):
                    ts_packet = b"\x47" + bytes([index]) * 187
                    payload = ts_packet * (1 + index % 7)
                    source.sendto(payload, (input_host, input_port))
                    actual = sink.recv(65536)
                    if actual != payload:
                        raise AssertionError(f"payload/datagram mismatch at {index}")
                # A short paced stream also exercises multiple in-flight messages,
                # unlike the request/receive checks above. This is not a benchmark.
                stream = [(b"\x47" + bytes([index]) * 187) * 7 for index in range(128)]
                errors: queue.Queue[Exception] = queue.Queue()

                def feed() -> None:
                    try:
                        for payload in stream:
                            source.sendto(payload, (input_host, input_port))
                            time.sleep(0.002)
                    except Exception as error:
                        errors.put(error)

                feeder = threading.Thread(target=feed, daemon=True)
                feeder.start()
                try:
                    for index, payload in enumerate(stream):
                        if sink.recv(65536) != payload:
                            raise AssertionError(f"paced stream mismatch at {index}")
                finally:
                    feeder.join(timeout=5)
                if feeder.is_alive() or not errors.empty():
                    raise AssertionError("UDP source thread did not complete successfully")
                sink.settimeout(0.1)
                try:
                    sink.recv(65536)
                except socket.timeout:
                    pass
                else:
                    raise AssertionError("duplicate output datagram")
                if any(peer.process.poll() is not None for peer in peers):
                    raise AssertionError("bridge stopped during live transfer")
                for peer in (sender, receiver):
                    active = peer.wait_for("STATUS", "input=ACTIVE")
                    fields = dict(part.split("=", 1) for part in active.split()[1:])
                    assert fields["stats_available"] == "true", active
                    assert float(fields["output_payload_mbps"]) > 0, active
                    assert int(fields["forwarded_bytes"]) > 0, active
                    assert float(fields["rtt_ms"]) >= 0, active
                    idle = peer.wait_for("STATUS", "input=IDLE")
                    assert "connection=CONNECTED" in idle, idle
                    assert "stats_available=true" in idle, idle
                if restart_sender is not None:
                    retired = sender if restart_sender else receiver
                    survivor = receiver if restart_sender else sender
                    retired.close()
                    peers.remove(retired)
                    survivor.wait_for("RECONNECTING")
                    replacement = Peer(sender_command if restart_sender else receiver_command, environment)
                    peers.append(replacement)
                    recovered = survivor.wait_for("CONNECTED", "generation=2")
                    assert "recovery_ms=" in recovered, recovered
                    replacement.wait_for("CONNECTED")
                    payload = (b"\x47" + b"\xab" * 187) * 7
                    source.sendto(payload, (input_host, input_port))
                    sink.settimeout(5)
                    assert sink.recv(65536) == payload, "restart payload mismatch"
        except Exception as error:
            raise AssertionError(
                f"reverse={reverse}, rendezvous={rendezvous}, encrypted={encrypted}, "
                f"invalid={invalid is not None}: "
                f"{error}\n" + "\n".join("".join(peer.lines) for peer in peers)
            ) from error
        finally:
            close_peers(peers)


def run_setup_shutdown(demo: Path) -> None:
    """A stop request (SIGTERM, or Ctrl+Break on Windows) must interrupt a
    real pending rendezvous, not await its timeout."""
    for role in ("send", "receive"):
        with ExitStack() as reservations:
            ports = [reserve_port(reservations) for _ in range(3)]
            udp, local, remote = [p.getsockname()[1] for p in ports]
            ports[0].close()
            ports[1].close()
            peer = Peer([str(demo), role, "--udp-port", str(udp),
                         "--srt-mode", "rendezvous", "--srt-host", "127.0.0.1",
                         "--srt-local-port", str(local), "--srt-port", str(remote),
                         "--connect-timeout-ms", "60000"], os.environ.copy(),
                        interruptible=True)
            try:
                peer.wait_for("CONNECTING SRT rendezvous")
                time.sleep(0.15)
                assert peer.process.poll() is None, "setup was not pending"
                # Probe each port on the exact address the bridge bound: Windows
                # lets a default socket bind a specific address beside a
                # wildcard holder of the same port (and the reverse), so only
                # an identical address proves the port is still held there.
                owned = [("0.0.0.0", local)]
                if role == "send":
                    owned.append(("127.0.0.1", udp))
                for host, port in owned:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        try:
                            probe.bind((host, port))
                        except OSError as error:
                            assert error.errno in (errno.EADDRINUSE, 10048)
                        else:
                            raise AssertionError("setup readiness did not retain its port")
                started = time.monotonic()
                peer.close()
                assert time.monotonic() - started < 2, "setup shutdown exceeded 2 seconds"
                assert peer.process.returncode == 0, ''.join(peer.lines)
                assert "STOPPED connections=0" in ''.join(peer.lines)
                # The aborted setup must release its socket and input reservation.
                for port in (udp, local):
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                        probe.bind(("127.0.0.1", port))
            finally:
                close_peers([peer])


def run_input_reservation(demo: Path) -> None:
    """Reserve input before SRT binds, but never replay pre-connect datagrams."""
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source:
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(5)
        output_port = int(sink.getsockname()[1])
        input_port = free_port({output_port})
        srt_port = free_port({input_port, output_port})
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                  "--connect-timeout-ms", "2000", "--latency-ms", "40"]
        try:
            sender = Peer([str(demo), "send", "--udp-port", str(input_port),
                           "--srt-mode", "listener", *common], os.environ.copy())
            peers.append(sender)
            sender.wait_for("READY")
            # Deterministically try the collision that an ephemeral SRT bind
            # could otherwise cause before the real UDP input socket exists.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as contender:
                try:
                    contender.bind(("127.0.0.1", input_port))
                except OSError as error:
                    if error.errno not in (errno.EADDRINUSE, 10048):
                        raise
                else:
                    raise AssertionError(
                        "UDP input port is not reserved before SRT connects")
            # If the reservation queue is reused, this invalid datagram kills
            # the sender. A fresh relay socket must discard it completely.
            source.sendto(b"pre-connect data must not be replayed",
                          ("127.0.0.1", input_port))
            receiver = Peer([str(demo), "receive", "--udp-port", str(output_port),
                             "--srt-mode", "caller", *common], os.environ.copy())
            peers.append(receiver)
            sender.wait_for("CONNECTED")
            receiver.wait_for("CONNECTED")
            payload = (b"\x47" + b"\x2a" * 187) * 7
            source.sendto(payload, ("127.0.0.1", input_port))
            assert sink.recv(65536) == payload, "post-connect payload mismatch"
            assert sender.process.poll() is None, "sender replayed stale input"
            sink.settimeout(0.1)
            try:
                sink.recv(65536)
            except socket.timeout:
                pass
            else:
                raise AssertionError("unexpected pre-connect or duplicate datagram")
        except Exception as error:
            raise AssertionError(
                f"UDP input reservation: {error}\n"
                + "\n".join("".join(peer.lines) for peer in peers)
            ) from error
        finally:
            close_peers(peers)
    # All reservation and relay sockets must also be released on shutdown.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as released:
        released.bind(("127.0.0.1", input_port))


def run_failure_policy(demo: Path) -> None:
    """No-server retry, default-off disconnect and fatal auth rejection."""
    for scenario in ("late-listener", "reconnect-off", "wrong-passphrase"):
        input_port = free_port(set())
        output_port = free_port({input_port})
        srt_port = free_port({input_port, output_port})
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                  "--connect-timeout-ms", "1000", "--peer-idle-timeout-ms", "1000"]
        sender_command = [str(demo), "send", "--udp-port", str(input_port), *common]
        receiver_command = [str(demo), "receive", "--udp-port", str(output_port), *common]
        sender_env = os.environ.copy()
        receiver_env = os.environ.copy()
        if scenario != "reconnect-off":
            sender_command += ["--reconnect", "on", "--reconnect-delay-ms", "200"]
        if scenario == "wrong-passphrase":
            sender_command += ["--passphrase-env", "BRIDGE_POLICY_TEST_SECRET"]
            receiver_command += ["--passphrase-env", "BRIDGE_POLICY_TEST_SECRET"]
            sender_env["BRIDGE_POLICY_TEST_SECRET"] = "public-wrong-fixture"
            receiver_env["BRIDGE_POLICY_TEST_SECRET"] = "public-right-fixture"
        peers: list[Peer] = []
        try:
            if scenario == "late-listener":
                sender = Peer(sender_command, sender_env)
                peers.append(sender)
                sender.wait_for("RECONNECTING")
            receiver = Peer(receiver_command, receiver_env)
            peers.append(receiver)
            receiver.wait_for("READY")
            if scenario != "late-listener":
                sender = Peer(sender_command, sender_env)
                peers.append(sender)
            if scenario != "wrong-passphrase":
                sender.wait_for("CONNECTED")
                receiver.wait_for("CONNECTED")
            if scenario == "reconnect-off":
                receiver.close()
                peers.remove(receiver)
            if scenario != "late-listener":
                # Abrupt termination can leave peer loss to the SRT response
                # expiration guard (about 5.1 s at loopback RTT).
                timeout = 10 if scenario == "reconnect-off" else 5
                assert sender.process.wait(timeout=timeout) == 1, scenario
                sender.reader.join(timeout=2)
                assert not any(line.startswith("RECONNECTING") for line in sender.lines), sender.lines
            if scenario == "wrong-passphrase":
                assert not any("public-wrong-fixture" in line or "public-right-fixture" in line
                               for peer in peers for line in peer.lines), "secret in logs"
        except Exception as error:
            raise AssertionError(f"{scenario}: {error}\n" + "\n".join("".join(p.lines) for p in peers)) from error
        finally:
            close_peers(peers)


def run_rtp_bridge(demo: Path, ts_pkts: int, payload_size: int,
                   dont_fragment: bool = False,
                   invalid: bytes | None = None) -> None:
    environment = os.environ.copy()
    peers: list[Peer] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as source, \
            ExitStack() as reservations:
        sink.bind(("127.0.0.1", 0))
        sink.settimeout(5)
        output_port = int(sink.getsockname()[1])
        input_reservation = reserve_port(reservations)
        srt_reservation = reserve_port(reservations)
        input_port = input_reservation.getsockname()[1]
        srt_port = srt_reservation.getsockname()[1]
        common = ["--srt-host", "127.0.0.1", "--srt-port", str(srt_port),
                  "--latency-ms", "40", "--stats-interval-ms", "200",
                  "--input-idle-ms", "400",
                  "--payload-format", "rtp",
                  "--payload-size", str(payload_size)]
        sender_cmd = [str(demo), "send", "--udp-port", str(input_port),
                      "--srt-mode", "caller", *common]
        if dont_fragment:
            sender_cmd.append("--dont-fragment")
        receiver_cmd = [str(demo), "receive", "--udp-port", str(output_port),
                        "--srt-mode", "listener", *common]
        try:
            input_reservation.close()
            sender = Peer(sender_cmd, environment)
            peers.append(sender)
            sender.wait_for("INPUT RESERVED")
            sender.wait_for("CONNECTING")
            srt_reservation.close()
            receiver = Peer(receiver_cmd, environment)
            peers.append(receiver)
            sender.wait_for("CONNECTED")
            receiver.wait_for("CONNECTED")
            if invalid is not None:
                source.sendto(invalid, ("127.0.0.1", input_port))
                if sender.process.wait(timeout=5) != 1:
                    raise AssertionError("invalid RTP payload was not rejected")
                sender.reader.join(timeout=2)
                if "invalid" not in "".join(sender.lines).lower():
                    raise AssertionError(f"wrong rejection: {sender.lines}")
                return
            for seq in range(65530, 65546):
                hdr = bytes([
                    0x80, 33,
                    (seq >> 8) & 0xFF, seq & 0xFF,
                    0, 0, (seq >> 8) & 0xFF, seq & 0xFF,
                    0x52, 0x54, 0x57, 0x01,
                ])
                pkt = hdr + (b"\x47" + bytes([seq & 0xFF]) * 187) * ts_pkts
                assert len(pkt) == 12 + ts_pkts * 188
                source.sendto(pkt, ("127.0.0.1", input_port))
                actual = sink.recv(65536)
                if actual != pkt:
                    raise AssertionError(f"RTP datagram mismatch at seq={seq}")
            if dont_fragment:
                status = sender.wait_for("STATUS", contains="dontfrag_active=")
                assert "dontfrag_active=1" in status.split(), status
                assert "oversize_send_drops=0" in status.split(), status
        finally:
            close_peers(peers)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--demo", type=Path, required=True)
    parser.add_argument("--arq-first-only", action="store_true")
    parser.add_argument("--rtp-only", action="store_true")
    args = parser.parse_args()
    demo = args.demo.resolve()
    if args.rtp_only:
        run_rtp_bridge(demo, ts_pkts=7, payload_size=1328, dont_fragment=True)
        run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, dont_fragment=False)
        for bad in (
            b"\x40\x21" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,  # V=1
            b"\x80\x60" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,  # PT=96
            b"\x80\x21" + b"\x00" * 10 + b"\x00" * 188,            # bad sync
            b"\x80\x21" + b"\x00" * 10 + (b"\x47" + b"\x00" * 187) * 7,  # >1140
        ):
            run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, invalid=bad)
        print("PASS RTP bridge: 1328 B (7 TS + DF), 1140 B (6 TS), invalid RTP rejection")
        return
    if args.arq_first_only:
        for reverse, encrypted in ((False, False), (True, False), (False, True)):
            run_bridge(demo, reverse=reverse, encrypted=encrypted, arq_first=True)
        print("PASS ARQ-first bridge: exact datagrams, Caller/Listener senders and AES-CTR")
        return
    help_result = subprocess.run([str(demo), "--help"], capture_output=True, timeout=5)
    assert help_result.returncode == 0
    invalid_cli = subprocess.run(
        [str(demo), "send", "--udp-port", "0", "--srt-port", "9000"],
        capture_output=True, timeout=5,
    )
    assert invalid_cli.returncode == 1
    for extra in (["--passphrase-env", ""],
                  ["--passphrase-env", "ROBOTWEAX_UNSET_TEST_SECRET"],
                  ["--srt-mode", "rendezvous"],
                  ["--srt-mode", "unknown"],
                  ["--srt-local-port", "9001"],
                  ["--srt-bind-host", "127.0.0.1"],
                  ["--srt-mode", "rendezvous", "--srt-local-port", "9001",
                   "--stream-id", "not-supported-in-rendezvous"],
                  ["--udp-interface", "127.0.0.1"],
                  ["--udp-host", "239.1.2.3", "--udp-ttl", "2"],
                  ["--reconnect", "maybe"],
                  ["--stats-interval-ms", "0"],
                  ["--payload-format", "bogus"],
                  ["--payload-size", "1328"],
                  ["--payload-format", "rtp", "--payload-size", "199"],
                  ["--payload-format", "rtp", "--payload-size", "1457"]):
        environment = os.environ.copy()
        environment.pop("ROBOTWEAX_UNSET_TEST_SECRET", None)
        rejected = subprocess.run(
            [str(demo), "send", "--udp-port", str(free_port(set())),
             "--srt-port", "9000", *extra],
            capture_output=True, timeout=5, env=environment,
        )
        assert rejected.returncode == 1, extra
    run_setup_shutdown(demo)
    run_input_reservation(demo)
    for reverse, encrypted in ((False, False), (True, False), (False, True)):
        run_bridge(demo, reverse=reverse, encrypted=encrypted)
    for reverse in (False, True):
        for encrypted in (False, True):
            run_bridge(demo, reverse=reverse, encrypted=encrypted, rendezvous=True)
    for invalid in (b"", b"not MPEG-TS", b"\x00" * 188,
                    (b"\x47" + b"\x00" * 187) * 8):
        run_bridge(demo, invalid=invalid)
    run_bridge(demo, multicast=True)
    for reverse in (False, True):
        for restart_sender in (False, True):
            run_bridge(demo, reverse=reverse, restart_sender=restart_sender)
    for restart_sender in (False, True):
        run_bridge(demo, rendezvous=True, restart_sender=restart_sender)
    run_failure_policy(demo)
    run_rtp_bridge(demo, ts_pkts=7, payload_size=1328, dont_fragment=True)
    run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, dont_fragment=False)
    for bad_rtp in (
        b"\x40\x21" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,
        b"\x80\x60" + b"\x00" * 10 + b"\x47" + b"\x00" * 187,
        b"\x80\x21" + b"\x00" * 10 + b"\x00" * 188,
        b"\x80\x21" + b"\x00" * 10 + (b"\x47" + b"\x00" * 187) * 7,
    ):
        run_rtp_bridge(demo, ts_pkts=6, payload_size=1140, invalid=bad_rtp)
    print("PASS UDP->SRT->UDP: exact datagrams, RTP (1140/1328 B + DF), all SRT roles, AES-CTR, multicast, stats, reconnect, invalid payload rejection")


if __name__ == "__main__":
    main()
