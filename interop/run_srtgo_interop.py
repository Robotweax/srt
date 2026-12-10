#!/usr/bin/env python3
"""Live-mode interoperability with the pinned zsiec/srtgo peer.

zsiec/srtgo is an independent pure-Go implementation of SRT supporting
Caller, Listener, and Rendezvous handshakes. This matrix verifies:

1. All four Caller/Listener role and data-direction combinations in plaintext,
   AES-128-CTR, and AES-256-CTR (using Robotweax's default direction-separated
   key state).
2. Plaintext Rendezvous in both data directions and both start orders, with
   secret-safe wire tracing verifying that Robotweax resolves as both the
   cookie-contest initiator and responder against zsiec/srtgo. (zsiec/srtgo
   v0.4.0 DialRendezvous is documented as unencrypted and ignores Passphrase.)
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, replace
from pathlib import Path

from interop_common import (
    file_sha256,
    free_udp_port,
    reserved_udp_ports,
    resolve_program_path,
    terminate,
    write_deterministic_payload,
)
from srt_handshake_trace import RendezvousTraceProxy


PASSPHRASE_VARIABLE = "ROBOTWEAX_SRT_SRTGO_INTEROP_PASSPHRASE"
# A fixture value for loopback test traffic, not a secret.
PASSPHRASE = "srtgo interoperability fixture"


@dataclass(frozen=True)
class Scenario:
    name: str
    robotweax_role: str  # "caller", "listener", or "rendezvous"
    robotweax_sends: bool
    seed: int
    key_length: int = 0  # 0 (plaintext), 16 (AES-128-CTR), 32 (AES-256-CTR)
    start_order: str = "receiver-first"  # rendezvous only
    start_delay_milliseconds: int = 0  # rendezvous only
    trace_roles: bool = False  # rendezvous only


@dataclass(frozen=True)
class RunOptions:
    byte_count: int = 263_200
    chunk_size: int = 1_316
    timeout_seconds: int = 20
    host: str = "127.0.0.1"


def scenario_matrix() -> list[Scenario]:
    return [
        # Caller / Listener — plaintext
        Scenario("robotweax-caller-sends", "caller", True, 82_001),
        Scenario("robotweax-caller-receives", "caller", False, 82_002),
        Scenario("robotweax-listener-receives", "listener", False, 82_003),
        Scenario("robotweax-listener-sends", "listener", True, 82_004),
        # Caller / Listener — AES-128-CTR (default direction-separated keys)
        Scenario("aes128-robotweax-caller-sends", "caller", True, 82_011, 16),
        Scenario(
            "aes128-robotweax-caller-receives", "caller", False, 82_012, 16
        ),
        Scenario(
            "aes128-robotweax-listener-receives", "listener", False, 82_013, 16
        ),
        Scenario(
            "aes128-robotweax-listener-sends", "listener", True, 82_014, 16
        ),
        # Caller / Listener — AES-256-CTR
        Scenario("aes256-robotweax-caller-sends", "caller", True, 82_021, 32),
        Scenario(
            "aes256-robotweax-caller-receives", "caller", False, 82_022, 32
        ),
        Scenario(
            "aes256-robotweax-listener-receives", "listener", False, 82_023, 32
        ),
        Scenario(
            "aes256-robotweax-listener-sends", "listener", True, 82_024, 32
        ),
        # Rendezvous — plaintext (zsiec/srtgo v0.4.0 DialRendezvous is clear)
        Scenario(
            "rendezvous-robotweax-sends-receiver-first",
            "rendezvous",
            True,
            82_031,
            start_order="receiver-first",
            trace_roles=True,
        ),
        Scenario(
            "rendezvous-robotweax-sends-sender-first",
            "rendezvous",
            True,
            82_032,
            start_order="sender-first",
            start_delay_milliseconds=250,
            trace_roles=True,
        ),
        Scenario(
            "rendezvous-srtgo-sends-receiver-first",
            "rendezvous",
            False,
            82_033,
            start_order="receiver-first",
            trace_roles=True,
        ),
        Scenario(
            "rendezvous-srtgo-sends-sender-first",
            "rendezvous",
            False,
            82_034,
            start_order="sender-first",
            start_delay_milliseconds=250,
            trace_roles=True,
        ),
    ]


def role_probe_scenario(attempt: int) -> Scenario:
    robotweax_sends = attempt % 2 == 0
    return Scenario(
        name=f"rendezvous-role-probe-{attempt + 1}",
        robotweax_role="rendezvous",
        robotweax_sends=robotweax_sends,
        seed=82_100 + attempt,
        start_order="receiver-first" if attempt % 4 < 2 else "sender-first",
        trace_roles=True,
    )


def robotweax_command(
    program: Path,
    scenario: Scenario,
    port: int,
    payload_path: Path,
    options: RunOptions,
    *,
    local_port: int | None = None,
) -> list[str]:
    if scenario.robotweax_role == "rendezvous":
        if local_port is None:
            raise ValueError("rendezvous requires local_port")
        role_arg = (
            "rendezvous-sender"
            if scenario.robotweax_sends
            else "rendezvous-receiver"
        )
        command = [
            str(program),
            role_arg,
            "--local-host",
            options.host,
            "--local-port",
            str(local_port),
            "--host",
            options.host,
            "--port",
            str(port),
            "--bytes",
            str(options.byte_count),
            "--input" if scenario.robotweax_sends else "--output",
            str(payload_path),
            "--transport",
            "live",
            "--timeout-ms",
            str(options.timeout_seconds * 1_000),
            "--chunk-size",
            str(options.chunk_size),
            "--shutdown-grace-ms",
            "750",
        ]
    else:
        command = [
            str(program),
            scenario.robotweax_role,
            "--host",
            options.host,
            "--port",
            str(port),
            "--bytes",
            str(options.byte_count),
            "--input" if scenario.robotweax_sends else "--output",
            str(payload_path),
            "--data-role",
            "sender" if scenario.robotweax_sends else "receiver",
            "--transport",
            "live",
            "--timeout-ms",
            str(options.timeout_seconds * 1_000),
            "--chunk-size",
            str(options.chunk_size),
            "--shutdown-grace-ms",
            "750",
        ]
    if scenario.robotweax_sends:
        # Live mode has no flow control towards the application: pace the
        # source at the rate the srtgo peer uses, one message per millisecond.
        command.extend(
            ["--source-pacing", "--input-bw", str(options.chunk_size * 1_000)]
        )
    if scenario.key_length != 0:
        command.extend(
            [
                "--passphrase-env",
                PASSPHRASE_VARIABLE,
                "--pbkeylen",
                str(scenario.key_length),
            ]
        )
    return command


def srtgo_command(
    program: Path,
    scenario: Scenario,
    port: int,
    payload_path: Path,
    options: RunOptions,
    *,
    local_port: int | None = None,
) -> list[str]:
    if scenario.robotweax_role == "rendezvous":
        if local_port is None:
            raise ValueError("rendezvous requires local_port")
        peer_role = "rendezvous"
    else:
        peer_role = (
            "listener" if scenario.robotweax_role == "caller" else "caller"
        )
    command = [
        str(program),
        "-role",
        peer_role,
        "-address",
        f"{options.host}:{port}",
        "-data",
        "receive" if scenario.robotweax_sends else "send",
        "-file",
        str(payload_path),
        "-bytes",
        str(options.byte_count),
        "-chunk",
        str(options.chunk_size),
        "-timeout",
        f"{options.timeout_seconds}s",
    ]
    if peer_role == "rendezvous":
        command.extend(["-local-address", f"{options.host}:{local_port}"])
    if scenario.key_length != 0:
        command.extend(
            [
                "-passphrase-env",
                PASSPHRASE_VARIABLE,
                "-pbkeylen",
                str(scenario.key_length),
            ]
        )
    return command


def wait_for_ready(
    process: subprocess.Popen[str],
    stdout_path: Path,
    timeout_seconds: float = 5.0,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline and process.poll() is None:
        output = stdout_path.read_text(encoding="utf-8", errors="replace")
        if '"ready"' in output:
            return
        time.sleep(0.02)
    output = stdout_path.read_text(encoding="utf-8", errors="replace")
    raise RuntimeError(
        f"listener did not become ready (exit={process.poll()}):\n{output}"
    )


def run_caller_listener_scenario(
    scenario: Scenario,
    robotweax: Path,
    srtgo: Path,
    options: RunOptions,
    directory: Path,
    environment: dict[str, str],
) -> None:
    port = free_udp_port(options.host)
    input_path = directory / f"{scenario.name}.input"
    output_path = directory / f"{scenario.name}.output"
    expected_digest = write_deterministic_payload(
        input_path, options.byte_count, scenario.seed
    )
    robotweax_path = input_path if scenario.robotweax_sends else output_path
    srtgo_path = output_path if scenario.robotweax_sends else input_path
    commands = {
        "robotweax": robotweax_command(
            robotweax, scenario, port, robotweax_path, options
        ),
        "srtgo": srtgo_command(srtgo, scenario, port, srtgo_path, options),
    }
    listener_name = (
        "robotweax" if scenario.robotweax_role == "listener" else "srtgo"
    )
    caller_name = "srtgo" if listener_name == "robotweax" else "robotweax"
    stdout_path = directory / f"{scenario.name}.listener.stdout"
    stderr_path = directory / f"{scenario.name}.listener.stderr"

    caller: subprocess.CompletedProcess[str] | None = None
    reason = ""
    with (
        stdout_path.open("w", encoding="utf-8") as stdout_stream,
        stderr_path.open("w", encoding="utf-8") as stderr_stream,
    ):
        listener = subprocess.Popen(
            commands[listener_name],
            stdout=stdout_stream,
            stderr=stderr_stream,
            text=True,
            env=environment,
        )
        try:
            wait_for_ready(listener, stdout_path)
            caller = subprocess.run(
                commands[caller_name],
                capture_output=True,
                text=True,
                timeout=options.timeout_seconds + 5,
                check=False,
                env=environment,
            )
            listener_exit = listener.wait(timeout=options.timeout_seconds + 5)
            if caller.returncode != 0:
                reason = f"{caller_name} caller exited {caller.returncode}"
            elif listener_exit != 0:
                reason = f"{listener_name} listener exited {listener_exit}"
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            reason = str(error)
        finally:
            terminate(listener)

    if not reason:
        if not output_path.is_file():
            reason = "the receiver wrote no output"
        elif file_sha256(output_path) != expected_digest:
            reason = (
                f"payload differs: {output_path.stat().st_size} of "
                f"{options.byte_count} bytes received"
            )
    if reason:
        raise RuntimeError(
            f"{scenario.name}: {reason}\n"
            f"--- {caller_name} caller stdout ---\n"
            f"{caller.stdout if caller is not None else '<not run>'}\n"
            f"--- {caller_name} caller stderr ---\n"
            f"{caller.stderr if caller is not None else '<not run>'}\n"
            f"--- {listener_name} listener stdout ---\n"
            f"{stdout_path.read_text(encoding='utf-8', errors='replace')}\n"
            f"--- {listener_name} listener stderr ---\n"
            f"{stderr_path.read_text(encoding='utf-8', errors='replace')}\n"
        )


def run_rendezvous_scenario(
    scenario: Scenario,
    robotweax: Path,
    srtgo: Path,
    options: RunOptions,
    directory: Path,
    environment: dict[str, str],
) -> str | None:
    if scenario.start_order not in ("sender-first", "receiver-first"):
        raise RuntimeError(
            f"{scenario.name}: invalid start order {scenario.start_order!r}"
        )
    with reserved_udp_ports(2, options.host) as endpoint_ports:
        sender_port, receiver_port = endpoint_ports
        trace_proxy = (
            RendezvousTraceProxy(
                sender_port,
                receiver_port,
                (),
                host=options.host,
            )
            if scenario.trace_roles
            else None
        )
    sender_peer_port = (
        trace_proxy.sender_port if trace_proxy is not None else receiver_port
    )
    receiver_peer_port = (
        trace_proxy.receiver_port if trace_proxy is not None else sender_port
    )

    input_path = directory / f"{scenario.name}.input"
    output_path = directory / f"{scenario.name}.output"
    expected_digest = write_deterministic_payload(
        input_path, options.byte_count, scenario.seed
    )
    if scenario.robotweax_sends:
        sender_cmd = robotweax_command(
            robotweax,
            scenario,
            sender_peer_port,
            input_path,
            options,
            local_port=sender_port,
        )
        receiver_cmd = srtgo_command(
            srtgo,
            scenario,
            receiver_peer_port,
            output_path,
            options,
            local_port=receiver_port,
        )
    else:
        sender_cmd = srtgo_command(
            srtgo,
            scenario,
            sender_peer_port,
            input_path,
            options,
            local_port=sender_port,
        )
        receiver_cmd = robotweax_command(
            robotweax,
            scenario,
            receiver_peer_port,
            output_path,
            options,
            local_port=receiver_port,
        )

    sender_stdout_path = directory / f"{scenario.name}.sender.stdout"
    sender_stderr_path = directory / f"{scenario.name}.sender.stderr"
    receiver_stdout_path = directory / f"{scenario.name}.receiver.stdout"
    receiver_stderr_path = directory / f"{scenario.name}.receiver.stderr"

    processes: list[subprocess.Popen[str]] = []
    sender_proc: subprocess.Popen[str] | None = None
    receiver_proc: subprocess.Popen[str] | None = None
    reason = ""
    with (
        sender_stdout_path.open("w", encoding="utf-8") as sender_out,
        sender_stderr_path.open("w", encoding="utf-8") as sender_err,
        receiver_stdout_path.open("w", encoding="utf-8") as receiver_out,
        receiver_stderr_path.open("w", encoding="utf-8") as receiver_err,
    ):
        try:
            if trace_proxy is not None:
                trace_proxy.start()
            specs = {
                "sender": (sender_cmd, sender_out, sender_err),
                "receiver": (receiver_cmd, receiver_out, receiver_err),
            }
            order = (
                ("sender", "receiver")
                if scenario.start_order == "sender-first"
                else ("receiver", "sender")
            )
            for index, label in enumerate(order):
                cmd, out_stream, err_stream = specs[label]
                proc = subprocess.Popen(
                    cmd,
                    stdout=out_stream,
                    stderr=err_stream,
                    text=True,
                    env=environment,
                )
                processes.append(proc)
                if label == "sender":
                    sender_proc = proc
                else:
                    receiver_proc = proc
                if index == 0 and scenario.start_delay_milliseconds > 0:
                    time.sleep(scenario.start_delay_milliseconds / 1_000)

            deadline = time.monotonic() + options.timeout_seconds + 5
            for proc in processes:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(
                        proc.args, options.timeout_seconds + 5
                    )
                proc.wait(timeout=remaining)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            reason = str(error)
        finally:
            for proc in processes:
                if proc.poll() is None:
                    terminate(proc)
            if trace_proxy is not None:
                trace_proxy.close()

    handshake_trace = (
        trace_proxy.render(scenario.name) if trace_proxy is not None else None
    )
    if not reason:
        if sender_proc is None or receiver_proc is None:
            reason = "failed to start both rendezvous peers"
        elif sender_proc.returncode != 0 or receiver_proc.returncode != 0:
            reason = (
                f"rendezvous transfer failed "
                f"(sender={sender_proc.returncode}, "
                f"receiver={receiver_proc.returncode})"
            )
        elif trace_proxy is not None and trace_proxy.error() is not None:
            reason = f"rendezvous relay failed: {trace_proxy.error()}"
        elif not output_path.is_file():
            reason = "the receiver wrote no output"
        elif file_sha256(output_path) != expected_digest:
            reason = (
                f"payload differs: {output_path.stat().st_size} of "
                f"{options.byte_count} bytes received"
            )

    robotweax_cookie_role: str | None = None
    if not reason and scenario.trace_roles:
        assert trace_proxy is not None
        observation = trace_proxy.role_observation()
        if observation is None:
            reason = "could not observe both WAVEAHAND cookies"
        elif {
            observation["sender_role"],
            observation["receiver_role"],
        } != {"initiator", "responder"}:
            reason = f"invalid cookie role contest: {observation}"
        else:
            robotweax_cookie_role = str(
                observation["sender_role"]
                if scenario.robotweax_sends
                else observation["receiver_role"]
            )
            print(
                f"ROLE {scenario.name} robotweax={robotweax_cookie_role} "
                f"sender_cookie=0x{int(observation['sender_cookie']):08x} "
                f"receiver_cookie=0x{int(observation['receiver_cookie']):08x}",
                flush=True,
            )

    if reason:
        report = (
            f"{scenario.name}: {reason}\n"
            f"--- sender stdout ---\n"
            f"{sender_stdout_path.read_text(encoding='utf-8', errors='replace')}\n"
            f"--- sender stderr ---\n"
            f"{sender_stderr_path.read_text(encoding='utf-8', errors='replace')}\n"
            f"--- receiver stdout ---\n"
            f"{receiver_stdout_path.read_text(encoding='utf-8', errors='replace')}\n"
            f"--- receiver stderr ---\n"
            f"{receiver_stderr_path.read_text(encoding='utf-8', errors='replace')}\n"
        )
        if handshake_trace is not None:
            report += f"--- rendezvous handshake trace ---\n{handshake_trace}\n"
        raise RuntimeError(report)
    return robotweax_cookie_role


def run_scenario(
    scenario: Scenario,
    robotweax: Path,
    srtgo: Path,
    options: RunOptions,
    directory: Path,
) -> str | None:
    environment = {**os.environ, PASSPHRASE_VARIABLE: PASSPHRASE}
    if scenario.robotweax_role == "rendezvous":
        return run_rendezvous_scenario(
            scenario, robotweax, srtgo, options, directory, environment
        )
    run_caller_listener_scenario(
        scenario, robotweax, srtgo, options, directory, environment
    )
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--robotweax-peer", required=True, type=Path)
    parser.add_argument("--srtgo-peer", required=True, type=Path)
    parser.add_argument("--role-probe-attempts", type=int, default=16)
    parser.add_argument(
        "--scenario",
        action="append",
        default=[],
        help="run only the named scenario; may be repeated",
    )
    arguments = parser.parse_args()
    if arguments.role_probe_attempts < 0:
        parser.error("--role-probe-attempts must not be negative")

    robotweax = resolve_program_path(arguments.robotweax_peer)
    srtgo = resolve_program_path(arguments.srtgo_peer)
    options = RunOptions()
    scenarios = scenario_matrix()
    selected_run = bool(arguments.scenario)
    if arguments.scenario:
        selected = set(arguments.scenario)
        known = {scenario.name for scenario in scenarios}
        unknown = sorted(selected - known)
        if unknown:
            print(
                "unknown srtgo scenario(s): " + ", ".join(unknown),
                file=sys.stderr,
            )
            return 2
        scenarios = [
            scenario for scenario in scenarios if scenario.name in selected
        ]

    failures: list[str] = []
    observed_roles: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="robotweax-srt-srtgo-") as temp:
        directory = Path(temp)
        for scenario in scenarios:
            try:
                role = run_scenario(
                    scenario, robotweax, srtgo, options, directory
                )
                if role is not None:
                    observed_roles.add(role)
                print(f"PASS {scenario.name}", flush=True)
            except Exception as error:  # noqa: BLE001
                failures.append(str(error))
                print(f"FAIL {scenario.name}", flush=True)

        required_roles = {"initiator", "responder"}
        if not selected_run and not failures:
            probe_options = replace(options, byte_count=65_800)
            for attempt in range(arguments.role_probe_attempts):
                if observed_roles == required_roles:
                    break
                probe = role_probe_scenario(attempt)
                try:
                    role = run_scenario(
                        probe, robotweax, srtgo, probe_options, directory
                    )
                    if role is not None:
                        observed_roles.add(role)
                    print(f"PASS {probe.name}", flush=True)
                except Exception as error:  # noqa: BLE001
                    failures.append(str(error))
                    print(f"FAIL {probe.name}", flush=True)
                    break
            if not failures and observed_roles != required_roles:
                missing = sorted(required_roles - observed_roles)
                failures.append(
                    "Robotweax rendezvous cookie-role coverage against "
                    f"zsiec/srtgo is incomplete after "
                    f"{arguments.role_probe_attempts} probes; missing: "
                    + ", ".join(missing)
                )
            elif not failures:
                print(
                    "PASS srtgo-rendezvous-cookie-role-coverage "
                    "roles=initiator,responder",
                    flush=True,
                )

    if failures:
        print("srtgo interoperability failures:\n", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
