#!/usr/bin/env python3
"""Live-mode interoperability with the pinned gosrt peer.

gosrt is an independent Go implementation of SRT. Its handshake differs from
libsrt in two observable ways that Robotweax accepts: as caller it announces
initial sequence 0 in INDUCTION and its real value in CONCLUSION, and as
listener it answers CONCLUSION with SYN cookie 0. This matrix runs a
one-way live transfer for each handshake orientation and data direction in
plain, default encrypted, and shared-handshake-key modes. In default mode,
Robotweax receivers defer the directional key announcement that would change
the transmit key on gosrt's single key state.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from interop_common import (
    file_sha256,
    free_udp_port,
    resolve_program_path,
    terminate,
    write_deterministic_payload,
)


PASSPHRASE_VARIABLE = "ROBOTWEAX_SRT_GOSRT_INTEROP_PASSPHRASE"
# A fixture value for loopback test traffic, not a secret.
PASSPHRASE = "gosrt interoperability fixture"


@dataclass(frozen=True)
class Scenario:
    name: str
    robotweax_role: str
    robotweax_sends: bool
    seed: int
    # "none", "default" (direction-separated keys) or "shared" (the
    # Robotweax shared handshake key).
    encryption: str = "none"


@dataclass(frozen=True)
class RunOptions:
    byte_count: int = 263_200
    chunk_size: int = 1_316
    timeout_seconds: int = 20
    host: str = "127.0.0.1"


def scenario_matrix() -> list[Scenario]:
    return [
        Scenario("robotweax-caller-sends", "caller", True, 81_001),
        Scenario("robotweax-caller-receives", "caller", False, 81_002),
        Scenario("robotweax-listener-receives", "listener", False, 81_003),
        Scenario("robotweax-listener-sends", "listener", True, 81_004),
        Scenario(
            "shared-key-robotweax-caller-sends", "caller", True, 81_011, "shared"
        ),
        Scenario(
            "shared-key-robotweax-caller-receives",
            "caller",
            False,
            81_012,
            "shared",
        ),
        Scenario(
            "shared-key-robotweax-listener-receives",
            "listener",
            False,
            81_013,
            "shared",
        ),
        Scenario(
            "shared-key-robotweax-listener-sends",
            "listener",
            True,
            81_014,
            "shared",
        ),
        Scenario(
            "default-key-robotweax-caller-sends", "caller", True, 81_021, "default"
        ),
        Scenario(
            "default-key-robotweax-caller-receives",
            "caller",
            False,
            81_023,
            "default",
        ),
        Scenario(
            "default-key-robotweax-listener-receives",
            "listener",
            False,
            81_024,
            "default",
        ),
        Scenario(
            "default-key-robotweax-listener-sends",
            "listener",
            True,
            81_022,
            "default",
        ),
    ]


def robotweax_command(
    program: Path,
    scenario: Scenario,
    port: int,
    payload_path: Path,
    options: RunOptions,
) -> list[str]:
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
        # source at the rate the gosrt peer uses, one message per millisecond.
        command.extend(
            ["--source-pacing", "--input-bw", str(options.chunk_size * 1_000)]
        )
    if scenario.encryption != "none":
        command.extend(
            ["--passphrase-env", PASSPHRASE_VARIABLE, "--pbkeylen", "16"]
        )
    if scenario.encryption == "shared":
        command.append("--shared-handshake-key")
    return command


def gosrt_command(
    program: Path,
    scenario: Scenario,
    port: int,
    payload_path: Path,
    options: RunOptions,
) -> list[str]:
    command = [
        str(program),
        "-role",
        "listener" if scenario.robotweax_role == "caller" else "caller",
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
    if scenario.encryption != "none":
        command.extend(["-passphrase-env", PASSPHRASE_VARIABLE])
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


def run_scenario(
    scenario: Scenario,
    robotweax: Path,
    gosrt: Path,
    options: RunOptions,
    directory: Path,
) -> None:
    port = free_udp_port(options.host)
    input_path = directory / f"{scenario.name}.input"
    output_path = directory / f"{scenario.name}.output"
    expected_digest = write_deterministic_payload(
        input_path, options.byte_count, scenario.seed
    )
    robotweax_path = input_path if scenario.robotweax_sends else output_path
    gosrt_path = output_path if scenario.robotweax_sends else input_path
    commands = {
        "robotweax": robotweax_command(
            robotweax, scenario, port, robotweax_path, options
        ),
        "gosrt": gosrt_command(gosrt, scenario, port, gosrt_path, options),
    }
    listener_name = (
        "robotweax" if scenario.robotweax_role == "listener" else "gosrt"
    )
    caller_name = "gosrt" if listener_name == "robotweax" else "robotweax"
    stdout_path = directory / f"{scenario.name}.listener.stdout"
    stderr_path = directory / f"{scenario.name}.listener.stderr"

    environment = {**os.environ, PASSPHRASE_VARIABLE: PASSPHRASE}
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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--robotweax-peer", required=True, type=Path)
    parser.add_argument("--gosrt-peer", required=True, type=Path)
    arguments = parser.parse_args()
    robotweax = resolve_program_path(arguments.robotweax_peer)
    gosrt = resolve_program_path(arguments.gosrt_peer)
    options = RunOptions()

    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="robotweax-srt-gosrt-") as temporary:
        directory = Path(temporary)
        for scenario in scenario_matrix():
            try:
                run_scenario(scenario, robotweax, gosrt, options, directory)
                print(f"PASS {scenario.name}")
            except Exception as error:  # noqa: BLE001
                failures.append(str(error))
                print(f"FAIL {scenario.name}")
    if failures:
        print("gosrt interoperability failures:\n", file=sys.stderr)
        print("\n".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
