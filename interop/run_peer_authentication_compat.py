# SPDX-License-Identifier: MIT
"""Black-box admission compatibility; executables use independently authored C API fixtures."""
import argparse
import json
import queue
import socket
import subprocess
import threading
from pathlib import Path


def read_line_with_timeout(stream, timeout):
    lines = queue.Queue(maxsize=1)

    def reader():
        lines.put(stream.readline())

    worker = threading.Thread(target=reader, daemon=True)
    worker.start()
    try:
        return lines.get(timeout=timeout)
    except queue.Empty as exc:
        raise RuntimeError("listener did not become ready") from exc


def scenario(listener_peer, caller_peer, listener_mode, caller_mode, expected):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    listener = subprocess.Popen(
        [str(listener_peer), "listener", str(port), listener_mode],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        # Listener emits readiness only after binding; impose a process deadline
        # on readiness as well as connect/accept so CI failures cannot hang.
        if read_line_with_timeout(listener.stdout, 5).strip() != "READY":
            raise RuntimeError("listener setup failed")
        caller = subprocess.run(
            [str(caller_peer), "caller", str(port), caller_mode],
            capture_output=True, text=True, timeout=8,
        )
        output, error = listener.communicate(timeout=8)
        required_code = 0 if expected else 2
        accepted = "ACCEPTED" in output.splitlines()
        if caller.returncode != required_code or listener.returncode != required_code or accepted != expected:
            raise RuntimeError(
                f"{listener_mode}/{caller_mode}: caller={caller.returncode} listener={listener.returncode}\n"
                f"{caller.stdout}{caller.stderr}{output}{error}"
            )
        return {"listener_mode": listener_mode, "caller_mode": caller_mode,
                "listener_peer": str(listener_peer),
                "caller_peer": str(caller_peer),
                "caller_exit": caller.returncode, "listener_exit": listener.returncode,
                "accepted": accepted, "caller_output": caller.stdout.strip(),
                "listener_output": output.strip()}
    finally:
        if listener.poll() is None:
            listener.kill()
        listener.communicate()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--enabled-peer", type=Path, required=True)
    parser.add_argument("--second-enabled-peer", type=Path)
    parser.add_argument("--legacy-peer", type=Path)
    parser.add_argument("--legacy-session-auth", action="store_true")
    parser.add_argument("--legacy-revision", default="")
    parser.add_argument("--v040-peer", type=Path)
    parser.add_argument("--v040-revision", default="")
    parser.add_argument("--kek-probe", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if (args.legacy_peer is None and args.v040_peer is None
            and args.second_enabled_peer is None):
        parser.error(
            "at least one of --legacy-peer, --v040-peer, or "
            "--second-enabled-peer is required"
        )
    enabled = args.enabled_peer.resolve()
    rows = []
    group_modes = (
        "group_broadcast_hybrid",
        "group_broadcast_passwordless",
        "group_backup_hybrid",
        "group_backup_passwordless",
    )
    if args.second_enabled_peer is not None:
        second = args.second_enabled_peer.resolve()
        # Full 2x2 backend matrix across unicast (Hybrid-PSK + ACP1,
        # Passwordless + ACP1, explicit COMPAT_NO_ACP1) and M2 GROUP_BOUND
        # Broadcast/Backup (0x05/0x07), plus mixed-listener and fail-closed gates.
        for listener_peer in (enabled, second):
            for caller_peer in (enabled, second):
                for mode in ("required", "passwordless", "compat", *group_modes):
                    rows.append(
                        scenario(listener_peer, caller_peer, mode, mode, True)
                    )
        # Mixed GROUPCONNECT=1 listener admits matching unicast PEERAUTH caller.
        rows.append(
            scenario(enabled, second, "group_broadcast_hybrid", "required", True)
        )
        rows.append(
            scenario(second, enabled, "group_broadcast_hybrid", "required", True)
        )
        rows.append(scenario(enabled, second, "required", "passwordless", False))
        rows.append(scenario(second, enabled, "passwordless", "required", False))
        rows.append(scenario(enabled, second, "required", "compat", False))
        rows.append(scenario(second, enabled, "compat", "required", False))
        rows.append(
            scenario(
                enabled,
                second,
                "group_broadcast_hybrid",
                "group_broadcast_passwordless",
                False,
            )
        )
        rows.append(
            scenario(
                second,
                enabled,
                "group_broadcast_passwordless",
                "group_broadcast_hybrid",
                False,
            )
        )
        rows.append(
            scenario(
                enabled,
                second,
                "group_backup_hybrid",
                "group_backup_passwordless",
                False,
            )
        )
        rows.append(
            scenario(
                second,
                enabled,
                "group_backup_passwordless",
                "group_backup_hybrid",
                False,
            )
        )
        rows.append(
            scenario(enabled, second, "required", "group_broadcast_hybrid", False)
        )
        rows.append(
            scenario(second, enabled, "required", "group_backup_hybrid", False)
        )
        rows.append(
            scenario(
                enabled, second, "group_broadcast_passwordless", "required", False
            )
        )
        rows.append(
            scenario(
                second, enabled, "group_broadcast_passwordless", "required", False
            )
        )
    if args.legacy_peer is not None:
        legacy = args.legacy_peer.resolve()
        for enabled_listens in (False, True):
            listener, caller = (enabled, legacy) if enabled_listens else (legacy, enabled)
            for mode in (["legacy", "session"] if args.legacy_session_auth else ["legacy"]):
                rows.append(scenario(listener, caller, mode, mode, True))
            rows.append(scenario(listener, caller,
                                 "required" if enabled_listens else "legacy",
                                 "legacy" if enabled_listens else "required", False))
        rows.append(scenario(enabled, enabled, "required", "required", True))
        for mode in group_modes:
            rows.append(scenario(enabled, enabled, mode, mode, True))
        rows.append(
            scenario(enabled, legacy, "group_broadcast_hybrid", "legacy", False)
        )
    if args.v040_peer is not None:
        v040 = args.v040_peer.resolve()
        # Cross-version v0.4.0 (Flags=0x00) vs M1 default (Flags=0x01) fails closed in both directions.
        rows.append(scenario(enabled, v040, "required", "required", False))
        rows.append(scenario(v040, enabled, "required", "required", False))
        # Cross-version v0.4.0 vs M1 explicit COMPAT_NO_ACP1 (Flags=0x00, 1 pin) succeeds in both directions.
        rows.append(scenario(enabled, v040, "compat", "required", True))
        rows.append(scenario(v040, enabled, "required", "compat", True))
        if args.kek_probe is not None:
            probe = args.kek_probe.resolve()
            # Verify M1-side KEK wrap/unwrap counters advance (tx=1, rx=1) and ACP1 controls stay off.
            r_listener = scenario(probe, v040, "compat", "required", True)
            if "KEK_COUNTERS tx=1 rx=1 acp1_controls=0" not in r_listener["listener_output"]:
                raise RuntimeError(f"missing M1 listener KEK counters: {r_listener}")
            rows.append(r_listener)
            r_caller = scenario(v040, probe, "required", "compat", True)
            if "KEK_COUNTERS tx=1 rx=1 acp1_controls=0" not in r_caller["caller_output"]:
                raise RuntimeError(f"missing M1 caller KEK counters: {r_caller}")
            rows.append(r_caller)
    evidence = {"legacy_revision": args.legacy_revision,
                "v040_revision": args.v040_revision,
                "enabled_peer": str(enabled),
                "second_enabled_peer": (
                    str(args.second_enabled_peer.resolve())
                    if args.second_enabled_peer
                    else None
                ),
                "legacy_peer": str(args.legacy_peer.resolve()) if args.legacy_peer else None,
                "v040_peer": str(args.v040_peer.resolve()) if args.v040_peer else None,
                "kek_probe": str(args.kek_probe.resolve()) if args.kek_probe else None,
                "scenarios": rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"validated {len(rows)} peer-authentication compatibility scenarios")


if __name__ == "__main__":
    main()
