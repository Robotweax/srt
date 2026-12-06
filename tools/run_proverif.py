#!/usr/bin/env python3
"""Run ProVerif models and negative mutants and record machine-checked results."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time

RESULT_PATTERN = re.compile(r"^RESULT\s+(.+?)\s+is\s+(true|false|cannot be proved)\.$")


def rendezvous_mutant_passed(results: list[dict[str, str]]) -> bool:
    expected = {
        ("InitiatorConfirmed", "ResponderChallenged"),
        ("ResponderConfirmed", "InitiatorConfirmed"),
    }
    # ProVerif renames bound variables. Match the event names and require
    # both sides to use the same arguments, irrespective of those names.
    agreement = re.compile(
        r"inj-event\((\w+)\(([^()]*)\)\)\s*==>\s*inj-event\((\w+)\(\2\)\)"
    )
    for entry in results:
        match = agreement.fullmatch(entry["query"])
        if match and (match[1], match[3]) in expected:
            if entry["verdict"] != "false":
                return False
            expected.remove((match[1], match[3]))
        elif entry["verdict"] != "true":
            return False
    return not expected


def evaluate_file(proverif: Path, model: Path, expect_failure: bool, timeout_seconds: int) -> dict:
    started = time.monotonic()
    completed = subprocess.run(
        [str(proverif), str(model)],
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    elapsed = round(time.monotonic() - started, 4)
    results: list[dict[str, str]] = []
    for raw_line in completed.stdout.splitlines():
        line = raw_line.strip()
        match = RESULT_PATTERN.match(line)
        if match:
            results.append({"query": match.group(1), "verdict": match.group(2)})

    passed = completed.returncode == 0 and len(results) > 0
    if passed:
        verdicts = [entry["verdict"] for entry in results]
        if "cannot be proved" in verdicts:
            passed = False
        elif expect_failure and model.name == "acp1_rendezvous_unauthenticated_transcript_mutant.pv":
            passed = rendezvous_mutant_passed(results)
        elif expect_failure:
            passed = "false" in verdicts
        else:
            passed = all(v == "true" for v in verdicts)

    return {
        "file": str(model),
        "kind": "mutant" if expect_failure else "model",
        "exit_code": completed.returncode,
        "elapsed_seconds": elapsed,
        "results": results,
        "passed": passed,
        "stderr": completed.stderr.strip(),
        "stdout_tail": "\n".join(completed.stdout.splitlines()[-30:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--proverif", type=Path, required=True)
    parser.add_argument("--model", type=Path, action="append", default=[])
    parser.add_argument("--mutant", type=Path, action="append", default=[])
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    if not args.model and not args.mutant:
        raise SystemExit("at least one --model or --mutant is required")
    proverif = args.proverif.resolve()
    if not proverif.is_file():
        raise SystemExit(f"ProVerif executable not found: {proverif}")

    runs: list[dict] = []
    overall_pass = True
    for model in args.model:
        record = evaluate_file(proverif, model.resolve(), False, args.timeout)
        runs.append(record)
        status = "PASS" if record["passed"] else "FAIL"
        print(
            f"[{status}] model {model} ({len(record['results'])} queries, {record['elapsed_seconds']}s)",
            flush=True,
        )
        for item in record["results"]:
            print(f"  RESULT {item['query']} -> {item['verdict']}", flush=True)
        if not record["passed"]:
            overall_pass = False
            if record["stderr"]:
                print(record["stderr"], file=sys.stderr, flush=True)
            print(record["stdout_tail"], file=sys.stderr, flush=True)

    for mutant in args.mutant:
        record = evaluate_file(proverif, mutant.resolve(), True, args.timeout)
        runs.append(record)
        status = "PASS" if record["passed"] else "FAIL"
        print(
            f"[{status}] mutant {mutant} (caught attack={record['passed']}, {record['elapsed_seconds']}s)",
            flush=True,
        )
        for item in record["results"]:
            print(f"  RESULT {item['query']} -> {item['verdict']}", flush=True)
        if not record["passed"]:
            overall_pass = False
            print(record["stdout_tail"], file=sys.stderr, flush=True)

    summary = {
        "proverif": str(proverif),
        "models_checked": len(args.model),
        "mutants_checked": len(args.mutant),
        "all_passed": overall_pass,
        "runs": runs,
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    return 0 if overall_pass else 1


if __name__ == "__main__":
    raise SystemExit(main())
