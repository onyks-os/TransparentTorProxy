#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""How healthy is CI on main: failure rate, reruns and duration per workflow.

    scripts/ci_health.py              # the last 50 completed runs of each workflow on main
    scripts/ci_health.py --limit 30

Reads ``gh run list`` (the GitHub CLI must be logged in). A rerun is a run whose
latest attempt is not its first; its conclusion is the latest attempt's, so a
failure that a rerun turned green counts as a success and as a rerun.
``updatedAt`` can move long after a run ends (an old run touched later), so
the duration is a median, not a mean.
"""

from __future__ import annotations

import argparse
import datetime
import json
import statistics
import subprocess
from typing import Any

FIELDS = "workflowName,conclusion,attempt,startedAt,updatedAt,status"


def _seconds(run: dict[str, Any]) -> float:
    start, end = (datetime.datetime.fromisoformat(run[k].replace("Z", "+00:00")) for k in ("startedAt", "updatedAt"))
    return (end - start).total_seconds()


def summarize(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per workflow, over completed runs; skipped and cancelled runs are left out."""
    by_workflow: dict[str, list[dict[str, Any]]] = {}
    for run in runs:
        if run["status"] == "completed" and run["conclusion"] not in ("skipped", "cancelled"):
            by_workflow.setdefault(run["workflowName"], []).append(run)
    rows = []
    for name, group in sorted(by_workflow.items()):
        failed = sum(run["conclusion"] != "success" for run in group)
        rows.append(
            {
                "workflow": name,
                "runs": len(group),
                "failed": failed,
                "failure_rate": failed / len(group),
                "reruns": sum(run["attempt"] > 1 for run in group),
                "median_minutes": statistics.median(map(_seconds, group)) / 60,
            }
        )
    return rows


def _gh(*args: str) -> Any:
    return json.loads(subprocess.run(["gh", *args], capture_output=True, text=True, check=True, timeout=120).stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--limit", type=int, default=50, help="runs per workflow (default 50)")
    args = parser.parse_args(argv)
    runs = []
    for workflow in _gh("workflow", "list", "--json", "path,state"):
        # By file: two workflows can share a name (GitHub's dynamic CodeQL and ours).
        if workflow["state"] == "active" and workflow["path"].startswith(".github/workflows/"):
            runs += _gh(
                "run",
                "list",
                "--workflow",
                workflow["path"].rsplit("/", 1)[1],
                "--branch",
                "main",
                "--status",
                "completed",
                "--limit",
                str(args.limit),
                "--json",
                FIELDS,
            )
    print("| workflow | runs | failed | failure rate | reruns | median minutes |\n|---|---:|---:|---:|---:|---:|")
    for row in summarize(runs):
        print(
            f"| {row['workflow']} | {row['runs']} | {row['failed']} | {row['failure_rate']:.0%} | {row['reruns']} "
            f"| {row['median_minutes']:.1f} |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
