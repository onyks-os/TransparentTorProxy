# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""scripts/ci_health.py: failure rate, reruns and duration from canned runs."""

import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "ci_health", Path(__file__).resolve().parents[1] / "scripts/ci_health.py"
)
assert _spec and _spec.loader
ci_health = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ci_health)


def run(workflow, conclusion, attempt=1, minutes=10, status="completed"):
    end = f"2026-12-01T10:{minutes:02d}:00Z"
    return dict(
        workflowName=workflow,
        conclusion=conclusion,
        attempt=attempt,
        status=status,
        startedAt="2026-12-01T10:00:00Z",
        updatedAt=end,
    )


def test_rates_reruns_and_duration_per_workflow():
    rows = ci_health.summarize(
        [
            run("CI", "success"),
            run("CI", "failure", minutes=20),
            run("CI", "success", attempt=2, minutes=30),
            run("CI", "cancelled"),
            run("CI", "", status="in_progress"),
            run("VM", "timed_out", minutes=40),
        ]
    )
    assert rows == [
        {"workflow": "CI", "runs": 3, "failed": 1, "failure_rate": 1 / 3, "reruns": 1, "median_minutes": 20.0},
        {"workflow": "VM", "runs": 1, "failed": 1, "failure_rate": 1.0, "reruns": 0, "median_minutes": 40.0},
    ]
