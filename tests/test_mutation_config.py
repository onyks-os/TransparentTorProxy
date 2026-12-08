# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""mutmut runs the suite in a copy of the repository; the copy must be complete."""

import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.skipif(not (ROOT / ".git").exists(), reason="needs a git checkout")
def test_mutmut_copies_every_tracked_top_level_entry():
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())["tool"]["mutmut"]
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    top = {line.split("/", 1)[0] for line in tracked.splitlines()} - set(config["source_paths"])
    assert top <= set(config["also_copy"]), sorted(top - set(config["also_copy"]))
