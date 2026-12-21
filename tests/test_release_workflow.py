# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The release workflow keeps project code away from the signing identity (#305).

Any code the build runs (a test, a build dependency) could mint the job's OIDC
token and sign under the release workflow's identity, or edit the Release.
So only a job that runs no project code may hold ``id-token`` or
``contents: write``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

try:
    import yaml
except ImportError:  # Python 3.13 installs the free-threading fork (requirements/ci.txt)
    # The oldest/latest dependency jobs install the runtime only; the main
    # unit-test jobs have PyYAML and run these tests.
    yaml = pytest.importorskip("yaml_ft")  # type: ignore[no-redef]

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/release.yml"
# What would run the project's code: its checkout, its toolchain, its scripts.
FORBIDDEN_ACTIONS = ("actions/checkout@", "actions/setup-python@", "./")
FORBIDDEN_COMMANDS = ("make", "python", "pip", "bash", "sh ", "./", "scripts/", "packaging/")


def _jobs() -> dict[str, Any]:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]


def test_the_build_job_cannot_sign_or_write():
    assert _jobs()["build"]["permissions"] == {"contents": "read"}


def test_the_signing_job_runs_no_project_code():
    job = _jobs()["sign-and-release"]
    assert job["needs"] == "build"
    assert job["permissions"] == {"contents": "write", "id-token": "write", "attestations": "write"}
    for step in job["steps"]:
        assert not step.get("uses", "").startswith(FORBIDDEN_ACTIONS), step["name"]
        assert not any(marker in step.get("run", "") for marker in FORBIDDEN_COMMANDS), step["name"]


def test_only_the_signing_and_publishing_jobs_hold_an_oidc_token():
    holders = {name for name, job in _jobs().items() if job.get("permissions", {}).get("id-token") == "write"}
    assert holders == {"sign-and-release", "publish-testpypi", "publish-pypi"}


def test_the_signing_job_signs_what_the_build_tested():
    build = [step.get("uses", "") for step in _jobs()["build"]["steps"]]
    sign = _jobs()["sign-and-release"]["steps"]
    assert any(uses.startswith("actions/upload-artifact@") for uses in build)
    assert sign[0]["uses"].startswith("actions/download-artifact@")
    assert sign[0]["with"]["name"] == "release-files"


def test_the_release_attests_build_provenance_for_every_package():
    steps = _jobs()["sign-and-release"]["steps"]
    attest = [step for step in steps if step.get("uses", "").startswith("actions/attest-build-provenance@")]
    assert len(attest) == 1
    subjects = set(attest[0]["with"]["subject-path"].split())
    assert subjects == {"release/*.deb", "release/*.rpm", "release/*.whl", "release/*.tar.gz", "release/*.cdx.json"}
    names = [step["name"] for step in steps]
    assert names.index(attest[0]["name"]) < names.index("Create GitHub Release")
