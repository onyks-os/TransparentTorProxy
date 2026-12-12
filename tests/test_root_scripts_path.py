# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The scripts that run as root set their own PATH from ttp.paths.TRUSTED_DIRS (#295)."""

import os
import re
import subprocess
from pathlib import Path

import pytest

from ttp.paths import TRUSTED_DIRS

SCRIPTS = Path(__file__).resolve().parent.parent / "scripts"
ROOT_SCRIPTS = ("restore-network.sh", "uninstall.sh", "install.sh")


def _block(name: str) -> str:
    text = (SCRIPTS / name).read_text()
    match = re.search(r"^# Root runs only system binaries.*?^# end trusted PATH\n", text, re.S | re.M)
    assert match, f"{name} does not set its own PATH"
    return match.group(0)


@pytest.mark.parametrize("name", ROOT_SCRIPTS)
def test_root_script_sets_the_trusted_path_before_running_anything(name: str) -> None:
    block = _block(name)
    assert block == _block(ROOT_SCRIPTS[0]), "the blocks must stay identical"
    listed = re.search(r"^for dir in (.*); do$", block, re.M)
    assert listed and tuple(listed.group(1).split()) == TRUSTED_DIRS
    before = (SCRIPTS / name).read_text().split(block)[0]
    code = [line for line in before.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    # Only the shell options and the root check come first: bash builtins only.
    assert all(
        re.match(r'(set -euo pipefail|if \[ "\$EUID" -ne 0 \]; then|\s+echo |\s+exit 1|fi)', line) for line in code
    ), code


def test_a_directory_a_user_can_write_is_left_out(tmp_path: Path) -> None:
    writable = tmp_path / "bin"
    writable.mkdir(mode=0o777)
    writable.chmod(0o777)
    owned = tmp_path / "own"
    owned.mkdir(mode=0o755)
    if os.geteuid() == 0:  # the suite may run as root in a container: make them a user's
        for d in (writable, owned):
            os.chown(d, 65534, 65534)
    block = _block(ROOT_SCRIPTS[0]).replace(" ".join(TRUSTED_DIRS), f"/usr/bin /tmp {writable} {owned}")
    result = subprocess.run(
        ["/bin/bash", "-c", block + 'printf %s "$PATH"'], capture_output=True, text=True, check=True
    )
    assert result.stdout == "/usr/bin"
    # /tmp is root's but anyone can write it; the others are a user's, one writable by all.
    assert all(f"{d} can be written" in result.stderr for d in ("/tmp", writable, owned))
