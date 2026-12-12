# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Each top-level script stops on the first error, or says why it does not (#295)."""

from pathlib import Path

import pytest

SCRIPTS = sorted((Path(__file__).resolve().parent.parent / "scripts").glob("*.sh"))


@pytest.mark.parametrize("script", SCRIPTS, ids=lambda p: p.name)
def test_script_sets_errexit_or_explains_why_not(script: Path) -> None:
    lines = script.read_text().splitlines()
    assert "set -euo pipefail" in lines or any(line.startswith("# errexit: ") for line in lines), (
        f"{script.name}: add `set -euo pipefail`, or a `# errexit:` comment saying why not"
    )
