# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""packaging/ttp.1 is generated from the CLI and must match it.

After changing a command, an option or a help text, regenerate the page:
python packaging/make_manpage.py > packaging/ttp.1
"""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _render() -> str:
    spec = importlib.util.spec_from_file_location("make_manpage", ROOT / "packaging/make_manpage.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.render()


def test_the_committed_man_page_matches_the_cli():
    assert (ROOT / "packaging/ttp.1").read_text(encoding="utf-8") == _render(), (
        "packaging/ttp.1 is out of date: python packaging/make_manpage.py > packaging/ttp.1"
    )


def test_every_exit_code_is_described():
    page = _render()
    from ttp.evidence import ExitCode

    for code in ExitCode:
        assert f"\\fB{code:d}\\fR" in page
