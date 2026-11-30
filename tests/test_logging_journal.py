# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Under systemd, the watchdog's INFO lines must reach the journal.

The native packages run the watchdog as ttp-watchdog. That account cannot open
root's /run/ttp/ttp.log, and setup_logging() then configured no handler at all:
Python's last-resort handler printed WARNING and above, and a successful Tor
heal - logged at INFO - appeared nowhere. Found by scripts/vm/lifecycle/heal.sh,
whose first run waited for a line the journal never got.
"""

from __future__ import annotations

import logging
import os
import sys
from unittest.mock import patch

import pytest

from ttp.commands._common import cli_state, logger
from ttp.commands._logging import setup_logging


@pytest.fixture
def stderr_file(tmp_path, monkeypatch):
    """A real file to stand in for stderr; the test body redirects to it.

    Not here: pytest's capture reinstalls its own sys.stderr when the test's
    call phase starts, undoing a redirection made by a fixture.
    """
    path = tmp_path / "stderr"
    path.touch()
    monkeypatch.setattr(cli_state, "quiet", False)
    monkeypatch.setattr(cli_state, "verbose", False)
    monkeypatch.setattr(cli_state, "log_format", "text")
    yield path
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    for stream in _OPENED:
        stream.close()
    _OPENED.clear()


_OPENED: list = []


def _redirect(path, monkeypatch) -> None:
    stream = open(path, "a", encoding="utf-8")  # noqa: SIM115 - closed by the fixture
    _OPENED.append(stream)
    monkeypatch.setattr(sys, "stderr", stream)


def _journal_is(path, monkeypatch) -> None:
    _redirect(path, monkeypatch)
    st = os.stat(path)
    monkeypatch.setenv("JOURNAL_STREAM", f"{st.st_dev}:{st.st_ino}")


def _configure_without_the_log_file() -> None:
    with (
        patch("ttp.commands._logging._open_log_file_safely", return_value=False),
        patch("ttp.state.ensure_runtime_dir"),
    ):
        setup_logging()


def _emitted(path) -> str:
    sys.stderr.flush()
    return path.read_text(encoding="utf-8")


def test_info_reaches_the_journal_when_the_log_file_cannot_be_opened(stderr_file, monkeypatch):
    _journal_is(stderr_file, monkeypatch)
    _configure_without_the_log_file()

    logger.info("Watchdog: Restarted Tor service successfully.")
    logger.error("Watchdog: Failed to restart Tor service: Access denied")

    lines = _emitted(stderr_file).splitlines()
    assert lines == [
        "<6>Watchdog: Restarted Tor service successfully.",
        "<3>Watchdog: Failed to restart Tor service: Access denied",
    ]


def test_debug_stays_out_of_the_journal_unless_verbose(stderr_file, monkeypatch):
    _journal_is(stderr_file, monkeypatch)
    _configure_without_the_log_file()

    logger.debug("noise")

    assert _emitted(stderr_file) == ""


@pytest.mark.parametrize("journal_stream", [None, "0:0", "garbage"])
def test_a_terminal_cli_gets_no_new_stderr_output(stderr_file, monkeypatch, journal_stream):
    """No JOURNAL_STREAM, or one inherited by a process whose stderr is elsewhere."""
    _redirect(stderr_file, monkeypatch)
    if journal_stream is None:
        monkeypatch.delenv("JOURNAL_STREAM", raising=False)
    else:
        monkeypatch.setenv("JOURNAL_STREAM", journal_stream)
    _configure_without_the_log_file()

    logger.info("not for the terminal")

    assert _emitted(stderr_file) == ""
    assert not any(isinstance(h, logging.StreamHandler) for h in logger.handlers)


def test_quiet_keeps_the_journal_quiet(stderr_file, monkeypatch):
    _journal_is(stderr_file, monkeypatch)
    monkeypatch.setattr(cli_state, "quiet", True)
    _configure_without_the_log_file()

    logger.info("quiet")

    assert _emitted(stderr_file) == ""


def test_the_journal_gets_each_line_once_with_the_file_handler_too(stderr_file, monkeypatch, tmp_path):
    """Root's watchdog keeps its file and gains the journal; nothing is doubled."""
    _journal_is(stderr_file, monkeypatch)
    with (
        patch("ttp.commands._logging._open_log_file_safely", return_value=True),
        patch("ttp.commands._logging._LOG_PATH", tmp_path / "ttp.log"),
        patch("ttp.state.ensure_runtime_dir"),
    ):
        setup_logging()

    logger.warning("Watchdog: Initiating auto-healing for failed component 'tor'...")

    assert _emitted(stderr_file).splitlines() == ["<4>Watchdog: Initiating auto-healing for failed component 'tor'..."]
    assert "Initiating auto-healing" in (tmp_path / "ttp.log").read_text(encoding="utf-8")
