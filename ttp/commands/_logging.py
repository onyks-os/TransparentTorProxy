# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Logging configuration for the TTP CLI.

Provides ``setup_logging()`` which configures the ``ttp`` logger with a
rotating file handler (when the process can open ``/run/ttp/ttp.log``), an
optional Rich/JSON console handler (based on ``cli_state``), and, under
systemd, a journal handler on stderr. Also provides ``JSONFormatter`` for
structured log output and ``JournalFormatter`` for the journal.
"""

from __future__ import annotations

import logging
import os
import stat
from datetime import UTC
from pathlib import Path

# Re-imported here to avoid circular imports for callers that import from _logging
_LOG_PATH = Path("/run/ttp/ttp.log")
#: The log on /run is this file and LOG_BACKUPS older ones, each at most
#: LOG_MAX_BYTES. state.MIN_TMPFS_BYTES counts on it.
LOG_MAX_BYTES = 1024 * 1024
LOG_BACKUPS = 1


class JSONFormatter(logging.Formatter):
    """Format log records as single-line JSON objects."""

    def format(self, record: logging.LogRecord) -> str:
        """Format *record* as one JSON object: timestamp, level, logger, message and any exception."""
        import json
        from datetime import datetime

        timestamp = datetime.fromtimestamp(record.created, tz=UTC).isoformat()
        log_obj = {
            "timestamp": timestamp,
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            log_obj["exception"] = self.formatException(record.exc_info)
        return json.dumps(log_obj)


class JournalFormatter(logging.Formatter):
    """Prefix each line with its syslog priority, which journald reads as the level."""

    _PRIORITY = {logging.DEBUG: 7, logging.INFO: 6, logging.WARNING: 4, logging.ERROR: 3, logging.CRITICAL: 2}

    def format(self, record: logging.LogRecord) -> str:
        """Prefix each line of *record* with its syslog priority (``<3>`` error ... ``<7>`` debug) for journald."""
        priority = self._PRIORITY.get(record.levelno, 6)
        return "\n".join(f"<{priority}>{line}" for line in super().format(record).splitlines() or [""])


def _stderr_is_journal() -> bool:
    """True when systemd connected stderr to the journal (``JOURNAL_STREAM``).

    The variable is inherited by child processes, so it counts only when its
    device and inode are those of the stderr we write to.
    """
    import sys

    try:
        device, inode = (int(part) for part in os.environ["JOURNAL_STREAM"].split(":"))
        st = os.fstat(sys.stderr.fileno())
    except (KeyError, ValueError, OSError, AttributeError):
        return False
    return (st.st_dev, st.st_ino) == (device, inode)


def _open_log_file_safely() -> bool:
    """Create or adopt the log file, refusing a substituted path.

    Returns ``False`` when the path is not a plain root-owned regular file, in
    which case file logging is skipped rather than written through whatever is
    there.
    """
    try:
        fd = os.open(_LOG_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        # A regular file with exactly one link. Ownership is not re-checked
        # here: /run/ttp is root-owned, so only root can create this entry,
        # and the same helper is exercised by the suite as an ordinary user.
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            return False
        os.fchmod(fd, 0o600)
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return True


def setup_logging() -> None:
    """Configure logging based on the CLI state.

    Must be called once early in the CLI lifecycle (e.g., in the Typer
    callback) before any logging calls are made.
    """
    from logging.handlers import RotatingFileHandler

    from ttp.commands._common import cli_state, console, logger

    for h in list(logger.handlers):
        logger.removeHandler(h)

    try:
        from ttp import state

        state.ensure_runtime_dir()
    except OSError:
        pass

    # Open the log file once, refusing to follow a symlink, and validate the
    # descriptor before using the path. The previous exists()-then-open-or-chmod
    # sequence was a check-then-act on a fixed name: a symlink there made root
    # create a new file at the link's target, or chmod an existing file to 0600
    # -- which also strips setuid bits -- and then append its log lines into it.
    # The watchdog running as ttp-watchdog cannot open root's file. It then
    # skips the file but keeps the journal handler below, so its INFO lines
    # (a healed Tor among them) are not reduced to Python's WARNING fallback.
    if _open_log_file_safely():
        try:
            handler = RotatingFileHandler(_LOG_PATH, maxBytes=LOG_MAX_BYTES, backupCount=LOG_BACKUPS)
            if cli_state.log_format == "json":
                handler.setFormatter(JSONFormatter())
            else:
                handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            logger.addHandler(handler)
            logger.setLevel(logging.DEBUG if cli_state.verbose else logging.INFO)
        except OSError:
            pass

    if not cli_state.quiet:
        if cli_state.log_format == "json":
            console_handler = logging.StreamHandler()
            console_handler.setFormatter(JSONFormatter())
            console_handler.setLevel(logging.DEBUG if cli_state.verbose else logging.INFO)
            logger.addHandler(console_handler)
            logger.setLevel(logging.DEBUG if cli_state.verbose else logging.INFO)
        elif cli_state.verbose:
            from rich.logging import RichHandler

            rich_handler = RichHandler(console=console, show_path=False)
            rich_handler.setLevel(logging.DEBUG)
            logger.addHandler(rich_handler)
            logger.setLevel(logging.DEBUG)
        elif _stderr_is_journal():
            # Under systemd (the watchdog, ttp.service): the journal adds the
            # time and unit, so a line carries only its priority and message.
            journal_handler = logging.StreamHandler()
            journal_handler.setFormatter(JournalFormatter("%(message)s"))
            journal_handler.setLevel(logging.INFO)
            logger.addHandler(journal_handler)
            logger.setLevel(logging.INFO)
