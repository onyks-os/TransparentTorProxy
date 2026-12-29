#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""CLI entry point - Typer application for TTP.

This module provides the command-line interface and coordinates the interaction
between specialized modules (firewall, dns, tor_install, etc.).

ARCHITECTURE NOTE:
- This file handles high-level execution flow and CLI orchestration.
- It handles UI (Rich/Typer) and high-level logic flow.
- It should NOT contain low-level system interaction code (that goes into modules).

The commands, and which of them need root, are listed in docs/web/reference/cli.md.
SIGINT/SIGTERM during ``ttp start`` undo what the start did (see
``ttp.commands.lifecycle``); an interrupted ``ttp stop`` is completed by running it again.
"""

from __future__ import annotations

import typer

from ttp.commands._common import (
    cli_state,
    console,
    setup_logging,
)
from ttp.commands.admin import (
    bypass_command,
    diagnose_command,
    logs_command,
    split_tunnel_command,
    uninstall_command,
)
from ttp.commands.config import config_command
from ttp.commands.monitor import monitor_command
from ttp.commands.session import (
    check_command,
    check_leak_command,
    refresh_command,
    status_command,
)
from ttp.commands.start import start_command
from ttp.commands.stop_restart import restart_command, stop_command
from ttp.commands.watchdog import watchdog_app

# Tests patch this name to keep logging off the real log path.
_setup_logging = setup_logging

app = typer.Typer(
    name="ttp",
    help="TTP - Transparent Tor Proxy. Route all traffic through Tor.\n\nTo view specific options for a command, run: ttp <command> --help (e.g., ttp start --help)",
    add_completion=False,
)


@app.callback()
def main(
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show debug output."),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress all output except errors."),
    log_format: str = typer.Option("text", "--log-format", help="Log format: 'text' or 'json'."),
) -> None:
    """Set up logging for every ``ttp`` command from ``--verbose``, ``--quiet`` and ``--log-format``."""
    cli_state.verbose = verbose
    cli_state.quiet = quiet
    cli_state.log_format = log_format.lower()
    console.quiet = quiet
    _setup_logging()


# Commands


app.command("start")(start_command)
app.command("stop")(stop_command)
app.command("restart")(restart_command)


app.command("refresh")(refresh_command)
app.command("status")(status_command)
app.command("monitor")(monitor_command)
app.command("check")(check_command)
app.command("check-leak")(check_leak_command)
app.command("config")(config_command)


app.command("diagnose")(diagnose_command)
app.command("uninstall")(uninstall_command)
app.command("logs")(logs_command)
app.command("split-tunnel")(split_tunnel_command)
app.command("bypass", deprecated=True)(bypass_command)

app.add_typer(watchdog_app)


if __name__ == "__main__":
    app()
