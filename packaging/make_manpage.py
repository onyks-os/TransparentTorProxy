# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""Generate the ttp(1) man page from the CLI itself.

    python packaging/make_manpage.py > packaging/ttp.1

The page is built from the commands, options and help texts that `ttp --help`
shows, so it cannot drift from the code: tests/test_manpage.py regenerates it
and compares it with the committed packaging/ttp.1.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path

import typer.main

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from ttp.cli import app  # noqa: E402
from ttp.evidence import ExitCode  # noqa: E402

SITE = "https://onyks-os.github.io/ttp/"

#: One line per code; the full table is in the CLI reference on SITE.
EXIT_STATUS = {
    ExitCode.OK: "Requirements satisfied. For status and monitor, only that the observation completed.",
    ExitCode.ERROR: "Error. A failed start restores the network, so the host is in cleartext.",
    ExitCode.USAGE: "Usage error. Nothing changed.",
    ExitCode.UNVERIFIED: "Tor verification inconclusive. The session is installed; Tor is not verified.",
    ExitCode.DNSSEC_CONFLICT: "An interface requires DNSSEC=yes. Refused before any network change.",
    ExitCode.WATCHDOG_UNAVAILABLE: "Required watchdog unavailable.",
    ExitCode.TOR_NEGATIVE: "Tor verification negative: a non-exempt request left outside Tor.",
    ExitCode.EMERGENCY_VERIFIED: "Emergency rules verified: everything but loopback is dropped until ttp stop.",
    ExitCode.CONTAINMENT_UNCONFIRMED: "Containment unconfirmed: treat the host as possibly leaking.",
    ExitCode.NOTIFICATION_FAILED: "Notification failure. Never causes containment by itself.",
    ExitCode.VPN_UNAVAILABLE: "Required VPN unavailable, or the operation would weaken VPN protection.",
}

FILES = {
    "/etc/ttp/ttp.conf": "Optional configuration; an example is shipped with the documentation.",
    "/run/ttp/": "Session state, lock and log. tmpfs: nothing survives a reboot.",
    "/run/tor/ttp/": "The session's torrc and Tor control socket.",
}


# Typer 0.2x vendors click (typer._click), so classes are not compared: a
# parameter says what it is, and a group is a command with subcommands.
def is_option(param) -> bool:
    return param.param_type_name == "option" and not param.hidden


def is_argument(param) -> bool:
    return param.param_type_name == "argument"


def text(value: str) -> str:
    """Escape prose for groff: backslashes, and lines that start like requests."""
    lines = value.replace("\\", "\\e").splitlines()
    return "\n".join("\\&" + line if line.startswith((".", "'")) else line for line in lines)


def paragraphs(value: str | None) -> list[str]:
    return [text(" ".join(p.split())) for p in (value or "").split("\n\n") if p.strip()]


def flag(name: str) -> str:
    return "\\fB" + name.replace("-", "\\-") + "\\fR"


def option(param) -> list[str]:
    names = ", ".join(flag(n) for n in [*param.opts, *param.secondary_opts])
    if not getattr(param, "is_flag", False):
        names += " \\fI" + (param.metavar or param.name.upper()) + "\\fR"
    body = " ".join(paragraphs(getattr(param, "help", None)))
    default = param.default
    if isinstance(default, int | float | str) and not isinstance(default, bool) and default != "":
        body += f" Default: {text(str(default))}."
    return [".TP", names, body.strip()]


def usage(path: list[str], command) -> str:
    parts = ["\\fB" + " ".join(path) + "\\fR"]
    if any(is_option(p) for p in command.params):
        parts.append("[\\fIOPTIONS\\fR]")
    for p in command.params:
        if is_argument(p):
            parts.append("\\fI" + p.name.upper() + "\\fR" + ("..." if p.nargs == -1 else ""))
    return " ".join(parts)


def commands(group, path: list[str]) -> list[str]:
    out = []
    for name in sorted(group.commands):
        command = group.commands[name]
        if command.hidden:
            continue
        if hasattr(command, "commands"):
            out += commands(command, [*path, name])
            continue
        out += [".SS", usage([*path, name], command)]
        for paragraph in paragraphs(command.help):
            out += [".PP", paragraph]
        for param in command.params:
            if is_option(param):
                out += option(param)
            elif is_argument(param) and getattr(param, "help", None):
                out += [".TP", "\\fI" + param.name.upper() + "\\fR", " ".join(paragraphs(param.help))]
    return out


def render() -> str:
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    root = typer.main.get_command(app)
    lines = [
        f'.TH TTP 1 "" "ttp {version}" "User Commands"',
        ".SH NAME",
        "ttp \\- route all TCP and DNS traffic of the system through Tor",
        ".SH SYNOPSIS",
        "\\fBttp\\fR [\\fIOPTIONS\\fR] \\fICOMMAND\\fR [\\fIARGS\\fR]...",
        ".SH DESCRIPTION",
        "TTP sends the TCP and DNS traffic of every process through Tor, with its own",
        "nftables table and a DNS overlay that are removed on stop. Traffic that is not",
        "exempted either goes through Tor or is rejected, including UDP and IPv6.",
        ".PP",
        "Commands that change the network need root. Run",
        "\\fBttp\\fR \\fICOMMAND\\fR \\fB\\-\\-help\\fR for the options of one command.",
        ".SH OPTIONS",
    ]
    for param in root.params:
        if is_option(param):
            lines += option(param)
    lines += [".SH COMMANDS", *commands(root, ["ttp"]), ".SH EXIT STATUS"]
    for code in ExitCode:
        lines += [".TP", f"\\fB{code:d}\\fR", text(EXIT_STATUS[code])]
    lines += [
        ".PP",
        "When several causes apply, the most severe code is returned. Do not test only",
        "for 0: 3 and 7 mean the host is blocked, not leaking; 8 means unknown.",
        ".SH FILES",
    ]
    for path, meaning in FILES.items():
        lines += [".TP", "\\fI" + path + "\\fR", text(meaning)]
    lines += [
        ".SH SEE ALSO",
        "\\fBtor\\fR(1), \\fBnft\\fR(8)",
        ".PP",
        f"Full documentation: \\fI{SITE}\\fR",
    ]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.stdout.write(render())
