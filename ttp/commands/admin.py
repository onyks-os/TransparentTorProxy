"""Administrative commands: ``ttp diagnose``, ``ttp uninstall``, ``ttp logs`` and ``ttp split-tunnel``."""

from __future__ import annotations

import os
import subprocess

import typer
from rich.panel import Panel
from rich.text import Text

from ttp import state, tor_install, ux
from ttp.commands._common import (
    _LOG_PATH,
    _PREFIX,
    console,
    require_systemd,
)
from ttp.commands._common import (
    print_error as _print_error,
)
from ttp.commands._common import (
    require_root as _require_root,
)
from ttp.commands.lifecycle import do_stop as _do_stop
from ttp.paths import resolve_optional


def diagnose_command() -> None:
    """Run a system diagnostic and print a report for troubleshooting."""
    _require_root()
    from ttp.system_info import collect_diagnostics

    console.print(f"{_PREFIX} Running system diagnostics...\n")

    data = collect_diagnostics()

    console.print(Panel(Text(data["os"]), title="[bold cyan]1. System[/]", border_style="cyan"))

    console.print(
        Panel(
            Text(data["tor_service"]),
            title="[bold blue]2. Tor Service (ttp-tor)[/]",
            border_style="blue",
        )
    )

    console.print(
        Panel(
            Text(data["torrc"]),
            title="[bold blue]3. Active Tor Config (/run/tor/ttp/torrc)[/]",
            border_style="blue",
        )
    )

    console.print(
        Panel(
            Text(data["nftables"]),
            title="[bold magenta]4. nftables Ruleset[/]",
            border_style="magenta",
        )
    )

    console.print(
        Panel(
            Text(data["dns"]),
            title="[bold magenta]5. DNS Configuration[/]",
            border_style="magenta",
        )
    )

    console.print(
        Panel(
            Text(data["control_interface"]),
            title="[bold green]6. Tor Control Interface[/]",
            border_style="green",
        )
    )

    console.print(
        Panel(
            Text(data["ttp_state"]),
            title="[bold yellow]7. TTP Internal State[/]",
            border_style="yellow",
        )
    )

    console.print(f"{_PREFIX} Diagnostic complete.")


def uninstall_command() -> None:
    """Fully remove TTP and clean up system state (including SELinux)."""
    _require_root()

    # 1. Stop any active session first.
    if state.read_lock():
        console.print(f"{_PREFIX} Active session detected. Stopping...")
        _do_stop()

    # 2. Remove the SELinux module if it was installed.
    from ttp.tor_detect import is_selinux_module_installed

    if is_selinux_module_installed():
        console.print(f"{_PREFIX} Purging SELinux policy module...")
        tor_install.remove_selinux_module()

    # (Log file and runtime state are in tmpfs /run/ttp and evaporate on reboot/stop)

    # 3. Clean up the star notification sentinel.
    ux.delete_star_sentinel()

    console.print(f"{_PREFIX} [bold green]Uninstallation complete.[/]")
    console.print(f"{_PREFIX} Note: To remove application files, run the provided 'scripts/uninstall.sh'.")


def logs_command() -> None:
    """View recent TTP logs from the volatile log file (root only)."""
    try:
        text = _LOG_PATH.read_text(encoding="utf-8")
    except FileNotFoundError:
        console.print(f"{_PREFIX} No log file found at {_LOG_PATH}.")
        raise typer.Exit(code=1)
    except PermissionError:
        # The log is 0600 in a root:ttp-watchdog 0750 directory: it records
        # interfaces, bypassed users and Tor's UID, so it is not world-readable.
        _print_error("Logs Unreadable", f"{_LOG_PATH} is readable only by root. Run this command with sudo.")
        raise typer.Exit(code=1)

    console.print(f"{_PREFIX} Displaying logs from [bold]{_LOG_PATH}[/bold]...")
    console.print(text)


def split_tunnel_command(
    command: list[str] = typer.Argument(
        ...,
        help="The command to run outside Tor, with its arguments.",
    ),
) -> None:
    """Run one command outside Tor, in cleartext.

    This command runs the target process and its children inside a systemd transient scope
    configured under 'ttp-bypass.slice', de-escalating privileges to the invoking user.

    Its connections leave in CLEARTEXT, with your real IP address, and so do the DNS
    queries it sends to a server itself. Names it asks of the system are still resolved
    through Tor, but treat everything it does as visible.
    """
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")

    if os.geteuid() != 0 or not sudo_uid or not sudo_gid:
        _print_error(
            "Invalid Execution Context",
            "This command must be run with sudo to safely delegate privileges via systemd-run.",
        )
        raise typer.Exit(code=1)

    if not sudo_uid.isdigit() or not sudo_gid.isdigit():
        _print_error(
            "Invalid Environment Context",
            "SUDO_UID and SUDO_GID must be numeric values.",
        )
        raise typer.Exit(code=1)

    require_systemd()

    lock = state.read_lock()
    if lock is None:
        _print_error(
            "No Active Session",
            "TTP transparent proxy is not active. The command needs no split tunnel.",
        )
        raise typer.Exit(code=1)

    # Resolve systemd-run path
    if lock.get("vpn"):
        _print_error("Split Tunnel Refused", "Split tunneling is unavailable in required-VPN sessions.")
        raise typer.Exit(code=10)

    systemd_run_bin = resolve_optional("systemd-run")
    if not systemd_run_bin:
        _print_error(
            "systemd-run Missing",
            "The 'systemd-run' command is required for transient scope execution but was not found.",
        )
        raise typer.Exit(code=1)

    # setpriv performs the actual credential transition. systemd-run --scope
    # execs the command in its own process (setresgid, setresuid, execvpe) and
    # never calls initgroups(), so --uid/--gid alone would leave root's
    # supplementary group vector -- gid 0 at minimum -- on the bypassed
    # process. Scope units accept no execution-environment properties, so
    # --property=SupplementaryGroups= is not an alternative.
    setpriv_bin = resolve_optional("setpriv")
    if not setpriv_bin:
        _print_error(
            "setpriv Missing",
            "The 'setpriv' command is required to drop root's supplementary groups.",
        )
        raise typer.Exit(code=1)

    # Construct the systemd-run command
    run_cmd = [
        systemd_run_bin,
        "--slice=ttp-bypass",
        "--scope",
        "--",
        setpriv_bin,
        f"--reuid={sudo_uid}",
        f"--regid={sudo_gid}",
        "--init-groups",
        "--",
        *command,
    ]

    try:
        # Run systemd-run, passing through stdin, stdout, and stderr
        res = subprocess.run(run_cmd, check=False)
        return_code = res.returncode
    except Exception as e:
        _print_error("Execution Failure", f"Failed to execute the command: {e}")
        raise typer.Exit(code=1)

    raise typer.Exit(code=return_code)


def bypass_command(
    command: list[str] = typer.Argument(..., help="The command to run outside Tor, with its arguments."),
) -> None:
    """Deprecated: use ttp split-tunnel (removed in 0.8.0)."""
    # On stderr: a script may read the command's own output.
    typer.echo("ttp bypass is deprecated: use ttp split-tunnel. It will be removed in 0.8.0.", err=True)
    split_tunnel_command(command)
