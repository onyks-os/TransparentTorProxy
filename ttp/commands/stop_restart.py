"""``ttp stop`` (including ``--restore-only``, which needs no session record) and ``ttp restart``."""

from __future__ import annotations

import inspect
import time
from typing import Any

import typer

from ttp import state
from ttp.commands._common import (
    _PREFIX,
    console,
    require_systemd,
)
from ttp.commands._common import (
    require_root as _require_root,
)
from ttp.commands._preflight import require_dnssec_compatibility
from ttp.commands.lifecycle import do_stop as _do_stop
from ttp.commands.lifecycle import restore_without_session
from ttp.commands.start import start_command


def stop_command(
    restore_only: bool = typer.Option(
        False,
        "--restore-only",
        help="Force network restoration even if TTP is crashed or no session is active.",
    ),
) -> None:
    """Stop the transparent Tor proxy and restore the network."""
    _require_root()

    if restore_only:
        from ttp.session_safety import STOP_ADVICE

        console.print(f"{_PREFIX} {STOP_ADVICE}")
        lock = restore_without_session()
        from ttp.commands.leftovers import report_host_state

        report_host_state()
        if lock:
            from ttp.commands._common import print_error
            from ttp.notifications.service import finish_notifications

            result = finish_notifications(lock)
            for diagnostic in result.diagnostics:
                print_error(diagnostic.reason, diagnostic.message)
            raise typer.Exit(code=int(result.exit_code))
        raise typer.Exit(code=0)

    if state.read_lock() is None:
        from ttp.vpn_guard import INTENT

        if INTENT.exists():
            console.print(f"{_PREFIX} VPN startup protection remains; use ttp stop --restore-only.")
            raise typer.Exit(code=10)
        console.print(f"{_PREFIX} No active session found.")
        raise typer.Exit(code=0)

    _do_stop()


def restart_command(**options: Any) -> None:
    """Restart the transparent Tor proxy session."""
    _require_root()

    require_systemd()
    # A policy conflict must not tear down the session that restart would replace.
    require_dnssec_compatibility()

    from ttp.commands._common import print_error
    from ttp.exceptions import StateError
    from ttp.session_safety import STOP_ADVICE, emergency_latched
    from ttp.settings import SettingsError, load_settings

    try:
        load_settings().select(watchdog=options["watchdog"], notifications=options["notifications"])
        lock = state.read_lock(strict=True)
        if lock and lock.get("vpn"):
            print_error(
                "Restart Refused",
                "VPN sessions require explicit stop/start; restart would create an unprotected interval.",
            )
            raise typer.Exit(code=10)
        if lock and lock.get("session_id") and emergency_latched(lock):
            print_error("Emergency Latched", STOP_ADVICE)
            raise typer.Exit(code=7)
    except (SettingsError, StateError) as exc:
        print_error("Restart Refused", str(exc))
        raise typer.Exit(code=1)

    from ttp.commands.start import refuse_cut_remote_session

    # Before the stop: a refusal after it would leave no session at all.
    refuse_cut_remote_session(
        lan_bypass=options["lan_bypass"],
        ipv6_blocked=options.get("ipv6") is not True,
        root_exempt=bool(options.get("allow_root")),
        owners_exempt=any(
            options.get(name)
            for name in ("allow_root", "split_tunnel_user", "split_tunnel_group", "bypass_user", "bypass_group")
        ),
    )
    if state.read_lock() is not None:
        console.print(f"{_PREFIX} Stopping current session...")
        try:
            _do_stop()
        except typer.Exit:
            # A stop that kept its record kept the rules too: nothing to replace. One that
            # removed it left the host in cleartext, and only its last steps (notification,
            # DNS) failed: ending here would leave it so.
            if state.read_lock() is not None:
                raise
            console.print(f"{_PREFIX} The old session is gone; starting the new one despite the error above.")
        time.sleep(1)
    else:
        console.print(f"{_PREFIX} No active session found, starting a new one...")

    start_command(**options, require_vpn=None)


# Restart takes start's options, except --require-vpn: VPN sessions must stop
# and start explicitly. Copying the signature keeps the two lists from drifting.
_start = inspect.signature(start_command, eval_str=True)
restart_command.__signature__ = _start.replace(  # type: ignore[attr-defined]
    parameters=[p for p in _start.parameters.values() if p.name != "require_vpn"]
)
