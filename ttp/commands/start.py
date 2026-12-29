"""``ttp start``: validate the request, start Tor, apply the firewall and DNS, record the session and verify it.

Every step that changes the host is undone if a later one fails before the
session is recorded; :func:`ttp.commands.lifecycle.interruptible_start`
handles Ctrl-C and reports what is left (#347).
"""

from __future__ import annotations

import pwd
from pathlib import Path
from typing import Any, Optional

import typer

from ttp import dns, firewall, state, tor_install, ux
from ttp.commands._common import (
    _PREFIX,
    cli_state,
    console,
    logger,
    require_systemd,
)
from ttp.commands._common import (
    get_uid_from_port as _get_uid_from_port,
)
from ttp.commands._common import (
    is_port_in_use as _is_port_in_use,
)
from ttp.commands._common import (
    is_port_listening_tcp as _is_port_listening_tcp,
)
from ttp.commands._common import (
    is_port_listening_udp as _is_port_listening_udp,
)
from ttp.commands._common import (
    print_error as _print_error,
)
from ttp.commands._common import (
    require_root as _require_root,
)
from ttp.commands._common import (
    verify_tor as _verify_tor,
)
from ttp.commands._preflight import (
    check_session_state,
    preflight_checks,
    require_dnssec_compatibility,
    validate_ports,
)
from ttp.commands._tor_setup import (
    _parse_bridges,
    _parse_bypass_users_groups,
    _resolve_external_tor_uid,
    setup_managed_tor,
    verify_external_listeners,
)
from ttp.commands.lifecycle import interruptible_start, register_signal_handlers
from ttp.evidence import Diagnostic, ExitCode, Result, VerificationState
from ttp.exceptions import DNSError, FirewallError, StateError
from ttp.runtime_records import session_store
from ttp.session_safety import STOP_ADVICE, emergency_latched, request_emergency
from ttp.settings import SettingsError, load_settings

__all__ = [
    "_get_uid_from_port",
    "_is_port_in_use",
    "_is_port_listening_tcp",
    "_is_port_listening_udp",
    "_parse_bridges",
    "_parse_bypass_users_groups",
    "_resolve_external_tor_uid",
    "start_command",
]


def _select_ipv6(flag: bool | None) -> bool:
    """Return whether IPv6 is blocked: the default unless --ipv6 opts in (#319)."""
    if flag is False:
        console.print(
            f"{_PREFIX} [yellow]--no-ipv6 is deprecated: IPv6 is blocked by default. "
            "The option will be removed in 0.8.0.[/]"
        )
    return flag is not True


def _select_watchdog(flag: bool | None, enabled: bool, external_daemon: bool) -> bool:
    """The watchdog is part of the core: on unless it cannot run or is turned off for debugging.

    *flag* is --watchdog/--no-watchdog (None when absent); *enabled* is the
    resolved setting, which the flag already overrides. With --external-daemon
    there is no managed ttp-tor service to supervise, so the watchdog cannot
    run: that is reported, not silently skipped. An explicit --watchdog with
    --external-daemon is still refused later as a configuration conflict.
    """
    if flag is True:
        console.print(
            f"{_PREFIX} [yellow]--watchdog is deprecated: the watchdog is on by default. "
            "The option will be removed in 0.8.0.[/]"
        )
    if external_daemon and flag is None:
        if enabled:
            console.print(
                f"{_PREFIX} [bold yellow]Watchdog unavailable with --external-daemon: it supervises the "
                "managed ttp-tor service. This session has no continuous fault detection.[/]"
            )
        return False
    if not enabled:
        console.print(
            f"{_PREFIX} [bold red]WARNING: watchdog turned off (debugging only). Nothing will notice a ruleset, "
            "DNS overlay or Tor service that changes during this session. Do not use this for real traffic.[/]"
        )
    return enabled


def _select_lan_bypass(lan_bypass: bool, no_lan_bypass: bool) -> None:
    """The LAN bypass is closed by default (#329); --no-lan-bypass is deprecated."""
    if lan_bypass and no_lan_bypass:
        _print_error("Configuration Conflict", "--lan-bypass and --no-lan-bypass contradict each other.")
        raise typer.Exit(code=2)
    if no_lan_bypass:
        console.print(
            f"{_PREFIX} [yellow]--no-lan-bypass is deprecated: the LAN bypass is off by default. "
            "The option will be removed in 0.8.0.[/]"
        )
    if lan_bypass:
        console.print(
            f"{_PREFIX} [bold yellow]LAN bypass open: traffic to local subnets leaves in cleartext, outside Tor.[/]"
        )


def _select_split_tunnel(kind: str, names: list[str] | None, old_names: list[str] | None) -> list[str]:
    """The users or groups (*kind*) kept outside Tor; --bypass-user and --bypass-group are deprecated (#325)."""
    if old_names:
        console.print(
            f"{_PREFIX} [yellow]--bypass-{kind} is deprecated: use --split-tunnel-{kind}. "
            "The option will be removed in 0.8.0.[/]"
        )
    return [*(names or []), *(old_names or [])]


def refuse_cut_remote_session(
    *, lan_bypass: bool, ipv6_blocked: bool, root_exempt: bool = False, owners_exempt: bool = False
) -> None:
    """Refuse to start inside a remote session the ruleset would cut; warn about the others (#329).

    nft's ``meta skuid`` is the owner of the socket's file, fixed when the
    socket is created: sshd accepts as root, so an SSH session survives only
    with --allow-root (*root_exempt*), whatever account logged in. *owners_exempt*
    (any of --allow-root, --split-tunnel-user, --split-tunnel-group) only softens the list
    of other inbound connections: their server's account is not known here.
    """
    from ttp import remote_session

    peer = remote_session.remote_peer()
    if peer is not None and not root_exempt:
        reason = remote_session.refusal(peer, lan_bypass=lan_bypass, ipv6_blocked=ipv6_blocked)
        if reason:
            _print_error("Remote Session Would Be Cut", reason)
            raise typer.Exit(code=1)
    cut = [
        (port, address, peer_port)
        for port, address, peer_port in remote_session.inbound_connections()
        if not remote_session.survives(address, lan_bypass=lan_bypass, ipv6_blocked=ipv6_blocked)
    ]
    if cut:
        listed = ", ".join(f"{address}:{peer_port} -> port {port}" for port, address, peer_port in cut[:10])
        more = f" and {len(cut) - 10} more" if len(cut) > 10 else ""
        verb = "may be cut, unless their server runs as an exempted account" if owners_exempt else "will be cut"
        console.print(f"{_PREFIX} [bold yellow]Warning: these inbound connections {verb}: {listed}{more}.[/]")


def _undo_rules_and_tor(external_daemon: bool, transport_port: int, dns_port: int) -> None:
    """Roll back a failed start: Tor's ports are blocked before Tor frees them.

    They are unprivileged, so between Tor stopping and the table going any
    local user could bind them and receive what the redirect still sends.
    """
    if not external_daemon:
        firewall.block_tor_ports(transport_port, dns_port)
        tor_install.stop_tor_service()
    firewall.destroy_rules()


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------


@interruptible_start
def start_command(  # noqa: C901 - capped by #253; may not grow
    interface: Optional[str] = typer.Option(
        None,
        "--interface",
        "-i",
        help="Interface to record in the session, for diagnostics only (default: the default route's). TTP applies to every interface.",
    ),
    bootstrap_timeout: int = typer.Option(
        180,
        "--bootstrap-timeout",
        help="Timeout in seconds to wait for Tor to bootstrap.",
    ),
    transport_port: int = typer.Option(
        9041,
        "--transport-port",
        "-t",
        help="Port for Tor's TransPort redirect.",
    ),
    dns_port: int = typer.Option(
        9054,
        "--dns-port",
        "-d",
        help="Port for Tor's DNSPort redirect.",
    ),
    allow_root: bool = typer.Option(
        False,
        "--allow-root",
        help="Allow root processes to bypass Tor routing (not recommended, increases leak risk).",
    ),
    lan_bypass: bool = typer.Option(
        False,
        "--lan-bypass",
        help=(
            "Let traffic to local subnets (RFC 1918, link-local, ULA) bypass Tor, in cleartext. "
            "Off by default; needed to keep inbound LAN sessions such as SSH."
        ),
    ),
    no_lan_bypass: bool = typer.Option(
        False,
        "--no-lan-bypass",
        help="Deprecated: the LAN bypass is off by default (removed in 0.8.0).",
    ),
    watchdog: Optional[bool] = typer.Option(
        None,
        "--watchdog/--no-watchdog",
        "-w",
        help=(
            "The watchdog is on by default and required. --no-watchdog is for debugging only: "
            "no continuous fault detection. --watchdog is deprecated (removed in 0.8.0)."
        ),
    ),
    split_tunnel_user: Optional[list[str]] = typer.Option(
        None,
        "--split-tunnel-user",
        help="System user(s) kept outside Tor: their traffic leaves in cleartext, with your real address.",
    ),
    split_tunnel_group: Optional[list[str]] = typer.Option(
        None,
        "--split-tunnel-group",
        help="System group(s) kept outside Tor: what runs under them leaves in cleartext, with your real address.",
    ),
    bypass_user: Optional[list[str]] = typer.Option(
        None,
        "--bypass-user",
        help="Deprecated: use --split-tunnel-user (removed in 0.8.0).",
    ),
    bypass_group: Optional[list[str]] = typer.Option(
        None,
        "--bypass-group",
        help="Deprecated: use --split-tunnel-group (removed in 0.8.0).",
    ),
    use_bridges: bool = typer.Option(
        False,
        "--use-bridges",
        help="Globally enable Tor bridges support.",
    ),
    bridge_file: Optional[Path] = typer.Option(
        None,
        "--bridge-file",
        help="Path to a file containing Tor bridge lines.",
    ),
    bridge: Optional[list[str]] = typer.Option(
        None,
        "--bridge",
        help="Individual Tor bridge line. Can be specified multiple times.",
    ),
    external_daemon: bool = typer.Option(
        False,
        "--external-daemon",
        help="Run TTP in BYOD mode, delegating Tor lifecycle management to the host.",
    ),
    tor_uid: Optional[str] = typer.Option(
        None,
        "--tor-uid",
        help="Specify the numeric UID or username of the Tor process manually in BYOD mode.",
    ),
    ipv6: Optional[bool] = typer.Option(
        None,
        "--ipv6/--no-ipv6",
        help=(
            "IPv6 is blocked by default (outgoing IPv6 is dropped). --ipv6 routes it through Tor instead. "
            "--no-ipv6 is deprecated (removed in 0.8.0)."
        ),
    ),
    notifications: Optional[bool] = typer.Option(
        None,
        "--notifications/--no-notifications",
        help="Enable optional desktop notifications for the initiating user.",
    ),
    notification_user: Optional[str] = typer.Option(
        None,
        "--notification-user",
        help="Non-root desktop recipient. Default: notifications.user in /etc/ttp/ttp.conf, else the sudo user.",
    ),
    require_vpn: Optional[str] = typer.Option(
        None,
        "--require-vpn",
        help="Require an already active native NetworkManager WireGuard UUID; watchdog and no bypass required. See the VPN guide in command help.",
    ),
) -> None:
    """Start TTP. --require-vpn UUID requires an active full-tunnel NM WireGuard profile.

    VPN guide: https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/web/how-to/vpn.md
    """
    _require_root()
    require_systemd()
    no_ipv6 = _select_ipv6(ipv6)
    _select_lan_bypass(lan_bypass, no_lan_bypass)
    split_users = _select_split_tunnel("user", split_tunnel_user, bypass_user)
    split_groups = _select_split_tunnel("group", split_tunnel_group, bypass_group)

    try:
        selected = load_settings().select(watchdog=watchdog, notifications=notifications)
    except SettingsError as exc:
        _print_error("Invalid Configuration", str(exc))
        raise typer.Exit(code=1)
    watchdog = _select_watchdog(watchdog, selected.settings.watchdog.enabled, external_daemon)
    vpn_policy = None
    if require_vpn is not None:
        from ttp.vpn import GUIDE, VPNError, inspect_profile

        try:
            if not watchdog or external_daemon or allow_root or split_users or split_groups or lan_bypass:
                raise VPNError(
                    "VPN requires watchdog and managed Tor; --lan-bypass and root/user/group bypass are forbidden"
                )
            vpn_policy = inspect_profile(require_vpn, no_ipv6=no_ipv6)
        except Exception as exc:
            _print_error("Required VPN Unavailable", f"{exc}\n{GUIDE}")
            raise typer.Exit(code=10)
    result = Result()
    target = None
    if notification_user and not selected.settings.notifications.enabled:
        _print_error(
            "Notification Selection", "--notification-user requires --notifications or notifications.enabled=true"
        )
        raise typer.Exit(code=2)
    if selected.settings.notifications.enabled:
        from ttp.notifications.service import recipient

        try:
            target = recipient(notification_user or selected.notification_user)
        except Exception as exc:
            _print_error("Notifications Unavailable", str(exc))
            result = result.add(
                Diagnostic(
                    ExitCode.NOTIFICATION_FAILED,
                    "notifications.recipient_unavailable",
                    "notifications",
                    "start",
                    "Desktop recipient could not be selected",
                )
            )

    if external_daemon and watchdog:
        _print_error(
            "Configuration Conflict",
            "The watchdog supervises the managed ttp-tor service: it cannot run with --external-daemon.",
        )
        raise typer.Exit(code=1)

    # --- Input parsing & validation ---
    users, groups, bypass_uids, bypass_gids = _parse_bypass_users_groups(split_users, split_groups)
    cli_state.bypass_users = users
    cli_state.bypass_groups = groups

    bridge_lines, use_bridges = _parse_bridges(bridge_file, bridge, use_bridges)
    validate_ports(transport_port, dns_port, external_daemon)
    require_dnssec_compatibility()
    register_signal_handlers()

    from ttp import tor_detect

    ipv6_supported = tor_detect.is_ipv6_supported()
    if not no_ipv6 and not ipv6_supported:
        console.print(
            f"{_PREFIX} [bold yellow]Warning: IPv6 is not supported by the system. "
            "The --ipv6 flag has no effect.[/bold yellow]"
        )
    elif no_ipv6 and ipv6_supported:
        console.print(f"{_PREFIX} IPv6 is blocked (the default); use --ipv6 to route it through Tor.")

    refuse_cut_remote_session(
        lan_bypass=lan_bypass,
        ipv6_blocked=no_ipv6,
        root_exempt=allow_root,
        owners_exempt=bool(allow_root or split_users or split_groups),
    )
    check_session_state()

    if allow_root:
        console.print(
            f"{_PREFIX} [bold red]WARNING: --allow-root is enabled. "
            "All root-owned processes (e.g., systemd services, cron, package managers) "
            "will bypass Tor and transmit in CLEARTEXT! Use with caution.[/bold red]"
        )

    preflight_checks()
    # A retained pre-start guard may exist without a session lock. Never start
    # another Tor instance over it or silently adopt it as the new policy.
    from ttp import vpn_guard

    if require_vpn is not None or vpn_guard.INTENT.exists():
        from ttp.vpn_guard import retained

        if retained():
            _print_error("VPN Protection Retained", "Run ttp stop --restore-only before starting a new session.")
            raise typer.Exit(code=10)
    # Record storage is prepared before changing the network, including on
    # installations without a dedicated watchdog account.
    try:
        state.ensure_runtime_dir()
        session_store().prepare()
    except (OSError, StateError) as exc:
        _print_error("Session Evidence Unavailable", str(exc))
        raise typer.Exit(code=1)

    # --- Step 1: Detect / install Tor ---
    info = {}
    if external_daemon:
        tor_user = _resolve_external_tor_uid(transport_port, tor_uid)
        verify_external_listeners(transport_port, dns_port, tor_user)
        console.print(f"{_PREFIX} Tor daemon detected operating under UID: {tor_user} (BYOD Mode).")
    else:
        extra_setup: dict[str, Any] = {}
        if vpn_policy is not None:
            from ttp.vpn import VPNError, inspect_profile
            from ttp.vpn_guard import install

            def protect_vpn(tor_user: str) -> None:
                assert vpn_policy is not None
                uid = pwd.getpwnam(tor_user).pw_uid
                if inspect_profile(vpn_policy.uuid, no_ipv6=no_ipv6, tor_uid=uid) != vpn_policy:
                    raise VPNError("VPN changed during startup")
                install(vpn_policy, uid)

            extra_setup["before_start"] = protect_vpn
        info = setup_managed_tor(
            transport_port=transport_port,
            dns_port=dns_port,
            bridge_lines=bridge_lines,
            use_bridges=use_bridges,
            no_ipv6=no_ipv6,
            **extra_setup,
        )
        tor_user = info.get("tor_user", "debian-tor")

    # --- Step 2: Apply stateless firewall rules ---
    try:
        kwargs_fw: dict[str, Any] = {}
        if bypass_uids:
            kwargs_fw["bypass_uids"] = bypass_uids
        if bypass_gids:
            kwargs_fw["bypass_gids"] = bypass_gids
        if vpn_policy is not None:
            kwargs_fw["vpn"] = vpn_policy.snapshot()

        tor_uid_val = firewall.apply_rules(
            tor_user=tor_user,
            transport_port=transport_port,
            dns_port=dns_port,
            allow_root=allow_root,
            lan_bypass=lan_bypass,
            disable_ipv6=no_ipv6,
            **kwargs_fw,
        )
    except FirewallError as exc:
        _print_error("Firewall Setup Failed", str(exc))
        _undo_rules_and_tor(external_daemon, transport_port, dns_port)
        raise typer.Exit(code=1)
    console.print(f"{_PREFIX} Stateless nftables rules applied (Table: inet ttp).")

    # --- Step 3: Modify DNS ---
    if interface is None:
        interface = dns.detect_active_interface()
    try:
        dns_backup = dns.apply_dns(disable_ipv6=no_ipv6, dns_port=dns_port)
    except DNSError as exc:
        logger.error("DNS setup failed: %s", exc)
        _print_error("DNS Setup Failed", str(exc))
        _undo_rules_and_tor(external_daemon, transport_port, dns_port)
        raise typer.Exit(code=1)
    except Exception as exc:
        logger.error("Unexpected DNS error: %s", exc)
        _print_error("DNS Setup Failed", "An unexpected error occurred during DNS configuration.")
        _undo_rules_and_tor(external_daemon, transport_port, dns_port)
        raise typer.Exit(code=1)
    logger.info("Session started: interface=%s", interface or "unknown")
    console.print(f"{_PREFIX} DNS set via overlay.")

    # --- Step 4: Write lock file ---
    try:
        kwargs_lock: dict[str, Any] = {}
        if users:
            kwargs_lock["bypass_users"] = users
        if groups:
            kwargs_lock["bypass_groups"] = groups
        if use_bridges:
            kwargs_lock["use_bridges"] = use_bridges
        if bridge_file:
            kwargs_lock["bridge_file"] = str(bridge_file)
        if bridge_lines:
            kwargs_lock["bridges"] = bridge_lines
        if vpn_policy is not None:
            kwargs_lock["vpn"] = vpn_policy.snapshot()
        if info.get("apparmor") is not None:
            kwargs_lock["apparmor"] = info["apparmor"]

        # Taken now, with the rules and the DNS overlay in place: the table the
        # watchdog must find for the rest of the session (#80). Without one it
        # has nothing to compare against, so the session does not start.
        fingerprint = firewall.table_fingerprint()
        if fingerprint is None:
            raise StateError("Cannot read back the nftables table just applied")
        state.write_lock(
            dns_backup=dns_backup,
            transport_port=transport_port,
            dns_port=dns_port,
            allow_root=allow_root,
            lan_bypass=lan_bypass,
            interface=interface,
            external_daemon=external_daemon,
            no_ipv6=no_ipv6,
            tor_uid=tor_uid_val,
            table_fingerprint=fingerprint,
            watchdog_requested=watchdog,
            settings=selected.settings.snapshot(),
            settings_origins=selected.origins,
            notification_target=target,
            **kwargs_lock,
        )
    except StateError as exc:
        logger.error("Failed to write lock: %s", exc)
        _print_error("Session Tracking Failed", str(exc))
        _undo_rules_and_tor(external_daemon, transport_port, dns_port)
        dns.restore_dns(dns_backup)
        raise typer.Exit(code=1)

    # Supervision is ready before spending the external verification budget.
    lock = state.read_lock(strict=True)
    if lock is None:
        _print_error("Session Tracking Failed", "Session intent disappeared after setup; containment is unconfirmed.")
        raise typer.Exit(code=int(ExitCode.CONTAINMENT_UNCONFIRMED))
    try:
        session_store().prune(lock["session_id"])
    except StateError as exc:
        # Space on /run, not protection: the session goes on.
        logger.warning("Records of earlier sessions stay in /run: %s", exc)
    if target is not None:
        from ttp.notifications.service import start_agent

        try:
            start_agent(lock, target)
        except Exception as exc:
            _print_error("Notifications Unavailable", str(exc))
            result = result.add(
                Diagnostic(
                    ExitCode.NOTIFICATION_FAILED,
                    "notifications.agent_start_failed",
                    "notifications",
                    "start",
                    "Desktop agent did not become ready",
                )
            )
    watchdog_failed = False
    if watchdog:
        console.print(f"{_PREFIX} Waiting for required watchdog readiness...")
        from ttp import watchdog as wd

        try:
            wd.start_watchdog()
        except Exception as exc:
            watchdog_failed = True
            cause = Diagnostic(
                ExitCode.WATCHDOG_UNAVAILABLE,
                "watchdog.start_failed",
                "watchdog",
                "start",
                "Required watchdog did not become ready",
            )
            result = Result(result.diagnostics + request_emergency(lock, cause).diagnostics)
            _print_error("Required Watchdog Unavailable", str(exc))

    if not watchdog_failed:
        verification = _verify_tor(
            timeout=bootstrap_timeout, verification_timeout=selected.settings.verification.timeout, lock=lock
        )
        from ttp.session_report import record_verification

        result = Result(result.diagnostics + record_verification(lock, verification).diagnostics)
        if verification.state is VerificationState.NEGATIVE:
            logger.error("tor.valid_negative: emergency containment requested")
        elif verification.confirmed:
            console.print(f"{_PREFIX} Tor routing confirmed at this observation. Exit IP: {verification.ip}")
        else:
            _print_error(
                "Tor Verification Inconclusive",
                "The external check got no answer in time, so Tor is not verified. The session stays "
                "up: its nftables table was read back from the kernel as applied, and that table sends "
                "traffic that is not exempted to Tor or blocks it, so a Tor that is not working leaves "
                "it blocked, not in clear. This does not prove that Tor carries traffic. "
                "Run 'ttp check' to repeat the check; 'ttp status' shows the session.",
            )

    # A watchdog can detect a fault while the external probe is running.
    try:
        if emergency_latched(lock):
            result = Result(
                result.diagnostics
                + request_emergency(
                    lock,
                    Diagnostic(
                        ExitCode.ERROR,
                        "session.emergency_latched",
                        "session",
                        "start",
                        "Emergency remains latched until explicit termination",
                    ),
                    repair=True,
                ).diagnostics
            )
    except StateError:
        result = result.add(
            Diagnostic(
                ExitCode.CONTAINMENT_UNCONFIRMED,
                "session.evidence_invalid",
                "session",
                "start",
                "Cannot inspect emergency evidence",
            )
        )
    if selected.settings.notifications.enabled:
        from ttp.notifications.service import emit

        event = "started"
        if result.exit_code == ExitCode.CONTAINMENT_UNCONFIRMED:
            event = "containment_unconfirmed"
        elif result.exit_code == ExitCode.EMERGENCY_VERIFIED:
            event = "emergency_verified"
        elif any(item.active and item.code == ExitCode.UNVERIFIED for item in result.diagnostics):
            event = "inconclusive"
        result = Result(result.diagnostics + emit(lock, event).diagnostics)
    if result.exit_code in (ExitCode.EMERGENCY_VERIFIED, ExitCode.CONTAINMENT_UNCONFIRMED):
        message = (
            "Emergency rules verified in the kernel."
            if result.exit_code == ExitCode.EMERGENCY_VERIFIED
            else "CONTAINMENT UNCONFIRMED: isolation could not be established."
        )
        _print_error("Session Emergency", f"{message} {STOP_ADVICE}")
    if result.exit_code:
        for diagnostic in result.diagnostics:
            if diagnostic.active:
                logger.error("%s: %s", diagnostic.reason, diagnostic.message)
                _print_error(diagnostic.reason, diagnostic.message)
        raise typer.Exit(code=int(result.exit_code))

    console.print(f"{_PREFIX} [bold green]Session active; selected startup requirements satisfied.[/]")
    if not watchdog:
        console.print(f"{_PREFIX} [bold yellow]Watchdog off: no continuous fault detection or fault alerts.[/]")
    console.print(f"{_PREFIX} Use 'ttp stop' to terminate. 'ttp refresh' to change IP.")
    if ux.should_show_star_message():
        console.print("\n[dim]Thanks for using TTP! Starring the repo on GitHub helps the project grow.[/]")
        ux.mark_star_message_shown()
