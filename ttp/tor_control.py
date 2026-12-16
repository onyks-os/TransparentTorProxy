# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Tor daemon control and circuit verification.

This module is the "voice" of TTP. It communicates directly with the
Tor daemon using the Stem library. It handles authentication,
bootstrap monitoring, circuit rotation (Signal.NEWNYM), and external
API verification to confirm that traffic is actually being routed
through Tor.

KEY RESPONSIBILITIES:
1. Connect to TTP's own Tor through its control socket (never a TCP ControlPort).
2. Monitor bootstrap progress until 100%.
3. Request new exit IPs (circuits).
4. Verify the current exit IP via multiple endpoints for resilience.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import pwd
import re
import stat
import subprocess
import sys
import time
import urllib.request  # noqa: F401
from collections.abc import Callable
from typing import Any, Optional

from ttp.exceptions import TorError
from ttp.netprobe import ENDPOINTS

logger = logging.getLogger("ttp")

NO_ANSWER = "unknown"  # no endpoint replied at all
MALFORMED_ANSWER = "malformed"  # an endpoint replied, but not with an IP address

try:
    from stem import Signal
    from stem.control import Controller
except ImportError:
    Controller = None
    Signal = None

# TTP instance control socket (never fall back to system Tor - see get_controller).
_TTP_CONTROL_SOCKET = "/run/tor/ttp/control.sock"
# The cookie the torrc names (CookieAuthFile). Authentication reads this path,
# never the one a PROTOCOLINFO reply names.
_TTP_AUTH_COOKIE = "/run/tor/ttp/auth_cookie"


def _authenticate(ctrl: Any) -> None:
    """SAFECOOKIE with TTP's own cookie path, which must be a regular file.

    The generic ``authenticate()`` reads whatever cookie file the control
    reply names, as root; the Tor account writes that reply and the directory.
    """
    import stem.connection

    info = os.lstat(_TTP_AUTH_COOKIE)
    if not stat.S_ISREG(info.st_mode):
        raise stem.connection.AuthenticationFailure(f"{_TTP_AUTH_COOKIE} is not a regular file")
    stem.connection.authenticate_safecookie(ctrl, _TTP_AUTH_COOKIE)


def _fetch_in_process(url: str) -> dict[str, Any] | None:
    """Fetch and parse *url* in this process. See :func:`_fetch_endpoint`."""
    import urllib.error

    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ttp"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read(_MAX_BODY).decode())
        return payload if isinstance(payload, dict) else None
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
        UnicodeDecodeError,
    ):
        return None


#: Largest body read from an endpoint in this process (the real ones are a few hundred bytes).
_MAX_BODY = 64 * 1024

#: Largest answer accepted from the probe child: four short fields.
_MAX_PROBE_OUTPUT = 4096


def _fetch_as_nobody(url: str) -> dict[str, Any] | None:
    """Run :mod:`ttp.netprobe` as ``nobody`` and validate what it hands back.

    Raises ``OSError`` if the child could not run at all, so the caller can
    fall back; a child that ran and found nothing usable returns ``None``.
    """
    try:
        entry = pwd.getpwnam("nobody")
        uid, gid = entry.pw_uid, entry.pw_gid
    except KeyError:
        uid, gid = 65534, 65534
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-m", "ttp.netprobe", url],
            user=uid,
            group=gid,
            extra_groups=[],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None
    if proc.returncode != 0:
        raise OSError(proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"exit {proc.returncode}")
    if len(proc.stdout) > _MAX_PROBE_OUTPUT:
        return None
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    checked: dict[str, Any] = {}
    for key in ("IP", "ip", "ip_addr"):
        value = data.get(key)
        if isinstance(value, str) and len(value) <= 64:
            checked[key] = value
    if isinstance(data.get("IsTor"), bool):
        checked["IsTor"] = data["IsTor"]
    return checked


def _fetch_endpoint(url: str) -> dict[str, Any] | None:
    """Fetch a JSON payload from *url*, returning the parsed dict or ``None``.

    Uses stdlib ``urllib.request`` to avoid adding a ``requests`` dependency.
    Returns ``None`` on any network, timeout, or parse error, and also when
    the endpoint answers with valid JSON that is not an object (these are
    third-party services: the payload shape cannot be assumed).

    As root, the fetch runs in a child as ``nobody`` (:mod:`ttp.netprobe`):
    TLS, HTTP and JSON from a third party are kept out of the root process,
    and only four bounded fields come back. ``nobody`` rather than the invoking
    user because it is never in a bypass list, so the probe goes through Tor.
    If the child cannot run - an install under a home directory ``nobody``
    cannot read - there is no answer: as root, the fetch could leave outside
    Tor (a session that exempts root) and would parse third-party data with
    full privileges.
    """
    if os.geteuid() != 0:
        return _fetch_in_process(url)
    try:
        return _fetch_as_nobody(url)
    except OSError as e:
        logger.warning("Could not run the network check unprivileged (%s); no answer.", e)
        return None


def _canonical_ip(value: object) -> str | None:
    """Return a canonical IP string, or ``None`` if *value* is not an address.

    The result is regenerated by :mod:`ipaddress`, never echoed back from the
    reflector, so no Rich markup tag and no control byte can survive this call
    into a console.print() f-string or a terminal.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > 45:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def get_exit_ip() -> str:
    """Fetch the current Tor exit IP, trying multiple endpoints for resilience.

    Uses ``urllib.request`` from the stdlib so we don't need to add
    ``requests`` as a dependency.
    """
    saw_reply = False
    for endpoint in ENDPOINTS:
        data = _fetch_endpoint(endpoint)
        if data is not None:
            saw_reply = True
            # check.torproject.org uses "IP", ipify uses "ip", ifconfig.me uses "ip_addr"
            ip = _canonical_ip(data.get("IP") or data.get("ip") or data.get("ip_addr"))
            if ip is not None:
                return ip
            logger.warning("Endpoint %s returned a value that is not an IP address; ignoring.", endpoint)
    # A reply that is not an address is not the same as no reply: callers
    # branch on NO_ANSWER to report "could not reach any endpoint".
    return MALFORMED_ANSWER if saw_reply else NO_ANSWER


def get_controller() -> Any:  # stem is untyped: a Controller or None
    """Connect to the dedicated ``ttp-tor`` control interface only.

    Uses exclusively ``ControlSocket /run/tor/ttp/control.sock`` so
    bootstrap queries, NEWNYM, and shutdown signals always target TTP's
    isolated instance - never ``tor.service`` or TCP ControlPort.
    Returns an authenticated :class:`stem.control.Controller` or ``None``.
    """
    if Controller is None:
        return None

    if not os.path.exists(_TTP_CONTROL_SOCKET):
        return None

    import stem
    import stem.connection

    try:
        ctrl = Controller.from_socket_file(_TTP_CONTROL_SOCKET)
        try:
            _authenticate(ctrl)
        except BaseException:
            ctrl.close()
            raise
        return ctrl
    except (OSError, stem.SocketError) as e:
        logger.debug("Tor control socket not reachable: %s", e)
        return None
    except stem.connection.AuthenticationFailure as e:
        if not os.path.exists(_TTP_CONTROL_SOCKET):
            # Tor removed its socket between the check above and the handshake: it is exiting.
            logger.debug("Tor control socket went away during authentication: %s", e)
        else:
            logger.error("Tor control socket authentication failed: %s", e)
        return None
    except stem.ControllerError as e:
        logger.warning("Tor controller error: %s", e)
        return None


def wait_for_bootstrap(progress_callback: Optional[Callable[[int], None]] = None, timeout: int = 180) -> bool:
    """Wait for Tor to reach 100% bootstrap status via the control socket.

    Parameters
    ----------
    progress_callback:
        Optional callable that takes an integer (0-100) representing
        the bootstrap percentage.
    """
    # 1. Wait for the control interface to be available (up to 60s).
    controller = None
    bootstrap_conn_timeout = 60
    for _ in range(bootstrap_conn_timeout // 2):
        controller = get_controller()
        if controller is not None:
            break
        time.sleep(2)

    if not controller:
        raise TorError(f"Could not connect to Tor control interface after {bootstrap_conn_timeout}s.")

    # 2. Monitor bootstrap progress.
    import stem

    try:
        with controller:
            for _ in range(timeout):  # Use the provided timeout (default 90)
                status = controller.get_info("status/bootstrap-phase")
                match = re.search(r"PROGRESS=(\d+)", status)
                progress_val = int(match.group(1)) if match else 0

                if progress_callback:
                    progress_callback(progress_val)

                if "PROGRESS=100" in status:
                    return True

                time.sleep(1)

            raise TorError("Tor bootstrap timed out.")
    except (OSError, stem.ControllerError) as e:
        raise TorError(f"Tor control socket communication failed during bootstrap: {e}") from e


def request_new_circuit() -> tuple[bool, str]:
    """Request a new Tor circuit (new exit IP) and wait for it to change.

    Returns
    -------
    tuple[bool, str]
        ``(ip_changed, current_ip)``
    """
    old_ip = get_exit_ip()

    ctrl = get_controller()
    if ctrl is None:
        raise TorError("Cannot connect to Tor control interface. Check that Tor is running.")

    import stem

    try:
        with ctrl:
            ctrl.signal(Signal.NEWNYM)
    except (OSError, stem.ControllerError) as e:
        raise TorError(f"Failed to request new circuit from Tor controller: {e}") from e

    new_ip = old_ip

    # Poll for IP change instead of fixed sleep
    for _ in range(12):  # max ~60s
        time.sleep(5)
        new_ip = get_exit_ip()
        if new_ip != old_ip and new_ip != "unknown":
            return True, new_ip

    return False, new_ip


def graceful_shutdown(timeout: int = 10) -> bool:
    """Send ``SHUTDOWN`` signal to Tor for clean circuit teardown.

    This MUST be called **before** firewall teardown to avoid leaking
    cleartext RST packets on the physical interface.  Tor will close
    all circuits cryptographically, then exit.

    Parameters
    ----------
    timeout:
        Maximum seconds to wait for Tor to finish closing circuits.

    Returns
    -------
    bool
        ``True`` if the shutdown signal was sent successfully.
    """
    if Signal is None:
        return False

    ctrl = get_controller()
    if ctrl is None:
        return False

    import stem

    try:
        with ctrl:
            ctrl.signal(Signal.SHUTDOWN)

        # Wait for Tor to finish closing circuits
        for _ in range(timeout):
            ctrl_check = get_controller()
            if ctrl_check is None:
                return True
            try:
                ctrl_check.close()
            except (OSError, stem.ControllerError):
                pass
            time.sleep(1)
        return True
    except (OSError, stem.ControllerError):
        return False
