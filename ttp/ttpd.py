# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""PROTOTYPE for ADR 0013 - not wired into the CLI, not shipped.

A minimal privileged service on the system bus: ``org.onyks.TTP1`` with
``Status()``, ``ApplyRuleset(a{sv})`` and ``DestroyRuleset()``. It exists to
measure one thing: whether an unprivileged caller can drive TTP's firewall
through D-Bus with polkit deciding who may, and what that costs in code and in
moving parts. Started by D-Bus activation (``ttpd.service``, Type=dbus).

Options arrive typed by the bus (never as argv or environment) and are
validated again here; the ruleset is built here from them, never accepted from
the caller.
"""

from __future__ import annotations

import logging
import pwd
import sys
from typing import Any

from jeepney import DBusAddress, HeaderFields, MessageType, new_error, new_method_call, new_method_return
from jeepney.bus_messages import message_bus
from jeepney.io.blocking import DBusConnection, open_dbus_connection

logger = logging.getLogger("ttp")

BUS_NAME = "org.onyks.TTP1"
OBJECT_PATH = "/org/onyks/TTP1"
INTERFACE = "org.onyks.TTP1"
ACTION_SESSION = "org.onyks.ttp.session"

_POLKIT = DBusAddress(
    "/org/freedesktop/PolicyKit1/Authority",
    bus_name="org.freedesktop.PolicyKit1",
    interface="org.freedesktop.PolicyKit1.Authority",
)
_ALLOW_USER_INTERACTION = 0x1


class Refused(Exception):
    """A call that must be answered with a D-Bus error, not a crash."""

    def __init__(self, name: str, text: str) -> None:
        super().__init__(text)
        self.name = name


def authorized(polkit_conn: DBusConnection, sender: str, action: str) -> bool:
    """Ask polkit whether the bus peer *sender* may perform *action*.

    On its own connection: jeepney's send_and_get_reply discards every message
    that is not the awaited reply, so asking polkit on the serving connection
    would silently drop calls that arrive meanwhile. Without polkit on the bus
    the answer is an error, and the call is refused (fail closed) with a
    distinct message.
    """
    subject = ("system-bus-name", {"name": ("s", sender)})
    call = new_method_call(
        _POLKIT, "CheckAuthorization", "(sa{sv})sa{ss}us", (subject, action, {}, _ALLOW_USER_INTERACTION, "")
    )
    reply = polkit_conn.send_and_get_reply(call, timeout=120)
    if reply.header.message_type is MessageType.error:
        raise Refused(
            "org.onyks.TTP1.Error.NoPolkit",
            f"polkit could not decide ({reply.header.fields.get(HeaderFields.error_name)}); refusing",
        )
    (is_authorized, _is_challenge, _details) = reply.body[0]
    return bool(is_authorized)


def _port(options: dict[str, tuple[str, Any]], key: str, default: int) -> int:
    signature, value = options.get(key, ("u", default))
    if signature not in ("q", "u", "i") or not isinstance(value, int) or not 1024 <= value <= 65535:
        raise Refused("org.onyks.TTP1.Error.InvalidArgs", f"{key} must be a port in 1024-65535")
    return value


def _tor_user(options: dict[str, tuple[str, Any]]) -> str:
    signature, value = options.get("tor_user", ("s", ""))
    if signature != "s" or not isinstance(value, str) or not value or len(value) > 32:
        raise Refused("org.onyks.TTP1.Error.InvalidArgs", "tor_user must be an account name")
    try:
        entry = pwd.getpwnam(value)
    except KeyError:
        raise Refused("org.onyks.TTP1.Error.InvalidArgs", "tor_user does not exist") from None
    if entry.pw_uid == 0:
        raise Refused("org.onyks.TTP1.Error.InvalidArgs", "tor_user must not be root")
    return value


def handle(polkit_conn: DBusConnection, msg: Any) -> Any:
    """Answer one method call. Returns the reply message."""
    member = msg.header.fields.get(HeaderFields.member)
    sender = msg.header.fields.get(HeaderFields.sender, "")
    from ttp import firewall

    try:
        if member == "Status":
            active = firewall.read_table_listing() is not None
            return new_method_return(msg, "a{sv}", ({"ruleset_loaded": ("b", active)},))
        if member in ("ApplyRuleset", "DestroyRuleset"):
            if not authorized(polkit_conn, sender, ACTION_SESSION):
                raise Refused("org.freedesktop.DBus.Error.AccessDenied", f"not authorized for {ACTION_SESSION}")
            if member == "DestroyRuleset":
                firewall.destroy_rules()
                return new_method_return(msg)
            (options,) = msg.body
            firewall.apply_rules(
                _tor_user(options),
                transport_port=_port(options, "transport_port", 9041),
                dns_port=_port(options, "dns_port", 9054),
            )
            return new_method_return(msg)
        raise Refused("org.freedesktop.DBus.Error.UnknownMethod", f"no method {member}")
    except Refused as e:
        return new_error(msg, e.name, "s", (str(e),))
    except Exception as e:  # a prototype must answer, not die
        logger.exception("ttpd: %s failed", member)
        return new_error(msg, "org.onyks.TTP1.Error.Failed", "s", (f"{member} failed: {type(e).__name__}",))


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    conn = open_dbus_connection(bus="SYSTEM")
    polkit_conn = open_dbus_connection(bus="SYSTEM")
    # Under D-Bus activation the call that caused the activation is queued for
    # us as soon as we own the name - possibly before the RequestName reply is
    # read. Keep every other message instead of discarding it, as
    # send_and_get_reply would: the first caller's request is among them.
    # jeepney assigns a serial when sending and does not write it back into the
    # message, so take one from the connection's own counter explicitly.
    serial = next(conn.outgoing_serial)
    conn.send(message_bus.RequestName(BUS_NAME), serial=serial)
    pending: list[Any] = []
    while True:
        msg = conn.receive()
        if msg.header.fields.get(HeaderFields.reply_serial) == serial:
            break
        pending.append(msg)
    if msg.header.message_type is MessageType.error or msg.body[0] != 1:  # PRIMARY_OWNER
        logger.error("ttpd: could not own %s", BUS_NAME)
        return 1
    logger.info("ttpd: serving %s", BUS_NAME)
    while True:
        msg = pending.pop(0) if pending else conn.receive()
        if msg.header.message_type is not MessageType.method_call:
            continue
        if msg.header.fields.get(HeaderFields.interface) not in (INTERFACE, None):
            continue
        conn.send(handle(polkit_conn, msg))


if __name__ == "__main__":
    sys.exit(main())
