# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Watchdog & Killswitch Module - Proactive Session Integrity & Auto-Healing."""

# The submodules (alerts, integrity, service, ...) are reachable as attributes
# once imported below; tests patch them by their own path.
from ttp.watchdog.alerts import (
    _sanitize_alert_text,
    trigger_emergency_killswitch,
)
from ttp.watchdog.integrity import (
    attempt_auto_healing,
    check_system_integrity,
)
from ttp.watchdog.service import (
    WATCHDOG_SERVICE_NAME,
    WATCHDOG_SERVICE_PATH,
    _write_watchdog_service_unit,
    start_watchdog,
    stop_watchdog,
)
from ttp.watchdog.supervisor import run_supervisor

__all__ = [
    "WATCHDOG_SERVICE_NAME",
    "WATCHDOG_SERVICE_PATH",
    "_sanitize_alert_text",
    "_write_watchdog_service_unit",
    "attempt_auto_healing",
    "check_system_integrity",
    "run_supervisor",
    "start_watchdog",
    "stop_watchdog",
    "trigger_emergency_killswitch",
]
