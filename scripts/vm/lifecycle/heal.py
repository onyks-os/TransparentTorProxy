#!/usr/bin/env python3
# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT
"""The watchdog heals Tor as the native package installs it.

The other VM scenarios install TTP with pip, where no ttp-watchdog account
exists and the watchdog runs as root. Every native package creates that
account, so the packaged watchdog restarts ttp-tor.service as ttp-watchdog,
which systemd allows only through polkit (50-ttp-watchdog.rules, read by
polkitd). Up to 0.5.1 no package depended on polkit: without polkitd the restart
is refused and the watchdog trips the emergency killswitch. The chaos sweep
counts a killswitch as contained, so it cannot see this.

    VM_WORK=/path/to/dir [VM_IMAGE_CACHE=image.qcow2] \\
        python3 scripts/vm/lifecycle/heal.py packaging/transparent-tor-proxy_*.deb

1. Install the .deb with apt (its dependencies included), start a session with
   the watchdog, and require the watchdog unit to run as ttp-watchdog.
2. Stop ttp-tor. Pass when the watchdog restarted it and no killswitch is in
   place, and when the watchdog's journal records the heal at INFO.
3. Control: mask polkit and stop ttp-tor again. The killswitch must engage and
   the watchdog must log the refused restart. Otherwise step 2 could not have
   failed, and the run is void.

Writes results.txt and heal-*.log into $VM_WORK. Debian guest only; no root.
"""

from __future__ import annotations

import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from scenario import Scenario, log, scenario

# Lines of ttp/watchdog/supervisor.py and integrity.py. The confined watchdog
# cannot open root's log file; its journal is the only place they appear.
HEALING = "Initiating auto-healing for failed component 'tor'"
REFUSED = "Failed to restart Tor service"
UNHEALED = "Local integrity failure in tor"
HEALED = "Watchdog: Restarted Tor service successfully."
#: One check interval (15 s) plus the restart, with room for a slow runner.
REACTION = 90


class Void(Exception):
    """The run cannot go on; the message is the failed check."""


class Heal:
    def __init__(self, s: Scenario) -> None:
        self.s, self.m = s, s.m

    def killswitch(self) -> bool:
        return "chain filter_input" in self.m.execute("nft list table inet ttp 2>/dev/null")[1]

    def tor_active(self) -> bool:
        return self.m.execute("systemctl is-active ttp-tor")[1].strip() == "active"

    def journal(self, unit: str, options: str = "") -> list[str]:
        return self.m.execute(f"journalctl -u {unit} {options} -o cat --no-pager")[1].splitlines()

    def said(self, text: str) -> bool:
        return any(text in line for line in self.journal("ttp-watchdog"))

    def tor_starts(self) -> int:
        return sum(line.startswith("Started ttp-tor.service") for line in self.journal("ttp-tor"))

    def until(self, condition: Callable[[], bool], timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if condition():
                return True
            time.sleep(3)
        return False

    def collect(self) -> None:
        for name, units in (("watchdog", "-u ttp-watchdog"), ("tor", "-u ttp-tor -u polkit")):
            (self.s.work / f"heal-{name}.log").write_text(self.m.execute(f"journalctl {units} --no-pager")[1])

    # -------------------------------------------------------------------- steps

    def session(self) -> None:
        """A packaged session whose watchdog runs as ttp-watchdog, or this would not test polkit."""
        check = self.s.check
        polkitd = "/usr/lib/polkit-1/polkitd"
        present = self.m.execute(f"test -x {polkitd}")[0] == 0
        check("polkitd installed with the package", present, polkitd if present else "absent")
        if not present:
            raise Void
        status, out = self.m.execute("sudo ttp start --bootstrap-timeout 300 2>&1", timeout=600)
        (self.s.work / "heal-start.log").write_text(out)
        if status != 0:
            check("session started", False, f"ttp start exited {status}; see heal-start.log")
            raise Void
        active = self.until(lambda: self.m.execute("systemctl is-active --quiet ttp-watchdog")[0] == 0, 60)
        user = self.m.succeed("systemctl show ttp-watchdog -p User --value").strip()
        check(
            "watchdog runs as ttp-watchdog",
            active and user == "ttp-watchdog",
            f"active={active}, User={user or 'root'}",
        )
        if not active or user != "ttp-watchdog":
            raise Void

    def heals(self) -> None:
        """A Tor stop the watchdog must heal, with no killswitch then or at the next check."""
        name = "watchdog heals a stopped Tor"
        before = self.tor_starts()
        self.m.succeed("systemctl stop ttp-tor")
        log(f"ttp-tor stopped (started {before} times so far); waiting for the watchdog")
        tripped = False

        def settled() -> bool:
            nonlocal tripped
            if self.said(HEALING) and self.tor_starts() > before and self.tor_active():
                return True
            tripped = self.killswitch()
            return tripped

        problem = ""
        if not self.until(settled, REACTION):
            problem = f"no heal and restart within {REACTION} s"
        elif tripped:
            problem = "killswitch engaged instead"
        else:
            time.sleep(20)  # past the next 15 s check, which re-evaluates the healed session
            if self.killswitch():
                problem = "restarted, then the killswitch engaged"
            elif self.said(REFUSED) or self.said(UNHEALED):
                problem = "Tor is up, but the watchdog logged a failed heal"
            elif not self.tor_active():
                problem = "ttp-tor went down again"
        self.s.check(name, not problem, problem or "ttp-tor restarted by ttp-watchdog, no killswitch")
        if problem:
            raise Void
        # Up to 0.5.1 the confined watchdog logged nothing below WARNING, this line included.
        at_info = HEALED in self.journal("ttp-watchdog", "-p info..info")
        self.s.check("the heal is in the journal at INFO", at_info, HEALED if at_info else f"no INFO line '{HEALED}'")

    def refused(self) -> None:
        """Control: the same fault without polkit must end in the killswitch."""
        self.m.succeed("systemctl mask --now polkit.service && systemctl stop ttp-tor")
        log("polkit masked and ttp-tor stopped again; waiting for the killswitch")
        engaged = self.until(self.killswitch, REACTION)
        refused = self.said(REFUSED)
        self.s.check(
            "control: without polkit the heal is refused",
            engaged and refused,
            f"killswitch engaged={engaged}, restart refused={refused}; without both, the check above proves nothing",
        )


def main() -> int:
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_file():
        sys.exit("usage: heal.py PACKAGE.deb")
    work = Path(os.environ["VM_WORK"]).resolve()
    cache = os.environ.get("VM_IMAGE_CACHE")
    with scenario("heal", work, cache=Path(cache) if cache else None, package=Path(sys.argv[1]).resolve()) as s:
        heal = Heal(s)
        try:
            heal.session()
            heal.heals()
            heal.refused()
        except Void:
            pass  # its check already failed
        finally:
            heal.collect()
    return 1 if s.failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
