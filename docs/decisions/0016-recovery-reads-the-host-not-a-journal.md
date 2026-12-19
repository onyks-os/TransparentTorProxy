<!-- Copyright (c) 2026 onyks-os; SPDX-License-Identifier: MIT -->

# ADR 0016: Recovery reads the host, not a journal of changes

## Status

Accepted by the maintainer, 2026-12-19.

## Context

A start can stop halfway: an error, Ctrl-C, SIGKILL, a power loss. Something
must then give the host back exactly as it was, without leaving it in
cleartext while part of the session is still in place.

Other tools keep a transactional record. AnonSurf 6 saves the state it
replaces and restores it from `anonsurf-recovery.service`, ordered before its
main unit. A write-ahead journal (record each change before making it, undo
the list in reverse) is the general form.

TTP is in a different position, because of what it changes:

| What TTP changes | Where | Owned by TTP | Survives a reboot |
| :--- | :--- | :--- | :--- |
| nftables tables `inet ttp`, `inet ttp_vpn` | kernel | yes | no |
| DNS overlay: a bind mount over `/etc/resolv.conf`; the file underneath is not written | kernel mount table | yes | no |
| systemd-resolved drop-in `ttp.conf` | `/run/systemd/resolved.conf.d` | yes | no |
| `ttp-tor`, `ttp-watchdog`, `ttp-notify` units | `/run/systemd/system` | yes | no |
| Session record, torrc, logs | `/run/ttp`, `/run/tor/ttp` | yes | no |

TTP edits no object that belongs to someone else, and everything it creates
lives in volatile memory (ADR 0001, ADR 0002).

## Decision

We decided not to keep a journal of changes. Recovery derives what to remove
from the host itself:

- **A failing start undoes its own changes** at the point of failure, in
  reverse order, before it exits (`_undo_rules_and_tor`, `dns.restore_dns` in
  `ttp/commands/start.py`). An interrupted start does the same
  (`finish_interrupted_start` in `ttp/commands/lifecycle.py`). #321 makes this
  a single ordered apply path with rollback, with traffic blocked throughout.
- **`ttp stop --restore-only`** is the manual recovery for what a crash left
  behind. It does not trust the session record, which may be missing or
  corrupt. It looks for each TTP-owned object above and removes the ones it
  finds (`restore_without_session`). Running it twice is harmless.
- **A reboot removes everything**, because nothing above survives one. No
  recovery unit is needed at boot.
- **Retained on purpose**: a VPN guard (ADR 0015) and a latched emergency
  killswitch (ADR 0013) stay in place until the user asks, so that the host
  remains closed rather than in cleartext.

This holds as long as TTP keeps changing only objects it owns. A change to
something TTP does not own, such as a mode, a file or a setting of the host,
must be undone exactly. It needs this ADR revisited, not an exception in
code. #346 is such a case: TTP changed the mode of a pre-existing
`/run/systemd/resolved.conf.d`.

### Alternatives Considered

| Alternative | Why it was rejected |
| :---------- | :------------------ |
| Write-ahead journal of changes, undone in reverse | It is more exact only for changes to objects TTP does not own, and there are none. The journal can itself be lost or corrupt in the crash it is meant to survive, so a host-derived fallback would still be needed: two mechanisms instead of one. |
| Recovery unit at boot, like `anonsurf-recovery.service` | Nothing TTP changes survives a reboot, so there is nothing for it to restore. |
| Snapshot and restore host configuration (resolv.conf contents, per-link DNS) | It would write host files that TTP otherwise never touches, and a stale snapshot would overwrite later changes. The 0.5.x emergency script did this (`nameserver 1.1.1.1`) and was corrected in #291. |

## Consequences

* **Pros**:
  * One recovery mechanism, valid with or without a session record.
  * The host's own files are never rewritten, so there is no stale state to
    restore over newer changes.
* **Cons**:
  * The invariant "TTP changes only objects it owns" has to be kept by review
    and tests, and a violation is silent until found (#346).
  * Restarting systemd-resolved is a brief interruption of name resolution.
    It was observed to keep per-link DNS from NetworkManager and from
    `resolvectl` (#346).
* **Neutral / follow-up work**:
  * #347: a failed start says whether anything remains and what.
  * #321: one ordered apply path with rollback.

## References

* ADR 0001 (volatile core), ADR 0002 (DNS overlay), ADR 0013 (emergency
  retention), ADR 0015 (VPN guard).
* #291 (emergency script aligned with `--restore-only`), #321, #346, #347.
* AnonSurf: `sys-units/anonsurf-recovery.service` in ParrotSec/anonsurf.

## Verified by

**integration**: `tests/test_integration.py::test_a_killed_start_stays_closed_until_restore_only_gives_the_host_back`
**integration**: `tests/test_integration.py::test_the_emergency_script_gives_the_host_back_without_ttp`
**unit**: `tests/test_cli_start.py::test_a_start_interrupted_before_its_session_is_recorded_is_undone`
