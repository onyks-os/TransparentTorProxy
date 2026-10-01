<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

# ADR 0013: Privilege Separation — an Unprivileged CLI and a Privileged Service

## Status

**Proposed** — direction agreed (see *Decisions taken*); not implemented on `main`. Nothing here is implemented on `main`. A minimal
prototype of the recommended option lives on the unmerged branch
`proto/privsep-daemon` to measure feasibility; its findings are in *Prototype*.

## Context

### Where root is today

`ttp` runs entirely as root, under `sudo`, for the whole of every command that
changes state. Since 0.4.11, three things no longer do:

| Process | Runs as | Since |
| :------ | :------ | :---- |
| Tor (`ttp-tor.service`) | its own account, no capabilities, sandboxed | 0.4.11 |
| The watchdog (`ttp-watchdog.service`) | `ttp-watchdog`, `CAP_NET_ADMIN` only, sandboxed | 0.4.9 / 0.4.11 |
| Parsing third-party network answers | `nobody`, in a child process | 0.4.11 |
| Reading `--bridge-file` | the invoking user, in a child process | 0.4.11 |

Everything else - argument parsing, option validation, rule generation, the
orchestration of a session, the terminal UI - runs as root.

### What actually needs privilege

Taken from the code, not from the docs (`grep` of every binary TTP resolves and
every write it makes):

| Operation | Why privileged | Where |
| :-------- | :------------- | :---- |
| Load / flush / destroy the `inet ttp` table, teardown lockdown, socket reset | `CAP_NET_ADMIN` (`nft`) | `firewall/` |
| Bind-mount the resolver over `/etc/resolv.conf`, unmount it | `CAP_SYS_ADMIN` (`mount`, `umount`) | `dns.py` |
| Write `/run/systemd/resolved.conf.d/ttp.conf`, restart resolved, flush its cache | root-owned path; `manage-units` | `dns_resolved.py` |
| Write `ttp-tor.service` and `ttp-watchdog.service` to `/run/systemd/system`, reload, start, stop | root-owned path; `manage-units` | `tor_service.py`, `watchdog/service.py` |
| Write the torrc into `/run/tor/ttp`, prepare Tor's directories | root-owned paths, `chown` | `tor_config.py` |
| Load the SELinux module, label ports | root (`semodule`, `semanage`) | `selinux.py` |
| Flush connection tracking | `CAP_NET_ADMIN` (`conntrack`) | `commands/lifecycle.py` |
| Session lock in `/run/ttp`, stamps in `/var/lib/ttp` | root-owned by design (see audit 2026-09) | `state.py`, `selinux.py` |
| `ttp bypass`: run a command as the caller in a slice TTP exempts | root to place a process in a cgroup as another uid | `commands/admin.py` |

What does **not** need privilege: parsing arguments and bridge files, building the
ruleset and the torrc (both are pure functions), verifying Tor over the network,
reading status, and all of the terminal output.

### Why it matters

1. **Every bug in the non-privileged half is a root bug.** GHSA-wc5v-93m5-3vc6
   (`--bridge-file`) was a file read that had no reason to be root's.
2. **`sudo` is a coarse and leaky interface.** It hands the whole process the
   caller's argv and part of their environment, and "may run `ttp` via sudo" is
   the same grant as "may run `ttp` with any arguments".
3. **Three planned features are impossible without it.** Desktop notifications
   that arrive (a system service cannot reach a user's session bus), a GUI, and
   therefore any Flatpak - a sandboxed app cannot become root, but it can talk
   to a service on the system bus.

## Options

### A. Status quo plus incremental hardening

Keep one root CLI; keep moving individual operations out, as 0.4.11 did.

*For:* no new architecture. *Against:* the root process keeps parsing all input,
`sudo` stays the authorization model, and the three features above stay
impossible. It has a floor, and 0.4.11 is close to it.

### B. A privileged helper per operation, through `pkexec`

The CLI runs unprivileged and calls `pkexec ttp-helper <verb> <args>` for each
privileged step (apply ruleset, mount DNS, start unit...). polkit decides who may
run which verb.

*For:* the smallest root code of all - only the verbs. No daemon. *Against:*
the session is orchestrated by the unprivileged side, so the helper's verbs must
each be safe in isolation and in any order a caller chooses. The ruleset cannot
be passed in (it is the security boundary), so each verb must rebuild what it
applies from typed options anyway. Several authorizations per `start`. Teardown on
a crash needs someone privileged to notice, which is the daemon B tries to avoid.

### C. A D-Bus system service with polkit (recommended)

A small root service, `ttpd`, owns the name `org.onyks.TTP1` on the system bus
and is **started on demand by D-Bus activation** (no process when no session
exists). It exposes a narrow, typed interface; polkit authorizes each method.
The `ttp` CLI - and later a GUI, a notification agent, a Flatpak - are clients.

Interface sketch:

| Method | polkit action | Default |
| :----- | :------------ | :------ |
| `Start(a{sv} options)` | `org.onyks.ttp.session` | `auth_admin_keep` |
| `Stop()` / `Restart(a{sv})` | `org.onyks.ttp.session` | `auth_admin_keep` |
| `Refresh()` | `org.onyks.ttp.refresh` | `auth_admin_keep` |
| `Status() → a{sv}` | none | anyone |
| `Bypass(as argv)` | `org.onyks.ttp.bypass` | `auth_admin` |
| signal `KillswitchEngaged(s reason)` | - | emitted to any listener |

What moves where:

* **Client (unprivileged):** argument parsing, bridge files (read as the user),
  network verification, UX. It sends options, never rules or file contents it
  did not validate.
* **Service (root):** validates the options again from scratch (typed by the bus,
  not parsed from argv), builds the ruleset and torrc itself, and does the
  operations in the table above. The orchestration code of today's `start`/`stop`
  moves here largely unchanged.

*For:*

* Authorization becomes per action (credentials kept for a few minutes for a
  session, asked every time for bypass), instead of all-or-nothing `sudo`.
* No argv or environment from the caller ever reaches the root process; D-Bus
  marshals typed values and tells the service who the caller is.
* The watchdog's killswitch becomes a bus signal: a per-user agent can finally
  show a notification (ROADMAP v0.5.0), and a GUI or Flatpak becomes possible.
* D-Bus activation means no idle daemon.

*Against:*

* The root code does not shrink much - the orchestration stays privileged. The
  gain is in the *input* surface (typed, authenticated) and in authorization,
  not in lines of root code. B wins on that measure.
* New runtime pieces: a D-Bus policy file, polkit actions, an activation file,
  and a Python D-Bus library in the root process.
* A second place a session can be started from (client and service) during the
  transition; `sudo ttp start` must keep working for at least one release.

### D. A systemd unit per session

The CLI writes a validated options file and asks systemd (polkit `manage-units`,
limited to `ttp-session@.service`) to start a root unit that runs the session.

*For:* no D-Bus code of our own. *Against:* passing options through a file in a
root-read location reintroduces the file-trust problem; no way to return
structured results or emit signals; authorization is per unit, not per action.

## Recommendation

**C**, delivered in stages so each stage ships on its own:

1. `ttpd` with `Status()` and `Start/Stop` implemented by calling today's code,
   D-Bus-activated, with polkit actions. The CLI prefers the service when it is
   installed and falls back to the current path. (v0.5.0)
2. The watchdog emits `KillswitchEngaged`; a small per-user agent
   (XDG autostart) turns it into a desktop notification. (v0.5.0)
3. The CLI stops running as root; `sudo ttp` becomes a compatibility shim. (v0.6.0)

Library: **jeepney** — pure Python, no dependencies, packaged on every target
(Debian 13 0.9.0, Ubuntu 24.04 0.8.0, Fedora 44 0.9.0, Arch 0.9.0). The
alternative, dbus-fast, is faster but ships compiled code into a root process
for no benefit at TTP's call rate.

## Decisions taken (2026-09-30 / 2026-10-01)

1. **Option C** - a D-Bus system service with polkit - is accepted as the direction.
2. **Authorization:** administrator authentication, kept for a few minutes
   (`auth_admin_keep`) for start, stop, restart and refresh; `auth_admin` every
   time for bypass. No `ttp` group and no rule that skips authentication: being
   able to stop TTP is being able to turn its protection off, and a group would
   hand that to every process its members run.
3. **Lifetime:** D-Bus activation, exiting when idle. Session state stays in the
   lock file and the killswitch stays with the watchdog, so no root process has
   to outlive a call.
4. **`ttp bypass`:** `Bypass(h pidfd)` - the service, after `auth_admin`, has
   systemd move a process the caller owns into a root-owned exempt slice (see
   the measurements below). It never executes a command for the caller.
5. **GUI:** a separate repository, as a client of the service.
6. **Notifications:** v0.5.0, through the service's `KillswitchEngaged` signal.
7. **CVE** requested for GHSA-wc5v-93m5-3vc6.

## `ttp bypass` without root: measurements (Fedora 44, kernel 6.19, nftables 1.1.6, systemd 259)

An nftables `socket cgroupv2` rule can exempt a cgroup instead of a uid. What
was measured, in a VM:

| Question | Result |
| :--- | :--- |
| Can the rule name a cgroup that does not exist yet? | No: `cgroupv2 path fails: No such file or directory`. The path is resolved when the rule is loaded. |
| What does the rule hold? | The cgroup's numeric id. After `rmdir` the listing shows `level 1 6581` instead of the path. |
| The cgroup is deleted and recreated with the same path | New id; the loaded rule no longer matches it (fails closed: the bypass stops, nothing leaks). Reloading the rule matches again. The listing changes, so the watchdog's fingerprint would also trip. |
| Can a user move their own process inside their delegated subtree? | Yes. A process under `user@1000.service/app.slice/` (where desktop applications run) was moved by its own user to a new cgroup in that subtree. |
| ...from a login session (`session-N.scope`)? | No (`Permission denied`): the common ancestor `user-1000.slice` is root's. |
| Can a user enter a root-owned top-level slice? | No (`Permission denied`). |
| Can root move a user's process into it, and can the user move it back out? | Yes; no (`Permission denied`). Its children inherit the cgroup. |
| systemd `StartTransientUnit` with `PIDFDs` + `Slice=ttpbypass.slice` on a running user process | Accepted; the process (still uid 1000) is in `/ttpbypass.slice/ttp-bypass-<pid>.scope` and its traffic matches the rule; no other user process can join the scope. |
| Does the slice survive its last scope? | Yes: an explicitly started slice stays active with the same cgroup id. |
| Slice naming | A `-` in a slice name means nesting: `ttp-bypass.slice` is created as `ttp.slice/ttp-bypass.slice`. |

Consequences:

- **An exempt cgroup inside the user's own subtree is self-service bypass.**
  Any process of that user - malware included - can move itself there without
  asking anyone. That option (the "user slice") is rejected.
- **A root-owned slice, filled by the service, holds.** `ttpd` would expose
  `Bypass(h pidfd)`: the caller passes a pidfd of a process it owns, polkit
  requires `auth_admin`, the service checks the pidfd's owner and hands the same
  pidfd to systemd (`StartTransientUnit`, `PIDFDs`), so there is no PID-reuse
  race. The service never executes anything; the process already runs as the
  user. The client side of `ttp bypass <cmd>` starts the command stopped (or
  blocked on a pipe), gets it moved, then lets it run.
- `PIDFDs` for scopes needs systemd 255 or later (NEWS, "CHANGES WITH 255";
  Ubuntu 24.04 ships 255, Debian 13 and Fedora are newer, so all targets have
  it); the slice must be started before the ruleset is loaded and kept for the
  whole session.

## Prototype

Branch `proto/privsep-daemon` (local, unmerged): `ttp/ttpd.py` (~110 lines of
code, jeepney) exposing `Status()`, `ApplyRuleset(a{sv})` and `DestroyRuleset()`,
plus four installed files - a D-Bus policy, an activation file, a `Type=dbus`
unit and a polkit action - and a polkit rule for a `ttp` group. Exercised on
2026-09-30 in a Fedora 44 VM, SELinux enforcing, by unprivileged users through
`busctl`:

| Scenario | Result |
| :------- | :----- |
| `Status()` by any user, service not running | D-Bus starts `ttpd`, which answers (`ruleset_loaded: false`) |
| `ApplyRuleset` by a user outside the `ttp` group, no auth agent | `Access denied`; no table loaded |
| `ApplyRuleset` by a member of `ttp` | `inet ttp` loaded; `Status()` then reports it |
| `tor_user=root`, port 80, a non-existent user, a wrongly typed value | each refused with a specific error, before any privileged action |
| `DestroyRuleset` by a member | table removed |
| An undeclared method (`RunShell`) | refused |
| polkit not running | refused with a distinct error (fail closed) |
| SELinux AVC denials during all of the above | none |

What it found, which a design document alone would not have:

1. **jeepney's `send_and_get_reply` discards every other incoming message**
   while it waits. Asking polkit on the serving connection, or waiting for the
   `RequestName` reply, silently dropped the call that caused the activation
   (the first caller timed out). The service needs a separate connection for
   polkit and must queue what arrives during start-up.
2. **jeepney does not write the serial it assigns back into the message**, so a
   reply cannot be matched by `message.header.serial`; the serial must be taken
   from the connection explicitly.
3. **polkit is not installed on Fedora's cloud image.** It must become a declared
   dependency of the packages, and the service must refuse, not allow, when it is
   absent - which the prototype does.
4. **Authorization by group works with a stock polkit JavaScript rule**
   (open question 1), without touching sudoers. Decision 2 then dropped the
   group, and the rule with it; the prototype's other results do not depend on
   it.

Not measured yet: an interactive authentication agent (`auth_admin_keep` with a
desktop prompt), Debian and Ubuntu (package names, polkit versions), and the
watchdog signal. None of these changes the recommendation.

## References

* GHSA-wc5v-93m5-3vc6 — `--bridge-file` read as root.
* ADR 0003 (watchdog), ADR 0010 (watchdog FSM) — the killswitch whose
  announcement needs this.
* ROADMAP v0.5.0 — desktop notifications.
