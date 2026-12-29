<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

# TTP - Technical Architecture & Design

Python 3.12 or later, on any systemd-based Linux distribution (Debian, Ubuntu, Fedora, Arch and others).

---

## Table of Contents

1. [Project Goal](#1-project-goal)
2. [Module Architecture](#2-module-architecture)
3. [Module Details](#3-module-details)
4. [Command Line Interface](#4-command-line-interface)
5. [Dependencies](#5-dependencies)
6. [Project Structure](#6-project-structure)
7. [Branding & Assets](#7-branding--assets)
8. [Deployment & Installation Logic](#8-deployment--installation-logic)
9. [Packaging Pipeline](#9-packaging-pipeline)
10. [Development and Test Environment](#10-development-and-test-environment)
11. [Unit Tests - Specifications](#11-unit-tests--specifications)

**Related documents:**

* [interfaces.md](interfaces.md) — Full CLI, Tor, and system interface reference (OSPS-SA-02.01)
* [security-assessment.md](security-assessment.md) — STRIDE threat model and risk assessment (OSPS-SA-03.01)

---

## 1. Project Goal

**TTP (Transparent Tor Proxy)** is a CLI tool for Linux that intercepts all outgoing network traffic from a user and forces it through the Tor network, without requiring per-application manual configuration.

TTP is designed to:

* Work on any modern Linux distribution with systemd and nftables.
* **Fail closed**: after a crash or a failed step, traffic is routed through
  Tor or blocked until `ttp stop` releases it.
* Be readable and maintainable.
* Be distributable as native system packages (`.deb`, `.rpm`, `PKGBUILD`).

---

## 2. Module Architecture

The project is divided into independent Python modules. Each module has a single responsibility and can be tested in isolation.

| Module           | Area             | Responsibility                                                                   |
| :--------------- | :--------------- | :------------------------------------------------------------------------------- |
| `tor_detect.py`  | **Detection**    | Checks Tor presence, status, config, user, and SELinux state.                    |
| `tor_config.py`  | **Configuration**| Generates volatile `torrc` and manages Pluggable Transport mapping constants.     |
| `tor_service.py` | **Service**      | Manages volatile `systemd` ttp-tor service unit generation and lifecycle control. |
| `tor_install.py` | **Readiness**    | Verifies Tor readiness, enforces strict No Auto-Install policy, re-exports API. |
| `firewall/`      | **Firewall**     | Package generating and applying `nftables` rules (`builder`, `runner`, `emergency`). |
| `dns.py`         | **DNS**          | Manages DNS via Kernel-level `mount --bind` overlay.                             |
| `dns_resolved.py`| **DNS**          | Manages systemd-resolved DNS redirection and caching drop-in configs.            |
| `dns_policy.py` | **DNS preflight** | Distinguishes inherited DNSSEC from explicit interface requirements before network changes. |
| `state.py`       | **State**        | Manages volatile lock file in `/run/ttp` and recovery logic (volatile).          |
| `ux.py`          | **UX**           | Manages one-time user engagement flags and persistent sentinels (persistent).    |
| `tor_control.py` | **Control**      | Encapsulates Tor interaction (Stem, Bootstrap, IP Check).                        |
| `system_info.py` | **Diagnostic**   | Gathers system state (torrc, rules, logs, OS detection) for debugging.           |
| `selinux.py`     | **SELinux**      | Compiles, installs and removes the SELinux policy module; checks port labels without changing them. |
| `apparmor.py`    | **AppArmor**     | Loads the `ttp-tor` profile and verifies that Tor runs confined by it. |
| `vpn.py` / `vpn_guard.py` | **VPN** | Checks the required WireGuard path and installs its independent guard table. |
| `netprobe.py` / `probe.py` | **Verification** | Ask an outside service whether traffic exits through Tor, from an unprivileged process. |
| `session_report.py` / `monitor.py` / `evidence.py` | **Observation** | Collect and show what is known about the session, without network requests. |
| `session_safety.py` / `runtime_records.py` | **Containment** | Emergency latch and the bounded records the watchdog publishes. |
| `settings.py`    | **Settings**     | Validates `/etc/ttp/ttp.conf`. |
| `notifications/` | **Notifications** | Optional desktop delivery through an unprivileged agent. |
| `remote_session.py` | **Preflight** | Refuses a start that would cut the SSH session it runs in. |
| `virtual_addresses.py` | **Tor names** | The address ranges reserved for onion names. |
| `redact.py`      | **Privacy**      | Removes bridge addresses from `ttp diagnose` and from Tor messages TTP quotes. |
| `watchdog/`      | **Watchdog**     | Session watchdog: checks (`integrity.py`), event subscriptions (`subscriptions.py`), service configuration (`service.py`), the supervision loop (`supervisor.py`) and the emergency request (`alerts.py`). |
| `cli.py` / `commands/` | **Interface**    | Typer entry point orchestrator (`cli.py`) and command modules (`start`, `stop`, etc.). |

### 2.1 Execution Flow - `start`

1. **cli**: Verifies root execution.
2. **state**: Refuses to start over any recorded session and verifies `tmpfs` free space (**pre-flight check**).
3. **detect**: Verifies Tor installation and config.
4. **install**: Checks Tor readiness via `tor_install.py`. Enforces strict **No Auto-Install policy** (if Tor or required Pluggable Transports are missing, displays distro package guidance and official doc URLs, then exits with code 1 before any network change). Performs **SELinux optimization** on Fedora.
5. **firewall**: Generates and atomically applies rules in isolated `inet ttp` table via `ttp/firewall/`.
6. **dns**: Clears any stale overlays (idempotency guard), then modifies active interface DNS using `mount --bind` overlay on `/etc/resolv.conf`.
7. **state**: Initializes volatile runtime in `/run/ttp` and writes lock file.
8. **watchdog**: Starts the volatile systemd watchdog service (`ttp-watchdog.service`), unless `--no-watchdog`, and waits for its first healthy observation.
9. **cli**: Waits for Tor to connect, through its control socket.
10. **verification**: Verifies Tor from a non-exempt process; a valid negative answer requests containment.
11. **cli**: Returns to the prompt.

### 2.1.1 BYOD Execution Flow - `start --external-daemon`

When started in Bring Your Own Daemon (BYOD) mode, TTP delegates Tor lifecycle management to the host OS and focuses strictly on routing/firewall interception:

1. **cli**: Turns the watchdog off and says so; refuses an explicit `--watchdog`.
2. **cli**: Performs **Passive Health Checks** to verify the external Tor daemon is listening on target TCP/UDP ports.
3. **cli**: Resolves the Tor process owner's numeric UID using a hierarchical resolution strategy:
   * Override via `--tor-uid`.
   * Parsing `/proc/net/tcp` and `/proc/net/tcp6` for socket owner of `transport_port` with state `0A` (TCP_LISTEN).
   * Checking for system users `tor` or `debian-tor` in `/etc/passwd`.
4. **firewall**: Generates and atomically applies rules using the resolved Tor UID via `ttp/firewall/`.
5. **dns**: Clears any stale overlays, then modifies active interface DNS using `mount --bind` overlay on `/etc/resolv.conf`.
6. **state**: Writes lock file storing `external_daemon=True`.
7. **cli**: Verifies Tor routing using local endpoints.

### 2.2 Execution Flow - `stop` / crash

> [!NOTE]  
> **Normal:** `ttp stop` -> publishes explicit stopping intent -> stops the watchdog service (if active) -> resolves Tor UID -> applies **Teardown Lockdown** (injects temporary drop rule at the top of the firewall output filter chain) -> graceful Tor `SHUTDOWN` (skipped in BYOD mode) -> stops the Tor service (skipped in BYOD mode) -> applies **Active Socket Slaughter** (injects counter reject and TCP Reset rules at the top of the output chain) -> waits for a 300ms micro-delay (allowing pending local connections to abort) -> **closes redirected connections** (destroys every TCP socket whose connection conntrack shows was redirected to the TransPort, then verifies none remains; otherwise exits 8 and keeps rules, DNS and lock) -> flushes Netfilter connection tracking table via `conntrack -F` -> restores firewall/DNS (flushing and deleting `inet ttp` table) -> deletes lock. This zero-leak sequence prevents any cleartext traffic from escaping while the proxy is shutting down.
>
> [!TIP]
> **Emergency Restore:** `ttp stop --restore-only` bypasses session checks and forces network cleanup. Useful if TTP crashed and the lock file was lost.
>
> [!WARNING]
> **Crash (SIGTERM/SIGINT):** Signal handler ensures restoration before shutdown.
>
> [!IMPORTANT]
> **Worst-case (kill -9):** The rules and DNS overlay stay, fail-closed; `sudo ttp stop` (or `--restore-only`) removes them.
>
> [!IMPORTANT]
> **Interrupted stop (contract):** a `ttp stop` interrupted after any of its phases (lockdown, Tor, sockets, release, DNS) promises four things. It does not exit 0. `ttp check` claims no protection afterwards: the session is not verified through Tor and the command exits non-zero. Until the rules are released, the `inet ttp` table stays and the host stays contained. Running `ttp stop` again completes and leaves no table, no DNS overlay, no managed Tor and no session record. No frame of a live application socket reaches the wire in cleartext at any point. Anything else an interrupted stop leaves, such as a stopped Tor or a remaining lock, is unspecified; the second stop clears it. The *Teardown with live sockets* VM job (`scripts/vm/lifecycle/teardown.py`) checks every clause after each phase.

### 2.3 Flow - `refresh`

Sends `NEWNYM` signal via Stem. Tor changes circuits. Traffic flows normally during the switch.

---

## 3. Module Details

### 3.1 `tor_detect.py`

Module functionality:

* Installed? (`shutil.which`)
* Running? (`pgrep -x tor`)
* Configured? (Checks `TransPort`, `DNSPort`, `ControlSocket`)
* User? (Live inspection `ps -eo user:32,comm` -> `/etc/passwd` -> fallback)
* SELinux? (Checks if OS is Fedora-family and if SELinux is `Enforcing`)
* **Firewalld?** (Detects if `firewalld` is active to warn about potential `nftables` conflicts).

### 3.2 `tor_install.py` / `tor_config.py` / `tor_service.py`

Orchestrates Tor readiness and native systemd service configuration. Enforces a strict **No Auto-Install policy**: TTP names the packages to install and never installs them.

1. **`tor_install.py`**: Verifies Tor presence and required Pluggable Transport binaries. If missing, displays distro package guidance (`apt`, `dnf`, `pacman`, `zypper`), official Tor Project documentation links, and exits with status code `1`.
2. **SELinux Optimization**: If on Fedora and enforcing, compiles the custom SELinux policy on-the-fly via `selinux.py`. The policy source (`.te`) is stored as an internal package resource and accessed via `importlib.resources`.
3. **`tor_config.py`**: Generates a volatile `torrc` in `/run/tor/ttp/torrc`, appending `UseBridges 1`, `ClientTransportPlugin` executable paths, and target `Bridge` lines if configured.
4. **`tor_service.py`**: Writes a dedicated `ttp-tor.service` unit to `/run/systemd/system/` (volatile, evaporates on reboot) and manages start/stop/reload calls via `systemctl`. The unit is `Type=notify`: Tor signals readiness through `sd_notify` when run with `--RunAsDaemon 0`, so `systemctl restart` blocks until the daemon is actually up and fails otherwise. A `Type=simple` unit reports success at fork, which meant a Tor that died while parsing its config was indistinguishable from one that started — the session was then built on a daemon that was not there, and the failure surfaced 60s later as a bootstrap stuck at 0%. When the start does fail, the last lines of the unit's journal are quoted into the raised `TorError`: `systemctl` reports only that the job failed, while Tor's own log names the cause.

### 3.3 `firewall/` Package

Generates rules applied atomically via `nft -f` into the dedicated `inet ttp` table. Structured into a specialized package:

* `builder.py`: Pure ruleset string generator (`_build_ruleset`, `_has_cgroup_bypass_support`).
* `runner.py`: Low-level `nft` execution engine (`apply_rules`, `destroy_rules`, temporary ruleset file management).
* `emergency.py`: Lockdown and killswitch mechanisms (`apply_teardown_lockdown`, `apply_active_socket_slaughter`, `apply_emergency_killswitch`).

**Design principles:**

1. **Stateless Logic**: No system-wide rule backups are performed. All modifications are isolated to the `ttp` table.
2. **Table Cleanup**: Restoration flushes `inet ttp`, then removes it with `nft delete table inet ttp` for compatibility with older nftables versions. If deletion reports an error, an existence check distinguishes an already absent table from failed cleanup.
3. **Multi-Chain Architecture**: A NAT hook (`output`) handles redirection to Tor ports (the `prerouting` NAT chain is kept for a future gateway mode and has no effect today; see [interfaces](interfaces.md)); a filter hook (`filter_out`) implements the Kill-Switch, rejecting everything that is not explicitly allowed.
4. **Named Counters**: The DNS and TCP redirects, the DoT, DoH and un-redirected DNS rejects and the catch-all reject each carry a named nftables counter, read back through `firewall.read_counters()`. They answer questions the ruleset's *shape* cannot: aggregate redirect activity, and whether a rule that should be unreachable ever fired. `ttp status` surfaces the catch-all count, calibrated DNS/UDP leak tests use independent per-flow capture instead of these aggregate counters, and the watchdog treats a DoH, DoT or un-redirected DNS count that has risen since its previous check as an integrity failure (see ADR 0012 for why those rules are unreachable in normal operation). It compares against the previous reading rather than zero because the counters are cumulative: one matched packet would otherwise fail every later check, the re-check after healing included. A counter that cannot be read is reported as *absent*, never as `0`.
5. **Split Tunneling**: UIDs/GIDs are resolved via Python's `pwd`/`grp` libraries and injected as `meta skuid`/`meta skgid` rules — no shell interpolation.
6. **Emergency Killswitch**: `apply_emergency_killswitch()` replaces the table, in one transaction, with a minimal drop-all configuration (loopback exempt). The watchdog applies it on any firewall or DNS integrity failure, or when a Tor restart does not hold, and then holds it until `ttp stop` (see §3.9).
7. **Teardown Lockdown**: `apply_teardown_lockdown(tor_uid)` inserts a drop rule at the top of the `filter_out` chain to block all outbound traffic except loopback and the Tor UID. This prevents leaks during graceful circuit closing and Tor daemon termination.
8. **Active Socket Slaughter**: `apply_active_socket_slaughter()` injects temporary TCP Reset and standard reject rules in `filter_out` to actively terminate pending local sockets (causing ECONNREFUSED/RST) before lowering the firewall. It only affects sockets that transmit during its 300 ms window.
9. **Redirected Socket Closure**: `close_redirected_sockets(transport_port)` (`ttp/firewall/redirected.py`) enumerates conntrack over netlink for TCP connections destination-NATed to the TransPort on loopback, and the kernel socket table (sock_diag) for connected sockets on the loopback TransPort and the application sockets they name as peers, and destroys both ends of each, the application's socket and Tor's accepted TransPort socket, with `SOCK_DESTROY`, then looks each one up again. The socket table is needed because conntrack forgets a closing connection within seconds while an orphaned socket keeps retransmitting for minutes; the lookup only counts a live socket with exactly the requested tuple, since the kernel answers for a vanished accepted socket with the TransPort listener. Without this, an orphaned socket backing off between retransmissions survived the window above: once the rules were gone the application's end sent its FIN to the original destination in cleartext, and Tor's orphaned end kept the host answering with RSTs whose stale NAT destination (`::1`) left the physical link (IPv6 does not drop loopback destinations on egress as IPv4 does). If the kernel lacks `SOCK_DESTROY` or a socket remains after a 15 s wait, `ttp stop` exits 8 with the rules, DNS overlay and lock retained, and can be run again. Inbound, bypassed and Tor connections are never translated and are not touched.

> For the complete chain structure, rule execution order, and external interface specification see [`interfaces.md § 3.1`](interfaces.md#31-nftables-firewall).

### 3.4 `dns.py`

Implements a **stateless overlay** by bind-mounting a volatile resolver file from `/run/ttp/resolv.conf` over `/etc/resolv.conf`.

**Design rationale:**

* **Non-destructive by design**: The original file is never modified on disk — the overlay is transparent to the OS and evaporates on reboot.
* **Idempotency guard**: Before applying, `/proc/mounts` is scanned to remove any stale layers from prior unclean exits, ensuring multiple invocations are safe.
* **Symlink safety**: The real path of `/etc/resolv.conf` is resolved before mounting (common issue on systemd-managed systems where it is a symlink to `systemd-resolved`).
* **DoH/DoT**: Contained structurally, not by blocklist ([ADR 0012](decisions/0012-doh-dot-and-browser-leaks-are-out-of-scope.md)): for a non-bypassed process, DoH and DoT are TCP and are redirected to Tor like any connection, and QUIC DoH is rejected with all other UDP. The DoT/DoH reject rules in `filter_out` are defence in depth against a failed NAT redirect, counted and alarmed on by the watchdog. Separately, managed mode maps a few well-known DoH hostnames and Firefox's canary domain to `0.0.0.0` in the generated `torrc`.
* **Resolved Delegation**: Relies on `dns_resolved.py` to transparently manage configurations when `systemd-resolved` is active, keeping bind-mount and service-configuration layers decoupled.

> For mount source/target paths, teardown behavior, and the full attribute table see [`interfaces.md § 3.2`](interfaces.md#32-dns-subsystem).

### 3.5 `state.py`

Manages `/run/ttp/ttp.lock` (JSON) on a volatile `tmpfs` mount. This ensures that session state disappears on power loss, preventing stale lock issues. Contains PID, timestamps, and metadata. Detects orphaned sessions.

**Security Hardening**:

* **Directory Permissions**: `/run/ttp` is always root-owned: `0750` with group `ttp-watchdog`, so the watchdog can read the lock, or `0700` when that account does not exist. The watchdog writes only to its own `/run/ttp/watchdog`. Handing the directory itself to the watchdog account would let it swap root's lock, log, `resolv.conf` or ruleset for a symlink (audit 2026-09).
* **Lock File Permissions**: `ttp.lock` is `0640` root:`ttp-watchdog` (read-only for the watchdog), or `0600`, securing bridge lines and configuration from other local users.

Also handles the **tmpfs pre-flight check** (`check_tmpfs_space`) to ensure `/run` has at least 5 MiB free before starting, preventing `ENOSPC` crashes mid-session. That is at least twice what TTP can hold there: 2 MiB of log at its cap, and everything else, measured with `scripts/vm/lifecycle/tmpfs.py` and rounded up to 256 KiB. A new session deletes the observation records of earlier ones, so they do not accumulate. Persistent configurations (like UX flags) are delegated to `ux.py`.

### 3.6 `cli.py` & `ttp/commands/` (CLI Architecture)

Typer CLI acting as the primary orchestrator. It manages the **TTP Tor service lifecycle** via a dedicated `ttp-tor.service` unit, handling signals (`SIGINT`/`SIGTERM`) to ensure clean network restoration.

The command handlers are modularized within `ttp/commands/`:

* `start.py`: Orchestrates start steps, delegating to helper parsers (`_parse_bypass_users_groups`, `_parse_bridges`, `_resolve_external_tor_uid`).
* `stop_restart.py`: Handles session teardown (`stop`) and session regeneration (`restart`).
* `session.py`: Coordinates passive diagnostic checking (`status`, `check`, `check-leak`, `refresh`).
* `monitor.py`: Repeats the passive session observation in an interactive terminal; `ttp/monitor.py` renders it and keeps a bounded in-memory timeline.
* `admin.py`: Handles logs extraction (`logs`), uninstallation (`uninstall`), and manual process bypass (`bypass`).

Helper functions are split into internal submodules:

* `_ports.py`: Port-probing and socket ownership check utilities.
* `_logging.py`: Structured logging and formatting setup.
* `_validation.py`: Input validators, system pre-flight checks, and Tor routing verifiers.
* `_common.py`: Holds shared state singletons and backward-compatible re-exports.

> For the full command reference, options, exit codes, and root-privilege requirements see [`interfaces.md § 1`](interfaces.md#1-command-line-interface-cli).

### 3.7 `tor_control.py`

Encapsulates all communication with the Tor daemon.

* Connects to Tor's ControlPort/ControlSocket.
* Monitors bootstrap progress.
* Requests new circuits via `Signal.NEWNYM`.
* Executes graceful teardown via `Signal.SHUTDOWN` to close circuits cryptographically before network restoration.
* Verifies the exit via `check.torproject.org`, the only endpoint allowed to assert `IsTor`; `ipify` and `ifconfig.me` are fallbacks for the IP alone. Reflected values are canonicalised through `ipaddress` before display.

### 3.8 `system_info.py`

Pure data gathering module, decoupled from UI.

* Reads `/etc/os-release`.
* Captures Tor service status via `systemctl status`.
* Greps active `torrc` settings.
* Captures `nft list ruleset`.
* Captures DNS state from `/etc/resolv.conf` overlay.
* Returns results as a flat dictionary for the CLI to render.

### 3.9 `watchdog/` Package

The approved [session contract](decisions/0013-session-evidence-and-notifications.md)
separates root-owned intent from observations and the persistent emergency latch.

* **`supervisor.py`** owns the runtime loop. It establishes netlink/inotify
  subscriptions, completes an initial bounded local evaluation, then sends
  `READY=1`. Heartbeats come from useful loop progress, not a background timer.
  Events invalidate observations immediately; local checks continue offline.
* **`subscriptions.py`** opens and closes the netlink (nftables) and inotify
  (resolv.conf) subscriptions; a failure to open them engages the killswitch.
  `inotify.py` only decodes watch-loss events.
* **`service.py`** creates a volatile `Type=notify` service with `WatchdogSec`,
  bounded restarts and an independent `ExecStopPost` containment handler. The
  watchdog account retains only `CAP_NET_ADMIN`. A stopped/hung process is killed
  without waiting for an abort core dump before the termination handler runs.
* **`integrity.py`** checks the DNS overlay, resolved service, normal ruleset
  fingerprint/counters and Tor control interface (or unit fallback). Only Tor
  can be healed, with bounded stages and a fresh evaluation afterward.
* **`session_safety.py`** serializes containment with explicit root stop intent,
  latches before application, and verifies expected kernel JSON rules. Restart
  cannot clear the latch. A stale process cannot re-arm a replacement session.
* **`runtime_records.py`** publishes bounded atomic records in the private
  watchdog directory, keyed by session, with boot identity and BOOTTIME age.
  Root intent and the retained stop marker are never watchdog-writable.
* **`notifications/`** delivers fixed private event descriptions through an
  unprivileged user's agent and D-Bus server. Unix peer credentials authenticate
  publishers and recipient. Delivery records distinguish acceptance from human
  reading. Notification failure alone cannot invoke containment.

```mermaid
stateDiagram-v2
    [*] --> initializing
    initializing --> observed : subscriptions and initial evaluation
    observed --> unknown : event or expired evidence
    unknown --> observed : bounded evaluation succeeds
    initializing --> emergency : required capability fails
    observed --> emergency : integrity failure or valid negative
    unknown --> emergency : evaluation fails
    emergency --> emergency : verify or repair, including after restart
    emergency --> stopping : explicit stop intent
    observed --> stopping : explicit stop intent
    stopping --> [*]
```

Read-only status reports evidence without changing intent or running HTTP probes.
The optional required-VPN mode ([ADR 0015](decisions/0015-required-vpn-before-tor.md))
uses `vpn.py` to compare non-secret NetworkManager/WireGuard state with frozen
device indices, endpoint and routing evidence. `vpn_guard.py` installs a separate
drop-policy kernel table before managed Tor starts. The main table shares the
precise transport exceptions; independent protection survives its replacement.
Private root intent survives an interrupted pre-lock startup. Explicit teardown
releases the guard last, after systemd Tor termination is verified. The watchdog
is mandatory, and VPN evidence failure enters the existing persistent emergency
contract. Full scope and validation limits are in the [VPN guide](web/how-to/vpn.md).
`ttp monitor` repeatedly reads that same evidence and compares consecutive
snapshots. It never calls the active Tor check, and closing its terminal does
not stop the session. See [ADR 0014](decisions/0014-passive-monitor.md).
External verification has its own total budget after bootstrap. The guide covers
[configuration, exit codes and delivery limits](web/how-to/session-observations.md).

### 3.10 `selinux.py`

Handles security policies and dynamic labeling for system integration under SELinux (active in Enforcing mode on Fedora/RHEL):

* **Custom Tor Policy Module**: Compiles (`checkmodule` / `semodule_package`) and installs (`semodule -i`) the custom `ttp_tor_policy` to allow standard Tor processes to operate with TTP's customized features. It also allows the `init_t` → `tor_t` transition under `NoNewPrivileges` (`nnp_transition`), without which the sandboxed `ttp-tor.service` would start Tor in the wrong domain.
* **Port labels, checked not changed**: before anything changes, `ttp start` reads `semanage port -l` (when present) and refuses a TransPort or DNSPort whose label Tor may not bind, naming the port, the label and `--transport-port` / `--dns-port`. Unlabelled ports (`unreserved_port_t`) and `tor_port_t` are accepted; the module grants both. TTP never runs `semanage port -a/-m/-d`: a port label is written to the policy store, outlives the session and belongs to whoever set it (#349, ADR 0016).
* **Policy revision tracking**: `semodule` reports which modules are loaded but not at which version — the version column was dropped from `semodule -l` years ago, and `--list-modules=full` adds a priority and a language rather than a revision. So *presence* is asked of the kernel (`is_selinux_module_installed`) and *currency* is answered against a stamp TTP writes itself, `/var/lib/ttp/selinux-policy-version`, compared with the `module ttp_tor_policy X.Y;` line of the shipped `.te`. Both halves are required: the stamp alone would miss a module an administrator removed with `semodule -r`, and the kernel alone cannot distinguish an outdated policy from a current one. A missing or unreadable stamp reads as "not current", which costs one recompile — the opposite error would leave Tor unable to bind its DNSPort.

### 3.11 `ux.py`

Manages persistent user engagement features that must survive system reboots (unlike volatile locks in `state.py`). It is the owner of:

* Persistent sentinels in `/var/lib/ttp/` (e.g. `.starred_notified`). The directory is shared with `selinux.py`, which records the installed policy revision there (`selinux-policy-version`); it is root-owned, and nothing in it is secret.
* Dynamic CLI star solicitation prompts.

### 3.12 `dns_resolved.py`

Manages configurations specific to systemd-resolved:

* Checks service status actively via systemctl commands.
* Writes a volatile systemd-resolved drop-in resolver mapping (`/run/systemd/resolved.conf.d/ttp.conf`) containing local DNSPort mappings (IPv4 and IPv6).
* Restarts the systemd-resolved service and flushes the system DNS cache on both initialization and teardown.
* Is backed by a rule in `filter_out` that drops every packet from resolved's UID not addressed to loopback, so a per-link DNS server (NetworkManager, a VPN) yields a failed lookup rather than a leak ([ADR 0009](decisions/0009-systemd-resolved-bypass.md)).

### 3.13 Architecture Graph & Module Interactions

The entry point `ttp/cli.py` is a thin Typer orchestrator that delegates execution to isolated command modules in the `ttp/commands/` directory.

* **`cli.py`**: Initializes the root Typer app, defines global state callbacks (`--verbose`, `--quiet`, `--log-format`), and mounts all sub-commands.
* **`ttp/commands/`**: Contains specialized command handlers (`start.py`, `stop_restart.py`, `session.py`, `admin.py`, `watchdog.py`) mapping 1:1 to user intents.
* **`_common.py` / `lifecycle.py`**: Provide shared utilities and state management across all CLI commands.

```mermaid
%%{init: {
  "flowchart": {"defaultRenderer": "elk"},
  "theme": "base",
  "themeVariables": {
    "fontFamily": "JetBrains Mono, monospace",
    "background": "transparent",
    "lineColor": "#4a4a4a",
    "textColor": "#9ca3af"
  }
}}%%
graph TD
    classDef orchestrator fill:#0a0a0a,stroke:#22d3ee,stroke-width:2px,color:#fff,rx:6px,ry:6px
    classDef module fill:#0a0a0a,stroke:#262626,stroke-width:1px,color:#e5e5e5,rx:6px,ry:6px
    classDef system fill:#111111,stroke:#22d3ee,stroke-width:1px,stroke-dasharray: 4 4,color:#22d3ee,rx:6px,ry:6px

    %% Nodes
    CLI["cli.py<br/>Controller"]:::orchestrator
    
    STATE["state.py<br/>Lock & Recovery"]:::module
    DETECT["tor_detect.py<br/>Inspection (Read-Only)"]:::module
    INSTALL["tor_install.py<br/>System Mod (Read/Write)"]:::module
    FIREWALL["firewall/<br/>nftables"]:::module
    DNS["dns.py<br/>Routing"]:::module
    CONTROL["tor_control.py<br/>Stem / Tor API"]:::module
    SYSINFO["system_info.py<br/>Diagnostics"]:::module
    WATCHDOG["watchdog/<br/>Session Integrity"]:::module
    SELINUX["selinux.py<br/>SELinux Policy"]:::module

    TOR(("Tor Daemon")):::system
    KERNEL(("Linux Kernel / OS")):::system

    %% Orchestrator Flow
    CLI -->|1. Manages session| STATE
    CLI -->|2. Prepares environment| INSTALL
    CLI -->|3. Injects routing| FIREWALL
    CLI -->|4. Redirects queries| DNS
    CLI -->|5. Starts ttp-tor| TOR
    CLI -->|6. Verifies & rotates IP| CONTROL
    CLI -->|7. Starts integrity checks| WATCHDOG
    CLI -->|Generates reports| SYSINFO

    %% Inter-module Dependencies
    INSTALL -->|Uses to verify state| DETECT
    INSTALL -->|Delegates SELinux calls| SELINUX
    SYSINFO -->|Reads current state| DETECT
    SYSINFO -->|Reads lock file| STATE
    SYSINFO -->|Reads DNS config| DNS
    SYSINFO -->|Checks Bootstrap| CONTROL
    WATCHDOG -->|Reads state lock| STATE
    WATCHDOG -->|Checks DNS overlay| DNS
    WATCHDOG -->|Checks/isolates firewall| FIREWALL

    %% System Interactions
    INSTALL -->|Generates volatile torrc & unit| KERNEL
    SELINUX -->|Compiles/Loads| KERNEL
    FIREWALL -->|Creates 'inet ttp' table| KERNEL
    DNS -->|mount --bind overlay| KERNEL
    DETECT -->|Scans processes & OS| KERNEL
    TOR -->|Managed via systemctl| KERNEL
    CONTROL -->|ControlSocket / Port| TOR
    WATCHDOG -->|Monitors ttp-tor & writes service| KERNEL
```

---

## 4. Command Line Interface

The full CLI reference — all commands, options, exit codes, and privilege requirements — is maintained as the single authoritative source in:

**[`docs/interfaces.md § 1 — Command Line Interface`](interfaces.md#1-command-line-interface-cli)**

Duplicated inline lists are intentionally omitted here to avoid version skew.

---

## 5. Dependencies

| Library    | Source | Purpose                            |
| :--------- | :----- | :--------------------------------- |
| `stem`     | PyPI   | Tor daemon control via Socket/Port |
| `typer`    | PyPI   | CLI framework                      |
| `rich`     | PyPI   | Terminal styling                   |
| `tor`      | System | Tor daemon                         |
| `nftables` | System | Firewall backend                   |

---

## 6. Project Structure

`ttp/` is the package, `tests/` the unit and ruleset tests, `scripts/vm/` the VM scenarios, `packaging/` the native packages, and `docs/web/` the documentation site.

---

## 7. Branding & Assets

TTP follows a consistent visual identity to ensure professional representation across documentation and web-based platforms.

| Asset | Path | Usage |
| :--- | :--- | :--- |
| Logo | `assets/logo.svg` | README header |
| Mark | `assets/mark.svg`, `docs/web/assets/mark.svg` | Site logo and favicon |
| Social preview | `assets/social-preview.png` | GitHub link preview |
| Demo | `assets/gif/` | README demo and the tape that records it |

---

## 8. Deployment & Installation Logic

TTP supports multiple installation methods, ranked by their ability to handle system-level dependencies and security policies.

### 8.1 Hierarchy of Installation

1. **Native Packages (`.deb`, `.rpm`, `PKGBUILD`) [Recommended]**: The most robust method. The OS package manager handles `tor` and `nftables` installation and ensures that SELinux policies (on Fedora) are registered at the kernel level.
2. **Universal Source Script (`scripts/install.sh`)**: An "intelligent" installer that creates an isolated virtual environment in `/opt/ttp`. It detects the host OS and, if SELinux is *Enforcing*, it compiles the `ttp_tor_policy.te` policy module on the fly.
3. **Python Packaging (`pipx`, `pip`) [Fallback]**: Standard Python distribution. While convenient, this method cannot install system dependencies.

### 8.2 PEP 668 & System Stability

Modern Linux distributions (Ubuntu 23.04+, Debian 12+) implement **PEP 668** (Externally Managed Environments), which blocks global `pip install`.

* `sudo pipx install --global` or a root-owned virtual environment installs the Python code alone. See [alternative installation methods](install-alternatives.md).

### 8.3 The SELinux Factor

A key architectural feature is the **dynamic SELinux policy**. Because Tor is restricted by default on RHEL/Fedora, it cannot bind to ports like 9041 (TransPort) without specific permissions.

* The **Native RPM** and the **Source Installer** both handle this by compiling a type-enforcement file into a binary policy module.
* With **pip/pipx**, `ttp start` compiles and loads the module at the first start, if `checkpolicy` and `policycoreutils` are installed. Do not switch SELinux to *Permissive* instead.

### 8.4 Uninstallation Safety

Because TTP modifies core network settings (Firewall and DNS), uninstallation requires care.

* **Native packages** stop a session before they are removed (`prerm` in the `.deb`, `%preun` in the RPM, `pre_remove` in the PKGBUILD's install script), with `ttp stop --restore-only`. If it fails, the `.deb` and the RPM refuse the removal, so `ttp` stays to retry; pacman removes the package anyway.
* **Source uninstaller** (`scripts/uninstall.sh`) stops a session with `ttp stop --restore-only` and removes nothing if that fails.
* **pipx/pip** users must run `ttp uninstall` before removing the package, as the Python package manager has no hook to restore system state.

---

## 9. Packaging Pipeline

Building system packages is handled by scripts in the `packaging/` directory:

* `release.sh`: Orchestrates the full release: Python wheel/sdist build + `twine check`, cleanup of prior artifacts, `.deb` (via `build_deb.sh`), `.rpm` when `rpmbuild` is available (via `build_rpm.sh`), and `SHA256SUMS.txt` for the produced packages. Invoked by `make packages` (`make build` builds only the Python distributions).
* Step 0 runs `python -m build` with `TMPDIR` set **only for that command** to a project-local `.build_tmp` directory on disk. That avoids heavy use of RAM-backed `/tmp` on memory-constrained machines. The variable is not exported to the rest of the script so downstream tools (for example `dpkg-deb` inside `build_deb.sh`) keep using the system default temporary directory.
* `build_deb.sh`: Generates a Debian archive.
* `build_rpm.sh`: Generates a Fedora RPM. The rpm's Python ABI and site-packages path come from the Python that builds it, so on any host other than the target Fedora (44) it builds inside a Fedora container.
* `build_python.sh`: Builds the wheel and sdist in a throwaway venv installed from `build-requirements.txt` with `--require-hashes`; every artifact containing the wheel is built through it.
* `make_sbom.py` / `validate_sbom.py`: Write a CycloneDX SBOM beside each artifact, read from the artifact, and validate it against the official schema.
* Reproducibility: every timestamp comes from `SOURCE_DATE_EPOCH` (the commit's), and `scripts/check-reproducible.sh` builds twice and requires identical bytes.
* `smoke_test.sh`: Installs a built .deb or .rpm, or builds and installs the PKGBUILD, in a clean container, and checks that the CLI runs, the watchdog imports and teardown imports. CI runs it on every push; the release build job runs it before handing the files to the signing job.
* `PKGBUILD`: Arch build recipe for the checkout it sits in (`cd packaging && makepkg -si`).

---

## 10. Development and Test Environment

### Makefile entry points

* **`make verify`**: The gate to run before every push: lint (ruff, mypy, ShellCheck, markdownlint, secret scan), unit tests, dependency audit.
* **`make test`** / **`make coverage`**: Unit tests, without and with the coverage floor.
* **`make test-nse`**: The zero-leak ruleset suite in a network namespace (root).
* **`make integration-<distro>`**: Integration tests for Debian, Fedora or Arch, in a disposable VM.
* **`make chaos-monkey`**: The watchdog chaos sweep on a disposable host (root).
* **`make verify-full`**: The pre-release suite: lint, unit, integration and packages.
* **`make packages`**: Native `.deb` and `.rpm` via `packaging/release.sh`.
* **`make clean`**: Purges build artifacts, caches and compiled packages.

### Testing Strategy

| Layer | Environment | What it establishes | Where it runs |
| :---- | :---------- | :------------------ | :------------ |
| Unit | Host, fully mocked | Logic, rollback and teardown branches; coverage floor | CI, every push and PR (Python 3.12-3.13) |
| Zero-leak | Network namespace (NSE), real generated ruleset | Containment, with a positive control per test, alongside competing rulesets | CI, every push and PR |
| Integration | Privileged containers inside a VM (Debian 13, Fedora 44, Arch) | Install, systemd, nftables on a real kernel | CI, every push and PR |
| Lifecycle | Disposable VM (Debian 13 / systemd-networkd, Fedora 44 / NetworkManager) | Shutdown, reboot, suspend/resume, judged from a capture outside the guest | CI when firewall, lifecycle, DNS or watchdog code changes; weekly |
| Chaos | Disposable VM | The watchdog under live faults, each audit with a canary | Same as lifecycle |

The QEMU scripts in `scripts/vm/` (`start.sh`, `send.sh`, `snapshot.sh`) remain for
manual work on a long-lived VM; `scripts/vm/lifecycle/` holds the disposable-VM
suites.

---

## 11. Unit Tests — Specifications

*(Tests run without root, using `unittest.mock`)*

* **`test_tor_detect.py`**: Verifies dictionary output across varying torrc and process states.
* **`test_firewall.py`**: Asserts DNS redirect appears BEFORE LAN bypass (critical - gateway DNS leak prevention), BEFORE loopback accept, BEFORE TCP redirect. Verifies IPv6 drop (when unsupported) or redirection (when supported), DoT rejection, DoH IP-level blocking, bypass user/group (split tunneling) rule injection, emergency killswitch table application, and teardown lockdown rule construction/execution.
* **`test_dns.py`**: Asserts correct mount --bind overlay, stale mount cleanup, and lazy umount.
* **`test_state.py`**: Asserts lock creation and reading.
* **`test_watchdog_subscriptions.py`**: Verifies the netlink and inotify subscriptions open, close and fail closed, under mock conditions.
* **`test_cli_*.py`** (`start`, `stop`, `bypass`, `misc`): Verify command orchestration, option injection, UI flow, non-root OSError safety, stop command execution order (lockdown -> shutdown -> conntrack flush -> destroy), and conntrack handling when utility is missing.
* **`test_tor_control.py`**: Verifies Tor daemon interaction, IP checking logic, and circuit bootstrap/rotation.
* **`test_tor_install.py`**: Asserts correct PM selection, torrc generation (including DoH blocking mapping), and service management.
* **`test_watchdog.py`**: Verifies volatile systemd unit generation, watchdog start/stop flow (mocking systemctl commands), integrity check behavior under healthy/failing states, the restart of a failed Tor, emergency killswitch execution, and watchdog main loop iteration logic.
* **`test_nse_rules.py`**: Integration ruleset validation using `network-sandbox-engine`. Resolves dynamic topologies, constructs isolated namespaces, and executes Scapy packet sniffing on host virtual interfaces to assert absolute zero network leaks. (Requires root).
* **`test_nse_transports.py`**, **`test_nse_exceptions.py`**, **`test_nse_boundaries.py`**: The same instrument on the kernel paths of the leak-testing plan: DNS and encrypted DNS to public and LAN resolvers, datagrams Tor cannot carry, fragments and unusual packets (D01, D04, T03, T04); who bypasses TTP and what the LAN bypass opens (E02, E03); relays, a second Tor, routed and bridged guests (E04, E05). Both address families. (Requires root).
* **`chaos_monkey.py`**: Destructive sweep, not a unit test. Applies every fault once (Tor stopped, Tor killed behind systemd's back, table flushed, table destroyed, DNS overlay unmounted, link flapped, watchdog killed or frozen, resolved restarted, DNS overlay replaced, session evidence unreadable) and audits containment after each, TCP and UDP, with a canary per audit. Its oracle is unit-tested in `test_chaos_monkey.py`. (Requires root).
