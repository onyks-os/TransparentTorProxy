# TTP – External Interfaces Reference

This document describes all external interfaces exposed by Transparent Tor Proxy (TTP): the command-line interface, integration points with the Tor daemon, and integration with Linux kernel subsystems.

> **Audience:** contributors, security auditors, and packagers who need to understand how TTP interacts with the outside world.

---

## Table of Contents

1. [Command Line Interface (CLI)](#1-command-line-interface-cli)
2. [Tor Integration](#2-tor-integration)
3. [System Integration](#3-system-integration)
4. [External Network Endpoints](#4-external-network-endpoints)

---

## 1. Command Line Interface (CLI)

TTP exposes a single binary entry point `ttp`, implemented via [Typer](https://typer.tiangolo.com/) in `ttp/cli.py`.

### 1.1 Invocation

```text
ttp [COMMAND] [OPTIONS]
```

Most commands require root privileges (`sudo`). Exceptions are noted in the table below.

### 1.2 Command Reference

| Command               | Requires Root | Description                                                                                                                                                  |
| :-------------------- | :-----------: | :----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ttp start`           |       ✅       | Activates the transparent Tor proxy: checks that Tor and any needed pluggable transport are installed (it never installs them; exit 1 if missing), applies the nftables rules, mounts the DNS overlay, starts the watchdog, waits for Tor to connect, and verifies Tor from a non-exempt process. |
| `ttp stop`            |       ✅       | Zero-leak teardown: stops watchdog, resolves Tor UID, applies teardown lockdown, sends `SHUTDOWN` to Tor, stops Tor service, applies active socket slaughter (TCP RST & reject), waits 300ms, destroys and verifies closed every redirected TCP socket (exit 8 and nothing removed if one remains), flushes connection tracking via `conntrack -F`, removes nftables rules, unmounts DNS overlay, and deletes the session lock. `--restore-only` forces restoration without a session and releases a retained VPN guard. |
| `ttp restart`         |       ✅       | `ttp stop` followed by `ttp start`, with the DNSSEC and settings checks done before stopping. Accepts the `start` options except `--require-vpn`; refuses a required-VPN session (exit 10) and a latched emergency (exit 7). |
| `ttp refresh`         |       ✅       | Requests a new Tor circuit via `NEWNYM` signal. All active streams are rotated for a new exit IP.                                                            |
| `ttp status [--json]` | ✅ (after any session) | Read-only evidence with session health separated from command success; no HTTP probe. Without root it works only before any session since boot; afterwards it asks for `sudo` and exits 1. |
| `ttp monitor [--interval SECONDS]` | ✅ | Interactive passive view of status evidence and changes seen since opening; no Tor/DNS probe or network-policy change. |
| `ttp check` | ✅ | Bounded non-exempt Tor verification; valid negative requests containment, inconclusive returns 3. |
| `ttp check-leak` | ✅ | Shared typed Tor check plus optional informational DNS observations; returns the `check` code; not a proof covering all applications. |
| `ttp config [--session]` | ✅ | Validated settings and the origin of each value; `--session` shows the copy frozen into the running session. |
| `ttp logs`            |       ✅       | Prints the volatile log at `/run/ttp/ttp.log` (mode 0600). Without root it asks for `sudo` and exits 1. |
| `ttp diagnose`        |       ✅       | Collects full system diagnostics: OS info, Tor service status, active torrc, nftables ruleset, and DNS state.                                                |
| `ttp uninstall`       |       ✅       | Stops any session, removes the `ttp_tor_policy` SELinux module and TTP's markers in `/var/lib/ttp`. The package is removed with the package manager or `scripts/uninstall.sh`. |
| `ttp split-tunnel CMD...`   | ✅ (via `sudo`) | Runs `CMD` as the invoking `SUDO_UID`/`SUDO_GID` in a transient scope in `ttp-bypass.slice`, which the ruleset exempts: its connections and the DNS queries it sends to a server itself are in cleartext. Names asked through `/etc/resolv.conf` still go to Tor. `ttp bypass` is its deprecated name. |
| `ttp watchdog start`  |       ✅       | Manually starts the background session integrity watchdog as a volatile systemd service.                                                                     |
| `ttp watchdog stop` | ✅ | Refuses while the active session requires supervision; use explicit `ttp stop`. |
| `ttp watchdog status` | ✅ (after any session) | Shows whether the watchdog unit is running and its PID, re-probing the unit. Without root it works only before any session since boot. |
| `ttp watchdog run`    |       ✅       | **Internal command.** Runs the continuous integrity monitoring loop (invoked by the watchdog service unit).                                                  |

### 1.3 `ttp start` Options

| Option                | Type  | Default     | Description                                                                                   |
| :-------------------- | :---- | :---------- | :-------------------------------------------------------------------------------------------- |
| `--interface`, `-i`   | `str` | Auto-detect | Interface recorded in the session for diagnostics only; TTP applies to every interface.        |
| `--bootstrap-timeout` | `int` | `180`       | Seconds to wait for Tor to connect. After that the session stays up, with the network blocked, and the exit code is 3. |
| `--transport-port`, `-t` | `int` | `9041`   | Tor TransPort.                                                                                |
| `--dns-port`, `-d`    | `int` | `9054`      | Tor DNSPort.                                                                                  |
| `--allow-root`        | flag  | off         | Exempt root (`uid 0`) processes from Tor routing (allows direct internet for system updates). |
| `--lan-bypass`        | flag  | off         | Leave RFC 1918 and link-local traffic out of Tor, in cleartext. `--no-lan-bypass` is deprecated. |
| `--ipv6`/`--no-ipv6`  | flag  | blocked     | IPv6 is dropped by default; `--ipv6` routes it through Tor. `--no-ipv6` is deprecated.        |
| `--watchdog/--no-watchdog`, `-w` | flag | config (on) | The watchdog must become ready, or the start fails. `--no-watchdog` is for debugging; `--watchdog` is deprecated. |
| `--split-tunnel-user`       | `str` | —           | System users whose traffic bypasses Tor; repeat the option or separate names with commas. `--bypass-user` is deprecated. |
| `--split-tunnel-group`      | `str` | —           | System groups whose traffic bypasses Tor (processes running under the group; membership is not enough); repeat the option or separate names with commas. `--bypass-group` is deprecated. |
| `--use-bridges`       | flag  | off         | Enable Tor bridges support.                                                                   |
| `--bridge-file`       | `str` | —           | Path to a file containing Tor bridge lines; under sudo/pkexec it is read as the caller.       |
| `--bridge`            | `str` | —           | Individual Tor bridge line (can be specified multiple times).                                 |
| `--external-daemon`   | flag  | off         | BYOD mode: use a Tor managed by the host.                                                     |
| `--tor-uid`           | `str` | —           | UID or user name of the host's Tor process in BYOD mode.                                      |
| `--notifications/--no-notifications` | flag | config (off) | Desktop notifications for the initiating user; independent of the watchdog. |
| `--notification-user` | `str` | —           | Desktop recipient for a direct root invocation; requires notifications.                       |
| `--require-vpn`       | UUID  | —           | Require an active full-tunnel NetworkManager WireGuard profile before Tor; needs the watchdog, no `--lan-bypass`, managed Tor and no bypass. See the [VPN guide](web/how-to/vpn.md). |

### 1.4 Configuration and exit codes

`ttp start --require-vpn UUID` selects an already
active native NetworkManager WireGuard full tunnel, one peer and a stable
numeric endpoint. Require full IPv6 coverage with `--ipv6`; IPv6 is otherwise blocked. Root,
UID/GID, cgroup and LAN bypass, external Tor and restart are refused in this
mode. See the [VPN requirements and recovery guide](web/how-to/vpn.md) before
using it; its release qualification remains mandatory.

`ttp config` prints validated administrator values and origins; `ttp config
--session` prints the frozen session snapshot. `/etc/ttp/ttp.conf` is optional,
root-owned and rejects unknown keys. See the [configuration example](../assets/ttp.conf.example).

`--notifications/--no-notifications` is independent of watchdog selection;
`--notification-user USER` selects the recipient for direct-root invocations;
`notifications.user` in `/etc/ttp/ttp.conf` does the same when no flag is given
(for example under `ttp.service`). It is not part of the frozen session snapshot.
Desktop dependencies are needed only when notifications are selected.

| Code | Meaning |
| ---: | --- |
| 0 | Command requirements satisfied; status success is not session health |
| 1 | Configuration or operation failure |
| 2 | CLI usage error |
| 3 | Inconclusive external Tor verification; session preserved |
| 4 | Explicit DNSSEC conflict; refused before network changes |
| 5 | Requested watchdog unavailable |
| 6 | Valid negative Tor verification |
| 7 | Emergency rules independently verified |
| 8 | Required containment unconfirmed |
| 9 | Notification selection, readiness or delivery failure |
| 10 | Required VPN unavailable or incompatible operation refused |

All contributing causes remain available. Principal session-result precedence is
`8 > 7 > 6 > 10 > 5 > 1 > 9 > 3 > 0`. A nonzero code alone does not establish whether
protection is present. Codes 2/4 are preflight refusals. See
[ADR 0013](decisions/0013-session-evidence-and-notifications.md) and the
[operator guide](web/how-to/session-observations.md).

`ttp monitor` requires root and a terminal on both stdin and stdout. It samples
every five seconds by default (`--interval` accepts 2 to 60 seconds). Its
timeline contains at most six changes from the current invocation and resets
when session identity changes; it is not a persistent audit log. Ctrl-C or
SIGTERM closes the view without ending the TTP session. `--quiet` and redirected
terminal output are unsupported; use `ttp status --json` for automation. Exit
code 0 on deliberate close does not describe session health.

The internal `watchdog terminated --session UUID` command is exclusively the
independent systemd termination hook. It authenticates root/the watchdog account
and rechecks session identity and explicit stop intent before containment.

---

## 2. Tor Integration

TTP manages a **dedicated, isolated Tor instance** via a volatile systemd service (`ttp-tor.service`). It does **not** interact with or modify any pre-existing system `tor.service`.

### 2.1 Managed Tor Ports

| Port            | Protocol    | Role                                                                                                      | Default                     | Configurable                      |
| :-------------- | :---------- | :-------------------------------------------------------------------------------------------------------- | :-------------------------- | :-------------------------------- |
| `TransPort`     | TCP         | Transparent proxy: receives redirected application traffic from nftables                                  | `9041`                      | Via `--transport-port` |
| `DNSPort`       | UDP         | Tor's internal DNS resolver: receives DNS queries redirected from port 53                                 | `9054`                      | Via `--dns-port` |
| `ControlSocket` | Unix socket | Authenticated control interface used by `stem` for bootstrap monitoring, `NEWNYM`, and `SHUTDOWN` signals | `/run/tor/ttp/control.sock` | No                                |

> **Note:** Ports `9041` and `9054` are intentionally non-standard to avoid conflicts with existing Tor service instances that may use the default ports `9040` and `5353`.

### 2.2 Tor Control Protocol

TTP communicates with the Tor daemon via the **Tor Control Protocol** (see [Tor control spec](https://spec.torproject.org/control-spec)) using the Python [`stem`](https://stem.torproject.org/) library.

| Operation         | Signal/Command                     | Trigger            |
| :---------------- | :--------------------------------- | :----------------- |
| Authenticate      | `COOKIE` auth via `CookieAuthFile` | At session start   |
| Monitor bootstrap | `GETINFO status/bootstrap-phase`   | During `ttp start` |
| Rotate circuits   | `SIGNAL NEWNYM`                    | `ttp refresh`      |
| Graceful shutdown | `SIGNAL SHUTDOWN`                  | `ttp stop`         |

### 2.3 Generated `torrc` Configuration

TTP generates a **volatile** `torrc` at `/run/tor/ttp/torrc` on each start. Key directives:

| Directive                | Value                                        | Purpose                                             |
| :----------------------- | :------------------------------------------- | :-------------------------------------------------- |
| `VirtualAddrNetworkIPv4` | `10.192.0.0/10`                              | Address range for `AutomapHostsOnResolve`           |
| `AutomapHostsOnResolve`  | `1`                                          | Maps `.onion` and `.exit` to virtual IPs            |
| `SocksPort`              | `0`                                          | SOCKS proxy disabled (transparent-only mode)        |
| `CookieAuthentication`   | `1`                                          | Enables cookie-based control auth                   |
| `DataDirectory`          | `/var/lib/tor/ttp/`                          | **Persistent** entry guard cache (survives reboots) |
| `MapAddress`             | `use-application-dns.net 0.0.0.0` (+ others) | DoH canary domain mitigation                        |

### 2.4 Pluggable Transports (Optional)

When bridges are configured, TTP supports pluggable transports via external helper binaries:

| Transport             | Binary             | Package (Debian)   | Package (Fedora)   |
| :-------------------- | :----------------- | :----------------- | :----------------- |
| `obfs4` / `meek_lite` | `obfs4proxy`       | `obfs4proxy`       | `obfs4`            |
| `snowflake`           | `snowflake-client` | `snowflake-client` | Not packaged       |

If missing, TTP displays distro-specific installation guidance. For a detailed guide on obtaining and configuring bridges, see the [bridges guide](web/how-to/bridges.md).

---

## 3. System Integration

TTP interacts directly with several Linux kernel subsystems and system services.

### 3.1 nftables Firewall

TTP creates a dedicated, isolated nftables table that does not interfere with any pre-existing firewall rules.

| Attribute              | Value                                                           |
| :--------------------- | :-------------------------------------------------------------- |
| **Table name**         | `inet ttp`                                                      |
| **Application method** | Atomic load, the ruleset piped to `nft -f -` on stdin (all-or-nothing; no file in `/run/ttp` is read back) |
| **Teardown Lockdown**  | `nft insert rule inet ttp filter_out [meta skuid != <tor_uid>] oifname != "lo" drop` (applied at stop start) |
| **Socket Slaughter**   | `nft insert rule inet ttp filter_out meta l4proto tcp counter reject with tcp reset` and `nft insert rule inet ttp filter_out meta l4proto udp counter reject` (applied before final cleanup) |
| **Redirected socket closure** | Netlink conntrack dump (TCP, destination NAT, reply from the loopback TransPort) plus a sock_diag dump of IPv4/IPv6 TCP sockets (connected ends on the loopback TransPort and their peers), `SOCK_DESTROY` for the application's and Tor's end of each, lookup to verify (live state and exact tuple); applied before the flush |
| **Conntrack Flush**    | `conntrack -F` (atomic flush of Netfilter tracked streams)      |
| **Cleanup method**     | `nft flush table inet ttp` followed by `nft delete table inet ttp`; an absent table is treated as already cleaned up |

**Chains within `inet ttp`:**

| Chain        | Hook         | Type     | Purpose                                                   |
| :----------- | :----------- | :------- | :-------------------------------------------------------- |
| `prerouting` | `prerouting` | `nat`    | Kept for a future gateway mode; **no effect today**. It DNATs DNS and TCP arriving from other interfaces to Tor's loopback ports, but the kernel (with `route_localnet=0`) and `filter_in` drop such packets, so that traffic neither reaches Tor nor leaves: TTP has no gateway mode yet ([roadmap](../ROADMAP.md#isolation-model--deferred-until-core-hardening-is-qualified)) |
| `output`     | `output`     | `nat`    | Redirects local TCP and DNS to Tor ports                  |
| `filter_out` | `output`     | `filter` | Kill-switch: drops/rejects traffic that bypasses Tor      |
| `filter_forward` | `forward` | `filter` | `policy drop`: no traffic is forwarded around Tor     |
| `filter_in`  | `input`      | `filter` | Drops packets from other interfaces addressed to loopback |

**Rule execution order within `filter_out`:**

0. **Teardown Lockdown**: drop all outbound traffic except loopback and the Tor UID (inserted dynamically during the teardown sequence)
0b. **Active Socket Slaughter**: TCP Reset (`meta l4proto tcp counter reject with tcp reset`) and UDP Port Unreachable (`meta l4proto udp counter reject`) rules (inserted dynamically at the start of final ruleset removal)
1. Exempt the Tor process user (prevents routing loops)
2. Drop all IPv6 (`meta nfproto ipv6 drop`) if IPv6 loopback is not supported or `--ipv6` is not passed. Placed before every exemption below, because `meta skuid`/`skgid` and `socket cgroupv2` match both families
3. Exempt bypass users/groups (`meta skuid`/`meta skgid`) and the `ttp split-tunnel` cgroup
4. Drop every packet from `systemd-resolved`'s UID not addressed to loopback (when resolved is active)
5. Exempt root processes (if `--allow-root` is set)
5b. IPv6 neighbour discovery, only with `--ipv6`: accept the neighbour solicitations and advertisements that the kernel itself sends, and router solicitations to `ff02::2`, all with hop limit 255. A neighbour message written by a program, even root's, is rejected (`cleartext_rejected`)
6. Reject DNS whose original destination was port 53 but that is not headed for Tor's DNSPort - a foreign NAT chain redirected it first. Counted as `dns_unredirected_rejected`; must precede the LAN bypass. DNS on a connection the kernel knew before `ttp start` (`ct status confirmed`) is refused just before, whatever its state, and counted as `cleartext_rejected`: it never passes the redirect, so it says nothing about it. A packet to port 53 in no connection (`ct state invalid` or `untracked`) is dropped
7. LAN bypass (only with `--lan-bypass`): accept RFC 1918, link-local and IPv6 unique-local/link-local destinations
8. Accept loopback destinations, and destinations that are the host's own addresses (`fib daddr type local`)
8b. Reset any other TCP connection opened before `ttp start`, answered or not, off the alarm counters below. Counted as `cleartext_rejected`
9. Reset any other new TCP connection, whatever its destination. `nat output` has already redirected a non-bypassed connection to `127.0.0.1`, so this fires only if that redirect failed. Counted as `tcp_unredirected_rejected`
10. **Kill-Switch**: reject everything else - TCP with a reset, so a connection opened before `ttp start` ends at its next packet; all other protocols with ICMP. Counted as `cleartext_rejected`

### 3.2 DNS Subsystem

TTP uses a **stateless `mount --bind` overlay** to redirect DNS without modifying files on disk.

| Attribute          | Value                                                                                    |
| :----------------- | :--------------------------------------------------------------------------------------- |
| **Overlay source** | `/run/ttp/resolv.conf` (volatile, on tmpfs)                                              |
| **Overlay target** | Real path of `/etc/resolv.conf` (resolved through symlinks)                              |
| **Content**        | `nameserver 127.0.0.1` pointing to Tor's `DNSPort`                                       |
| **Mount type**     | `mount --bind` (bind mount)                                                              |
| **Teardown**       | `umount -l` (lazy unmount — safe even if file is open)                                   |
| **Idempotency**    | Stale mounts from previous unclean exits are cleaned from `/proc/mounts` before applying |

### 3.3 systemd Integration

TTP manages two volatile systemd service units, written to `/run/systemd/system/` (evaporate on reboot):

| Unit                   | Path                                       | Purpose                                                                                  |
| :--------------------- | :----------------------------------------- | :--------------------------------------------------------------------------------------- |
| `ttp-tor.service`      | `/run/systemd/system/ttp-tor.service`      | Dedicated Tor instance. Runs with a volatile `torrc`, as Tor's own account, with no capabilities and systemd's sandbox (`ProtectSystem=strict`, `NoNewPrivileges` and others). |
| `ttp-watchdog.service` | `/run/systemd/system/ttp-watchdog.service` | Session integrity watchdog, on by default. A long-running `ttp watchdog run`, woken by nftables and inotify events with a 15-second heartbeat. Runs as `ttp-watchdog` with only `CAP_NET_ADMIN`, and `Wants=` rather than `Requires=` `ttp-tor.service`, so stopping Tor does not stop it. |

Both units are registered via `systemctl daemon-reload` and removed on `ttp stop`.

### 3.4 Filesystem — Volatile Runtime Paths

All TTP runtime state is stored in tmpfs paths that **disappear on reboot**, ensuring zero persistent configuration state or residue is left on the host storage.

| Path                                       | Contents                                                     | Cleared On           |
| :----------------------------------------- | :----------------------------------------------------------- | :------------------- |
| `/run/ttp/`                                | Session root directory. Always root-owned: `0750` with group `ttp-watchdog` so the watchdog can read the lock, `0700` when that account does not exist | Reboot or `ttp stop` |
| `/run/ttp/ttp.lock`                        | JSON session lock. `0640` root:`ttp-watchdog` (read-only for the watchdog), else `0600` | `ttp stop`           |
| `/run/ttp/watchdog/`                       | The watchdog's own writable directory, `0700` `ttp-watchdog`  | Reboot or `ttp stop` |
| `/run/ttp/ttp.log`                         | Rolling log (1 MiB, plus one rotated file; restricted via `0600` inside dir)   | Reboot               |
| `/run/ttp/resolv.conf`                     | DNS resolver file for bind-mount overlay                     | Reboot               |
| `/run/tor/ttp/torrc`                       | Generated Tor configuration                                  | Reboot               |
| `/run/tor/ttp/control.sock`                | Tor control Unix socket                                      | Tor shutdown         |
| `/run/tor/ttp/auth_cookie`                 | Cookie for Tor control authentication                        | Tor shutdown         |
| `/run/systemd/system/ttp-tor.service`      | Volatile Tor service unit                                    | Reboot               |
| `/run/systemd/system/ttp-watchdog.service` | Volatile watchdog service unit                               | Reboot               |
| `/run/systemd/resolved.conf.d/ttp.conf`    | systemd-resolved volatile configuration override             | Reboot or `ttp stop` |

**Persistent path (survives reboots):**

| Path                | Contents                                           | Purpose                                                 |
| :------------------ | :------------------------------------------------- | :------------------------------------------------------ |
| `/var/lib/tor/ttp/` | Tor `DataDirectory`: entry guards, consensus cache | Reduces bootstrap time from ~30s to ~3s across sessions |

---

## 4. External Network Endpoints

TTP contacts the following external URLs exclusively for session verification and diagnostics. No telemetry or tracking data is ever sent.

| URL                                   | Trigger                  | Purpose                                          |
| :------------------------------------ | :----------------------- | :----------------------------------------------- |
| `https://check.torproject.org/api/ip` | `ttp start`, `ttp check`, `ttp check-leak` | Exit IP and the `IsTor` verdict. The only endpoint allowed to assert that traffic is on Tor. |
| `https://api.ipify.org?format=json`   | same (fallback)          | Exit IP only, if `check.torproject.org` does not answer. Never asserts `IsTor`. |
| `https://ifconfig.me/all.json`        | same (fallback)          | Second fallback for the exit IP. Never asserts `IsTor`. |

`ttp check-leak` also runs `dig` against `check.torproject.org` and `whoami.ipv4.akahelp.net` when `dig` is installed; those go through the system resolver, and therefore through Tor.

While a session is active, these requests go through Tor like any other traffic, which is what makes them a check. When `ttp` runs as root, the requests are made by a child process running as `nobody`, so the root process never parses what these services send back. `ttp status` and `ttp monitor` only read local observations, including any previously recorded Tor verdict; neither contacts these endpoints.
