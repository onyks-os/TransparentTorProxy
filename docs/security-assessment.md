# TTP – Security Assessment & Threat Model

**Version:** 1.0  
**Last Updated:** 2026-12-29  
**Scope:** Transparent Tor Proxy (TTP) v0.6.0  
**Methodology:** STRIDE per component

> This document provides a structured threat model and risk assessment for TTP. It is intended for security auditors, contributors evaluating the security posture of the project, and users who want to understand the residual risks before deploying TTP in high-risk scenarios.

---

## 0.5.0 supervision and delivery update

[ADR 0013](decisions/0013-session-evidence-and-notifications.md) replaces cached
watchdog flags and best-effort terminal broadcasts with evidence and explicit
requirements. `Type=notify` readiness follows initial evaluation; systemd detects
lost progress and an independent handler attempts containment. Kernel JSON is
checked against the expected emergency rules, not an observed ruleset hash.
Atomic table replacement removes altered declarations as well as rules.

Records are private, atomic, bounded and session-specific. Their timestamps use
CLOCK_BOOTTIME and include boot/service identity. Root stop intent survives lock
removal; a restarted supervisor cannot clear an emergency. DNS/TLS/HTTP failure
is inconclusive, while a validated negative from a non-exempt probe requests
isolation. An application failure never proves the killswitch is present.

The optional notification agent runs as the recipient without capabilities,
uses authenticated Unix IPC and sends fixed event descriptions without IPs,
bridge lines or browsing destinations. The desktop server's acceptance ID proves
neither display nor human attention. No agent operation changes network policy.
A missing notification alone does not isolate; CLI/journal retain diagnostics.
There is no promise of notification without a running producer and delivery
channel, nor continuous integrity monitoring when no watchdog was selected.

The optional `ttp monitor` terminal view ([ADR 0014](decisions/0014-passive-monitor.md))
repeats the passive status observation. It neither probes the Internet nor
changes firewall/session state. Failed observations replace the current view
with UNKNOWN; a cached Tor verdict is labeled as historical. The bounded
timeline is process-local and starts when the command opens, so it cannot
serve as an audit log or unattended alert. Observed text is rendered without
terminal control characters. The root-owned terminal and its scrollback may
contain private session diagnostics; operators should treat them accordingly.

Disposable-container tests cover real systemd/nftables failure and restart paths
and private D-Bus delivery. They do not replace VM lifecycle/capture tests or
prove every desktop environment renders notifications. Timing budgets bound
attempts; process scheduling and kernel/service failures prevent absolute
zero-latency guarantees. A privileged administrator can remove all protection.

## Table of Contents

Managed Tor virtual destinations are reserved before LAN exemptions:
`10.192.0.0/10` and `fc00::/8`. TCP is redirected to Tor and unredirected
synthetic traffic is rejected. E01 reproduced direct virtual-address egress
under the old LAN ordering with real onion mappings; the calibrated VM gate
checks both families, working onion HTTP and a targeted rule-removal mutant.
Ordinary `fd00::/8` ULA remains available. See
[onion/LAN compatibility and evidence limits](web/how-to/onion-addresses.md),
including explicit bypasses, external daemons and stale cached mappings.

The 0.5.0 required-VPN mode adds a public-profile selection boundary and
independent egress enforcement ([ADR 0015](decisions/0015-required-vpn-before-tor.md)).
UUID, endpoint, marks and interface identities are validated before privileged
rule construction; no secret API is called. Device state is not remote liveness.
Atomic kernel guard installation precedes Tor startup and cleanup retains it
when termination cannot be confirmed. A changed route cannot authorize direct
Tor egress. Root can still delete protection; incompatible provider clients can
disrupt it and are unsupported. DHCP/IPv6 neighbor-discovery exceptions and ARP
are outside the encrypted payload path. Mandatory watchdog response is bounded,
not instantaneous. See [VPN limits and release qualification](web/how-to/vpn.md).

1. [Security Objectives](#1-security-objectives)
2. [Trust Boundaries & Assets](#2-trust-boundaries--assets)
3. [Threat Model (STRIDE)](#3-threat-model-stride)
4. [Known Limitations & Residual Risks](#4-known-limitations--residual-risks)
5. [Supply Chain Security](#5-supply-chain-security)
6. [Security Controls Summary](#6-security-controls-summary)
7. [Out of Scope](#7-out-of-scope)

---

## 1. Security Objectives

TTP is designed to achieve the following security properties, in order of priority:

| ID | Objective | Description | Verified by (level) |
| :--- | :--- | :--- | :--- |
| OBJ-1 | **Traffic Confidentiality** | All TCP traffic from the host must be routed through Tor. No cleartext traffic must reach the ISP. | **acceptance**: `.github/workflows/lifecycle.yml#chaos` (TCP egress observed from outside the VM); system: `tests/test_integration.py::test_full_ttp_flow` |
| OBJ-2 | **DNS Leak Prevention** | All DNS queries must be resolved by Tor's internal resolver. System, application, or browser-level DNS must not bypass the Tor network. | **acceptance**: `.github/workflows/lifecycle.yml#chaos` (continuous DNS streams), `.github/workflows/lifecycle.yml#applications` (browsers with the system's DNS and with DNS over HTTPS); integration: `tests/test_nse_rules.py::test_dns_is_not_allowed_to_escape` |
| OBJ-3 | **IPv6 Routing & Leak Prevention** | IPv6 is dropped by default. With `--ipv6` it goes through Tor, or is still dropped if the host has no IPv6 loopback. | **acceptance**: `.github/workflows/lifecycle.yml#automap` (dual-stack), `.github/workflows/vpn-vm.yml#required-vpn`; integration: `tests/test_nse_rules.py::test_ipv6_is_not_allowed_to_escape` |
| OBJ-4 | **Crash-Safety / Fail-Closed** | If TTP crashes, the network must be restored to a known state. The system must never be left in a half-configured state that leaks traffic. | **acceptance**: `.github/workflows/lifecycle.yml#startup` (start interrupted at each phase), `.github/workflows/lifecycle.yml#chaos` |
| OBJ-5 | **Integrity of Session State** | The session lock and runtime configuration must not be tampered with by unprivileged processes. | **system**: `tests/test_integration.py::test_an_unprivileged_process_cannot_alter_the_session_state` (in a real session, `nobody` cannot write, create or replace anything under `/run/ttp`); unit: `tests/test_runtime_records.py::test_untrusted_record_types_and_permissions_are_rejected` |
| OBJ-6 | **Supply Chain Integrity** | TTP release artifacts must be signed. Dependencies must be audited for known CVEs. | **acceptance**: `.github/workflows/verify-release.yml#verify` (Sigstore bundle and SHA256SUMS of the published release); system: `.github/workflows/ci.yml#reproducible-build` |

> **Critical Disclaimer:** TTP is a best-effort privacy tool. It is **not** a guarantee of anonymity. See [Section 4](#4-known-limitations--residual-risks) for explicit residual risks.

---

## 2. Trust Boundaries & Assets

### 2.1 Trust Boundaries

```text
┌─────────────────────────────────────────────────────────┐
│  TRUST BOUNDARY: Root Process (ttp running as root)      │
│                                                           │
│  ┌──────────────┐   ┌────────────┐   ┌───────────────┐  │
│  │  ttp CLI     │──▶│  nftables  │──▶│  Linux Kernel │  │
│  │  (Python)    │   │  (inet ttp)│   │  (netfilter)  │  │
│  └──────────────┘   └────────────┘   └───────────────┘  │
│         │                                                 │
│         │           ┌────────────┐   ┌───────────────┐  │
│         └──────────▶│  systemd   │──▶│  ttp-tor.svc  │  │
│                     └────────────┘   └───────────────┘  │
│         │                                                 │
│         └──────────▶ /run/ttp/ (tmpfs) — volatile lock   │
└─────────────────────────────────────────────────────────┘
         │
         ▼ (all traffic exits via)
┌──────────────────────────────────┐
│  TRUST BOUNDARY: Tor Network      │
│  (Entry Guards → Relays → Exit)  │
└──────────────────────────────────┘
         │
         ▼
┌──────────────────┐
│  PUBLIC INTERNET │
└──────────────────┘
```

### 2.2 Protected Assets

| Asset                           | Classification          | Where Stored                                      |
| :------------------------------ | :---------------------- | :------------------------------------------------ |
| Session lock file (PID, config) | Sensitive (runtime)     | `/run/ttp/ttp.lock` (tmpfs, root-only)            |
| Tor control auth cookie         | Secret                  | `/run/tor/ttp/auth_cookie` (tmpfs, tor-user-only) |
| Tor Entry Guard state           | Sensitive (performance) | `/var/lib/tor/ttp/` (root-owned)                  |
| Generated `torrc`               | Configuration           | `/run/tor/ttp/torrc` (tmpfs, root-only)           |
| User's real IP address          | **Highly sensitive**    | Never stored by TTP                               |
| User's DNS queries              | **Highly sensitive**    | Routed through Tor's DNSPort, never logged by TTP |

---

## 3. Threat Model (STRIDE)

### 3.1 `ttp/firewall/` Package — nftables Rules

| ID | Threat                                            | STRIDE Category        | Description                                                                                    | Mitigation                                                                                                                              | Residual Risk                                                   |
| :--- | :------------------------------------------------ | :--------------------- | :--------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------- |
| THR-FW-1 | Rule injection via concurrent `nft` command       | Tampering              | An attacker with root access runs `nft` to add bypass rules to `inet ttp` table                | Atomic rule load via `nft -f` ensures consistent state at load time. With `--watchdog`, any modification of the table engages the emergency killswitch; the watchdog does not try to re-apply the session rules. Once engaged, the watchdog stays and re-applies the killswitch whenever its table is removed or altered, until `ttp stop` (#77). | **Low.** Requires root compromise. The session table must match, rule for rule, the fingerprint `ttp start` recorded (`nft -s list table`, #80); before that, only chain names were checked and a flushed table leaked everything undetected. A removed or altered session table wakes the watchdog through an nftables event and reaches the killswitch in tens of milliseconds (31-48 ms measured); before #81 that subscription was silently undone and detection waited for the 15 s periodic check (0.2-8.5 s measured). A removed or altered killswitch is restored within ~1 s. |
| THR-FW-2 | Redirect silently stops matching                  | Information Disclosure | The NAT redirect is present in the table but no longer matches the traffic it should — a competing `nat` chain that DNATs first, a rule reordered by a concurrent write. The ruleset still *looks* correct, so shape-based checks pass. | For plain DNS a competing `nat` chain *can* take the connection first: the kernel accepts `nat` chains down to priority -199, below TTP's -150, and the first one to bind a connection ends NAT evaluation for it. `filter_out` therefore rejects any query whose original destination port was 53 and which is not headed for loopback, ahead of the LAN bypass that would otherwise accept a rewrite to a LAN resolver (#29; measured in `tests/test_nse_rules.py`). That reject, like the one for any other un-redirected TCP connection, carries a named counter and is unreachable while the redirect works (ADR 0012), so the watchdog treats a rise in either since its previous check as an integrity failure (a first reading is compared against zero). The DNS/UDP integration fixture uses exact-payload observations outside the protected network namespace with pre/post controls; reply shape and global redirect counters do not attribute an individual query's path. | **Low.** Detected within one watchdog cycle. A counter that cannot be read is reported absent, so the check degrades to "unknown", never to "clean". |
| THR-FW-3 | Pre-existing connections survive rule application | Information Disclosure | TCP connections established before `ttp start` continue in cleartext                           | No `ct state established accept` anywhere, so their packets reach the catch-all, which answers TCP with a reset. `filter_out` accepts traffic to the host's own addresses so that reset (and the ICMP error for UDP) reaches the local socket: before #36 the catch-all rejected those error replies too on a public address, and the application hung until its own timeout. Measured in `tests/test_nse_rules.py` for a sending and a receive-only connection, with a LAN connection shown to survive. | **Low.** Nothing escapes either way; a connection is reset at its next packet in either direction. An idle one lives until then, carrying nothing. |
| THR-FW-4 | LAN bypass creates cleartext side-channel         | Information Disclosure | Local LAN traffic (RFC 1918) bypasses Tor, revealing internal network topology                 | Off by default since 0.6.0 (#329); `--lan-bypass` opens it with a warning. `ttp start` refuses to cut its own SSH session.                | **Low.** Opt-in; user-controlled.                                |
| THR-FW-5 | Outbound traffic leak during session teardown     | Information Disclosure | During graceful teardown, closing active Tor circuits could leak in-flight packets in cleartext | A temporary teardown lockdown rule drops all non-loopback outbound traffic (excluding Tor UID). Sockets of redirected connections are destroyed and verified gone before conntrack is flushed and the rules are removed; otherwise stop fails and keeps them. | **Low.** Outgoing paths are locked, and redirected sockets closed, before rules are destroyed. An orphan surviving the old fixed reject window was observed to send its FIN in cleartext after stop (fixed in 0.5.0). |
| THR-FW-6 | nftables rule persistence after crash             | Elevation of Privilege | If TTP crashes, `inet ttp` rules might remain without DNS overlay, creating inconsistent state | Watchdog detects inconsistency; `ttp stop --restore-only` performs forced cleanup; `ttp start` detects orphaned lock and auto-restores. | **Low.** Multiple recovery paths exist.                         |
| THR-FW-7 | Another tool flushes the whole ruleset | Information Disclosure | `nft flush ruleset`, or a start, restart or reload of `nftables.service` with its stock file, removes every table on the machine, TTP's included. No attacker is needed: it is ordinary administration | The watchdog (on by default) sees the change and engages the emergency killswitch, which holds until `ttp stop`. ufw, firewalld, Docker and `wg-quick` change only their own tables. Both are measured in a VM (`scripts/vm/lifecycle/firewall_managers.py`). The guide on other firewalls says to stop TTP first | **Medium.** Traffic can leave in cleartext until the watchdog reacts: one and two attempts of about 500 in two VM runs. With `--no-watchdog` nothing reacts. TTP does not use nftables' table ownership (`flags owner, persist`), which refuses a flush by another process while the owner lives. |
| THR-FW-8 | IPv6 neighbour discovery leaves in cleartext | Information Disclosure | With `--ipv6`, the host asks for its gateway's link address and answers its neighbours, so whoever shares the link sees that it is there and which neighbour it looks for. A program could also write data into such a message | Only with `--ipv6`: otherwise all IPv6 is dropped. Only solicitations and advertisements from the kernel itself, which programs cannot fill, and router solicitations to `ff02::2`, which no router forwards. A program's own neighbour message is rejected, root's included. Without the exception, exempt IPv6 traffic stopped once the kernel forgot the gateway (#406) | **Accepted by design**: the same as ARP for IPv4, which this table does not see. Tests: `tests/test_nse_boundaries.py` |

### 3.2 `dns.py` — DNS Overlay

| ID | Threat                                  | STRIDE Category        | Description                                                                        | Mitigation                                                                                                                         | Residual Risk                                                                                                            |
| :--- | :-------------------------------------- | :--------------------- | :--------------------------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------- |
| THR-DNS-1 | Application-level DNS bypass (DoH, DoH/QUIC) | Information Disclosure | Browsers using DNS-over-HTTPS (TCP) or HTTP/3 QUIC (UDP 443) bypass the system resolver entirely | 3-layer defense: (1) NAT output redirects all TCP/443 to Tor TransPort; (2) `torrc` maps DoH canary domains to `0.0.0.0`; (3) nftables rejects all other UDP, QUIC included, and any TCP that was not redirected. | **Low** for the address: no query leaves outside Tor. **Medium** for privacy: a DoH or DoT resolver still sees the names, coming from a Tor exit. Turn DoH/Secure DNS off in the browser to keep names on Tor's own resolver. |
| THR-DNS-2 | Stale mount stack from prior crash      | Denial of Service      | Multiple stale bind-mounts on `/etc/resolv.conf` block normal operation            | Pre-start cleanup iterates `/proc/mounts` and removes stale layers                                                                 | **Low.** Handled at startup.                                                                                             |
| THR-DNS-3 | Symlink attack on `/etc/resolv.conf`    | Tampering              | On systemd systems, `/etc/resolv.conf` is a symlink; an attacker could redirect it | TTP resolves the real path via `os.path.realpath()` before mounting                                                                | **Low.** Mitigated; requires root to modify the symlink target.                                                          |
| THR-DNS-4 | DNS query content analysis by exit node | Information Disclosure | Tor exit nodes can observe DNS queries if not using Tor's internal resolver        | TTP forces all DNS through Tor's `DNSPort` — queries never leave the Tor circuit as plaintext                                      | **Low (by design).** Tor DNS resolution is used.                                                                         |
| THR-DNS-5 | Another program holds the DNSPort | Information Disclosure | The port is unprivileged: while Tor does not hold it, a local user can bind it and receive the names every other user looks up | An input rule delivers DNS on that port only to sockets in Tor's cgroup: `ttp-tor.slice`, or `system.slice` for an external Tor that is a system service | **Low** with a managed Tor. **Medium** with an external Tor: other system services pass the rule, and a Tor started by hand gets no rule at all. |

### 3.3 `tor_install.py` / `tor_control.py` — Tor Daemon

| ID | Threat                                  | STRIDE Category        | Description                                                                                   | Mitigation                                                                                                | Residual Risk                                                      |
| :--- | :-------------------------------------- | :--------------------- | :-------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------- |
| THR-TOR-1 | Malicious Tor package from distribution | Tampering              | A compromised package manager provides a backdoored Tor binary                                | TTP uses the OS-native package manager (apt, dnf, pacman) which verifies package signatures               | **Low.** Depends on distribution integrity; outside TTP's control. |
| THR-TOR-2 | Forged SELinux policy revision stamp    | Tampering              | TTP records the policy revision it installed in `/var/lib/ttp/selinux-policy-version`, because `semodule` reports presence but not version. A writer of that file could assert a revision that is not loaded, suppressing the reinstall. | The file and its directory are root-owned. The stamp can only ever *suppress* a recompile, and a host left without the current policy is one where Tor cannot bind its DNSPort: `start` then fails verification and exits `3` with the kill-switch standing, rather than routing anything in cleartext. A missing or unreadable stamp reads as "not current". | **Low.** Requires root; fails closed, and the worst non-root outcome is a redundant recompile. |
| THR-TOR-3 | Tor control socket unauthorized access  | Elevation of Privilege | An unprivileged process connects to `/run/tor/ttp/control.sock` and sends `SHUTDOWN`          | Socket permissions: `CookieAuthentication 1` + `ControlSocketsGroupWritable 1` with the Tor service group | **Low.** Cookie auth required; socket group-restricted.            |
| THR-TOR-4 | Tor never bootstraps after the rules are applied | Information Disclosure | `start` applies the ruleset at step 2 but only observes the bootstrap at step 5. A failure there finds the ruleset, the DNS overlay and the lock already in place. | Kill-switch `REJECT` rule and `policy drop` block everything that is not explicitly bypassed. The session is left standing rather than torn down, and `start` exits `3` (not `0`) so a caller cannot read the blocked network as a success. A Tor that dies *during startup* no longer reaches this row: the unit is `Type=notify`, so `systemctl restart` fails at step 1 with Tor's own journal lines attached, before any rule is written. What remains here is the narrower case of a daemon that starts correctly and then fails to bootstrap. | **Low.** Fail-closed by design. |
| THR-TOR-5 | Tor service fails to start before the rules are applied | Information Disclosure | `setup_managed_tor` exits at step 1, so no rule has been written yet. Under `ttp restart` the previous session has already been torn down, so the host is left on plain clearnet rather than protected. | Teardown restores the network to its known pre-TTP state instead of a half-configured one, prints `Traffic in cleartext`, and `start` exits `1`. | **Low, provided the operator reads the exit code.** Fail-*open* by construction: this is requirement 4 (crash-safety), not a silent leak - but a user who assumes `restart` failed *safely* would be wrong. |
| THR-TOR-6 | Hostile verification endpoint           | Elevation of Privilege | `start` and `check` fetch JSON from `check.torproject.org` and two IP echo services. TLS, HTTP and JSON parsing of data a third party chose ran in the root process | As root, the fetch runs in a child as `nobody` (`ttp/netprobe.py`), which hands back at most four fields reduced to their types and bounded lengths; root validates them again and only `check.torproject.org` may assert `IsTor`. `nobody` is never in a bypass list, so the probe goes through Tor. If the child cannot run (an install under a home directory `nobody` cannot read), the fetch falls back to the root process and logs why | **Low** |
| THR-TOR-7 | Malicious Tor exit node                 | Information Disclosure | Tor exit node observes unencrypted cleartext traffic (HTTP, unencrypted protocols)            | Out of scope for TTP. Users must use TLS at the application layer.                                        | **High (inherent Tor limitation).** Not addressable by TTP.        |

### 3.4 `state.py` — Lock File & Session

| ID | Threat                                   | STRIDE Category        | Description                                                          | Mitigation                                                           | Residual Risk                 |
| :--- | :--------------------------------------- | :--------------------- | :------------------------------------------------------------------- | :------------------------------------------------------------------- | :---------------------------- |
| THR-STATE-1 | Lock file tampering by unprivileged user | Tampering              | An attacker modifies `/run/ttp/ttp.lock` to spoof session state      | Lock file is owned by root (`chmod 600`); tmpfs path is root-managed | **Low.** Requires root.       |

### 3.5 `watchdog/` — Session Watchdog Package

| ID | Threat                               | STRIDE Category   | Description                                                                        | Mitigation                                                                                              | Residual Risk                                                                                       |
| :--- | :----------------------------------- | :---------------- | :--------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------ | :-------------------------------------------------------------------------------------------------- |
| THR-WD-1 | Watchdog service killed by attacker  | Denial of Service | An attacker with root access kills `ttp-watchdog.service` to disable monitoring    | On by default. The rules and the DNS overlay stay in the kernel without it, and systemd restarts it: killed or frozen, no packet left in the chaos sweep (F02) | **Medium.** Root can stop it for good. From then on nothing notices a changed rule. |
| THR-WD-2 | False-positive killswitch activation | Denial of Service | A transient system event (e.g., systemd reload) triggers the two-strike killswitch | Two-strike policy (first failure triggers healing, second triggers killswitch); 3s stabilization window | **Low.** Designed to minimize false positives.                                                      |
| THR-WD-3 | A local user exhausts Tor | Denial of Service | Any user can open connections until Tor no longer answers the watchdog | A Tor that does not answer within 4 s is restarted once and checked again; before, one timeout cut the host off until `ttp stop` | **Medium.** The user can repeat it, and Tor is unavailable meanwhile. Nothing leaves in cleartext. |

### 3.6 `ttp split-tunnel` — cgroups v2 Bypass

| ID | Threat | STRIDE Category | Description | Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| THR-BYP-1 | Slice hijacking by unprivileged user | Elevation of Privilege | An unprivileged process writes its own PID to `/sys/fs/cgroup/ttp.slice/ttp-bypass.slice/cgroup.procs` to escape Tor routing | Slice controller cgroup directories are owned by root and writable only by root. `systemd-run` commands targeting `ttp-bypass.slice` require sudo/root privileges. | **Low.** Standard user processes cannot migrate themselves to the bypass slice. |
| THR-BYP-2 | Insecure slice file configurations | Tampering | An attacker modifies `/run/systemd/system/ttp-bypass.slice` to gain persistent bypass or alter slice settings | Slice definition files are created dynamically on-demand, owned by root, and deleted upon `ttp stop`. | **Low.** Requires root access to edit systemd slice configurations. |
| THR-BYP-3 | Indirect egress through an exempt program | Information Disclosure | An ordinary process asks a local proxy, resolver or other service that runs under an exempt identity (a bypassed UID/GID, `ttp split-tunnel`, root with `--allow-root`) to send for it. nftables matches the owner of the socket, not the requester | None in the ruleset. Nothing but Tor is exempt by default, and TTP's Tor opens no SOCKS port (`SocksPort 0`). Its control socket is limited to Tor's account and group. Documented in the user bypass guide; measured in `tests/test_nse_boundaries.py` | **Accepted.** It follows from the exemption the administrator asked for. |

### 3.7 `ttp-watchdog` — Privilege-Separated Watchdog Daemon

> **Corrected in 0.4.9.** Until 0.4.9 this section overstated the separation in
> two ways, both found by the [September 2026 audit](security/audit-2026-09.md).
> `NoNewPrivileges=yes` was described here but never emitted into the generated
> unit. And `ensure_runtime_dir()` chowned all of `/run/ttp` to the
> `ttp-watchdog` account, so "no write access to system directories" did not
> hold: that account could replace root's lock, log, `resolv.conf` and nftables
> ruleset with symlinks and redirect a root-privileged write. Both are fixed —
> the directory stays root-owned and the unit emits the directive — but the
> residual risk below is stated for the *fixed* design, not the prior one.

| ID | Threat | STRIDE Category | Description | Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| THR-WDD-1 | Watchdog process compromise | Elevation of Privilege | An attacker exploits the watchdog to execute arbitrary code with full root privileges | The watchdog drops all root privileges, running under the unprivileged user `ttp-watchdog` with `NoNewPrivileges=yes` and the minimal set of capabilities (`CAP_NET_ADMIN`). | **Low.** The watchdog holds `CAP_NET_ADMIN`, so it can program nftables directly; it has no write access to system directories and cannot run administrative shell commands. |
| THR-WDD-2 | Insecure Polkit rules authorization | Tampering | An attacker bypasses authentication checks to start/stop the watchdog service | `50-ttp-watchdog.rules` grants `manage-units` to the `ttp-watchdog` account alone, and only for `ttp-tor.service` and `ttp-watchdog.service`. Measured on Debian 13 with polkitd 126: `ttp-watchdog` can restart `ttp-tor`, but not another unit, and another account cannot restart `ttp-tor`. The native packages depend on polkit, which reads the rule. | **Low.** Standard Polkit controls prevent unauthorized service state tampering. |

### 3.8 systemd-resolved — DNS Resolution Edge Cases

| ID | Threat | STRIDE Category | Description | Mitigation | Residual Risk |
| :--- | :--- | :--- | :--- | :--- | :--- |
| THR-RES-1 | DBus API query bypass | Information Disclosure | An application queries resolved via DBus IPC directly, bypassing the `/etc/resolv.conf` bind-mount overlay | Outbound DNS queries originating from the systemd-resolved daemon process are intercepted by the TTP NAT output firewall rules and forced through Tor's `DNSPort` on loopback. | **Low.** Intercepting outbound port 53 traffic from resolved guarantees DBus bypass queries are still Tor-resolved. |
| THR-RES-2 | resolved fallback DNS servers leak | Information Disclosure | resolved falls back to compiled-in Google/Cloudflare DNS servers, bypassing Tor | All outbound cleartext DNS queries (UDP/TCP port 53) are strictly intercepted by nftables. Direct WAN DNS queries are dropped/rejected. | **Low.** Fail-closed firewall ensures no fallback queries escape in cleartext. |

#### systemd-resolved Interaction Matrix

| systemd-resolved State | Resolv.conf Configuration | TTP Action & Mitigation | Risk Level |
| :--- | :--- | :--- | :--- |
| **Active (Stub Mode)** | Symlink to `/run/systemd/resolve/stub-resolv.conf` (pointing to `127.0.0.53`). | TTP applies bind-mount overlay to the target file. systemd-resolved's stub listener queries are hijacked by TTP firewall rules and redirected to Tor DNSPort. | **Low.** DNS queries to `127.0.0.53` are securely forced into Tor. |
| **Active (Static Mode)** | Symlink to `/lib/systemd/resolv.conf` or `/usr/lib/...` | TTP resolves realpath and bind-mounts. Outgoing queries to external DNS servers are blocked by nftables filter drop rules. | **Low.** Fail-closed firewall blocks leaks. |
| **Inactive** | Static file (managed by NetworkManager/dhclient). | TTP bind-mounts directly on `/etc/resolv.conf`. | **Low.** Overlay mount forces nameserver `127.0.0.1`. |
| **Resolved DBus Query Bypass** | Direct DBus IPC from applications (e.g. systemd-resolved API). | resolved query is processed by systemd-resolved daemon, which attempts upstream DNS resolution. The upstream query is intercepted by TTP nftables output rules and redirected to Tor DNSPort. | **Low.** NAT redirection catches outbound DNS queries on port 53. |

### 3.9 `cli.py` — Entry Point & Privilege Escalation

| ID | Threat                                       | STRIDE Category        | Description                                                          | Mitigation                                                                                                               | Residual Risk                                                      |
| :--- | :------------------------------------------- | :--------------------- | :------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------- |
| THR-CLI-1 | `ttp` binary replaced with malicious version | Tampering              | An attacker replaces the `ttp` binary installed in `/usr/local/bin/` | Release artifacts are signed via Sigstore; native packages use OS package manager signature verification                 | **Low.** Requires root or write access to installation path.       |
| THR-CLI-2 | Argument injection via `--split-tunnel-user`       | Elevation of Privilege | Malicious input in `--split-tunnel-user` could be passed to shell commands | User/group names are resolved via Python's `pwd`/`grp` libraries to numeric UIDs/GIDs before use; no shell interpolation | **Low.** Mitigated by library-level resolution.                    |
| THR-CLI-3 | Reading files through `--bridge-file`        | Information Disclosure | `ttp start` runs as root and opened the caller-supplied path as root. Rejected lines were echoed in the error, and any line whose first token contained `:` - every line of `/etc/shadow` - was accepted and written into the torrc. Where sudo is granted for `ttp` alone, that read root-only files (GHSA-wc5v-93m5-3vc6, 0.4.5-0.4.10) | Fixed in 0.4.11. Under sudo or pkexec the file is read by a child running as the caller, with the caller's groups, so the kernel applies the caller's permissions; root never opens the path. A bridge address must be an IP and a port. Errors name the line number, never its content | **Low** after the fix. Before it: **Medium**, conditional on a sudoers rule limited to `ttp` |
| THR-CLI-4 | Python dependency compromise                 | Tampering              | A compromised version of `typer`, `stem`, or `rich` is installed     | Dependabot monitors for CVEs; `pip-audit --path .` is part of the security workflow                                      | **Medium.** Inherent supply-chain risk for any Python application. |

---

## 4. Known Limitations & Residual Risks

This section documents risks that are **by design**, **inherent to Tor**, or **out of scope** for TTP to mitigate.

> [!CAUTION]
> If you are a whistleblower, journalist, or person at high personal risk, **do not rely on TTP alone**. Use [Tails OS](https://tails.net/) or the official [Tor Browser](https://www.torproject.org/) instead.

| Risk                                       | Severity   | Description                                                                                                                  | User Mitigation                                                                  |
| :----------------------------------------- | :--------- | :--------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------- |
| **Malicious Tor exit node**                | High       | Exit nodes can read unencrypted traffic (HTTP, SMTP, etc.)                                                                   | Always use HTTPS/TLS at the application layer                                    |
| **Browser-level DNS-over-HTTPS**           | Medium     | A browser with DNS over HTTPS asks its own provider instead of Tor's resolver. The query travels through Tor, measured with Chromium and Firefox (A01), but that provider sees every name. | Disable "Secure DNS" in browser settings for all standard browsers               |
| **Double Tor hop (Tor Browser)**           | Low/Medium | Using Tor Browser while TTP is active creates a double-hop that degrades anonymity                                           | Use a standard browser (Firefox) while TTP is active                             |
| **Application-level identifier leaks**     | High       | Cookies, browser fingerprint and logged-in accounts identify you regardless of IP routing                    | Use a fresh browser profile; avoid logging into personal accounts                |
| **IPv6 loopback unsupported**              | Low/Medium | If IPv6 loopback is unsupported by the host OS, IPv6 connectivity is lost since TTP drops all IPv6 to prevent leaks          | Ensure the host kernel supports IPv6 loopback for full dual-stack routing        |
| **Kernel network namespace bypass**        | High       | Applications in their own network namespace whose packets never cross the host's IP stack (macvlan/ipvlan containers, VMs on a Linux bridge) bypass nftables entirely | Out of scope; TTP only controls the host network namespace. Routed namespaces - Docker's default bridge network - are forwarded by the host, and `filter_forward` drops them (`tests/test_nse_boundaries.py`, which also shows that bridged, macvlan and ipvlan guests are not contained) |
| **Timing correlation attacks**             | High       | A global passive adversary can correlate entry/exit traffic timing to deanonymize users                                      | Inherent Tor limitation; not addressable by TTP                                  |
| **Physical access / kernel-level rootkit** | Critical   | If the host OS is compromised at the kernel level, no user-space tool can provide security guarantees                        | Use full disk encryption; operate from a live OS (Tails) for high-risk scenarios |

### 4.1 Toggleable Proxy Model vs. Whonix Gateway/Workstation Compartmentalization

TTP runs as a local transparent proxy on the host, meaning it can be toggled on and off at runtime. This introduces fundamental design differences and increased risks compared to dedicated gateway architectures like Whonix:

1. **Lack of Physical/Virtual Isolation**:
   In Whonix, the workstation VM is completely isolated and has no physical network path to the WAN; its only network interface connects to the gateway VM, which forces all traffic through Tor. Under TTP, everything runs in the same host namespace. If the TTP firewall or service fails, or if a user-space application bypasses the routing rules (e.g. via specific namespaces, custom routing tables, or raw socket creation by privileged processes), cleartext leaks can occur.

2. **Transition and Toggle Leak Risks**:
   Since TTP is toggleable, active connections, sockets, and local caches (such as DNS) exist before `ttp start` and after `ttp stop`. Applications may establish cleartext sessions that survive TTP's initialization, or leak packets during startup/shutdown phases before rulesets are atomically committed.

3. **No Defense-in-Depth against Root Compromise**:
   If a host running TTP is compromised, root processes can easily disable nftables, bypass UID/GID exemptions, or read memory directly. In a segmented Gateway/Workstation model, compromising the Workstation VM does not compromise the Gateway's routing integrity.

### 4.2 Leak Testing Requirements (Zero-Leak Assertions)

TTP's Network Sandbox Engine (NSE) test suite programmatically validates the firewall ruleset against leaks. The testing requirements are modeled after official industry leak-testing protocols:

- **Whonix Dev Leak Tests**: Ref. [Whonix Dev/Leak Tests Wiki](https://www.whonix.org/wiki/Dev/Leak_Tests)
- **Tor Project Wiki Leak Tests**: Ref. [Tor Project Torify Leak Testing](https://gitlab.torproject.org/legacy/trac/-/wikis/doc/TorifyHOWTO)

The NSE environment asserts at the link layer that:

1. No TCP/UDP packets escape the WAN interface except those generated by the Tor daemon user (UID) or explicit cgroup bypasses.
2. All DNS traffic is intercepted and redirected to Tor's DNSPort, with zero cleartext DNS queries escaping to standard nameservers.
3. No IPv6 traffic escapes to the WAN if IPv6 routing is disabled or unsupported.

Real applications are measured in a VM (`.github/workflows/lifecycle.yml#applications`):
Chromium, Firefox, curl, apt, pip, ssh and a program that ignores proxies. Every frame
that leaves the guest must go to a relay Tor itself lists, and WebRTC must learn no
address from a STUN or TURN server.

### 4.3 Lifecycle Transitions: What Is Measured and What Is Not

Every containment assertion in TTP's suite is about a **steady state**: a ruleset is
loaded into a namespace, a packet is fired, and its absence on the wire is asserted.
The leaks that happen to real users are in the **transitions** — the seconds in which
the ruleset, the DNS overlay, the Tor process and the lock file are not all in the
same state. This section says which transitions are measured, so that the ones that
are not cannot be mistaken for the ones that are.

**Measured.** The third column matters as much as the second: two of these are checked on
the wire on every commit, one as unit tests, and one in a VM on a narrower trigger, and a
reader should not have to guess which.

| Transition | What is asserted | Where it runs |
| :--- | :--- | :--- |
| The teardown lockdown window | `apply_teardown_lockdown()` closes the LAN/bypass traffic that TTP otherwise permits, and still exempts the Tor UID — which `do_stop` needs, because it applies the lockdown *before* asking Tor to close its circuits. | `tests/test_nse_rules.py`, on the wire, in CI on every commit |
| A completed teardown | `destroy_rules()` leaves no `inet ttp` table behind and the host reaches the WAN again. A teardown that strands the lockdown rule would remove the user's network with no session left to explain it. | Same |
| `ttp start` failing mid-sequence | The four rollback branches in `ttp/commands/start.py` each unwind a different amount of state. | Unit tests, in CI on every commit. Not on the wire |
| A live session under tampering | Thirteen faults are bracketed by external QEMU phase beacons. An ordinary identity continuously attempts TCP, UDP and DNS in both families, with pre/post controls, sequence/cadence checks and a final hold. Any initial egress remains a leak in the report. Deliberate privileged enforcement removal is a measured exposure/recovery experiment; it does not establish uninterrupted containment. Legacy public-IP/canary audits remain separate recovery observations. See the [full evidence contract](web/how-to/continuous-fault-evidence.md). | In a VM, `.github/workflows/lifecycle.yml`, chained/fresh/no-bypass variants. The standalone `make chaos-monkey` audits do not measure the initial interval. |

**Measured in a VM.** `scripts/vm/lifecycle/transitions.py` boots a disposable guest - Debian 13,
whose network is brought up by systemd-networkd, and Fedora 44, by NetworkManager - under
QEMU and records every packet it sends with QEMU's `filter-dump`, outside
the guest and below TTP's own firewall. Inside the guest, NSE stimulus streams
running as an ordinary non-bypassed user keep trying to reach `198.51.100.7`
(TEST-NET-2, never a Tor relay) over UDP/53 and TCP/80, between two beacons that
carry the guest's clocks. An attempt in a capture is a leak. An absence counts only
when the capture is intact, holds both beacons and covers every attempt, and no
time went untested except a measured suspend. With TTP stopped, every attempt must
be in the capture, or the run is void. At shutdown
the streams outlive every service, heartbeats replace the closing beacon, and a second
guest without TTP must be seen sending after the shutdown began. It runs in
`.github/workflows/lifecycle.yml` when the firewall, lifecycle or DNS code changes,
weekly, and on demand.

| Transition | What is asserted | Result |
| :--- | :--- | :--- |
| **Shutdown with an active session** | The session is one of the packaged `ttp.service`. No probe packet from the power-off request until systemd's final SIGTERM ends the streams, 0.9 to 1.6 s before the VM is off (at most 2, clock error included). | Holds on both guests, under systemd-networkd and under NetworkManager (Fedora 44, SELinux enforcing): the network goes down while TTP's rules are still loaded, whichever stops it. |
| **Suspend/resume onto a new network** | After S3 suspend, wake, and a move to a different subnet (new NIC, new lease), no probe packet, and the session is still `ACTIVE`. | Holds: rules, DNS overlay and Tor survive; Tor rebuilds circuits. |
| **Reboot with an active session** | The host comes back in one defined state, not half a session. | The session **ends**: no table, no overlay, no `/run/ttp`, `ttp status` says `INACTIVE`, and the host is **in cleartext** from the first minute (DNS and NTP in the capture). |

The reboot row is a statement of behaviour, not a pass: a TTP session is volatile by
design and nothing restores it at boot. An operator who reboots is unprotected until
they run `ttp start` again. The suite checks that this is what happens, so the day it
changes, it changes on purpose.

A mutant that exempts the probe's user from `nat output` and `filter_out` fails all
three containment checks, so the suite can go red.

**Three sweeps, each answering a different question.** *Chained*: one session takes
every fault in turn, so later faults meet what earlier ones left. *Independent*: a fresh
session before every fault, so each meets a healthy one. *Independent, no bypass*: no
canary either, because a bypass puts a rule in the table that the watchdog checks for -
with the canary configured, a flushed table was caught for a reason a normal session does
not have. There the positive control is the audited user's own audit before each
`ttp start`: weaker than same-pass, since it shows the audit could see a leak shortly
before rather than at that moment. Thirteen faults, including an `accept` inserted into
`filter_out` and its last rule deleted - changes that keep every chain name - and
the watchdog killed behind systemd's back or frozen until `ttp status` reports it
stale or systemd's `WatchdogSec` replaces it, with no egress allowed while it is down.
Three more touch what the watchdog trusts rather than the rules: systemd-resolved
restarted, a public resolver mounted over the DNS overlay, and the record directory
made unreadable until `ttp status` says so.

**Every audit is TCP and UDP.** TTP's `nat output` sends TCP to Tor whatever
`filter_out` does, so a fault that only opens `filter_out` lets UDP out while a TCP audit
still reads "held". Each audit therefore also asks a STUN server, over UDP, which address
its datagram came from; a leak on either channel is a leak, and a positive control must
have seen this host on both. On a build without #80 the no-bypass sweep fails at
`insert_accept`, on the UDP audit; with #80 and #81 the eight original faults are contained.

**What the sweep found.** Stopping `ttp-tor` also stopped the watchdog
([#75](https://github.com/onyks-os/TransparentTorProxy/issues/75)); after the killswitch
the watchdog exited and deleting it leaked everything
([#77](https://github.com/onyks-os/TransparentTorProxy/issues/77)); a flushed or altered
session table passed the integrity check
([#80](https://github.com/onyks-os/TransparentTorProxy/issues/80)); and the nftables
events meant to trigger the check never arrived
([#81](https://github.com/onyks-os/TransparentTorProxy/issues/81)).

**Every transition runs on both guests.** Until #85 shutdown ordering was measured under
systemd-networkd only; NetworkManager, which most desktop installs use, is now covered by
the Fedora guest, with the same probe, captures and positive control.

---

## 5. Supply Chain Security

### 5.1 Release Artifact Integrity

All TTP release artifacts (`.deb`, `.rpm`, `.whl`, `.tar.gz`) are signed using **Sigstore** (keyless signing via GitHub Actions OIDC). Signatures can be verified with:

```bash
cosign verify-blob \
  --bundle <artifact>.sigstore.json \
  --certificate-identity "https://github.com/onyks-os/TransparentTorProxy/.github/workflows/release.yml@refs/tags/<tag>" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  <artifact>
```

The release workflow runs on tag pushes, so the certificate identity is bound to
`refs/tags/<tag>`, never to a branch. See [verification.md](verification.md) for the
full procedure.

### 5.2 Dependency Monitoring

Dependency CVE scanning, Dependabot configuration, and the remediation SLA are documented in the authoritative source:

**[`DEPENDENCIES.md § 2.3 — Vulnerability Monitoring & Remediation`](../DEPENDENCIES.md#23-vulnerability-monitoring--remediation)**

### 5.3 Trusted Code Paths

- All commits to `main` require a Pull Request with maintainer review.
- Security-critical files (`ttp/firewall/`, `dns.py`, `tor_control.py`, `selinux.py`, `watchdog/`, `.github/workflows/`) require explicit sign-off from the Project Lead (see [MAINTAINERS.md](../MAINTAINERS.md)).
- All commits must include a `Signed-off-by` header (DCO) — see [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## 6. Security Controls Summary

| ID | Control | Type | Status | Verified by (level) |
| :--- | :--- | :--- | :--- | :--- |
| CTL-1 | Atomic nftables rule loading | Preventive | ✅ Implemented | **integration**: `tests/test_nse_rules.py::test_a_transaction_the_kernel_rejects_leaves_the_previous_table_containing`, `tests/test_nse_rules.py::test_a_first_transaction_the_kernel_rejects_leaves_no_partial_table`; unit: `tests/test_firewall.py::test_apply_rules_is_a_single_atomic_transaction` |
| CTL-2 | Kill-switch (reject all on failure) | Preventive | ✅ Implemented | **acceptance**: `.github/workflows/lifecycle.yml#startup`; unit: `tests/test_failure_paths.py::test_a_killswitch_that_fails_to_apply_is_still_announced` |
| CTL-3 | IPv6 routing or fallback blocking | Preventive | ✅ Implemented | **acceptance**: `.github/workflows/lifecycle.yml#automap`; integration: `tests/test_nse_rules.py::test_ipv6_is_not_allowed_to_escape` |
| CTL-4 | DoT (port 853) redirected to Tor like any TCP, never sent in cleartext | Preventive | ✅ Implemented | **integration**: `tests/test_nse_rules.py::test_dot_is_not_allowed_to_escape` |
| CTL-5 | DoH canary domain mitigation (`torrc` MapAddress) | Preventive | ✅ Implemented (best-effort) | **system**: `tests/test_integration.py::test_doh_canary_domains_resolve_to_nowhere_through_the_session` (in a real session, the system resolver gets `0.0.0.0` for the canary and two DoH resolvers); unit: `tests/test_tor_install.py::test_generate_torrc_doh_mitigation` |
| CTL-6 | Alarm on any TCP connection that was not redirected, whatever its destination; QUIC rejected with all other UDP | Preventive + Detective | ✅ Implemented (0.6.0; before, only for port 853 and a list of DoH resolvers) | **integration**: `tests/test_nse_presession.py::test_a_new_question_that_is_not_redirected_is_still_an_alarm`, `tests/test_nse_rules.py::test_quic_doh_is_not_allowed_to_escape` |
| CTL-7 | Teardown outbound traffic lockdown | Preventive | ✅ Implemented | **integration**: `tests/test_nse_rules.py::test_the_teardown_lockdown_closes_the_bypass_and_spares_tor` |
| CTL-8 | Redirected TCP socket closure before teardown (`SOCK_DESTROY`, verified) | Preventive | ✅ Implemented (0.5.0) | **acceptance**: `.github/workflows/vpn-vm.yml#required-vpn` (orphans after `ttp stop`); unit: `tests/test_redirected_sockets.py::test_every_redirected_socket_is_destroyed_and_verified_gone` |
| CTL-9 | Conntrack table flush during teardown | Preventive | ✅ Implemented | **acceptance**: `.github/workflows/vpn-vm.yml#required-vpn` (phase `explicit_stop`: orphaned redirected sockets exist before `ttp stop`, and an observer outside the VM sees none of them reach its destination in the 60 s after; with a required VPN); unit: `tests/test_cli_stop.py::test_stop_graceful_teardown_sequence` |
| CTL-10 | DNS bind-mount overlay (no disk writes) | Preventive | ✅ Implemented | **system**: `.github/workflows/ci.yml#integration`, `.github/workflows/ci.yml#dnssec-policy` |
| CTL-11 | Volatile runtime (tmpfs; only Tor's cache and two markers persist. systemd's journal, outside TTP's control, may keep Tor's and the watchdog's messages) | Preventive | ✅ Implemented | **system**: `tests/test_integration.py::test_a_session_leaves_nothing_outside_run_but_its_documented_caches`; unit: `tests/test_cli_start.py::test_start_tmpfs_check_fails` |
| CTL-12 | Cookie-authenticated Tor control socket | Preventive | ✅ Implemented | **system**: `tests/test_integration.py::test_another_user_cannot_shut_tor_down_through_the_control_socket` (in a real session, `nobody` sends `SIGNAL SHUTDOWN` and Tor keeps running) |
| CTL-13 | Session watchdog with auto-healing | Detective + Corrective | ✅ Implemented (on by default since 0.6.0; not available with `--external-daemon`) | **acceptance**: `.github/workflows/lifecycle.yml#heal`, `.github/workflows/lifecycle.yml#chaos` |
| CTL-14 | Emergency killswitch (two-strike policy) | Corrective | ✅ Implemented | **acceptance**: `.github/workflows/lifecycle.yml#chaos` (enforcement faults) |
| CTL-15 | Crash recovery (`ttp stop`, `--restore-only`) | Corrective | ✅ Implemented | **system**: `tests/test_integration.py::test_a_killed_start_stays_closed_until_restore_only_gives_the_host_back` (`ttp start` killed with SIGKILL once its rules and DNS overlay are in place: both remain, then `--restore-only` gives back the exact pre-session ruleset, resolver and mounts); unit: `tests/test_cli_stop.py::test_partial_vpn_start_requires_explicit_restore` |
| CTL-16 | Sigstore artifact signing | Preventive | ✅ Implemented | **acceptance**: `.github/workflows/verify-release.yml#verify` |
| CTL-17 | Dependabot CVE monitoring | Detective | ✅ Enabled | none (repository setting) |
| CTL-18 | `pip-audit` scoped to project | Detective | ✅ Documented | CI check: `.github/workflows/security-scan.yml#vulnerability-scan` |
| CTL-19 | DCO commit sign-off | Preventive | ✅ Required | CI check: `.github/workflows/dco.yml#dco-check` |
| CTL-20 | PR review for security-critical files | Preventive | ✅ Policy (MAINTAINERS.md) | none (policy) |

Levels (#254): **unit** uses mocks; **integration** runs the real ruleset in a network
namespace (NSE); **system** runs TTP in a container; **acceptance** observes a VM from outside.
A control checked only with mocks says **unit only**. `scripts/traceability.py` fails CI when a
reference here or in an ADR no longer exists.

---

## 7. Out of Scope

The following threats are **explicitly out of scope** for TTP's security model:

- **Anonymity against a global passive adversary** (timing attacks, traffic analysis at internet scale)
- **Security of the Tor network itself** (malicious relays, Tor protocol vulnerabilities)
- **Application-layer deanonymization** (browser fingerprinting, cookie tracking, local addresses a page may obtain through WebRTC)
- **Host OS compromise** (kernel rootkits, malicious hardware, physical access attacks)
- **Non-host network namespaces** (Docker, LXC, VMs running on the same host)
- **User behavioral deanonymization** (logging into personal accounts, metadata in documents)
- **Protection across a reboot, or from boot.** A session lives in `/run` and ends with the machine; TTP has no start-at-boot mode. After a reboot the host is in cleartext until `ttp start` is run again - measured in section 4.3, not assumed.

For high-risk use cases, refer to [Tails OS](https://tails.net/) or [Whonix](https://www.whonix.org/).
