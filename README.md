<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

<p align="center">
  <img src="https://raw.githubusercontent.com/onyks-os/TransparentTorProxy/main/assets/logo.svg" alt="TTP - Transparent Tor Proxy" width="720">
</p>

<!-- <h1 align="center">
  TTP - Transparent Tor Proxy
</h1> -->

---

<h4 align="center">A Linux CLI tool that transparently routes <b>all system traffic</b> through the Tor network using nftables.</h4>

<p align="center">
  <a href="https://github.com/sponsors/onyks-os"><img src="https://img.shields.io/badge/Sponsor-%E2%9D%A4-ff69b4?style=for-the-badge&logo=githubsponsors" alt="Sponsor"></a>
  <img src="https://img.shields.io/badge/OS-Linux-blue?style=for-the-badge&logo=linux" alt="Linux">
  <img src="https://img.shields.io/badge/Python-3.12+-yellow?style=for-the-badge&logo=python" alt="Python">
  <a href="https://github.com/onyks-os/TransparentTorProxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/onyks-os/TransparentTorProxy/ci.yml?style=for-the-badge&logo=github" alt="CI Status"></a>
  <a href="https://onyks-os.github.io/ttp/"><img src="https://img.shields.io/badge/docs-mkdocs-526CFE?style=for-the-badge&logo=materialformkdocs&logoColor=white" alt="Documentation"></a>
  <a href="https://pypi.org/project/transparent-tor-proxy/"><img src="https://img.shields.io/pypi/dm/transparent-tor-proxy?style=for-the-badge&logo=pypi" alt="PyPI - Downloads"></a>
  <a href="https://www.bestpractices.dev/projects/13164"><img src="https://img.shields.io/cii/level/13164?style=for-the-badge&label=OpenSSF%20Best%20Practices" alt="OpenSSF Best Practices"></a>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" alt="License">
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#requirements">Requirements</a> •
  <a href="#download">Download</a> •
  <a href="#installation">Installation</a> •
  <a href="#usage">Usage</a> •
  <a href="#how-it-works">How It Works</a> •
  <a href="#verification">Verification</a> •
  <a href="#contributing">Contribute</a>
</p>

---

## Download

| Distro | Download | Install |
| --- | --- | --- |
| Debian 13+ · Ubuntu 24.04+ | [![Download the .deb](https://img.shields.io/badge/Download-.deb-A81D33?style=for-the-badge&logo=debian&logoColor=white)](https://github.com/onyks-os/TransparentTorProxy/releases/download/v0.5.2/transparent-tor-proxy_0.5.2_all.deb) | `sudo apt install ./transparent-tor-proxy_0.5.2_all.deb` |
| Fedora 44 | [![Download the Fedora 44 .rpm](https://img.shields.io/badge/Download-.rpm-51A2DA?style=for-the-badge&logo=fedora&logoColor=white)](https://github.com/onyks-os/TransparentTorProxy/releases/download/v0.5.2/transparent-tor-proxy-0.5.2-1.fc44.noarch.rpm) | `sudo dnf install ./transparent-tor-proxy-0.5.2-1.fc44.noarch.rpm` |
| Fedora 45 | [![Download the Fedora 45 .rpm](https://img.shields.io/badge/Download-.rpm-294172?style=for-the-badge&logo=fedora&logoColor=white)](https://github.com/onyks-os/TransparentTorProxy/releases/download/v0.5.2/transparent-tor-proxy-0.5.2-1.fc45.noarch.rpm) | `sudo dnf install ./transparent-tor-proxy-0.5.2-1.fc45.noarch.rpm` |
| Arch Linux | [![Arch Linux AUR package](https://img.shields.io/badge/AUR-package-1793D1?style=for-the-badge&logo=archlinux&logoColor=white)](https://aur.archlinux.org/packages/transparent-tor-proxy) | `yay -S transparent-tor-proxy` |

<sub>Signatures, checksums and SBOMs: [all release assets](https://github.com/onyks-os/TransparentTorProxy/releases/latest), checked with the [verification guide](docs/verification.md). Other methods (source install, pipx, PyPI): [Installation](#installation).</sub>

---

<p align="center">
  <img src="https://raw.githubusercontent.com/onyks-os/TransparentTorProxy/main/assets/gif/demo.gif" alt="TTP 0.5.1 demo: sudo ttp start, sudo ttp check, sudo ttp stop">
</p>

---

No per-application setup needed - just `sudo ttp start` and **every connection** goes through Tor.

> [!CAUTION]
> TTP is a tool designed to aid privacy by routing traffic through Tor. However, no tool can guarantee 100% anonymity. Your safety also depends on your behavior (e.g., using a regular browser vs. Tor Browser, signing into accounts, etc.). Always use TTP as part of a multi-layered security strategy.

<!-- -->

> [!WARNING]
> **If you are a whistleblower or are engaging in high-risk activities, DO NOT use TTP.** Instead, use officially audited and reliable tools like [TailsOS](https://tails.net/) or the [Tor Browser](https://www.torproject.org/) directly. The authors and contributors of TTP assume no responsibility for your safety or the consequences of using this software.

<!-- -->

> **New in 0.5.0:** required watchdog readiness, typed session evidence and
> optional desktop notifications. Read the
> [operator guide](docs/web/how-to/session-observations.md) for independent
> `--no-watchdog` / `--notifications` selection, configurable deadlines, exit codes
> and explicit emergency termination.
>
> **VPN before Tor (new in 0.5.0):** see the [VPN guide](docs/web/how-to/vpn.md)
> before using `--require-vpn UUID`. It requires an already active native
> NetworkManager WireGuard tunnel, watchdog and no bypass. Supported profiles,
> limitations, deliberate stop/recovery and VM qualification results are
> documented together; this is not a general VPN-manager integration.

## Why TTP?

Other tools route a whole system through Tor too, and they differ in what
they change on the way:

* **TorGhost** (last changed in 2020) flushes the iptables rules, never touches
  IPv6 and accepts connections that were already open, so IPv6 traffic and
  those connections stay in cleartext. Its stop resets the firewall to
  accept-all.
* **AnonSurf 6** (Parrot OS, rewritten in Go in 2026) fails closed as well:
  it ends with a catch-all reject and rolls back a start that fails. It
  replaces the iptables `filter` and `nat` tables and restores them from a
  backup on stop, disables IPv6, rewrites `/etc/resolv.conf` and
  NetworkManager's settings, and reconfigures the system Tor.

TTP keeps its rules in a table of its own, routes IPv6 when the host can,
changes DNS without editing a file, and runs a Tor instance of its own, with
the session kept in `tmpfs`.

| | |
| :--- | :--- |
| **Fail-closed by construction** | An isolated `inet ttp` nftables table with a catch-all reject and `policy drop` on forwarding. On a crash, a watchdog trigger or an unclean exit, traffic is either routed through Tor or blocked - never released. |
| **The session does not persist** | Session state, torrc, lock file and logs live only in `tmpfs` (`/run/ttp/`, `/run/tor/ttp/`). A reboot leaves no stale lock - and no session either: see [Known Behavior & Limitations](#known-behavior--limitations). On disk there are only Tor's guard and consensus cache (`/var/lib/tor/ttp/`) and a few markers in `/var/lib/ttp/`. |
| **No per-application setup** | TCP and DNS are intercepted at the network layer. No SOCKS5 settings, no proxy environment variables, no application support required. |
| **DNS without rewriting your system** | A `mount --bind` overlay on `/etc/resolv.conf` rather than an edit, plus a volatile drop-in that neutralises `systemd-resolved`, backed by a kernel-level drop on any non-loopback resolver traffic. |
| **The leak claim is measured** | Every containment rule is tested in an isolated network namespace against the real generated ruleset, and each test first proves it can *see* a leak before asserting there is none. See [Verification](#verification). |

## Features

* **Continuous integrity protection** (on by default) - a watchdog
  compares the live `inet ttp` table, rule for rule,
  with the one the session applied, and watches Tor and the DNS overlay. It is
  woken by nftables and inotify events rather than polling, so a flushed or
  altered table reaches the killswitch in tens of milliseconds (31-48 ms
  measured). A failed Tor is restarted once; a changed table or DNS overlay is
  treated as tampering. Either way, if the session is not intact the watchdog
  applies an emergency killswitch and holds it until `ttp stop`, re-applying it
  if something removes or alters it.
* **Split tunnelling** - exempt users or groups (`--bypass-user`,
  `--bypass-group`) with native nftables UID/GID matching, or run a single
  command outside Tor with `ttp bypass <cmd>` via a cgroups v2 slice.
* **LAN closed by default** - private and link-local subnets go through Tor
  too; `--lan-bypass` leaves them reachable, except the
  [reserved Tor virtual ranges](docs/web/how-to/onion-addresses.md): onion
  mappings take precedence over it. Over SSH, `ttp start` refuses to cut its
  own session.
* **Dual-stack, or no stack** - IPv6 is routed through Tor when loopback
  routing is available, and dropped outright when it is not. There is no third
  option where it leaks.
* **DoH and DoT contained by construction** - all TCP goes to Tor, DNS on port
  53 goes to Tor's DNSPort, everything else is rejected. A browser's DoH or DoT
  query therefore leaves through a Tor exit like any other connection, whoever
  the resolver is; no blocklist is involved
  ([ADR 0012](docs/decisions/0012-doh-dot-and-browser-leaks-are-out-of-scope.md)).
* **AppArmor confinement** - on AppArmor kernels, managed Tor
  must have a verified `ttp-tor (enforce)` label. See [requirements, diagnosis and
  limits](docs/web/how-to/apparmor.md); the watchdog contains loss of confinement.
* **Coexists with your system Tor** - runs its own volatile `ttp-tor.service`
  on non-standard ports, leaving an existing Tor instance untouched.
* **Bridges** - obfs4 and snowflake, with BYOD (bring your own daemon) mode.

## Requirements

* **Linux with systemd**
* **Python 3.12+**
* **nftables** (pre-installed on most modern distros)
* **Root privileges** (required for firewall and DNS modifications)

## Installation

Choose the method that best fits your needs. **Native packages are strongly recommended** for system stability, security, and clean uninstallation.

### 1. Native Packages (Recommended)

Installing via native packages ensures that all system dependencies (`tor`, `nftables`) and kernel-level optimizations (SELinux) are managed by your OS package manager.

The [Download](#download) table above has the package and the install command for each distro. The packages are release assets and are not checked into the repository. Notes:

* **Arch Linux (AUR)**: `yay -S transparent-tor-proxy`, or the equivalent
  command of another AUR helper. Thanks to Rafael Dominiquini, who packaged TTP
  for the [AUR](https://aur.archlinux.org/packages/transparent-tor-proxy) and
  maintains the package. It is a community package, not built by this project:
  as with any AUR package, read its PKGBUILD before installing.
* **Arch Linux (from this repository)**: `cd packaging && makepkg -si`

* **Fedora 45**: its own `.fc45.noarch.rpm`, with an OpenPGP signature embedded
  in the RPM. Its release assets include the
public key (`*-fc45-rpm-key.asc`) and a Sigstore bundle for both the key and RPM.
See the [verification guide](docs/verification.md) before importing the key.

For instructions on how to verify the integrity and authenticity of the release assets, see the [Release Verification Guide](docs/verification.md).

---

### 2. Manual Source Install (Developer/Universal)

If you are a developer or want to install from the repository:

```bash
git clone https://github.com/onyks-os/TransparentTorProxy.git
cd TransparentTorProxy
sudo ./scripts/install.sh
```

> [!TIP]
> **Why use `./install.sh`?**  
> Unlike standard Python installers, this script is **"intelligent"**. On Red Hat-based systems, it detects if SELinux is in *Enforcing* mode and dynamically compiles a custom policy module (from `ttp_tor_policy.te`) to allow Tor to bind to the non-standard ports required by TTP (9041, 9054). This kernel-level optimization cannot be performed by `pip`.

### 3. Alternative Installation Methods (Fallback)

For installing TTP via Python-specific package managers (`pipx` or `pip` with virtual environments), see the [Alternative Installation Methods Reference](docs/install-alternatives.md).

## Usage

TTP is designed to be simple and lightweight. For the complete list of CLI commands, options and exit codes, see the [CLI reference](docs/web/reference/cli.md); for the technical specification, the [External Interfaces Reference](docs/interfaces.md).

### Quick Start

Most network-modifying commands require root privileges (`sudo`):

* **Start the proxy**:

  ```bash
  sudo ttp start
  ```

* **Stop the proxy**:

  ```bash
  sudo ttp stop
  ```

* **Check current session status**:

  ```bash
  sudo ttp status
  ```

* **Watch local session observations and changes**:

  ```bash
  sudo ttp monitor
  ```

  The terminal view is passive. Its Tor result is the last recorded check,
  not a new verification; close it with Ctrl-C without stopping the session.

* **Verify that traffic reaches Tor**:

  ```bash
  sudo ttp check
  ```

* **Request a new exit IP (rotate circuits)**:

  ```bash
  sudo ttp refresh
  ```

For more advanced setups and circumvention profiles, see the [Advanced Security & Usage Profiles Reference](docs/profiles.md) or consult the [External Interfaces Reference](docs/interfaces.md).

## Checking Your Session

<details>
<summary>Click to expand manual verification steps</summary>

For point-in-time functional checks, run these as an ordinary, non-bypassed
user. They do not establish absence of leaks during faults or other traffic:

1. **Verify Tor Exit IP:**

   ```bash
   curl -s https://check.torproject.org/api/ip
   ```

2. **Verify DNS Routing:**

   ```bash
   # Should return a valid IP via Tor's DNSPort
   dig +short A check.torproject.org
   ```

3. **Additional DNS diagnostic:**

   ```bash
   # Observe the response; empty output is not proof of containment
   dig +short TXT whoami.ipv4.akahelp.net
   ```

   Tor's DNSPort does not support arbitrary TXT queries. Empty output, timeout,
   SERVFAIL, REFUSED and NOTIMP can also occur on a direct resolver path.
   Neither those outcomes nor an aggregate redirect counter prove where this
   query went. See [calibrated DNS/UDP measurements](docs/web/how-to/leak-evidence.md).

4. **Web-based Verification:**
   Browser leak-test pages can provide additional diagnostics. Their results
   apply to the browser and requests tested, not every application or the
   interval between a fault and containment.

</details>

### Full Uninstallation

To remove TTP completely from the system:

```bash
sudo ./scripts/uninstall.sh
```

Installed from a package: run `sudo ttp uninstall`, then remove the package.
Removing the package stops a running session first.

## How It Works

TTP transparently routes all network traffic by orchestrating standard Linux kernel subsystems, system utilities, and Tor's control interfaces:

```mermaid
flowchart LR
    App["Application"] -->|TCP| NFT["nftables (inet ttp)"]
    App -->|DNS| Resolver["/etc/resolv.conf overlay<br/>or systemd-resolved"]
    Resolver -->|port 53| NFT
    NFT -->|redirect| TransPort["Tor TransPort"]
    NFT -->|redirect| DNSPort["Tor DNSPort"]
    NFT -->|anything else| Reject["rejected"]
    TransPort --> Tor["Tor"]
    DNSPort --> Tor
    Tor --> Internet["Internet"]
```

1. **Atomic Firewall Redirection**: Generates and loads an isolated `inet ttp` nftables ruleset atomically: TCP is redirected to Tor's TransPort, DNS on port 53 to Tor's DNSPort, and every other packet is rejected.
2. **DNS Bind-Mount Overlay**: Overlays `/etc/resolv.conf` with a volatile RAM-backed configuration via a kernel-level bind-mount to ensure DNS calls are resolved by Tor.
3. **Tor Daemon Integration**: Configures, runs, and monitors an isolated Tor instance via volatile systemd services on non-standard ports to prevent port conflicts.
4. **Session Watchdog** (on by default; `--no-watchdog` only for debugging): A background daemon that verifies the session's integrity on every nftables or inotify event and every 15 seconds. It restarts a failed Tor once; anything else that is not intact - the table, the DNS overlay - engages a fail-closed emergency killswitch, which it holds until `ttp stop`.

For a detailed walkthrough of the execution flows, system hooks, security boundaries, and modular components, please refer to the:

**[Technical Architecture & Design Guide](docs/architecture.md)**

## Crash Recovery

TTP releases traffic only when asked to. Until then, a failure leaves it routed through Tor or blocked:

| Scenario                 | What happens                                                                                                                                                                                                                              |
| :----------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ttp stop`               | **Zero-leak cleanup**: stops the watchdog, applies the teardown lockdown, shuts Tor down gracefully, closes every redirected connection's socket and verifies it is gone (otherwise exits 8 and keeps protection), flushes connection tracking, removes the `inet ttp` table, restores DNS, and deletes the lock file - the lock last, even if a step before it fails |
| Ctrl+C / `kill`          | During `ttp start`, `SIGINT`/`SIGTERM` undo what the start did and it exits 1. During `ttp stop`, the stop ends where it was, with protection in place until the rules are released; running `sudo ttp stop` again completes it |
| `kill -9` / Power Outage | A power cut clears the session with `tmpfs`. After a `kill -9`, the session (rules and DNS overlay) stays fail-closed until `sudo ttp stop` |
| Manual emergency         | Run `sudo ttp stop --restore-only`. If `ttp` itself cannot run, `sudo ./scripts/restore-network.sh` does the same with shell tools |

## Known Behavior & Limitations

> [!WARNING]
>
> * **Tor Browser**: Applications using an explicit SOCKS5 proxy will create a double Tor hop. Use a regular browser instead while TTP is active.
> * **DNS-over-HTTPS (DoH)**: Browsers (Firefox, Chrome, Brave, Edge) may use DoH instead of the system resolver. For a process that is not bypassed this is not a leak: DoH is TCP, and all TCP goes through Tor. It does mean a DoH provider sees your queries (from a Tor exit), and some settings make name resolution fail rather than leak. Turning off **DoH / "Secure DNS"** in the browser keeps DNS on Tor's own resolver. What happens to each application-level resolver, and how to check yours: [Applications that resolve DNS on their own](docs/web/how-to/apps-with-own-dns.md).
> * **IPv6**: Blocked by default: TTP drops all outgoing IPv6 traffic. With `--ipv6`, TTP routes IPv6 traffic through Tor when the host has IPv6 loopback support, and still drops it otherwise.
> * **Exit IP variation**: Different connections may show different exit IPs due to Tor stream isolation.
> * **No protection across a reboot**: a session does not survive a reboot, and TTP has no start-at-boot mode. After a reboot TTP is not running and **all traffic is in cleartext**, from early in boot, until you run `ttp start` again. `sudo ttp status` says so (`No active session. Traffic is in cleartext.`), but nothing warns you on its own. This is measured, not assumed: see [section 4.3 of the security assessment](docs/security-assessment.md#43-lifecycle-transitions-what-is-measured-and-what-is-not).

For a full breakdown of residual risks, architectural trust boundaries, and the STRIDE threat model, see:

**[`docs/security-assessment.md`](docs/security-assessment.md)**

## Development & Testing

TTP uses a **Makefile** to automate and standardize the testing pipeline. This ensures that every change is verified against unit and integration tests before being committed.

### The "Pre-Push" Rule
>
> [!IMPORTANT]
> **Always run `make verify` before pushing code.** If this command fails, the code is NOT ready for production.

### Essential Commands

| Command                   | Goal                                                                                 |
| :------------------------ | :----------------------------------------------------------------------------------- |
| `make verify`             | The gate to run before every push: lint (ruff, mypy, ShellCheck, markdownlint, secret scan), unit tests, dependency audit. |
| `make test`               | Unit tests only (no root needed, fully mocked).                                      |
| `make coverage`           | Unit tests with a coverage report; fails below the ratchet.                          |
| `make test-nse`           | The zero-leak ruleset suite in a network namespace (root, `.[nse]` extra).           |
| `make integration-debian` | Integration tests in a privileged **Docker** container (also `-fedora`, `-arch`, `-all`). |
| `make chaos-monkey`       | The watchdog chaos sweep on a disposable host (root).                                |
| `make verify-full`        | The pre-release suite: lint, unit, integration and packages.                         |
| `make packages`           | Builds the native `.deb` and `.rpm` packages (`make build` builds the Python distributions). |
| `make clean`              | Removes all build artifacts, caches, and temp files.                                 |

## Verification

TTP's zero-leak claim is measured, not asserted. The
[Network Sandbox Engine](https://github.com/onyks-os/NetworkSandboxEngine) builds
an isolated network namespace, loads TTP's *real* generated ruleset into it,
generates the traffic a leak would consist of, and watches the boundary `veth`
interface with a Scapy sniffer.

**Every containment test runs twice.** `assert no leaks` is also true when the
sniffer never started, when the interface name is wrong, or when the traffic
never left the process, so each test first runs the same stimulus with the
ruleset **flushed** and requires the packet to be seen. Only then does it assert
that TTP's ruleset stops it. A harness that cannot observe a leak fails the
test rather than passing it.

Covered: plain DNS (UDP and TCP), ordinary TCP, DoT on 853, QUIC DoH on UDP/443,
ICMP, arbitrary UDP, IPv6 and routable ICMPv6; containment with a Docker-, ufw-,
firewalld- or WireGuard-shaped ruleset loaded alongside TTP's, and with a foreign
NAT chain that DNATs DNS to a LAN resolver; forwarded traffic; the teardown
lockdown; a connection open before `ttp start`, which must be reset rather than
left hanging. And the other direction: a bypassed UID still reaches the LAN and
gets an answer back. A firewall that blocked everything would pass every
containment test and fail those.

```bash
# libpcap is required: the sniffer compiles a BPF filter, and Scapy dlopen()s
# the unversioned libpcap.so that only the -devel/-dev package ships.
sudo apt install nftables iproute2 conntrack libpcap0.8 libpcap-dev   # Debian/Ubuntu
sudo dnf install nftables iproute2 conntrack libpcap libpcap-devel    # Fedora/RHEL
pip install -e ".[nse]"
make test-nse            # runs as root; TTP_REQUIRE_NSE=1 so it cannot skip itself
```

This runs in CI on every push (the **Zero-leak ruleset verification** job) and as
a step in `scripts/verify.sh` before a release.

### Lifecycle and chaos, in a VM

Two things a namespace cannot show run in a disposable VM, in CI
(`.github/workflows/lifecycle.yml`) whenever firewall, lifecycle, DNS or watchdog
code changes, and weekly:

* **Lifecycle transitions** - shutdown, reboot, and suspend/resume onto a new
  network, judged from a packet capture QEMU writes outside the guest, on Debian 13
  (systemd-networkd) and Fedora 44 (NetworkManager, SELinux enforcing).
* **The watchdog chaos sweep** - every fault once against a live session (Tor
  stopped or killed behind systemd's back, the table flushed or destroyed, the DNS
  overlay unmounted or replaced, the link flapped, the watchdog killed or frozen,
  resolved restarted, the session evidence made unreadable). The VM wrapper
  continuously samples TCP, UDP and DNS during each fault, retaining calibrated external captures and
  reporting initial enforcement exposure separately from subsequent recovery.
  See [continuous fault evidence](docs/web/how-to/continuous-fault-evidence.md).

What each asserts, and what it found, is in
[section 4.3 of the security assessment](docs/security-assessment.md#43-lifecycle-transitions-what-is-measured-and-what-is-not).
To run them locally, see [VM & Chaos Testing](docs/web/how-to/vm-testing.md).

### Diagnostics

If something goes wrong, run the diagnostic command:

```bash
sudo ttp diagnose
```

## Project Structure

```text
├── pyproject.toml          # Package metadata and dependencies
├── README.md
├── CONTRIBUTING.md         # Contribution guidelines
├── SECURITY.md             # Security policy
├── scripts/                # Installation, verification, and VM management scripts
├── assets/                 # Branding and demo assets
├── packaging/              # Packaging configurations (.deb, .rpm, Arch PKGBUILD)
├── ttp/                    # Main Python source package
│   └── resources/          # Internal package resources (SELinux policies, etc.)
├── tests/                  # Unit, integration, and leak testing suites
└── docs/                   # Technical documentation, threat models, and ADRs
```

## Project statistics

<p>
  <a href="https://github.com/onyks-os/TransparentTorProxy/stargazers"><img src="https://img.shields.io/github/stars/onyks-os/TransparentTorProxy?style=flat-square&logo=github" alt="GitHub stars"></a>
  <a href="https://github.com/onyks-os/TransparentTorProxy/tree/stats"><img src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fonyks-os%2FTransparentTorProxy%2Fstats%2Fdownloads.json&style=flat-square&logo=github" alt="Estimated release downloads"></a>
  <a href="https://pypistats.org/packages/transparent-tor-proxy"><img src="https://img.shields.io/pypi/dm/transparent-tor-proxy?style=flat-square&logo=pypi" alt="PyPI downloads per month"></a>
  <a href="https://pepy.tech/projects/transparent-tor-proxy"><img src="https://img.shields.io/pepy/dt/transparent-tor-proxy?style=flat-square&logo=pypi&label=total%20downloads" alt="PyPI downloads in total"></a>
</p>

<a href="https://star-history.com/#onyks-os/TransparentTorProxy&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=onyks-os%2Ftransparenttorproxy&type=Date&theme=dark">
    <img src="https://api.star-history.com/svg?repos=onyks-os%2Ftransparenttorproxy&type=Date" alt="Star history" width="600">
  </picture>
</a>

TTP has no telemetry and never will: these numbers are read from outside.
GitHub counts every download of a release asset, including this project's own
release verification, mirrors and crawlers, which fetch every file. The
**estimated** count subtracts each release's floor of automated downloads (its
least downloaded SBOM, which nobody fetches by hand) from its packages. It is
an estimate: one person downloading twice counts twice. The method is in
[`scripts/release_stats.py`](scripts/release_stats.py); the weekly history is on
the [`stats` branch](https://github.com/onyks-os/TransparentTorProxy/tree/stats).
PyPI's counts come monthly from
[pypistats](https://pypistats.org/packages/transparent-tor-proxy), which leaves
out known mirrors, and in total from
[pepy](https://pepy.tech/projects/transparent-tor-proxy); both count automated
installs too.

## AI policy

**AI agents write all of TTP.** That covers the code, the tests and their
oracles, the CI and VM harnesses, the packaging, the documentation and the
release work. The agents are Claude (Anthropic, through Claude Code) and Codex
(OpenAI). Commits they write carry a `Co-Authored-By` trailer naming the model.

The maintainer writes no code. Their role is:

* deciding what TTP should do and what it must never do;
* setting the rules under which agents merge and release, and authorizing
  each release;
* **finding ways to measure how reliable the result is**, rather than trusting
  it because it was written carefully.

**Why the measuring matters.** The same model writing the code, the tests and
the test oracles tends to share its blind spots across all three. A green CI
run therefore proves little by itself. TTP's claims rest on checks whose
verdict does not depend on who wrote the code:

| Check | What it measures |
| :--- | :--- |
| [Leak tests that first prove they can see a leak](#verification) | Containment, in a network namespace and in VMs observed from outside the guest |
| Mutation testing (`make mutation`) | Whether the tests notice when the code is changed. Baseline: 62.6 % of mutants killed on the critical modules ([#237](https://github.com/onyks-os/TransparentTorProxy/issues/237)) |
| Branch coverage floors (`make coverage`) | Code the tests never run ([#242](https://github.com/onyks-os/TransparentTorProxy/issues/242)) |
| Escaped-defect tracking (`escaped`, `found-by:*` labels) | Bugs that reached a release, and who or what found them. 21 across 0.5.0–0.5.2, 1 of them found by the always-on CI ([#239](https://github.com/onyks-os/TransparentTorProxy/issues/239)) |
| Traceability (`scripts/traceability.py`) | Which test, at which level, verifies each security objective, control and ADR ([#254](https://github.com/onyks-os/TransparentTorProxy/issues/254)) |

The plan behind these checks, and the ones still to come (seeded leaks,
property-based tests, review by a model from another family), is tracked in
[#251](https://github.com/onyks-os/TransparentTorProxy/issues/251). The numbers
are published as they are measured, including the unfavourable ones.

**What this means for you.** Judge TTP by the evidence above and by the
[Known Behavior & Limitations](#known-behavior--limitations), not by how it was
written. TTP is a best-effort privacy tool, not a guarantee of anonymity
([security assessment](docs/security-assessment.md)). Report a vulnerability as
described in [SECURITY.md](SECURITY.md).

## Have you tried TTP?

TTP is maintained in free time, and hearing from people who try it helps
guide development. Whether it worked well, something was confusing, or you
decided not to keep using it, a short note is welcome.

Share your experience in [GitHub Discussions](https://github.com/onyks-os/TransparentTorProxy/discussions).
Even “works on Fedora” or “I couldn't get past installation” is useful.
Your distro and TTP version help, but there's no need to explain what you
use it for or share personal details.

For bugs, please use [Issues](https://github.com/onyks-os/TransparentTorProxy/issues);
for security vulnerabilities, follow [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome, and the areas where help matters most are narrow and
specific:

1. **Linux networking** - nftables, routing tables, network namespaces, VPN
   interface detection.
2. **Tor internals** - daemon configuration, Stem, bridges, bootstrap edge cases.
3. **CI/CD** - keeping the privileged test suites fast and reliable on GitHub
   Actions.

Start with [CONTRIBUTING.md](CONTRIBUTING.md), which documents the two rules this
codebase is built on: never fix a bug without adding the check that would have
caught it, and a test that asserts an absence must first prove it can detect a
presence.

| | |
| :--- | :--- |
| Bugs and feature requests | [GitHub Issues](https://github.com/onyks-os/TransparentTorProxy/issues) |
| Security vulnerabilities | [SECURITY.md](SECURITY.md) - please do not open a public issue |
| Version support and EOL | [SUPPORT.md](SUPPORT.md) |
| Releases and packages | [GitHub Releases](https://github.com/onyks-os/TransparentTorProxy/releases) · [PyPI](https://pypi.org/project/transparent-tor-proxy/) |

This project is maintained in free time. A [star](https://github.com/onyks-os/TransparentTorProxy)
helps others find it; [sponsorship](https://github.com/sponsors/onyks-os) helps
it keep going.

## License

MIT. See [LICENSE](LICENSE) for more information.
