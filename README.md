<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

<p align="center">
  <img src="https://raw.githubusercontent.com/onyks-os/TransparentTorProxy/main/assets/logo.svg" alt="TTP - Transparent Tor Proxy" width="720">
</p>

<p align="center">
  <b>Send a whole Linux system through Tor with one command, and block what Tor cannot carry.</b>
</p>

<p align="center">
  <a href="https://github.com/onyks-os/TransparentTorProxy/releases/latest"><img src="https://img.shields.io/github/v/release/onyks-os/TransparentTorProxy?style=for-the-badge" alt="Latest release"></a>
  <a href="https://github.com/onyks-os/TransparentTorProxy/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/onyks-os/TransparentTorProxy/ci.yml?branch=main&style=for-the-badge&label=CI&logo=github" alt="CI status"></a>
  <a href="https://www.bestpractices.dev/projects/13164"><img src="https://img.shields.io/cii/level/13164?style=for-the-badge&label=OpenSSF" alt="OpenSSF Best Practices"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/onyks-os/TransparentTorProxy"><img src="https://img.shields.io/ossf-scorecard/github.com/onyks-os/TransparentTorProxy?style=for-the-badge&label=Scorecard" alt="OpenSSF Scorecard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=for-the-badge" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#install">Install</a> •
  <a href="#use">Use</a> •
  <a href="#limits">Limits</a> •
  <a href="#how-it-works">How it works</a> •
  <a href="#how-it-is-tested">Tests</a> •
  <a href="https://onyks-os.github.io/ttp/">Documentation</a>
</p>

TTP redirects all TCP and DNS traffic to Tor with nftables and rejects
everything else. Applications need no proxy settings. If Tor fails during a
session, traffic is blocked instead of leaving in cleartext.

<p align="center">
  <img src="https://raw.githubusercontent.com/onyks-os/TransparentTorProxy/main/assets/gif/demo.gif" alt="Terminal demo: sudo ttp start, sudo ttp check, sudo ttp stop">
</p>

> [!WARNING]
> **If your safety depends on anonymity, use another solution, such as
> [Tails](https://tails.net/), [Tor Browser](https://www.torproject.org/) or
> [Whonix](https://www.whonix.org/), which also runs on
> [Qubes OS](https://www.qubes-os.org/).** TTP hides your IP address, not your
> identity: accounts you sign in to, cookies and your browser's fingerprint still
> identify you. To choose, see
> [Privacy Guides on Tor](https://www.privacyguides.org/en/tor/).

## Install

You need Linux with systemd, and root access. The packages install Tor,
nftables and the other dependencies.

| Distribution | Package | Install |
| --- | --- | --- |
| Debian 13+, Ubuntu 24.04+ | [Download .deb](https://github.com/onyks-os/TransparentTorProxy/releases/download/v0.5.2/transparent-tor-proxy_0.5.2_all.deb) | `sudo apt install ./transparent-tor-proxy_0.5.2_all.deb` |
| Fedora 44 | [Download .rpm](https://github.com/onyks-os/TransparentTorProxy/releases/download/v0.5.2/transparent-tor-proxy-0.5.2-1.fc44.noarch.rpm) | `sudo dnf install ./transparent-tor-proxy-0.5.2-1.fc44.noarch.rpm` |
| Fedora 45 | [Download .rpm](https://github.com/onyks-os/TransparentTorProxy/releases/download/v0.5.2/transparent-tor-proxy-0.5.2-1.fc45.noarch.rpm) | `sudo dnf install ./transparent-tor-proxy-0.5.2-1.fc45.noarch.rpm` |
| Arch Linux | [AUR](https://aur.archlinux.org/packages/transparent-tor-proxy) | `yay -S transparent-tor-proxy` |

The AUR package is maintained by Rafael Dominiquini, not by this project.
Read its PKGBUILD before installing.

- **Check a download:** [verify its signature](docs/verification.md).
- **Other systems:** [pipx or pip](docs/install-alternatives.md), or from source
  with `sudo ./scripts/install.sh` in a clone of this repository.
- **Uninstall:** run `sudo ttp uninstall`, then remove the package. For a source
  install, run `sudo ./scripts/uninstall.sh`.

> [!IMPORTANT]
> Version 0.6.0 made the defaults stricter, and this page describes those. On
> 0.5.2 or earlier, a plain `ttp start` protects less:
> see [Defaults](#defaults).

## Use

```bash
sudo ttp start      # send the system through Tor
sudo ttp check      # confirm that traffic exits through Tor
sudo ttp status     # show the session, with no network request
sudo ttp refresh    # ask Tor for new circuits, usually with a new exit IP
sudo ttp stop       # end the session and restore the network
```

Close sensitive applications before `ttp stop`: they can reconnect outside Tor
as soon as it finishes.

Common variations:

| To | Run | Guide |
| --- | --- | --- |
| Reach printers, NAS and other LAN devices directly | `sudo ttp start --lan-bypass` | [Bypass modes](docs/web/tutorials/bypass-basics.md) |
| Keep one user outside Tor | `sudo ttp start --split-tunnel-user NAME` | [User bypass](docs/web/how-to/user-bypass.md) |
| Run one command outside Tor | `sudo ttp split-tunnel COMMAND` | [Bypass modes](docs/web/tutorials/bypass-basics.md) |
| Connect where Tor is blocked | `sudo ttp start --use-bridges --bridge-file FILE` | [Bridges](docs/web/how-to/bridges.md) |
| Send IPv6 through Tor instead of blocking it | `sudo ttp start --ipv6` | [IPv6](docs/web/tutorials/ipv6-policy.md) |
| Require a WireGuard VPN before Tor | `sudo ttp start --require-vpn UUID` | [VPN before Tor](docs/web/how-to/vpn.md) |

All commands, options and exit codes are in the
[CLI reference](docs/web/reference/cli.md).

### Defaults

From 0.6.0, `sudo ttp start` uses the strictest settings, and you add an option
to relax one:

| | Up to 0.5.2 | From 0.6.0 | To change it in 0.6.0 |
| --- | --- | --- | --- |
| Watchdog | Off | On | `--no-watchdog`, for debugging only |
| Local network | Outside Tor, in cleartext | Through Tor, so LAN devices are unreachable | `--lan-bypass` |
| IPv6 | Through Tor if the host supports it, otherwise blocked | Blocked | `--ipv6` |

**On 0.5.2,** get the same protection with
`sudo ttp start --watchdog --no-lan-bypass --no-ipv6`.

**When you upgrade to 0.6.0:**

- Add `--lan-bypass` if you use LAN devices during a session.
- Over SSH, `ttp start` refuses to run if it would cut your connection. From the
  LAN, add `--lan-bypass`. From a public address, start TTP from a local console.
- Remove `--watchdog`, `--no-lan-bypass` and `--no-ipv6` from your scripts. They
  only repeat the defaults now. They are deprecated in 0.6.0, where they still
  work and print a notice, and **0.8.0 removes them**: a command that uses one
  will then fail.

- `--bypass-user`, `--bypass-group` and `ttp bypass` are now `--split-tunnel-user`,
  `--split-tunnel-group` and `ttp split-tunnel`. The old names, the only ones 0.5.2
  has, also work until 0.8.0.

`--no-watchdog`, `--lan-bypass` and `--ipv6` are not deprecated.

[What is always on, what is optional](docs/web/explanation/guarantees.md) lists
what each option costs in protection.

### If something goes wrong

A failure during a session leaves the network blocked until you end the session.

| Situation | What to do |
| --- | --- |
| The network is blocked, or TTP crashed | `sudo ttp stop` |
| `ttp stop` does not restore the network | `sudo ttp stop --restore-only` |
| `ttp` itself does not run | `sudo ./scripts/restore-network.sh`, from a clone of this repository |
| You want to know why | `sudo ttp diagnose`, then [Diagnosing failures](docs/web/tutorials/diagnosing-failures.md) |

## Limits

- **A reboot ends the session.** TTP does not start at boot. After a reboot all
  traffic is in cleartext until you run `ttp start` again, and nothing warns you.
- **Only TCP and DNS work.** Tor carries no other UDP and no ICMP, so `ping`,
  QUIC and most voice and video calls fail. Browsers fall back from QUIC to TCP.
- **Deleting the firewall rules opens a short gap.** If another program running
  as root removes them, traffic can leave in cleartext until the watchdog blocks
  it (31-48 ms measured).
- **Tor exits can read unencrypted traffic.** Use HTTPS.
- **Do not run Tor Browser inside a session.** It would send Tor through Tor.
- **Browsers with "Secure DNS" send their queries to that provider**, through
  Tor. Turn it off to resolve names through Tor itself
  ([details](docs/web/how-to/apps-with-own-dns.md)).
- **Some containers and virtual machines are not covered.** Those attached
  directly to the physical network (macvlan, ipvlan, a bridge) skip the host's
  firewall. Traffic the host forwards, such as Docker's default network, is
  blocked.

The [security assessment](docs/security-assessment.md) has the full threat model
and the remaining risks.

## How it works

```mermaid
flowchart LR
    App["Applications"] -->|TCP| NFT["nftables<br/>table inet ttp"]
    App -->|DNS| NFT
    NFT -->|redirected| Tor["TTP's own Tor"]
    NFT -->|anything else| Reject["rejected"]
    Tor --> Internet["Internet"]
    Watchdog["Watchdog"] -.->|checks| NFT
    Watchdog -.->|checks| Tor
```

- **Firewall.** The rules live in their own nftables table, loaded in one
  step. Your existing firewall rules are not edited.
- **DNS.** A temporary file is mounted over `/etc/resolv.conf`, so the original
  is never changed.
- **Tor.** TTP runs a separate Tor service on its own ports. A Tor you already
  run is left alone.
- **Watchdog.** It checks the rules, DNS and Tor throughout the session. It
  restarts a failed Tor once. If the session is still not intact, or someone
  changed the rules or DNS, it blocks all traffic until `ttp stop`.
- **Storage.** Session state and TTP's log stay in memory. The disk keeps Tor's
  own cache and a few markers, and systemd's journal may keep messages from Tor
  and the watchdog ([what is kept, and where](docs/web/explanation/guarantees.md#what-is-kept-and-where)).

More in the [architecture guide](docs/architecture.md) and the
[design decisions](docs/decisions/README.md).

### Compared with AnonSurf

AnonSurf 6, Parrot OS's 2026 rewrite in Go, also rejects traffic that is not
sent through Tor. The two differ in what they change on the system:

| | TTP | AnonSurf 6 |
| --- | --- | --- |
| Firewall | Adds its own nftables table | Replaces the iptables `filter` and `nat` tables, and restores a backup on stop |
| IPv6 | Blocked, or through Tor with `--ipv6` | Disabled |
| DNS | Mounts over `/etc/resolv.conf` | Rewrites `/etc/resolv.conf` and NetworkManager's settings |
| Tor | Runs its own instance | Reconfigures the system's Tor |

## How it is tested

A leak test that sees no leak may simply not be looking. Each of TTP's
containment tests therefore runs twice: first without the rules, where the leak
**must** be seen, then with them, where it must not.

- **Firewall rules:** tested on every pull request in an isolated network, with
  the [Network Sandbox Engine](https://github.com/onyks-os/NetworkSandboxEngine).
  The suite must also catch leaks planted in the rules on purpose.
- **Whole system:** startup, stop, reboot, suspend and injected faults run in
  virtual machines, with traffic captured from outside the guest.

Read [how the claim is verified](docs/web/explanation/verification.md) and
[what is not measured](docs/security-assessment.md#43-lifecycle-transitions-what-is-measured-and-what-is-not).

## AI policy

**AI agents write all of TTP:** code, tests, documentation and release work. They
are Claude and Codex, and their commits name the model. The maintainer decides what TTP must and must never do, sets the
rules for merging, and authorizes each release.

A model that writes both the code and its tests can miss the same mistake in
both. The project therefore also measures the tests themselves, and publishes
the unfavourable results too:

- [mutation testing](https://github.com/onyks-os/TransparentTorProxy/issues/237):
  do the tests notice when the code is changed? The first run caught 62.6% of
  the changes in the critical modules;
- [escaped defects](https://github.com/onyks-os/TransparentTorProxy/issues/239):
  21 bugs reached releases 0.5.0 to 0.5.2, and the always-on CI found one of them;
- [the quality plan](https://github.com/onyks-os/TransparentTorProxy/issues/251):
  what is done and what is still missing.

## Contributing

Short reports help: "works on Fedora" or "I couldn't get past installation" is
enough. Post them in
[Discussions](https://github.com/onyks-os/TransparentTorProxy/discussions).

- **Bugs and requests:** [Issues](https://github.com/onyks-os/TransparentTorProxy/issues)
- **Vulnerabilities:** report them privately, as [SECURITY.md](SECURITY.md) explains
- **Code:** start with [CONTRIBUTING.md](CONTRIBUTING.md), and run `make verify`
  before pushing. Help is most useful on Linux networking, Tor internals and CI.
- **Supported versions:** [SUPPORT.md](SUPPORT.md)

TTP is maintained in free time. You can
[sponsor it](https://github.com/sponsors/onyks-os).

## License

[MIT](LICENSE)
