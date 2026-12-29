# Reference: System and Python Dependencies

This document provides an exhaustive inventory of Python package requirements, system binaries, optional extras, and distribution package matrices for TTP.

---

## 1. Python Dependencies

### Core Runtime Dependencies

Required for basic TTP execution (`pip install transparent-tor-proxy` or package installation):

The floors are the versions Ubuntu 24.04 LTS ships, and CI runs the unit suite against
exactly those (`packaging/oldest-supported.pins`). The native packages bundle
nothing: every dependency comes from the distribution.

| Package | Constraint | License | Primary Purpose |
|---|---|---|---|
| [typer](https://pypi.org/project/typer/) | `>=0.9.0` | MIT | CLI command construction & parameter validation. |
| [stem](https://pypi.org/project/stem/) | `>=1.8.2` | LGPLv3 | Interfacing with Tor Control Socket/Port (`NEWNYM`, circuit validation). |
| [rich](https://pypi.org/project/rich/) | `>=13.7.1` | MIT | Terminal formatting, progress spinners, and diagnostic panels. |

### Optional Extras

| Group | Package | Constraint | Purpose |
|---|---|---|---|
| `nse` | [network-sandbox-engine](https://pypi.org/project/network-sandbox-engine/) | `>=3.5.0,<4` | Isolated network namespace testing & Scapy rule validation. |
| `nse` | [pyroute2](https://pypi.org/project/pyroute2/) | unpinned | Netlink route & interface management inside sandbox namespaces. |
| `dev` | [pytest](https://pypi.org/project/pytest/) | `>=9.1.1` | Unit & integration test runner. |
| `dev` | [hypothesis](https://pypi.org/project/hypothesis/) | `>=6.0.0` | Property-based fuzz testing. |
| `dev` | [pytest-cov](https://pypi.org/project/pytest-cov/) | `>=5.0.0` | Coverage measurement and the CI ratchet. |
| `dev` | [cyclonedx-python-lib](https://pypi.org/project/cyclonedx-python-lib/) | `>=11.0.0` | Validates each release SBOM against the CycloneDX schema. |
| `dev` | [ruff](https://pypi.org/project/ruff/) | `>=0.1.0` | Python linter and code formatter. |
| `dev` | [mypy](https://pypi.org/project/mypy/) | `>=1.10.0` | Static type checker. |
| `dev` | [build](https://pypi.org/project/build/), [twine](https://pypi.org/project/twine/) | `>=1.0.0`, `>=7.0.0` | Build and check the wheel and sdist. |
| `dev` | [bump-my-version](https://pypi.org/project/bump-my-version/) | `>=1.4.1` | Version bumps. |
| docs (CI) | [mkdocs-material](https://pypi.org/project/mkdocs-material/) | locked in `requirements/docs.txt` | Documentation site generation. Installed by `.github/workflows/docs.yml`, not by an extra. |
| docs (CI) | [mkdocstrings](https://pypi.org/project/mkdocstrings/) | same | Automatic docstring extraction for the API reference. Same. |

---

## 2. System-Level Dependencies

### Required Core Binaries

| Binary / Service | Required Version | Package Name (Debian/Fedora/Arch) | Purpose |
|---|---|---|---|
| **Python** | `>=3.12` | `python3` | Execution interpreter. |
| **systemd** | Required | `systemd` | Service lifecycle (`ttp-tor.service`) and transient scopes (`systemd-run`). |
| **busctl** | Required when systemd-resolved is active | `systemd` / `systemd` / `systemd` | Read-only DNSSEC preflight via the system bus; a missing binary refuses startup rather than skipping the policy check. |
| **nftables** (`nft`) | `>=0.9` | `nftables` | Kernel packet redirection (`inet ttp` table). |
| **tor** | `>=0.4.7` | `tor` | Tor routing daemon. |
| **util-linux** | Required | `util-linux` | Kernel VFS bind-mount overlay (`mount --bind`, `umount -l`). |
| **iproute2** (`ip`) | Required | `iproute2` | Network interface and routing table inspection. |

### Optional Helper Binaries

| Binary | Package Name | Purpose |
|---|---|---|
| `dig` | `bind-utils` / `dnsutils` | DNS leak verification in `ttp check-leak`. |
| `conntrack` | `conntrack` / `conntrack-tools` | Clears the kernel's connection table at `ttp stop`. Without it that step is skipped. |
| `checkmodule`, `semodule` | `checkpolicy`, `policycoreutils` | Building and loading the `ttp_tor_policy` SELinux module on Fedora/RHEL. |
| `apparmor_parser` | `apparmor` | Required for managed Tor when AppArmor is active; see [confinement and limits](../how-to/apparmor.md). |
| NetworkManager | `network-manager` / `NetworkManager` | Only for `--require-vpn`: TTP reads the WireGuard profile over the system bus and never changes it; see [VPN before Tor](../how-to/vpn.md). The packages suggest it, with `wireguard-tools`. |
| `loginctl`, `busctl` and a desktop notification server | `systemd`, your desktop | Only for `--notifications`: TTP finds the recipient's graphical session and an unprivileged agent calls `org.freedesktop.Notifications`. |

### Pluggable Transport Binaries (Censorship Circumvention)

TTP enforces a **Strict No Auto-Install Policy**. It checks the helper a bridge needs when you pass `--bridge` or `--bridge-file`. See [Bridges](../how-to/bridges.md#1-install-the-transport-helper):

| Transport | Binary | Debian / Ubuntu | Fedora / RHEL | Arch Linux |
|---|---|---|---|---|
| `obfs4`, `meek_lite` | `obfs4proxy` | `obfs4proxy` | `obfs4` | `obfs4proxy` (AUR) |
| `snowflake` | `snowflake-client` | `snowflake-client` | Not packaged | Not packaged under that name |

---

## 3. Native Package Requirements Matrix

What each native package declares, from `packaging/build_deb.sh`,
`packaging/ttp.spec` and `packaging/PKGBUILD`. `tests/test_packaging_dependencies.py`
fails if a runtime dependency in `pyproject.toml` is missing from any of them, and
CI installs every package in a clean container before a release is signed
(`packaging/smoke_test.sh`).

Every package creates the `ttp-watchdog` account, so its watchdog runs as that
account and restarts `ttp-tor.service` through polkit
(`/usr/share/polkit-1/rules.d/50-ttp-watchdog.rules`). The packages therefore
depend on polkit's daemon, which reads that rule. Without it, systemd refuses the
restart, and a stopped Tor makes the watchdog engage the emergency killswitch
instead of healing the session. A pip install has no such account: there the
watchdog runs as root and does not need polkit.

=== "Debian / Ubuntu (.deb)"

    ```text
    Depends: python3 (>= 3.12), python3-typer, python3-rich (>= 13.7.1), python3-stem,
             nftables, tor, apparmor, polkitd
    Suggests: network-manager, wireguard-tools
    ```

    Tested on Debian 13 and Ubuntu 24.04.

=== "Fedora (.rpm)"

    ```text
    Requires: python3 >= 3.12, python3-typer, python3-rich, python3-stem,
              nftables, tor, policycoreutils, polkit
    Suggests: NetworkManager, wireguard-tools
    ```

    Separate RPMs are built for Fedora 44 (Python 3.14) and Fedora 45 (Python
    3.15). The Fedora 45 RPM carries an inline OpenPGP signature; its public
    key is published with the release and verified through Sigstore.

=== "Arch Linux (PKGBUILD)"

    ```text
    depends=('python>=3.12' 'python-typer' 'python-rich' 'python-stem' 'nftables' 'tor' 'polkit')
    ```

    The community [AUR package](https://aur.archlinux.org/packages/transparent-tor-proxy)
    depended on the AUR package `python-transitions` up to 0.5.1; from 0.5.2 it no
    longer needs it.
