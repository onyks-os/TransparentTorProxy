<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

# Dependency Policy and Reference

This document outlines the system and library dependencies for Transparent Tor Proxy (TTP), detailing the vetting, tracking, vulnerability management, and upgrading policies.

---

## 1. Dependency Directory

### 1.1 Python Dependencies

#### Runtime Dependencies

These are required to run the core `ttp` application. The floors are the versions Ubuntu 24.04 LTS ships; CI runs the unit suite against exactly those (`packaging/oldest-supported.pins`), and `tests/test_packaging_dependencies.py` keeps the floors, that file and the three native packages in agreement.

| Dependency                                           | Version Constraint | License | Purpose                                                                                                   |
| :--------------------------------------------------- | :----------------- | :------ | :-------------------------------------------------------------------------------------------------------- |
| [typer](https://pypi.org/project/typer/)             | `>=0.9.0`          | MIT     | CLI command construction, parameter validation, and user interface.                                       |
| [stem](https://pypi.org/project/stem/)               | `>=1.8.2`          | LGPLv3  | Interfacing with the Tor control port/socket (e.g., authenticating, checking status, signaling `NEWNYM`). |
| [rich](https://pypi.org/project/rich/)               | `>=13.7.1`         | MIT     | Rich text formatting, colorized terminal outputs, and interactive styling.                                |

#### Build & Development Dependencies

These are required only for building package distributions (`.deb`, `.rpm`, wheel) or running the test/verification suite. The `dev` extra holds the tools; the `nse` extra holds what the zero-leak ruleset suite (`make test-nse`) needs.

| Dependency                                                                 | Extra | Version Constraint  | License    | Purpose                                                                                     |
| :------------------------------------------------------------------------- | :---- | :------------------ | :--------- | :------------------------------------------------------------------------------------------ |
| [hatchling](https://pypi.org/project/hatchling/)                           | build | `>=1.27`            | MIT        | PEP 517 build backend.                                                                      |
| [pytest](https://pypi.org/project/pytest/)                                 | `dev` | `>=9.1.1`           | MIT        | Test suite execution and test assertions.                                                   |
| [pytest-cov](https://pypi.org/project/pytest-cov/)                         | `dev` | `>=5.0.0`           | MIT        | Coverage measurement for `make coverage` and the CI ratchet.                                |
| [hypothesis](https://pypi.org/project/hypothesis/)                         | `dev` | `>=6.0.0`           | MPL-2.0    | Property-based fuzz tests.                                                                  |
| [ruff](https://pypi.org/project/ruff/)                                     | `dev` | `>=0.1.0`           | MIT        | Code style enforcement, linting, and formatting checks.                                     |
| [mypy](https://pypi.org/project/mypy/)                                     | `dev` | `>=1.10.0`          | MIT        | Static type checking.                                                                       |
| [build](https://pypi.org/project/build/)                                   | `dev` | `>=1.0.0`           | MIT        | Python packaging build frontend.                                                            |
| [twine](https://pypi.org/project/twine/)                                   | `dev` | `>=7.0.0`           | Apache-2.0 | Checking and publishing distributions. 7.0.0 is the first to accept Metadata-Version 2.5.  |
| [bump-my-version](https://pypi.org/project/bump-my-version/)               | `dev` | `>=1.4.1`           | MIT        | Version management tool to automate release numbering.                                      |
| [cyclonedx-python-lib](https://pypi.org/project/cyclonedx-python-lib/)     | `dev` | `>=11.0.0`          | Apache-2.0 | Validates each release SBOM against the official CycloneDX schema (`packaging/validate_sbom.py`). |
| [network-sandbox-engine](https://pypi.org/project/network-sandbox-engine/) | `nse` | `>=3.2.0,<4`        | MIT        | Isolated netns/Scapy nftables rules validation engine for `tests/test_nse_rules.py`. The floor is a correctness requirement, not a preference: see `pyproject.toml`. |
| [pyroute2](https://pypi.org/project/pyroute2/)                             | `nse` | unpinned            | Apache-2.0 | Netlink-based route management inside network namespaces (avoids `/sys` mount in Docker).   |

### 1.2 System-Level Dependencies

Because TTP performs low-level routing and networking modifications, it relies on several system binaries and services.

| Package/Binary                     | Requirement | Purpose                                                                                                    |
| :--------------------------------- | :---------- | :--------------------------------------------------------------------------------------------------------- |
| **Python**                         | `>=3.12`    | The primary runtime interpreter.                                                                           |
| **systemd**                        | Required    | Managing the lifecycle of the dedicated `ttp-tor.service` and `ttp-watchdog.service` units (not required in BYOD/external-daemon mode). |
| **nftables** (`nft`)               | Required    | Atomic firewall rule application, redirecting TCP and DNS traffic, and enforcing the emergency killswitch. |
| **tor**                            | Required    | The Tor network routing daemon. (TTP checks binary presence and displays distro installation guidance if missing). |
| **util-linux** (`mount`, `umount`) | Required    | Performing stateless bind-mounting overlays on `/etc/resolv.conf` to prevent DNS leaks.                    |

The `.deb`, `.rpm` and Arch package metadata all declare the Python 3.12 minimum;
the source installer checks it before changing the installed files.
Release builds require `rpm-build` for both Fedora 44 and Fedora 45 RPMs. The
Fedora 45 signing stage installs `rpm-sign` and `gnupg2` in a disposable Fedora
container; its private key is generated there and discarded. Consumers need
`rpmkeys` (from `rpm`) to import and verify the published public key.

### 1.3 Optional & Dynamic Dependencies

The optional `--require-vpn` mode requires **NetworkManager** (GPL-2.0-or-later),
**wireguard-tools** (`wg`, GPL-2.0), **iproute2** (`ip`, GPL-2.0-or-later), and
systemd **busctl** (LGPL-2.1-or-later). They supply non-secret profile, kernel
peer and routing evidence; TTP neither obtains VPN keys nor activates profiles.
The existing watchdog dependency is mandatory for this mode. No new Python
dependency is introduced and the base installation does not require a VPN.
See [the VPN guide](docs/web/how-to/vpn.md) for the restricted backend contract.

Depending on your distribution's configuration and active features, additional dependencies may be required:

* **SELinux Build Tools** (`checkpolicy`, `policycoreutils`): Required on Red Hat, Fedora, or CentOS systems where SELinux is in `Enforcing` mode to compile and load the custom `ttp_tor_policy.te` module allowing Tor to bind to non-standard ports.
* **Pluggable Transports** (`obfs4proxy`, `snowflake-client`): Required when using Tor bridges. TTP will detect if helper binaries are missing and display distro-specific package installation guidance.
* **Network Utilities** (`dig` from bind-utils/dnsutils, `curl`): Used for leak detection, diagnostics, and testing scripts.

---

## 2. Dependency Management Policies

TTP aligns with open-source best practices (including OpenSSF standards) to ensure dependencies do not introduce security vulnerabilities or software instability.

### 2.1 Dependency Vetting and Selection

Before introducing any new external dependency, contributors must evaluate the candidate library against the following criteria:

1. **Necessity:** Is the dependency strictly necessary? Can the functionality be implemented securely using the Python standard library?
2. **Maintenance & Health:** Is the project actively maintained? Does it have a history of prompt security patching? Avoid projects with long periods of inactivity or unaddressed critical issues.
3. **Licensing:** Dependencies must use permissive open-source licenses compatible with the MIT license (e.g., MIT, BSD, Apache-2.0, LGPL). Copyleft licenses like GPLv3 for libraries should be avoided to preserve project licensing flexibility.
4. **Security Footprint:** Evaluate the dependency's transitive tree. Minimize libraries that drag in dozens of sub-dependencies.

### 2.2 Version Pinning & Range Rules

The reviewed source runtime lock includes the complete transitive closure for
its selected versions. Recent Typer releases require Pydantic; native packages
let the distribution resolve the dependencies of its own Typer version. CI
checks a clean locked runtime as well as the separate compatibility-floor profile.

* **Direct Python Dependencies:** Specified in `pyproject.toml` using minimum version ranges (e.g., `typer>=0.9.0`). This prevents dependency resolution conflicts when installed alongside other libraries in user environments.
* **Caps in our locks only:** `requirements/caps.in` holds upper bounds applied to the reviewed locks (`requirements/runtime.txt`, `requirements/ci.txt`), never to `pyproject.toml`, where an upper bound can make distribution packages uninstallable. Today it caps `typer<0.29` (#328): typer 0.29.0 made Pydantic, with its compiled `pydantic-core`, a required dependency for validating CLI parameters, which would load a large native extension in every root `ttp` command. Trade-off: typer supports only its latest release, so 0.28 receives no fixes. `pip-audit` in CI reports any advisory against it. Exit condition: if an advisory affects typer <0.29 before the CLI is reconsidered, lift the cap (allow 0.29+) and decide later. Lift it too if a supported Python needs 0.29+, or if we need a fix that only 0.29+ has.
* **Native & System Packages:** Managed by system package managers (`apt`, `dnf`, `pacman`). Version pinning is deferred to the OS package distribution mechanisms to ensure security patches are applied by the upstream distribution.

### 2.3 Vulnerability Monitoring & Remediation

We proactively scan and monitor our dependency graph:

* **Dependabot:** Weekly version updates, with related Pydantic and wcmatch packages grouped. Automatic updates exclude the oldest-dependency compatibility fixtures; their pins remain audited and must match supported distribution floors. See the [lock and audit workflow](docs/web/how-to/security-quality.md). Security alerts are handled separately from this version-update schedule.
* **Vulnerability Scanning (`pip-audit`):** Developers should run `pip-audit` scoped to the **project directory only** to avoid false positives from unrelated system-level Python packages:

    ```bash
    pip install pip-audit

    # Audit only TTP's declared dependencies (correct)
    pip-audit --path /path/to/TransparentTorProxy

    # Or from within the project's venv
    source venv/bin/activate && pip-audit
    ```

    > **Note:** Running `pip-audit` without arguments from a global Python environment will scan *all* system packages (e.g., DNF, SETools, system utilities), producing false positives unrelated to TTP. Always use `--path` or scope to the project venv.
* **Remediation SLA:** High and critical vulnerability updates identified in dependencies are addressed and released within 7 days of advisory publication.

### 2.4 Upgrading Dependencies

Dependencies should be reviewed and upgraded regularly to stay current with performance and security enhancements.

1. **Automated PRs:** Review and merge Dependabot updates after the automated CI/CD pipeline completes successfully.
2. **Manual Upgrades:** When changing minimum version constraints in `pyproject.toml`, run:

    ```bash
    make verify
    ```

    to ensure full unit and integration test compliance before committing changes.
