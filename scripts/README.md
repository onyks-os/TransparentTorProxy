# scripts/

Operational shell scripts. Everything here is linted by `make lint-shell` (ShellCheck) and must:

- start with `#!/usr/bin/env bash` and `set -euo pipefail`, or say why not in a `# errexit:` comment (`tests/test_scripts_errexit.py`);
- resolve its own directory rather than assuming the caller's working directory;
- be idempotent, or refuse to run twice with a clear message;
- print what it is about to change to the system *before* changing it.
- if it runs as root, set its own `PATH` right after the root check, with the block `restore-network.sh`, `uninstall.sh` and `install.sh` share: the directories `ttp.paths.TRUSTED_DIRS` lists, minus any a non-root user can write (`tests/test_root_scripts_path.py`).

| Script | Purpose |
| :----- | :------ |
| `verify.sh` | Full local gate: `make lint`, `make test`, fuzzing, dependency audit, multi-distro integration, and the native package build. |
| `install.sh` | System-wide install. Detects SELinux in Enforcing mode on Red Hat systems and compiles the custom policy module that lets Tor bind TTP's non-standard ports (9041, 9054) - a step `pip` cannot perform. |
| `uninstall.sh` | Removes the installed files, the `ttp-watchdog` system user and group, and the Polkit rule. |
| `release_stats.py` | Estimated human downloads of each release (package counts minus the release's automated floor) and repository traffic. Run with `GH_TOKEN=$(gh auth token)` for traffic; `.github/workflows/stats.yml` records it weekly on the `stats` branch. Python, standard library only. |
| `restore-network.sh` | Emergency recovery when `ttp` itself cannot run: stops `ttp-tor` and the watchdog, closes the connections the session redirected (or keeps the rules if one stays open), deletes TTP's nftables tables, unmounts the DNS overlay and deletes the lock. |
| `verify-release.sh` | Checks a published release: signatures, provenance, checksums and PyPI ([guide](../docs/verification.md)). |
| `check-reproducible.sh` | Builds the packages twice and requires identical bytes. |
| `check-session-services.sh`, `check-vpn.sh` | Watchdog, notification and required-VPN tests in disposable systemd containers. |
| `traceability.py` | Checks that every security objective and control names a test that exists. |
| `coverage_floor.py`, `mutation_floor.py`, `ci_health.py`, `explain.py` | Test quality: coverage and mutation floors, CI failure rates, and `make explain` / `make debt`. |
| `install_locked.sh`, `update_dependency_locks.sh`, `audit_dependency_locks.py` | Install, refresh and audit the hash-pinned locks in `requirements/`. |
| `install-permissions.sh` | Permissions of an installed tree; used by `install.sh`. |
| `vm/` | The VM scenarios CI runs, and QEMU helpers for a long-lived VM ([guide](../docs/web/how-to/vm-testing.md)). |

Both `install.sh` and `uninstall.sh` modify the host system and require root.
