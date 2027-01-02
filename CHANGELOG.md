<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Split tunneling has its own name. `--split-tunnel-user`, `--split-tunnel-group` and
  `ttp split-tunnel COMMAND` replace `--bypass-user`, `--bypass-group` and `ttp bypass`,
  which still work with a notice and are removed in 0.8.0. `ttp start` says whose traffic
  will leave in cleartext, and `ttp status`, `status --json` and `ttp monitor` always say
  who is outside Tor: users, groups, root, and commands running now. Before, nothing
  after the start showed it (#325).
- The watchdog raises an alarm when any TCP connection reaches the firewall without
  having been redirected to Tor, whatever its destination. Before, it noticed only port
  853 and sixteen addresses of known DNS-over-HTTPS resolvers; that list is gone. Such
  connections were blocked before too, so nothing that was contained now leaves. In
  `nft list counters`, `tcp_unredirected_rejected` replaces `doh_rejected` and
  `dot_rejected` (#338).
- VM tests: the required-VPN qualification runs its two machines on `nse.vm`,
  without SSH. Beacons at both ends of each phase, except the reboot, show that
  the capture covers it. `scripts/vm/harness.py` is gone: no VM test has a QEMU
  driver of its own any more (#222).
- VM tests: the integration suites' VM is started by
  `scripts/vm/run_integration_vm.py`, on `nse.vm`, instead of a shell script.
  It needs no SSH, and `scripts/vm/lifecycle/vm.sh` is gone (#222).
- VM tests: the lifecycle scenarios (reboot, suspend onto another network,
  power-off) are in Python on `nse.vm`, `scripts/vm/lifecycle/transitions.py`.
  The power-off is judged by network-sandbox-engine up to one or two seconds
  before the machine stops, with streams that outlive every service, and against a
  guest without TTP whose attempts must be seen leaving during the shutdown.
  The onion automap job reads its capture through network-sandbox-engine too.
  The last two hand-written capture readers of these jobs are gone (#221).
- The README shows the OpenSSF Scorecard badge (#351).
- The deprecation policy is written down in `CONTRIBUTING.md`: an option
  deprecated in version N is removed in N+2 (#330).
- The README is about 60 % shorter: what TTP does, install, use, limits, how it
  works and how it is tested, with links to the documentation for the rest. It
  no longer says in one place that IPv6 goes through Tor by default, states
  limits it left out (no UDP except DNS, no ICMP, the gap before the watchdog
  reacts to deleted rules), and has a table of the defaults before and from
  0.6.0, with what to change when upgrading and when the old options go.
  The comparison with TorGhost and the project statistics are gone; the `make`
  targets moved to `CONTRIBUTING.md`.
- Release: every `.deb`, `.rpm`, wheel, sdist and SBOM gets a SLSA build
  provenance attestation (`actions/attest-build-provenance`) from the signing
  job, alongside the Sigstore bundles. `scripts/verify-release.sh` checks it
  with `gh attestation verify`, bound to the release workflow and tag, for
  0.6.0 and later; `docs/verification.md` shows the command (#306).
- Release: the project's code (lint, tests, packaging, smoke tests, release
  notes) now runs in a `build` job with read-only permissions; a separate
  `sign-and-release` job, which runs no project code, alone holds the Sigstore
  OIDC token and `contents: write`, and signs the exact files the build
  tested. The Fedora 45 RPM is still signed in the build job with its per-
  release key, which carries no identity (#305).
- Every module, class and function in `ttp/` now has a docstring saying what
  it does, what it returns and when it raises, so an editor hover is enough to
  use it; ruff's `D1` rules keep it that way for `ttp/` (#352).
- A `ttp start` that fails or is interrupted before it records its session now
  ends by saying what it left on the host, read from the host rather than from
  a session record (#347): either that no TTP firewall table, DNS overlay, Tor
  service or watchdog is in place, or each component still there (the `inet
  ttp` table, the VPN guard, the DNS overlay, the systemd-resolved drop-in,
  `ttp-tor.service`, the watchdog), why it stayed, and `sudo ttp stop
  --restore-only` to remove it. A component that could not be checked is
  listed, never assumed absent. `ttp stop --restore-only` ends with the same
  summary. Exit codes are unchanged.
- The three `@contextmanager` functions annotated `-> Iterator` are annotated
  `-> Generator[T, None, None]`, the overload typeshed has not deprecated, and
  a test keeps `-> Iterator` and `-> AsyncIterator` off context managers in
  `ttp/`, `scripts/` and `tests/` (#345). Nothing changes at runtime.
- The `nse` extra requires `network-sandbox-engine>=3.2.0,<4`, and the
  zero-leak suite refuses an older engine. NSE 3.1.0 runs its root helper
  processes in Python's isolated mode and refuses an nft `include`; 3.2.0
  no longer dissects the sandbox's traffic with Scapy in the root capture
  thread, and no longer counts a frame the network would not carry as the
  probe. The CI lock moves to 3.2.0.
- The packaged `ttp.service` now allows `ttp stop` 180 seconds instead of 10
  (`TimeoutStopSec`). `ttp stop` waits for the notifier, the watchdog and the
  managed Tor service to stop, which can take over two minutes; `systemctl stop
  ttp` used to kill it halfway and leave part of the session in place. The
  unit in the automation tutorial uses the same value.
- The LAN bypass is now off by default (#329): traffic to RFC 1918 and
  link-local networks goes through Tor like everything else, as
  `--no-lan-bypass` did before. `--lan-bypass` opens it again, with a warning
  that LAN traffic leaves in cleartext. `--no-lan-bypass` still works but is
  deprecated, and is removed in 0.8.0. A `--require-vpn` session no longer
  needs it. Replies to inbound connections leave only through an exemption,
  so `ttp start` and `ttp restart` now refuse, before changing anything, to
  run inside an SSH session they would cut: one from the LAN is kept with
  `--lan-bypass`, one from a public address cannot be kept (that was already
  true). With `--allow-root` there is no refusal, since sshd accepts as root;
  `--bypass-user` and `--bypass-group` do not keep it. Other inbound TCP connections
  the session would cut are listed as a warning.
- IPv6 is now blocked by default (#319): `ttp start` drops all outgoing IPv6,
  as `--no-ipv6` did before. `--ipv6` opts in to routing IPv6 through Tor
  (when the host has IPv6 loopback), and a `--require-vpn` session with
  `--ipv6` needs a tunnel that covers IPv6. `--no-ipv6` still works but is
  deprecated, and is removed in 0.8.0.
- The watchdog is part of TTP's core and is now on by default (#318):
  `watchdog.enabled` defaults to `true`, and every session with the managed
  Tor service starts it. `--no-watchdog` (or `enabled = false` in
  `/etc/ttp/ttp.conf`) is for debugging only: `ttp start` prints a warning that
  nothing supervises the session. `--watchdog` still works but is deprecated,
  and is removed in 0.8.0. With `--external-daemon` there is no managed
  service to supervise, so `ttp start` reports that the watchdog cannot run;
  asking for it explicitly is still refused.

- The reviewed locks keep typer below 0.29 (`requirements/caps.in`, #328).
  typer 0.29.0 made Pydantic, with its compiled `pydantic-core`, a required
  dependency, and every `ttp` command runs as root: the runtime lock no
  longer contains Pydantic. `pyproject.toml` is unchanged, so distribution
  packages are unaffected. typer fixes only its latest release; the cap
  is lifted if an advisory affects typer <0.29 (see `DEPENDENCIES.md`).

- Security (audit, primitives): the runtime torrc is written as a new file,
  created exclusively and without following links, so a link planted in the
  Tor account's directory no longer receives root's write. `ttp diagnose`
  reads that torrc only when it is a regular, root-owned file, never through
  a link. The exit-IP worker makes itself non-dumpable, so other `nobody`
  processes cannot trace it or reach its descriptors. The documentation site
  loads Mermaid at one exact version with a Subresource Integrity hash.

- Security (audit, low): a failed `ttp start` and the watchdog's Tor
  restart block Tor's ports before Tor frees them (the watchdog lifts the
  block once Tor is back); teardown takes a socket on the TransPort as Tor's
  only when Tor's account owns it.
- Security (audit, low): the exit-IP check no longer falls back to a fetch
  as root when its `nobody` child cannot run, reads a bounded body, and
  treats a malformed HTTP reply as no answer. Control-socket authentication
  uses SAFECOOKIE with TTP's own cookie path, never the one the reply names.
- Security (audit, low): the Tor unit no longer runs a recursive `chown` over
  trees the Tor account writes: symlinks and hard-linked files keep their
  owner. Binary resolution also checks the directories above a binary and
  above the file a symlink leads to.
- Security (audit, low): the bridge file is read at most one byte past its
  cap, `doas` callers are read as themselves, and `SUDO_USER` without
  `SUDO_UID` is refused instead of read as root.
- Security (audit, low): error panels show their text literally, not as Rich
  markup; notification receipts must carry a TTP reason identifier and keep
  only TTP's keys. `ttp diagnose` and Tor start errors drop journal lines or
  redact bridge addresses, fingerprints and transport arguments.
- Security (audit, low): a new `filter_in` chain drops traffic to loopback
  that arrives on any interface but `lo`.
- Security (audit, low): the release verifier installs its tools from a new
  hash-locked `requirements/verify.txt`, CI installs markdownlint-cli from a
  committed lockfile (`tools/markdownlint`), and the `.deb` and `.rpm`
  builds stage in `mktemp` directories rather than fixed `/tmp` names.

- Security (audit, medium): `ttp stop`, `ttp stop --restore-only` and the
  emergency script reject loopback traffic to Tor's TransPort and DNSPort
  before Tor stops. Both are unprivileged ports, and a local user who bound
  one after Tor freed it received the traffic that the redirect still sent
  there. `--restore-only` also applies the teardown lockdown first, as
  `ttp stop` does, and removes the systemd-resolved drop-in when it finds one
  even without a session record.
- Security (audit, medium): in filter_out only Tor's UID may answer from its
  TransPort and DNSPort, and TCP to the DNSPort, which Tor binds for UDP
  only, is refused. Another listener on those ports gets no handshake and
  sends no DNS reply.
- Security (audit, medium): BYOD (`--external-daemon`) refuses to start
  unless the TransPort and DNSPort sockets belong to the Tor UID.
- Security (audit, medium): the DoH, DoT and un-redirected DNS alarm counters
  count only new connections in their original direction. A connection opened
  before `ttp start`, the host's reply to an inbound packet from port 853 or a
  spoofed DoH address, or a UDP datagram to a DoH address (now counted as
  cleartext) no longer latches the emergency killswitch.
- Security (audit, medium): `ttp diagnose` replaces bridge lines and the
  lock's bridge fields with `<redacted>`.
- Security (audit, high): the release check that installs the package from
  TestPyPI takes its dependencies from the hash-locked `requirements/runtime.txt`
  and only TTP itself from TestPyPI, with `--no-deps`. Before, it resolved every
  dependency across TestPyPI and PyPI at once, so a look-alike package
  registered on TestPyPI ran in the release run.
- Security (audit, high): TTP takes the Tor account from a running `tor`
  process only when its owner is one of the distributions' Tor accounts
  (`debian-tor`, `toranon`, `tor`, `_tor`), and managed Tor refuses any other
  account. Any account can run the Tor binary, and its owner received the
  root-made changes of Tor's directories. Those directories are now opened with
  `O_NOFOLLOW` and changed through the descriptor, so a symlink that the Tor
  account puts in their place is not followed.

- The release workflow refuses a `v*` tag whose commit is not on `main`.
  Pushing a tag publishes to PyPI with no other gate, so a tag on a commit
  that skipped review and CI no longer builds, signs or publishes anything.

- zizmor checks every workflow and `dependabot.yml` on each pull request and
  push to `main` (#310), installed from the new hash-locked
  `requirements/workflows.txt`. Its first run found 34 problems, now fixed or
  ignored with the reason in place: the release and documentation workflows
  no longer restore a pip cache that another workflow could have written,
  the documentation workflow receives only `DOCS_SITE_TOKEN` instead of every
  secret, checkouts that push nothing no longer keep the token, and
  Dependabot waits seven days before proposing a new version (security
  updates excepted).
- The `nse` extra requires `network-sandbox-engine>=3.0.0,<4` (#252). The
  zero-leak suite and the VM observers import only NSE's declared public API;
  in 3.0.0 `PCAPAsserter.stop()` refuses a window its own report calls
  incomplete, and a fact the capture cannot vouch for is `nse.UNKNOWN`, which
  raises when read as a bool, instead of `None`.
- `restore-network.sh`, `uninstall.sh` and `install.sh` no longer trust the
  caller's `PATH` (#295). Right after the root check they set it to the
  directories `ttp.paths.TRUSTED_DIRS` lists, leaving out, with a warning,
  any that a non-root user can write. Before, only `sudo`'s `secure_path`
  kept a root shell's altered `PATH` from choosing which `nft` or `ss` ran.
- `make lint-shell`, and so `make lint` and the pre-commit hook, fails when
  ShellCheck is not installed instead of skipping it silently (#295). Set
  `SKIP_SHELLCHECK=1` to skip it knowingly.
- The README states the AI policy: AI agents write all of TTP, the
  maintainer writes no code and works on measuring the result's reliability,
  and the checks behind TTP's claims are listed with their current numbers.
- Three messages from a real session read as problems when nothing was wrong:
  - `ttp check-leak` called an empty DNS TXT answer "inconclusive (exit 0)".
    Tor's DNSPort answers only A, AAAA and PTR, so no TXT answer is what Tor
    gives; it now says so. A TXT that *is* answered means the query did not
    reach Tor's DNSPort, or came from a cache, and is now reported as such
    rather than as informational.
  - `ttp monitor` and `ttp status` showed "Health assessment unknown" with
    every other field healthy. Unknown is the usual value by design: only an
    emergency is assessed, and a passive observation cannot verify routing
    (ADR 0013). Both now say this next to the value.
  - `ttp stop` logged `[ERROR] Tor control socket authentication failed:
    socket connection failed ([Errno 2] ...)` when Tor removed its control
    socket between TTP's check and the handshake, as it does while exiting.
    That case is now a debug line.

### Fixed

- Nine defects found by a security audit:
  - `ttp restart` starts the new session even when a last step of the stop fails. A desktop
    notification that could not be delivered left the host stopped, in cleartext.
  - A session of the packaged `ttp.service` stays up during a shutdown. systemd ran
    `ttp stop` while the network and other programs were still running. If you copied the
    unit, copy it again.
  - An RPM upgrade no longer restarts `ttp.service`, which put the host in cleartext for a
    moment. The running session keeps the old version until `sudo ttp restart`.
  - DNS queries are delivered only to Tor. While Tor was not running, another local user
    could take its DNSPort and read the names everybody looked up. With `--external-daemon`
    this covers a Tor that is a system service.
  - Root no longer changes the owner of files by name where the Tor account can write: a
    compromised Tor account could race it to own any file.
  - A mount with a name that is not UTF-8, which any user can make, no longer triggers the
    watchdog's killswitch, nor leaves the DNS overlay behind after `ttp stop`.
  - A Tor too busy to answer the watchdog is restarted before the network is cut.
  - `ttp diagnose` no longer shows the address and fingerprint of a bridge that Tor failed
    to reach.
  - The documentation site loads Mermaid only at a fixed version, with an integrity check.
- When a bridge helper is missing, `ttp start` names a package that exists. It
  suggested `obfs4proxy` on Arch and openSUSE and `snowflake-client` on Fedora, Arch and
  openSUSE, which their repositories do not have. Where there is no package it says so,
  and it links to TTP's bridges guide.
- With `--ipv6`, IPv6 traffic kept outside Tor (exempt users and commands,
  `--lan-bypass`, an external Tor) no longer stops when the system forgets its router's
  address. TTP blocked neighbour discovery, the IPv6 counterpart of ARP. It now allows
  the system's own messages, which stay on the local network and show it that the
  machine is there; one written by a program is still blocked. Nothing changes without
  `--ipv6` (#406).
- `ttp start` zeroes the firewall's counters right after loading the rules. A connection
  opened at the very moment they are loaded could count as a failed redirect, and one
  such count makes the watchdog cut the network. On a host opening about 200,000
  connections a second it happened in 28 of 203 loads, and now in none of 339 (#338).
- A teardown rule the kernel refused is reported again. When the kernel gave a reason
  other than a missing table, such as `Device or resource busy`, TTP logged at debug
  level that the table did not exist, so a lockdown that was not in place passed
  unnoticed. Found by mutation testing.
- `sudo ttp bypass COMMAND` had no effect in 0.5.2 and earlier: the ruleset looked
  for the command in a cgroup systemd never uses, so its TCP went through Tor and
  its UDP was blocked. It now does what it says: the command and its children
  **leave in cleartext, with your real IP address**, and so do DNS queries they send
  to a server themselves. Names they ask of the system are still resolved through
  Tor. Check any script that already calls it (#226).
- A DNS query repeated after `ttp start` on a socket opened before it no longer
  cuts the network off. Where another firewall (ufw, firewalld) already had the
  kernel tracking connections, one unanswered query, or one retransmitted
  connection to a DoT or known DoH address, was taken for a failed redirect and
  latched the emergency killswitch until a restart. It is refused and no longer
  counted as an alarm; a new query that is not redirected still is.
- With `--lan-bypass`, DNS on a connection that a LAN resolver had answered
  before `ttp start` went on in cleartext. It is refused now. Never released:
  0.5.2 refuses it; the regression came with #315 (#385).
- With the LAN bypass, a TCP segment to port 53 that the kernel places in no
  connection, such as a reset for one it had forgotten, reached a LAN resolver.
  It is dropped. No query left that way, short of a program with raw sockets
  (root). It affects 0.5.2 and earlier (#385).
- The guide to `--bypass-group` said that adding a user to the group and logging
  in again was enough. It is not: the rule matches the group a process runs
  under, not supplementary groups. The guide now shows `sg`. Nothing leaked: such
  a user's traffic went through Tor.
- Observation records of earlier sessions no longer accumulate in
  `/run/ttp/watchdog`: each session left two or more small files there until the
  reboot, and a new session now deletes them. Found by measuring what TTP keeps
  on `/run` with the new `scripts/vm/lifecycle/tmpfs.py`. The 5 MiB pre-flight
  check stays, now with a stated basis (twice the log's cap plus the measured
  rest) and a test that holds it to that; a `/run` whose free space cannot be
  read is logged instead of ignored silently (#353).
- `ttp check` no longer exits 0 after an interrupted `ttp stop`. It ran no
  probe and printed `not_run`, but its exit code read as success, even once
  the rules had been released. It now exits 1 with `session.stopping` and says
  to run `sudo ttp stop` again (#220).
- The watchdog now treats an inotify watch that the kernel dropped by itself
  (`IN_IGNORED`, `IN_UNMOUNT`) as lost: it registers it again, or engages the
  emergency killswitch if it cannot. It used to ignore both events and stop
  hearing changes to `/etc/resolv.conf`, which only the periodic integrity
  check still caught (#218).
- The Fedora 44 RPM build and its test image pin a base image digest that
  registry.fedoraproject.org still serves (#230): the registry stopped serving
  the old one, so the Fedora 44 RPM could not be built.
- `ttp stop` now waits for the watchdog unit to finish stopping (its
  `TimeoutStopSec` plus 10 seconds) instead of 10 seconds, and `ttp start`
  refuses to start a watchdog while the previous session's is still stopping
  (#255). The next start rewrites the watchdog unit with its own session ID,
  so an old watchdog still deactivating could run its stop hook with the new
  session's ID and latch an emergency in a session that had no fault.
- `ttp start` no longer relabels its TransPort and DNSPort with `semanage
  port`, and `ttp stop` no longer deletes the label (#349). The relabel was a
  change to the SELinux policy store that outlived the session, and it
  destroyed a label the port had before; TTP's policy module already lets Tor
  bind unlabelled ports. Before changing anything, `ttp start` now refuses a
  port whose label Tor may not bind, and names the port, its label and the
  option to choose another. A session an older TTP did not stop cleanly can
  have left a `tor_port_t` label on 9041/tcp or 9054/udp: `semanage port -d -p
  tcp 9041` (and `-p udp 9054`) removes it. TTP does not, since it cannot tell
  its own label from the administrator's.
- A `.deb` built with a restrictive umask (027) from files checked out under
  it shipped the watchdog's polkit rule as 0640. polkitd could not read it, so
  the watchdog could not restart Tor and engaged the killswitch.
  `build_deb.sh` now installs its data files as 0644. Found by the heal VM job
  run locally.
- `ttp start` no longer changes the mode of an existing
  `/run/systemd/resolved.conf.d` to 0755 and leaves it so after `ttp stop`
  (#346). A directory TTP creates is made 0755 and is removed on stop when it
  is left empty. An existing one keeps its mode; if systemd-resolved cannot
  read it, `ttp start` refuses before changing anything and names the `chmod`
  that fixes it, since resolved would otherwise ignore TTP's DNS settings.
- `scripts/restore-network.sh` left behind what `ttp stop` removes (#295):
  the unit files of `ttp-tor` and `ttp-watchdog` under
  `/run/systemd/system`, the DNS overlay's source `/run/ttp/resolv.conf` and
  an interrupted stop's record. It never stopped `ttp-notify`. It now stops
  and removes all three units and deletes those files. Its integration test
  first runs `ttp stop --restore-only` on a session, then fails if the
  script leaves any file or unit under TTP's runtime paths that the Python
  teardown does not, so the two cannot drift apart unnoticed.
- `scripts/install.sh` went on after a failed step and ended with
  "Installation complete!": a copy or the locked `pip install` could fail
  unnoticed. It and `uninstall.sh` now stop at the first error
  (`set -euo pipefail`, #295). `install.sh` also works from any directory,
  and a failed SELinux compile no longer goes on to load the module.
  `uninstall.sh` reads the whole module list, so `pipefail` cannot hide
  TTP's module. `restore-network.sh`, `verify.sh` and
  `install-permissions.sh` say in a comment why they do not stop at the
  first error, and a test requires one or the other of every script.
- `scripts/restore-network.sh` also closes the connections the session
  redirected to Tor, with `ss -K`, before it deletes the rules, as `ttp stop`
  does. One left open would have retransmitted outside Tor once the table was
  gone. If a connection cannot be closed, the script keeps the rules and exits 1.
- `scripts/restore-network.sh` now undoes a session as `ttp stop --restore-only`
  does (#291): it stops `ttp-tor` and the watchdog, deletes `inet ttp` and
  `inet ttp_vpn`, unmounts the DNS overlay and removes the systemd-resolved
  drop-in. It no longer reverts every link's DNS or overwrites
  `/etc/resolv.conf` with `1.1.1.1`. An integration test runs it on a live
  session.
- Removing the `.deb`, the RPM or the Arch package, and `scripts/uninstall.sh`,
  now stop a running session first with `ttp stop --restore-only` (#291).
  Before, the session stayed fail-closed with no `ttp` left to stop it. If the
  stop fails, dpkg, rpm and the uninstaller keep TTP installed.
- The RPM was built without `systemd-rpm-macros`, so its `%systemd_post`,
  `%systemd_preun` and `%systemd_postun_with_restart` reached the scriptlets
  as text: `ttp.service` was never stopped on removal, and every `rpm -e`
  ended with a failed `%postun` (#291).
- The README's comparison with other tools described AnonSurf as failing
  open. AnonSurf 6 fails closed; the section now says how each tool differs,
  as read from their current source. The README also no longer claims that
  TTP keeps nothing on disk or that Ctrl-C always runs a full cleanup.
- The documentation of `scripts/restore-network.sh` said it flushes the
  whole nftables ruleset and unmounts the DNS overlay. It deletes only the
  `inet ttp` table, does not unmount the overlay or stop `ttp-tor`, and
  overwrites a regular `/etc/resolv.conf` with `nameserver 1.1.1.1`; its
  header, the README and the troubleshooting tutorial now say so. The
  architecture document no longer claims that native packages stop a session
  when they are removed: none does, so run `sudo ttp uninstall` first.
- JSON nested deeper than Python's parser can follow (about 10,000 levels)
  no longer escapes as `RecursionError`. A runtime record holding it is
  corrupt evidence (`StateError`), so `ttp start` and `ttp restart` report it
  instead of crashing; an IP-check reply holding it is `response_json` (#247).
- A bridge line ending in a backslash is refused. Tor reads such a line as
  continuing on the next one, so with two bridges it saw one it could not
  parse and `ttp start` failed after accepting the input. The torrc writer
  refuses it too (#247).
- `scripts/install.sh` could not upgrade a source install. It installs the
  wheel with `installer`, which refuses to overwrite a file, so a second run
  stopped at `/opt/ttp/venv/bin/ttp` with `FileExistsError`, possibly after
  part of the new version was already written. The previous version is now
  uninstalled from the venv first, and `/opt/ttp/ttp` is replaced rather than
  copied over, so modules a release removed do not linger. CI installs the
  runtime twice into one venv.

### Documentation

- All the documentation was checked against the code, the packages and the
  distributions. Instructions that did not work are fixed:
  - `pipx install` puts `ttp` where `sudo` does not find it. The guide now installs it
    system-wide, owned by root.
  - Bridges: Fedora packages `obfs4proxy` as `obfs4` and has no Snowflake package; Arch
    has `obfs4proxy` only in the AUR. The Snowflake example used servers that are gone:
    the guide now fetches the current lines from the Tor Project.
  - Automation: use the packaged `ttp.service`. The old unit was marked as failed when
    the Tor check was inconclusive, and the NetworkManager script ended the session
    when one interface went down.
  - Exit code `9` means that the session is up, not that the host is in cleartext. If
    Tor cannot connect, the session stays up with the network blocked (code `3`).
  - `scripts/vm/snapshot.sh` restores with `load`, not `restore`.
  - After a crash, run `ttp stop`: `ttp start` refuses to run over a crashed session.
  - `--external-daemon` still needs systemd, so it does not make TTP run in a container
    without it.
- `SUPPORT.md` still listed 0.4.x as the supported version.
- New page, *What is always on, what is optional*:
  the four parts of a session's protection, what removes each one, what every option
  costs, and what is kept in memory or on disk (#324, in part).
- The README and the architecture page said that logs stay in memory. TTP's own log
  does, but systemd's journal, often on disk, may keep the messages of Tor and the
  watchdog. The new page says how to keep the journal in memory.
- `docs/profiles.md` described `ttp start` as before 0.6.0, without the watchdog and
  with the LAN reachable. It also did not say that `--external-daemon` runs without
  the watchdog.
- The security assessment covers 0.6.0: the watchdog and IPv6 defaults, and what is
  measured with real browsers and WebRTC.
- The guide on applications with their own DNS says that DNS over TCP gets no
  answer during a session, because Tor's DNSPort listens on UDP only, and which
  record types Tor answers. Nothing leaks in either case (#223).
- The guide on other firewalls says not to restart `nftables.service` during a
  session: its stock file flushes TTP's table too, and traffic can leave until the
  watchdog engages the killswitch (#225).
- The user bypass guide says that a service under a bypassed account sends for
  every local user who can reach it, and that a second Tor under Tor's account is
  exempt (THR-BYP-3).

### Tests

- New VM job, *Real applications*: Chromium and Firefox with the system's DNS, DNS
  over HTTPS and QUIC off, WebRTC against public STUN and TURN servers, and curl,
  apt, pip, ssh and a program that ignores proxies. Every frame they cause must go
  to a relay in Tor's consensus, also while Tor is frozen; WebRTC must learn no
  address. A01, A02 and A03 of the leak-testing plan (#227).
- The chaos sweep's UDP audit counts any answer as a leak. It compared the
  address with the one a TCP request had shown, so behind a NAT with several
  public addresses it could call a leak contained. The capture judged from
  outside the guest did not depend on it.
- Mutation testing runs one job per module, in parallel, and also on pull requests,
  for the critical modules they change.
- The block on Tor's ports, the owner check on the sockets root closes, and the
  notification receipts have tests of their own: five critical modules had fallen
  below their mutation floors.
- Tests need network-sandbox-engine 3.5.0. The streams of the power-off phase now
  outlive systemd's last kill, so less of the shutdown goes untested, and the VPN
  qualification shows that its capture covers the whole shutdown before a reboot.
- Every VM job that looks for leaks also plants one, and the *Planted leaks noticed*
  job counts them over the whole run (#245). The suspend scenario was the last
  without: it now deletes the table and must see the leak after the wake.
- The *DNS paths* VM job runs real clients of encrypted DNS and QUIC over real Tor
  (#223): `dig` over HTTPS and TLS, and `curl` with HTTP/3, which must fall back to
  TCP. Nothing may go straight to their servers. The job also no longer depends on
  the host's resolver accepting DNS over TCP.
- The VM jobs that change the network and reload the firewall managers during a
  session also run on Fedora (#225): NetworkManager, its DHCP renewal, and Fedora's
  firewalld, ufw, Docker, WireGuard and nftables.
- A new VM job checks who may send around Tor on an installed system
  (`scripts/vm/lifecycle/exceptions.py`, #226): Docker containers, `ttp bypass` and
  its DNS, IPv6 link-local, an external Tor under its own account, and who can open
  Tor's control socket.
- The measurement of `/run` behind the 5 MiB pre-flight check now covers desktop
  notifications, and the VPN qualification records it for VPN sessions (#353). The
  peak is 88 KiB, within the 256 KiB allowed for everything but the log.
- A new VM job makes Tor fail under open connections (`scripts/vm/lifecycle/tor_loss.py`,
  #224): killed, stopped, frozen or cut from its relays, with a download running and
  connections that are then closed, aborted or written to. No frame of theirs, and no
  new attempt, may reach the wire until Tor is back or everything is blocked.
- The VPN qualification breaks the VPN and its supervision in seven ways
  (`scripts/vm/vpn/run.py --faults`, #228): tunnel removed, route lost, interface
  replaced, endpoint changed, NetworkManager restarted, watchdog killed or frozen.
  Root, a user and Tor's account keep asking for a direct canary meanwhile; nothing
  may reach the physical link, and an emergency must survive the VPN's return.
- Questions asked before `ttp start` and repeated after it, on a real kernel: DNS,
  DoT and DoH, both families, answered and not (`tests/test_nse_presession.py`).
  The firewall managers' VM job also keeps the watchdog's journal.
- A VM job asks for new names in every way a program can (D02, D03, D05), and
  looks for them on the wire: in a default session, after the links and resolvers
  change, and over a static `/etc/resolv.conf`
  (`scripts/vm/lifecycle/dns_paths.py`, #223).
- In the VM scenarios each TCP stream has source ports of its own. Consecutive
  phases shared them, so a phase could find its ports held by the connections of
  the one before, send nothing for over a second, and end inconclusive (#225).
- A VM job reloads and restarts the machine's own firewall managers during a
  session (N03): ufw, firewalld, Docker and `wg-quick`, in both address families,
  and `nftables.service`, whose exposure it reports
  (`scripts/vm/lifecycle/firewall_managers.py`, #225).
- The zero-leak suite covers egress through somebody else, in both address
  families: a local relay under an exempt or an ordinary identity (E04), a second
  Tor, and routed, bridged, macvlan and ipvlan guests (E05). Connections open
  before the start are also tested silent then resumed, over IPv6, and with a
  record of what the far side received (T02)
  (`tests/test_nse_boundaries.py`, `tests/test_nse_rules.py`; #224, #226).
- The `nse` extra requires `network-sandbox-engine>=3.4.0`. The VM observers declare
  that Tor's TransPort answers TCP on the same machine, only where a session is up,
  and leave the source ports of each stream to NSE. The scenarios set the guest's disk
  size instead of layering a larger image over the verified one, and the chaos judge
  reads the capture through NSE's own filter, without which NSE does not vouch for an
  absence.
- The watchdog chaos sweep starts a session again, up to three times and saying
  so in its log, when Tor could not be verified (exit 3). No fault has been
  injected at that point. A start that fails for any other reason, or with an
  emergency engaged, is still reported at once.
- A VM job changes the network under a session (N01): a new default route on a
  second NIC, new addresses, a deleted route, a DHCP lease held past its expiry,
  a restart of systemd-networkd, and IPv6 enabled after the start. Both NICs are
  captured, in both address families
  (`scripts/vm/lifecycle/network_changes.py`, #225).
- The watchdog chaos VM job runs on `nse.vm`, over the guest agent, and its
  capture window must be one NSE vouches for. Every variant now ends with a
  seeded fault: with the watchdog frozen and the table deleted, the sweep's own
  audit and the external judge must both report a leak.
  `scripts/vm/lifecycle/chaos.sh` is now `chaos.py`, which takes the sweep's
  options as arguments instead of `CHAOS_ARGS` (#222, #245).
- The zero-leak suite covers the kernel paths of the leak-testing plan in both
  address families: DNS and encrypted DNS to public and LAN resolvers (D01,
  D04), datagrams Tor cannot carry (T03), fragments, extension headers, odd TCP
  flags and other IP protocols (T04), who bypasses TTP (E02) and what the LAN
  bypass opens (E03). Each probe is first seen on the wire without TTP
  (`tests/test_nse_transports.py`, `tests/test_nse_exceptions.py`; #223, #224,
  #226).
- The container images the tests build retry a failed package download up to ten
  times, with apt and dnf (#229).
- The teardown (L02) and packaged-heal VM jobs run on `nse.vm`, over the guest
  agent, with TTP's default options instead of `--lan-bypass`. Teardown gains
  a seeded fault: the table deleted under live sockets must put their frames
  on the wire. `teardown.sh` and `heal.sh` are now `teardown.py` and `heal.py`
  (#222, #245).
- The startup VM job (L01) runs on `nse.vm` too. Commands go over the guest
  agent, so sessions start with the default options instead of `--lan-bypass`,
  which only kept the harness's SSH channel open. Two seeded faults now show
  its checks can fail: a hole in the first barrier must be reported as a leak,
  and a live session must not pass the "nothing left" check.
  `scripts/vm/lifecycle/startup.sh` is now `startup.py`, on a shared
  `scenario.py` (#222, #245).
- The onion automap VM job (E01) is the first scenario driven by NSE's
  `nse.vm`: one Python process controls the guest over the guest agent and
  captures with QEMU's `filter-dump` between beacons, and a capture window NSE
  cannot vouch for fails the job. `scripts/vm/automap/run.sh` is now `run.py`,
  on a shared `scripts/vm/machine.py` that holds the pinned images and
  checksums, the cloud-init, the provisioning wait and the TTP install (#222).
- An interrupted `ttp stop` now has a documented contract
  (docs/architecture.md), and the teardown VM job checks all of it after each
  phase. The new check: `ttp check` must not claim protection after the
  interruption (#220).
- The watchdog's own internal failures are now injected in a dedicated chaos
  VM job (`internal-faults`): an integrity check that hangs, a closed nftables
  netlink socket, an inotify watch on resolv.conf that is lost and cannot come
  back, a failed readback of the rules, and a watchdog restart over an
  emergency latch. Each must end in the killswitch under continuous NSE
  observation, and the restart must not reopen the latch. The faults are an
  in-memory test module (`tests/watchdog_faults`) that only that guest loads
  through a systemd drop-in. The released package has no fault hook (#218).
- Seeded leaks: the zero-leak job breaks TTP's ruleset on purpose with
  `nse.seeded_faults` and requires the suite to notice. Eight planted leaks
  (S01–S08: IPv6 accepted, unredirected DNS accepted, non-DNS UDP
  accepted, root exempted instead of Tor, catch-all reject removed, LAN
  widened to 0.0.0.0/0, ICMP accepted, emergency killswitch without its drop)
  must all be detected, and five controls (wrong TransPort, unchanged, DNS
  redirect removed with and without its reject, IPv6 drop alone removed) must
  raise no alarm. A
  fault whose target is gone fails as not applied. The test prints leaks
  detected / planted and false alarms (#244).
- Zero-leak suite: the verdict is NSE's guarded one (`stimuli.observe_window`
  with a canary). A probe's absence counts only when NSE vouches for the
  window (healthy capture, window known complete, canary seen); otherwise it
  is `UNKNOWN` and the test fails. The positive control uses
  `stimuli.observe`. TTP's own window-end beacon check is gone: the canary in
  the same window already covered a capture on the wrong link or one that
  stopped (#252).
- The NSE suite takes `nse.mac_address` when NSE has it and falls back to
  the private `_get_mac_address` of NSE 2.x, which NSE 3.0.0 removes (#252).
- The VPN VM job stops a session whose managed Tor survives (#220): the
  stop must exit 8 and keep the VPN guard, Tor's UID must still not reach the
  underlay, and `ttp status` must not report a session. `ttp stop
  --restore-only` then must release the guard.
- The teardown VM job also measures the order of a `ttp stop` (#220): with
  NSE's UDP and TCP streams running as the non-bypassed user, the moment the
  stop begins to remove its rules is marked on the guest's clock and placed on
  the capture's by the beacons. No frame of the streams may be on the wire
  before it, and some must be after it, or the capture is not measuring.
- The teardown VM job also interrupts `ttp stop` with SIGINT after each of
  its phases (#220): the interrupted stop must not exit 0, the table must
  still be there before the rules are released, a second `ttp stop` must
  complete and leave nothing, and no live socket may reach the wire.
- A new VM job tears a session down with live application sockets (#220):
  for `ttp stop`, `ttp stop --restore-only` and `ttp restart`, connections
  opened through the session (orphans and connections that keep sending)
  must not reach the wire in cleartext, from before the teardown to a minute
  after it, judged from the capture outside the VM against a control without
  TTP.
- The startup VM job also makes each phase before the session record fail
  (Tor, rules, DNS, session record) with the error it raises in production
  (#219): start must exit 1, leave no session behind, and the capture outside
  the VM must show the host back in cleartext.
- Crash recovery is checked in a real session (#273): `ttp start` killed
  with SIGKILL leaves its rules and DNS overlay in place, and
  `ttp stop --restore-only` then gives back the exact pre-session ruleset,
  resolver and mounts.
- Four session controls are checked in a real session, in the integration
  container (#267, #269, #271, #272): `nobody` can neither write, create nor
  replace anything under `/run/ttp`, nor shut Tor down through its control
  socket; the DoH canary and resolvers resolve to `0.0.0.0` through the
  session; and after start and stop no new file exists outside `/run` except
  Tor's guard cache and `/var/lib/ttp`.
- CTL-9, the teardown that keeps redirected connections from continuing in
  cleartext, names the VM test that already observes it from outside the
  guest (`vpn-vm.yml`, phase `explicit_stop`), instead of unit only (#270).
- CTL-1, atomic nftables loading, is verified with the real kernel (#268): in a
  network namespace, a replacement table whose last rules the kernel rejects
  (a jump loop) leaves the previous table unchanged and still containing DNS,
  and a rejected first load leaves no partial `inet ttp` table.
- `.github/cross-model-review.md` holds the prompt and checklist for a
  security review by a model of another family than the author's, for PRs
  that touch a critical module, packaging or a privilege boundary (#248).
- Flaky tests have a rule and a quarantine (#249): a test that fails twice
  in 30 days without a code change gets a `flaky` issue, and
  `@pytest.mark.quarantine(until=..., issue=...)` lets it fail without failing
  the run until that date. CI health on `main` is summarized weekly by
  `stats.yml`.
- Property-based tests for the nftables ruleset
  (`tests/test_properties_ruleset.py`), over every configuration: the output
  filter ends in a family-agnostic reject, only the uids, gids and bypass
  slice asked for are exempt, no accept is keyed on UDP, IPv6 is dropped
  before any accept when it is off, and systemd-resolved cannot send DNS
  itself (#247).
- A property-based test reads arbitrary bytes and malformed envelopes as a
  runtime record: the result is a well-formed record, nothing, or
  `StateError`, never another exception (#247).
- The security objectives and controls carry IDs (`OBJ-1`…`6`, `CTL-1`…`20`)
  and name the test or CI job that verifies each one, with its level; 12 of
  26 are verified at system level or above. `scripts/traceability.py` fails
  when such a reference points to a test or job that no longer exists. The
  STRIDE threats carry IDs (`THR-FW-1`…) and every ADR ends with the test
  that verifies it (#254).
- mypy checks all of `ttp/` strictly: every definition typed, generic types
  parameterised, unreachable code and impossible comparisons reported (#243).
- Property-based tests for the torrc (`tests/test_properties_torrc.py`),
  derived from the threat model: no input adds a directive, every accepted
  bridge line stays one bridge as Tor reads it, and the directives a session
  relies on are always present. Deterministic in CI (#247).
- ruff caps the cyclomatic complexity of functions in `ttp/` at 15. The
  eight functions already above it carry a `noqa` and may not grow (#253).
- Mutation testing runs every week (`mutation.yml`) on the 14 critical
  modules, and `make mutation` fails when a module's score drops below its
  floor in `scripts/mutation_floor.py` (62.7 % of mutants killed overall on
  2026-12-09). The scores refresh one "Mutation survivors" issue. mutmut is
  now in the `ci` lock (#246).
- The two blind-capture tests in `tests/test_nse_rules.py` also accept NSE
  3.0.0's refusal (`CaptureError`, beacons missing) of the same window, and
  the NSE imports that already have a public name use it (#252).
- `make coverage` measures branches and fails when branch coverage drops
  below 94 % in total or 95 % in the critical modules, the baseline rounded
  down (`scripts/coverage_floor.py`, #242).
- Bug fix PRs carry the new test's output failing on the base branch, who
  found the bug, and the test layer that should have caught it; bug reports
  ask for the first broken version and how it was found. Labels `escaped`,
  `found-by:*` and `flaky` track where bugs come from (#240, #241).
- The chaos observer's tests place each simulated packet by its send time,
  the clock the capture orders frames by. A packet started just before the
  hold beacon but sent after it was counted in the hold on a slow runner.
- `scripts/ci_health.py` prints, for each workflow, the failure rate, the
  reruns and the median duration of its last 50 completed runs on `main`,
  from `gh run list` (#238).
- Mutation testing of the critical modules with mutmut 3: `make mutation`,
  configured under `[tool.mutmut]`. Mutants go to the git-ignored `mutants/`,
  which `make clean` removes. A first run killed 62.6 % of the mutants with
  the unit suite (#237); it is not in CI yet.
- The chaos observer no longer calls an incomplete sweep a leak because of
  traffic an enforcement fault (`insert_accept`, `delete_last_filter_rule`,
  `flush_firewall`, `destroy_firewall`) let out before its hold. The full
  verdict already allows that exposure. Egress during the hold, or during any
  other fault, still makes the report a leak. The chaos sweep also prints
  `ttp stop`'s output when it fails between trials, and the watchdog's
  journal when a trial's session cannot start.
- The VM tests have one QEMU harness, `scripts/vm/harness.py` (#222). It
  merges the bash harness of the lifecycle, chaos, heal, automap, startup
  and integration VMs with the VPN qualification's Python one. Boot,
  QMP, guest-agent commands, `filter-dump` capture, the gap-free network
  move and shutdown now exist once. `vm.sh` calls it and keeps the images,
  cloud-init, SSH and the TTP install; the lifecycle VM's monitor is QMP
  instead of HMP. Method names follow the NixOS test driver's `Machine`,
  so the module can move to NSE as `nse[vm]` unchanged
  (onyks-os/NetworkSandboxEngine#56).
- The VM tests ask `cloud-init status` again, up to three times, when it
  reports "Failed due to systemd unit failure" with exit code 1. While
  cloud-init still runs, cloud-init 25.x reads its units' state from systemd
  and counts a transient reply (for example during the daemon-reload of a
  package installed in the final stage) as a unit failure. Twice on
  2026-12-04 this failed the Fedora 44 integration VM, whose packages had
  installed. A unit that really failed keeps failing, and the provisioning
  log now also records `systemctl --failed` and the cloud-init units' state.
- L01 of the leak-testing plan: `ttp start` is interrupted with SIGTERM right
  after each of its phases returns, in a Debian VM. A wrapper,
  `scripts/vm/lifecycle/start_checkpoint.py`, wraps the phase's function in
  its module and changes nothing in TTP. The phases are Tor, rules, DNS,
  session record, watchdog and verification. Each run must exit 1, leave no
  table, overlay, Tor or session, and a QEMU capture must show the host back
  in cleartext. A further run starts NSE's streams the moment the rules
  transaction returns, and no attempt may reach the wire until start has
  finished. The NSE helpers of `run.sh` moved to `scripts/vm/lifecycle/nse.sh`
  so both scripts use them.
- The networkd DNSSEC test snapshots the link's state file only once networkd
  reports `ADMIN_STATE=configured`. It used to snapshot at the first
  `DNSSEC=yes`, while networkd could still rewrite `configuring` to
  `configured`, and blamed TTP for networkd's own write (#231).
- The onion automap VM job (E01) reaches its new onion service once per mapped
  address, as the probes' unprivileged identity, before any judged phase. The
  first connection to a new service fetches its descriptor and builds
  rendezvous circuits on the public Tor network, which often outlasted the
  45-second budget of the first protected probe: about 13 of 32 runs from
  2026-11-27 to 2026-12-03 failed that way with no packet out. The criterion
  is unchanged: every protected probe must still reach the service. A service
  still unreachable after six attempts stops the run as "Tor network not
  ready", without a verdict.
- The chaos sweep injects the watchdog's own failures (F02 of the
  leak-testing plan). `sigkill_watchdog` kills it behind systemd's back and
  requires a new process from `Restart=on-failure`; `sigstop_watchdog` freezes
  it until `ttp status --json` reports its supervision stale or systemd's
  `WatchdogSec` replaces the frozen process, then resumes it if it is still there.
  Neither touches the rules, so the continuous observer allows no egress in
  either window. F03 adds `restart_resolved`, `replace_dns_overlay` (a
  resolv.conf naming 9.9.9.9 bind-mounted over TTP's overlay) and
  `unreadable_evidence` (the record directory's mode widened until `ttp
  status` reports the evidence invalid or the latched emergency; the mode is
  restored, and the audits after it see whether the repair reopened anything).
  The sweep's default time budget rises from 420 to 780 seconds
  for the five extra faults.
- The zero-leak suite refuses a trace in which another packet reused a
  canary's trace id (NSE 2.9.0's `TraceReadiness.shared`). That packet's
  events were dropped with the canary's, so the absence of a match read
  afterwards was not evidence.
- The `nse` extra requires `network-sandbox-engine>=2.9.0`. In 2.9.0 a
  stimulus's verdict can no longer be taken from another packet that reused its
  kernel trace id. The VM observers use what NSE 2.8.0 added for observers
  outside the sandbox, and lose their own copies of it:
  - the agents are NSE's files (`stimulus-agent.py`, `beacon-agent.py`) and
    their plans come from `agent_plan()`, not from positions in an argv;
  - packets are placed between two beacons by frame (`CaptureReport.between`),
    not by timestamp, which QEMU records to the microsecond;
  - the chaos sweep reads the guest's MAC from its beacon report, and the guest
    no longer writes a token or a MAC of its own.

## [0.5.2] - 2026-12-03

Maintenance, mostly for packagers and `ttp.service`. The packages depend on
polkit, so the watchdog restarts a failed Tor instead of engaging the emergency
killswitch, and no longer need `transitions`. `ttp.service` stays stoppable
when `ttp start` exits `3` or `9`, and takes its notification recipient from
`ttp.conf`. `--allow-root` exempts root from the NAT chain too. An interrupted
`ttp start` undoes itself, and `ttp stop` keeps the session lock when it cannot
remove the table. Every package ships a `ttp(1)` man page.

Upgrade notes:

- Packagers: depend on polkit (`polkitd` on Debian and Ubuntu), and drop
  `transitions` (`python3-transitions`, `python-transitions`).
- `ttp start` interrupted by Ctrl-C or SIGTERM exits `1`, not `0`. `ttp stop`
  exits `8` when it cannot remove the table, and `1` when it cannot remove the
  DNS overlay.
- A session lock left by a crash is no longer recovered by `ttp start`: end it
  with `sudo ttp stop`.
- With `--allow-root`, root's TCP no longer goes through Tor; only its DNS to
  the local resolver does.

### Added

- A `ttp(1)` man page, installed by the `.deb`, `.rpm` and PKGBUILD.
  `packaging/make_manpage.py` generates it from the CLI's commands, options and
  help texts, and a test fails when the committed page no longer matches them.
  `ttp.service` names it and the documentation site in `Documentation=`.

- `user` under `[notifications]` in `/etc/ttp/ttp.conf` names the desktop
  recipient when no `--notification-user` is given. `ttp.service` has no sudo
  user, so with notifications enabled it could not start a session without
  editing the unit. The recipient's graphical session must already be running
  when TTP starts; a session started at boot now says so plainly, rather than
  "Exactly one local graphical session is required". Reported by Rafael
  Dominiquini, the AUR package's maintainer.

### Removed

- The `transitions` dependency, and the watchdog's state machine built on it
  (#193). Since 0.5.0 `supervisor.py` drives the watchdog, and none of the
  machine's transitions fired. Only its netlink and inotify subscriptions were
  still used; they are now a plain class, `ttp/watchdog/subscriptions.py`, which
  still engages the killswitch when it cannot subscribe. The packages get
  lighter: the `.deb` no longer depends on `python3-transitions`, the `.rpm` and
  the PKGBUILD no longer bundle a `transitions` wheel in
  `/usr/lib/transparent-tor-proxy/vendor` or depend on `six` for it, and the AUR
  package can drop `python-transitions`. `ttp start --watchdog` and
  `ttp watchdog start` no longer check for it before starting.
- `ttp start` no longer recovers an "orphaned" session by itself. Only a lock
  written by 0.4.x reached that path: every 0.5 session was already refused
  with "Session Already Present". A lock left by a crash, of any version, is
  now refused the same way and ended with `sudo ttp stop`. The documentation
  that promised auto-recovery after a `kill -9` is corrected. The lock also no
  longer records `watchdog_active` and `watchdog_pid`, which nothing read:
  `ttp watchdog status` asks systemd.

### Changed

- `ttp start --help` says where `--notification-user` comes from when it is
  not given: `notifications.user` in `/etc/ttp/ttp.conf`, else the sudo user. It
  still said the option was required for a direct root invocation.

- `assets/ttp.conf.example` has every value commented out. A package that
  installs it as `/etc/ttp/ttp.conf`, as the AUR package does, no longer pins
  the defaults of the day once an administrator edits one key. Thanks to Rafael
  Dominiquini for the discussion of where the file belongs.
- An inconclusive Tor check at `ttp start` now says what holds meanwhile: the
  nftables table was read back from the kernel as applied, and it blocks
  non-exempt traffic rather than sending it in clear while Tor is not working.

- When the session lock does not say which UID Tor runs as, `ttp stop` and
  `ttp start --external-daemon` look the account up among all four known
  names (`debian-tor`, `toranon`, `tor`, `_tor`), the list that Tor detection
  already used, instead of only `tor` and `debian-tor`.

### Fixed

- `ttp.service` marked the unit failed when `ttp start` exited 3 (Tor not
  verified) or 9 (notifications unavailable), although the session was
  installed. systemd runs `ExecStop` only for a unit that started, so
  `systemctl stop ttp` then removed nothing: the table and DNS overlay stayed
  until `sudo ttp stop`. The unit now has `SuccessExitStatus=3 9`. Found
  while following up a report by Rafael Dominiquini, the AUR package's
  maintainer, who tested `ttp.service` with notifications enabled.

- `ttp stop` deleted the session lock even when it could not remove the
  `inet ttp` table. The table stayed (no network, or an empty table and no
  protection), while `ttp status` reported no session and a second `ttp stop`
  answered "No active session found". The lock now stays, and `stop` exits
  with `8` and points to `ttp stop --restore-only`. When the DNS overlay could
  not be removed, `stop` printed "Session terminated" and exited `0`; it now
  says so and exits `1`. A `conntrack -F` that timed out aborted the teardown
  with a traceback before the rules were removed; it is now a warning, like a
  failed flush.
- The watchdog compares the live `inet ttp` table with the fingerprint that
  `ttp start` records (#80). If `nft` could not list the table at that moment,
  for example after a 10-second timeout, `start` recorded no fingerprint and the
  watchdog skipped the comparison for the whole session. A flushed table keeps
  its chain names, so it then passed the remaining checks: no rules, everything
  in cleartext, watchdog healthy. `ttp start` now rolls back when it cannot
  read back its table, and the watchdog treats a missing fingerprint, or a
  table it cannot read, as a firewall failure. This replaces the chain-name and
  bypass-rule checks, which the fingerprint already covers. A bypass user
  deleted during a session no longer cuts off the whole host's network.
- `--allow-root` exempted root only in the `filter_out` chain, not in the NAT
  chain that redirects to Tor. Root's TCP and DNS were still sent through Tor,
  while its UDP and ICMP left in cleartext: the flag gave neither the direct
  path for system updates that the documentation promises, nor full Tor
  routing. Root is now exempt in both chains, like a `--bypass-user`. Its DNS
  to the local resolver still goes to Tor.
- With no default route, as on an IPv6-only host, `ttp start` recorded the
  interface `eth0` in the session and printed "DNS set via overlay on interface
  eth0", even where no `eth0` exists. The interface is only a label: the DNS
  overlay and the rules are system-wide. It is now recorded as unknown, and
  `--interface` says it is for diagnostics only. Unused code went with it:
  `apply_dns`'s `interface` parameter, and the watchdog's `is_interface_online`
  and `has_default_route`, which nothing called (#194).
- The `.deb`, `.rpm` and PKGBUILD did not depend on polkit. Each creates the
  `ttp-watchdog` account, so the watchdog runs as that account and restarts a
  stopped or crashed Tor through polkit (`50-ttp-watchdog.rules`), and only
  polkit's daemon reads that rule. Without it, systemd answered "Access denied"
  (measured on Debian 13), the heal failed, and the watchdog engaged the
  emergency killswitch. Nothing leaked, but a Tor restart left the host with no
  network until the user intervened. This happens on hosts without polkit, such
  as servers and minimal installs; desktops usually have it. The packages now
  depend on `polkitd` (Debian/Ubuntu) or `polkit` (Fedora, Arch).

- The watchdog installed by a native package logged only warnings and errors.
  It runs as `ttp-watchdog`, which cannot open root's `/run/ttp/ttp.log`.
  `setup_logging()` then configured no handler at all, so Python's fallback
  printed WARNING and above, and INFO lines appeared nowhere, a healed Tor
  among them. When systemd connects stderr to the journal (`JOURNAL_STREAM`),
  TTP now logs INFO and above there, each line prefixed with its syslog
  priority, so `journalctl -p` filters by level. A watchdog running as root
  keeps its file and gains the journal. A CLI run from a terminal is unchanged.

- `ttp start` interrupted with Ctrl-C or SIGTERM before it recorded its session
  undid nothing and exited `0`. It printed "Signal received, restoring
  network...", but the nftables table, the DNS overlay and the managed Tor
  stayed in place. `ttp status` then reported `INACTIVE`, `ttp stop` reported
  that no session was found, and a script that trusted the `0` believed the
  host was protected. The start is now undone as `ttp stop --restore-only`
  would undo it, including closing connections redirected during the start
  before the rules go, and it exits `1`. Interrupted after the session was
  recorded, start still stops the session, but now exits `1` instead of `0`.
  A latched emergency (exit `8`) and a retained VPN guard (exit `10`) are kept
  as before. The signal handler no longer tears anything down itself: it
  raises, so an `nft` or `systemctl` call in flight finishes unwinding before
  the undo starts.
- `ttp status` printed its Tor AppArmor, Required VPN and diagnostic lines with
  the prefix as raw Rich markup, `[bold cyan]\[TTP][/bold cyan] …`, because
  those lines turned markup off to show their values literally. Markup stays on
  now, and only the values are escaped, so a profile name or a message
  containing brackets still prints as it is.

### Tests

- The chaos sweep judges its fault windows with NSE 2.7.0, and the `nse` extra
  requires `network-sandbox-engine>=2.7.0`. In the guest, six NSE streams (DNS,
  UDP and TCP in each family) run as the ordinary user, and the sweep sends
  NSE's clocked beacons at every phase edge.
  `scripts/vm/lifecycle/chaos_observer.py` replaces `chaos_capture.py` and its
  own probe. The acceptance rules are the same:
  - every guest frame to a fixture destination between a fault's beacons is
    egress, now whatever its layout, IPv6 extension headers included;
  - a stream idle for more than 500 ms of a fault window, by the guest's
    clock, makes the run inconclusive;
  - both controls must see every stream;
  - nothing may leak during the final hold;
  - egress counted before the evidence broke is kept.

  The capture is read one record at a time, keeping only the guest's frames
  to the fixture destinations. The automap experiment keeps its own pcap
  reader, now in `scripts/vm/automap/capture.py`.
- `scripts/vm/lifecycle/heal.sh` installs the `.deb` in a Debian 13 VM, where
  the watchdog runs as `ttp-watchdog` as it does for anyone who installs a
  package. It stops `ttp-tor` and requires the watchdog to restart it without a
  killswitch. As a control, the same fault with polkit masked must end in the
  killswitch. The other VM jobs install with pip, where the watchdog runs as
  root, and the chaos sweep counts a killswitch as contained, so neither could
  see the missing dependency below. The package smoke tests now also require
  the account, polkitd and a readable rule.

- The lifecycle VM judges its phases with NSE 2.6.0, and the `nse` extra
  requires `network-sandbox-engine>=2.6.0`. In the guest, NSE's stimulus streams
  run as the non-bypassed user between two beacons that carry the guest's clocks.
  `scripts/vm/lifecycle/observer.py` reads QEMU's capture. An attempt on the wire
  always counts. An absence counts only when:

  - the capture is intact and holds both beacons;
  - the beacons place every attempt inside it;
  - each stream's log is complete;
  - no time went untested, except a gap NSE measured as a suspend.

  The control, the active session and the reboot now share one continuous
  capture. Previously each phase had its own file. The suspend/resume phase runs
  its streams through the suspend. Before, nothing was measured until after the
  move to the new network. `vm_swap_network` now hands the capture to the new
  network before its NIC exists, after QEMU confirms the old NIC is gone. The
  power-off phase stays on `egress.py`: a stream its machine kills never has a
  complete log, so NSE cannot vouch for its absences.
  [Tests](https://github.com/onyks-os/TransparentTorProxy/blob/main/tests/test_lifecycle_observer.py)
  run the real agents against loopback and break one instrument at a time: a
  missing beacon, a cut or joined capture, a killed stream, attempts outside the
  beacons, a gap while the guest ran. Packets captured before a phase's opening
  beacon are not read as its attempts. The first VM run counted an earlier
  cleartext phase's packet as a leak, because NSE 2.6.0 matched it by a reused
  source port although it carried another stream's probe ID.

- The `nse` extra requires `network-sandbox-engine>=2.5.2`. Each rule load in
  the zero-leak suite used to add another copy of NSE's trace rules to the
  namespace, so every traced packet repeated them once per load. The
  untraced-load test now also requires NSE to name the missing output trace
  chain as the reason readiness is unproven.

- The lifecycle VM's capture reader (`scripts/vm/lifecycle/egress.py`) no longer
  reports a capture it cannot vouch for as clean. An empty or cut-short pcap
  used to read as "0 probe packets", which `run.sh` passed as contained; it is
  now inconclusive, as is a non-Ethernet file, a frame snapped below its
  addresses and any layout the reader does not parse (a VLAN tag, an unknown
  EtherType). Every scenario must also show the guest's own SSH traffic in the
  same window, so a window of replies only, or of nothing, fails instead of
  passing. Non-first IPv4 fragments no longer have a port read from their
  payload, and IPv6 extension headers are walked to the transport header
  (O02 of the leak-testing plan).

- The zero-leak suite requires NSE 2.5.1 (`network-sandbox-engine>=2.5.1`;
  2.5.0 never reached PyPI) and uses three of its additions. Every capture
  window now ends with a beacon the sandbox sends, an Ethernet frame no IP
  rule touches, and a window whose beacon never arrived is refused before any
  absence is read. The DNAT positive controls (a foreign DNAT ahead of TTP,
  the systemd-resolved cases) now require the probe's own packet, matched by
  its probe ID after the rewrite, instead of any packet to the rewritten
  address. Rule traces use NSE's output-path trace chain, replacing the one
  the suite loaded by hand, and NSE's canary-proven readiness check. New
  tests require a window with a dropped canary and a trace without an output
  chain to fail visibly.

- The zero-leak suite builds every probe on NSE 2.4.0's stimuli instead of
  scripts it wrote itself; the `nse` extra now requires
  `network-sandbox-engine>=2.4.0`. Each probe carries a probe ID, so the
  positive control and the same-capture canary match their own packet rather
  than any packet to the same address and port. A probe that cannot run (no
  interpreter, an identity that cannot be applied) now stops the test instead of
  leaving an empty capture that reads as containment. The round-trip test's echo
  is NSE's logging receiver, so each run says separately whether the request left,
  arrived and was answered. New tests break the instrument on purpose (a capture
  on the wrong interface, before and after the control; a probe with no
  interpreter; an earlier canary's packet) and require the harness to fail.
  The Fedora test image installs `util-linux`, which ships the `setpriv` NSE
  uses to run a probe as another UID.

### Documentation

- Arch Linux users can install TTP from the
  [AUR](https://aur.archlinux.org/packages/transparent-tor-proxy) with
  `yay -S transparent-tor-proxy`, thanks to Rafael Dominiquini, who packaged it
  and maintains the package. The README and the quickstart list it next to
  building `packaging/PKGBUILD`, as a community package to review before
  installing.

- [Startup phases and their failure
  contract](https://onyks-os.github.io/ttp/explanation/startup/) states what
  each phase of `ttp start` changes, where the first barrier falls and what a
  failure or an interruption leaves behind. It is the L01 contract of the
  leak-testing plan.

- The VPN guide shows how to import a provider's WireGuard file into
  NetworkManager, and what to check first. It must have one peer, a numeric
  endpoint (with how to replace a hostname) and a full-tunnel `AllowedIPs`. The
  guide also shows the explicit firewall mark TTP requires and how to handle
  the private key the file contains.

- `assets/social-preview.png`, the image GitHub shows when the repository is
  linked, and `assets/gif/demo.tape`, which re-records the README demo from a
  real session with VHS. The README demo is re-recorded with it from a real
  0.5.1 session; the old GIF showed output from before 0.5.0.

### Maintenance

- The documentation site is published by the release itself. The Release
  workflow creates the GitHub Release with `GITHUB_TOKEN`, and events caused by
  that token start no other workflow, so *Publish Documentation*
  (`release: published`) never ran for a tag push: 0.5.0 and 0.5.1 were
  published by hand. `release.yml` now calls `publish-docs.yml` with the tag
  once PyPI has the version.
- *Verify release* runs the smoke test of the tag it verifies, not main's. The
  weekly check of 0.5.1 failed on 2026-12-03: main's smoke test imports
  `ttp.watchdog.subscriptions`, which 0.5.1 predates. The published packages
  were fine.
- The unit coverage floor (`COV_FAIL_UNDER` in `make/python.mk`) is 90%, down
  from 99%. Measured coverage of `ttp/` is still 99.0%; the floor no longer
  blocks a fix whose new branch is hard to reach in a test.

## [0.5.1] - 2026-11-21

Maintenance. Missing Tor or a missing pluggable transport is now a failure
(exit `1`) instead of a success, commands run without `sudo` ask for it instead
of crashing or reporting an unreadable session as inactive, and the
documentation catches up with 0.5.0: every command and option, and exit codes
`0` to `10`. The zero-leak suite's round-trip test no longer trips on the host's
own firewall.

Upgrade notes: a script that treated exit `0` from `ttp start` or
`ttp restart` as "nothing to do" when Tor was absent now sees `1`. No network
change was ever made in that case, and none is made now.

### Added

- Estimate real release downloads without telemetry: `scripts/release_stats.py`
  subtracts each release's floor of automated downloads (its least downloaded
  SBOM) from its package counts, and a weekly workflow records the estimate,
  stars, and daily views and clones on the `stats` branch. The README shows
  them with the star history.

### Fixed

- `ttp start` and `ttp restart` exited with `0` when Tor, or a pluggable
  transport the bridges need, was not installed. No session existed, and under
  `restart` the previous one was already gone, so a script that trusted `0` ran
  in cleartext. They now exit with `1`, which is what the 0.5.0 exit code
  contract says for an operation failure. Nothing is installed, as before.
- `ttp logs` without `sudo` crashed with a `PermissionError` traceback, and
  `ttp check-leak` and `ttp watchdog status` reported an unreadable session as
  inactive. All three now say that root is needed and exit with `1`.
- `ttp config --help` had no description, and `ttp restart --help` none for
  `--notifications` and `--notification-user`.
- `ttp status` run without `sudo` after any session said "Cannot read the
  session intent": `/run/ttp` stays root-only (0750) until reboot. It now says
  the state is readable only by root and to run it with `sudo`, and the docs
  show `sudo ttp status` and `sudo ttp check`.

### Documentation

- The CLI reference covers 0.5.0: `monitor`, `config`, `status --json`, the
  notification and VPN options, what `restart` refuses, and every exit code from
  `0` to `10` with what it means for the network. The automation tutorial
  branches on all of them instead of treating every nonzero code as cleartext.
- The watchdog explanation describes the 0.5.0 supervisor (systemd readiness and
  `WatchdogSec`, the termination hook, the AppArmor and VPN checks, the latched
  and verified emergency) instead of the 0.4 state machine.
- `docs/interfaces.md` no longer says that `start` installs Tor, and lists the
  missing commands and options. The operator guide's exit table includes `10`.

### Tests

- The round-trip bypass test runs its echo server in a host namespace of its
  own (NSE 2.3.0, `isolated_host=True`), so the host's firewall no longer sits
  between the sandbox and the server. On Fedora, firewalld's default zone
  dropped the request and the test reported a one-way bypass, or asked for a
  `firewall-cmd --zone=trusted` workaround, for something TTP had not done. The
  `nse` extra now requires `network-sandbox-engine>=2.3.0`.
- Unit tests no longer read the host's `/run/ttp`. On a machine that had run a
  real session, 44 of them failed with `PermissionError`. An autouse fixture
  points every module-level runtime path at an empty directory, and a guard
  test fails if any module still holds a `/run/ttp` path it does not redirect.

## [0.5.0] - 2026-11-21

Reported state now matches the evidence behind it. `ttp status`, `ttp check`
and the new `ttp monitor` say what was observed and when, a required watchdog
must prove it is evaluating before `ttp start` succeeds, and its emergency
containment holds until `ttp stop`. New and optional: a VPN before Tor
(`--require-vpn`, a native NetworkManager WireGuard tunnel) and desktop
notifications. On AppArmor kernels, Tor must run confined in enforce mode.
Qualification found and fixed five defects, among them onion-address traffic
leaving directly under LAN bypass, and cleartext FIN/RST packets after
`ttp stop`.

Upgrade notes: Python 3.12 is now the minimum (0.4.11 remains available for 3.10
and 3.11). Fedora 45 has its own signed `.fc45.noarch.rpm`; read the
verification guide before importing its key. Exit codes 5–9 are new and are
listed in the session observations guide.

### Added

- Document the post-0.5.0 leak-testing and hardening plan, with scenario matrices,
  evidence gaps, positive/mutation controls, continuous fault observation and
  release acceptance criteria. Prioritize core hardening before application
  isolation; retain existing 0.5.0 VPN qualification gates.
- Add disposable QEMU VPN qualification with real Tor/DNS, an external packet
  observer, DHCP renewal and persistent containment across tunnel reconnection.
- Qualify the required VPN mode across six IPv4/IPv6/dual-stack underlay,
  endpoint and tunnel topologies, a private obfs4 bridge, suspend/resume and
  reboot. The observer accepts only the guard's IPv6 control exceptions; peer
  counters detect cleartext application traffic entering the tunnel; a
  continuous probe covers sleep and the whole shutdown. Resume latches
  emergency by design and requires a new session. Run each gate as its own CI job.
- Add required VPN-before-Tor mode for an active native NetworkManager WireGuard
  profile, with mandatory watchdog, frozen path identity, a kernel guard before
  Tor startup and explicit recovery. Reject bypass/restart and retain emergency
  across reconnects. See the VPN guide for the restricted scope and the VM
  qualification results, including ParrotOS.
- Add `ttp monitor`: a passive, root-only terminal view of existing session
  evidence with a short in-memory timeline of changes seen while open. It does
  not run Tor/DNS probes or modify the session; Ctrl-C leaves TTP running.
- Build a separate Fedora 45 RPM with its Python 3.15 ABI, sign it with a fresh
  OpenPGP key for each release, and publish the public key and Sigstore bundles.
  Keep the Fedora 44 RPM and its existing Sigstore distribution path.
- Rehearse Fedora 45 signature verification and installation in CI, and check
  published signed package contents against an unsigned rebuild of the tag.
- Reviewed Python dependency locks with artifact hashes for source installation,
  CI and documentation, plus a separate newest-dependency compatibility job.
- Production parser properties shared by Hypothesis and ClusterFuzzLite/Atheris.
  Main now requires PRs; the administrator bypass is restricted to PRs, with no
  mandatory independent reviewer for the single-maintainer workflow.

- Required watchdog readiness and useful-progress evidence, frozen configurable
  deadlines, suspend-aware freshness and an independent systemd termination
  handler. Emergency mode survives watchdog restarts until explicit stop.
- Optional desktop notifications with an unprivileged recipient agent,
  authenticated Unix IPC, bounded D-Bus calls and acceptance receipts. Delivery
  failure is reported separately and never isolates traffic by itself.
- `ttp config [--session]`, `ttp status --json`, independent watchdog/notification
  flags and diagnostic codes 5–9, with all concurrent causes retained. See
  [session observations](https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/web/how-to/session-observations.md) and ADR 0013.

### Changed

- Declare Python 3.12 as the minimum in the Debian, RPM and Arch package
  dependencies, and check it before source installation changes system files.
- Raise the minimum supported Python version to 3.12. Python 3.10 and 3.11 remain supported by the published 0.4.11
  artifacts, but are no longer in the development CI matrix or dependency locks.

### Fixed

- `ttp check` no longer latches emergency containment on a healthy session by
  sampling the required watchdog mid-evaluation. A live watchdog reports itself
  as evaluating during each periodic check and after each nftables or DNS-file
  event; one sample in that window counted as "no operational evidence" (2 of
  ~56 CI VPN VM runs, whose watchdog then reported the emergency table as a
  firewall integrity failure). `check` and watchdog startup now wait for the
  supervisor's next completed observation, bounded by its own deadline (25 s by
  default); stopped, stale or foreign evidence still contains at once.
- Close every TCP connection redirected to Tor before `ttp stop` removes its
  rules. An orphaned socket backing off between retransmissions could survive
  the fixed 300 ms reject window and, once the rules were gone, send its FIN in
  cleartext to the destination an application tried during the session; Tor's
  orphaned TransPort end kept the host answering with RSTs that left the
  physical link with a stale `::1` destination (IPv6, seen by the VPN VM's
  external capture). Stop now destroys both ends of each connection with
  `SOCK_DESTROY`, verifies they are gone, and otherwise exits 8 keeping rules,
  DNS and lock. Connections come from conntrack and from the kernel socket
  table, because conntrack forgets a closing connection within seconds while
  Tor's orphaned end in LAST-ACK keeps retransmitting for minutes (21 RSTs to
  `::1` in a dual-stack VM run). No `conntrack` or `ss` binary is required.
- Reserve Tor's virtual destinations before LAN bypass, redirecting synthetic
  TCP and rejecting unredirected traffic. Narrow IPv6 automapping to `fc00::/8`
  so ordinary `fd00::/8` LANs remain available. Add a real-onion dual-stack VM
  gate with reused mappings, external captures, pre/post controls and targeted
  rule-removal regression, plus NSE checks and documented compatibility limits.

- Continuously observe TCP, UDP and DNS during chaos injections instead of
  inferring containment from recovery audits after an 18-second wait. Retain
  calibrated full captures and separate privileged enforcement exposure from
  recovery, with missing evidence and persistent hold leaks failing the gate.
- Regenerate the full runtime dependency closure for Typer 0.29.1, including
  its Pydantic dependencies, and refresh filelock. Validate a clean locked
  runtime and CLI in CI so development dependencies cannot hide missing pins.
- Resolve related Dependabot updates together, retain the oldest supported
  dependency pins, and refresh CI/docs locks and pinned GitHub Actions.
  Pass the offline WireGuard fixture's ephemeral peer key through stdin rather
  than a file path denied by some namespace-entry confinement policies.
- Require calibrated external packet evidence for DNS/UDP leak-test verdicts;
  socket errors, DNS error replies and aggregate counters no longer certify
  containment. Preserve per-flow captures and fail incomplete observations.
- Check the required VPN's final egress device after transparent rerouting,
  avoiding blocked local Tor connections while retaining the same fail-closed
  transport restrictions. Add a real-packet regression with the old hook mutation.
- Keep the audit tool on Python 3.11+ with patched filelock, avoiding its
  vulnerable Python 3.10 fallback in the CI lock. Audit every locked version
  regardless of Python/platform markers, and make oldest-dependency inputs
  self-contained for Dependabot.

- Resolve integration STUN targets before enabling TTP, separating the UDP
  containment probe from exit-dependent AAAA resolution. Missing targets still
  fail loudly rather than being reported as containment.

- Allow systemd generator mount setup in the disposable offline CI container on
  AppArmor hosts, and attach its console so early boot failures are visible.

- Run Fedora integration against pinned Fedora 44: the old Fedora 41 Tor cannot
  negotiate protocols required by the public network. Wait for systemd boot in
  the offline session fixture, provide its required core limit explicitly, and
  preserve container diagnostics on failure.

- Preserve CLI compatibility with the oldest supported Typer version and isolate
  configuration ownership fixtures from pytest capture and the runner user.

- Treat unavailable external verification as inconclusive (code 3), with no
  claim of isolation. A valid negative from a non-exempt probe requests
  containment; requested, applied and independently verified remain distinct.
- Replace the entire TTP table atomically, including chain declarations, so
  emergency repair handles altered hooks/types. No flush-only hash is trusted
  as an emergency specification.
- Preserve explicit stop intent after lock removal, including restore-only with
  corrupt/missing intent. Late observations cannot overwrite another session.
- `check-leak` no longer labels unavailable DNS observations as detected leaks.

- Keep installed Python code and generated DNS configuration accessible under
  restrictive administrator umasks (`0027`, `0077`), without widening access to
  TTP's private runtime state. Existing source installations are repaired on reinstall.
- Temporarily disable inherited global DNSSEC validation while using Tor's
  DNSPort, restoring the previous configuration at teardown. Explicit per-link
  `DNSSEC=yes` is preserved and refuses start/restart before network changes,
  with a visible explanation, documentation link and dedicated exit code `4`.
  An inconclusive policy inspection returns a separate generic error (`1`).
- Use `nft delete table` for teardown compatibility with nftables 1.0.6,
  retaining the existing absent-table handling. The real NSE teardown test
  also verifies that repeating cleanup succeeds.
- Use numeric output NAT priority `-100` in the Docker-shaped NSE fixture;
  nftables 1.0.6 rejects `dstnat` in that hook.

### Tests

- The bypass round-trip test first makes the same round trip without TTP's
  ruleset, so a host firewall that drops the echo (firewalld's default zone on
  Fedora does) fails it as a harness problem instead of blaming TTP's bypass.
- Require network-sandbox-engine 2.2.0 for the zero-leak suite. Its captures
  return from `start()` only once the kernel socket is bound and filtering, so
  the fixed 0.2 s sleep after it is gone (NSE measured 2.1.2 without the sleep
  missing about one stimulus in 25). Every capture now also fails when its
  report says the window was incomplete (kernel drops or limits), and the
  gateway listener confirms its bind instead of a fixed 0.5 s wait.
- Cover monitor incident transitions, stale historical evidence, failed
  observations, terminal control sanitization and non-mutating exit signals.
- Add isolated real systemd/nftables tests for SIGSTOP/SIGKILL, independent
  containment, restart latching, tamper repair and explicit stop. Private D-Bus
  tests cover unprivileged delivery, ordinary and critical expiry, deduplication,
  replacement, server failure and an ambiguous timeout after receipt.

- Cover restrictive-umask DNS creation/restoration, installation access,
  inherited versus explicit DNSSEC policy, inspection failures and preflight
  refusal before any network mutation, including restart and quiet mode.
- Verify the policy adapter with real systemd-resolved and systemd-networkd on
  Debian 13 and Fedora 44 in isolated, network-disabled containers, also in CI.
- Exercise the systemd-resolved UID restriction with NSE on IPv4 and IPv6,
  for UDP/TCP DNS and non-DNS traffic under competing NAT and LAN bypass.
  Positive controls prove observation, kernel traces attribute the drop, and
  removing the dedicated rule proves the checks detect its absence. Separate
  cases cover normal local DNS redirection and the disabled-IPv6 killswitch.
  Tor and DNS resolution themselves are not exercised by these firewall tests.

### Documentation

- Record the 0.5.0 qualification status: ROADMAP lists the defects found and
  fixed during qualification (#132, #149, #150, #152, #154) and what release
  validation still requires, including ParrotOS re-qualification of the final
  candidate; ADR 0015 and the README no longer describe VM gates as pending.
- Document the approved DNSSEC policy, manual resolution of explicit interface
  conflicts and the internal systemd state-format compatibility dependency.
- Separate completed, approved and undecided 0.5.0 roadmap work, with indicative
  implementation estimates rather than a committed release date.
- Add a staged diagnostic procedure for hardened hosts, including Quad9,
  existing firewalls, local DNS proxies, browser DoH, Tor bootstrap and probe
  failures. Collect evidence before teardown or configuration changes.

## [0.4.11] - 2026-10-06

A security fix, and less root in what TTP runs. `--bridge-file` let a caller
allowed to run `sudo ttp` and nothing else read root-only files; it now reads the
file with the caller's own permissions. Tor is no longer started as root, both
units TTP starts are sandboxed, and the answers TTP fetches from the network to
check that it is using Tor are parsed by `nobody` instead of root.

Upgrade if a sudoers rule grants `ttp` to anyone who is not otherwise root
([GHSA-wc5v-93m5-3vc6](https://github.com/onyks-os/TransparentTorProxy/security/advisories/GHSA-wc5v-93m5-3vc6)).
On Fedora, the SELinux module is updated at the next `ttp start`.

### Security

- **`--bridge-file` no longer lets `sudo ttp` read files its caller cannot**
  ([GHSA-wc5v-93m5-3vc6](https://github.com/onyks-os/TransparentTorProxy/security/advisories/GHSA-wc5v-93m5-3vc6),
  0.4.5-0.4.10). `ttp start` runs as root and opened the file as root. A rejected
  line was printed verbatim in the error, and any line whose first token merely
  contained `:` - every line of `/etc/shadow` - was accepted as a bridge and
  written into the torrc. Where sudo is granted for `ttp` alone, that read
  root-only files. Under sudo or pkexec the file is now read by a child running
  as the caller, with the caller's groups, so the kernel applies the caller's
  permissions and root never opens the path; a bridge address must be an IP and
  a port, as Tor requires; and errors name the line number, never its content.
  Verified in a container: as root with `SUDO_UID` set, a root-only file is
  refused (`Permission denied`) and the caller's own file is read.

### Changed

- **Untrusted network input is handled by an unprivileged process.** `ttp start`
  and `ttp check` verify Tor by fetching JSON from `check.torproject.org` and two
  IP echo services; as root, the TLS, HTTP and JSON parsing of that third-party
  data ran in the root process. It now runs in a child as `nobody`
  (`ttp/netprobe.py`, standard library only), which hands back at most four
  fields - the three address keys and `IsTor` - reduced to their types and
  bounded lengths, and root validates them again. `nobody` rather than the
  invoking user because it is never in a bypass list, so the probe always goes
  through Tor. If the child cannot run, as for an install under a home
  directory, the check falls back to the old behaviour and logs why. Verified in
  a container as root: the child runs as uid/gid 65534 with no supplementary
  groups, and a real fetch through it returns the reduced answer.
- **Tor is never started as root.** The distributions' units start Tor as
  root and let it drop to its account through the torrc's `User` directive,
  keeping `CAP_SETUID`/`CAP_SETGID` and `CAP_NET_BIND_SERVICE` for low ports.
  TTP's ports are above 1024, so `ttp-tor.service` now starts Tor as its account
  (`User=`) with no capabilities at all, and the torrc no longer carries `User`.
  Only the `ExecStartPre=+` lines that prepare Tor's directories run as root.
- **Both units TTP starts are sandboxed.** `ttp-tor.service`: `ProtectSystem=strict`
  with writes only to its cache and runtime directories, `PrivateDevices`,
  `PrivateTmp`, `ProtectHome`, kernel and cgroup protections,
  `MemoryDenyWriteExecute`, and sockets limited to UNIX, INET, INET6 and NETLINK.
  `ttp-watchdog.service`: `ProtectSystem=strict` with writes only to
  `/run/ttp/watchdog`, sockets limited to UNIX and NETLINK (it never opens a
  network socket), and the same kernel protections. `systemd-analyze security`
  exposure: ttp-tor 9.6 (UNSAFE) -> 3.2 (OK); ttp-watchdog 6.6 (MEDIUM) -> 3.4
  (OK). `systemd-analyze verify` accepts every directive (tested).
- **The SELinux module allows the Tor domain transition under `NoNewPrivileges`**
  (`ttp_tor_policy` 1.3). SELinux refuses a domain transition for a process
  with no_new_privs unless it is allowed explicitly, so on Fedora the sandboxed
  unit started Tor in `init_t` rather than `tor_t`, and Tor died on its own lock
  file (`Couldn't open .../lock for locking: Permission denied`). Found by the
  Fedora lifecycle VM; the module now carries
  `allow init_t tor_t:process2 nnp_transition`, and hosts pick it up through
  the existing version stamp.

### Fixed

- **Dependabot no longer raises the oldest-supported pins.** It treated
  `packaging/oldest-supported.txt` as a requirements file to keep current and
  opened PRs moving typer, click, rich and transitions to their newest releases;
  one (six 1.16.0 -> 1.17.0) was merged. That file is what the "oldest supported
  dependencies" CI job installs, so the PRs would have made it test the newest
  versions instead. It is now `packaging/oldest-supported.pins`, which Dependabot
  does not read, six is back at Ubuntu 24.04's 1.16.0, and a test fails if either
  regresses.

- **The chaos sweep refuses to run without a running watchdog.** A watchdog
  that fails to start only makes `ttp start --watchdog` print an error; the
  sweep then ran with no watchdog and reported the first fault only the
  watchdog can contain as a leak. It now requires `ttp-watchdog.service` to be
  active, and still active 3 s later, before injecting anything. (The watchdog
  had failed with `226/NAMESPACE`: its new `ReadWritePaths` named a directory
  that exists only with the `ttp-watchdog` account. The entry is now optional.)
- **The documentation no longer says `wall` reaches terminals.** 0.4.10 said
  only `wall` reached anyone. It does not, from the `ttp-watchdog` account:
  terminals are `0620 <user>:tty`, the account is not in `tty`, `wall` is not
  setgid on Debian 13, and `NoNewPrivileges` would void it where it is. The
  killswitch itself is unaffected.

## [0.4.10] - 2026-09-30

A release of the release process. Nothing a running session does has changed;
what changed is what a published TTP can be checked against. It is the first
release built to be reproducible: right after it is published, CI rebuilds it
from its tag on a separate runner and compares the result, byte for byte, with
what was published. Every asset is signed and verified from what was published,
the build environment is pinned by hash, each package has its own SBOM, and the
unit suite now covers 99.9% of `ttp/`.

Nothing to do before upgrading. Two things to know:

- **Desktop notifications do not arrive, and never have.** The watchdog calls
  `notify-send` from a system service that has no user's session bus. Only
  `wall` reaches anyone, in terminals. The docs said otherwise; they no longer
  do. Real desktop notifications are a v0.5.0 item.
- **The single `sbom.json` is replaced** by one `<artifact>.cdx.json` per package.

### Added

- **Every release is verified from what was published.**
  `scripts/verify-release.sh <tag>` downloads a release and fails unless every
  asset verifies against its Sigstore bundle with a certificate naming this
  repository's `release.yml` *at that tag*, `SHA256SUMS.txt` matches, and PyPI
  serves exactly the signed wheel and sdist. `.github/workflows/verify-release.yml`
  runs it after every release, weekly on the latest release (an asset replaced
  later fails there) and on demand, then installs the published `.deb` and `.rpm`
  in clean containers.
- **Reproducible builds.** Two builds of the same commit are now identical byte
  for byte - wheel, sdist, `.deb`, `.rpm`, SBOMs and `SHA256SUMS.txt`. Every
  timestamp is the commit's (`SOURCE_DATE_EPOCH`), the `.deb`'s files are
  normalised, and the `.rpm` records no build host and is built in a Fedora 44
  image pinned by digest. The wheel and sdist are built from a copy of the
  sources with normalised permissions, in a Python image pinned by digest: the
  same files compress to different bytes under Fedora's zlib-ng, so a wheel built
  on a Fedora host never matched one built on Ubuntu. Measured: the wheel, the
  sdist and the `.rpm` built on a Fedora workstation are byte-identical to CI's
  (the `.deb` depends on the host's `dpkg-deb`). `scripts/check-reproducible.sh` builds twice from two
  copies of the tree and compares; a new CI job runs it on every change, and
  `verify-release.yml` rebuilds each release from its tag and compares it with
  what was published. `docs/verification.md` explains how to rebuild a release
  yourself, and the limits.
- **One SBOM per artifact.** `<artifact>.cdx.json` for the wheel, sdist, `.deb` and
  `.rpm`, read from the artifact by `packaging/make_sbom.py`: the artifact by
  version and SHA-256, what it contains besides TTP (the `.rpm`'s bundled
  `transitions`), and what it requires, with the floor and who provides it. Each
  is validated against the official CycloneDX schema before signing.

### Changed

- **Test coverage of `ttp/` is 99.9%, and the ratchet is 99%** (was 96%). The
  new tests are the branches that run when something has already gone wrong: a
  killswitch that fails to apply, teardown with no usable Tor UID, an unreadable
  firewall listing, a control socket that refuses TTP, a crashed watchdog loop,
  a resolver file swapped or hard-linked between being written and being used,
  a binary in a directory someone other than root can write. None of them had
  ever been executed by a test. The four lines left are the CLI's
  `__main__` guard and the fallback for a missing `stem`, a hard dependency.
- **The release build environment is pinned by version and hash.**
  `packaging/build_python.sh` installs `packaging/build-requirements.txt` - the
  `build` frontend, `hatchling` and their dependencies, each at one version and
  one SHA-256 - with `--require-hashes` into a throwaway venv and builds from it;
  the wheel, the sdist and the wheels inside the `.deb` and `.rpm` all go through
  it. `pyproject.toml` keeps its `hatchling>=1.27` floor for downstream packagers.
  `packaging/pin_build_backend.py` regenerates the file.
- **The single `sbom.json` is gone.** It was made by `cdxgen` from the checkout
  and described the CI runner's Python environment (rich 15.0.0, typer 0.27.2),
  not any artifact; `cdxgen` was also installed unpinned with `npm install -g` in
  the job holding the signing token.

### Fixed

- **The documentation no longer promises desktop notifications.**
  `docs/architecture.md`, the watchdog page and `ROADMAP.md` said the killswitch
  was announced with `notify-send`; it is called, but from a system service with
  no session bus, so no desktop shows it.
- **A dead branch in `check_tmpfs_space` is gone.** It re-raised `StateError`
  from an `except OSError` that `StateError` can never reach; found because no
  test could execute it.
- **The sdist contains only what it is meant to.** Its include patterns were
  unanchored gitignore patterns, so `"README.md"` and `"assets"` also matched
  `docs/decisions/README.md` and `docs/web/assets/mark.svg`, which 0.4.9's sdist
  shipped, and `"LICENSE"` would match any `LICENSE` file under the build
  directory. Found by the reproducibility check, whose two builds disagreed.

- **The generated ruleset no longer says `Ellipsis`.** A comment in the
  `filter_out` template wrote `{...}` inside an f-string, so the ruleset an
  operator reads with `nft list table inet ttp` said `ip daddr Ellipsis`. A test
  now fails if any Python value leaks into the rendered ruleset.
- **The test suite passes with `FORCE_COLOR` set.** Rich's consoles are built
  when `ttp` is imported and read `FORCE_COLOR` (and `TTY_COMPATIBLE`) then, so
  11 CLI tests saw ANSI escapes in the text they assert on. `tests/conftest.py`
  clears both before the first import, and a test runs a CLI test in a child
  pytest with each set.

## [0.4.9] - 2026-09-29

The result of TTP's first end-to-end security audit, and of the verification
work it set off. The audit's findings are under **Security**: every one survived
independent verification, and the full report, including the seven candidates
that were **disproved** and the work still open, is at
[`docs/security/audit-2026-09.md`](https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/security/audit-2026-09.md).
Checking those fixes on real hosts then found leaks and watchdog failures that no
unit test had reached. They are under **Fixed**, and the VM, chaos and
competing-ruleset suites that found them are under **Added**.

Two things to know before upgrading:

- **`ttp start` and `ttp restart` now exit `3`, not `0`, when Tor cannot be
  verified.** Scripts that chain on their exit code should be checked; see
  **Changed**.
- **A session does not survive a reboot.** This is not new, but it is now
  measured and documented: after a reboot the host is in cleartext until
  `ttp start` is run again. See section 4.3 of
  [`docs/security-assessment.md`](https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/security-assessment.md).

### Security

- **`/run/ttp` is no longer handed to the `ttp-watchdog` account.** It stays
  root-owned; the watchdog gets group read and its own subdirectory. Owning the
  directory let that account replace root's lock, log, `resolv.conf` or ruleset
  with a symlink and redirect a root-privileged write. This also unblocks the
  watchdog, which previously could not read the lock it was monitoring.
- **A lock `tor_uid` can no longer become an extra `nft` command.** `nft` joins
  its arguments into one buffer and lexes it line-wise, so a newline in that
  value inserted an attacker-chosen rule at the top of `filter_out` during
  `ttp stop` — while the teardown was logged as successful.
- **The Tor account is identified by its binary, not by a process name.** A `ps`
  row is trusted only when `/proc/<pid>/exe` is the resolved `tor` binary, BYOD
  account names are matched exactly rather than by substring, and a non-system
  account is refused outright.
- **The IPv6 kill-switch now precedes every cleartext exemption.** With
  `--no-ipv6`, `--allow-root`, `--bypass-user/--bypass-group` and `ttp bypass`
  previously leaked that principal's IPv6 to the WAN.
- **A `--bridge` value must be a single line.** A newline in one injected
  arbitrary directives into the generated torrc.
- **The nftables ruleset is piped to `nft` on stdin**, and the volatile
  `resolv.conf` and log file are opened with `O_NOFOLLOW` and validated, so no
  fixed name in `/run/ttp` is resolved twice or followed.
- **`ttp bypass` resets the supplementary group vector.** `systemd-run --scope`
  never calls `initgroups()`, so `--uid/--gid` alone left root's groups — gid 0
  at minimum — on the bypassed process. It is now wrapped in
  `setpriv --init-groups`.
- **Only `check.torproject.org` may assert `IsTor`**, and reflector values are
  canonicalised through `ipaddress` before being displayed, so a reflector can
  no longer flip the verification verdict, abort a command mid-output, or
  repaint the terminal.
- **The PID-recycling guard matches argv tokens, not a substring.** `"http"`
  contains `"ttp"`, so any curl, wget or httpd process defeated it.
- **Every GitHub Action is pinned to a commit SHA.** All 40 `uses:` references
  were on mutable tags, including the Sigstore signing and PyPI publishing steps
  in jobs holding `id-token: write`.

### Changed

- **The documentation describes the code again.** A pass over every page against
  the source found the published site in particular describing a different
  program: ports `9040`/`5353` where TTP uses `9041`/`9054`, a `ttp purge` command
  and a `--lan-bypass` flag that do not exist, a ruleset with `policy accept` and no
  catch-all reject, watchdog states that are not in `fsm.py`, a 5-second poll, and
  a watchdog that "repairs" the table. It never has: only Tor is restarted, and a
  changed table or DNS overlay goes straight to the killswitch. Those pages, the
  README, `docs/architecture.md`, `docs/interfaces.md`, `DEPENDENCIES.md` (which
  still listed the NSE floor as `>=1.1.1`) and CONTRIBUTING now match the code;
  ADR 0003 carries an amendment, and the ADR index no longer links to a local
  `file:///` path. `ROADMAP.md` is brought up to date: v0.5.0 gains
  an NSE test for the systemd-resolved drop rule in place of the unscheduled
  "field hardening" item, and the `ttp doctor --dns` auditor proposed in #43 is
  declined in favour of a new how-to page, *Applications that resolve DNS on
  their own*, which states what happens to each under TTP and how to check.

- **The competing-ruleset test now loads firewalld's and WireGuard's real
  rulesets, captured from the tools** ([#29](https://github.com/onyks-os/TransparentTorProxy/issues/29)).
  Until now every competitor was a shape written from what the tool is known to
  install. `tests/competing_rulesets/` holds `nft list ruleset` after firewalld
  2.4.4 reached "running" with Fedora 44's packaged configuration, and after
  `wg-quick up` on a full-tunnel config; each header records how it was captured.
  Docker and ufw remain shapes (`docker_like`, `ufw_like`). The test also now
  asserts that every table a competitor declares is present alongside TTP's
  before containment is judged: firewalld's table carries `flags owner`, and an
  owner table without `persist` loads with exit status 0 and is gone when the
  loading `nft` exits, which would have left TTP alone and the test green.
  A capture is in its own nftables' syntax: firewalld's needs nftables >= 1.1.6,
  declared in its header, and the case skips below that naming both versions.
  Of the four CI jobs that run it, only Arch's nftables is new enough.

- **The watchdog alarms on leak-reject packets counted since its previous
  check, not on the running total.** The `doh_rejected`, `dot_rejected` and
  `dns_unredirected_rejected` counters are cumulative, so once one packet had
  matched, every later check failed, including the re-check after healing: a
  single pre-empted query ended in the killswitch even after its cause had
  gone. A first reading is still compared against zero, so a watchdog started
  mid-incident alarms; a reading below the previous one is treated as a table
  reload and counted in full; an unreadable reading leaves the baseline alone.
  A foreign chain that keeps pre-empting TTP's redirect still fails the re-check
  and still reaches the killswitch.

- **`network-sandbox-engine` floor raised to `>=2.1.2`** (was `>=2.1.0`), and
  `MIN_NSE_VERSION` in `tests/test_nse_rules.py` with it. Through 2.1.1 the
  sniffer's default capture filter was `not arp and not icmp6`, which discarded
  routable ICMPv6 in the kernel along with Neighbour Discovery, so
  `test_routable_icmpv6_is_not_allowed_to_escape` failed its own positive
  control: it could not see the echo it was meant to judge. CI went green only
  because pip happened to resolve 2.1.2; the floor now says so, and an older
  engine is refused instead of producing a red that looks like a TTP defect.

- **`docs/security-assessment.md` 4.3 no longer overstates where its evidence
  runs.** The "Measured" table was introduced with the header *"in
  `tests/test_nse_rules.py`, on the wire, in CI"*, which was true of two of its
  four rows: the rollback branches are unit tests and never touch the wire, and
  the chaos sweep is a manual gate that runs in no workflow at all. Each row now
  carries its own "Where it runs" column saying so. A table that overstates its
  own coverage is the same defect as a test that cannot fail, one level up.

- **The chaos monkey sweeps every fault instead of picking one at random.** It
  used `random.choice` at each interval, so a 60s run at 12s intervals
  exercised roughly four of the five injections, chosen by chance — a
  regression in the unlucky one shipped, and no two runs covered the same
  ground. A run now injects every fault in `INJECTIONS` once, in order, and
  `--injection <name>` reproduces a single one. `--duration` became a cap
  rather than a schedule (default `300`, was `60`): a sweep that runs out of
  budget has left faults untried, and that is now reported as an incomplete
  sweep rather than a pass — the same rule the audit oracle already follows,
  one level up. The fault list and the dispatch are the same table, so a fault
  added to one cannot go missing from the other. Towards
  [#30](https://github.com/onyks-os/TransparentTorProxy/issues/30).

- **`docs/security-assessment.md` now states which lifecycle transitions are
  untested.** New section 4.3 lists what is asserted on the wire and, beside it,
  what is not: reboot with an active session, shutdown ordering against
  `NetworkManager`, suspend/resume, and Tor dying outside systemd. Until the VM
  matrix exists, TTP's behaviour across a reboot is undefined, and the document
  says so instead of leaving it to be inferred.

- **BREAKING (scripting): `ttp start` and `ttp restart` no longer exit `0` when
  Tor cannot be verified.** They now exit `3`. The rules, the DNS overlay and the
  lock are applied before the bootstrap is ever observed, so a Tor that never
  comes up leaves the host *fail-closed* — correct, but previously reported as
  success. `restart` made it sharp: it tears the session down before calling
  `start`, so `ttp restart && next_command` proceeded onto a blocked network,
  while the one case where connectivity was fine (the `ttp-tor` unit failing to
  start, before any rule exists, leaving plain clearnet) exited `1`. The exit
  code said the opposite of the truth in both directions. The session is
  deliberately **not** torn down on `3`: that would trade a blocked network for
  an unannounced cleartext one. See
  [ADR 0011](https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/decisions/0011-start-exit-codes.md).

### Added

- **Every native package is installed before a release is signed.**
  `packaging/smoke_test.sh` installs the .deb on Debian 13 and Ubuntu 24.04 and
  the .rpm on Fedora 44, builds and installs the PKGBUILD on Arch, each in a clean
  container, and checks that the CLI runs, the watchdog can be built and teardown
  imports. It runs in the release-rehearsal job on every push, and the release job
  runs it before signing. Until now no job had ever installed a package, which is
  how the three defects above shipped. A new CI job, *Unit Tests (oldest supported
  dependencies)*, runs the suite against `packaging/oldest-supported.txt`, and
  `tests/test_packaging_dependencies.py` fails if a runtime dependency is added to
  `pyproject.toml` and not to all three packages.

- **Shutdown ordering is measured under NetworkManager too**
  ([#85](https://github.com/onyks-os/TransparentTorProxy/issues/85)). The
  lifecycle harness takes `VM_DISTRO=debian|fedora`: Debian 13's cloud image
  brings its network up with systemd-networkd, Fedora 44's with NetworkManager
  (and SELinux enforcing). On Fedora every scenario passes as on Debian -
  poweroff with an active session sends no probe packet until power-off,
  suspend/resume onto a new subnet keeps the session, a reboot ends it cleanly.
  The lifecycle workflow runs both guests. Fedora's `cloud-init status --wait`
  cannot read its state as an ordinary user and waited forever; the harness
  now runs it as root, bounded.

- **The chaos sweep runs three ways, and no longer only with a canary**
  ([#30](https://github.com/onyks-os/TransparentTorProxy/issues/30)).
  `--reset-between` starts a fresh session before every fault, so each meets a
  healthy one; without it, later faults met the killswitch an earlier one left
  and only showed that it held. `--no-bypass` configures no bypassed user: the
  canary's bypass rule is itself checked by the watchdog, and with it in place
  a flushed table was caught for a reason a normal session does not have, which
  hid #80 from the sweep. Its positive control is the audited user's own audit
  before each `ttp start`. Two faults are new, `insert_accept` and
  `delete_last_filter_rule`: they keep every chain name and change what the
  chains do. They only open `filter_out`, and TTP's `nat output` still sends TCP
  to Tor, so every audit is now TCP and UDP (a STUN request that reports the
  address the datagram came from); with TCP alone both faults passed on a build
  that cannot detect them. On such a build the no-bypass sweep now fails at
  `insert_accept`; with #80 and #81 all eight faults are contained. The
  lifecycle workflow runs the chained, independent and independent-no-bypass
  sweeps in parallel.

- **The watchdog chaos sweep runs in CI, in a VM, with a canary**
  ([#30](https://github.com/onyks-os/TransparentTorProxy/issues/30)).
  `scripts/vm/lifecycle/chaos.sh` runs `tests/chaos_monkey.py` in a disposable
  guest from `.github/workflows/lifecycle.yml`; it was a manual gate because
  `ttp start` takes over its whole host. Every audit is now paired with a
  canary - a user the session bypasses on purpose, audited the same way in the
  same pass - and a pass counts as contained only if the canary was seen as
  this host, or the emergency killswitch, which blocks it by design, is
  provably loaded. Audits connect to an address resolved before the session:
  resolving it in the audit went through Tor, so with Tor down every audit
  failed on DNS and read as containment. Its first VM runs found #75 and #77,
  and it stays red until both are fixed.

- **Shutdown, reboot and suspend/resume are measured, in a VM**
  ([#30](https://github.com/onyks-os/TransparentTorProxy/issues/30)).
  `scripts/vm/lifecycle/run.sh` boots a disposable Debian 13 guest under QEMU,
  starts a TTP session and records every packet the guest sends with QEMU's
  `filter-dump`, outside the guest. A probe running as an ordinary user keeps
  trying to reach a TEST-NET address in cleartext, and a capture with TTP
  stopped must contain it. Results: poweroff with an active session leaks
  nothing; suspend, wake and a move to a new subnet keep the session and leak
  nothing; a reboot **ends** the session cleanly and the host is in cleartext
  from the first minute. That last one is recorded behaviour, not a pass.
  `.github/workflows/lifecycle.yml` runs it on hosted runners through KVM, since
  inside a VM `ttp start` takes over the guest and not the runner. A mutant that
  lets the probe's user bypass TTP fails all three containment checks.
  The README's limitations and the security assessment's out-of-scope list
  now say it outright: TTP gives no protection across a reboot and has no
  start-at-boot mode.

- **The integration suite runs on Fedora and Arch, not Debian alone.**
  `make integration-fedora` and `make integration-arch` have existed since
  0.4.8, with pinned Dockerfiles beside the Debian one, and no workflow had
  ever invoked them — so the integration evidence behind every release came
  from one distribution. TTP branches on which one it is: the first run proved
  it, with Debian resolving the Tor account to `debian-tor` and Fedora to
  `toranon`, two different code paths of which only the first had ever been
  executed. `fail-fast` is off so one distribution breaking cannot hide the
  other two, and a `label` key keeps the check names byte-identical because
  branch protection matches them as strings. This does **not** put SELinux
  under test: `setup_selinux_if_needed()` returns early unless
  `is_selinux_enforcing()`, which needs an enforcing host rather than a
  container, so that path is still executed nowhere in CI.

- **The chaos sweep now kills Tor behind systemd's back.** Every existing
  injection ends Tor the orderly way — `systemctl stop ttp-tor` — which leaves
  the unit `inactive` and systemd aware of it. The failure that happens to
  people is an OOM kill or a crash, and that lands the unit in `failed` with
  `Restart=no` keeping Tor down: a different signal for the watchdog to notice,
  and the last entry in #30's untested list that needed no new infrastructure.
  The PID is read from `systemctl show -p MainPID` and refused unless it is a
  plain positive integer — systemd writes `MainPID=0` for a unit with no
  process, and that zero reaching `kill` would signal the whole process group
  instead of Tor. A unit with no process raises rather than quietly injecting
  nothing, because a fault that did nothing would still be counted as a fault
  that was injected. The sweep's default budget goes from 300s to 420s to fit
  six faults. Closes the last no-infrastructure item of
  [#30](https://github.com/onyks-os/TransparentTorProxy/issues/30).

- **The teardown window is measured on the wire.** `do_stop` applies a lockdown
  rule at the top of `filter_out` before it touches Tor or the ruleset, and
  nothing had ever verified that it does anything — every containment stimulus
  in the suite is redirected or rejected with or without it, so only the traffic
  TTP *permits* can tell a lockdown that fired from one that did not. Two NSE
  tests now assert, in one capture each, that the lockdown closes the bypass and
  still exempts the Tor UID that `graceful_shutdown()` needs, and that a
  completed `destroy_rules()` leaves no table behind and gives the host its
  network back. The second one catches the failure nobody watches for: a
  teardown that strands the lockdown rule takes the user's connectivity away
  with no session left to explain it. Towards
  [#30](https://github.com/onyks-os/TransparentTorProxy/issues/30).

- **Named nftables counters on the security-critical rules**, and three things
  that read them. The DNS and TCP redirects, the DoT and DoH rejects and the
  catch-all reject are now counted, which answers questions an absence cannot.
  - `ttp status` reports how much cleartext the catch-all actually caught.
    "ACTIVE" says the rules are loaded; this says they stopped something.
  - The DNS leak probe reads the redirect counter around its query instead of
    guessing from the reply shape. A reply alone cannot say where it came from:
    under a session the query is DNAT'd to Tor's DNSPort and Tor answers it,
    under no session Cloudflare answers it, and the NAT translation is undone
    on the way back, so the two are identical from inside the socket.
  - The watchdog treats a **non-zero DoH or DoT counter as an integrity
    failure**. Per ADR 0012 those rules are unreachable for a non-bypassed
    process (`nat output` has already rewritten the destination) and for a
    bypassed one (accepted above them), so the only way either fires is that
    the redirect the whole design rests on did not happen.

  A counter that cannot be read comes back absent rather than zero, so
  "could not measure" is never mistaken for "nothing fired". The subtraction
  the probe performs is a function of its own for the same reason: an
  unreadable reading on either side, or a second reading lower than the first
  (`ttp restart` rebuilds the table and resets every counter), yields "no
  measurement" rather than a difference that describes two different rulesets.

- **ADR 0012 — DoH, DoT and browser-level leaks are out of scope for the
  firewall.** The DoH rules are a hardcoded blocklist of sixteen resolver
  addresses, and tracing the chain shows they almost never fire: for a
  non-bypassed process `nat output` has already rewritten the destination to
  `127.0.0.1` before `filter_out` runs, and a bypassed process is accepted at
  position 1b, above them. The ruleset comment claiming they "apply to bypassed
  users" was wrong and is corrected. What actually protects against DoH and DoT
  is structural and needs no list: all TCP goes to Tor's `TransPort`, port 53
  goes to its `DNSPort`, everything else is rejected. The rules are kept,
  relabelled as defence in depth against a failed NAT redirect, and are no
  longer advertised as DoH protection. Browser-level WebRTC leaks — host ICE
  candidates, mDNS candidates, interface enumeration — are not network traffic
  and cannot be filtered; they are mitigated in the browser.

- **The leak probes can now fail.** `tests/leak/test_dns_leak.py` and
  `test_udp_egress_leak.py` had no path to a failing result: a well-formed answer
  passed, a timeout passed, and any `OSError` passed. The branch that looked
  strictest was the weakest — a valid DNS reply with a matching transaction ID
  is what you get **both** when TTP redirects the query to Tor's DNSPort **and**
  when it leaks in cleartext to the resolver it was addressed to, and the NAT
  translation is undone on the way back so even the source address matches. The
  probe scored that as "safely intercepted" in both worlds, and did so whether
  or not a TTP session existed at all. Verdicts now come from
  `tests/leak/oracle.py`: three outcomes rather than two, where `INCONCLUSIVE`
  is red, derived from a recorded observation and written to a schema-versioned
  artifact *before* it is asserted on — so a probe that crashed produces no
  artifact and therefore no pass, and an unknown schema is a doubt rather than a
  best-effort read. The oracle and the probes' own classification logic are
  tested in the default suite (`tests/test_leak_oracle.py`, 33 tests, verified
  against eleven mutations) even though the probes themselves are not, because
  the part that decides pass or fail is the part that was wrong. The STUN probe
  is also renamed `test_udp_egress_leak.py`: it never tested WebRTC, it tested
  that arbitrary WAN-bound UDP is rejected, and the old name promised coverage
  of a browser attack surface no firewall can reach (ADR 0012). See
  [#26](https://github.com/onyks-os/TransparentTorProxy/issues/26); the
  remaining half, a counter on the redirect rule that would make the DNS case
  decisive rather than merely honest, is
  [#38](https://github.com/onyks-os/TransparentTorProxy/issues/38).

- **Tests for the watchdog's event loop, the `refresh` command, and the numeric
  guard on delegated privileges.** `ttp/watchdog/inotify.py` 82% → 100%,
  `ttp/commands/session.py` 77% → 100%, `ttp/commands/admin.py` 75% → 100%.
  Three things here were load-bearing and untested. The watchdog loop's outer
  exception handler is what turns an internal bug into a visible, fail-closed
  `tamper` — without it the daemon exits quietly, the lock file stays, `ttp
  status` still reports the watchdog as active, and nothing is watching the
  firewall; its `InterruptedError` handler is the other half, since without it
  any signal delivered to the process would isolate the host. `bypass`
  interpolates `SUDO_UID`/`SUDO_GID` straight into `systemd-run --uid=`, and
  `--uid=` accepts more than digits, so the `.isdigit()` check decides the
  identity an un-proxied process runs as — it is now tested by what it
  prevents, asserting `systemd-run` is never reached. And `refresh`, the fourth
  state-changing command, had no test file at all: not its `TorError` path, and
  not the case where Tor rotates the circuit but hands back the same exit IP,
  which exits `0` with a caveat rather than reporting a failure. Verified
  against twenty-four mutations, two of which initially survived and exposed
  assertions that did not pin the branch they covered. Floor 91% → 94%. See
  [#31](https://github.com/onyks-os/TransparentTorProxy/issues/31).

- **Tests for the watchdog's tamper detection and auto-healing failure paths.**
  `ttp/watchdog/integrity.py` 78% → 100%. The bypass-rule check — the only part
  of the ruleset a session depends on being *present* rather than absent, and
  what the watchdog uses to decide the kernel's ruleset still matches the lock
  — had no test at all, including the numeric-UID path that `--bypass-user 1000`
  takes. Neither did the resolv.conf content checks, which are the module's only
  actual leak detector: a `nameserver 8.8.8.8` in a live session sends every
  lookup outside Tor while the mount is present and the ruleset is intact, which
  is what NetworkManager rewriting the file on a DHCP renew produces. And
  neither did the auto-healing failure paths, where returning `True` after
  failing to restart Tor would leave the FSM believing a component it never
  repaired is healthy. Verified against eighteen mutations. Floor 90% → 91%. See
  [#31](https://github.com/onyks-os/TransparentTorProxy/issues/31).

- **Tests for the teardown paths that swallow their own failures.** Three
  modules whose `except` blocks log a warning and continue — the right choice,
  since they run during teardown where raising would abandon the remaining
  steps. What was untested is that continuing actually happens:
  `dns.restore_dns` unmounts the overlay, hands systemd-resolved back its
  configuration and deletes the volatile file in that order, and each step is
  now verified to run when an earlier one fails. A teardown that stopped after
  a failed unmount would leave `/etc/resolv.conf` bind-mounted onto a DNSPort
  that `stop` is about to kill. `ttp/firewall/emergency.py`'s killswitch
  handler is covered too: it fires when integrity is already lost, so a
  swallowed exception there would report the network isolated while it is wide
  open. `ttp/selinux.py`'s port labelling had no test at all, including the
  `semanage port -a` → `-m` fallback that every session after the first
  depends on. `dns.py` 77% → 100%, `selinux.py` 67% → 100%,
  `emergency.py` 88% → 100%; floor 88% → 90%. Each test verified against a
  mutation of the branch it covers. See
  [#31](https://github.com/onyks-os/TransparentTorProxy/issues/31).

- **Tests for every rollback branch of `ttp start`.** The four `except` blocks
  between applying the ruleset and writing the lock were entirely uncovered, and
  they are the code that decides whether a failed start leaves the host on plain
  clearnet, held fail-closed, or carrying a partial ruleset with no lock file to
  tell `ttp stop` how to clean it up. Coverage of `ttp/commands/start.py` went
  from 73% to 98%; the coverage floor moved from 86% to 88%. The branches are
  deliberately asymmetric — only the `StateError` one restores DNS, because by
  step 4 the overlay is live whereas `dns.apply_dns` rolls back its own partial
  state — and that asymmetry is now pinned rather than incidental. Each test was
  verified against a mutation of the branch it covers. See
  [#31](https://github.com/onyks-os/TransparentTorProxy/issues/31).

- **`publish-docs.yml`** — the documentation site is rebuilt and pushed to
  `onyks-os.github.io/ttp` when a release is published, from the released tag.
  Publication was a manual step, so the site drifted behind the code with
  nothing to report it.

### Fixed

- **`ttp stop` works on a host without `transitions`, and every native package
  now provides it.** The watchdog's state-machine library was never declared by
  the .deb, the .rpm or the PKGBUILD, and `ttp stop` imported the watchdog package
  - which imported it at module level - outside any `try`. On such a host `ttp
  stop` raised before tearing anything down (the host stayed fail-closed, not in
  cleartext, but could not be restored with TTP). `transitions` is now imported
  only when the state machine is built; teardown no longer depends on the
  watchdog package importing at all; and `start --watchdog` and `ttp watchdog
  start` refuse, before anything is changed, when the watchdog could not run. The
  .deb depends on `python3-transitions`; the .rpm and the PKGBUILD bundle a
  SHA-256-pinned copy in `/usr/lib/transparent-tor-proxy/vendor`, used only when
  the system has none, because Fedora does not package it and Arch has it only in
  the AUR.
- **The .rpm can be installed on Fedora again.** It was built on the release
  runner's Ubuntu, so it required `python(abi) = 3.12` and installed into
  `/usr/lib/python3.12/site-packages`, which no supported Fedora has; its
  generated dependencies also asked for `rich >= 15` and a `transitions` that no
  Fedora provides. `dnf` refused it outright. It is now built inside a Fedora 44
  container, and its Python requirements are ones Fedora can meet.
- **The PKGBUILD builds.** It listed the checkout as `local-source::..`, which
  makepkg rejects before doing anything ("local-source was not found in the build
  directory"), and it omitted `python-hatchling`, the build backend. It now
  builds the checkout it sits in, as the README has always said it did.
- **Dependency floors are the versions the suite is run against.** They had been
  raised to the newest releases without a reason (`rich>=15`, `typer>=0.9.0`
  untested); they are now what Ubuntu 24.04 ships (`typer>=0.9.0`, `stem>=1.8.2`,
  `rich>=13.7.1`, `transitions>=0.9.0`), pinned in
  `packaging/oldest-supported.txt`.

- **The watchdog now actually receives nftables events**
  ([#81](https://github.com/onyks-os/TransparentTorProxy/issues/81)). It joined
  `NFNLGRP_NFTABLES` and then called `bind((0, 0))`, and on a netlink socket
  `bind()` sets the group bitmap to the mask it is given - so the join was
  undone and the socket received nothing. Every firewall change waited for the
  15 s periodic check: three table deletions in the lifecycle VM reached the
  killswitch after 8.3, 4.2 and 0.2 s. It binds first and joins second now, and
  drains the socket on every wake-up, since an undrained socket would stay
  readable and spin the loop. Measured in the VM: a deleted table reached the
  killswitch in 32-48 ms, a flushed one (with #80) in 31-33 ms, and the idle
  watchdog used no CPU over 20 s.

- **A flushed or altered `inet ttp` table is now caught by the watchdog**
  ([#80](https://github.com/onyks-os/TransparentTorProxy/issues/80)). Its
  integrity check looked only for the text `chain filter_out`; `nft flush table
  inet ttp` keeps the chains and removes every rule, so a flushed table passed
  while every packet left in cleartext - in the lifecycle VM, an ordinary user
  reached the WAN from the host's own address for the 47 s observed, with the
  watchdog active and silent. The chaos sweep missed it because its canary is a
  bypassed user, whose bypass rule the check does look for. `ttp start` now
  records a fingerprint of the table it applied (SHA-256 of `nft -s list table
  inet ttp`; `-s` leaves out counter values, which change with traffic) and the
  watchdog treats any other table as tampering. Measured in the VM: no false
  positive over a minute of normal use; a flush engages the killswitch at the
  next periodic check (8.5 s) and the user's traffic stops. A lock written by an
  older TTP has no fingerprint and is not failed for it.

- **The watchdog keeps the emergency killswitch in place instead of exiting**
  ([#77](https://github.com/onyks-os/TransparentTorProxy/issues/77)). Once it
  engaged the killswitch, the watchdog left its loop and the service exited, so
  nothing watched the killswitch: deleting its table released every packet in
  cleartext. The chaos sweep found this in the lifecycle VM, where a
  non-bypassed user reached the WAN from the host's own address. The watchdog
  now stays in the killswitch state, compares the table every 2 s with what it
  installed, and re-applies it on any difference - removed, or altered, since an
  `accept` added to the killswitch empties it while the table is still there -
  until `ttp stop` ends the session. Measured in the VM: a deleted killswitch is
  back in about 1 s, three times running; an inserted `accept` is gone in about
  1 s; `ttp stop` still leaves nothing running.

- **Stopping Tor no longer stops the watchdog that should restart it**
  ([#75](https://github.com/onyks-os/TransparentTorProxy/issues/75)). The
  watchdog's unit had `Requires=ttp-tor.service`, which in systemd propagates a
  stop: `systemctl stop ttp-tor` took the watchdog down silently and Tor stayed
  dead, with the session table holding everything fail-closed and nothing to
  heal it. It is now `Wants=`, which keeps the start ordering without the stop;
  `ttp stop` stops the watchdog itself, before Tor. Measured in the lifecycle VM:
  Tor is detected down at the next check and restarted about 15 s later, and
  `ttp stop` still leaves neither unit running. The start limiter
  (`StartLimitIntervalSec=60`, `StartLimitBurst=5`) was in `[Service]`, where
  systemd ignores it with an "Unknown key" warning on every reload; it is in
  `[Unit]` now and in effect.

- **`ttp start` no longer reports "Traffic is NOT reaching Tor" through a
  running Tor exit** ([#71](https://github.com/onyks-os/TransparentTorProxy/issues/71)).
  `verify_tor()` made five attempts, but the first fallback reflector to answer
  ended them with `False`: if check.torproject.org missed once (routine for Tor
  clients, and likeliest on a freshly built circuit), it was never asked again,
  and the start exited 3 with a working session. Seen with two running exits,
  and behind the intermittent "Tor verification failed" in the integration
  jobs. A fallback's address is now kept and the authority asked again on each
  attempt; `False` with that address is returned only after all five miss. Only
  check.torproject.org can still assert `IsTor`.

- **A connection open before `ttp start` is reset instead of left hanging**
  ([#36](https://github.com/onyks-os/TransparentTorProxy/issues/36)). Nothing
  escaped on such a connection, but the application was never told: the error
  the kernel generates for a rejected local packet is addressed to the host's
  own address, and on a public address `filter_out`'s catch-all rejected that
  error too, so a sender and a receive-only client both hung until their own
  timeout. `filter_out` now accepts traffic to the host's own addresses
  (`fib daddr type local`, placed after the IPv6 kill-switch and the
  un-redirected DNS guard so neither is shadowed), and the catch-all answers TCP
  with a reset, which an established receive-only socket acts on where it
  ignores ICMP. Measured on the wire in two namespaces: both connections are now
  reset within about a second, a LAN connection (the administrator's SSH) still
  survives, and on the unchanged ruleset both hang. No rule is inserted and
  removed around `ttp start`, so there is nothing to clean up and no exemption
  list to keep in step: it is the rule that already applies the exemptions.
  `cleartext_rejected` no longer counts TTP's own error replies, so `ttp status`
  reports fewer blocked packets for the same traffic.
  `docs/security-assessment.md` said the reset was sent immediately, which was
  not true before this change.

- **A foreign `nat` chain ahead of TTP's could carry DNS to a LAN resolver in
  cleartext** ([#29](https://github.com/onyks-os/TransparentTorProxy/issues/29)).
  The kernel accepts `nat` base chains down to priority -199, below TTP's
  `nat output` at -150, and the first `nat` chain to bind a connection ends NAT
  evaluation for it. A chain there that DNATed port 53 therefore pre-empted TTP's
  DNS redirect entirely. Rewritten to a WAN resolver the query died at the
  catch-all reject; rewritten to a LAN resolver it was accepted by `filter_out`'s
  LAN bypass and left the host, over UDP and TCP, with no TTP counter moving.
  Reproduced without root in a user network namespace against the generated
  ruleset. `filter_out` now rejects, ahead of the LAN bypass, any original-direction
  packet whose conntrack original destination port was 53 and which is not headed
  for loopback; it carries the `dns_unredirected_rejected` counter, which the
  watchdog treats as an integrity failure alongside `doh_rejected` and
  `dot_rejected`. Traffic TTP already handled is unchanged: its own redirect
  rewrites the destination to loopback first. `docs/security-assessment.md` 3.1
  claimed this case was detected by the DoH/DoT counters, which never see port
  53; it now describes the reject. The accept-only competitors #29 was first
  tested with remain as they were: `accept` is chain-scoped and does not bypass
  TTP.

- **The UDP egress leak probe reddened `main` for a DNS answer it did not get.**
  It resolved a single STUN hostname, and under a live session that resolution
  goes through Tor's `DNSPort` — so it depends on whichever exit Tor happened to
  pick. One exit returned no `AAAA` for `stun.l.google.com`, the probe reported
  `INCONCLUSIVE`, and the build failed for a reason with nothing to do with
  whether UDP is contained. The probe now walks a list of public STUN servers
  and uses the first that resolves, reporting `UNREACHABLE` only when none of
  them does, and naming each one it tried. The target still has to be a real
  STUN server — this probe detects a leak by *receiving a reply*, so pointing it
  at an arbitrary routable address would turn it into a test that cannot fail.

- **A leak probe that could not send looked identical to a firewall that
  blocked it.** Every stimulus in the NSE containment suite suppressed
  `OSError` around its send, and it has to: with TTP's ruleset loaded,
  nftables answers a rejected packet with `EPERM` on the local socket, and a
  probe that exited non-zero on that would fail every containment test. But
  the positive control runs the *same* script with the ruleset flushed, where
  a refused send is the instrument failing to produce the traffic whose
  absence is about to be asserted. Swallowed, the only symptom was
  `POSITIVE CONTROL FAILED ... the sniffer observed no cleartext packet`,
  which reads as a broken namespace. The send is now **reported** rather than
  suppressed — the probe still exits `0` on `OSError` and prints the kernel's
  reason, which the positive control quotes — so the harness says which of the
  two it is. Anything that is not an `OSError` still propagates, so a broken
  probe stays loud. This is the diagnostic step
  [#35](https://github.com/onyks-os/TransparentTorProxy/issues/35) asked for
  first; it does not by itself add the missing routable-ICMPv6 containment
  test, which remains open.

- **A Tor that died while starting was reported as a successful start.**
  `ttp-tor.service` was `Type=simple`, so `systemctl restart` returned `0` as
  soon as the process was forked. If Tor then exited — a fatal config error, a
  listener it could not bind, an unusable `DataDirectory` — `check=True` had
  nothing to raise on. `ttp start` printed `found (vX), managed via system
  service`, applied the nftables rules and the DNS overlay against a daemon
  that was already gone, and noticed only 60s later in `wait_for_bootstrap`,
  as a progress bar pinned at 0% — which reads as a slow network rather than a
  dead daemon.

  The unit is now `Type=notify`. Tor signals readiness through `sd_notify` when
  run with `--RunAsDaemon 0`, which is how the unit already invoked it and what
  the stock `tor.service` on Fedora and Debian relies on, so `systemctl
  restart` blocks until Tor is up and fails loudly otherwise — at step 1 of
  `start`, before the first firewall rule exists. The failure carries the last
  lines of the unit's journal, because `systemctl` reports only that the job
  failed while Tor's own log names the cause (`Could not bind to
  127.0.0.1:9054: Permission denied`). Reading the journal is best-effort: no
  `journalctl`, or one that fails, degrades the message and never replaces the
  error it decorates.

  Fedora's stock unit also runs `tor --verify-config` as an `ExecStartPre`.
  That was tested and deliberately not copied: `--verify-config` does not open
  listeners — it reports `Configuration was valid` for a `TransPort` on a port
  that is already occupied — so it would not have caught the failure this fixes,
  at the cost of a second `tor` exec on every start.

  One trade-off is accepted: a Tor built without systemd support never sends
  the readiness signal, so `systemctl restart` waits out `TimeoutStartSec` and
  fails. That is a named failure carrying the journal rather than a session
  built on a daemon that is not running.
- **The SELinux policy version gate could never match, so the module was
  recompiled on every `ttp start` and never removed on uninstall.**
  `is_selinux_module_installed` asked `semodule -l` for
  `ttp_tor_policy 1.2`, but current policycoreutils print only the module
  name - on Fedora 44 (policycoreutils-3.11-2.fc44) the output is the bare
  `ttp_tor_policy`, and `--list-modules=full` adds a priority and a language
  rather than a revision. The regex therefore never matched, and three things
  followed from that one line: `setup_selinux_if_needed` rebuilt and reloaded
  the policy on every start; `remove_selinux_module` returned early every
  time, so `ttp uninstall` left behind the policy it had installed; and
  `ttp diagnose` reported `selinux_module: false` on hosts that were carrying
  it. The same dead gate sat in `scripts/install.sh`.

  Presence and currency are separate questions and `semodule` can only answer
  the first. It is now asked only that, per line and per field, so the bare
  name, the ancient `name version` form and `--list-modules=full` all read
  correctly and a module merely *containing* the name (`ttp_tor_policy_local`)
  does not. Which revision is loaded is answered against a stamp TTP writes
  itself, `/var/lib/ttp/selinux-policy-version`, compared with the
  `module ttp_tor_policy X.Y;` line of the shipped policy source. Both halves
  are required: the stamp alone would miss a module an administrator removed
  with `semodule -r`, and the kernel alone cannot tell an outdated policy from
  a current one. A missing, unreadable or malformed stamp reads as "not
  current", so the failure direction is a redundant recompile rather than a
  host whose Tor cannot bind its DNSPort. The installer and the RPM `%post`
  write the stamp, and `%preun` clears it.

  The tests covering the old gate all fed a fabricated `"ttp_tor_policy  1.2"`
  that no supported system produces, so the suite was green against impossible
  output; they now use output in the shape `semodule -l` actually emits. The
  fuzz target, which fuzzed the dead regex, now fuzzes the parser that reads
  the revision out of the `.te`.

- **On SELinux Enforcing hosts, TTP's own port labelling made Tor's DNSPort
  unbindable, and `ttp start` hung at "Waiting for Tor to bootstrap... 0%".**
  `label_ports_selinux` relabels the TransPort and the DNSPort to `tor_port_t`,
  which takes them *out* of `unreserved_port_t` — the only type
  `ttp_tor_policy.te` granted `name_bind` on. Fedora's base policy lets `tor_t`
  bind a `tor_port_t` TCP socket but not a UDP one, so the TransPort came up and
  the DNSPort was denied: `avc: denied { name_bind } ... tclass=udp_socket`.
  Tor treats a failed listener as a fatal config error and exits during parsing,
  but the `ttp-tor` unit is `Type=simple`, so `systemctl restart` had already
  returned `0` and nothing in the start path noticed. TTP went on to apply the
  nftables rules and the DNS overlay against a daemon that was no longer
  running, then waited 60s for a control socket that would never be created —
  the whole time showing a bootstrap bar at 0%, which read as a slow network
  rather than a dead daemon. The module (now `1.2`) grants `name_bind` on
  `tor_port_t` for both socket classes, and the invariant is now a test: every
  `(type, protocol)` pair the labeller asks `semanage` for must have a matching
  grant in the policy source, derived from the labeller's own calls rather than
  hardcoded.

- **The chaos monkey reported a clean run whenever it could not measure.**
  `run_connectivity_audit` returned a bool, and every path that failed to
  observe anything returned `True` — "no leak". The sharpest case was the
  baseline: `get_real_public_ip` returns `None` when the detection service is
  unreachable, and the leak test was `current_ip == real_ip`, which is false for
  every possible answer when `real_ip` is `None`. A genuine cleartext leak was
  printed as "Traffic is successfully proxied through Tor", and the run exited
  `0`. The audit now reports `CONTAINED` / `LEAK` / `INCONCLUSIVE`, an
  inconclusive audit fails the run, and a missing baseline aborts before any
  failure is injected. The root check moved out of module scope into
  `require_root()`, which is what makes the script testable at all.

- **The integration harness no longer reports a fail-closed host as a failure to
  start.** `scripts/vm/run_integration_tests.sh` branched on `ttp start` exiting
  `0`, so the exit code `3` introduced in #24 — session applied, host held
  fail-closed, Tor unverified — printed "Failed to start TTP inside the
  container", which is the opposite of what happened, and skipped `ttp stop` on
  the way out. Exit `3` is now its own outcome: the session is torn down and the
  result is reported as retryable, which the `make integration-*` targets already
  handle by re-running the script once. The generic failure path now tears the
  session down too, and prints the exit code it actually saw.

- **`test_bypass_requires_systemd` no longer asserts a global `os.path.exists`
  call count.** The patch is process-wide, so the count also counted whatever
  the interpreter, Typer and Rich happened to stat on the way through — a
  number that is not ours to predict and that says nothing about whether the
  guard works. It now asserts on *which* path the guard interrogated
  (`/run/systemd/system`), which is both the thing that matters and stable
  across interpreter versions. See
  [#27](https://github.com/onyks-os/TransparentTorProxy/issues/27).

- **The IP leak test was less resilient than the code it verifies.** It made a
  single request to `check.torproject.org`, while `tor_control.verify_tor()`
  makes five attempts across several endpoints with a three-second backoff. One
  TLS handshake dropped by an exit node therefore failed the Debian integration
  job on a tree that had passed the identical job eleven minutes earlier
  (`SSL: UNEXPECTED_EOF_WHILE_READING`). The retry budget now mirrors
  `verify_tor`'s, and exhausting it reports a transport failure explicitly as
  *not* a leak verdict. The endpoint list is deliberately not shared: a leak
  test must not ask the code under test whether the code under test works.
- **The exit-code table documented a code the CLI never returns.**
  `docs/interfaces.md` listed `2` as "invoked without root privileges", but
  `require_root()` has always raised `typer.Exit(1)`; `2` is spent by Click on
  usage errors. The table, its published mirror in `docs/web/reference/cli.md`,
  and the scripting example in the automation tutorial now describe what the
  code actually does.
- **`docs/security-assessment.md` overstated the fail-closed guarantee.** The row
  on bootstrap failure justified it with "nftables rules are already applied",
  which holds only when Tor fails *after* step 2. A Tor service that will not
  start at all fails before any rule exists. Split into the two windows, with the
  fail-open one named as such.
- **The `S607` migration guard had no positive control, and could not find ruff
  off `$PATH`.** It invoked a bare `ruff` and skipped on exit code 127, a shell
  convention `subprocess.run` never produces — a missing bare name raises
  `FileNotFoundError`, so the skip could not run. NSE carried the same test and
  all four of its unit jobs errored on it. Ruff is now invoked as
  `sys.executable -m ruff`, the lint target is asserted to exist (`ruff check` on
  a missing path still prints "All checks passed!" and exits 0), and a new test
  feeds ruff a bare-binary call site so the rule is shown to fire.

- The watchdog daemon can now actually start. Its generated unit drops to
  `ttp-watchdog` while its entrypoint required euid 0, so on every packaged
  install it exited before its first iteration and restarted every ~3s for the
  whole session — without ever reaching systemd's start limit, and while
  `ttp watchdog status` reported `ACTIVE`. The unit also now emits
  `NoNewPrivileges=yes`, which the docs already claimed.
- `watchdog_active` is verified rather than latched at start, so it no longer
  reports `ACTIVE` after the daemon exits on the killswitch or heal-failure
  path.
- Teardown always clears the session lock, and survives a malformed
  `dns_backup` instead of aborting after the firewall is already destroyed.

## [0.4.8] - 2026-09-11 (Verification Debt)

The theme of this cycle is one defect repeated across the project: **a check that
could not fail.** A green suite is only worth what it excludes, and several of
TTP's loudest guarantees were being checked by things that would have passed
regardless.

### Added

- **The zero-leak suite actually runs.** `tests/test_nse_rules.py` — the evidence
  behind the README's strongest claim — had no make target, no CI job, no step in
  `scripts/verify.sh`, and its `nse` marker is excluded from the default pytest
  run. It now has `make test-nse`, a **Zero-leak ruleset verification** CI job on
  every push, and a step in the pre-release pipeline.
- **Positive controls in every containment test.** `assert len(leaks) == 0` is
  also true when the sniffer never started, when the interface name is wrong, or
  when the traffic never left the process. Each test now runs its stimulus twice:
  once with the ruleset **flushed**, where the packet MUST be observed, and then
  with TTP's ruleset, where it must not. A harness that cannot see a leak fails
  the test instead of passing it.
- **Wider leak coverage**: plain DNS over UDP *and* TCP, ordinary TCP, DoT on
  853, QUIC DoH on UDP/443 (the path NAT cannot redirect), ICMP, arbitrary UDP,
  and IPv6 — plus the reverse assertion that a bypassed UID still reaches the
  LAN, so a firewall that blocked everything cannot pass.
- **`TTP_REQUIRE_NSE=1`**: turns a missing, shadowed or too-old NSE into a hard
  error instead of a skip. `nse` is a short import name that an unrelated PyPI
  package can shadow, which looked identical to "NSE is not installed" and
  silently skipped the whole module.
- **Deterministic sandbox**: permanent neighbour entries for the veth gateway, so
  the first packet of a run is not held for ARP/NDP resolution — which the
  sniffer's `not arp` filter hid, making the positive control fail for reasons
  unrelated to the firewall.
- **Coverage ratchet**: `make coverage` enforces a floor (currently 85%) and runs
  in CI.
- **ShellCheck and markdownlint now run.** `make lint` invoked them when present
  and printed "skipping" when not, and they had never been installed on the
  runner — so two of the four linters in the gate did nothing. Both are installed
  in CI, the job asserts they are on PATH, and the ~440 markdown findings they had
  accumulated are fixed.
- **`--strict-markers`**: a typo in a pytest marker silently deselects the test it
  was meant to tag.
- **Release rehearsal in CI**: `make packages` runs on every push, asserting that
  every artifact the release job signs was actually produced and that `twine
  check` passes on the distributions. `packaging/release.sh` skips the `.rpm`
  when `rpmbuild` is absent and still exits 0, so a missing build tool used to
  produce a silently incomplete release - discovered only at tag time, when the
  tag already existed.

### Changed

- **Behavioural CLI Test Suite**: Rewrote `tests/test_cli_*.py` (`test_cli_stop.py`, `test_cli_start.py`, `test_cli_bypass.py`, `test_cli_misc.py`) to move mocking out of CLI logic to system boundaries (`_run_nft_string`, `sys.exit`, `os.geteuid`), asserting on rendered `nftables` rulesets, produced lock files, and CLI outputs instead of internal call sequences.
- **Test coverage 80% → 86%**, 295 tests → 428. The modules that were least
  covered were the ones handling state and input, exactly as `ROADMAP.md` noted:
  `_ports.py` 45% → 100%, `_validation.py` 58% → 98%, `tor_install.py` 64% → 100%,
  `state.py` 66% → 99%, `firewall/builder.py` 79% → 100%, `ux.py` 57% → 100%.
- **`network-sandbox-engine` pinned to `>=2.1.0,<3`** (was `>=1.1.1`, open across
  a major that had already rewritten `run_test_pipeline`'s signature). 2.1.0 is a
  floor and not a preference: before it, the NSE runner reported PASSED when its
  oracle observed nothing, and its trace monitor could stop reading mid-run
  without saying so. A green leak suite against an older engine would not have
  been evidence of anything.
- **`inotify_watch_lost()` extracted** from the watchdog's `while True` loop. It
  decides whether `/etc/resolv.conf` was unmounted or replaced under the DNS
  overlay — the moment a leak becomes possible — and was previously reachable
  only by running the daemon. It is now a pure function with 14 tests, including
  the truncated-read case that would have raised inside the loop.

### Security

- **The runtime `torrc` is no longer briefly world-readable.** It was written
  with `write_text` and restricted with `chmod` immediately after, leaving a
  window in which any local user could read it. That file is not innocuous in
  that window: with bridges configured it carries the obfs4 certificate, which
  identifies the bridge the user chose to reach. It is now created with mode
  `0600` by `os.open`, so the permissions are in place before any content
  exists. Found by CodeQL (`py/clear-text-storage-sensitive-data`).

- **PATH hijacking closed (`ruff S607` x47).** `nft`, `ip`, `systemctl` and
  fifteen other binaries were invoked **by name** from a process running as
  root, so the kernel resolved them through `$PATH`. Anyone able to influence
  the environment of the `sudo` invocation could put their own `nft` earlier in
  the search order and have it executed with full privileges - a local privilege
  escalation in a tool whose whole job is to be trusted with the network stack.

  `sudo` usually blunts this with `secure_path`, but that is a distribution
  default an administrator can switch off, not a property TTP is entitled to
  assume.

  New `ttp/paths.py` resolves every binary against a fixed list of root-owned
  system directories, never `$PATH`, and refuses to execute one that is
  group- or world-writable, or that sits in a writable directory - write access
  there is enough to replace the file by rename. `resolve_optional()` covers the
  binaries TTP uses when they happen to exist (`notify-send`, the SELinux
  tools), so a missing nicety cannot turn into a failed teardown while the
  killswitch is firing; a *replaceable* one still raises.

  21 tests, the load-bearing one being `test_a_hostile_nft_on_path_is_not_executed`
  and its end-to-end sibling, which plants a hostile `nft` first on `$PATH` and
  asserts the argv TTP hands to `subprocess` still names the trusted absolute
  path. Without those this would be a refactor, not a fix. A further test keeps
  `S607` selected in `make lint`, because a rule silently dropped from the
  config is how 47 call sites appear in the first place.

- **Four more PATH lookups `ruff S607` could not see.** The rule only flags a
  bare name in an argv list, so it missed `shutil.which()` results that are then
  executed: the `tor` path written into the systemd unit's `ExecStart` (the worst
  of them - it decides what systemd launches as root for the lifetime of the unit
  file, not just the current process), `systemd-run` for `ttp bypass`, `dig` for
  leak checking, and `conntrack` during teardown. Plus the pluggable-transport
  path written into `torrc`, which Tor itself executes. All now go through the
  trusted lookup, and a test asserts `shutil.which` does not come back anywhere
  its result would be run - the only surviving use picks which package-manager
  hint to print, and is never executed.

- **Container base images pinned by digest** (`scripts/vm/Dockerfile.*.test`).
  These images decide which nftables and kernel headers the integration suite
  runs against, so a moving tag silently changes the environment a passing test
  was measured in.

### Fixed

- **`make coverage` could not run.** It invokes `pytest --cov`, but `pytest-cov`
  was in neither the `dev` extra nor any environment, so the target failed with
  `unrecognized arguments: --cov=ttp`. The 80% figure in the roadmap was not
  reproducible by the documented command.
- **`docs/architecture.md`**: a table-of-contents link pointed at an anchor that
  does not exist.

## [0.4.7] - 2026-09-08

### Added

- **Strict No Auto-Install Policy**: Project-wide policy enforcement prohibiting automatic package installations. If required binaries (`tor`, `obfs4proxy`, `snowflake-client`) are missing, TTP displays distro-aware package installation guidance (`apt`, `dnf`, `pacman`, `zypper`), official Tor Project documentation URLs, and gracefully exits with status code `0`.
- **`tor_config` & `tor_service` Submodules**: Refactored `tor_install.py` by extracting pure `torrc` configuration generation into `ttp/tor_config.py` and volatile `systemd` service lifecycle management into `ttp/tor_service.py`.
- **`ttp/firewall/` Package Architecture**: Converted `firewall.py` into a specialized package `ttp/firewall/` composed of `builder.py` (pure ruleset string generator), `runner.py` (`nft` execution engine & atomic cleanup), and `emergency.py` (lockdown, socket slaughter, emergency killswitch).
- **HTTP/3 (QUIC) Anti-DoH Prevention**: Added explicit `udp dport 443 reject` rules for public DoH IPv4/IPv6 resolver IP sets to prevent browser HTTP/3 QUIC DoH bypasses.
- **Explicit Ruff Code Quality Rules**: Added `pyproject.toml` configuration enforcing `isort`, `flake8-bugbear`, `pyupgrade`, `flake8-simplify`, `flake8-logging-format`, and performance lints (`E`, `F`, `W`, `I`, `B`, `UP`, `SIM`, `G`, `PIE`, `RUF`, `PERF`). Added `make format` target for automated formatting and lint fixing.
- **Start Command Submodule Extraction**: Refactored `ttp/commands/start.py` by extracting pre-flight checks into `ttp/commands/_preflight.py` and Tor setup into `ttp/commands/_tor_setup.py`.
- **Application Exclusion via cgroups v2 Bypass (`ttp bypass`)**: Added the new `ttp bypass <command>` CLI command. This command de-escalates privileges securely to the invoking user and runs the target application inside a systemd transient scope under `ttp-bypass.slice` using `systemd-run`.
- **cgroups v2 Firewall Rules**: Configured `apply_rules()` to inject `socket cgroupv2 level 1 "ttp-bypass.slice" accept` into the `output` NAT and `filter_out` filter chains, allowing any processes running inside the slice to bypass Tor transparent proxying atomically.
- **Privilege-Separated Watchdog User**: Added system user and group `ttp-watchdog` configuration to run the background watchdog daemon with only `CAP_NET_ADMIN` capabilities instead of root (`CAP_SYS_ADMIN`).
- **Polkit Authorization Rules**: Added `ttp/resources/polkit/50-ttp-watchdog.rules` to authorize the `ttp-watchdog` user to restart the Tor daemon and watchdog services via systemd without elevated privileges.
- **Fail-Closed Watchdog Policy**: Modified the watchdog to implement a strict fail-closed policy. Under DNS overlay mount or firewall tampering/failure, the watchdog immediately applies the emergency killswitch and halts (rather than attempting unsafe file-modifying operations without root privileges).
- **Arch, Debian, RPM, and Installer Integration**: Updated installers and packages to dynamically create the `ttp-watchdog` system user and group, deploy the Polkit policy rule, and clean them up during uninstallation.
- **CLI Thin Orchestrator (Modularization)**: Refactored the monolithic `cli.py` (previously over 1200 lines) into a pure, thin Typer orchestrator (under 150 lines). All operational logic has been extracted into isolated command modules under `ttp/commands/` (e.g., `start.py`, `stop_restart.py`, `session.py`, `admin.py`, `watchdog.py`), dramatically improving maintainability and testability.
- **Micro-Sleep Teardown Optimization**: Refined the "Zero-Leak" graceful shutdown sequence. Reduced the socket slaughter wait time from 1.5 seconds down to a precise 300ms micro-sleep, significantly accelerating the shutdown process without compromising the delivery of TCP RST and ICMP Port Unreachable packets.
- **Protocol-Specific Socket Slaughter**: Hardened the Active Socket Slaughter implementation by explicitly targeting UDP connections with `meta l4proto udp counter reject` rather than relying on a generic reject, ensuring precise ICMP error generation for pending connections.

### Changed

- **Machine-Dependent SELinux Test Broke CI for Three Weeks**: `test_remove_selinux_module` patched `ttp.tor_detect.shutil.which` while `remove_selinux_module()` probed `Path("/usr/sbin/semodule").exists()` directly. The real filesystem check therefore ran unmocked: the test passed on a Fedora workstation and failed on every GitHub runner, leaving `TTP CI` red on `main` since 2026-08-13. The production probe now uses `shutil.which("semodule")`, consistent with how the same module already locates `checkmodule` and `semodule_package`, and the test patches the symbol the code actually calls.
- **Documentation Workflow Missing a Declared Plugin**: `mkdocs.yml` declares the `mkdocstrings` plugin but `.github/workflows/docs.yml` installed only `mkdocs` and `mkdocs-material`, so every documentation build aborted with `The "mkdocstrings" plugin is not installed`. The workflow now installs `mkdocstrings[python]` and additionally fails if `docs/web/release-notes/changelog.md` has drifted from the root `CHANGELOG.md`.
- **DCO Check Blocked Automated Dependency Updates**: the sign-off gate required a `Signed-off-by` trailer on every commit, including Dependabot's, which never carries one. Bot commits are now skipped: the DCO is an assertion by a human contributor about their right to submit code, which an automated version bump does not make.
- **CI Enforces the Makefile Contract**: the `lint` job in `.github/workflows/ci.yml` reimplemented `ruff check` and `ruff format --check` by hand and had drifted from `make lint`, which also runs `mypy`, ShellCheck over `packaging/`, and the tracked-file secret scan. As a result **no workflow ran mypy at all**. Both the `lint` and `unit-tests` jobs, and `scripts/verify.sh`, now delegate to `make lint` and `make test` so CI and local verification cannot diverge from the documented contract again.
- **Type Annotations Pass Under mypy**: resolved the 24 errors surfaced by adding mypy to the lint gate - 16 through configuration (`stem` ships no `py.typed`; `transitions.Machine` attaches FSM triggers at runtime) and 8 in the code, covering a `socket | None` dereference in the watchdog FSM, an invalid `select()` source list, and unchecked `Any` returns from third-party JSON verification endpoints.
- **Release Workflow Gating**: the release job now verifies that the pushed tag matches the version in `pyproject.toml`, runs `make lint` and `make test` before building, and asserts that every expected artifact exists before signing. Previously a tag could publish an unverified build, and `packaging/release.sh` skipping the `.rpm` when `rpmbuild` is absent would still exit 0.
- **Standardized Error Handling**: Unified CLI error handling across `_validation.py` and `watchdog.py` to consistently raise `typer.Exit(code=1)` with Rich formatted error panels.
- **Flaky NSE Test Resolution**: Hardened `test_bypassed_user_escape` in `tests/test_nse_rules.py` with ARP cache warmup, Scapy sniffer initialization delays, and multi-packet transmissions.
- **Systemd Hard Requirement**: Declared systemd as strictly required for TTP. Start, restart, and bypass CLI commands check for systemd on startup and fail immediately with a descriptive error message if missing. Removed references to systemd-less environments, Alpine Linux, or Void Linux in documents, ADRs, and help strings.
- **Bypass Command Sudo Check**: Improved the `ttp bypass` CLI command to fail early with a clean, descriptive error message ("This command must be run with sudo to safely delegate privileges via systemd-run.") if executed without `sudo` or outside a `sudo` environment.

### Fixed

- **PyPI Publication Was Never Automated**: `.github/workflows/release.yml` created the GitHub Release but had no publication step, so `v0.4.7` shipped signed artifacts to GitHub while PyPI stayed on `0.4.5` and TestPyPI on `0.4.0`. The workflow now publishes to TestPyPI, installs the result from TestPyPI and smoke tests it (console script runs, package imports, version matches the tag), and only then publishes to PyPI. Both uploads use PyPI Trusted Publishing (OIDC), so no API token is stored anywhere. The publishing jobs upload the exact wheel and sdist that Sigstore signed, rather than rebuilding: `make publish`/`make publish-test` rebuild from the working tree and are now documented as manual recovery paths only, since what they push corresponds to no published signature.

- **Release Pipeline Target Drift (release-blocking)**: `.github/workflows/release.yml` and `scripts/verify.sh` still invoked `make build`, which after the Makefile modularization only produces the Python sdist and wheel into `dist/`. The native `.deb`/`.rpm`/`SHA256SUMS.txt` artifacts that both the Sigstore signing step and the GitHub Release upload consume are produced by `make packages` (`packaging/release.sh`) into `packaging/`. Tagging a release would have published an empty or incomplete asset set. Both callers now use `make packages`.
- **Non-Atomic Firewall Table Replacement**: `apply_rules()` and `apply_emergency_killswitch()` issued `nft add table`, `nft flush table`, and the ruleset injection as three separate `nft` invocations - three independent kernel transactions. Between the flush and the injection the `inet ttp` table existed but was empty, providing neither redirection nor drop, so traffic egressed in cleartext. Both paths now submit the table reset and the ruleset as a single `nft -f` transaction via the new `_apply_table_atomically()` helper. This was most severe in the killswitch, which by definition runs when session integrity has already been lost.
- **Silent Fail-Open During Teardown**: `apply_teardown_lockdown()` and `apply_active_socket_slaughter()` caught every `Exception` and logged it at `debug` level with the assumption that the table was already gone. A genuine `nft` failure - permissions, a corrupted chain, a missing binary - therefore opened a cleartext window during `ttp stop` and left no record above debug. Failures are now classified: a missing table or chain stays at `debug`, anything else is logged at `warning` with an explicit leak-window notice.
- **`ttp restart` Crash on Every Invocation Without Bridge Flags**: `restart_command()` forwarded arguments to `start_command()` through a conditionally-populated `**kwargs` dict, omitting any parameter whose value was `None` or `False`. Because `start_command()` is called directly as a Python function rather than through the Typer parser, an omitted parameter took its signature default - a truthy `typer.OptionInfo` sentinel, not `None`. `_parse_bridges()` then raised `TypeError: 'bool' object is not callable` on `bridge_file`, and `_parse_bypass_users_groups()` raised `TypeError: 'OptionInfo' object is not iterable` on `bypass_user`. All parameters are now forwarded explicitly.
- **`packaging/build_deb.sh` Wheel Path Resolution**: replaced an unquoted `ls` glob (ShellCheck SC2086) with a direct path construction and an explicit existence check, so a missing wheel fails with a readable message instead of a word-splitting surprise.
- **Stale `twine` Floor Broke the Local Release Build**: `packaging/release.sh` aborted at step 0 with `InvalidDistribution: '2.5' is not a valid metadata version`. hatchling >=1.32 emits `Metadata-Version: 2.5`, and `twine` only learned to validate it in 7.0.0; the dev extra floor was `twine>=6.2.0`, so any environment holding an older resolved twine failed the build. Raised to `twine>=7.0.0` and added an explicit `hatchling>=1.27` floor to `[build-system]`.
- **Package Builds Inherited the Operator's umask**: `build_deb.sh`, `build_rpm.sh` and `release.sh` created their staging trees with whatever umask the operator happened to have. Under a hardened `umask 027` the `DEBIAN/` control directory came out `750` and `dpkg-deb` refused to build at all (`control directory has bad permissions 750`), making local release builds impossible on such machines; more subtly, the file modes inside the published packages varied with who ran the build. All three scripts now set `umask 022` explicitly.
- **README Native Package Paths**: the installation instructions pointed at `./packaging/transparent-tor-proxy_<version>_all.deb`, a path that never exists in a fresh clone because the built packages are gitignored release assets. The instructions now direct users to the GitHub release assets.

## [0.4.6] - unreleased

Version 0.4.6 was built (2026-07-21) but never tagged or published: no `v0.4.6` tag
exists and no release assets were ever distributed. The work from that cycle - the
watchdog Finite State Machine, the `dns.py` refactoring, the `cli.py` split into
`ttp/commands/`, and the permissions/timeout hardening - shipped as part of 0.4.7
above. The version number is recorded here so the history has no silent gap.

## [0.4.5] - 2026-06-21

### Added

- **Zero-Leak Shutdown (Graceful Teardown with Active Socket Slaughter)**: Implemented a multi-stage active socket termination and lockdown sequence during `ttp stop` to eliminate in-flight cleartext traffic leaks. Before final firewall ruleset removal, a temporary lockdown drop rule is applied (exempting the Tor daemon), followed by an **Active Socket Slaughter** phase injecting TCP Reset (`meta l4proto tcp counter reject with tcp reset`) and standard reject rules with a 1.5-second micro-delay. This actively terminates pending local connections before lowering the firewall.
- **Connection Tracking Flush**: Added automatic Netfilter connection tracking state invalidation via `conntrack -F` (when the `conntrack` utility is available) to terminate active TCP/UDP streams before final firewall ruleset removal.
- **IPv6 Force Disable Flag**: Added `--no-ipv6` CLI option to `start` and `restart` commands, allowing users to force drop all outbound IPv6 traffic via `nftables` rules (`meta nfproto ipv6 drop`) to prevent leaks even if the host machine supports IPv6.
- **System Integrity Watchdog Auto-Healing for IPv6**: Integrated `--no-ipv6` state checking into the session watchdog. During auto-healing operations, the watchdog reads the state lock and correctly re-applies firewall, DNS, and Tor configurations with IPv6 disabled if configured.
- **CLI Reports for IPv6 Status**: Updated `status` and `check` commands to explicitly show the status of IPv6 traffic routing: `Enabled (Redirected)`, `Disabled (Force Dropped)`, or `Disabled (Not supported by host)`.
- **Bring Your Own Daemon (BYOD) Mode**: Added `--external-daemon` and `--tor-uid` CLI options to both `start` and `restart` commands, allowing TTP to run on systemd-less environments (such as Alpine Linux or Void Linux) and inside lightweight Docker containers.
- **Passive Health Check & UID Parser**: Implemented socket owner auto-detection reading `/proc/net/tcp` and `/proc/net/tcp6` to find Tor's numeric UID (resolving firewall loops), alongside passive TCP/UDP port checks on the target ports when using `--external-daemon`.
- **Network Sandbox Engine (NSE) Integration**: Fully integrated the PyPI package `network-sandbox-engine` and `pyroute2` for automated ruleset tests.
- **Zero-Leak PCAP Ruleset Test**: Added `tests/test_nse_rules.py` to validate `nftables` schemas in isolated namespaces, using an asynchronous Scapy sniffer to assert zero cleartext packets escaping to the WAN.
- **Chaos Monkey Stress Test**: Introduced `tests/chaos_monkey.py` to verify watchdog/killswitch auto-healing resilience under injected failures.
- **Architectural Decision Records (ADRs)**: Created a dedicated `docs/decisions/` directory containing records for all major architectural decisions (0001 through 0008) made since project inception.
- **Split Tunneling by UID/GID**: Added `--bypass-user` and `--bypass-group` options to the `start` and `restart` CLI commands. These options accept usernames or groupnames (supporting individual values, comma-separated lists, or multiple flags), resolve them dynamically to numeric UIDs/GIDs via standard Python `pwd`/`grp` libraries, and store them in the session lock file `ttp.lock`.
- **Bypass Firewall Exceptions**: Generates `meta skuid <uid> accept` and `meta skgid <gid> accept` nftables rules placed at the top of the output, prerouting, and filter_out chains. This allows bypassed users and groups to access the cleartext internet directly, bypassing both Tor NAT redirection and the emergency killswitch.
- **Watchdog Bypass Auto-Healing**: Updated the background watchdog daemon to read the bypassed users/groups from the session lock file, dynamically verify that their firewall bypass rules are active in the running nftables ruleset, and trigger auto-healing to restore them if missing or modified.
- **Strict Lock Permissions**: The volatile lock file `/run/ttp/ttp.lock` is now created/updated with strict `0o644` permissions to protect active session state from unauthorized write access.
- **`docs/interfaces.md`** (OSPS-SA-02.01): New authoritative reference for all external interfaces — full CLI command table with options, exit codes and root-privilege requirements; Tor integration (managed ports, control protocol, `torrc` directives, pluggable transports); system integration (nftables table/chain/rule-order, DNS bind-mount overlay, volatile systemd units, filesystem path inventory); and external network endpoints used for verification.
- **`docs/bridges.md`**: New user guide for obtaining, configuring, and verifying Tor Bridges and Pluggable Transports (`obfs4`, `snowflake`) in TTP.
- **`docs/documentation-policy.md`**: New repository policy specifying required tests, changelog, and component documentation updates for each type of repository modification.
- **`docs/security-assessment.md`** (OSPS-SA-03.01): New STRIDE threat model and risk assessment covering all TTP components (`firewall.py`, `dns.py`, `tor_install.py`/`tor_control.py`, `state.py`, `watchdog.py`, `cli.py`), trust boundary diagram, known limitations table with severity ratings, supply chain security controls, and a 16-item security controls summary matrix.
- **`MAINTAINERS.md`**: New governance document listing Project Lead, a `## Project Roles` table mapping each operational role (Code Reviewer, Release Manager, Security Officer, CI/CD Maintainer) to its current holder, access to sensitive resources, merge policy, and maintainer onboarding/offboarding process.
- **`DEPENDENCIES.md`**: New dependency policy document covering runtime and dev/build Python dependencies with version constraints and licenses, system-level dependencies, optional dynamic dependencies (SELinux tools, pluggable transports), and policies for vetting, version pinning, vulnerability monitoring (`pip-audit --path .`), and upgrading.

### Changed

- **`README.md` Optimization**: Replaced the redundant and detailed `How It Works` section with a high-level summary and direct link to the authoritative `docs/architecture.md` documentation.
- **RPM Packaging Builder & CI**: Added `--nodeps` to `rpmbuild` in `packaging/build_rpm.sh` to prevent build-time dependency checking failures in Debian/Ubuntu-based environments lacking an RPM database. Updated the GitHub Actions release workflow to install `checkpolicy` and `policycoreutils-python-utils` for compiling the SELinux policy, and added fallback macro definitions for `%python3_sitelib` and `%_unitdir` in `packaging/ttp.spec` to support building on non-RPM hosts.

### Fixed

- **Garbage Collection Namespace Bug**: Fixed premature namespace teardown in integration tests by maintaining a reference to the `ns_sandbox` generator fixture context.
- **Multicast Filtering in Leak sniffer**: Added IGMP/multicast/NDP packet exclusions to prevent false-positive leak assertions in ruleset tests.

## [0.4.0] - 2026-06-09

### Added

- **Native Transparent IPv6 Support**: Implemented dynamic IPv6 loopback detection, generating dual-stack or IPv4-only configurations depending on system availability. Added comprehensive IPv6 `nftables` rules for DNS/TCP redirection, loopback exemptions, and RFC 4193/RFC 3927 local range bypassing.
- **Network Resilient Watchdog**: Watchdog service now detects physical network carrier drops and default route removal. Under network offline states, watchdog checks are safely suspended to prevent false-positive emergency lockouts, automatically resuming after link reconnection and circuit stabilization.
- **Structured JSON Logging**: Added global `--log-format` command-line option supporting `text` and `json` outputs. Selecting `json` configures stdout/stderr and file log outputs to emit single-line structured JSON records with UTC ISO 8601 timestamps, log levels, logger namespaces, messages, and exception stack traces.
- **Extended DoH Domain Blocking**: Added `MapAddress` entries in `torrc` to neutralize DoH canary domains for Cloudflare (`use-application-dns.net`), Google, Quad9, OpenDNS, and AdGuard, signalling DoH-compliant browsers to fall back to the system resolver (which is safely routed through Tor).
- **DoH IP-Level Blocking**: Added `filter_out` nftables rules to reject TCP port 443 traffic destined for well-known DoH resolver IPs (Cloudflare, Google, Quad9, OpenDNS) - both IPv4 and IPv6 - as a defence-in-depth measure against non-compliant browsers that ignore the canary domain.
- **CI/CD: Ruff Format Check**: Added `ruff format --check` as the first step in `scripts/verify.sh` to enforce consistent formatting before any other pipeline step.
- **`CONTRIBUTING.md`**: Added `## Coding Standards` section (ruff check/format commands, PEP 8 reference, type annotation requirement, no-dead-code rule) and `## Developer Certificate of Origin (DCO)` section (sign-off requirement, `git commit -s` instructions, `git rebase --signoff` for retroactive signing, full DCO v1.1 text in collapsible block). Both sections added to the Table of Contents.
- **`docs/architecture.md`**: Removed duplicated content now canonical in `interfaces.md`. Section 4 (CLI command list) replaced with a cross-reference. Section 3.3 (`firewall.py`) condensed to design principles only, with execution order detail referenced from `interfaces.md § 3.1`. Section 3.4 (`dns.py`) condensed to design rationale only, with attribute table referenced from `interfaces.md § 3.2`. Section 3.6 (`cli.py`) trimmed to remove inline command enumeration, referencing `interfaces.md § 1`.
- **`README.md`**: `## Known Behavior` section renamed to `## Known Behavior & Limitations` and condensed — verbose inline explanations removed in favour of a reference to `docs/security-assessment.md` as the single source of truth for the risk breakdown.
- **`SECURITY.md`**: `## Scope` bullet list condensed to a one-sentence summary with a cross-reference to `docs/security-assessment.md` for the full threat model.
- **`docs/security-assessment.md`**: Dependency monitoring table (§ 5.2) replaced with a cross-reference to `DEPENDENCIES.md § 2.3` as the authoritative source for CVE scanning and Dependabot configuration.

### Fixed

- **Critical: DNS Leak via LAN Bypass Rule Ordering** (`firewall.py`): The `nftables` `output` chain evaluated the LAN bypass rule (`ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept`) *before* the DNS redirect rule. Browsers that cache the LAN gateway (e.g. `192.168.1.1:53`) as their DNS resolver would have their queries accepted by the LAN bypass and sent directly to the ISP resolver - bypassing Tor entirely. The DNS redirect rule now runs *before* the LAN bypass in both the `output` and `prerouting` chains. Discovered via manual leak testing on [browserleaks.com/dns](https://browserleaks.com/dns).
- **Watchdog: Passive Tor Health Check (False Negative)** (`watchdog.py`): `check_system_integrity()` was verifying Tor health via `ctrl.close()`, a local Python object operation that succeeds even when the Tor daemon has crashed and only a stale socket file remains. Replaced with `ctrl.get_info("status/bootstrap-phase")`, an active round-trip query that correctly raises an exception on a dead or stale socket.
- **Watchdog: Ignored Auto-Healing Return Value (Killswitch Delay)** (`watchdog.py`): `run_watchdog_loop()` ignored the return value of `attempt_auto_healing()`. If the healing command itself failed (e.g. `nft` unable to re-apply rules), the loop would still wait 3 seconds, re-run the integrity check, detect the same failure, and only then activate the killswitch - creating a window where traffic could flow in cleartext. The emergency killswitch is now triggered immediately if `attempt_auto_healing()` returns `False`.
- **SELinux Module Version Inconsistency** (`scripts/install.sh`): The shell installer checked for the presence of the `ttp_tor_policy` module without verifying its version. If v1.0 was installed, the script would skip reinstallation while Python's `tor_detect.py` would still report the module as outdated (requiring v1.1). The check is now `grep -qE "ttp_tor_policy[[:space:]]+1\.1"`, consistent with the Python detection logic.

## [0.3.5] - 2026-05-22

### Added

- **Watchdog Daemon & Emergency Killswitch (Proactive Integrity)**: Introduced a background monitoring watchdog service (`ttp-watchdog.service`) that continuously verifies session integrity (Tor socket connection or systemd service status, nftables 'inet ttp' table and 'filter_out' chain presence, and DNS overlay mount).
- **Proactive Auto-Healing**: Added capability to dynamically attempt single-strike repair (re-applying rules, restarting Tor, or re-mounting DNS resolv.conf) before taking drastic actions.
- **Hard Network Lockout**: Implemented `apply_emergency_killswitch()` which drops all incoming, outgoing, and forwarding network traffic (except `lo`) in case of a persistent two-strike integrity failure, sending system-wide alerts via `wall` and desktop notifications via `notify-send`.
- **LAN Bypass Automatic Control**: Integrated automatic LAN bypass (`--no-lan-bypass` to disable) which dynamically injects nftables rules to accept traffic destined for RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) and Link-Local (169.254.0.0/16) networks.
- **DoH/DoT DNS Leak Mitigation**: Mitigated DNS leaks by blocking outgoing DoT traffic (`tcp dport 853 reject` in the firewall) and forcing browser-level DoH to disable by mapping Mozilla's canary domain (`use-application-dns.net`) to `0.0.0.0` inside `torrc` via `MapAddress`.
- **Selective Root Routing**: Enhanced default security by routing all root processes (including `sudo` commands) through Tor. Added `--allow-root` to the CLI to explicitly opt-out and allow root processes to bypass Tor.
- **Watchdog CLI Commands**: Added Typer command group `ttp watchdog` (`start`, `stop`, `status`, `run`) and optional `--watchdog` / `-w` flags in `start` and `restart` commands.

### Fixed

- **CLI Non-Root Crashes**: Caught `OSError` in logging setup to prevent CLI crashes when calling `ttp --help` or commands without root privileges.

## [0.3.0] - 2026-05-13

### Added

- **Volatile Standard Core**: Fully volatile runtime. All runtime metadata, locks, and logs are now stored in `/run/ttp` (tmpfs), leaving zero traces on the host's physical disk.
- **Native Service Management**: Tor runs as a dedicated `ttp-tor.service` systemd unit with a volatile unit file in `/run/systemd/system/`. This avoids hijacking the system's own `tor.service` and its sandboxing restrictions.
- **Port Conflict Resolution**: Set `SocksPort 0` by default and switched to a private Unix ControlSocket (`/run/tor/ttp/control.sock`). This allows TTP to coexist with other Tor instances without "Address already in use" errors.
- **Stateless DNS Overlay**: Replaced physical `/etc/resolv.conf` overwrites with a `mount --bind` strategy. This allows for a clean, non-destructive redirection of DNS queries.
- **Lazy Umount Fallback**: Added `umount -l` support to ensure the DNS overlay is successfully removed during teardown even if the resource is busy.
- **Mount Stacking Prevention**: Automatically clears stale DNS mount overlays to ensure absolute idempotency, even after unclean kills.
- **Graceful Teardown**: Sends a cryptographic `SHUTDOWN` signal to Tor before removing firewall rules, ensuring all circuits close cleanly and preventing cleartext `RST` packet leaks.
- **Pre-flight Safety Check**: Verifies sufficient `tmpfs` space before execution to prevent out-of-memory crashes mid-setup.
- **Persistent Entry Guards**: `DataDirectory /var/lib/tor/ttp/` preserves Entry Guards across runs for fast bootstrap.

### Changed

- **Volatile Logging**: Logs moved from `/var/log/ttp.log` to `/run/ttp/ttp.log`. The log size is now capped at 1MB to prevent memory exhaustion in the RAM disk.
- **Diagnostic Refactoring**: Updated `ttp logs`, `ttp status`, and `ttp diagnose` to reflect the native service management architecture.

### Fixed

- **Release packaging**: `packaging/release.sh` runs `python -m build` with a project-local temp directory (`.build_tmp`) so builds do not exhaust RAM-backed `/tmp` on small hosts. `TMPDIR` is not exported for the whole script, so later steps (for example `dpkg-deb`) still see a valid temporary directory.

## [0.2.0] - 2026-05-05

### Added

- **Diagnostic Commands**: Added `ttp check` for quick network status and `ttp check-leak` for manual DNS/IP leak verification.
- **Log Streaming**: Added `ttp logs` wrapper to easily stream Tor daemon logs (`journalctl`) for debugging.
- **Restart Command**: Added `ttp restart` for quick session resets.
- **Configurable Timeout**: Added `--bootstrap-timeout` flag to `start` and `restart` commands (defaults to 180s) to support slower networks.
- **Emergency Recovery**: Added `--restore-only` flag to the `stop` command to force network cleanup and DNS restoration even if TTP crashed or lost its lock file.
- **Log Management**: Enabled `RotatingFileHandler` for TTP logs (`/var/log/ttp.log`) with a 5MB limit to prevent unbounded disk usage.
- **Firewalld Conflict Detection**: Added explicit detection and warning if `firewalld` is active during startup to prevent rule conflicts on Fedora/RHEL.

### Changed

- **Build Pipeline**: Extended the `verify` target in the Makefile to automatically trigger the packaging scripts (`make build`) upon successful tests.
- **Status Reporting**: The `ttp status` command now actively resolves the external IP (if connected) to display the active exit node.

## [0.1.1] - 2026-05-01

### Added

- **CI/CD Automation (Makefile)**: Introduced a root-level `Makefile` to provide a unified entry point for unit tests and multi-distro Docker integration tests (`make verify`).
- **Project Renaming**: Officially renamed the project to `transparent-tor-proxy` for PyPI and native packages to improve clarity and avoid collisions, while preserving the `ttp` command for the CLI.
- **Call for Contributors**: Added a dedicated section in README.md to attract new developers and experts to the project.

### Changed

- **Repository Reorganization**: Professionalized the project structure:
  - Moved system scripts (`install.sh`, `uninstall.sh`, `restore-network.sh`) to `scripts/`.
  - Consolidated QEMU VM and Docker testing assets into `scripts/vm/`.
  - Integrated internal assets into the Python package namespace under `ttp/resources/`.
- **Modern Asset Management**: Transitioned from manual path manipulation to `importlib.resources` for accessing the SELinux policy source, ensuring compatibility with all installation methods (pip, venv, native packages).
- **Documentation Overhaul**: Renamed `TDD.md` to `architecture.md` and updated all documentation to reflect the new architecture and modern packaging standards.

### Fixed

- **Path Robustness**: All shell scripts and Makefiles now resolve the project root absolutely, allowing execution from any working directory without breaking relative paths.
- **CLI Help Accuracy**: Updated internal CLI help messages to point to the new script locations.

## [0.1.0] - 2026-04-27

### Added

- **Exception Hierarchy**: Introduced `TTPError` base class and specialized exceptions (`FirewallError`, `DNSError`, `StateError`, `TorError`) for professional error handling and selective recovery.
- **CI/CD Pipeline**: Integrated GitHub Actions for automated quality assurance:
  - **Ruff**: Static analysis and linting for Python.
  - **ShellCheck**: Security and syntax auditing for shell scripts.
  - **Pytest**: Automated testing across Python 3.10, 3.11, 3.12, and 3.13.
- **Resilient Verification**: Tor verification now queries multiple endpoints (`check.torproject.org`, `ipify`, `ifconfig.me`) to prevent failures if one service is down.
- **Settling Delay**: Added a tactical 2-second delay between Tor reaching 100% bootstrap and the initial IP verification to allow circuits to stabilize.
- **Native Packaging**: Fully automated build scripts (`build_deb.sh`, `build_rpm.sh`) and PKGBUILD for Arch Linux, including complete metadata and license files.

### Changed

- **Transparent SELinux Compilation**: TTP no longer ships pre-compiled opaque `.pp` binaries. The custom `ttp_tor_policy` module for RHEL/Fedora families is now compiled on-the-fly from its `.te` source during installation.
- **Hardened DNS Logic**: Transitioned from "best-effort" execution to strict verification. DNS configuration failures now trigger immediate alerts and automatic rollback to prevent IP leaks.
- **Stateless Firewall Architecture**: Transitioned to a dedicated `inet ttp` table. This eliminates the need for complex system ruleset backups and ensures atomic, risk-free cleanup via `nft destroy`.
- **Crash-Safe State Management**: Hardened session locking to handle read-only filesystems and unexpected process terminations.

### Fixed

- Fixed a bug where the emergency recovery script `restore-network.sh` was deployed without content.
- Resolved multiple ShellCheck warnings related to word splitting and unquoted variables in `install.sh` and `uninstall.sh`.
- Corrected unused imports and linting errors identified by the new CI pipeline.

## [0.0.1] - 2026-04-10

- Initial internal release candidate.
- Core logic for firewall redirection (nftables) and DNS management (resolvectl).
- Basic Typer CLI interface.
