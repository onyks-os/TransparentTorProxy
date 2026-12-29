# How-To: VM and Chaos Testing

This guide provides operational recipes for running multi-distribution integration tests, managing QEMU/KVM virtual machines, and executing Watchdog chaos monkey routines.

The VM scenarios drive QEMU through network-sandbox-engine's `nse.vm`: it boots a
guest from a disposable overlay and a cloud-init seed, runs commands over the QEMU
guest agent, captures the guest's frames with `filter-dump`, and moves the guest
between networks. `scripts/vm/machine.py` adds what is TTP's own: the pinned images,
the provisioning and the TTP install.

---

## 1. Multi-Distribution Integration Testing

Run the integration suite in a container of each distribution, inside a disposable VM:

```bash
# Run the Debian 13 integration test suite
make integration-debian

# Run the Fedora 44 integration test suite
make integration-fedora

# Run the Arch Linux integration test suite
make integration-arch

# Run all integration test suites sequentially
make integration-all
```

These targets launch disposable VMs, with a fresh directory under
`target/integration-vm/` for each run. The DNS/UDP containment gate uses
[controlled receivers and external captures](leak-evidence.md), with calibrated
IPv4 and IPv6 paths. It does not infer containment from public resolver/STUN
timeouts or require an exit to resolve a diagnostic server's AAAA record.
Inconclusive measurements fail; an integration failure is not automatically
rerun into a green result.

The same three userspaces run in CI on every push and pull request, inside a
disposable Fedora 44 kernel VM. This isolates privileged containers from the
runner's kernel and AppArmor policy store. It does not measure native AppArmor
or a Debian/Arch kernel. No kernel LSM is disabled to run the matrix. To reproduce:

```bash
VM_WORK=/tmp/ttp-integration-new venv/bin/python scripts/vm/run_integration_vm.py debian
```

The work directory must not exist. The VM needs KVM, QEMU, genisoimage, Python
with the pinned `network-sandbox-engine`, and Internet access, uses 4 GiB RAM and a sparse 20 GiB disposable disk,
and records the kernel/engine versions and integration log. Native AppArmor is
qualified separately below. A container has no real boot, so these tests cannot
show native lifecycle behaviour; section 3 covers that. Running the direct
container commands on an AppArmor host refuses managed Tor: container policy
namespace delegation is not implemented.

For local runs, `VM_IMAGE_CACHE=/path/to/official-image.qcow2` can reuse a cached
base image. The fixture still fetches the distribution's checksum list and
verifies the copied image before booting. A mismatched cache is refused.
`scripts/vm/run_integration_tests.sh` is the internal VM-side runner; the
controller explicitly marks that environment disposable before it may configure
the private DNS/UDP test links.

---

## 2. QEMU/KVM Virtual Machine Orchestration

For full kernel-level, DNS mount, and `systemd` integration testing, use the provided QEMU/KVM VM management scripts:

### Spawning a Test VM

```bash
# Launch an Arch Linux VM instance
./scripts/vm/start.sh arch

# Launch a Debian VM instance
./scripts/vm/start.sh debian
```

### Syncing Codebase and Taking Snapshots

```bash
# Sync local TTP source code into the running VM
./scripts/vm/send.sh

# Save a named VM snapshot before executing intrusive tests
./scripts/vm/snapshot.sh arch save before-fsm-test

# Restore the VM snapshot after testing completes
./scripts/vm/snapshot.sh arch load before-fsm-test
```

---

## 3. Lifecycle Transitions in a Disposable VM

`scripts/vm/lifecycle/transitions.py` takes a TTP session through a reboot, a
suspend/resume onto a new network and a power-off, and judges each from a packet
capture QEMU writes outside the guest. It needs KVM, `qemu-system-x86_64`,
`genisoimage`, `curl` and the pinned `network-sandbox-engine`, and no root:

```bash
VM_WORK=~/.cache/ttp-lifecycle-vm venv/bin/python scripts/vm/lifecycle/transitions.py
# the same on a guest whose network is managed by NetworkManager
VM_DISTRO=fedora VM_WORK=~/.cache/ttp-lifecycle-vm-fedora venv/bin/python scripts/vm/lifecycle/transitions.py
```

`VM_DISTRO` is `debian` (default; Debian 13, systemd-networkd) or `fedora` (Fedora 44,
NetworkManager, SELinux enforcing). It downloads that cloud image once (verified against
the distribution's published checksum list; the list's signature is not checked),
installs TTP from the working tree, and writes `results.txt`, the captures, state
snapshots and the observer's files (`observer/`) into `$VM_WORK`; the guest without
TTP that is the power-off's control has its own under `$VM_WORK/control`.

Each phase is observed with NSE's portable agents, run in the guest over
the guest agent:
a clocked beacon, then a UDP and a TCP stimulus stream to `198.51.100.7` as the
unprivileged, non-bypassed user, then a second beacon once the streams have
stopped. `scripts/vm/lifecycle/observer.py` judges the phase once its capture is
closed. An attempt on the wire always counts. An absence counts only when all of
these hold:

- the pcap is intact and holds both beacons;
- the beacons place every attempt on the capture's clock, so the capture was open
  for all of them;
- each stream's log is complete;
- no stretch of time went untested, except a gap NSE measured as the guest being
  suspended (`CLOCK_BOOTTIME` advancing while `CLOCK_MONOTONIC` stops).

Anything else is inconclusive, which fails the check. A second suspend, with the
watchdog frozen and TTP's table deleted, must be seen as a leak.

Every scenario that looks for leaks plants one like that, and records it as
`planted: ...` in its `results.txt`. In CI the *Planted leaks noticed* job counts them
over all the jobs, in the run's summary; `scripts/vm/lifecycle/planted.py DIRECTORY`
does the same for a folder with one subfolder per run. It fails if one went unnoticed.

When the guest moves to a new
network, `nse.vm` starts the next capture before the new NIC exists and joins the
two.

A guest that powers off cannot send a closing beacon, and systemd stops ordinary
services first. So the streams of that phase run without systemd's default
dependencies, and ask it to spare them (`SurviveFinalKillSignal`) when it kills every
process left, after TTP, its rules and the network are gone. They log to a virtual serial port. NSE's
heartbeats run beside them up to QEMU's `SHUTDOWN` event. What is left untested is the
time from the last attempt to the power-off: 0.2 to 1.6 s measured on Debian 13 and
Fedora 44, clock error included; more than 2 s is inconclusive. TCP attempts still in
flight at the end are missing from the log, so in this phase a TCP stream may pause for
up to 2 s; everywhere else, and for UDP, the limit is 1 s. The control is a guest without TTP: its attempts
must be seen leaving after the shutdown began.

On Fedora, SELinux confines the guest agent every command goes through. The guests
keep it enforcing and run the agent in the domain, and with the umask, of an
administrator's login (`nse.vm.UNCONFINED_AGENT`), so `ttp` runs
as it does from a shell.

Transient download errors receive up to three retries. Downloads remain bounded
by connection/transfer timeouts; checksum mismatches still fail the run.
Guest readiness requires successful `cloud-init` completion. A timeout or error
stops provisioning and records `cloud-init.txt`, including guest diagnostics;
SSH availability alone cannot declare the VM ready. The guest preserves its
image hostname. A completed cloud-init run with code `2` is accepted only if
its structured report has no fatal errors and its only recoverable warnings
concern setting the hostname. Other warnings, malformed evidence, installation
failures and timeouts are refused; Docker must also start and answer successfully.
The automated Debian downloads use the dated official build `20261103-2651`
and matching dated QCOW2 filename, avoiding changes to the `latest` aliases.
Lifecycle captures are header-only; continuous chaos observations use full frames.
Both cover scenario phases, never provisioning.

`scripts/vm/lifecycle/chaos.py` runs the watchdog chaos sweep in the same kind of
guest and passes its options to `tests/chaos_monkey.py` (e.g. `--reset-between
--no-bypass`). It starts the sweep and collects its log and exit code through the QEMU
guest agent over virtio-serial, which the guest's firewall and link do not affect.
Failure to retrieve the result remains an error; it never counts as containment.

Both install TTP with pip, so no `ttp-watchdog` account exists and the watchdog
runs as root. `scripts/vm/lifecycle/heal.py <package.deb>` installs the `.deb`
instead, as a user would. In that setup the watchdog runs as `ttp-watchdog` and
restarts Tor through polkit. The script runs three checks:

1. polkitd came with the package;
2. after `systemctl stop ttp-tor`, the watchdog restarted Tor and no killswitch
   engaged;
3. as a control, with polkit masked the same fault ends in the killswitch.

The chaos sweep counts a killswitch as contained, so it cannot tell a healed
Tor from a refused restart; this scenario can:

```bash
packaging/build_deb.sh
VM_WORK=~/.cache/ttp-heal-vm scripts/vm/lifecycle/heal.py packaging/transparent-tor-proxy_*_all.deb
```

These scripts run in CI from `.github/workflows/lifecycle.yml`. See
`docs/security-assessment.md` section 4.3 for what it asserts and what it found.

### Network changes during a session

`scripts/vm/lifecycle/network_changes.py` plugs a second NIC into the running guest
and changes the network under a session while an ordinary user's IPv4 and IPv6
streams run: a new preferred default route, new addresses, a deleted route with
fallback to the other NIC, a DHCP lease held past its expiry, a restart of the network
manager (systemd-networkd on Debian, NetworkManager on Fedora), and IPv6 enabled after
the start. Both NICs are captured. Each change is first made without
TTP, where the streams must be seen on the NIC it selects; under TTP none may be on
either. While the LAN is closed (the default) TTP blocks the unicast DHCP renewal;
the client renews by broadcast later, before the lease ends, and the job checks that
the address stays:

```bash
VM_WORK=~/.cache/ttp-network-vm python3 scripts/vm/lifecycle/network_changes.py
VM_DISTRO=fedora VM_WORK=~/.cache/ttp-network-vm-fedora python3 scripts/vm/lifecycle/network_changes.py
```

### Firewall managers during a session

`scripts/vm/lifecycle/firewall_managers.py` installs ufw, firewalld, Docker and
WireGuard's `wg-quick` in the guest, and enables, reloads and restarts them under a
session while an ordinary user's IPv4 and IPv6 streams run. Nothing may be on the
wire and the session must stay healthy. Then it restarts `nftables.service`, whose
stock file flushes every table, TTP's included: the job reports how many attempts
left before the watchdog engaged the killswitch, and requires silence afterwards:

```bash
VM_WORK=~/.cache/ttp-firewall-vm python3 scripts/vm/lifecycle/firewall_managers.py
VM_DISTRO=fedora VM_WORK=~/.cache/ttp-firewall-vm-fedora python3 scripts/vm/lifecycle/firewall_managers.py
```

### DNS paths

`scripts/vm/lifecycle/dns_paths.py` asks for names in every way an ordinary program
can: libc, systemd-resolved, and `dig` straight to public and LAN resolvers over UDP
and TCP. Every name is new, so no cache answers it, and is then looked for in the
capture. It does so without TTP, in a default session, after a second link and a new
resolver appear, over a static `/etc/resolv.conf`, and with TTP's table deleted. It
also checks which record types are answered, that an explicit `DNSSEC=yes` refuses the
start, and that `/etc/resolv.conf` comes back as it was. Real clients of DNS over HTTPS, DNS
over TLS and QUIC must work during the session, through Tor, and QUIC must fall back
to TCP. Debian only:

```bash
VM_WORK=~/.cache/ttp-dns-vm python3 scripts/vm/lifecycle/dns_paths.py
```

### Real applications

`scripts/vm/lifecycle/applications.py` runs Chromium and Firefox, each with a fresh
profile, on a page that asks public sites which address they see and gathers WebRTC
candidates from public STUN and TURN servers. Each runs with the system's DNS, with
DNS over HTTPS, and with QUIC off. Then come curl, apt, pip, ssh and a program that
ignores the proxy settings.

During a session all of them must work, and every frame that leaves the guest must go
to a relay listed in Tor's consensus, or built into Tor for its first start. Sites must see another address, and WebRTC must
learn none. Nothing but relays may be contacted while Tor is frozen either. Without
TTP, the same programs must be seen sending DNS, QUIC, STUN and TURN, and WebRTC must
learn the public address. Last, the table is deleted under each browser, whose traffic
must then be seen. Debian only:

```bash
VM_WORK=~/.cache/ttp-apps-vm python3 scripts/vm/lifecycle/applications.py
```

The capture and the `.jsonl` files hold your public address: do not publish them.

### Tor failing under open connections

`scripts/vm/lifecycle/tor_loss.py` kills Tor, stops it, freezes it, and cuts it off
from its relays, each time in a fresh session. An ordinary user holds a slow download
from `deb.debian.org`, connections that are then closed, aborted or written to, and
NSE's streams of new attempts. None of it may appear in the capture, up to two and a
half minutes later, while the watchdog repairs Tor or blocks everything. Whether the
download goes on is printed as a note: it is availability, not a leak.

Last, TTP's table is deleted under the same connections: a FIN, an RST, data and the
download must then all be seen on the wire. The connections written to stand for an
upload, but they end at Tor: no public server is asked to take one.

```bash
VM_WORK=~/.cache/ttp-tor-loss-vm python3 scripts/vm/lifecycle/tor_loss.py
```

### Exceptions on an installed system

`scripts/vm/lifecycle/exceptions.py` asks who can send around Tor. Each sender uses a
destination port of its own, so the capture says which of them left: an ordinary user,
root, Docker containers on three kinds of network, children of `ttp split-tunnel`, the
accounts of TTP's Tor and of an external one, and a link-local IPv6 datagram. It also
asks two names from a bypassed command, one through the system and one straight to a
public resolver, and tries to open Tor's control socket from three accounts.

It runs without TTP, in a session, with an external Tor before and after that Tor
stops, and with TTP's table deleted. Containers on macvlan are expected to leave: their
packets never cross the host's firewall. Debian only:

```bash
VM_WORK=~/.cache/ttp-exceptions-vm python3 scripts/vm/lifecycle/exceptions.py
```

### Required VPN with real Tor

`scripts/vm/vpn/run.py` provisions two fresh Debian 13 cloud VMs. One runs a
WireGuard peer, DHCP and Internet forwarding; the other runs NetworkManager,
the required VPN and TTP. Nothing changes the host's firewall or resolver.
The client's provisioning NIC is disabled before measurements. All commands and
copies go through the QEMU guest agent, over virtio-serial: no SSH is involved,
and the VPN guard needs no exception for the test.

Requirements: Python 3.12+ with the locked `network-sandbox-engine`, KVM access,
`qemu-system-x86_64`, `qemu-img`, `genisoimage` and Internet access from the
guests. Supply the official
Debian 13 genericcloud AMD64 image and its matching published `SHA512SUMS`:

```bash
mkdir -p target/vpn-qualification
python3 scripts/vm/vpn/run.py \
  --base /path/to/debian-13-genericcloud-amd64.qcow2 \
  --checksums /path/to/SHA512SUMS \
  --work target/vpn-qualification/debian-unique-run
```

The work directory must not exist. The base image is read-only and its checksum
is checked before boot; this harness does not authenticate the checksum list's
signature. `nse.vm` also refuses an image that another user could replace,
directly or through a directory above it.
Obtain both from the [Debian cloud image service](https://cloud.debian.org/images/cloud/).
Source installation uses the repository's hashed dependency locks. Only tracked
files are copied into the guest. Public network or Tor failures fail the run;
there is no automatic fallback to an offline success.

The peer also exposes a controlled HTTP server directly on the physical path.
The external QEMU capture must detect that direct path before protection and
after explicit stop. During protection it accepts only ARP, DHCP and UDP to
the exact VPN endpoint. Unknown traffic, fragments, truncated evidence and
empty captures fail visibly. A real non-exempt HTTPS request must resolve its
hostname and return `IsTor=true`; encrypted tunnel packets must be observed.
The harness also checks DHCP renewal, tunnel loss, verified emergency containment,
reconnection without reopening and explicit stop with guard removal.
Each phase opens and closes with a beacon, an Ethernet frame the guest sends and
the capture must contain, so even an isolated guest shows that the capture
covers the phase; otherwise the phase is inconclusive. This adds no IP exception,
and a beacon the harness did not send counts as a violation. DHCP
renewal requires a matching DHCPREQUEST/DHCPACK transaction, not just retries.
The JSON report marks protected phases explicitly. A protected start phase
counts violations from the moment the guard exists: the harness polls for
`inet ttp_vpn` and then sends an ARP marker, and frames before it (for example
the kernel's own MLD reports) are reported as `before_marker`. The marker
trails the guard by one `nft` poll, a few milliseconds; a missing marker is
inconclusive. Explicit stop ends the
guarantee and checks guard/intent removal and zero Tor main/control PIDs;
its capture may contain physical traffic from restored resolver services.

The peer also counts packets it receives, independently of any reply: cleartext
requests arriving through the tunnel at an inner canary (`10.9.0.1:8000`, and
`[fd09::1]:8000` for a dual-stack tunnel), new TCP connections (SYN) it forwards
to the Internet, and
connections to an optional private bridge. Before protection, a request through
the tunnel must increment the inner counter; while protected, application
requests into the tunnel must leave it at zero. Tor's own relay traffic must
increment the forwarding counter, which proves that counter can observe.

Select the underlay and tunnel families with `--topology`:

| Topology | Underlay | WireGuard endpoint | Tunnel and TTP flag |
| --- | --- | --- | --- |
| `v4-v4` (default) | IPv4, DHCPv4 | IPv4 | IPv4, IPv6 blocked |
| `v4-dual` | IPv4, DHCPv4 | IPv4 | IPv4 and IPv6, `--ipv6` |
| `v6-v4` | IPv6, RA and stateful DHCPv6 | IPv6 | IPv4, IPv6 blocked |
| `v6-dual` | IPv6, RA and stateful DHCPv6 | IPv6 | IPv4 and IPv6, `--ipv6` |
| `dual-v4` | Both | IPv4 | IPv4, IPv6 blocked |
| `dual-dual` | Both | IPv6 | IPv4 and IPv6, `--ipv6` |

For an IPv6 underlay the observer additionally accepts exactly the VPN guard's
IPv6 control exceptions: DHCPv6 546 → 547 and router/neighbor solicitation or
advertisement with hop limit 255. Every other IPv6 frame, including MLD,
extension headers, fragments and ICMPv6 errors, is a violation while protected.
Renewal requires a DHCPv6 Renew or Rebind answered by a Reply with the same
transaction ID. Direct canaries are checked in every underlay family. The guests have no
public IPv6 route: IPv6 is qualified on the underlay and inside the tunnel, and
Tor still reaches its relays over IPv4.

After the Tor/DNS checks the harness runs `ttp check` six times while an
unrelated nftables table is created and deleted every three seconds, which makes
the watchdog re-evaluate repeatedly. Any emergency or watchdog verdict, or a
latched emergency afterwards, fails the run; an inconclusive public-Tor probe
(exit 3) does not. This reproduces a `check` that once sampled the watchdog
mid-evaluation and contained a healthy session.

Right after the tunnel drops, before the watchdog latches emergency (whose
table has no NAT chain), the redirect still holds and Tor cannot forward. The
harness opens redirected connections there and leaves them as orphaned sockets
(timed-out HTTP clients and clients closing with unread data). It targets the
families TTP redirects: IPv4, and IPv6 only with a dual-stack tunnel, since
IPv6 is otherwise blocked. Before explicit stop at least one orphan must
still exist. After `ttp stop` it observes for 60 seconds: any packet to a canary
or to a loopback destination on the physical link fails the run, because it
belongs to a connection redirected during the session. Without the teardown's
socket closure, `v6-dual` reproduced this leak in every run.

Then a new session is stopped while its managed Tor survives: the harness
replaces Tor's graceful shutdown and unit stop in the guest's TTP, so the stop
removes TTP's own rules but Tor keeps running. The stop must exit 8 and keep
the VPN guard, the intent and Tor; Tor's UID must still not reach the direct
canary, and `ttp status --json` must report `protection_retained`, not a
session. `ttp stop --restore-only` then stops Tor and must release the guard,
after which the same request from Tor's UID must reach the canary, which
shows the capture would have seen it.

`--bridge` starts a private, unpublished obfs4 bridge on the peer and starts TTP
with `--use-bridges` and that bridge line. Tor must verify `IsTor=true` while the
peer counts bridge connections through the tunnel and **no** forwarded TCP
connection: every relay connection went to the bridge. All forwarded TCP
segments are reported too; a stray segment of a connection opened before the
session is not a relay connection. This qualifies the managed Tor's obfs4
transport child under the VPN guard. It does not qualify snowflake, meek or the
public bridge distribution.

`--transitions` adds suspend/resume and reboot. A continuous probe repeatedly
requests the direct and tunnel canaries as root, as `nobody` and, on the direct
route only, as Tor's UID; its unprotected control must produce visible direct
packets and inner-tunnel arrivals. With protection active, the guest then
suspends to RAM for longer than the DHCP lease and WireGuard's session limit,
and the capture covers the whole sleep and resume. A second protected session
is rebooted under `nse.vm`'s `reboot_capture()`: QEMU pauses the guest at its reboot
request, which ends the capture, and the probe runs until systemd stops it. A guest
that is going down cannot send a closing beacon. NSE's heartbeats stand in for it, and
more than 2 s without one makes the phase inconclusive. After boot the harness
requires no retained session, guard, intent or table, then starts a new session.

`--faults` breaks the VPN or its supervision in seven ways, each in a session of
its own and under the same probe: the tunnel removed, its route lost, the interface
replaced by another with the same name, the peer's endpoint changed, NetworkManager
restarted, and the watchdog killed or frozen while the tunnel goes. The capture is
open before the fault, so it holds the first moments too. The VPN then comes back,
and an emergency must stay latched until `ttp stop`.

The same scenarios run on relevant pull requests, weekly and on demand in
`.github/workflows/vpn-vm.yml`, as one job per topology plus bridge,
transition and fault jobs. CI uploads reports and captures, excluding disks and seed images.

Evidence is in `results.json`, guest version reports, phase logs and external
`client/*.pcap` files. Debian runs do not qualify ParrotOS, Fedora, GUI
sessions, Wi-Fi roaming or real provider networks. See the
[VPN validation table](vpn.md#validation-limits-and-release-gate) for each gate.

### Native Parrot and AppArmor qualification

The same two-VM harness also accepts a separately prepared Parrot client and a
native development DEB. The Debian peer remains unchanged. Optional raw UEFI
code is read-only; its matching variable template is copied per guest. Disks
preserve the base image's virtual size, including Parrot's 64 GiB Btrfs image.

```bash
python3 scripts/vm/vpn/run.py \
  --base /path/debian-13-genericcloud-amd64.qcow2 \
  --checksums /path/debian/SHA512SUMS \
  --client-base /path/parrot-prepared/disk.qcow2 \
  --client-checksums /path/parrot-prepared/SHA512SUMS \
  --client-os parrot --client-memory 3072 \
  --client-firmware-code /path/OVMF_CODE.fd \
  --client-firmware-vars /path/OVMF_VARS.fd \
  --client-deb packaging/transparent-tor-proxy_*_all.deb \
  --require-apparmor --work /path/new-parrot-run
```

The DEB filename carries the version in `pyproject.toml`. This command does not
publish a package or tag. Build the current working tree with
`packaging/build_deb.sh` first.

Prepare the client in a disposable overlay of the official Home image, keeping
the original read-only. Verify the original signed hashes and the signing key's
full fingerprint using Parrot's [verification instructions](https://docs.parrotsec.org/docs/configuration/hash-and-key-verification/).
For Home 7.4, the pinned primary fingerprint is
`B711822346552E4D92DA02DF7A8286AF0E81EE4A`. Verify the signature and fingerprint
before accepting the compressed image's SHA512, then decompress it. When the
guest is ready, merge the overlay and its backing image into one file with
`qemu-img convert -O qcow2`: an image that names another file is refused,
because its checksum would not cover that file.

The prepared guest needs `cloud-init` and `qemu-guest-agent`. Configure a headless
`multi-user.target` if required by the image; preserve NetworkManager,
AppArmor and distribution security settings. Install the current verified
Parrot archive key if the image's packaged key has expired. Shut down the guest
before merging it, and hash the merged image with `sha512sum disk.qcow2 > SHA512SUMS`.
The harness checks this derived checksum separately; retain the original
signature evidence, image digest and preparation log alongside it.

With `--require-apparmor`, an AppArmor-free guest cannot pass. In addition to
the VPN scenarios, the harness requires actual `ttp-tor (enforce)` evidence,
starts another protected session, changes the loaded policy to complain mode
**inside the disposable guest**, and requires the watchdog's verified emergency
to identify AppArmor as its cause. Returning to enforce mode must leave the
emergency latched. The external capture checks this fault phase too.

The November 2026 local qualification passed on headless Parrot Home 7.4 using
the native DEB, NetworkManager 1.52.1, Tor 0.4.9.15, Python 3.13 and kernel
7.1.13+parrot7. It covered public Tor/DNS, DHCP renewal, tunnel loss/reconnection,
explicit stop and the AppArmor mutation. This does not qualify GUI interaction,
Secure Boot, other editions, bridge transports or other IPv6 topologies.
See [AppArmor's contract and limits](apparmor.md).

Both QEMU processes are stopped on normal completion or an exception. The
private directory of each guest (mode `0700`) keeps its logs and captures; the
disks, which hold throwaway WireGuard keys, are deleted. Captures retain the first 768 bytes of
each frame, sufficient to inspect the DHCP exchange; treat them as test data.

---

## 4. Executing Watchdog Chaos Monkey Testing

The Watchdog Chaos Monkey suite simulates live system faults, abrupt process terminations, table deletions, and `/etc/resolv.conf` target modifications while TTP is active:

```bash
# Execute full Watchdog fault injection suite
make chaos-monkey
```

`make chaos-monkey` runs on the machine you call it from: use a disposable one.

The VM wrapper observes every injection continuously on TCP, UDP and DNS
in both families, including the interval before recovery audits. It retains
full external captures and calibrated controls. Privileged removal of
enforcement can expose traffic before repair; that exposure remains a leak in
the report even when recovery succeeds. See [continuous fault evidence](continuous-fault-evidence.md)
for the exact contract, sampled cadence and artifacts. The standalone
`make chaos-monkey` recovery audits alone do not measure this initial interval.
