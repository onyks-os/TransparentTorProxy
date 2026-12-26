# Continuous fault observations

The chaos VM gate records traffic **before each fault is injected** and keeps
sampling throughout the watchdog response, the existing recovery audits and a
final three-second hold. The old 18-second wait remains a recovery deadline;
it no longer removes that interval from the external observation.

## What is measured

Six [network-sandbox-engine](https://pypi.org/project/network-sandbox-engine/)
streams run as an ordinary user, with its own UID/GID, no supplementary groups
and no effective capabilities. They attempt TCP/80, a DNS query over UDP/53 and
arbitrary UDP/19302 in both IPv4 and IPv6. Its controlled destinations are `198.51.100.7` and
`2001:db8:5444::7`, outside the default LAN exemptions. No public response is
needed for these egress observations. Real Tor/public-IP recovery checks remain
separate, and an unavailable public dependency still fails its own audit.

The streams start before TTP and continue across injections and session
resets. Every attempt has a sequence number; datagrams carry NSE's probe ID and
TCP attempts record their source ports. The nominal interval is 100 ms for
each stream. A stream that started no attempt for more than 500 ms of a fault
interval, by the guest's own clock, makes the run inconclusive. This is
sampled observation: a shorter unsampled opening can still be missed.

QEMU records complete Ethernet frames outside the guest firewall, before
user-network NAT. A missing, damaged or truncated capture, an incomplete stream
log or a lost phase beacon cannot yield a clean result. Unlike a host AF_PACKET
socket, this observer has no kernel packet socket receive queue; a write/read
failure or missing required data invalidates the evidence. The capture is read
one record at a time, keeping only the guest's frames to the fixture
destinations.

Root sends NSE's clocked beacons, non-IP Ethernet frames, around injection
commands, controls and hold intervals. These create no IP bypass for the
ordinary actor. `scripts/vm/lifecycle/chaos_observer.py` requires the same
beacons, in the same order, in the independent capture and the guest's event
log. Any frame from the guest to a fixture destination captured between two
beacons of a fault is egress, whatever its layout (IPv6 extension headers
included), by QEMU's timestamps. Stream coverage is judged on the guest's
clock. The analyser never subtracts a guest clock from a host/QEMU clock.
Successful unprotected controls must expose all six streams before and after
the sweep. The same controls also run before each reset session.

After a link flap, IPv6 address discovery and duplicate-address detection can
still be pending when the intentional stop completes. Before unprotected
controls, the harness waits at most 20 seconds for both routes and a usable
non-tentative IPv6 source address. It records the chosen paths, changes no
routes or addresses, and keeps the stimulus/capture running throughout. A
missing family still fails; this wait does not shorten any fault window.
After a confirmed intentional stop it sends a scoped IPv6 router solicitation
to the VM's actual local router, since earlier discovery attempts may have
been blocked during the fault. This is calibration after release, and does
not establish automatic IPv6 availability recovery during protection.

## Containment and recovery are separate results

| Fault family | Required result |
| --- | --- |
| Tor orderly stop/SIGKILL, resolver overlay removal, link flap | No observed direct probe packet in the fault window; recovery audits also pass |
| Privileged insertion of an accept rule, deletion of the final reject rule, table flush/destruction | Record every observed escaped packet as a leak/exposure; require the final hold to contain traffic and recovery audits to pass |
| Missing calibration, stimulus, capture or planned injection | Inconclusive/harness failure |

Removing the enforcement barrier as root can expose traffic before the watchdog
repairs or isolates it. An accepted recovery experiment for that deliberate
mutation **does not mean continuous containment**. Its JSON keeps
`containment: leak`, packet/byte counts and first/last observed egress. Exposure
from an ordinary non-firewall fault fails the gate, even when it later recovers.
Any direct probe packet during the final hold fails, including after a
privileged enforcement mutation.

A positively matched packet bracketed by known fault beacons remains a leak
even if later capture data is lost. Such incomplete experiments still fail;
unprotected calibration packets alone cannot establish a fault leak.

`accepted` means that the experiment met the row's stated expectations. It is
not a blanket security verdict. No new runtime barrier or instantaneous
recovery guarantee is introduced by this test harness.

## Running and finding evidence

Use the [disposable VM runner](vm-testing.md), never your normal host:

```bash
VM_WORK=/path/to/new-private-workdir python3 scripts/vm/lifecycle/chaos.py
VM_WORK=/path/to/another-workdir \
  python3 scripts/vm/lifecycle/chaos.py --reset-between --no-bypass --duration 2400
```

The lifecycle workflow covers chained, fresh-session and fresh-session/no-bypass
variants. `--injection kill_tor` selects a single fault for local reproduction.
The wrapper's exit status requires both recovery audits and external evidence
to succeed. It retains `chaos.pcap`, `chaos.log`, `chaos-boundary/events.jsonl`,
each stream's log in `chaos-boundary/` and `chaos-boundary-report.json`; CI
uploads them. The host's Python needs `network-sandbox-engine>=3.2.0`.

Every run ends with a seeded fault: a second, short sweep freezes the watchdog
and deletes the table, so nothing repairs it. Its evidence has the same names
with `seeded` for `chaos`. The run fails unless both the sweep's own audit and
the external judgement call it a leak.

Captures may include unrelated guest/Tor traffic and are diagnostic artifacts.

These tests cover the stated synthetic actor, interface and packet shapes.
They do not qualify browsers, physical handover/suspend, every transport,
full startup/rollback/teardown or interfaces outside the observed NIC. See
[DNS/UDP evidence](leak-evidence.md) for the separate steady-session fixture.
