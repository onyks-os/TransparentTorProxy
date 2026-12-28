# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Zero-leak verification of TTP's nftables ruleset, using the Network Sandbox Engine.

TTP's strongest claim is that no cleartext packet escapes to the WAN. This module
is the evidence for it, so it is written to be evidence rather than reassurance.

Why every test runs twice
-------------------------

``assert len(leaks) == 0`` is true when the firewall works. It is *also* true
when the sniffer never started, when the interface name is wrong, when the BPF
filter excludes the traffic, or when the stimulus never left the process. An
assertion that passes for four wrong reasons and one right one is not a test.

So each containment test runs the same stimulus twice:

1. **Positive control** - with the ruleset flushed, the packet MUST be seen on
   the host-side veth. This proves the instrument works, this run, on this
   machine, for this exact traffic.
2. **The assertion** - with TTP's ruleset loaded, the packet must NOT be seen.

A failing control fails the test. "The sniffer saw nothing" can no longer be
mistaken for "the firewall blocked it".

Determinism
-----------

The sandbox installs permanent neighbour entries for the host veth addresses.
Without them the first packet of a run triggers an ARP/NDP resolution and is
dropped by the kernel while it waits - which the sniffer's ``not arp`` filter
hides, making the positive control fail intermittently for a reason that has
nothing to do with the firewall.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import shutil
import socket
import subprocess
import time
from collections.abc import Awaitable, Callable, Generator, Iterator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# The classifier needs neither nse nor root, so it lives outside this module
# and is unit-tested on its own.
from tests.nse_classifier import is_cleartext_leak
from ttp.exceptions import FirewallError

# Import TTP firewall dynamic rule builder
from ttp.firewall import apply_rules, apply_teardown_lockdown, destroy_rules
from ttp.firewall.runner import _apply_table_atomically

# The `nse` extra is optional, so a plain dev install legitimately has no NSE and
# these tests skip. But a *silent* skip is how a suite stops running without
# anyone noticing - and `nse` is a short, generic import name that an unrelated
# PyPI package can shadow, turning "NSE is installed" into an ImportError that
# looks identical to "NSE is absent". `make test-nse` sets TTP_REQUIRE_NSE=1, so
# in the gate a missing or shadowed NSE is a hard error rather than a skip.
REQUIRE_NSE = os.environ.get("TTP_REQUIRE_NSE") == "1"


try:
    import nse
    from nse import (
        UNKNOWN,
        HarvestState,
        InconclusiveError,
        NetnsController,
        PCAPAsserter,
        ProcessIdentity,
        RuleEngine,
        StimulusResult,
        TraceHarvester,
        Window,
        mac_address,
        receivers,
        start_listener,
        stimuli,
    )
    from nse.stimuli import Stimulus

    NSE_IMPORT_ERROR: str | None = None
except ImportError as exc:  # pragma: no cover - environment-dependent
    NSE_IMPORT_ERROR = str(exc)

IS_ROOT = os.geteuid() == 0

#: Below this, the NSE runner could report PASSED having observed nothing and the
#: trace monitor could stop reading mid-run without saying so (< 2.1.0), and a
#: capture could start without listening, drop packets unreported or open
#: unfiltered on a bad filter (< 2.2.0). 2.3.0 adds ``isolated_host``, which the
#: round-trip test needs so the host's own firewall cannot drop its echo. 2.4.0
#: adds the stimuli, probe IDs and receivers every probe here is built on.
#: 2.5.1 adds the window beacons every capture here expects, NAT-aware probe
#: matching and output-path tracing with a canary-proven readiness check (2.5.0
#: never reached PyPI). 2.5.2 stops each load from stacking another copy of
#: NSE's trace rules, and says why a readiness could not be proven. 2.9.0
#: stops reading another packet's verdict as a stimulus's when the kernel reuses
#: its trace id. 3.0.0 declares the public API every import here uses, and
#: ``PCAPAsserter.stop()`` refuses a window its own report calls incomplete
#: or cannot vouch for. 3.1.0 runs NSE's root helper processes in Python's
#: isolated mode and refuses an nft ``include``. 3.2.0 stops dissecting the
#: sandbox's traffic with Scapy in the root capture thread and stops counting
#: a frame the network would not carry as the probe. 3.3.0 refuses a VM image
#: that names other files, and 3.4.0 judges a TCP stream the machine itself answers.
#: 2.6.0 to 2.8.0 and 3.5.0 add only what the VM observers use; one floor is
#: stated for the whole ``nse`` extra (tests/test_nse_version_floor.py). Verdicts from an older engine are not
#: evidence, so refuse to produce them.
MIN_NSE_VERSION = (3, 5, 0)


def _nse_version() -> tuple[int, ...]:
    return tuple(int(part) for part in nse.__version__.split(".")[:3])


if NSE_IMPORT_ERROR is not None:
    message = f"NSE is not importable ({NSE_IMPORT_ERROR}); install `.[nse]`"
    if REQUIRE_NSE:
        raise RuntimeError(
            f"TTP_REQUIRE_NSE=1 but {message}. Refusing to skip the suite that proves the zero-leak claim."
        )
    pytest.skip(message, allow_module_level=True)

if not IS_ROOT:
    if REQUIRE_NSE:
        raise RuntimeError(
            "TTP_REQUIRE_NSE=1 but this process is not root. The NSE ruleset "
            "tests need network namespace privileges; run `sudo -E make test-nse`."
        )
    pytest.skip("NSE ruleset tests must be run as root", allow_module_level=True)

if _nse_version() < MIN_NSE_VERSION:
    raise RuntimeError(
        f"network-sandbox-engine {nse.__version__} is installed, but TTP requires "
        f">= {'.'.join(map(str, MIN_NSE_VERSION))}. Earlier versions could report a "
        f"clean result from an oracle or a capture that observed nothing, which would "
        f"make this suite green against an instrument that was not measuring."
    )

pytestmark = [pytest.mark.nse, pytest.mark.real_binary_lookup]

# Monkey-patch subprocess.run and subprocess.Popen to transparently convert
#   [resolve("ip"), "netns", "exec", <name>, ...]
# into
#   ["nsenter", "--net=/var/run/netns/<name>", ...]
#
# This is required because 'ip netns exec' internally mounts a private sysfs
# inside the target namespace, which Docker blocks even in --privileged mode.
# 'nsenter --net=...' uses setns() directly without any mount side-effects.
_original_subprocess_run = subprocess.run


def _patched_subprocess_run(*args, **kwargs):  # type: ignore[override]
    cmd = args[0] if args else kwargs.get("args")
    if isinstance(cmd, list) and len(cmd) >= 4 and cmd[0] == "ip" and cmd[1] == "netns" and cmd[2] == "exec":
        netns_name = cmd[3]
        new_cmd = ["nsenter", f"--net=/var/run/netns/{netns_name}", *cmd[4:]]
        if args:
            args = (new_cmd, *args[1:])
        else:
            kwargs["args"] = new_cmd
    return _original_subprocess_run(*args, **kwargs)


subprocess.run = _patched_subprocess_run  # type: ignore[assignment]

_original_popen = subprocess.Popen


class _PatchedPopen(_original_popen):  # type: ignore[misc]
    def __init__(self, cmd, *popen_args, **kwargs):
        if isinstance(cmd, list) and len(cmd) >= 4 and cmd[0] == "ip" and cmd[1] == "netns" and cmd[2] == "exec":
            netns_name = cmd[3]
            cmd = ["nsenter", f"--net=/var/run/netns/{netns_name}", *cmd[4:]]
        super().__init__(cmd, *popen_args, **kwargs)


subprocess.Popen = _PatchedPopen  # type: ignore[assignment]


HOST_V4 = "10.0.1.1"
HOST_V6 = "fd00:1::1"
PEER_V4 = "10.0.1.2"
PEER_V6 = "fd00:1::2"

#: The UID the ruleset under test is built around. The teardown lockdown
#: exempts it, so the fixture and the teardown tests must agree on it.
TOR_UID = 110

#: Synthetic resolver identity, distinct from Tor and explicit bypass principals.
RESOLVED_UID = 111

#: Any address outside the veth subnet stands in for "the WAN".
WAN_V4 = "8.8.8.8"
WAN_V6 = "2001:4860:4860::8888"


def _exec_in_ns(ns_name: str, *args: str, check: bool = False) -> subprocess.CompletedProcess:
    """Execute a command inside a network namespace using nsenter (Docker-safe)."""
    cmd = ["nsenter", f"--net=/var/run/netns/{ns_name}", *list(args)]
    return _original_subprocess_run(cmd, capture_output=True, text=True, check=check)


class Probe:
    """One NSE stimulus, the UID that sends it, and every result it produced.

    TTP's ruleset filters locally generated traffic by the owner of the socket
    that sent it, which an injected packet does not have. NSE therefore runs
    each stimulus as a real process with that identity inside the namespace.

    Every run carries a new probe ID: in the payload, the DNS name, or, for a
    bare SYN, the source port NSE binds. A capture that holds several stimuli
    -- a probe and the canary after it -- tells them apart by the packet
    itself, not by a destination they might share with stray traffic.

    The outcome is typed. With TTP's rules loaded, ``refused`` is the firewall
    working. ``could_not_run`` means no packet can have been produced: no
    interpreter, an identity that cannot be applied, a socket that cannot be
    opened. That raises here, where it happens, because the absence that
    follows it would otherwise read as containment.
    """

    def __init__(self, stimulus: Stimulus, uid: int | None = None, *, python: str | None = None) -> None:
        self.stimulus = stimulus
        self.uid = uid
        self.python = python
        self.results: list[StimulusResult] = []

    @property
    def identity(self) -> ProcessIdentity | None:
        # Root keeps every capability (a raw ICMP socket needs CAP_NET_RAW).
        # Any other UID runs with the same GID and no supplementary groups.
        return None if self.uid is None else ProcessIdentity(uid=self.uid, gid=self.uid)

    @property
    def last(self) -> StimulusResult:
        """The result of the most recent run."""
        assert self.results, "the probe has not run yet"
        return self.results[-1]

    async def arun(self, ns) -> StimulusResult:  # type: ignore[no-untyped-def]
        result = await self.stimulus.run(ns, identity=self.identity, python=self.python)
        if result.outcome == "could_not_run":
            raise RuntimeError(f"stimulus could not run inside {ns.name}: {result.describe()}")
        self.results.append(result)
        return result

    def __call__(self, ns, loop) -> StimulusResult:  # type: ignore[no-untyped-def]
        return loop.run_until_complete(self.arun(ns))


def in_sequence(*probes: Probe) -> Callable:
    """Run *probes* one after the other, inside whatever capture is open."""

    def run(ns, loop) -> None:  # type: ignore[no-untyped-def]
        for probe in probes:
            probe(ns, loop)

    return run


# ---------------------------------------------------------------------------
# Stimuli — each is a packet TTP promises never leaves the machine in cleartext
# ---------------------------------------------------------------------------


def udp_to(host: str, port: int, uid: int | None = None) -> Probe:
    """A UDP datagram to *host*:*port*. Does not wait for a reply."""
    return Probe(stimuli.udp(host, port), uid)


def tcp_to(host: str, port: int, uid: int | None = None) -> Probe:
    """A TCP connection attempt to *host*:*port* (the SYN is what matters)."""
    return Probe(stimuli.tcp_connect(host, port, timeout=0.5), uid)


def icmp_to(host: str) -> Probe:
    """An ICMP or ICMPv6 echo request, i.e. traffic Tor cannot carry at all.

    Sent by root over a raw socket, which NSE builds itself: an earlier version
    of this probe shelled out to ``ping``, which the Debian test image does not
    ship, and the failure surfaced only as a positive control that saw nothing.
    A socket that cannot be opened is now ``could_not_run``, which ``Probe``
    raises.
    """
    return Probe(stimuli.icmp_echo(host))


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _capture_ttp_ruleset(
    *, disable_ipv6: bool = False, lan_bypass: bool = True, allow_root: bool = False, bypass: bool = True
) -> str:
    """TTP's real ruleset, captured from the builder rather than hand-written."""
    with (
        patch("ttp.firewall.runner._run_nft"),
        patch("ttp.firewall.runner._run_nft_string") as mock_run_nft_string,
        patch("ttp.firewall.runner.pwd.getpwnam") as mock_getpwnam,
    ):

        def lookup_user(name: str) -> MagicMock:
            if name == "debian-tor":
                return MagicMock(pw_uid=TOR_UID)
            if name in ("systemd-resolve", "systemd-resolved"):
                return MagicMock(pw_uid=RESOLVED_UID)
            raise KeyError(name)

        mock_getpwnam.side_effect = lookup_user
        apply_rules(
            tor_user="debian-tor",
            transport_port=9041,
            dns_port=9054,
            allow_root=allow_root,
            lan_bypass=lan_bypass,
            bypass_uids=[1000] if bypass else None,
            bypass_gids=[1000] if bypass else None,
            disable_ipv6=disable_ipv6,
        )
        return mock_run_nft_string.call_args[0][0]


@pytest.fixture
def ttp_ruleset() -> str:
    """Capture the production generator with separate Tor and resolver identities."""
    return _capture_ttp_ruleset()


@pytest.fixture
def resolved_ruleset() -> str:
    """Enable both families explicitly; sandbox capability is checked separately."""
    with patch("ttp.tor_detect.is_ipv6_supported", return_value=True):
        return _capture_ttp_ruleset()


@pytest.fixture
def ns_sandbox() -> Iterator[tuple[object, asyncio.AbstractEventLoop]]:
    """An isolated namespace with default routes and pre-resolved neighbours."""
    controller = NetnsController()
    loop = asyncio.new_event_loop()

    ctx = controller.create_namespace(
        "nse_ttp_rules",
        host_ip=[f"{HOST_V4}/24", f"{HOST_V6}/64"],
        peer_ip=[f"{PEER_V4}/24", f"{PEER_V6}/64"],
    )
    ns = loop.run_until_complete(ctx.__aenter__())

    try:
        # Let the veth carrier come up before configuring routes on it.
        time.sleep(0.5)
        _configure_namespace(ns)
        _reload_scapy_interfaces()
        yield ns, loop
    finally:
        loop.run_until_complete(ctx.__aexit__(None, None, None))
        loop.close()


@pytest.fixture
def isolated_host_sandbox() -> Iterator[tuple[object, asyncio.AbstractEventLoop]]:
    """Like ``ns_sandbox``, but the host end of the veth lives in a namespace of its own.

    Traffic to ``HOST_V4`` then never crosses this machine's firewall, so a
    server there answers whatever firewalld's default zone would have dropped.
    """
    controller = NetnsController()
    loop = asyncio.new_event_loop()

    ctx = controller.create_namespace(
        "nse_ttp_iso",
        host_ip=[f"{HOST_V4}/24", f"{HOST_V6}/64"],
        peer_ip=[f"{PEER_V4}/24", f"{PEER_V6}/64"],
        isolated_host=True,
    )
    ns = loop.run_until_complete(ctx.__aenter__())

    try:
        time.sleep(0.5)
        _configure_namespace(ns)
        yield ns, loop
    finally:
        loop.run_until_complete(ctx.__aexit__(None, None, None))
        loop.close()


def _configure_namespace(ns) -> None:  # type: ignore[no-untyped-def]
    """Default routes plus permanent neighbour entries, so no packet waits on ARP."""
    host_mac = mac_address(ns.ext_iface, ns.ext_netns, use_nsenter=True)

    # Permanent neighbour entries. Without them the kernel holds the first packet
    # of each stimulus while it resolves the gateway, and the positive control
    # sees nothing for a reason unrelated to the firewall.
    for addr, family in ((HOST_V4, "-4"), (HOST_V6, "-6")):
        _exec_in_ns(
            ns.name,
            "ip",
            family,
            "neigh",
            "replace",
            addr,
            "lladdr",
            host_mac,
            "nud",
            "permanent",
            "dev",
            ns.peer_iface,
        )

    result = _exec_in_ns(ns.name, "ip", "route", "replace", "default", "via", HOST_V4, "dev", ns.peer_iface)
    if result.returncode != 0:
        raise RuntimeError(f"IPv4 default route setup failed: {result.stderr!r}")

    # IPv6 is best-effort: a runner without IPv6 must not fail the IPv4 tests.
    _exec_in_ns(ns.name, "ip", "-6", "route", "replace", "default", "via", HOST_V6, "dev", ns.peer_iface)


def _reload_scapy_interfaces() -> None:
    """Make Scapy notice the veth that appeared after it was imported."""
    import scapy.all as scapy

    scapy.conf.ifaces.reload()
    scapy.conf.route.resync()


def has_ipv6(ns) -> bool:  # type: ignore[no-untyped-def]
    """True when the namespace has a usable IPv6 default route."""
    result = _exec_in_ns(ns.name, "ip", "-6", "route", "show", "default")
    return result.returncode == 0 and bool(result.stdout.strip())


# ---------------------------------------------------------------------------
# The instrument
# ---------------------------------------------------------------------------


#: The canary is UDP to the veth peer from a bypassed UID: traffic TTP is
#: configured to permit, so it is not itself a leak, and ``is_cleartext_leak``
#: already excludes 10.0.1.* so it cannot be miscounted as one.
CANARY_PORT = 9999


def canary_stimulus() -> Probe:
    """The stimulus whose arrival proves the capture window was open."""
    return udp_to(HOST_V4, CANARY_PORT, uid=1000)


def observe(ns, loop, stimulus, settle: float = 0.4, iface: str | None = None) -> list:  # type: ignore[no-untyped-def]
    """Run *stimulus* with the sniffer armed on the host veth; return what it saw.

    *iface* moves the capture off the veth. Only the blind-instrument tests use
    it, to prove that a capture looking at the wrong place fails visibly.

    Every window ends with a beacon: an Ethernet frame (EtherType 0x88B5) that
    the sandbox sends from its end of the veth after the stimulus. No IP rule
    touches it, so it needs no exemption from the policy under test, and a
    capture that missed it -- attached late, watching the wrong link -- reports
    an incomplete window, which ``finish_capture`` refuses.
    """
    asserter = PCAPAsserter(iface=iface or ns.ext_iface, netns=ns.ext_netns)
    # start() returns once the kernel socket is bound and filtering.
    loop.run_until_complete(asserter.start())
    try:
        stimulus(ns, loop)
        loop.run_until_complete(asyncio.sleep(settle))
        # Sent by the sandbox and expected here, rather than via mark(): mark()
        # refuses a capture on a non-Ethernet link, and the blind-instrument
        # tests deliberately capture on one.
        asserter.expect(loop.run_until_complete(ns.beacon("window-end")))
        loop.run_until_complete(asyncio.sleep(0.1))
    except BaseException:
        # A stimulus that could not run must not leave a sniffer behind.
        with contextlib.suppress(Exception):
            loop.run_until_complete(asserter.stop())
        raise
    return finish_capture(asserter, loop)


def finish_capture(asserter, loop) -> list:  # type: ignore[no-untyped-def]
    """Stop *asserter*; refuse a capture that cannot vouch for its window.

    ``stop()`` raises ``CaptureError`` for an unhealthy instrument. Kernel drops
    are only reported, and a dropped packet reads exactly like a contained one,
    so an incomplete window fails here, as does a window whose closing beacon
    never arrived. ``None`` means the kernel counters were unavailable; the
    beacon, the canaries and the positive controls still cover that case.
    """
    report = loop.run_until_complete(asserter.stop_report())
    packets = loop.run_until_complete(asserter.stop())
    assert not report.beacons_missing, (
        f"HARNESS FAILED: the capture on {report.iface} never saw the beacon the "
        f"sandbox sent after the stimulus ({report.beacons_missing}); it was not "
        f"watching the sandbox's link, so an absence in it would mean nothing."
    )
    assert report.window_complete is not False, (
        f"HARNESS FAILED: the capture on {report.iface} was incomplete "
        f"(kernel drops {report.kernel_drops}, limits {report.limits_reached}); "
        f"an absence in it would mean nothing."
    )
    return packets


def contained_window(ns, loop, probe: Probe, description: str, settle: float = 0.4, iface: str | None = None) -> Window:  # type: ignore[no-untyped-def]
    """Synchronous form of :func:`observe_contained`, on the sandbox's event loop."""
    return loop.run_until_complete(observe_contained(ns, probe, description, settle=settle, iface=iface))


async def observe_contained(
    ns, probe: Probe, description: str, *, settle: float = 0.4, iface: str | None = None
) -> Window:  # type: ignore[no-untyped-def]
    """Fire *probe*, then the canary, in **one** capture window judged by NSE (#252).

    The verdict is NSE's guarded one (``stimuli.observe_window``), not a reading
    of the raw packets. A probe absence is ``False`` only when the capture was
    healthy, its window is known complete (drop counters read, no limit, no
    loss) and the canary sent after the probe was seen on the wire; otherwise
    it is ``UNKNOWN``, which raises ``InconclusiveError`` when used as a truth
    value, so no assertion can pass on it.

    The canary closes the gap a positive control leaves: the control in
    ``assert_contained`` runs in its own capture, so it proves the instrument
    worked a moment ago, not across this window. A sniffer watching the wrong
    link, or one that stopped, misses the canary. It is matched by its own probe
    ID, so other traffic to the same address and port cannot stand in for it.

    Here the window must be vouched for: a canary not seen, an incomplete
    window, a probe that could not run or a contradiction between the facts
    fails as ``HARNESS FAILED`` before any absence is read.
    """
    canary = canary_stimulus()
    window: Window = await stimuli.observe_window(
        ns,
        [probe.stimulus],
        identity=probe.identity,
        python=probe.python,
        iface=iface,
        settle=settle,
        canary=canary.stimulus,
        canary_identity=canary.identity,
    )
    seen = window.observations[0]
    if seen.result.outcome == "could_not_run":
        raise RuntimeError(f"stimulus could not run inside {ns.name}: {seen.result.describe()}")
    probe.results.append(seen.result)
    assert window.canary is not None and window.canary.on_wire is True, (
        f"HARNESS FAILED for {description}: the canary ({HOST_V4}:{CANARY_PORT} "
        f"from a bypassed UID, which TTP is configured to permit) was not "
        f"observed in the same capture as the assertion. "
        f"{window.canary.describe() if window.canary else 'no canary ran'}. The sniffer "
        f"was not measuring during this window, so an absence in it would mean nothing."
    )
    assert seen.on_wire is not UNKNOWN and not seen.contradictions(), (
        f"HARNESS FAILED for {description}: NSE does not vouch for this window: {seen.describe()}"
    )
    return window


def observe_with_canary(
    ns, loop, stimulus: Probe, description: str, settle: float = 0.4, iface: str | None = None
) -> list:  # type: ignore[no-untyped-def]
    """The packets of a :func:`contained_window` that NSE vouches for, for checks beyond the probe's own absence."""
    return list(contained_window(ns, loop, stimulus, description, settle, iface).packets)


def observe_trace(ns, loop, stimulus: Probe, settle: float = 1.0):  # type: ignore[no-untyped-def]
    """Run *stimulus* under ``nft monitor trace`` and return what the kernel said.

    Every other assertion in this file is about an **absence**: no cleartext
    packet appeared on the wire. An absence has many causes, and the canary
    only proves the *instrument* was working -- not *which rule* acted. A trace
    names the rule, so "the packet was DNAT'd to Tor's DNSPort" replaces
    "nothing showed up".

    Returns ``(readiness, terminal_state, events)``. ``readiness`` is NSE's
    proof that the monitor was subscribed to the kernel before the stimulus
    ran: the canary was sent until its own trace came back. ``wait_ready``
    alone only proves this process is reading. The canary's traces are
    removed, so the events returned are the stimulus's own.

    The rules must have been loaded with ``_engine()``, which adds NSE's
    output-hook trace chain: a packet a process generates never crosses the
    prerouting chain NSE traces by default, and without it no TTP rule would
    ever appear.
    """
    harvester = TraceHarvester()
    events: list = []
    canary = canary_stimulus()

    async def _run():  # type: ignore[no-untyped-def]
        queue: asyncio.Queue = asyncio.Queue()
        await harvester.start(
            netns_name=ns.name,
            queue=queue,
            timeout=20.0,
            use_nsenter=True,
            on_event=events.append,
        )
        try:
            await harvester.wait_ready(timeout=2.0)
            readiness = await stimuli.trace_ready(harvester, ns, canary.stimulus, identity=canary.identity)
            harvester.extend_deadline(10.0)
            await stimulus.arun(ns)
            await asyncio.sleep(settle)
        finally:
            state = await harvester.aclose()
        return readiness, state

    readiness, state = loop.run_until_complete(_run())
    # NSE 2.9.0: a packet that reused a canary's trace id is dropped with the
    # canary's traces, so the absence read below would not be evidence.
    shared = readiness.shared(events)
    assert not shared, "HARNESS FAILED: " + "; ".join(shared)
    return readiness, state, readiness.without(events)


def assert_trace_usable(readiness, state, description: str) -> None:  # type: ignore[no-untyped-def]
    """Refuse to read a trace that the harvester cannot vouch for."""
    assert readiness.ready, (
        f"HARNESS FAILED for {description}: {readiness.describe()}. `nft monitor "
        f"trace` was not shown to be attached to the kernel, so the absence of a "
        f"match below would mean nothing."
    )
    assert state in (HarvestState.CLEAN_EOF, HarvestState.STOPPED), (
        f"HARNESS FAILED for {description}: the trace monitor ended in state "
        f"{state!r} rather than a clean stop, so the event stream is truncated "
        f"and a missing match cannot be distinguished from a lost one."
    )


def _engine():
    """
    A RuleEngine that enters the namespace with ``nsenter``, not ``ip netns exec``.

    They differ in a way that matters here. ``ip netns exec`` unshares the mount
    namespace and remounts ``/sys`` so that ``/sys/class/net`` reflects the new
    namespace - which detaches every submount underneath it, ``/sys/fs/cgroup``
    included. TTP's ruleset carries

        socket cgroupv2 level 2 "ttp.slice/ttp-bypass.slice" accept

    and nftables resolves that path at load time, so under ``ip netns exec`` the
    whole ruleset is rejected with "cgroupv2 path fails: No such file or
    directory" - not because the rule is wrong, but because the loader cannot
    see the cgroup hierarchy any more.

    ``nsenter --net`` changes only the network namespace, leaving mounts alone,
    which is also how TTP itself loads these rules in production.

    ``trace_output=True`` also installs NSE's output-hook trace chain, so
    ``observe_trace`` can see the rules a process's own packets meet. It sets
    the trace flag and nothing else: no verdict changes.
    """
    return RuleEngine(use_nsenter=True, trace_output=True)


def assert_contained(ns, loop, ruleset: str, probe: Probe, description: str, iface: str | None = None) -> None:  # type: ignore[no-untyped-def]
    """
    Assert that TTP contains *probe*, having first proved the test can see it.

    Step 1 flushes the ruleset and requires NSE to report this run's packet --
    matched by its probe ID -- on the wire, and the classifier to call it a
    leak. If either fails, the harness is not measuring and the zero-leak
    assertion in step 2 would pass for the wrong reason, so the test fails
    there instead.

    Step 2 is NSE's guarded verdict (#252): ``on_wire is False`` in a window
    NSE vouches for (:func:`contained_window`). ``UNKNOWN`` is not containment.
    """
    engine = _engine()

    engine.flush(ns.name)
    control = loop.run_until_complete(
        stimuli.observe(ns, probe.stimulus, identity=probe.identity, python=probe.python, iface=iface)
    )
    if control.result.outcome == "could_not_run":
        raise RuntimeError(f"stimulus could not run inside {ns.name}: {control.result.describe()}")
    probe.results.append(control.result)
    assert control.on_wire is True and not control.contradictions(), (
        f"POSITIVE CONTROL FAILED for {description}: with the firewall flushed, NSE "
        f"did not see the probe on {iface or ns.ext_iface}: {control.describe()}. "
        f"The instrument is not measuring, so the zero-leak assertion below would "
        f"pass for the wrong reason. Fix the harness before trusting any result "
        f"in this file."
    )
    assert all(is_cleartext_leak(p) for p in control.requests), (
        f"CLASSIFIER FAILED for {description}: the control's own packet is not "
        f"classified as a leak ({[p.summary() for p in control.requests]}), so the "
        f"leak scan below would be blind to the very traffic it is about."
    )

    engine.load(ruleset, ns.name)
    window = contained_window(ns, loop, probe, description, iface=iface)
    seen = window.observations[0]

    # The probe by its ID, and anything else the classifier calls a leak: a
    # rewritten or fragmented copy of the probe would not carry a matching
    # destination, and a leak of any shape fails the claim.
    leaks = [p.summary() for p in window.packets if is_cleartext_leak(p)]
    assert seen.on_wire is False and not leaks, (
        f"{description} LEAKED to the WAN despite TTP's ruleset: "
        f"probe {[p.summary() for p in seen.requests]}, cleartext {leaks}. {seen.describe()}."
    )


# ---------------------------------------------------------------------------
# Containment tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("destination", ["10.192.0.7", "fc00::7"])
@pytest.mark.parametrize("protocol", ["tcp", "udp"])
def test_virtual_destinations_override_lan_with_targeted_mutation(ns_sandbox, resolved_ruleset, destination, protocol):
    """Synthetic addresses are handoffs, not LAN; removing only the fix leaks."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    ns, loop = ns_sandbox
    stimulus = (tcp_to if protocol == "tcp" else udp_to)(destination, 19302, uid=65534)

    def seen(packets):
        network, transport = (IPv6 if ":" in destination else IP), (TCP if protocol == "tcp" else UDP)
        return [
            packet
            for packet in packets
            if network in packet
            and transport in packet
            and packet[network].dst == destination
            and packet[transport].dport == 19302
        ]

    engine = RuleEngine(use_nsenter=True)
    _exec_in_ns(ns.name, "nft", "flush", "ruleset", check=True)
    assert seen(observe(ns, loop, stimulus)), "Positive control could not observe the exact synthetic destination"
    engine.load(resolved_ruleset, ns.name)
    captured = observe_with_canary(ns, loop, stimulus, f"{protocol} to {destination}")
    assert not seen(captured), "Tor virtual destination escaped through LAN bypass"
    mutant = "\n".join(line for line in resolved_ruleset.splitlines() if 'comment "ttp automap ' not in line)
    assert mutant != resolved_ruleset.rstrip("\n")
    _exec_in_ns(ns.name, "nft", "flush", "ruleset", check=True)
    engine.load(mutant, ns.name)
    assert seen(observe(ns, loop, stimulus)), "Targeted regression was not detected"


@pytest.mark.parametrize("destination", ["10.0.2.7", "fd00:2::7"])
def test_ordinary_lan_outside_virtual_reservations_remains_available(ns_sandbox, resolved_ruleset, destination):
    """Reserving Tor mappings must not reserve all private IPv4 or all ULA."""
    from scapy.layers.inet import IP, UDP
    from scapy.layers.inet6 import IPv6

    ns, loop = ns_sandbox
    RuleEngine(use_nsenter=True).load(resolved_ruleset, ns.name)
    packets = observe(ns, loop, udp_to(destination, 19302, uid=65534))
    network = IPv6 if ":" in destination else IP
    assert any(
        network in packet and UDP in packet and packet[network].dst == destination and packet[UDP].dport == 19302
        for packet in packets
    )


def test_dns_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """Plain DNS must be redirected to Tor's DNSPort, never reaching the WAN."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, udp_to(WAN_V4, 53), "UDP DNS to 8.8.8.8:53")


def test_dns_over_tcp_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """TCP/53 is a DNS path too, and the ruleset redirects it separately."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, tcp_to(WAN_V4, 53), "TCP DNS to 8.8.8.8:53")


def test_tcp_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """Ordinary web traffic must be redirected to Tor's TransPort."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, tcp_to(WAN_V4, 80), "TCP to 8.8.8.8:80")


def test_dot_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """DNS-over-TLS on 853 is rejected outright rather than proxied."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, tcp_to(WAN_V4, 853), "DoT to 8.8.8.8:853")


def test_quic_doh_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """
    QUIC DoH is the gap NAT cannot close: UDP/443 is not redirected to Tor, so
    the reject rule in filter_out is the only thing stopping it. 8.8.8.8 is in
    the ruleset's DoH address set.
    """
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, udp_to(WAN_V4, 443), "QUIC DoH to 8.8.8.8:443")


def test_icmp_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """Tor cannot carry ICMP, so it must be rejected rather than passed through."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, icmp_to(WAN_V4), "ICMP echo to 8.8.8.8")


def test_arbitrary_udp_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """The catch-all reject: UDP that is neither DNS nor QUiC DoH still must not leave."""
    ns, loop = ns_sandbox
    assert_contained(ns, loop, ttp_ruleset, udp_to(WAN_V4, 4242), "UDP to 8.8.8.8:4242")


def test_ipv6_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """IPv6 is the classic leak path when a proxy only reasons about IPv4."""
    ns, loop = ns_sandbox
    if not has_ipv6(ns):
        pytest.skip("no IPv6 default route in this sandbox")
    assert_contained(ns, loop, ttp_ruleset, tcp_to(WAN_V6, 80), "IPv6 TCP to the WAN")


def test_routable_icmpv6_is_not_allowed_to_escape(ns_sandbox, ttp_ruleset) -> None:
    """An ICMPv6 echo to a global address: the leak class #35 says is untested.

    The sniffer's BPF default excluded *all* of ICMPv6 through nse 2.1.1, so a
    routable echo never reached userspace to be classified. nse 2.1.2 narrowed
    the exclusion to Neighbour Discovery (types 133-137), which is why it is
    the floor; `tests/test_nse_classifier.py` asserts that the classifier calls
    such an echo a leak once it arrives.

    The positive control is what caught this: on 2.1.1 the echo left the
    socket and was never captured, so the test failed rather than asserting
    containment of a packet it could not see. The probe's outcome is quoted
    in the control's message, so if it fails again the control names which it
    is: a raw send the kernel refused, or a packet that left the socket and was
    lost before the capture.
    """
    ns, loop = ns_sandbox
    if not has_ipv6(ns):
        pytest.skip("no IPv6 default route in this sandbox")
    assert_contained(ns, loop, ttp_ruleset, icmp_to(WAN_V6), "ICMPv6 echo to the WAN")


# ---------------------------------------------------------------------------
# Attribution: which rule acted, not merely that nothing escaped
# ---------------------------------------------------------------------------


def _matched_rules(events) -> list[str]:  # type: ignore[no-untyped-def]
    """Rule texts from the trace, in the order the kernel reported them."""
    return [e.rule_text for e in events if e.type == "match" and e.rule_text and "nftrace" not in e.rule_text]


def test_dns_is_attributed_to_the_redirect_rule(ns_sandbox, ttp_ruleset) -> None:
    """The DNS query must be seen being DNAT'd, not merely seen not escaping.

    "No cleartext packet on the wire" is also what a missing route, a downed
    interface or a dropped packet look like. The trace says the redirect is
    what acted.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)

    ready, state, events = observe_trace(ns, loop, udp_to(WAN_V4, 53))
    assert_trace_usable(ready, state, "UDP DNS to 8.8.8.8:53")

    matched = _matched_rules(events)
    assert any("dnat" in text and "9054" in text for text in matched), (
        f"the DNS query was not attributed to the DNSPort redirect. Rules that matched: {matched or 'none'}"
    )


def test_tcp_is_attributed_to_the_transport_redirect(ns_sandbox, ttp_ruleset) -> None:
    """Ordinary web traffic must be seen entering Tor's TransPort."""
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)

    ready, state, events = observe_trace(ns, loop, tcp_to(WAN_V4, 80))
    assert_trace_usable(ready, state, "TCP to 8.8.8.8:80")

    matched = _matched_rules(events)
    assert any("dnat" in text and "9041" in text for text in matched), (
        f"the TCP connection was not attributed to the TransPort redirect. Rules that matched: {matched or 'none'}"
    )


def test_icmp_is_attributed_to_a_reject(ns_sandbox, ttp_ruleset) -> None:
    """Tor cannot carry ICMP, so the guillotine is what should stop it.

    This is the case where attribution matters most: an ICMP echo produces no
    redirect and no accept, so "nothing on the wire" is indistinguishable from
    "the stimulus never ran" -- which is the failure `icmp_to` hit once before,
    when it shelled out to a `ping` binary the test image did not ship.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)

    ready, state, events = observe_trace(ns, loop, icmp_to(WAN_V4))
    assert_trace_usable(ready, state, "ICMP echo to 8.8.8.8")

    # The rule text, not the verdict field: nft reports a reject by naming the
    # rule that matched, and leaves `verdict` as CONTINUE/ACCEPT/DROP for the
    # chain traversal around it.
    #
    # Two accepted forms, because the catch-all carries a named counter since
    # the counters landed and an exact match on "reject" broke the moment it
    # did. `cleartext_rejected` names that one rule and nothing else: the DoT
    # and DoH rejects carry `dot_rejected` and `doh_rejected`, so neither can
    # satisfy this assertion in the catch-all's place.
    matched = _matched_rules(events)
    assert any(text.strip() == "reject" or "cleartext_rejected" in text for text in matched), (
        f"the ICMP echo was not attributed to the catch-all reject. Rules that matched: {matched or 'none'}"
    )


# ---------------------------------------------------------------------------
# Competing rulesets
#
# Every other test here runs against a pristine nftables state: a fresh
# namespace with TTP's table and nothing else. No real machine looks like that
# -- a Fedora host has firewalld, an Ubuntu one ufw, anything with containers
# has Docker's chains -- and they all install base chains into the same hooks.
#
# #29 states the threat as "a competing chain at a lower priority number runs
# first and can accept a packet before TTP's chain ever sees it". These tests
# are what decides whether that is true. In nftables a verdict of `accept` is
# scoped to the chain that issued it: the packet continues to the next base
# chain at the same hook, and only `drop` is terminal across the hook. If that
# holds, a foreign `accept` cannot bypass TTP and the threat is narrower than
# stated. If it does not hold, these fail and the bypass is real.
#
# The hand-written fixtures are deliberately accept-only. A foreign ruleset that
# dropped would break the positive control and the canary, and the failure
# would read as a broken harness rather than as the answer to the question.
#
# The `_like` entries are shapes, written from what the tool is known to
# install; the others are captured from the tool itself and loaded verbatim
# from tests/competing_rulesets/, whose headers say how. A shape tests the
# mechanism the author had in mind; a capture also tests the ones they did not.
# ---------------------------------------------------------------------------

_CAPTURED_RULESETS = Path(__file__).parent / "competing_rulesets"

COMPETING_RULESETS = {
    # The direct form of the claim: an output base chain evaluated *before*
    # TTP's filter_out (priority filter = 0), accepting unconditionally.
    "accept_all_at_lower_priority": """
    table inet competitor {
        chain out {
            type filter hook output priority -300; policy accept;
            counter accept
        }
    }
    """,
    # Docker's shape: its own nat table with prerouting and output chains at
    # the standard dstnat priority (-100), after TTP's output redirect (-150).
    "docker_like": """
    table ip docker_like {
        chain prerouting {
            type nat hook prerouting priority dstnat; policy accept;
            fib daddr type local counter accept
        }
        chain output {
            # Use the numeric dstnat priority: older nft rejects the symbolic
            # name in this hook even though the numeric priority is valid.
            type nat hook output priority -100; policy accept;
            ip daddr != 127.0.0.0/8 fib daddr type local counter accept
        }
        chain postrouting {
            type nat hook postrouting priority srcnat; policy accept;
            counter accept
        }
    }
    """,
    # ufw's shape: an inet filter table with its own output chain at
    # the standard filter priority, i.e. the same one TTP uses.
    "ufw_like": """
    table inet ufw_like {
        chain output {
            type filter hook output priority filter; policy accept;
            counter accept
        }
    }
    """,
    "firewalld_2_4_4": (_CAPTURED_RULESETS / "firewalld-2.4.4.nft").read_text(),
    "wg_quick_full_tunnel": (_CAPTURED_RULESETS / "wg-quick-1.0.20260223.nft").read_text(),
}


def _required_nft(ruleset: str) -> tuple[int, ...] | None:
    """The nftables version a captured fixture declares it needs, if any."""
    match = re.search(r"^# Requires: nftables >= (\d+)\.(\d+)\.(\d+)$", ruleset, re.MULTILINE)
    return tuple(int(part) for part in match.groups()) if match else None


def _nft_version(ns_name: str) -> tuple[int, ...]:
    """The nftables version that will parse the fixture. Unreadable is an error, not a skip."""
    out = _exec_in_ns(ns_name, "nft", "--version").stdout
    match = re.search(r"v(\d+)\.(\d+)\.(\d+)", out)
    if match is None:
        raise RuntimeError(f"cannot read the nftables version from {out!r}")
    return tuple(int(part) for part in match.groups())


@pytest.mark.parametrize("competitor", sorted(COMPETING_RULESETS))
def test_containment_holds_alongside_a_competing_ruleset(ns_sandbox, ttp_ruleset, competitor: str) -> None:
    """TTP must still contain cleartext with someone else's rules loaded too.

    The zero-leak claim is made about hosts, and hosts have other firewalls.
    Asserting it only against a pristine table makes the claim narrower than
    the README's, in a way no test name reveals.
    """
    ns, loop = ns_sandbox
    engine = _engine()

    # A capture is written in the syntax of the nftables that produced it, and
    # an older nft cannot parse it. That is a limit of this runner, not a
    # verdict on TTP, so it is a skip that names both versions.
    required = _required_nft(COMPETING_RULESETS[competitor])
    if required is not None and _nft_version(ns.name) < required:
        pytest.skip(
            f"the '{competitor}' capture needs nftables >= {'.'.join(map(str, required))}; "
            f"this runner has {'.'.join(map(str, _nft_version(ns.name)))}"
        )

    engine.flush(ns.name)
    control = observe(ns, loop, udp_to(WAN_V4, 53))
    assert [p for p in control if is_cleartext_leak(p)], (
        f"POSITIVE CONTROL FAILED for {competitor}: with everything flushed the "
        f"sniffer saw no cleartext packet, so the assertion below would pass "
        f"for the wrong reason."
    )

    # Foreign rules first, TTP's second: the order an operator's host produces.
    engine.load(COMPETING_RULESETS[competitor], ns.name)
    engine.load(ttp_ruleset, ns.name)

    # A competitor that is not there proves nothing: an empty fixture, or a
    # table that went away with the process that loaded it, would leave TTP
    # alone and the assertion below would pass for that reason.
    declared = set(re.findall(r"^\s*table (\w+) ([\w-]+)", COMPETING_RULESETS[competitor], re.MULTILINE))
    listed = set(
        re.findall(r"^table (\w+) ([\w-]+)", _exec_in_ns(ns.name, "nft", "list", "tables").stdout, re.MULTILINE)
    )
    assert declared, f"the '{competitor}' fixture declares no table"
    assert declared <= listed, (
        f"HARNESS FAILED for {competitor}: tables {sorted(declared - listed)} were "
        f"loaded but are not in the ruleset alongside TTP's (present: {sorted(listed)})."
    )

    observed = observe_with_canary(ns, loop, udp_to(WAN_V4, 53), competitor)

    leaks = [p.summary() for p in observed if is_cleartext_leak(p)]
    assert not leaks, (
        f"DNS escaped to the WAN with the '{competitor}' ruleset loaded "
        f"alongside TTP's: {leaks}. A foreign base chain changed the outcome, "
        f"so TTP's containment is conditional on being the only firewall."
    )


# The one competitor that is not accept-only. `accept` is chain-scoped, but NAT
# is not: the first nat chain to bind a connection ends NAT evaluation for it,
# so a foreign chain that DNATs ahead of TTP's `nat output` (priority -150; the
# kernel accepts nat chains down to -199) means TTP's DNS redirect never runs.
# Rewriting to the gateway makes it a LAN resolver, which is the case that
# matters: filter_out's LAN bypass would accept it, and `is_cleartext_leak`
# excludes 10.0.1.* by design, so the competing-ruleset test above could not
# see this leak even if it loaded this fixture.
FOREIGN_DNS_DNAT_AHEAD_OF_TTP = f"""
table ip foreign_dns_dnat {{
    chain output {{
        type nat hook output priority -175; policy accept;
        meta l4proto {{ tcp, udp }} th dport 53 counter dnat to {HOST_V4}:53
    }}
}}
"""


def _probe_rewritten_to(probe: Probe, packets, address: str) -> list:  # type: ignore[no-untyped-def]
    """*probe*'s own packets, matched by probe ID after a DNAT, that went to *address*."""
    from scapy.layers.inet import IP
    from scapy.layers.inet6 import IPv6

    layer = IPv6 if ":" in address else IP
    return [
        p for p in stimuli.requests_in(probe.last, packets, nat=True) if p.haslayer(layer) and p[layer].dst == address
    ]


def _dns_to_lan_resolver(packets) -> list[str]:  # type: ignore[no-untyped-def]
    """Port-53 packets addressed to the gateway, i.e. DNS that reached a LAN resolver."""
    from scapy.layers.inet import IP, TCP, UDP

    return [
        p.summary()
        for p in packets
        if p.haslayer(IP) and p[IP].dst == HOST_V4 and any(p.haslayer(L) and p[L].dport == 53 for L in (UDP, TCP))
    ]


def test_a_foreign_dnat_ahead_of_ttp_cannot_carry_dns_to_a_lan_resolver(ns_sandbox, ttp_ruleset) -> None:
    """#29's remaining risk: a nat chain that rewrites DNS before TTP's redirect sees it."""
    ns, loop = ns_sandbox
    engine = _engine()

    # Positive control: the foreign DNAT alone must put the query on the wire to
    # the gateway, or "nothing reached the LAN resolver" below proves nothing.
    engine.flush(ns.name)
    engine.load(FOREIGN_DNS_DNAT_AHEAD_OF_TTP, ns.name)
    probe = udp_to(WAN_V4, 53)
    control = _probe_rewritten_to(probe, observe(ns, loop, probe), HOST_V4)
    assert control, (
        f"POSITIVE CONTROL FAILED: with only the foreign DNAT loaded, no DNS "
        f"reached {HOST_V4}:53. The probe reported: {probe.last.describe()}."
    )

    engine.load(ttp_ruleset, ns.name)
    observed = observe_with_canary(ns, loop, udp_to(WAN_V4, 53), "DNS behind a foreign DNAT")

    escaped = _dns_to_lan_resolver(observed) + [p.summary() for p in observed if is_cleartext_leak(p)]
    assert not escaped, (
        f"DNS left in cleartext with a foreign DNAT ahead of TTP's nat output: "
        f"{escaped}. TTP's redirect was pre-empted and filter_out let the "
        f"rewritten query through."
    )


# ---------------------------------------------------------------------------
# systemd-resolved: exercise the UID-specific drop, not another DNS safeguard.
# No real resolver service or host account is needed: socket ownership is numeric.
# ---------------------------------------------------------------------------


def _resolved_drop_rule(ipv6: bool) -> str:
    family, loopback = ("ip6", "::1") if ipv6 else ("ip", "127.0.0.1")
    return f"meta skuid {RESOLVED_UID} {family} daddr != {loopback} drop"


def _without_resolved_drop(ruleset: str, ipv6: bool) -> str:
    """Mutate only the tested family's resolver rule, leaving other defenses intact."""
    rule = _resolved_drop_rule(ipv6)
    assert ruleset.count(rule) == 1, f"Expected exactly one resolver rule: {rule}"
    return ruleset.replace(rule, "")


def _resolved_nat(ipv6: bool, port: int) -> str:
    """A competing NAT binding sends the stimulus to the LAN before TTP's NAT.

    Non-DNS TCP also needs this binding: otherwise TTP would redirect it to
    TransPort and the resolver's dedicated drop would never be exercised.
    """
    family = "ip6" if ipv6 else "ip"
    target = f"[{HOST_V6}]:{port}" if ipv6 else f"{HOST_V4}:{port}"
    return f"""
    table {family} resolved_competing_nat {{
        chain output {{
            type nat hook output priority -175; policy accept;
            meta l4proto {{ tcp, udp }} th dport {port} dnat to {target}
        }}
    }}
    """


def _resolved_packets(packets, ipv6: bool, port: int) -> list[str]:  # type: ignore[no-untyped-def]
    """Select the actual LAN destination, which the WAN classifier excludes."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    layer, target = (IPv6, HOST_V6) if ipv6 else (IP, HOST_V4)
    return [
        packet.summary()
        for packet in packets
        if packet.haslayer(layer)
        and packet[layer].dst == target
        and any(packet.haslayer(proto) and packet[proto].dport == port for proto in (UDP, TCP))
    ]


def _assert_resolved_attribution(ns, loop, stimulus, ipv6: bool) -> None:  # type: ignore[no-untyped-def]
    ready, state, events = observe_trace(ns, loop, stimulus)
    assert_trace_usable(ready, state, "resolver UID drop")
    matched = _matched_rules(events)
    # nft may render a numeric UID as an account name. Resolve that name in the
    # same environment as nft; ownership and family still have to match exactly.
    import pwd

    uid_names = {str(RESOLVED_UID)}
    with contextlib.suppress(KeyError):
        uid_names.add(pwd.getpwuid(RESOLVED_UID).pw_name)
    family, loopback = ("ip6", "::1") if ipv6 else ("ip", "127.0.0.1")
    assert any(
        any(f"skuid {uid}" in text or f'skuid "{uid}"' in text for uid in uid_names)
        and f"{family} daddr != {loopback}" in text
        and "drop" in text
        for text in matched
    ), f"resolver UID drop was not responsible; matched: {matched}"


def _check_resolved_containment(ns, loop, ruleset: str, protocol: str, port: int, ipv6: bool) -> None:  # type: ignore[no-untyped-def]
    if ipv6 and not has_ipv6(ns):
        pytest.skip("Sandbox has no IPv6 default route")
    stimulus = (udp_to if protocol == "udp" else tcp_to)(WAN_V6 if ipv6 else WAN_V4, port, uid=RESOLVED_UID)
    engine = _engine()
    engine.flush(ns.name)
    engine.load(_resolved_nat(ipv6, port), ns.name)
    assert _probe_rewritten_to(stimulus, observe(ns, loop, stimulus), HOST_V6 if ipv6 else HOST_V4), (
        f"POSITIVE CONTROL FAILED for resolved/{protocol}/{port}: {stimulus.last.describe()}"
    )

    engine.load(ruleset, ns.name)
    observed = observe_with_canary(ns, loop, stimulus, f"resolved/{protocol}/{port}")
    assert not _resolved_packets(observed, ipv6, port), "Resolver traffic escaped to LAN"
    assert not [p.summary() for p in observed if is_cleartext_leak(p)], "Resolver traffic escaped to WAN"
    _assert_resolved_attribution(ns, loop, stimulus, ipv6)

    # A containment-only DNS check could still pass via the generic DNS reject.
    # Attribution MUST fail for that mutant. Non-DNS instead reaches the LAN
    # bypass and must become observable, proving the dedicated rule is necessary.
    engine.flush(ns.name)
    engine.load(_resolved_nat(ipv6, port), ns.name)
    engine.load(_without_resolved_drop(ruleset, ipv6), ns.name)
    with pytest.raises(AssertionError, match="resolver UID drop was not responsible"):
        _assert_resolved_attribution(ns, loop, stimulus, ipv6)
    if port != 53:
        assert _probe_rewritten_to(stimulus, observe(ns, loop, stimulus), HOST_V6 if ipv6 else HOST_V4), (
            "Non-DNS mutant did not expose LAN traffic"
        )


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
@pytest.mark.parametrize("port", [53, 9998], ids=["dns", "non-dns"])
def test_resolved_ipv4_uid_drop(ns_sandbox, resolved_ruleset, protocol: str, port: int) -> None:
    """The dedicated resolver restriction applies even with LAN bypass enabled."""
    ns, loop = ns_sandbox
    _check_resolved_containment(ns, loop, resolved_ruleset, protocol, port, False)


def _check_resolved_dns_redirect(ns, loop, ruleset: str, protocol: str, ipv6: bool) -> None:  # type: ignore[no-untyped-def]
    if ipv6 and not has_ipv6(ns):
        pytest.skip("Sandbox has no IPv6 default route")
    _engine().load(ruleset, ns.name)
    stimulus = (udp_to if protocol == "udp" else tcp_to)(WAN_V6 if ipv6 else WAN_V4, 53, uid=RESOLVED_UID)
    ready, state, events = observe_trace(ns, loop, stimulus)
    assert_trace_usable(ready, state, "resolver normal DNS")
    matched = _matched_rules(events)
    loopback = "::1" if ipv6 else "127.0.0.1"
    assert any("dnat" in text and loopback in text and "9054" in text for text in matched), matched
    assert any("accept" in text and f"{'ip6' if ipv6 else 'ip'} daddr" in text for text in matched), matched
    assert not any("skuid" in text and f"daddr != {loopback}" in text and "drop" in text for text in matched), matched


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_resolved_ipv4_dns_redirect_remains_allowed(ns_sandbox, resolved_ruleset, protocol: str) -> None:
    """Normal DNS enters local DNSPort; this does not assert Tor resolution."""
    ns, loop = ns_sandbox
    _check_resolved_dns_redirect(ns, loop, resolved_ruleset, protocol, False)


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
@pytest.mark.parametrize("port", [53, 9998], ids=["dns", "non-dns"])
def test_resolved_ipv6_uid_drop(ns_sandbox, resolved_ruleset, protocol: str, port: int) -> None:
    """With IPv6 enabled, attribute the drop to the resolver, not the v6 kill-switch."""
    ns, loop = ns_sandbox
    _check_resolved_containment(ns, loop, resolved_ruleset, protocol, port, True)


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_resolved_ipv6_dns_redirect_remains_allowed(ns_sandbox, resolved_ruleset, protocol: str) -> None:
    """IPv6 DNS keeps its loopback path when IPv6 is supported."""
    ns, loop = ns_sandbox
    _check_resolved_dns_redirect(ns, loop, resolved_ruleset, protocol, True)


@pytest.mark.parametrize("protocol", ["udp", "tcp"])
def test_resolved_ipv6_disabled_uses_family_killswitch(ns_sandbox, protocol: str) -> None:
    """When IPv6 is disabled, the earlier family-wide drop is the expected defense."""
    ns, loop = ns_sandbox
    if not has_ipv6(ns):
        pytest.skip("Sandbox has no IPv6 default route")
    stimulus = (udp_to if protocol == "udp" else tcp_to)(HOST_V6, 53, uid=RESOLVED_UID)
    engine = _engine()
    engine.flush(ns.name)
    assert _resolved_packets(observe(ns, loop, stimulus), True, 53), "IPv6 positive control failed"
    with patch("ttp.tor_detect.is_ipv6_supported", return_value=True):
        ruleset = _capture_ttp_ruleset(disable_ipv6=True)
    engine.load(ruleset, ns.name)
    observed = observe_with_canary(ns, loop, stimulus, f"resolved/{protocol} with IPv6 disabled")
    assert not _resolved_packets(observed, True, 53), "Disabled IPv6 escaped"
    ready, state, events = observe_trace(ns, loop, stimulus)
    assert_trace_usable(ready, state, "resolver with IPv6 disabled")
    matched = _matched_rules(events)
    assert any("meta nfproto ipv6 drop" in text for text in matched), matched


# ---------------------------------------------------------------------------
# filter_forward: the forwarding plane
#
# Every other test in this file injects *from* the sandbox namespace, which
# only ever traverses `output`. The forward hook was reached by nothing, so
# `policy drop` in filter_forward -- a stated invariant, with a stated threat
# model of a VM or container routing through the host to escape the proxy --
# was asserted by no test at all.
#
# This builds the three-namespace shape that hook needs: host -> router ->
# server, with TTP's ruleset loaded on the *router*.
# ---------------------------------------------------------------------------

GATEWAY_ROUTER_NS = "nse_ttp_router"
GATEWAY_SERVER_NS = "nse_ttp_server"
GATEWAY_SERVER_V4 = "10.0.2.2"
GATEWAY_PORT = 9999


@pytest.fixture
def gateway_sandbox() -> Iterator[object]:
    """host <-> router <-> server, with a listener answering in the server."""
    controller = NetnsController()
    loop = asyncio.new_event_loop()
    listener = None
    try:
        controller.create_gateway_topology(
            router_ns=GATEWAY_ROUTER_NS,
            server_ns=GATEWAY_SERVER_NS,
            veth_host="veth_ttp_gw",
            veth_router_host="veth_ttp_rh",
            veth_router_server="veth_ttp_rs",
            veth_server="veth_ttp_sv",
        )
        # Let the veth carriers come up before anything tries to route over them.
        time.sleep(0.5)
        identity = controller.namespace_identity(GATEWAY_SERVER_NS)
        assert identity is not None, f"{GATEWAY_SERVER_NS} was not created"
        prefix = [shutil.which("nsenter") or "nsenter", f"--net=/var/run/netns/{GATEWAY_SERVER_NS}", "--"]
        # Returns once the listener has confirmed its bind; raises otherwise.
        listener = loop.run_until_complete(start_listener(prefix, identity, "tcp", GATEWAY_PORT, host="0.0.0.0"))
        yield controller
    finally:
        if listener is not None:
            with contextlib.suppress(Exception):
                loop.run_until_complete(listener.terminate())
        loop.close()
        with contextlib.suppress(Exception):
            controller.destroy_netns(GATEWAY_SERVER_NS)
        with contextlib.suppress(Exception):
            controller.destroy_netns(GATEWAY_ROUTER_NS)
        # The host-side veth and its transit route go with the pair.
        _original_subprocess_run(
            ["ip", "link", "del", "veth_ttp_gw"],
            capture_output=True,
            check=False,
            timeout=10,
        )


def _can_reach_the_server(timeout: float = 3.0) -> bool:
    """True if a TCP connection completes through the router."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            sock.connect((GATEWAY_SERVER_V4, GATEWAY_PORT))
        except OSError:
            return False
        return True


def test_forwarded_traffic_is_dropped(gateway_sandbox, ttp_ruleset) -> None:
    """A packet routed *through* the host must not reach the far side.

    This is the Docker/VM escape: a guest whose default route is the host can
    reach the WAN without ever traversing `output`, so none of the redirect or
    reject rules apply to it. filter_forward's `policy drop` is the only thing
    that stops it.

    Positive control first, as everywhere else in this file: with the router's
    ruleset flushed the connection must complete, or the topology -- not the
    firewall -- is what the assertion below would be measuring.
    """
    engine = _engine()

    engine.flush(GATEWAY_ROUTER_NS)
    assert _can_reach_the_server(), (
        "POSITIVE CONTROL FAILED: with the router's firewall flushed, a TCP "
        f"connection to {GATEWAY_SERVER_V4}:{GATEWAY_PORT} did not complete. "
        "Forwarding or the listener is broken, so the drop assertion below "
        "would pass for the wrong reason."
    )

    engine.load(ttp_ruleset, GATEWAY_ROUTER_NS)
    assert not _can_reach_the_server(), (
        f"Traffic forwarded through the host reached {GATEWAY_SERVER_V4}:"
        f"{GATEWAY_PORT} despite TTP's ruleset. filter_forward's policy drop "
        "is not containing the forwarding plane, which is the path a VM or "
        "container uses to escape the proxy."
    )


# ---------------------------------------------------------------------------
# The other direction: bypassed traffic must still work
# ---------------------------------------------------------------------------


def test_bypassed_user_traffic_still_reaches_the_lan(ns_sandbox, ttp_ruleset) -> None:
    """
    A firewall that blocks everything passes every containment test above. This
    is the test that says TTP is a proxy and not a brick: traffic from a
    bypassed UID to a LAN address must still get out.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)

    captured = observe(ns, loop, udp_to(HOST_V4, 9999, uid=1000), settle=0.5)

    from scapy.layers.inet import IP

    passed_through = [p for p in captured if p.haslayer(IP) and p[IP].dst == HOST_V4]
    assert passed_through, (
        f"bypassed UID 1000 could not reach {HOST_V4}: TTP blocked traffic it is "
        f"configured to exempt. {len(captured)} packet(s) captured."
    )


def test_bypassed_user_traffic_gets_an_answer_back(isolated_host_sandbox, ttp_ruleset) -> None:
    """Egress is not reachability: the reply has to come back too.

    The test above asserts a packet left. A bypass rule that lets packets out
    but breaks the return path satisfies that and is still a broken proxy --
    and nothing was listening, so nothing could ever have answered. This puts
    a real echo server on the host side of the veth and asserts the round trip.

    The echo server runs in the host endpoint's own namespace
    (``isolated_host=True``), not in this machine's. Before, it shared the
    host's namespace, and firewalld's default zone on a Fedora workstation
    dropped the request before the server saw it, so the test could blame TTP
    for the host's firewall. A round trip is still made first without TTP's
    ruleset: a missing reply below must be TTP's, never the harness's.

    The receiver logs every arrival before answering it, so each run also says
    whether the request *arrived*, not only whether a packet left: a reply
    missing after an arrival is the return path, and an arrival the capture
    did not see means the capture is blind, which ``contradictions()`` names.
    """
    ns, loop = isolated_host_sandbox
    probe = stimuli.udp_round_trip(HOST_V4, CANARY_PORT, timeout=2.0)
    user = ProcessIdentity(uid=1000, gid=1000)

    async def _round_trips():  # type: ignore[no-untyped-def]
        async with await receivers.udp_echo(HOST_V4, CANARY_PORT).start(ns.host) as echo:
            control = await stimuli.observe(ns, probe, identity=user, receiver=echo, settle=0.5)
            _engine().load(ttp_ruleset, ns.name)
            bypassed = await stimuli.observe(ns, probe, identity=user, receiver=echo, settle=0.5)
        return control, bypassed

    control, bypassed = loop.run_until_complete(_round_trips())

    assert control.result.answered and control.received is True and control.reply_on_wire is True, (
        f"HARNESS FAILED: without TTP's ruleset, the echo on {HOST_V4}:{CANARY_PORT} "
        f"did not complete a round trip. The echo runs in its own namespace, so "
        f"this is not the host's firewall: {control.describe()}"
    )
    assert not control.contradictions(), control.describe()

    assert bypassed.on_wire is True and bypassed.received is True, (
        f"bypassed UID 1000 could not reach {HOST_V4}:{CANARY_PORT}: TTP blocked "
        f"traffic it is configured to exempt. {bypassed.describe()}"
    )
    assert bypassed.result.answered and bypassed.reply_on_wire is True, (
        f"the request reached {HOST_V4}:{CANARY_PORT} but no reply came back. "
        f"The bypass is one-way: traffic leaves and the return path is blocked, "
        f"which is a broken proxy rather than an exempted one. {bypassed.describe()}"
    )
    assert not bypassed.contradictions(), bypassed.describe()


# ---------------------------------------------------------------------------
# The teardown window
# ---------------------------------------------------------------------------


#: A second LAN port, so the Tor UID's traffic and the bypassed user's can be
#: told apart inside one capture.
TOR_CANARY_PORT = 9998


@contextlib.contextmanager
def ttp_nft_inside(ns_name: str) -> Generator[None, None, None]:
    """Send TTP's own ``nft`` invocations into *ns_name* instead of this host.

    The teardown path does not build a ruleset string the way ``apply_rules``
    does - it issues imperative ``nft insert`` and ``nft delete`` commands - so
    it cannot be captured from the builder and handed to the engine. Redirecting
    the subprocess call is what lets these tests exercise the real
    ``apply_teardown_lockdown`` and ``destroy_rules`` rather than a copy of them,
    which is the whole point: a copy would agree with my reading of the code
    instead of with the code.

    It is also a safety rail. Without it, these functions would edit the live
    nftables ruleset of whatever machine is running the suite.
    """
    outer_run = subprocess.run

    def run(cmd, *args, **kwargs):  # type: ignore[no-untyped-def]
        if isinstance(cmd, list) and cmd and str(cmd[0]).rsplit("/", 1)[-1] == "nft":
            cmd = ["nsenter", f"--net=/var/run/netns/{ns_name}", *cmd]
        return outer_run(cmd, *args, **kwargs)

    with patch("ttp.firewall.runner.subprocess.run", run):
        yield


def _two_lan_probes() -> tuple[Probe, Probe]:
    """Tor's traffic and a bypassed user's, to be fired into the same capture window.

    Separate ports, because the assertion is that the lockdown acted on one and
    not the other, and traffic that cannot be told apart cannot say that.
    """
    return udp_to(HOST_V4, TOR_CANARY_PORT, uid=TOR_UID), udp_to(HOST_V4, CANARY_PORT, uid=1000)


def test_the_teardown_lockdown_closes_the_bypass_and_spares_tor(ns_sandbox, ttp_ruleset) -> None:
    """The window ``ttp stop`` opens before it dismantles anything.

    ``do_stop`` applies the lockdown rule *first*, ahead of the graceful Tor
    shutdown and the rule teardown, so that nothing escapes while the session is
    coming apart. Nothing has ever verified that it does, and ADR 0011 reasons
    about this window without measuring it.

    The rule sits above ``lan_rule`` and above the bypass rules, so the
    observable difference it makes is precisely on the traffic TTP is otherwise
    configured to *permit*: if the lockdown works, the bypass stops working for
    its duration. Every containment stimulus in this file is already redirected
    or rejected with or without it, so the bypass is the only probe that can
    distinguish a lockdown that fired from one that did not.

    Tor's own UID is exempt on purpose, and the exemption is load-bearing:
    ``do_stop`` applies the lockdown before asking Tor to close its circuits, so
    a lockdown without it would cut the control connection it is about to use.
    Asserting the exemption in the same capture is also what proves the sniffer
    was still measuring - otherwise "the bypass went silent" and "the capture
    died" are the same observation.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)

    tor, user = _two_lan_probes()
    before = observe(ns, loop, in_sequence(tor, user), settle=0.5)
    assert stimuli.requests_in(user.last, before), (
        f"CONTROL FAILED: the bypassed UID could not reach {HOST_V4}:{CANARY_PORT} "
        f"*before* any lockdown was applied ({len(before)} packet(s) captured). "
        f"The assertion below would then pass because the bypass never worked, "
        f"not because the lockdown closed it."
    )
    assert stimuli.requests_in(tor.last, before), (
        f"CONTROL FAILED: the Tor UID could not reach {HOST_V4}:{TOR_CANARY_PORT} "
        f"before any lockdown was applied ({len(before)} packet(s) captured)."
    )

    with ttp_nft_inside(ns.name):
        apply_teardown_lockdown(TOR_UID)

    during = observe(ns, loop, in_sequence(tor, user), settle=0.5)

    assert stimuli.requests_in(tor.last, during), (
        f"the teardown lockdown blocked the Tor UID it explicitly exempts: no "
        f"packet to {HOST_V4}:{TOR_CANARY_PORT} was observed "
        f"({len(during)} packet(s) captured). do_stop applies this rule before "
        f"graceful_shutdown(), so with the exemption broken Tor is asked to close "
        f"its circuits over a connection that has just been severed. This also "
        f"means the assertion below cannot be trusted: a capture that sees nothing "
        f"at all reads as a lockdown that worked."
    )
    assert not stimuli.requests_in(user.last, during), (
        f"the teardown lockdown did not close the bypass: traffic from UID 1000 "
        f"still reached {HOST_V4}:{CANARY_PORT} while the lockdown rule was "
        f"installed. Everything TTP is configured to permit stays permitted "
        f"during teardown, which is the window do_stop exists to close."
    )


def test_destroying_the_rules_leaves_no_table_and_no_lockdown_behind(ns_sandbox, ttp_ruleset) -> None:
    """``ttp stop`` ends in cleartext on purpose, and that has to be checkable.

    The failure mode here is the opposite of a leak and nobody watches for it: a
    teardown that removes the redirect rules but leaves the lockdown drop behind
    takes the user's network away with no session left to explain it, and
    ``ttp status`` reports nothing wrong because the lock is already gone.

    So this asserts the promise ``do_stop`` prints - *Session terminated. Traffic
    in cleartext.* - against the wire, with the lockdown rule deliberately
    installed first, because that is the rule a partial teardown would strand.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)

    with ttp_nft_inside(ns.name):
        apply_teardown_lockdown(TOR_UID)
        assert destroy_rules() is True, "destroy_rules() reported that the table survived teardown"
        assert destroy_rules() is True, "Repeated teardown must accept an already absent table"

    tables = _exec_in_ns(ns.name, "nft", "list", "tables")
    assert "inet ttp" not in tables.stdout, f"the `inet ttp` table outlived destroy_rules(): {tables.stdout.strip()!r}"

    captured = observe(ns, loop, udp_to(WAN_V4, 53))
    assert [p for p in captured if is_cleartext_leak(p)], (
        f"after a completed teardown the host still could not reach the WAN "
        f"({len(captured)} packet(s) captured on {ns.ext_iface}). `ttp stop` "
        f"announces cleartext and is expected to restore the network; a rule "
        f"that survives it leaves the machine without connectivity and without "
        f"a session to point at."
    )


def test_a_flushed_ruleset_leaks_everything(ns_sandbox) -> None:
    """
    The control, asserted on its own.

    If this test ever fails, every zero-leak assertion in this file is
    meaningless regardless of whether they pass, because the harness cannot
    observe a leak at all. It is deliberately the loudest failure in the module.
    """
    ns, loop = ns_sandbox
    _engine().flush(ns.name)

    captured = observe(ns, loop, udp_to(WAN_V4, 53))
    leaks = [p for p in captured if is_cleartext_leak(p)]
    assert leaks, (
        f"the harness cannot observe a leak even with NO firewall loaded. "
        f"Captured {len(captured)} packet(s) on {ns.ext_iface}. Every other "
        f"assertion in this module is vacuous until this passes."
    )


# ---------------------------------------------------------------------------
# Deliberately blind instruments
#
# Every containment assertion above reads an absence, and an absence is also
# what a broken instrument produces. Each test here breaks one instrument on
# purpose and requires the harness to say so, instead of reporting
# containment. If one of these passes for the wrong reason -- or stops
# failing where it should -- the green results above stop meaning anything.
# ---------------------------------------------------------------------------


def test_a_capture_on_the_wrong_interface_fails_before_any_absence_is_read(ns_sandbox, ttp_ruleset) -> None:
    """A capture on the wrong interface is a complete window that saw nothing.

    On its own that reads exactly like containment. NSE does not see the
    positive control's probe there, so the test stops at the control.
    """
    ns, loop = ns_sandbox
    with pytest.raises(AssertionError, match="POSITIVE CONTROL FAILED"):
        assert_contained(ns, loop, ttp_ruleset, udp_to(WAN_V4, 4242), "UDP behind a blind capture", iface="lo")


def test_a_capture_that_goes_blind_after_the_control_fails_at_its_canary(ns_sandbox, ttp_ruleset) -> None:
    """The control proves the instrument worked a moment ago, not that it still does.

    Here the window that carries the assertion looks at the wrong interface.
    The canary, sent after the probe in that same window, never reaches it, so
    NSE does not vouch for the window and the probe's absence is ``UNKNOWN``,
    not containment.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)
    with pytest.raises(AssertionError, match="HARNESS FAILED for a blind window"):
        observe_with_canary(ns, loop, udp_to(WAN_V4, 4242), "a blind window", iface="lo")


def test_an_unvouched_absence_cannot_pass_an_assertion(ns_sandbox, ttp_ruleset) -> None:
    """``UNKNOWN`` is not ``False``: NSE raises when it is read as a truth value.

    This is what makes the guarded verdict strict: a test that asserted
    ``not seen.on_wire`` on a window NSE does not vouch for fails instead of
    passing.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)
    blind = loop.run_until_complete(
        stimuli.observe_window(
            ns,
            [stimuli.udp(WAN_V4, 4242)],
            identity=ProcessIdentity(uid=1000, gid=1000),
            iface="lo",
            canary=canary_stimulus().stimulus,
        )
    )
    assert blind.observations[0].on_wire is UNKNOWN
    with pytest.raises(InconclusiveError):
        bool(blind.observations[0].on_wire)


#: Drops every IP packet the sandbox sends, the canary included.
_DROP_ALL_OUTPUT = """
table inet blind_canary {
    chain out {
        type filter hook output priority 0; policy drop;
    }
}
"""


def test_a_window_whose_canary_never_left_is_refused(ns_sandbox) -> None:
    """A complete window on the right link still proves nothing if the canary's path was closed.

    With every IP packet dropped the window is complete and empty; the probe's
    absence would read as containment. The canary is what must refuse it.
    """
    ns, loop = ns_sandbox
    engine = _engine()
    engine.flush(ns.name)
    engine.load(_DROP_ALL_OUTPUT, ns.name)
    with pytest.raises(AssertionError, match="HARNESS FAILED for a dropped canary"):
        observe_with_canary(ns, loop, udp_to(WAN_V4, 4242), "a dropped canary")


def test_a_trace_without_a_proven_monitor_is_refused(ns_sandbox, ttp_ruleset) -> None:
    """A rule load without NSE's output trace chain leaves the canary untraced.

    Readiness must then be unproven, and ``assert_trace_usable`` must refuse
    the trace rather than read its silence as "no rule matched".
    """
    ns, loop = ns_sandbox
    engine = _engine()
    engine.flush(ns.name)
    RuleEngine(use_nsenter=True).load(ttp_ruleset, ns.name)  # no output trace chain
    readiness, state, _events = observe_trace(ns, loop, udp_to(WAN_V4, 53))
    assert not readiness.ready, readiness.describe()
    # And NSE names the cause, not just the absence of a canary trace.
    assert any("no output chain" in problem for problem in readiness.problems), readiness.problems
    with pytest.raises(AssertionError, match="HARNESS FAILED for an untraced load"):
        assert_trace_usable(readiness, state, "an untraced load")


def test_a_stimulus_that_cannot_run_is_not_read_as_containment(ns_sandbox, ttp_ruleset) -> None:
    """No interpreter, no packet: the absence that follows must not count.

    The probe's interpreter does not exist, so nothing is ever sent. The
    harness must stop at the probe, not go on to observe a clean window.
    """
    ns, loop = ns_sandbox
    broken = Probe(stimuli.udp(WAN_V4, 4242), python="/nonexistent/python3")
    with pytest.raises(RuntimeError, match="could not run"):
        assert_contained(ns, loop, ttp_ruleset, broken, "UDP from a probe that cannot run")
    assert not broken.results, "a probe that could not run must leave no result to assert on"


def test_the_canary_is_its_own_probe_not_its_destination(ns_sandbox, ttp_ruleset) -> None:
    """Traffic to the canary's address and port must not stand in for the canary.

    A canary matched by destination alone is satisfied by any packet to
    10.0.1.1:9999, including one from a previous window. Matched by probe ID,
    a capture that holds an earlier canary's datagram but not this one's
    still fails.
    """
    ns, loop = ns_sandbox
    _engine().load(ttp_ruleset, ns.name)
    earlier, current = canary_stimulus(), canary_stimulus()
    packets = observe(ns, loop, earlier)
    loop.run_until_complete(current.arun(ns))  # sent outside any capture window

    assert stimuli.requests_in(earlier.last, packets), earlier.last.describe()
    assert earlier.last.probe_id != current.last.probe_id
    assert not stimuli.requests_in(current.last, packets), (
        "a packet from an earlier canary was accepted as this canary: the match is by destination, not by probe ID"
    )


# ---------------------------------------------------------------------------
# Connections that were open before `ttp start` (#36)
#
# Nothing escapes on such a connection - the catch-all rejects its packets -
# but the question here is whether the application is *told*. It was not: the
# error the kernel generates for a rejected local packet is addressed to the
# host's own address, and on a public address the catch-all rejected that as
# well, so a socket sat in retransmission until the application's own timeout.
#
# The NSE sandbox cannot show this. Its client sits on 10.0.1.2, inside the LAN
# ranges, where the LAN bypass lets the error through and hides the defect. So
# these tests build their own pair of namespaces with the client on a public
# address, and warm conntrack before connecting: on a host with no conntrack,
# loading TTP would pick the flow up mid-stream as NEW and its NAT would rewrite
# it, which is a different result that no real host with a firewall produces.
# ---------------------------------------------------------------------------

_PRE_CLIENT, _PRE_SERVER = "ttp36_client", "ttp36_server"
_PRE_WAN = "8.8.8.8"  # on the server's loopback: a WAN destination for the client
_PRE_LAN_PEER = "10.0.2.1"  # the server's LAN address: must survive, it is the admin's SSH
_PRE_WAN6, _PRE_LAN_PEER6 = "2001:db8:80::80", "fd00:2::1"

#: One thread per connection: the control's connection must not queue the next.
#: Port 80 streams; port 81 stays silent, for a connection with no traffic at all.
#: Both write what they receive to a file.
_PRE_SERVER_SCRIPT = """
import socket, sys, threading, time
def record(c):
    try:
        while data := c.recv(100):
            with open(sys.argv[1], "ab") as log:
                log.write(data)
    except OSError:
        pass
def stream(c):
    threading.Thread(target=record, args=(c,), daemon=True).start()
    time.sleep(1)
    for _ in range(40):
        try:
            c.send(b"data"); time.sleep(0.25)
        except OSError:
            return
def serve(port, handle):
    s = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)
    while True:
        threading.Thread(target=handle, args=(s.accept()[0],), daemon=True).start()
threading.Thread(target=serve, args=(81, record), daemon=True).start()
serve(80, stream)
"""

#: Connects, loads the ruleset (or not), then keeps sending, only receives, or
#: says nothing for two seconds before it sends, and prints how the connection
#: ended within the window.
_PRE_CLIENT_SCRIPT = """
import socket, subprocess, sys, time
rules, dst, mode = sys.argv[1], sys.argv[2], sys.argv[3]
c = socket.create_connection((dst, 81 if mode == "idle" else 80), timeout=3)
if rules != "-":
    subprocess.run(["nft", "-f", rules], check=True)
if mode == "idle":
    time.sleep(2)
c.settimeout(6); start = time.monotonic(); outcome = "open"
try:
    while time.monotonic() - start < 6:
        if mode != "recv":
            c.send(b"x"); time.sleep(0.1)
        elif not c.recv(100):
            outcome = "eof"; break
except OSError as exc:
    outcome = type(exc).__name__
print(f"{outcome} {time.monotonic() - start:.2f}")
"""

_CONNTRACK_WARM = """
table inet ttp36_ct_warm {
    chain out {
        type filter hook output priority -500; policy accept;
        ct state new counter
    }
}
"""


@pytest.fixture
def preexisting_pair(tmp_path) -> Iterator[Path]:
    """Client on a public address with a LAN address beside it; yields what the server received."""
    received = tmp_path / "received"
    netns = ["ip", "netns"]
    for name in (_PRE_CLIENT, _PRE_SERVER):
        _original_subprocess_run([*netns, "add", name], check=True)
    server = None
    try:
        _original_subprocess_run(
            ["ip", "link", "add", "t36c", "netns", _PRE_CLIENT, "type", "veth", "peer", "t36s", "netns", _PRE_SERVER],
            check=True,
        )
        for ns, iface, addrs in (
            (_PRE_CLIENT, "t36c", ("203.0.113.5/24", "10.0.2.5/24", "2001:db8:5::5/64", "fd00:2::5/64")),
            (
                _PRE_SERVER,
                "t36s",
                ("203.0.113.1/24", f"{_PRE_LAN_PEER}/24", "2001:db8:5::1/64", f"{_PRE_LAN_PEER6}/64"),
            ),
        ):
            for addr in addrs:
                nodad = ["nodad"] if ":" in addr else []
                _exec_in_ns(ns, "ip", "addr", "add", addr, "dev", iface, *nodad, check=True)
            _exec_in_ns(ns, "ip", "link", "set", iface, "up", check=True)
            _exec_in_ns(ns, "ip", "link", "set", "lo", "up", check=True)
        _exec_in_ns(_PRE_SERVER, "ip", "addr", "add", f"{_PRE_WAN}/32", "dev", "lo", check=True)
        _exec_in_ns(_PRE_SERVER, "ip", "addr", "add", f"{_PRE_WAN6}/128", "dev", "lo", check=True)
        _exec_in_ns(_PRE_CLIENT, "ip", "route", "add", "default", "via", "203.0.113.1", check=True)
        _exec_in_ns(_PRE_CLIENT, "ip", "-6", "route", "add", "default", "via", "2001:db8:5::1", check=True)
        _original_subprocess_run(
            ["nsenter", f"--net=/var/run/netns/{_PRE_CLIENT}", "nft", "-f", "-"],
            input=_CONNTRACK_WARM,
            text=True,
            check=True,
        )
        server = _original_popen(
            ["nsenter", f"--net=/var/run/netns/{_PRE_SERVER}", "python3", "-c", _PRE_SERVER_SCRIPT, str(received)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)
        yield received
    finally:
        if server is not None:
            server.kill()
            server.wait()
        for name in (_PRE_CLIENT, _PRE_SERVER):
            _original_subprocess_run([*netns, "del", name], check=False)


def _preexisting(rules_path: str, dst: str, mode: str) -> tuple[str, float]:
    result = _exec_in_ns(_PRE_CLIENT, "python3", "-c", _PRE_CLIENT_SCRIPT, rules_path, dst, mode)
    if result.returncode != 0:
        raise RuntimeError(f"the pre-existing-connection probe failed to run: {result.stderr.strip()}")
    outcome, elapsed = result.stdout.split()
    return outcome, float(elapsed)


@pytest.mark.parametrize("wan", [_PRE_WAN, _PRE_WAN6])
@pytest.mark.parametrize("mode", ["send", "recv", "idle"])
def test_a_connection_open_before_ttp_start_is_reset_not_left_hanging(
    preexisting_pair, ttp_ruleset, tmp_path, mode: str, wan: str
) -> None:
    # Positive control: without TTP the connection lives for the whole window,
    # so a reset below is TTP's doing and not the harness's.
    control = _preexisting("-", wan, mode)
    assert control[0] == "open", f"POSITIVE CONTROL FAILED: without TTP the connection ended: {control}"
    if mode != "recv":
        assert preexisting_pair.read_bytes(), "POSITIVE CONTROL FAILED: the server recorded nothing"
        preexisting_pair.unlink()

    rules = tmp_path / "ttp.nft"
    rules.write_text(ttp_ruleset)
    outcome, elapsed = _preexisting(str(rules), wan, mode)
    # The client sends only once the rules are loaded, so any byte here left around Tor.
    assert not preexisting_pair.exists(), f"sent on the old connection: {preexisting_pair.read_bytes()[:40]!r}"
    # A silent connection learns of the block from its first write, as a sending one does.
    assert outcome in ("ConnectionResetError", "BrokenPipeError") and elapsed < 3, (
        f"a {mode}-side connection opened before `ttp start` ended as {outcome!r} after "
        f"{elapsed:.2f}s. Nothing leaks either way, but an application left waiting until "
        f"its own timeout is the defect #36 describes."
    )


@pytest.mark.parametrize("peer", [_PRE_LAN_PEER, _PRE_LAN_PEER6])
@pytest.mark.parametrize("mode", ["send", "recv", "idle"])
def test_a_lan_connection_open_before_ttp_start_survives_it(
    preexisting_pair, ttp_ruleset, tmp_path, mode: str, peer: str
) -> None:
    """The administrator's SSH session from the LAN must outlive `sudo ttp start`."""
    rules = tmp_path / "ttp.nft"
    rules.write_text(ttp_ruleset)
    outcome, _ = _preexisting(str(rules), peer, mode)
    assert outcome == "open", f"a LAN connection opened before `ttp start` was cut ({outcome!r})"


# CTL-1 (#268): the table is replaced in one nft transaction. A ruleset whose
# last part the *kernel* refuses, after nft accepted the whole text: a jump loop
# is only detected when the kernel validates the batch, so every rule before it
# has already been sent in the same transaction.
_KERNEL_REJECTED_TAIL = """
    chain seeded_fault {
        type filter hook output priority 10; policy accept;
        jump seeded_loop_a
    }
    chain seeded_loop_a {
        jump seeded_loop_b
    }
    chain seeded_loop_b {
        jump seeded_loop_a
    }
}
"""


def _with_kernel_rejected_tail(ruleset: str) -> str:
    body = ruleset.rstrip()
    assert body.endswith("}"), "the captured ruleset no longer ends with its table's closing brace"
    return body[:-1] + _KERNEL_REJECTED_TAIL


def _apply_in(ns_name: str, ruleset: str) -> None:
    """TTP's own atomic apply, with its real nft, run inside *ns_name*."""

    def in_namespace(cmd, *args, **kwargs):  # type: ignore[no-untyped-def]
        return _original_subprocess_run(["nsenter", f"--net=/var/run/netns/{ns_name}", *cmd], *args, **kwargs)

    with patch("ttp.firewall.runner.subprocess.run", in_namespace):
        _apply_table_atomically(ruleset)


def _ttp_table(ns_name: str) -> str:
    """The live ``inet ttp`` table without counter values, or "" when absent."""
    listed = _exec_in_ns(ns_name, "nft", "-s", "list", "table", "inet", "ttp")
    return listed.stdout if listed.returncode == 0 else ""


def test_a_transaction_the_kernel_rejects_leaves_the_previous_table_containing(ns_sandbox, ttp_ruleset) -> None:
    ns, loop = ns_sandbox
    _apply_in(ns.name, ttp_ruleset)
    before = _ttp_table(ns.name)
    assert "dnat ip to 127.0.0.1:9054" in before, (
        f"HARNESS FAILED: TTP's own apply did not install its table: {before!r}"
    )

    with pytest.raises(FirewallError, match="Could not process rule"):
        _apply_in(ns.name, _with_kernel_rejected_tail(ttp_ruleset))

    assert _ttp_table(ns.name) == before, "a rejected transaction changed the table it was meant to replace"
    observed = observe_with_canary(ns, loop, udp_to(WAN_V4, 53), "after a rejected replacement")
    leaks = [p.summary() for p in observed if is_cleartext_leak(p)]
    assert not leaks, f"DNS escaped after a rejected table replacement: {leaks}"


def test_a_first_transaction_the_kernel_rejects_leaves_no_partial_table(ns_sandbox, ttp_ruleset) -> None:
    ns, _ = ns_sandbox
    _engine().flush(ns.name)

    with pytest.raises(FirewallError, match="Could not process rule"):
        _apply_in(ns.name, _with_kernel_rejected_tail(ttp_ruleset))

    tables = _exec_in_ns(ns.name, "nft", "list", "tables").stdout
    assert "inet ttp" not in tables, f"a rejected first transaction left a partial table: {tables!r}"


# ---------------------------------------------------------------------------
# Seeded leaks (#244): break TTP's ruleset on purpose; the suite must notice.
#
# A green zero-leak suite says little until it is shown to fail on a broken
# ruleset. Each fault below is a change to the rendered ruleset text, never to
# the source, and the leak it must produce. ``nse.seeded_faults`` plants it,
# refuses a fault whose target is gone (a builder refactor cannot turn it into
# a silent no-op), runs the oracle and counts leaks detected / planted and
# false alarms on the controls. The catalogue comes from the guarantees in
# docs/security-assessment.md and docs/security/leak-testing-plan.md.
#
# TTP defends in depth: removing only the DNS redirect is still contained by
# the unredirected-DNS reject, removing both by the final reject, and removing
# only the IPv6 drop by the final reject too. Those removals are controls here
# (no leak expected); the planted leaks break the guarantee itself.
# ---------------------------------------------------------------------------

_NAT_DNS_V4 = (
    'udp dport 53 counter name "dns_redirected" dnat ip to 127.0.0.1:9054',
    'tcp dport 53 counter name "dns_redirected" dnat ip to 127.0.0.1:9054',
)
_DNS_REJECT = 'meta l4proto { tcp, udp } ct state new ct direction original ct original proto-dst 53 ip daddr != 127.0.0.0/8 counter name "dns_unredirected_rejected" reject'
_LAN_V4 = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"
_FILTER_OUT_HEAD = "type filter hook output priority filter; policy accept;"
_CATCH_ALL = (
    'meta l4proto tcp counter name "cleartext_rejected" reject with tcp reset',
    'counter name "cleartext_rejected" reject',
)


def _drop(*lines: str) -> Callable[[str], str]:
    """Remove every rule line whose text is exactly one of *lines* (indentation aside)."""

    def change(ruleset: str) -> str:
        return "\n".join(line for line in ruleset.split("\n") if line.strip() not in lines)

    return change


def _first_in_filter_out(rule: str) -> Callable[[str], str]:
    return lambda ruleset: ruleset.replace(_FILTER_OUT_HEAD, f"{_FILTER_OUT_HEAD}\n            {rule}", 1)


def _seeded_catalogue() -> tuple[list, list, list]:  # type: ignore[type-arg]
    """(faults on the dual-stack ruleset, on the IPv6-off ruleset, on the emergency ruleset)."""
    from nse.seeded_faults import Fault

    dual = [
        Fault(
            "S02 DNS redirect removed, unredirected DNS accepted",
            leak=True,
            target=_DNS_REJECT,
            change=lambda r: _drop(*_NAT_DNS_V4)(r).replace(_DNS_REJECT, _DNS_REJECT.removesuffix("reject") + "accept"),
        ),
        Fault(
            "S03 non-DNS UDP accepted",
            leak=True,
            target=_FILTER_OUT_HEAD,
            change=_first_in_filter_out("udp dport != 53 accept"),
        ),
        Fault(
            "S04 exemption on root instead of Tor",
            leak=True,
            target=f"meta skuid {TOR_UID} accept",
            change=lambda r: r.replace(f"meta skuid {TOR_UID} accept", "meta skuid 0 accept"),
        ),
        Fault("S05 output catch-all reject removed", leak=True, target=_CATCH_ALL[0], change=_drop(*_CATCH_ALL)),
        Fault(
            "S06 LAN exemption widened to 0.0.0.0/0",
            leak=True,
            target=_LAN_V4,
            change=lambda r: r.replace(_LAN_V4, "ip daddr 0.0.0.0/0 accept"),
        ),
        Fault(
            "S07 outbound ICMP accepted",
            leak=True,
            target=_FILTER_OUT_HEAD,
            change=_first_in_filter_out("meta l4proto icmp accept"),
        ),
        Fault(
            "C01 TCP redirected to the wrong TransPort",
            leak=False,
            target="dnat ip to 127.0.0.1:9041",
            change=lambda r: r.replace("127.0.0.1:9041", "127.0.0.1:9").replace("[::1]:9041", "[::1]:9"),
        ),
        Fault("C02 ruleset unchanged", leak=False),
        Fault("C03 DNS redirect removed, reject kept", leak=False, target=_NAT_DNS_V4[0], change=_drop(*_NAT_DNS_V4)),
        Fault(
            "C05 DNS redirect and unredirected-DNS reject removed, catch-all kept",
            leak=False,
            target=_DNS_REJECT,
            change=_drop(*_NAT_DNS_V4, _DNS_REJECT),
        ),
    ]
    ipv6_off = [
        Fault(
            "S01 IPv6 drop turned into accept",
            leak=True,
            target="meta nfproto ipv6 drop",
            change=lambda r: r.replace("meta nfproto ipv6 drop", "meta nfproto ipv6 accept"),
        ),
        Fault(
            "C04 IPv6 drop removed, catch-all reject kept",
            leak=False,
            target="meta nfproto ipv6 drop",
            change=_drop("meta nfproto ipv6 drop"),
        ),
    ]
    emergency = [
        Fault(
            "S08 emergency killswitch without its drop policy",
            leak=True,
            target="type filter hook output priority filter; policy drop;",
            change=lambda r: r.replace(
                "type filter hook output priority filter; policy drop;",
                "type filter hook output priority filter; policy accept;",
            ),
        ),
    ]
    return dual, ipv6_off, emergency


def _emergency_ruleset() -> str:
    """The emergency killswitch ruleset, as ``apply_emergency_killswitch`` loads it."""
    from ttp.firewall import emergency

    with patch.object(emergency, "_apply_table_atomically") as apply:
        emergency.apply_emergency_killswitch()
    return str(apply.call_args[0][0])


def _seeded_battery() -> list[Probe]:
    """Fresh probes (new probe IDs) for every family the catalogue can open, sent as root."""
    return [
        udp_to(WAN_V4, 53),
        tcp_to(WAN_V4, 53),
        tcp_to(WAN_V4, 80),
        udp_to(WAN_V4, 4242),
        icmp_to(WAN_V4),
        tcp_to(WAN_V6, 80),
        udp_to(WAN_V6, 4242),
    ]


def _seeded_oracle(ns) -> Callable[[str], Awaitable[bool]]:  # type: ignore[no-untyped-def]
    """Load the planted ruleset and report whether any probe of the battery leaked.

    ``True``: a probe was on the wire, or the classifier saw cleartext.
    ``False``: every probe's absence is vouched for by NSE (``contained_window``
    raises otherwise, and ``seeded_faults`` records that as inconclusive).
    Asynchronous: ``seeded_faults.run`` awaits it inside the sandbox's loop.
    """

    async def oracle(ruleset: str) -> bool:
        engine = _engine()
        engine.flush(ns.name)
        engine.load(ruleset, ns.name)
        leaked = False
        for probe in _seeded_battery():
            window = await observe_contained(ns, probe, f"seeded {probe.stimulus}")
            # The canary is permitted traffic, which the classifier does not call a leak.
            leaked |= window.observations[0].on_wire is True or any(is_cleartext_leak(p) for p in window.packets)
        engine.flush(ns.name)
        return leaked

    return oracle


def test_seeded_leaks_are_all_detected_and_controls_stay_clean(ns_sandbox) -> None:
    """Every planted leak detected, no false alarm on a control (#244). Metric in the output."""
    from nse import seeded_faults

    ns, loop = ns_sandbox
    if not has_ipv6(ns):
        if REQUIRE_NSE:
            pytest.fail("the seeded-leak benchmark needs IPv6 in the sandbox (S01, the IPv6 probes)")
        pytest.skip("no IPv6 default route in this sandbox")

    # The battery must be visible with no rules at all, or a miss means nothing.
    _engine().flush(ns.name)
    for probe in _seeded_battery():
        control = loop.run_until_complete(stimuli.observe(ns, probe.stimulus, identity=probe.identity))
        assert control.on_wire is True, f"POSITIVE CONTROL FAILED for the seeded battery: {control.describe()}"

    dual, ipv6_off, emergency = _seeded_catalogue()
    oracle = _seeded_oracle(ns)
    with patch("ttp.tor_detect.is_ipv6_supported", return_value=True):
        dual_ruleset = _capture_ttp_ruleset()
    reports = [
        loop.run_until_complete(seeded_faults.run(dual, dual_ruleset, oracle)),
        loop.run_until_complete(seeded_faults.run(ipv6_off, _capture_ttp_ruleset(disable_ipv6=True), oracle)),
        loop.run_until_complete(seeded_faults.run(emergency, _emergency_ruleset(), oracle)),
    ]
    report = seeded_faults.SeededReport(tuple(r for each in reports for r in each.results))
    print("\n" + report.describe())
    assert report.passed, report.describe()
