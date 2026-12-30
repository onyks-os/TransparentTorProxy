# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Stateless Firewall Module - Pure ruleset string generator."""

import subprocess

from ttp.paths import resolve
from ttp.virtual_addresses import VIRTUAL_IPV4, VIRTUAL_IPV6

#: The cgroup of ``systemd-run --slice=ttp-bypass``, from the cgroup root. systemd
#: reads the dash as nesting, so ttp-bypass.slice lives inside ttp.slice.
BYPASS_CGROUP = "ttp.slice/ttp-bypass.slice"
BYPASS_MATCH = f'socket cgroupv2 level 2 "{BYPASS_CGROUP}"'

#: The slice ttp-tor.service runs in, and its cgroup from the cgroup root.
TOR_SLICE = "ttp-tor.slice"
TOR_CGROUP = f"ttp.slice/{TOR_SLICE}"


def _cgroup_match(cgroup: str) -> str:
    """The nftables expression for a socket's ancestor at the depth of *cgroup*, with its path."""
    return f'socket cgroupv2 level {cgroup.count("/") + 1} "{cgroup}"'


def _tor_cgroup(tor_uid: int) -> str:
    """The cgroup that holds every process of the Tor account, or ``""``.

    ttp-tor.service has a slice of its own. An external Tor is a system service
    on most hosts, and its own cgroup is replaced when it restarts:
    ``system.slice`` stays, and keeps login sessions out. Anything else (a Tor
    started by hand, a kernel without cgroup v2) has no stable cgroup to name.
    """
    from pathlib import Path

    found = []
    for process in Path("/proc").glob("[0-9]*"):
        try:
            # Not the owner of the directory: Tor forbids debuggers, and root owns it then.
            status = (process / "status").read_text()
            if f"\nUid:\t{tor_uid}\t" not in status:
                continue
            found += [ln[4:] for ln in (process / "cgroup").read_text().splitlines() if ln.startswith("0::/")]
        except OSError:
            continue  # the process ended meanwhile
    if any(path.startswith(f"{TOR_CGROUP}/") for path in found):
        return TOR_CGROUP
    if found and all(path.startswith("system.slice/") for path in found):
        return "system.slice"
    return ""


def _has_cgroup_bypass_support(cgroup: str = BYPASS_CGROUP) -> bool:
    """Check if the kernel supports cgroupv2 socket matching by testing a dummy rule for *cgroup*.

    Returns:
        bool: True if ``nft --check`` succeeds for cgroupv2 matching rules, False otherwise.
    """
    from pathlib import Path

    cgroup_path = Path("/sys/fs/cgroup") / cgroup
    try:
        cgroup_path.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass

    test_ruleset = f"""
    table inet ttp_cgroup_test {{
        chain output {{
            type filter hook output priority filter;
            {_cgroup_match(cgroup)} accept
        }}
    }}
    """
    try:
        res = subprocess.run(
            [resolve("nft"), "--check", "-f", "-"],
            input=test_ruleset,
            capture_output=True,
            text=True,
            timeout=10,
        )
        if res.returncode == 0:
            return True
    except Exception:
        pass

    return False


def _build_ruleset(
    tor_uid: int,
    transport_port: int,
    dns_port: int,
    ipv6_avail: bool,
    allow_root: bool,
    lan_bypass: bool,
    bypass_uids: list[int] | None,
    bypass_gids: list[int] | None,
    resolved_uid: int | None,
    cgroup_bypass: bool,
    vpn_transport: str = "",
    tor_cgroup: str = "",
) -> str:
    """Build and return the nftables ruleset string for the TTP session.

    This is a **pure function**: it takes all required configuration data as arguments
    and renders the complete nftables ruleset string with no side effects.
    It never calls ``nft`` directly or touches system state.

    Invariant properties encoded in the ruleset:
        1. Non-exempt local traffic MUST NOT leave the system in cleartext.
        2. DNS traffic (UDP/TCP port 53) MUST be redirected to Tor DNSPort.
        3. TCP traffic MUST be redirected to Tor TransPort.
        4. Non-TCP, non-DNS traffic (ICMP, generic UDP) MUST be rejected.

    Args:
        tor_uid: System UID of the Tor daemon process to exempt from transparent proxying.
        transport_port: Local TCP port where Tor is listening for transparent proxying.
        dns_port: Local UDP/TCP port where Tor is listening for DNS resolution.
        ipv6_avail: Whether IPv6 routing is active and supported on the host loopback.
        allow_root: If True, allows root (UID 0) processes to bypass proxying.
        lan_bypass: If True, excludes RFC 1918 and Link-Local subnets from redirection.
        bypass_uids: Optional list of UIDs exempted from transparent proxying.
        bypass_gids: Optional list of GIDs exempted from transparent proxying.
        resolved_uid: Optional UID of ``systemd-resolved`` to enforce fail-closed DNS drops.
        cgroup_bypass: If True, enables cgroupv2 socket bypass for ``ttp-bypass.slice``.
        tor_cgroup: The cgroup Tor's sockets belong to; only they receive DNS on the DNSPort.
            Empty when it is not known: then the rule is left out.

    Returns:
        str: Rendered nftables ruleset string ready for ``nft -f``.
    """
    lan_rule = ""
    lan6_rule = ""
    if lan_bypass:
        lan_rule = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } accept"
        if ipv6_avail:
            lan6_rule = "ip6 daddr { fc00::/7, fe80::/10 } accept"

    root_rule = "meta skuid 0 accept" if allow_root else ""

    # Bypass rules for nat output and filter_out chains
    bypassed = [
        *([BYPASS_MATCH] if cgroup_bypass else []),
        *(f"meta skuid {uid}" for uid in bypass_uids or []),
        *(f"meta skgid {gid}" for gid in bypass_gids or []),
    ]
    bypass_rules_filter = [f"{who} accept" for who in bypassed]
    # Root must skip the redirect too: exempt in filter_out alone, its TCP still went to Tor
    # while its UDP left in cleartext.
    bypass_rules_nat: list[str] = []
    for who in [*(["meta skuid 0"] if allow_root else []), *bypassed]:
        # Loopback DNS keeps its redirect: /etc/resolv.conf names 127.0.0.1, where only
        # Tor answers, so without it nobody exempt could resolve a name.
        bypass_rules_nat.append(f"{who} ip daddr != 127.0.0.1 accept")
        if ipv6_avail:
            bypass_rules_nat.append(f"{who} ip6 daddr != ::1 accept")
    bypass_rules_nat_str = "\n                ".join(bypass_rules_nat) if bypass_rules_nat else ""
    bypass_rules_filter_str = "\n                ".join(bypass_rules_filter) if bypass_rules_filter else ""

    # systemd-resolved leak-prevention rules
    resolved_rules: list[str] = []
    if resolved_uid is not None:
        resolved_rules.append(f"meta skuid {resolved_uid} ip daddr != 127.0.0.1 drop")
        if ipv6_avail:
            resolved_rules.append(f"meta skuid {resolved_uid} ip6 daddr != ::1 drop")
    resolved_rules_str = "\n            ".join(resolved_rules) if resolved_rules else ""

    # Loopback rules
    loopback_ipv4 = "ip daddr 127.0.0.0/8 accept"
    loopback_ipv6 = "ip6 daddr ::1 accept" if ipv6_avail else ""

    # DNS redirection
    dns_redirect_ipv4 = (
        f'udp dport 53 counter name "dns_redirected" dnat ip to 127.0.0.1:{dns_port}'
        f'\n                tcp dport 53 counter name "dns_redirected" dnat ip to 127.0.0.1:{dns_port}'
    )
    dns_redirect_ipv6 = (
        f'\n                udp dport 53 counter name "dns_redirected" dnat ip6 to [::1]:{dns_port}'
        f'\n                tcp dport 53 counter name "dns_redirected" dnat ip6 to [::1]:{dns_port}'
        if ipv6_avail
        else ""
    )

    # TCP transparent proxy redirection
    tcp_redirect_ipv4 = f'ip protocol tcp counter name "tcp_redirected" dnat ip to 127.0.0.1:{transport_port}'
    tcp_redirect_ipv6 = (
        f'\n                meta l4proto tcp counter name "tcp_redirected" dnat ip6 to [::1]:{transport_port}'
        if ipv6_avail
        else ""
    )

    # A virtual address returned for an onion is a Tor handoff, never a LAN
    # destination. Match it before LAN accepts, including in prerouting.
    virtual_tcp_ipv4 = f'ip daddr {VIRTUAL_IPV4} {tcp_redirect_ipv4} comment "ttp automap TCP"'
    virtual_tcp_ipv6 = (
        f'ip6 daddr {VIRTUAL_IPV6} {tcp_redirect_ipv6.strip()} comment "ttp automap TCP"' if ipv6_avail else ""
    )
    # If DNAT was bypassed, or a protocol unsupported by Tor is attempted, do
    # not let the LAN/local-address exemptions release the synthetic packet.
    virtual_guard_ipv4 = f'ip daddr {VIRTUAL_IPV4} counter name "cleartext_rejected" reject comment "ttp automap guard"'
    virtual_guard_ipv6 = (
        f'ip6 daddr {VIRTUAL_IPV6} counter name "cleartext_rejected" reject comment "ttp automap guard"'
        if ipv6_avail
        else ""
    )

    ipv6_leak_prevention = "" if ipv6_avail else "meta nfproto ipv6 drop"
    # Neighbour discovery (#406). The kernel's own packets have a socket but no owner, so
    # skuid does not match them; every program's socket has one, and none is 2^32-1.
    neighbour_discovery = (
        """icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } meta skuid != 4294967295 counter name "cleartext_rejected" reject
            ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
            ip6 hoplimit 255 ip6 daddr ff02::2 icmpv6 type nd-router-solicit accept"""
        if ipv6_avail
        else ""
    )
    # The sport rule of filter_out stops another listener's answer, but a UDP query is
    # delivered without one. With no socket at all the rule does not match, and the
    # sender still gets the kernel's port unreachable.
    foreign_dns_listener = ""
    if tor_cgroup:
        match = _cgroup_match(tor_cgroup).replace(' "', ' != "')
        foreign_dns_listener = f'iifname "lo" udp dport {dns_port} {match} drop'
    loopback_in_ipv6 = 'iifname != "lo" ip6 daddr ::1 drop' if ipv6_avail else ""

    # DNS that reaches filter_out without having been redirected (#29). Keyed on
    # the *original* destination port, so a rewrite to another port is caught too.
    # Original direction only: a reply on a redirected connection - the kernel's
    # RST when nothing listens on the DNSPort - still carries proto-dst 53 in its
    # original tuple, but is addressed to the client, not to loopback.
    # A connection the kernel already knew when the table was loaded (`ct status
    # confirmed`: this is not its first packet) never passes the redirect. That is
    # no fault of the redirect, so it is refused first, off the alarm counter,
    # whatever its state: a LAN resolver that answered before `ttp start` would
    # otherwise go on being asked in cleartext through the LAN bypass.
    known_conn = "ct direction original ct status confirmed"
    # A packet the kernel places in no connection (a reset for one it forgot) has
    # no original port to match, and the LAN bypass would accept it: by its own port.
    stray_dns = "ct state { invalid, untracked } meta l4proto { tcp, udp } th dport 53"
    dns_ipv4 = "ct original proto-dst 53 ip daddr != 127.0.0.0/8"
    dns_ipv6 = "ct original proto-dst 53 ip6 daddr != ::1"
    unredirected_dns_ipv4 = (
        f'{stray_dns} ip daddr != 127.0.0.0/8 counter name "cleartext_rejected" drop'
        f'\n            meta l4proto tcp {known_conn} {dns_ipv4} counter name "cleartext_rejected" reject with tcp reset'
        f'\n            meta l4proto udp {known_conn} {dns_ipv4} counter name "cleartext_rejected" reject'
        f"\n            meta l4proto {{ tcp, udp }} ct state new ct direction original {dns_ipv4} "
        'counter name "dns_unredirected_rejected" reject'
    )
    unredirected_dns_ipv6 = (
        f'{stray_dns} ip6 daddr != ::1 counter name "cleartext_rejected" drop'
        f'\n            meta l4proto tcp {known_conn} {dns_ipv6} counter name "cleartext_rejected" reject with tcp reset'
        f'\n            meta l4proto udp {known_conn} {dns_ipv6} counter name "cleartext_rejected" reject'
        f"\n            meta l4proto {{ tcp, udp }} ct state new ct direction original {dns_ipv6} "
        'counter name "dns_unredirected_rejected" reject'
        if ipv6_avail
        else ""
    )

    # The alarm counters (tcp_unredirected_rejected, dns_unredirected_rejected)
    # must be unreachable while the redirect works. Only the first packet of a new
    # connection in its original direction can show that: a flow opened before
    # `ttp start` never passes NAT, and stays `new` until it is answered (the rule
    # at 4b takes its packets), and the host's reply to an inbound packet is not a
    # connection of its own. UDP is never redirected, so it is ordinary blocked
    # cleartext, not an alarm.
    new_conn = "ct state new ct direction original"

    return f"""
    table inet ttp {{
        # Named counters. A counter is per-rule state that survives the rule
        # being matched, so it answers questions an absence cannot: whether the
        # redirect a probe relies on actually fired, and whether a rule that
        # should be unreachable ever did.
        counter dns_redirected {{ }}
        counter tcp_redirected {{ }}
        counter tcp_unredirected_rejected {{ }}
        counter cleartext_rejected {{ }}
        counter dns_unredirected_rejected {{ }}

        # nat prerouting: kept for a future gateway mode (see ROADMAP); today it has no effect.
        # It DNATs DNS and TCP arriving from other interfaces (VMs, containers) to Tor's loopback
        # ports, but the kernel drops a packet from another interface addressed to loopback
        # (route_localnet=0, which TTP never changes) and filter_in drops it even if that setting
        # is on. So this traffic does not reach Tor and does not leave: it is lost. TTP is not a
        # gateway, and nothing here should be read as sandboxing other machines' traffic.
        chain prerouting {{
            type nat hook prerouting priority dstnat; policy accept;
            # Redirect external DNS queries to local Tor DNSPort
            {dns_redirect_ipv4}
            {dns_redirect_ipv6}
            {virtual_tcp_ipv4}
            {virtual_tcp_ipv6}
            # Exempt LAN/local subnets from redirection
            {lan_rule}
            {lan6_rule}
            # Redirect external TCP connections to local Tor TransPort
            {tcp_redirect_ipv4}
            {tcp_redirect_ipv6}
        }}

        # nat output: Hijacks local outbound TCP and DNS traffic, redirecting it to Tor ports.
        # Hook: output, priority -150 (dstnat, runs before routing decisions are finalized).
        # Invariant: Traffic from Tor daemon, bypassed processes, LAN destination, and loopback bypasses redirection.
        chain output {{
            type nat hook output priority -150; policy accept;

            # 1. Tor user EXEMPTION: Allow the Tor daemon to reach the real internet to build circuits.
            meta skuid {tor_uid} accept

            # 1b. Bypass users and groups: Allow whitelisted processes to connect to cleartext WAN.
            {bypass_rules_nat_str}

            # 2. DNS Redirection: Redirect outbound cleartext DNS queries (UDP/TCP port 53) to local Tor DNSPort.
            # Positioned before LAN bypass to prevent DNS leaking via local DNS servers.
            {dns_redirect_ipv4}
            {dns_redirect_ipv6}

            # Tor virtual destinations take precedence over LAN exceptions.
            {virtual_tcp_ipv4}
            {virtual_tcp_ipv6}

            # 3. LAN Bypass: Allow direct local subnet communication (non-DNS) for printer/shares.
            {lan_rule}
            {lan6_rule}

            # 4. Local Exemption: Allow loopback traffic to loopback interface.
            {loopback_ipv4}
            {loopback_ipv6}

            # 5. TCP Redirection: Redirect all remaining outbound TCP traffic to Tor's TransPort.
            {tcp_redirect_ipv4}
            {tcp_redirect_ipv6}
        }}

        # filter_out: The fail-safe "guillotine". Rejects any cleartext packet that escapes nat output.
        # Hook: output, priority filter (standard filter hook, runs after routing decisions).
        # Invariant: ∀ packet ∉ (Tor daemon, bypassed, LAN, loopback) → REJECT.
        chain filter_out {{
            type filter hook output priority filter; policy accept;

            # 1. Allow the Tor daemon to send TCP traffic directly to WAN guards/bridges.
            # Deliberately ahead of the kill-switch below: in --external-daemon mode TTP never
            # writes the torrc, so an externally managed Tor may legitimately reach an IPv6 guard
            # or bridge. In managed mode tor_config already emits "ClientUseIPv6 0" whenever IPv6
            # is unavailable, so this exemption is inert there.
            meta skuid {tor_uid} accept

            # 1-. Tor's TransPort and DNSPort are unprivileged ports that any local user
            # can bind while Tor is not holding them. Only Tor, accepted just above, may
            # answer from them, so another listener never completes a handshake or
            # sends a DNS reply. A packet with no socket (the kernel's reset when
            # nothing listens) has no skuid and is not matched.
            oifname "lo" meta l4proto {{ tcp, udp }} th sport {{ {transport_port}, {dns_port} }} meta skuid != {tor_uid} drop

            # Required VPN transport and underlay control precede family drops.
            {vpn_transport}

            # 1a. IPv6 Leak Prevention: drop every remaining IPv6 packet when IPv6 is disabled or
            # unrouteable. This MUST precede every exemption below. "meta skuid", "meta skgid" and
            # "socket cgroupv2" are family-agnostic - unlike the ip-scoped LAN and loopback rules -
            # and per nft(8) "accept" is an absolute verdict that terminates evaluation of this
            # chain, so an exemption placed first hides this drop from the packet entirely.
            {ipv6_leak_prevention}

            # 1b. Bypass users and groups: Allow whitelisted processes to transmit in cleartext.
            {bypass_rules_filter_str}

            # 1c. systemd-resolved fail-closed policy: Prevent resolved from leaking DNS queries directly to WAN.
            {resolved_rules_str}

            # 2. Allow root processes if explicitly requested (e.g. system updates/Tor bootstrapping).
            {root_rule}

            # 2-. IPv6 neighbour discovery, only when IPv6 is on: how the host finds its gateway,
            # and is found, as ARP does for IPv4 outside this table. Without it, exempt IPv6
            # traffic stops once the kernel forgets the gateway (#406). Only the kernel's own
            # messages: a program could write data into one. A network manager sends its router
            # solicitation itself; ff02::2 is on this link and no router forwards it.
            {neighbour_discovery}

            # 2a. Un-redirected DNS: a query whose original destination was port 53
            # but which is not headed for Tor's DNSPort on loopback. Unreachable
            # while nat output is the first nat chain to see the connection, since
            # its DNS redirect precedes its LAN bypass. It is not guaranteed to be:
            # the kernel accepts nat chains down to priority -199, the first one to
            # bind a connection ends NAT evaluation for it, and a foreign chain that
            # DNATs DNS to a LAN resolver would otherwise be accepted by the LAN
            # bypass below and leave in cleartext. Must precede that bypass.
            {unredirected_dns_ipv4}
            {unredirected_dns_ipv6}

            # Synthetic destinations must never leave as ordinary LAN traffic.
            {virtual_guard_ipv4}
            {virtual_guard_ipv6}

            # 3. LAN Bypass: Allow local subnet filter bypass.
            {lan_rule}
            {lan6_rule}

            # 3a. Tor binds its DNSPort for UDP only, so a TCP listener there is never
            # Tor: the TCP DNS that nat redirects to it is refused instead.
            oifname "lo" tcp dport {dns_port} reject with tcp reset

            # 4. Allow loopback traffic.
            {loopback_ipv4}
            {loopback_ipv6}

            # 4a. Traffic to the host's own addresses never leaves it, the same class as
            # loopback. The case that needs it (#36) is the kernel's own error for a
            # rejected packet: its ICMP or TCP reset is addressed to the local source
            # address, and on a public address the catch-all below rejected that too,
            # so a connection open before `ttp start` never learned it was cut and hung
            # until its own timeout. Below 1a and 2a on purpose: IPv6 to a local v6
            # address and DNS DNATed to a local address must still be rejected there.
            fib daddr type local accept

            # 4b. A TCP connection opened before `ttp start`, unanswered or not, never passed
            # the redirect: refuse it here, before the alarm counters below, which one
            # retransmitted SYN would otherwise trip. The reset is the one of rule 8.
            meta l4proto tcp {known_conn} counter name "cleartext_rejected" reject with tcp reset

            # 5. Un-redirected TCP: for a non-bypassed process nat output (priority -150) has
            # already rewritten the destination to 127.0.0.1, which rule 4 accepted, and
            # whoever skips the redirect was accepted above too. So a new connection gets here
            # only if the redirect failed, whatever its destination: the watchdog treats a
            # count as an alarm. It would be refused at 8 anyway; this rule says why.
            # DoH and DoT need no rule of their own (ADR 0012).
            meta l4proto tcp {new_conn} counter name "tcp_unredirected_rejected" reject with tcp reset

            # 7. (The IPv6 kill-switch used to live here, after every exemption above, which
            # meant it never saw a packet from a bypassed principal. It is now at 1a.)

            # 8. Catch-all Reject: Drop/Reject all cleartext traffic not matching exemptions (e.g. UDP, ICMP, raw sockets, or pre-existing TCP connections).
            # TCP gets a reset rather than ICMP: an established socket treats ICMP port
            # unreachable as a soft error and keeps retransmitting, so an application that
            # only receives on a connection opened before `ttp start` hung until its own
            # timeout (#36). The reset ends it at its next packet. Same counter, so
            # `ttp status` still reports one number for blocked cleartext.
            meta l4proto tcp counter name "cleartext_rejected" reject with tcp reset
            counter name "cleartext_rejected" reject
        }}

        chain filter_forward {{
            # filter_forward: Complete isolation of forwarding plane to prevent bypass via Docker/VM routing.
            # Hook: forward (runs for packets routed through this host).
            # Invariant: Policy drop ensures no unproxied forwarding is permitted.
            type filter hook forward priority filter; policy drop;
        }}

        chain filter_in {{
            # filter_in: prerouting DNATs DNS and TCP from every interface to Tor's
            # loopback ports, and with net.ipv4.conf.*.route_localnet=1 the kernel
            # would deliver it. TTP is not a gateway: only lo may reach loopback.
            type filter hook input priority filter; policy accept;
            iifname != "lo" ip daddr 127.0.0.0/8 drop
            {loopback_in_ipv6}
            # The DNSPort is unprivileged: while Tor does not hold it, a local user can bind
            # it. DNS queries are delivered to Tor's own sockets only.
            {foreign_dns_listener}
        }}
    }}
    """
