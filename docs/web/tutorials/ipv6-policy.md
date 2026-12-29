# Configuring Dual-Stack & Drop Policies

This tutorial explains how TTP manages IPv6 traffic: blocked by default, or routed through Tor with `--ipv6`.

---

## 1. Dual-Stack IPv6 Redirection (`--ipv6`)

With `--ipv6`, TTP intercepts both IPv4 and IPv6 traffic. Outbound TCP connections over IPv6 are redirected to Tor TransPort via dual-stack `nftables` rules in the `inet ttp` table:

```bash
# Start TTP with dual-stack redirection
sudo ttp start --ipv6
```

In dual-stack mode:

* IPv4 TCP traffic is redirected to Tor `127.0.0.1:9041`.
* IPv6 TCP traffic is redirected to Tor `[::1]:9041`.
* DNS queries over IPv4 and IPv6 are bound to Tor DNSPort.

### What your local network can see

With `--ipv6`, one kind of IPv6 message leaves outside Tor: neighbour discovery, which
finds the router on your local network. IPv4 has the same thing, ARP, and it is visible
in every session.

* **What it shows:** devices on the same local network can see that your machine is
  there, and which neighbour it is looking for. It never contains the sites you visit,
  and routers do not forward it to the Internet.
* **What is allowed:** only the messages the system itself sends, plus the question "is
  there a router?" to the local network. A program that writes its own neighbour message
  is blocked, even as root.
* **Why it is needed:** traffic you keep outside Tor, such as a bypassed user or
  `--lan-bypass`, stops over IPv6 as soon as the system forgets the router's address.

Without `--ipv6` none of this leaves. Multicast listener reports, which some switches
use to decide where to send multicast, stay blocked in both cases.

---

## 2. Default Outbound IPv6 Drop Policy

IPv6 is blocked by default: a smaller surface, and no dependency on a correct IPv6 loopback and router setup. Without `--ipv6`, TTP drops all outbound IPv6 traffic:

```bash
# Start TTP enforcing zero IPv6 outbound traffic (the default)
sudo ttp start
```

`--no-ipv6` selected this before 0.6.0. It is still accepted, with a deprecation notice, and is removed in 0.8.0.

Without `--ipv6`, or when the host has no IPv6 loopback to redirect to, TTP puts `meta nfproto ipv6 drop` at the top of `filter_out`, ahead of every exemption: no IPv6 packet leaves, including from bypassed users and groups.

---

## 3. Verifying IPv6 Leak Prevention

To verify that IPv6 traffic is properly handled or blocked:

```bash
# Run automated TTP connectivity checks
sudo ttp check

# Attempt IPv6 ping (should fail or time out without --ipv6)
ping -c 2 -6 2001:4860:4860::8888 || echo "IPv6 outbound blocked."

# Verify public exit IP address via IPv6 endpoint
curl -6 -s https://api64.ipify.org || echo "IPv6 direct access disabled."
```

Without `--ipv6`, direct IPv6 connections will fail cleanly while all system networking continues safely over IPv4 Tor circuits.
