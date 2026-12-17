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
