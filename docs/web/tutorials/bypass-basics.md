# Running Applications Outside Tor (Bypass Modes)

This tutorial demonstrates how to exclude specific system users, groups, local networks, or individual CLI processes from transparent Tor proxying using TTP.

---

## 1. Local Network Bypass (LAN Exclusion)

By default, local networks go through Tor like everything else: a printer or a NAS on the LAN cannot be reached during the session. `sudo ttp start --lan-bypass` leaves them out of Tor: the RFC 1918 ranges `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local `169.254.0.0/16`, and with IPv6 `fc00::/7` and `fe80::/10`. DNS is the exception: a query to a LAN resolver is still redirected to Tor.

Traffic to those ranges leaves in cleartext, outside Tor, and `ttp start` warns about it. To check that the LAN is reachable:

```bash
# Start TTP with the LAN bypass open
sudo ttp start --lan-bypass

# Test local router or LAN service access
ping -c 2 192.168.1.1
```

`--no-lan-bypass` is deprecated: it repeats the default and will be removed in 0.8.0.

### Starting TTP over SSH

Replies to a connection that another host opened, such as an SSH session, leave
only through an exemption. `ttp start` and `ttp restart` therefore refuse to run
inside an SSH session they would cut, before changing anything:

- from a LAN address, add `--lan-bypass` (and `--ipv6` for an IPv6 peer) to keep it;
- from a public address the session cannot be kept: start TTP from a local console;
- with `--allow-root` the session is not refused: sshd accepts connections as
  root, so its replies are root's and leave directly. `--split-tunnel-user` and
  `--split-tunnel-group` do not keep it, whichever account logged in.

Other inbound TCP connections that the session would cut are listed as a warning.

---

## 2. Executing Single Commands Outside Tor (`ttp split-tunnel`)

To execute a specific command as an unproxied process without stopping the active TTP session, use `sudo ttp split-tunnel`:

```bash
# Run a network request directly over standard ISP interface
sudo ttp split-tunnel curl -s https://api.ipify.org

# Launch a local development server unproxied
sudo ttp split-tunnel python3 -m http.server 8080
```

`sudo ttp split-tunnel` executes the command inside a transient `systemd` scope in `ttp-bypass.slice`, which TTP's ruleset exempts by cgroup. It runs as the invoking user (`SUDO_UID` / `SUDO_GID`) without root's supplementary groups. Its children are outside Tor too, even those that go on after the command ends.

!!! warning "What leaves in cleartext"
    Every connection the command makes shows your real IP address, and your provider
    sees where it goes.

    DNS has two cases:

    - **A query the program sends itself** to a DNS server (`dig @9.9.9.9`, a browser
      with its own DNS, DoH or DoT) leaves in cleartext, or straight to that server
      if encrypted. The server and your provider can link the name to you.
    - **A name asked of the system** (what `curl`, `ssh` and most programs do) is still
      resolved through Tor, because `/etc/resolv.conf` points to Tor during a session.
      This does not hide the visit: the connection that follows leaves in cleartext.

    Treat everything the command does, DNS included, as visible.

The command needs an active session. With `--require-vpn` it is refused. Without
`--ipv6` its IPv6 is blocked like everyone else's.

!!! note "0.5.2 and earlier"
    The command was called `ttp bypass` and had no effect: the firewall looked for the command in the wrong
    cgroup. Its TCP went through Tor and its UDP was blocked.

---

## 3. Persistent User and Group Exclusion

If a specific system service, daemon, or user account must permanently bypass transparent proxying:

```bash
# Exclude a specific system user by username
sudo ttp start --split-tunnel-user devuser

# Exclude a system group
sudo ttp start --split-tunnel-group bypass-users
```

Verify that the process running under the excluded user accesses the network directly:

```bash
sudo -u devuser curl -s https://api.ipify.org
```

---

## 4. See Who Is Outside Tor

```bash
sudo ttp status
```

The `Split tunnel` line is always there. It says `none`, or names the users and groups
outside Tor, root if you used `--allow-root`, and how many `ttp split-tunnel` commands
are running now. `sudo ttp status --json` has the same under `split_tunnel`. The LAN
bypass has a line of its own.

`--bypass-user`, `--bypass-group` and `ttp bypass` are the names used before 0.6.0. They
still work, print a notice, and will be removed in 0.8.0.
