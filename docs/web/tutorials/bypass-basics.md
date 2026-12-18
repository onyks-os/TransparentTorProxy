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
  root, so its replies are root's and leave directly. `--bypass-user` and
  `--bypass-group` do not keep it, whichever account logged in.

Other inbound TCP connections that the session would cut are listed as a warning.

---

## 2. Executing Single Commands Outside Tor (`ttp bypass`)

To execute a specific command as an unproxied process without stopping the active TTP session, use `sudo ttp bypass`:

```bash
# Run a network request directly over standard ISP interface
sudo ttp bypass curl -s https://api.ipify.org

# Launch a local development server unproxied
sudo ttp bypass python3 -m http.server 8080
```

`sudo ttp bypass` executes the command inside a transient `systemd` scope in `ttp-bypass.slice`, which TTP's ruleset exempts by cgroup. It runs as the invoking user (`SUDO_UID` / `SUDO_GID`) without root's supplementary groups. Everything it sends, DNS included, leaves in cleartext.

---

## 3. Persistent User and Group Exclusion

If a specific system service, daemon, or user account must permanently bypass transparent proxying:

```bash
# Exclude a specific system user by username
sudo ttp start --bypass-user devuser

# Exclude a system group
sudo ttp start --bypass-group bypass-users
```

Verify that the process running under the excluded user accesses the network directly:

```bash
sudo -u devuser curl -s https://api.ipify.org
```

---

## 4. Session Status Verification

Inspect active bypass rules and excluded entities:

```bash
sudo ttp status
```

The output confirms active session parameters, including registered bypass UIDs, GIDs, and LAN exclusion state.
