<!--
Copyright (c) 2026 onyks-os
SPDX-License-Identifier: MIT
-->

# What Is Always On, What Is Optional

A session's protection has four parts. The first two cannot be turned off, and the
table says which options remove the others. Everything else is a choice, and most
choices trade protection for convenience.

## Always on

| Part | What it does | When it is missing |
| :--- | :--- | :--- |
| Firewall rules | Send TCP and DNS to Tor and reject the rest. If Tor stops, traffic is blocked, not sent directly | Never |
| DNS overlay | Points the system's resolver at Tor, without changing `/etc/resolv.conf` | Never |
| TTP's own Tor | Runs apart from any Tor you already have, on its own ports | With `--external-daemon` you run Tor, and answer for its settings |
| Watchdog | Checks the other three. Restarts a failed Tor once, and blocks all traffic if the session is no longer intact | With `--no-watchdog`, for debugging only, and with `--external-daemon` |

Without the watchdog the rules still block what Tor cannot carry, but nothing
notices if another program changes them. A frontend for TTP must not offer
`--no-watchdog`. In `/etc/ttp/ttp.conf`, `watchdog.enabled = false` does the same.

## Optional, and what each one costs

All of these are off unless you ask for them.

| Option | What changes | What you give up |
| :--- | :--- | :--- |
| `--lan-bypass` | Printers, NAS and other LAN devices are reachable | That traffic is outside Tor, in cleartext. The LAN sees your machine |
| `--split-tunnel-user`, `--split-tunnel-group` | Those users or groups skip Tor | What they send shows your IP address, DNS queries they send themselves included |
| `sudo ttp split-tunnel COMMAND` | One command and its children skip Tor | The same, for that command |
| `--allow-root` | Root's programs skip Tor | The same, for every service that runs as root |
| `--ipv6` | IPv6 goes through Tor instead of being blocked | A second address family that the rules have to get right. Your local network [sees the machine](../tutorials/ipv6-policy.md#what-your-local-network-can-see) look for its router, as it does with IPv4 |
| `--external-daemon` | You supply the Tor process | TTP's own Tor and the watchdog |
| `--use-bridges`, `--bridge`, `--bridge-file` | Tor connects through bridges | Nothing in the rules. You trust the bridge as you would a guard |
| `--require-vpn` | Tor may connect only through the VPN you name | Nothing in the rules. It refuses `--lan-bypass`, `--split-tunnel-user`, `--split-tunnel-group`, `--allow-root` and `--external-daemon` |
| `--notifications` | Problems also appear on the desktop | Nothing in the rules. The desktop's notification history may keep them |
| `--verbose`, `--log-format` | More detail, or JSON | Nothing in the rules. More detail is recorded about the session |

A program that skips Tor still resolves names through Tor when it asks the system.
The site it then contacts sees your address all the same.

The packages also install a polkit rule. It lets the watchdog's own account manage
TTP's two services, Tor and the watchdog, and grants nothing to other users.

`sudo ttp status` shows how the running session is configured.

## What is kept, and where

A session lives in memory on purpose, so that a crash or a reboot leaves nothing
to repair.

| Where | What | Until |
| :--- | :--- | :--- |
| `/run/ttp` (memory) | The session record and the resolver file | `ttp stop`, or a reboot |
| `/run/ttp/ttp.log`, `/run/tor/ttp` (memory) | TTP's log and Tor's configuration, bridges included. Only root and Tor's account can read them | A reboot |
| `/run/systemd` (memory) | TTP's services and its setting for systemd-resolved | `ttp stop`, or a reboot |
| `/var/lib/tor/ttp` (disk) | Tor's entry guards and its copy of the network's directory | You delete it: uninstalling TTP leaves it |
| `/var/lib/ttp` (disk) | Two small markers: the SELinux policy version, and that a one-time message was shown | `sudo ttp uninstall`, or the package's removal; `scripts/uninstall.sh` removes the whole folder |
| systemd's journal (often disk) | The messages of TTP's Tor and of the watchdog | Your journal settings |

**The journal can outlive the session.** Many distributions keep it on disk. It then
shows when sessions ran, and Tor's messages can name the bridges it used. To keep
the journal in memory, set `Storage=volatile` in `/etc/systemd/journald.conf` and
restart `systemd-journald`. This applies to every service on the machine, and
earlier entries stay on disk until you remove them.
