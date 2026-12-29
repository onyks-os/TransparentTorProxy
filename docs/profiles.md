# TTP – Advanced Security & Usage Profiles

This document details the recommended security and usage profiles for Transparent Tor Proxy (TTP). Depending on your threat model, operational requirements, and target environment, you can configure TTP using one of the profiles below.

---

## 1. Daily Privacy Profile (Standard)

* **Goal**: Anonymize general browsing, bypass geographic restrictions, or hide ISP snooping with minimal overhead.
* **Command**:

  ```bash
  sudo ttp start
  ```

* **Why**: The strictest settings, and the default since 0.6.0. TCP and DNS go through Tor, everything else is rejected, IPv6 is blocked and the watchdog checks the session throughout. Printers, NAS and other LAN devices are unreachable: add `--lan-bypass` if you need them. [What is always on, what is optional](web/explanation/guarantees.md) lists what each option costs.

## 2. Administrative / Maintenance Profile

* **Goal**: Perform local updates (e.g., `apt update`, `dnf upgrade`) or maintenance that requires high bandwidth or direct native route while Tor is active, or speed up initial bootstrapping.
* **Command**:

  ```bash
  sudo ttp start --allow-root
  ```

* **Why**: Routes all default user/system processes through Tor, but exempts system root processes (`uid 0`) allowing them to communicate directly in cleartext for updates or troubleshooting. (Use with caution: increases risk of tool/script leaks if run under `sudo`).

---

## 3. Split Tunneling Profile

* **Goal**: Route all network traffic through Tor except for specific system users or groups (e.g. running a local media server, backups, or gaming in cleartext).
* **Command**:

  ```bash
  sudo ttp start --split-tunnel-user mediauser --split-tunnel-group backup
  ```

* **Why**: Uses `nftables` exceptions to allow the matching local user IDs or group IDs to communicate directly to the cleartext internet, bypassing redirection. DNS queries they send to a server themselves leave directly too; names they ask of the system still go through Tor. The emergency killswitch does not exempt them: if the watchdog engages it, everything but loopback is dropped, bypassed users included.

---

## 4. Censorship Circumvention Profile (Tor Bridges)

* **Goal**: Connect to the Tor network in censored environments where standard Tor entry nodes are blocked.
* **Command**:

  ```bash
  sudo ttp start --use-bridges --bridge-file /path/to/my_bridges.txt
    ```

* **Why**: Configures Tor to connect via bridges. If pluggable transports like `obfs4proxy` or `snowflake-client` are needed, TTP automatically checks their presence and raises an error if they are missing.

---

## 5. Bring Your Own Daemon (BYOD) Profile

* **Goal**: Use a Tor you already run and configure, instead of the one TTP manages. The system still needs systemd.
* **Command**:

  ```bash
  # 1. Start Tor manually on target ports (e.g. TransPort 9041, DNSPort 9054)
  # 2. Start TTP delegating daemon control to the host
  sudo ttp start --external-daemon --transport-port 9041 --dns-port 9054
  ```

* **Why**: TTP does not start, stop or configure Tor. It checks that Tor listens on the two ports, and finds its account from the owner of the TransPort (`--tor-uid` overrides it). That account is exempt from the rules, so give Tor one of its own. If the external Tor daemon crashes, routing continues to fail closed safely. The watchdog cannot run in this mode, because it supervises TTP's own Tor service: nothing notices if the rules or the DNS overlay change.
