# Cross-model security review (#248)

TTP is written by AI agents (see the README's AI policy). The model that wrote
a change also wrote its tests and oracles, so their blind spots line up. A
reviewer from **another model family** does not share them: a Claude-authored
PR is reviewed by Codex, and the other way round.

## When

A PR that touches any of:

- a critical module: `ttp/firewall/`, `ttp/watchdog/`, `ttp/runtime_records.py`,
  `ttp/vpn_guard.py`, `ttp/tor_config.py`, `ttp/dns.py`, `ttp/dns_policy.py`,
  `ttp/notifications/`;
- `packaging/` (polkit rules, systemd units), `scripts/install*.sh`;
- anything that crosses a privilege boundary (root, the Tor account,
  `ttp-watchdog`, the desktop user).

## Input

Give the reviewer the diff, the touched modules in full, and the ADRs in
`docs/decisions/` that the touched code implements. **Do not** give it the PR
description or the commit messages: the reviewer must not inherit the author's
premises.

## Prompt

> You are reviewing a change to TTP, a tool that forces all traffic of a
> Linux host through Tor with nftables. A wrong change leaks traffic outside
> Tor or lets an unprivileged user change what root does. Ignore style.
> Report only defects you can show with a concrete input or sequence of
> events, each with file and line. For each item in the checklist below, say
> what you checked and whether you found a defect. Do not trust the tests in
> the diff: they were written by the same author as the code.

## Checklist

1. **Fail-open paths:** an error, timeout or unexpected value that lets
   traffic through instead of blocking it.
2. **Swallowed exceptions:** `except` blocks that continue as if the step
   succeeded.
3. **TOCTOU on files:** a path checked, then opened or replaced later;
   symlinks; files in directories another user can write.
4. **Mode and owner** of every file and directory created, and the umask they
   inherit.
5. **IPv4/IPv6 parity:** a rule, check or teardown that covers one family only.
6. **Teardown:** on SIGTERM, SIGINT and a crash (SIGKILL, then
   `ttp stop --restore-only`), everything the change sets up is undone, and
   nothing leaks in between.
7. **Untrusted input across a privilege boundary:** values from the user,
   the Tor account, files or sockets reaching root-side code without
   validation.

## Recording the result

Post the findings on the PR. The author marks each one **confirmed** or
**false positive**, with one line of reason. After 10 reviewed PRs, the
precision (confirmed / total) goes on #248. The review stays only if at least
one real defect was confirmed.
