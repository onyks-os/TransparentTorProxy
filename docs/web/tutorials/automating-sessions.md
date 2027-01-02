# Automating TTP via systemd and Scripts

This tutorial demonstrates how to integrate TTP into automated workflows, system startup units, and NetworkManager dispatcher scripts using structured logging and non-interactive flags.

---

## 1. Non-Interactive CLI Flags

When executing TTP inside automated scripts or background daemons, use non-interactive flags to format output and suppress interactive rich console displays:

* `--quiet` / `-q`: Suppress all progress banners, tables, and standard output. Only fatal errors are printed.
* `--log-format json`: Output structured JSON log entries suitable for log collectors (`journalctl`, Fluentd, Datadog).
* `--verbose` / `-v`: Include debug-level internal trace logs.

Example automated execution command:

```bash
sudo ttp --quiet --log-format json start
```

---

## 2. Run TTP as a systemd service

The native packages install a unit, `ttp.service`. It runs a plain `ttp start` and
`ttp stop`:

```bash
sudo systemctl start ttp     # start a session
sudo systemctl stop ttp      # end it
sudo systemctl enable ttp    # also start one at every boot; read the warning below
```

End a session you started this way with `systemctl stop ttp`, not `ttp stop`.
Otherwise systemd still considers the unit active, and the next `systemctl start ttp`
does nothing.

To add options, override the command:

```bash
sudo systemctl edit ttp
```

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/ttp --quiet start --lan-bypass
```

The source installer and pip do not install the unit. Take
[`packaging/ttp.service`](https://github.com/onyks-os/TransparentTorProxy/blob/main/packaging/ttp.service),
replace `/usr/bin/ttp` with the path `command -v ttp` prints, and save it as
`/etc/systemd/system/ttp.service`. Keep its three less obvious lines:

* `SuccessExitStatus=3 9`: with these codes the session is up. Without the line,
  systemd marks the unit as failed and `systemctl stop ttp` does nothing.
* `TimeoutStopSec=180`: `ttp stop` waits for the watchdog and Tor. Cut short, it
  leaves part of the session in place.
* `DefaultDependencies=no`: without it systemd runs `ttp stop` at shutdown, and
  programs that are still running send in cleartext until the network is down.

!!! warning "This is not protection from boot"
    TTP has no start-at-boot mode, and enabling the unit does not add one. The
    host is already on the network, in cleartext, before the session exists. DNS and
    NTP were observed leaving in that window when a reboot was measured
    ([security assessment, section 4.3](https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/security-assessment.md#43-lifecycle-transitions-what-is-measured-and-what-is-not)).
    If the session fails to start, the unit fails and the host stays in cleartext.
    `sudo ttp status` tells you which state you are in.

---

## 3. Start TTP when a network connects

A NetworkManager dispatcher script can start the service when an interface comes up.
Save this as `/etc/NetworkManager/dispatcher.d/99-ttp`:

```bash
#!/bin/bash
# $1 is the interface, $2 the event.
if [ "$2" = up ] && [ "$1" != lo ]; then
    systemctl start --no-block ttp.service
fi
```

NetworkManager runs it only if root owns it and no one else can write it:

```bash
sudo chown root:root /etc/NetworkManager/dispatcher.d/99-ttp
sudo chmod 755 /etc/NetworkManager/dispatcher.d/99-ttp
```

* **The host is in cleartext** from the moment the network comes up until the session
  has started.
* **Do not stop TTP on `down`.** A session survives a change of network, and stopping
  it would put everything in cleartext on any other interface that is still up.
* `--no-block` matters: Tor can take minutes to connect, and NetworkManager stops
  scripts that take too long.

---

## 4. Script Return Codes and Status Inspection

When invoking TTP inside shell scripts, branch on the exit code instead of
testing only for success. The code says what state the host is in:

```bash
#!/bin/bash

sudo ttp --quiet start && status=0 || status=$?

case "$status" in
    0)  echo "Session active and Tor confirmed." ;;
    3)  echo "Session active, but the Tor check was inconclusive." >&2 ;;
    9)  echo "Session active, but desktop notifications failed." >&2 ;;
    7)  echo "Emergency: all traffic is blocked until 'sudo ttp stop'." >&2
        exit 7 ;;
    8)  echo "Containment unconfirmed: treat the host as leaking; run 'sudo ttp stop'." >&2
        exit 8 ;;
    2|4|10)
        echo "Refused before any change (usage, DNSSEC or VPN): see the error." >&2
        exit "$status" ;;
    *)  echo "No session (code $status): the host is in cleartext." >&2
        exit "$status" ;;
esac
```

* `0`: the session is active *and* traffic was confirmed to reach Tor.
* `3`: the session's rules are in place, but the external check could not answer.
  Nothing bypasses them, yet Tor may or may not be carrying traffic: run
  `sudo ttp check` again before relying on it.
* `9`: the session is up, but desktop notifications failed. This code hides a `3`, so
  run `sudo ttp check` too.
* `7`: the emergency rules are verified in the kernel; the host is offline on
  purpose, and stays so until `sudo ttp stop`.
* `8`: containment was required and TTP cannot show it is in place.
* `2`, `4`, `10`: a refusal before any change. With `10`, a retained VPN guard
  may still block traffic: `sudo ttp stop --restore-only` releases it.
* `1` or `5` on their own after `start` mean that the start was refused or failed, and
  the network was restored: **cleartext**. When `start` has to block the network
  instead, the code is `7` or `8`, which take precedence.

The full table, with the precedence when several causes apply, is in the
[CLI reference](../reference/cli.md#4-cli-exit-codes). For the complete set of
causes, read `sudo ttp status --json`.

Testing only for `$? -eq 0` collapses "blocked" and "cleartext" into one, which
is how `ttp restart && next_command` ends up running against a blocked network,
or `ttp start || retry` against an open one.
