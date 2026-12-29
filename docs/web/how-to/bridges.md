# How-To: Tor Bridges and Pluggable Transports

Use a bridge when the network you are on blocks Tor. A bridge is a Tor relay that is
not in the public list. A pluggable transport also disguises the connection to it.

---

## 1. Install the transport helper

TTP never installs packages. If the helper a bridge needs is missing, `ttp start`
says so and exits with `1`, before it changes the network.

| Transport | Program TTP looks for | Debian, Ubuntu | Fedora | Arch Linux |
| :--- | :--- | :--- | :--- | :--- |
| `obfs4`, `meek_lite` | `obfs4proxy` | `sudo apt install obfs4proxy` | `sudo dnf install obfs4` | `obfs4proxy`, from the AUR |
| `snowflake` | `snowflake-client` | `sudo apt install snowflake-client` | Not packaged | Not packaged under that name |
| None (a plain `IP:PORT` bridge) | None | | | |

Install it before you need it: where Tor is blocked, the download may be too.

- **On openSUSE**, `sudo zypper install obfs4` installs `obfs4proxy`. There is no package
  with a program named `snowflake-client`.
- **WebTunnel is not supported.** `ttp start` refuses a `webtunnel` line, so ask for
  `obfs4` instead.
- **On Arch, do not install the AUR package `snowflake-client`.** It is the client of
  the Snowflake database. Tor's is `snowflake-pt-client`, whose program has another
  name, which TTP does not find.
- Only `obfs4` is tested with a real connection in this project's CI.

---

## 2. Get bridge lines

**Private bridges**, the harder ones to block:

- on the web, at [bridges.torproject.org](https://bridges.torproject.org/): choose `obfs4`;
- by email to `bridges@torproject.org`, from a Gmail or Riseup address, with
  `get transport obfs4` in the body;
- on Telegram, from `@GetBridgesBot`.

**Built-in bridges**, the ones Tor Browser ships. They are public, so a censor can
block them, but they need no request. This saves the current `obfs4` ones:

```bash
curl -s https://bridges.torproject.org/moat/circumvention/builtin |
  python3 -c 'import json, sys; print("\n".join(json.load(sys.stdin)["obfs4"]))' > ~/bridges.txt
```

Replace `obfs4` with `snowflake` for Snowflake. Its lines change when its servers
move, so fetch them again if they stop working. Do not copy them from an old guide.

---

## 3. Start with bridges

From a file, with one bridge per line. Blank lines and lines starting with `#` are
ignored:

```bash
chmod 600 ~/bridges.txt
sudo ttp start --bridge-file ~/bridges.txt
```

Or on the command line, repeating `--bridge` for each one. Paste the line exactly as
you received it:

```bash
sudo ttp start --bridge "obfs4 192.0.2.1:443 <FINGERPRINT> cert=<CERT> iat-mode=0"
```

The file is safer for a private bridge: a command line stays in your shell's history,
and other users of the machine can see it while the command runs.

`--use-bridges` is optional: giving a bridge already turns bridges on.

---

## 4. Check, and troubleshoot

Exit code `0` from `ttp start` means that Tor connected through the bridges. If Tor
cannot connect, the code is `3`: the session stays up and the network is blocked. Read
Tor's messages, then end the session before you try again:

```bash
# Tor's own messages, with the connection progress ("Bootstrapped NN%")
sudo journalctl -u ttp-tor -n 50 --no-pager

sudo ttp stop

# A slow bridge may need more than the default 180 seconds
sudo ttp start --bridge-file ~/bridges.txt --bootstrap-timeout 400
```

If that fails too, try other bridges. `ttp diagnose` hides your bridges' addresses,
but the journal may contain them: remove them before you share it.
