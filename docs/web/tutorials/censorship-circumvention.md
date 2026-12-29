# Connecting in Censored Networks (Bridges)

This tutorial takes you from a network that blocks Tor to a working TTP session,
through an `obfs4` bridge. For other transports and the details, see
[Tor bridges and pluggable transports](../how-to/bridges.md).

---

## 1. Check that you need a bridge

```bash
sudo ttp start
```

If the exit code is `0`, you do not. If Tor cannot connect, TTP says that the check is
inconclusive and exits with `3`. The session stays up and the network is blocked, so
end it before you go on:

```bash
sudo ttp stop
```

You are then in cleartext until the next start.

---

## 2. Install the obfs4 helper

=== "Debian / Ubuntu"

    ```bash
    sudo apt install obfs4proxy
    ```

=== "Fedora"

    ```bash
    sudo dnf install obfs4
    ```

=== "Arch Linux (AUR)"

    ```bash
    yay -S obfs4proxy
    ```

---

## 3. Get bridges and save them

Open [bridges.torproject.org](https://bridges.torproject.org/) and ask for `obfs4`
bridges. If the site is blocked, write to `bridges@torproject.org` from a Gmail or
Riseup address, with `get transport obfs4` in the body.

Save the lines you receive, one per line, in a file only you can read:

```bash
install -m 600 /dev/null ~/bridges.txt
nano ~/bridges.txt
```

---

## 4. Start TTP with them

```bash
sudo ttp start --bridge-file ~/bridges.txt
sudo ttp check
```

`ttp check` confirms that your traffic exits through Tor. If Tor still does not
connect, read its messages with `sudo journalctl -u ttp-tor -n 50 --no-pager`, run
`sudo ttp stop`, and try other bridges.

The options are not remembered: pass `--bridge-file` each time you start.
