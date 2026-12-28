# Quickstart Guide

This tutorial guides you through installing TTP and running your first transparent Tor proxy session.

---

## 1. System Requirements

Before starting, ensure your system meets these prerequisites:

* **Operating System**: Linux with `systemd`. Native packages are built and tested for Debian 13, Ubuntu 24.04, Fedora 44 and Arch Linux. From 0.5.0, also Fedora 45; elsewhere, see [other installation methods](https://github.com/onyks-os/TransparentTorProxy/blob/main/docs/install-alternatives.md).
* **Runtime**: Python 3.12 or higher
* **Firewall Engine**: `nftables`
* **Privileges**: Root access (`sudo`)

---

## 2. Installation Options

Download the `.deb` or `.rpm` from the
[latest release](https://github.com/onyks-os/TransparentTorProxy/releases/latest),
then install it:

=== "Debian 13 / Ubuntu 24.04 (.deb)"

    ```bash
    sudo apt install ./transparent-tor-proxy_*_all.deb
    ```

=== "Fedora 44 (.rpm)"

    ```bash
    sudo dnf install ./transparent-tor-proxy-*.fc44.noarch.rpm
    ```

=== "Fedora 45 (.rpm)"

    Verify the release assets with `scripts/verify-release.sh` first, then
    import the release's public key and install the signed RPM:

    ```bash
    sudo rpmkeys --import ./transparent-tor-proxy-*-fc45-rpm-key.asc
    rpmkeys --checksig ./transparent-tor-proxy-*.fc45.noarch.rpm
    sudo dnf --setopt=localpkg_gpgcheck=1 install ./transparent-tor-proxy-*.fc45.noarch.rpm
    ```

=== "Arch Linux (AUR)"

    Thanks to Rafael Dominiquini, TTP is packaged in the
    [AUR](https://aur.archlinux.org/packages/transparent-tor-proxy). Install it
    with an AUR helper such as `yay`:

    ```bash
    yay -S transparent-tor-proxy
    ```

    The package is maintained by the community, not built by this project. As
    with any AUR package, read its PKGBUILD before installing.

=== "Arch Linux (from the repository)"

    ```bash
    cd packaging && makepkg -si
    ```

=== "Source Repository"

    ```bash
    git clone https://github.com/onyks-os/TransparentTorProxy.git
    cd TransparentTorProxy
    sudo ./scripts/install.sh
    ```

---

## 3. Starting Your First Session

Start the transparent proxy session with default settings:

```bash
sudo ttp start
```

Upon execution, TTP performs the following automated steps:

1. Launches or verifies the dedicated Tor daemon (`ttp-tor.service`).
2. Applies atomic kernel redirection rules within the `inet ttp` `nftables` table.
3. Overlays `/etc/resolv.conf` to direct system DNS to Tor's DNSPort (`127.0.0.1:9054` by default).
4. Waits for Tor to bootstrap, then confirms through `check.torproject.org` that traffic actually exits through Tor.

If Tor cannot connect, the session stays up and the network stays blocked until `sudo ttp stop`.

The background integrity watchdog starts with the session. `--no-watchdog` turns it off, for debugging only.

`start` exits `0` when the session is up and verified, `3` when the session is up
but the Tor check was inconclusive, and `1` when there is no session (the network
is restored, in cleartext). With a watchdog, `7` and `8` mean emergency
containment, verified or unconfirmed. All codes are in the
[exit code table](../reference/cli.md#4-cli-exit-codes).

!!! note "Community & Contributions"
    If you find TTP valuable for your workflow, consider starring the [TransparentTorProxy repository on GitHub](https://github.com/onyks-os/TransparentTorProxy). Contributions in the form of issue reports, pull requests, and forks are welcome to help improve system security and compatibility.

---

## 4. Verifying Tor Routing

Confirm that all system traffic and DNS resolutions are routed through Tor:

```bash
# Display the recorded session state (no network request)
sudo ttp status

# Run automated network leak tests and circuit verification
sudo ttp check

# Verify public exit IP address
curl -s https://check.torproject.org/api/ip
```

`ttp check` confirms through `check.torproject.org` that traffic exits through Tor, and shows the exit IP, the TransPort and DNSPort in use and the IPv6 state.

---

## 5. Stopping the Session

To terminate the proxy session and restore default system networking:

```bash
sudo ttp stop
```

Stopping the session unmounts the DNS overlay, flushes the `inet ttp` `nftables` ruleset, stops the FSM watchdog, and terminates transient Tor services.
