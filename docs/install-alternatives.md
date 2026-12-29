# TTP – Alternative Installation Methods (Fallback)

Use these methods only if there is no native package for your distribution and
`scripts/install.sh` does not suit you. They install TTP's Python code and nothing
else, so with them:

- **You install the system dependencies yourself:** `tor`, `nftables` and `iproute2`.
  See the [full list](web/reference/dependencies.md#2-system-level-dependencies).
- **The watchdog runs as root**, because no `ttp-watchdog` account is created.
- **There is no `ttp.service`, manual page or polkit rule.**
- **On Fedora with SELinux enforcing**, also install `checkpolicy` and
  `policycoreutils`: TTP uses them to build its policy module at the first start.

TTP runs as root, so install it where only root can write. A plain
`pipx install` puts it in your home directory, where `sudo ttp` does not find it and
any program you run could change code that root then executes.

---

## 1. pipx 1.5 or later

Debian 13 has it. Ubuntu 24.04 has 1.4.3, which lacks `--global`: use the next method.

```bash
sudo pipx install --global transparent-tor-proxy
```

## 2. A virtual environment

```bash
sudo python3 -m venv /opt/ttp-venv
sudo /opt/ttp-venv/bin/pip install transparent-tor-proxy
sudo ln -s /opt/ttp-venv/bin/ttp /usr/local/bin/ttp
```

On Debian and Ubuntu, `python3 -m venv` needs the `python3-venv` package.

---

## Uninstall

Removing the Python code does not end a session: the firewall rules and the DNS
overlay would stay. Run `ttp uninstall` first, which stops any session:

```bash
sudo ttp uninstall
sudo pipx uninstall --global transparent-tor-proxy
# or, for the virtual environment:
sudo rm -r /opt/ttp-venv /usr/local/bin/ttp
```
