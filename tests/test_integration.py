# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

"""Integration tests for TTP.

These tests run the actual CLI commands (start, refresh, stop) and
verify real Tor routing via the Tor Project's check API.
They are designed to be run inside the Docker-based testing environment.
"""

import contextlib
import glob
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

from ttp.paths import resolve

pytestmark = pytest.mark.real_binary_lookup

# Ensure the virtual environment's bin directory is at the front of PATH,
# so that the development version of "ttp" is executed rather than any system-wide one.
project_root = Path(__file__).resolve().parent.parent
dev_bin_dir = project_root / "venv" / "bin"
path_dirs = []
if dev_bin_dir.exists():
    path_dirs.append(str(dev_bin_dir))
sys_bin = Path(sys.executable).parent
if sys_bin.exists():
    path_dirs.append(str(sys_bin))

for d in reversed(path_dirs):
    if d not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = f"{d}{os.pathsep}{os.environ.get('PATH', '')}"

# Skip the entire module if not running as root
if os.geteuid() != 0:
    pytest.skip("Integration tests must be run as root", allow_module_level=True)

# Skip when /run is not writable (e.g. sandboxed "root", minimal CI without tmpfs)
try:
    Path("/run/ttp").mkdir(parents=True, exist_ok=True)
except OSError:
    pytest.skip(
        "Integration tests need a writable /run/ttp (use Docker integration or a real host)",
        allow_module_level=True,
    )


@pytest.fixture(scope="module", autouse=True)
def ensure_clean_state():
    """Ensure we start and end with a clean network state."""
    # Pre-cleanup in case a previous run crashed
    subprocess.run(["ttp", "stop"], capture_output=True)
    yield
    # Post-cleanup
    subprocess.run(["ttp", "stop"], capture_output=True)


@pytest.mark.integration
def test_full_ttp_flow():
    """Test the full TTP start -> verify -> refresh -> stop flow."""
    # 1. Start TTP
    res = subprocess.run(["ttp", "start", "--bootstrap-timeout", "300"], capture_output=True, text=True)
    if res.returncode != 0:
        status_res = subprocess.run([resolve("systemctl"), "status", "ttp-tor.service"], capture_output=True, text=True)
        journal_res = subprocess.run(
            ["journalctl", "-xeu", "ttp-tor.service", "--no-pager"],
            capture_output=True,
            text=True,
        )

        error_msg = (
            f"ttp start failed! (returncode {res.returncode})\n\n"
            f"=== TTP STDOUT ===\n{res.stdout}\n"
            f"=== TTP STDERR ===\n{res.stderr}\n\n"
            f"=== SYSTEMCTL STATUS ===\n{status_res.stdout}\n\n"
            f"=== JOURNALCTL ===\n{journal_res.stdout}\n"
        )
        pytest.fail(error_msg)

    # 2. Verify routing through Tor
    req = urllib.request.Request(
        "https://check.torproject.org/api/ip",
        headers={
            "User-Agent": "ttp-integration-test",
            "Connection": "close",
        },
    )
    is_tor = False
    exit_ip = "unknown"

    for _ in range(15):
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
                if data.get("IsTor"):
                    is_tor = True
                    exit_ip = data.get("IP", "unknown")
                    break
                else:
                    time.sleep(2)
        except Exception:
            time.sleep(2)

    assert is_tor, f"Traffic is not routed through Tor!\nStart stdout:\n{res.stdout}\nStart stderr:\n{res.stderr}"
    assert exit_ip != "unknown", "Could not determine exit IP"

    # 3. Test Refresh Circuit
    res = subprocess.run(["ttp", "refresh"], capture_output=True, text=True)
    assert res.returncode == 0, f"ttp refresh failed: {res.stderr}\n{res.stdout}"

    # 4. Stop TTP
    res = subprocess.run(["ttp", "stop"], capture_output=True, text=True)
    assert res.returncode == 0, f"ttp stop failed: {res.stderr}\n{res.stdout}"

    # 5. Verify we are no longer using Tor
    is_tor_after = True
    last_data = {}
    for i in range(15):
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                last_data = json.loads(resp.read().decode())
                is_tor_after = last_data.get("IsTor", False)
                if not is_tor_after:
                    break
                else:
                    print(f"Attempt {i + 1}: check.torproject.org says we are still on Tor! Data: {last_data}")
                    time.sleep(2)
        except Exception as e:
            print(f"Cleartext verification attempt {i + 1} failed: {e}")
            time.sleep(2)

    assert not is_tor_after, f"Traffic is STILL routed through Tor after 'ttp stop'! Last data: {last_data}"


@pytest.mark.integration
def test_custom_ports_flow():
    """Test starting TTP with custom TransPort and DNSPort and verifying Tor routing."""
    # 1. Start TTP with custom ports
    res = subprocess.run(
        ["ttp", "start", "-t", "9081", "-d", "9091", "--bootstrap-timeout", "300"],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        status_res = subprocess.run([resolve("systemctl"), "status", "ttp-tor.service"], capture_output=True, text=True)
        journal_res = subprocess.run(
            ["journalctl", "-xeu", "ttp-tor.service", "--no-pager"],
            capture_output=True,
            text=True,
        )

        error_msg = (
            f"ttp start with custom ports failed! (returncode {res.returncode})\n\n"
            f"=== TTP STDOUT ===\n{res.stdout}\n"
            f"=== TTP STDERR ===\n{res.stderr}\n\n"
            f"=== SYSTEMCTL STATUS ===\n{status_res.stdout}\n\n"
            f"=== JOURNALCTL ===\n{journal_res.stdout}\n"
        )
        pytest.fail(error_msg)

    # 2. Verify routing through Tor
    req = urllib.request.Request(
        "https://check.torproject.org/api/ip",
        headers={
            "User-Agent": "ttp-integration-test",
            "Connection": "close",
        },
    )
    is_tor = False
    exit_ip = "unknown"

    for _ in range(15):
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode())
                if data.get("IsTor"):
                    is_tor = True
                    exit_ip = data.get("IP", "unknown")
                    break
                else:
                    time.sleep(2)
        except Exception:
            time.sleep(2)

    assert is_tor, (
        f"Traffic is not routed through Tor on custom ports!\nStart stdout:\n{res.stdout}\nStart stderr:\n{res.stderr}"
    )
    assert exit_ip != "unknown", "Could not determine exit IP"

    # 3. Stop TTP
    res = subprocess.run(["ttp", "stop"], capture_output=True, text=True)
    assert res.returncode == 0, f"ttp stop failed: {res.stderr}\n{res.stdout}"

    # 4. Verify we are no longer using Tor
    is_tor_after = True
    last_data = {}
    for i in range(15):
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                last_data = json.loads(resp.read().decode())
                is_tor_after = last_data.get("IsTor", False)
                if not is_tor_after:
                    break
                else:
                    print(f"Attempt {i + 1}: check.torproject.org says we are still on Tor! Data: {last_data}")
                    time.sleep(2)
        except Exception as e:
            print(f"Cleartext verification attempt {i + 1} failed: {e}")
            time.sleep(2)

    assert not is_tor_after, f"Traffic is STILL routed through Tor after 'ttp stop'! Last data: {last_data}"


@pytest.mark.integration
def test_split_tunneling_flow():
    """Test starting TTP with bypass user exception and verifying routing."""
    bypass_user = "ttp-bypass-test"
    # Clean up user if it exists from a previous crash
    subprocess.run(["userdel", "-r", bypass_user], capture_output=True)

    # Create the user
    res_user = subprocess.run(["useradd", "-m", bypass_user], capture_output=True, text=True)
    assert res_user.returncode == 0, f"Failed to create user {bypass_user}: {res_user.stderr}"

    try:
        # Get the real public IP first (unproxied)
        real_ip_path = Path("/tmp/real_public_ip.txt")
        if real_ip_path.exists():
            real_ip = real_ip_path.read_text().strip()
        else:
            with urllib.request.urlopen("https://api.ipify.org", timeout=10) as resp:
                real_ip = resp.read().decode().strip()

        # 2. Start TTP with bypass user
        res = subprocess.run(
            [
                "ttp",
                "start",
                "--split-tunnel-user",
                bypass_user,
                "--bootstrap-timeout",
                "300",
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            pytest.fail(f"ttp start with bypass-user failed!\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}")

        # 3. Verify normal traffic is routed through Tor
        req = urllib.request.Request(
            "https://check.torproject.org/api/ip",
            headers={"User-Agent": "ttp-integration-test"},
        )
        is_tor = False
        exit_ip = "unknown"
        for _ in range(15):
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode())
                    if data.get("IsTor"):
                        is_tor = True
                        exit_ip = data.get("IP", "unknown")
                        break
                    else:
                        time.sleep(2)
            except Exception:
                time.sleep(2)
        assert is_tor, "Normal traffic is not routed through Tor!"
        assert exit_ip != real_ip, "Normal traffic exit IP matches the real public IP!"

        # 4. Verify bypassed user's traffic is NOT routed through Tor (goes to real IP)
        cmd = [
            "python3",
            "-c",
            "import urllib.request, json, time, sys\n"
            "data = None\n"
            "for attempt in range(10):\n"
            "    try:\n"
            "        req = urllib.request.Request('https://check.torproject.org/api/ip', headers={'User-Agent': 'ttp-integration-test'})\n"
            "        with urllib.request.urlopen(req, timeout=10) as resp:\n"
            "            data = json.loads(resp.read().decode())\n"
            "            if not data.get('IsTor'):\n"
            "                print(json.dumps(data))\n"
            "                sys.exit(0)\n"
            "    except Exception:\n"
            "        try:\n"
            "            with urllib.request.urlopen('https://api.ipify.org', timeout=10) as resp:\n"
            "                ip = resp.read().decode().strip()\n"
            "                print(json.dumps({'IsTor': False, 'IP': ip}))\n"
            "                sys.exit(0)\n"
            "        except Exception:\n"
            "            pass\n"
            "    time.sleep(2)\n"
            "sys.exit(1)\n",
        ]
        bypass_res = subprocess.run(cmd, capture_output=True, text=True, user=bypass_user)
        assert bypass_res.returncode == 0, f"Bypass user check failed: {bypass_res.stderr}\nSTDOUT: {bypass_res.stdout}"

        bypass_data = json.loads(bypass_res.stdout.strip())
        assert not bypass_data.get("IsTor"), "Bypassed user's traffic is routed through Tor!"
        assert bypass_data.get("IP") == real_ip, (
            f"Bypassed user's IP {bypass_data.get('IP')} does not match real IP {real_ip}!"
        )

    finally:
        # 5. Stop TTP
        subprocess.run(["ttp", "stop"], capture_output=True)
        # Clean up user
        subprocess.run(["userdel", "-r", bypass_user], capture_output=True)


# --- Session boundaries, checked in a real session (#267, #271, #272) ---------

#: Persistent paths TTP documents (docs/security-assessment.md, ttp/state.py):
#: Tor's guard cache and TTP's one-time UX and SELinux stamp. Everything else a
#: session writes must live under /run.
DOCUMENTED_PERSISTENT = ("/var/lib/tor/ttp", "/var/lib/ttp")

#: Not written by TTP: the kernel's and systemd's own state, logs, temporary
#: space, and this test run's workspace and interpreter caches.
NOT_TTP = ("/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/log", "/var/cache", "/var/lib/systemd")
WORKSPACE = (str(project_root), "/venv", "/root/.cache")


def _start_session() -> None:
    res = subprocess.run(["ttp", "start", "--bootstrap-timeout", "300"], capture_output=True, text=True)
    if res.returncode != 0:
        pytest.fail(f"ttp start failed ({res.returncode})\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")


def _as_nobody(code: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run *code* in an isolated interpreter as `nobody`, with no supplementary groups."""
    nobody = pwd.getpwnam("nobody")
    return subprocess.run(
        [sys.executable, "-I", "-c", code, *args],
        user=nobody.pw_uid,
        group=nobody.pw_gid,
        extra_groups=[],
        cwd="/",
        capture_output=True,
        text=True,
        timeout=60,
    )


@pytest.mark.integration
def test_a_session_leaves_nothing_outside_run_but_its_documented_caches() -> None:
    """CTL-11: after start and stop, no file outside /run is new, except the documented caches."""
    assert shutil.which("tor"), "the image must ship Tor, or its installation would read as residue"
    marker = Path("/var/tmp/ttp-ctl11.marker")
    marker.touch()
    since = marker.stat().st_mtime
    time.sleep(1.1)  # coarse filesystem timestamps

    # Debian's tor package enables its own instance (tor.service, DataDirectory
    # /var/lib/tor), which saves its state on its own schedule. TTP never
    # touches it (it drives ttp-tor only), so its top-level files are not TTP's.
    distro_tor = subprocess.run([resolve("systemctl"), "is-active", "tor"], capture_output=True, text=True)
    not_ours = "/var/lib/tor" if distro_tor.stdout.strip() == "active" else None

    _start_session()
    res = subprocess.run(["ttp", "stop"], capture_output=True, text=True)
    assert res.returncode == 0, f"ttp stop failed: {res.stderr}\n{res.stdout}"

    skip = (*NOT_TTP, *WORKSPACE, *DOCUMENTED_PERSISTENT)
    root_device = os.stat("/").st_dev
    new = []
    for top, dirs, files in os.walk("/"):
        dirs[:] = [
            d
            for d in dirs
            if not os.path.join(top, d).startswith(skip) and os.lstat(os.path.join(top, d)).st_dev == root_device
        ]
        if top == not_ours:
            continue
        for name in files:
            path = os.path.join(top, name)
            with contextlib.suppress(OSError):
                if os.lstat(path).st_mtime > since:
                    new.append(path)
    assert not new, f"a session left files outside /run and its documented caches: {sorted(new)[:50]}"


def _host_network_state() -> dict[str, object]:
    """What a session changes and restoration must give back: rules, resolver, mounts."""
    ruleset = subprocess.run([resolve("nft"), "list", "ruleset"], capture_output=True, text=True, check=True).stdout
    mounts = [line for line in Path("/proc/self/mountinfo").read_text().splitlines() if " /etc/resolv.conf " in line]
    return {"ruleset": ruleset, "resolv.conf": Path("/etc/resolv.conf").read_text(), "mounts": len(mounts)}


#: Where a session leaves files besides the network: what ``ttp stop`` removes
#: there, the emergency script must remove too.
RESIDUE_GLOBS = (
    "/run/ttp/*",
    "/run/tor/ttp/*",
    "/run/systemd/system/ttp-*",
    "/run/systemd/resolved.conf.d/ttp*",
    "/run/ttp-notify-*",
)


def _session_residue() -> set[str]:
    """The files and systemd units a stopped session leaves behind (#295)."""
    files = {path for pattern in RESIDUE_GLOBS for path in glob.glob(pattern)}
    listed = subprocess.run(
        [resolve("systemctl"), "list-units", "--all", "--plain", "--no-legend", "ttp-*"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return files | {f"unit {line.split()[0]}" for line in listed.splitlines() if line.strip()}


@pytest.mark.integration
def test_a_killed_start_stays_closed_until_restore_only_gives_the_host_back() -> None:
    """CTL-15: SIGKILL during start leaves the rules in place; --restore-only restores the host."""
    before = _host_network_state()
    start = subprocess.Popen(
        ["ttp", "start", "--bootstrap-timeout", "300"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    # Wait until both the rules and the DNS overlay are in place, then crash.
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and start.poll() is None:
        table = subprocess.run([resolve("nft"), "list", "table", "inet", "ttp"], capture_output=True)
        if table.returncode == 0 and "Generated by TTP" in Path("/etc/resolv.conf").read_text():
            break
        time.sleep(0.05)
    if start.poll() is not None:
        pytest.fail(f"HARNESS FAILED: ttp start ended ({start.returncode}) before it could be killed mid-session")
    start.kill()
    start.wait()

    # Fail-closed: nothing undid the session, so the host is still locked down.
    time.sleep(2)
    killed = _host_network_state()
    assert "table inet ttp" in str(killed["ruleset"]), "the rules vanished with the killed process"
    assert "Generated by TTP" in str(killed["resolv.conf"]), "the DNS overlay vanished with the killed process"

    res = subprocess.run(["ttp", "stop", "--restore-only"], capture_output=True, text=True)
    assert res.returncode == 0, f"ttp stop --restore-only failed ({res.returncode}): {res.stderr}\n{res.stdout}"
    assert _host_network_state() == before, "restoration did not give back the pre-session rules and resolver"
    for unit in ("ttp-tor", "ttp-watchdog"):
        active = subprocess.run([resolve("systemctl"), "is-active", unit], capture_output=True, text=True)
        assert active.stdout.strip() != "active", f"{unit} is still running after restoration"
    assert not Path("/run/ttp/ttp.lock").exists(), "the session lock survived restoration"


TCP_ESTABLISHED, TCP_CLOSE = 1, 7


def _tcp_state(sock: socket.socket) -> int:
    return sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]


@pytest.mark.integration
def test_the_emergency_script_gives_the_host_back_without_ttp() -> None:
    """scripts/restore-network.sh undoes a live session with shell tools, as --restore-only does."""
    # What the Python teardown leaves is the reference: the script may leave no more (#295).
    _start_session()
    stop = subprocess.run(["ttp", "stop", "--restore-only"], capture_output=True, text=True)
    assert stop.returncode == 0, f"HARNESS FAILED: ttp stop --restore-only ({stop.returncode}): {stop.stderr}"
    python_leaves = _session_residue()
    before = _host_network_state()
    _start_session()
    during = _host_network_state()
    assert "table inet ttp" in str(during["ruleset"]), "HARNESS FAILED: no session to restore"
    assert during["mounts"] != before["mounts"], "HARNESS FAILED: the session has no DNS overlay"
    # A connection redirected to Tor's TransPort, held open across the restore.
    held = socket.create_connection(("192.0.2.1", 443), timeout=15)
    assert _tcp_state(held) == TCP_ESTABLISHED, "HARNESS FAILED: the redirected connection is not open"

    script = project_root / "scripts" / "restore-network.sh"
    res = subprocess.run(["bash", str(script)], capture_output=True, text=True)
    assert _tcp_state(held) == TCP_CLOSE, f"the redirected connection outlived the rules:\n{res.stdout}"
    held.close()
    assert res.returncode == 0, f"restore-network.sh failed ({res.returncode}):\n{res.stdout}{res.stderr}"
    assert _host_network_state() == before, f"the script did not give the host back:\n{res.stdout}"
    for unit in ("ttp-tor", "ttp-watchdog"):
        active = subprocess.run([resolve("systemctl"), "is-active", unit], capture_output=True, text=True)
        assert active.stdout.strip() != "active", f"{unit} is still running after the script"
    assert not Path("/run/ttp/ttp.lock").exists(), "the session lock survived the script"
    extra = _session_residue() - python_leaves
    assert not extra, f"the script leaves what ttp stop removes: {sorted(extra)}"


@pytest.fixture(scope="module")
def live_session() -> Iterator[None]:
    """One real session for the access-boundary tests; stopped at the end of the module."""
    _start_session()
    yield
    subprocess.run(["ttp", "stop"], capture_output=True)


CONTROL_ATTACK = """
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(10)
try:
    s.connect(sys.argv[1])
except PermissionError as exc:
    print(f"refused: {exc}")
    sys.exit(0)
s.sendall(b"AUTHENTICATE\\r\\nSIGNAL SHUTDOWN\\r\\n")
reply = b""
try:
    while chunk := s.recv(4096):
        reply += chunk
except OSError:
    pass
print(reply.decode(errors="replace"))
"""


@pytest.mark.integration
def test_another_user_cannot_shut_tor_down_through_the_control_socket(live_session: None) -> None:
    """CTL-12: a non-root user can neither reach nor drive the session's control socket."""
    sock = "/run/tor/ttp/control.sock"
    # Positive control: the socket is the live one, and it answers root.
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(sock)
        s.sendall(b"PROTOCOLINFO 1\r\n")
        assert s.recv(4096).startswith(b"250"), "the control socket did not answer root"

    attack = _as_nobody(CONTROL_ATTACK, sock)
    assert attack.returncode == 0, f"the attack could not run: {attack.stderr}"
    assert "250 OK" not in attack.stdout, f"nobody authenticated to Tor's control socket: {attack.stdout!r}"
    time.sleep(2)
    active = subprocess.run([resolve("systemctl"), "is-active", "ttp-tor"], capture_output=True, text=True)
    assert active.stdout.strip() == "active", f"Tor is not running after the attack: {attack.stdout!r}"


RECORD_ATTACK = """
import json, os, sys
outcome = []
for path, kind in json.loads(sys.argv[1]):
    try:
        if kind == "dir":
            os.close(os.open(os.path.join(path, ".nobody"), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        else:
            os.close(os.open(path, os.O_WRONLY | os.O_APPEND))
        outcome.append([path, "WRITABLE"])
    except OSError as exc:
        outcome.append([path, type(exc).__name__])
print(json.dumps(outcome))
"""


@pytest.mark.integration
def test_an_unprivileged_process_cannot_alter_the_session_state(live_session: None) -> None:
    """OBJ-5: nobody can write, create or replace anything under /run/ttp during a session."""
    targets = [["/run/ttp", "dir"]]
    for top, dirs, files in os.walk("/run/ttp"):
        targets += [[os.path.join(top, d), "dir"] for d in dirs]
        targets += [[os.path.join(top, f), "file"] for f in files]
    assert ["/run/ttp/ttp.lock", "file"] in targets, f"HARNESS FAILED: no session lock among {targets}"

    attack = _as_nobody(RECORD_ATTACK, json.dumps(targets))
    assert attack.returncode == 0, f"the attack could not run: {attack.stderr}"
    writable = [path for path, result in json.loads(attack.stdout) if result == "WRITABLE"]
    for path in writable:
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(path, ".nobody"))
    assert not writable, f"nobody could write session state: {writable}"


@pytest.mark.integration
def test_doh_canary_domains_resolve_to_nowhere_through_the_session(live_session: None) -> None:
    """CTL-5: through the system resolver, Tor answers the DoH canary and resolvers with 0.0.0.0."""

    def resolve_v4(name: str) -> set[str]:
        return {str(info[4][0]) for info in socket.getaddrinfo(name, 443, socket.AF_INET, socket.SOCK_STREAM)}

    # Positive control: resolution through the session works for an ordinary name.
    ordinary = resolve_v4("check.torproject.org")
    assert ordinary and "0.0.0.0" not in ordinary, f"ordinary resolution through Tor failed: {ordinary}"
    for domain in ("use-application-dns.net", "cloudflare-dns.com", "dns.google"):
        assert resolve_v4(domain) == {"0.0.0.0"}, f"{domain} resolved to {resolve_v4(domain)}, not 0.0.0.0"
