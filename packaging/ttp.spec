# Copyright (c) 2026 onyks-os
# SPDX-License-Identifier: MIT

# TTP - RPM Spec File
#
# This is the recipe that rpmbuild uses to create the .rpm package.
# It defines what to build, how to build it, what files to include,
# and what scripts to run on install/uninstall.
#
# The @@VERSION@@ placeholder is replaced at build time by
# build_rpm.sh with the actual version from pyproject.toml.
#
# Key sections:
#   %build    - Compiles the Python wheel and SELinux policy from source
#   %install  - Places files into the package's fake filesystem
#   %post     - Runs after installation (loads SELinux module)
#   %preun    - Runs before removal (unloads SELinux module)
#   %files    - Lists every file the package owns

%{!?python3_sitelib: %global python3_sitelib %(python3 -c "import sys; print(f'/usr/lib/python3.{sys.version_info.minor}/site-packages')" 2>/dev/null || echo "/usr/lib/python3.12/site-packages")}
%{!?_unitdir: %global _unitdir /usr/lib/systemd/system}

Name:           transparent-tor-proxy
Version:        @@VERSION@@
Release:        1%{?dist}
Summary:        Transparent Tor Proxy

License:        MIT
URL:            https://github.com/onyks-os/TransparentTorProxy
Source0:        %{name}-%{version}.tar.gz
# Fedora does not package `transitions`, which the watchdog needs. It is bundled
# into a private directory (see ttp/watchdog/fsm.py, VENDOR_DIR) rather than
# site-packages, so it cannot collide with a copy installed later, and a system
# copy always wins. build_rpm.sh fetches it and checks its pinned digest.
Source1:        @@TRANSITIONS_WHEEL@@

BuildArch:      noarch
BuildRequires:  python3-devel >= 3.12
BuildRequires:  python3-build
BuildRequires:  unzip
BuildRequires:  checkpolicy
Requires:       python3 >= 3.12
Requires:       python3-typer
Requires:       python3-rich
Requires:       python3-stem
Requires:       nftables
Requires:       tor
Suggests:       NetworkManager
Suggests:       wireguard-tools
Requires:       policycoreutils
# polkitd reads 50-ttp-watchdog.rules, which lets ttp-watchdog restart ttp-tor;
# without it the watchdog's Tor heal is refused and it trips the killswitch.
Requires:       polkit
Requires:       python3-six
Provides:       bundled(python3dist(transitions)) = @@TRANSITIONS_VERSION@@

# The dependency generator reads ttp's metadata and would require
# python3dist(transitions), which no Fedora package provides: the rpm was
# uninstallable. The bundle above satisfies it instead.
%global __requires_exclude ^python3(\\.[0-9]+)?dist\\(transitions\\)

%description
A Linux CLI tool that transparently routes all system traffic through the Tor network.

%prep
%autosetup

%build
# Build the wheel in the same hash-pinned build environment as every other
# artifact (packaging/build_python.sh, shipped in the source tarball).
# Native: this already runs inside the digest-pinned Fedora image.
TTP_PY_NATIVE=1 bash packaging/build_python.sh dist --wheel

# Compile SELinux policy
cd ttp/resources/selinux
checkmodule -M -m -o ttp_tor_policy.mod ttp_tor_policy.te
semodule_package -o ttp_tor_policy.pp -m ttp_tor_policy.mod
cd -

%install
# Unpack the wheel directly into the Python site-packages directory
mkdir -p %{buildroot}%{python3_sitelib}
unzip -q dist/*.whl -d %{buildroot}%{python3_sitelib}/

# The bundled transitions (Source1), into the directory ttp falls back to
mkdir -p %{buildroot}/usr/lib/transparent-tor-proxy/vendor
unzip -q %{SOURCE1} -d %{buildroot}/usr/lib/transparent-tor-proxy/vendor/

# Create the main executable script for the CLI
mkdir -p %{buildroot}%{_bindir}
cat << 'EOF' > %{buildroot}%{_bindir}/ttp
#!/usr/bin/python3
import sys
from ttp.cli import app
if __name__ == '__main__':
    sys.exit(app())
EOF
chmod +x %{buildroot}%{_bindir}/ttp

# Install systemd service
mkdir -p %{buildroot}%{_unitdir}
cp packaging/ttp.service %{buildroot}%{_unitdir}/

# Install SELinux policies so they are available for the %post scriptlet
mkdir -p %{buildroot}/opt/ttp/resources/selinux
cp ttp/resources/selinux/ttp_tor_policy.pp %{buildroot}/opt/ttp/resources/selinux/
cp ttp/resources/selinux/ttp_tor_policy.te %{buildroot}/opt/ttp/resources/selinux/

# Install Polkit rules
mkdir -p %{buildroot}%{_datadir}/polkit-1/rules.d
cp ttp/resources/polkit/50-ttp-watchdog.rules %{buildroot}%{_datadir}/polkit-1/rules.d/

%pre
getent group ttp-watchdog >/dev/null || groupadd -r ttp-watchdog
getent passwd ttp-watchdog >/dev/null || useradd -r -g ttp-watchdog -d /run/ttp -s /sbin/nologin -c "TTP Watchdog Daemon" ttp-watchdog

%post
%systemd_post ttp.service
# $1 == 1 means initial installation, not an upgrade
if [ "$1" -eq 1 ]; then
    echo "[TTP] Installing SELinux policy module..."
    if semodule -i /opt/ttp/resources/selinux/ttp_tor_policy.pp; then
        # TTP's runtime check compares this stamp against the version declared
        # in the shipped .te; `semodule` itself reports no version (#50).
        policy_version="$(sed -n 's/^[[:space:]]*module[[:space:]]\+ttp_tor_policy[[:space:]]\+\([0-9.]\+\)[[:space:]]*;.*/\1/p' \
            /opt/ttp/resources/selinux/ttp_tor_policy.te)"
        if [ -n "$policy_version" ]; then
            mkdir -p /var/lib/ttp
            printf '%s\n' "$policy_version" > /var/lib/ttp/selinux-policy-version
        fi
    fi
fi

%preun
%systemd_preun ttp.service
# $1 == 0 means package is being completely removed
if [ "$1" -eq 0 ]; then
    echo "[TTP] Removing SELinux policy module..."
    semodule -r ttp_tor_policy || :
    rm -f /var/lib/ttp/selinux-policy-version
fi

%postun
%systemd_postun_with_restart ttp.service

%files
%license LICENSE
%doc assets/ttp.conf.example
%doc docs/web/how-to/vpn.md docs/web/how-to/session-observations.md docs/web/how-to/apparmor.md
%{_bindir}/ttp
%{python3_sitelib}/ttp/
%{python3_sitelib}/transparent_tor_proxy-*.dist-info/
/usr/lib/transparent-tor-proxy/
%{_unitdir}/ttp.service
%{_datadir}/polkit-1/rules.d/50-ttp-watchdog.rules
%dir /opt/ttp
%dir /opt/ttp/resources
%dir /opt/ttp/resources/selinux
/opt/ttp/resources/selinux/ttp_tor_policy.pp
/opt/ttp/resources/selinux/ttp_tor_policy.te

%changelog
* Fri May 01 2026 onyks <ttp.nzkav@aleeas.com> - @@VERSION@@-1
- Modernized repository structure and integrated SELinux resources
