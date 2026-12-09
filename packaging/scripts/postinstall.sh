#!/bin/sh
# After lgp is installed or upgraded (deb postinst, rpm %post).
#   deb: configure <old version, empty on a first install> | abort-upgrade | ...
#   rpm: 1 on a first install, 2 or more on an upgrade
# The package never enables or starts the lgp units and never configures SSSD:
# `lgp join` does. A running lgp.service is restarted so the daemon uses the
# package's binary: after an upgrade, and after a first install on a computer
# joined with the tarball. Never fails.

config=/etc/lgp/lgp.toml

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    # try-restart does nothing when lgp.service is not running. --no-block: the
    # restart runs a policy refresh, which can take minutes; its apt calls wait
    # for this package transaction's lock (DPkg::Lock::Timeout in distro.rs).
    systemctl try-restart --no-block lgp.service >/dev/null 2>&1 || true

    # Joined, but the units are disabled: the package was removed and installed again.
    if [ -f "$config" ] && ! systemctl is-enabled --quiet lgp.service >/dev/null 2>&1; then
        echo "lgp: this computer is joined but the lgp service is disabled. To turn Group Policy back on, run:"
        echo "lgp:   sudo systemctl enable lgp.service lgp-scripts.service && sudo systemctl start lgp.service"
    fi
fi

# A tarball `lgp join` wrote its own copies of the units; they take precedence over
# the package's (same text) until `lgp leave` removes them.
if [ -f /etc/systemd/system/lgp.service ]; then
    echo "lgp: note: /etc/systemd/system/lgp.service and lgp-scripts.service, written by an earlier"
    echo "lgp: tarball 'lgp join', override the package's units until 'lgp leave' removes them."
fi

if [ ! -f "$config" ]; then
    echo "lgp: to join a domain, run: sudo lgp join <domain> -U <user>"
fi
exit 0
