#!/bin/sh
# Before lgp is removed (deb prerm, rpm %preun).
#   deb: remove | upgrade <new version> | deconfigure | failed-upgrade ...
#   rpm: 0 when the package is erased, 1 or more on an upgrade
# This script must never fail: a failing prerm leaves the package half removed.
# So no `set -e`, every command may fail, and it always exits 0.
#
# Removing the package while joined never locks anyone out: the PAM hook is
# `optional`, so a missing /usr/sbin/lgp is skipped at login.

case "$1" in
    remove | 0) ;;
    *) exit 0 ;;
esac

if [ -f /etc/lgp/lgp.toml ]; then
    domain=$(sed -n 's/^domain *= *"\(.*\)"$/\1/p' /etc/lgp/lgp.toml 2>/dev/null | head -n 1)
    {
        echo "lgp: WARNING: this computer is still joined to ${domain:-a domain}."
        echo "lgp: Group Policy stops applying, but its settings, SSSD and the computer"
        echo "lgp: account stay. Logins keep working. To undo the join, install lgp again"
        echo "lgp: and run: sudo lgp leave"
    } >&2
fi

# Same as `lgp leave`: stop and disable the units (join enabled them).
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable lgp.service lgp-scripts.service >/dev/null 2>&1 || true
    if [ -d /run/systemd/system ]; then
        systemctl stop lgp.service lgp-scripts.service >/dev/null 2>&1 || true
    fi
fi
exit 0
