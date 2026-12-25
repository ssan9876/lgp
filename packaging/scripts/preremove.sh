#!/bin/sh
# Before lgp is removed (deb prerm, rpm %preun).
#   deb: remove | upgrade <new version> | deconfigure | failed-upgrade ...
#   rpm: 0 when the package is erased, 1 or more on an upgrade
# This script must never fail: a failing prerm leaves the package half removed.
# So no `set -e`, every command may fail, and it always exits 0.
#
# Removing the package while joined never locks a local user out: the PAM hook is
# `optional`, so a missing /usr/sbin/lgp is skipped at login. Domain users need
# sssd, which the package manager installed for lgp: `lgp join` marks it as
# installed by the user (`dnf mark`, `apt-mark manual`), or else dnf would remove it
# together with lgp. Where that mark failed, or was undone, it still does.

case "$1" in
    remove | 0) ;;
    *) exit 0 ;;
esac

if [ -f /etc/lgp/lgp.toml ]; then
    domain=$(sed -n 's/^domain *= *"\(.*\)"$/\1/p' /etc/lgp/lgp.toml 2>/dev/null | head -n 1)
    {
        echo "lgp: WARNING: this computer is still joined to ${domain:-a domain}."
        echo "lgp: Group Policy stops applying, but its settings and the computer account"
        echo "lgp: stay. Domain logins keep working while sssd stays installed: if this"
        echo "lgp: removal, or a later autoremove, also takes sssd, install sssd, sssd-ad"
        echo "lgp: and adcli again. To undo the join, install lgp again and run:"
        echo "lgp:   sudo lgp leave"
    } >&2
fi

# Disable both units (join enabled them) and stop the daemon. lgp-scripts.service
# is not stopped: it is a oneshot with no process, and stopping it would run the
# domain's computer shutdown scripts now, holding up the package manager for up
# to 15 minutes. Once its unit file is gone and systemd reloaded (postrm), systemd
# drops its ExecStop, so nothing runs for it at the next shutdown either.
if command -v systemctl >/dev/null 2>&1; then
    systemctl disable lgp.service lgp-scripts.service >/dev/null 2>&1 || true
    if [ -d /run/systemd/system ]; then
        systemctl stop lgp.service >/dev/null 2>&1 || true
    fi
fi
exit 0
