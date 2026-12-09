#!/bin/sh
# After lgp is installed or upgraded (deb postinst, rpm %post).
#   deb: configure <old version, empty on a first install> | abort-upgrade | ...
#   rpm: 1 on a first install, 2 or more on an upgrade
# The package never enables or starts the lgp units and never configures SSSD:
# `lgp join` does. An upgrade restarts lgp.service if it is running, so the
# daemon uses the new binary.

upgrade=
case "$1" in
    configure) [ -n "$2" ] && upgrade=1 ;;
    [0-9]*) [ "$1" -gt 1 ] && upgrade=1 ;;
esac

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    if [ -n "$upgrade" ]; then
        # --no-block: the restart runs a policy refresh, which can take minutes.
        systemctl try-restart --no-block lgp.service >/dev/null 2>&1 || true
    fi
fi

if [ -z "$upgrade" ] && [ ! -f /etc/lgp/lgp.toml ]; then
    echo "lgp: to join a domain, run: sudo lgp join <domain> -U <user>"
fi
exit 0
