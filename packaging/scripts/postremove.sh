#!/bin/sh
# After lgp is removed (deb postrm, rpm %postun).
#   deb: remove | purge | upgrade <new version> | ...
#   rpm: 0 when the package is erased, 1 or more on an upgrade
# Nothing in /etc/lgp, /var/lib/lgp or /var/cache/lgp belongs to the package:
# `lgp leave` removes what join wrote, so purge and erase remove nothing more.
# Never fails.

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
