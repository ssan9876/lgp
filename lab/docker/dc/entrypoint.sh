#!/bin/bash
set -e
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision --use-rfc2307 --realm=CORP.EXAMPLE.COM --domain=CORP \
    --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASS" \
    --option="dns forwarder = 8.8.8.8" --host-ip="$(hostname -i | awk '{print $1}')"
  cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
fi
exec samba --foreground --no-process-group --debug-stdout
