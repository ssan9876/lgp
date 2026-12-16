#!/bin/bash
# Provision (dc01) or join (dc02, ROLE=join) a Samba AD DC at the functional level LEVEL.
set -e
LEVEL="${LEVEL:-2008_R2}"
case "$LEVEL" in
  2008_R2|2012|2012_R2|2016) ;;
  *) echo "LEVEL must be 2008_R2, 2012, 2012_R2 or 2016, not '$LEVEL'" >&2; exit 2 ;;
esac
IP="$(hostname -i | awk '{print $1}')"
# Samba 4.19 refuses a domain above 'ad dc functional level' (default 2008_R2).
OPTS=(--option="dns forwarder = 8.8.8.8" --option="ad dc functional level = $LEVEL")

if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  if [ "${ROLE:-provision}" = join ]; then
    # Wait for dc01, put this DC in its site (made on dc01 first), then join.
    A=(-U Administrator --password="$ADMIN_PASS" -H ldap://dc01.corp.example.com)
    until samba-tool domain level show "${A[@]}" >/dev/null 2>&1; do echo "waiting for dc01"; sleep 5; done
    if [ -n "$SITE" ]; then
      samba-tool sites list "${A[@]}" | grep -qx "$SITE" || samba-tool sites create "$SITE" "${A[@]}"
    fi
    samba-tool domain join corp.example.com DC -U Administrator --password="$ADMIN_PASS" \
      --dns-backend=SAMBA_INTERNAL ${SITE:+--site="$SITE"} "${OPTS[@]}"
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
    # Same ids for the built-in groups as dc01, so SYSVOL's ACLs mean the same here
    # (Samba wiki, "Joining a Samba DC to an Existing Active Directory").
    RSYNC_PASSWORD="$ADMIN_PASS" rsync -a rsync://sysvol@dc01/idmap/idmap.ldb /var/lib/samba/private/idmap.ldb
    /sysvol-sync.sh
  else
    # provision knows 2008_R2 and 2016; 2012 and 2012_R2 are a raise from 2008_R2.
    PROV=2008_R2; [ "$LEVEL" = 2016 ] && PROV=2016
    samba-tool domain provision --use-rfc2307 --realm=CORP.EXAMPLE.COM --domain=CORP \
      --server-role=dc --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASS" \
      --function-level="$PROV" --host-ip="$IP" "${OPTS[@]}"
    if [ "$PROV" != "$LEVEL" ]; then
      samba-tool domain level raise -H /var/lib/samba/private/sam.ldb \
        --domain-level="$LEVEL" --forest-level="$LEVEL"
    fi
    cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
  fi
fi

if [ "${ROLE:-provision}" = join ]; then
  # Samba does not replicate SYSVOL: pull dc01's copy every minute (rsync, as the Samba wiki says).
  ( while sleep 60; do /sysvol-sync.sh >/dev/null 2>&1 || echo "sysvol-sync failed"; done ) &
else
  # Serve SYSVOL (and idmap.ldb, for a joining DC) to the other DC, read-only.
  printf 'sysvol:%s\n' "$ADMIN_PASS" > /etc/rsyncd.secrets; chmod 600 /etc/rsyncd.secrets
  cat > /etc/rsyncd.conf <<EOF
uid = root
gid = root
read only = yes
auth users = sysvol
secrets file = /etc/rsyncd.secrets
[sysvol]
path = /var/lib/samba/sysvol/
[idmap]
path = /var/lib/samba/private/
include = idmap.ldb
exclude = *
EOF
  rsync --daemon
fi
exec samba --foreground --no-process-group --debug-stdout
