#!/bin/bash
# Copy dc01's SYSVOL to this DC. Samba does not replicate SYSVOL; the Samba wiki's
# "Rsync based SysVol replication workaround" pulls it from one DC with rsync, ACLs
# (xattrs) included. dc02 runs this every minute; run it by hand to sync at once.
RSYNC_PASSWORD="$ADMIN_PASS" exec rsync -XAa --delete-after rsync://sysvol@dc01/sysvol/ /var/lib/samba/sysvol/
