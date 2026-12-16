FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      samba samba-ad-dc samba-ad-provision winbind krb5-user ldb-tools python3-samba smbclient dnsutils ca-certificates rsync \
    && rm -rf /var/lib/apt/lists/*
# The lab helpers live at / so they can be run with `docker exec lgplab-dc01 /<name>`.
COPY entrypoint.sh setup.sh mkgpo.sh gpo.sh lab.py addscript.py sysvol-sync.sh /
RUN chmod +x /entrypoint.sh /setup.sh /mkgpo.sh /gpo.sh /lab.py /addscript.py /sysvol-sync.sh
ENTRYPOINT ["/entrypoint.sh"]
