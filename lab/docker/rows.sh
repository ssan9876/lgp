#!/usr/bin/env bash
# rows.sh [--two-dc] [--keep] <2008_R2|2012|2012_R2|2016>
#
# Starts the lab from scratch at that domain functional level (docker compose down -v,
# then up --build), creates the lab objects, joins ubu01 and rocky01 and runs the
# core rows of docs/LAB.md on both: "4. Join" (J) and rows 1-16 of "5. Things to
# try". With --two-dc it also starts dc02 (site Branch) and runs the two-DC rows
# (T1-T6b, see README.md). One line per row and client:
#     ROW <row> <client> PASS|FAIL <what is checked>
# Exits 1 if a row failed. The lab is taken down at the end unless --keep.
# Needs bin/lgp (README.md, Start) and bash 4: Linux, WSL or Git Bash.
set -u
cd "$(dirname "$0")"
TWO_DC=0; KEEP=0
while [ $# -gt 1 ]; do
  case "$1" in --two-dc) TWO_DC=1 ;; --keep) KEEP=1 ;; *) echo "unknown option $1" >&2; exit 2 ;; esac
  shift
done
export LEVEL="${1:?usage: rows.sh [--two-dc] [--keep] <2008_R2|2012|2012_R2|2016>}"
export MSYS_NO_PATHCONV=1
P='Passw0rd!Lab'; B='DC=corp,DC=example,DC=com'; LINUX="OU=Linux,$B"
CLIENTS=(ubu01 rocky01)
declare -A IP=([ubu01]=172.30.50.21 [rocky01]=172.30.50.22)
PROFILE=(); [ "$TWO_DC" = 1 ] && PROFILE=(--profile twodc)
FAILS=0

# on <client> <shell>: run a shell command on a client, with P and B set.
on() { local c=$1; shift; docker exec -e P="$P" -e B="$B" "lgplab-$c" bash -c "$*"; }
dc() { docker exec lgplab-dc01 "$@"; }
both() { local c; for c in "${CLIENTS[@]}"; do on "$c" "$1" & done; wait; }
other() { [ "$1" = ubu01 ] && echo rocky01 || echo ubu01; }
report() {
  printf 'ROW %-4s %-8s %-4s %s\n' "$1" "$2" "$3" "$4"
  if [ "$3" = FAIL ]; then FAILS=$((FAILS + 1)); fi
}
# check <row> <client> <what> <shell test on the client>
check() {
  local out
  if out=$(on "$2" "$4" 2>&1); then report "$1" "$2" PASS "$3"
  else report "$1" "$2" FAIL "$3"; printf '%s\n' "$out" | tail -n 8 | sed 's/^/        | /'; fi
}
# With dc02, a client may read from either DC, and the rows change the domain on dc01 and
# check at once: replicate both ways and pull SYSVOL rather than wait for the schedule
# (T4 checks that replication and the pull happen by themselves).
sync_dcs() {
  [ "$TWO_DC" = 1 ] && docker exec lgplab-dc02 true 2>/dev/null && docker exec lgplab-dc01 true 2>/dev/null || return 0
  local nc
  docker exec lgplab-dc02 samba-tool drs kcc dc01 -U Administrator --password="$P" >/dev/null 2>&1
  for nc in "$B" "CN=Configuration,$B"; do
    docker exec lgplab-dc02 samba-tool drs replicate dc02 dc01 "$nc" -U Administrator --password="$P" >/dev/null 2>&1
    docker exec lgplab-dc02 samba-tool drs replicate dc01 dc02 "$nc" -U Administrator --password="$P" >/dev/null 2>&1
  done
  docker exec lgplab-dc02 /sysvol-sync.sh >/dev/null 2>&1
}
upd() { sync_dcs; both 'lgp update >/dev/null 2>&1; true'; }
# What lgp result lists as applied, and as not applied.
APPLIED="lgp result | sed -n '/^Applied Group Policy/,/^\$/p'"
DENIED="lgp result | sed -n '/^Group Policy Objects that were not applied/,/^\$/p'"
SSH='sshpass -p "$P" ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o GSSAPIAuthentication=no -o ConnectTimeout=10'
wait_for() { # wait_for <seconds> <shell test run here>
  local i; for ((i = 0; i < $1; i += 3)); do eval "$2" >/dev/null 2>&1 && return 0; sleep 3; done; return 1
}

# --- the lab, from scratch ---
docker compose --profile twodc down -v >/dev/null 2>&1
docker compose "${PROFILE[@]}" up -d --build --quiet-pull >/dev/null 2>&1 || { echo "compose up failed"; exit 1; }
wait_for 300 "docker exec lgplab-dc01 samba-tool domain level show -H /var/lib/samba/private/sam.ldb && docker logs lgplab-dc01 2>&1 | grep -q 'samba version .* started'" \
  || { echo "dc01 did not start"; docker logs --tail 30 lgplab-dc01; exit 1; }
if [ "$TWO_DC" = 1 ]; then
  wait_for 300 "docker logs lgplab-dc02 2>&1 | grep -q 'samba version .* started'" \
    || { echo "dc02 did not start"; docker logs --tail 30 lgplab-dc02; exit 1; }
fi
echo "Samba $(dc samba --version | awk '{print $2}'), $(dc samba-tool domain level show | grep -E '^(Domain|Forest) function level' | tr '\n' ' ')"
dc /setup.sh >/dev/null || { echo "setup.sh failed"; exit 1; }
for c in "${CLIENTS[@]}"; do
  wait_for 120 "docker exec lgplab-$c systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded'"
  echo "$c: $(on "$c" '. /etc/os-release; echo $PRETTY_NAME')"
done
if [ "$TWO_DC" = 1 ]; then
  # rocky01 in site Branch (dc02's), the rest in the default site. Disjoint subnets:
  # Samba 4.19 does not prefer the longest match as Windows does, so a /24 for the
  # default site would win over rocky01's /32.
  dc samba-tool sites subnet create 172.30.50.0/28 Default-First-Site-Name >/dev/null
  dc samba-tool sites subnet create 172.30.50.20/31 Default-First-Site-Name >/dev/null
  dc samba-tool sites subnet create 172.30.50.22/32 Branch >/dev/null
fi

# --- 4. Join ---
on rocky01 'dnf -q -y install epel-release >/dev/null 2>&1'    # htop (row 9) is in EPEL
both 'if [ -e /etc/motd ]; then cp -a /etc/motd /var/tmp/motd.orig; else rm -f /var/tmp/motd.orig; fi'
both 'echo "$P" | /opt/lgp/lgp join corp.example.com -U Administrator --password-stdin --ou "OU=Servers,OU=Linux,$B" > /var/tmp/join.log 2>&1; echo $? > /var/tmp/join.rc'
sync_dcs
for c in "${CLIENTS[@]}"; do
  C=${c^^}
  check J "$c" "join exits 0" 'exit $(cat /var/tmp/join.rc)'
  if dc samba-tool computer show "$C" --attributes=distinguishedName,operatingSystem 2>/dev/null | grep -q "OU=Servers,OU=Linux"; then
    report J "$c" PASS "computer account in OU=Servers with operatingSystem"
  else report J "$c" FAIL "computer account in OU=Servers with operatingSystem"; fi
  check J "$c" "id jdoe lists linux admins" 'id jdoe | grep -qi "linux admins"'
  check J "$c" "ssh jdoe@localhost with a password, home /home/jdoe" "$SSH jdoe@localhost pwd | grep -qx /home/jdoe"
  check J "$c" "lgp and sssd active" 'systemctl is-active lgp sssd'
  check J "$c" "lgp result: recent refresh, not OFFLINE" 'lgp result | grep -E "Last refresh:.*\(from dc0[12]"'
done

# --- 1, 2: Linux Base on OU=Linux, Domain MOTD on the domain ---
BASE=$(dc /mkgpo.sh "Linux Base" "$LINUX" /gpos/base.json)
DMOTD=$(dc /mkgpo.sh "Domain MOTD" "$B" /gpos/domain-motd.json)
upd
for c in "${CLIENTS[@]}"; do
  check 1 "$c" "jdoe may run ALL, asmith may not" 'sudo -l -U jdoe | grep -qE "\) ALL$" && ! sudo -l -U asmith | grep -qE "\) ALL$"'
  check 2 "$c" "/etc/motd has the OU message" 'grep -q "OU message" /etc/motd'
done

# --- 3: Domain MOTD enforced ---
dc /gpo.sh dellink "$B" "$DMOTD" >/dev/null; dc /gpo.sh setlink "$B" "$DMOTD" --enforce >/dev/null
upd
for c in "${CLIENTS[@]}"; do
  check 3 "$c" "Domain message; Domain MOTD applied last, Enforced" \
    "grep -q 'Domain message' /etc/motd && $APPLIED | grep -v '^\$' | tail -n 1 | grep -q 'Domain MOTD.*\[Enforced\]'"
done

# --- 4: not enforced, Block Inheritance on OU=Linux ---
dc /gpo.sh dellink "$B" "$DMOTD" >/dev/null; dc /gpo.sh setlink "$B" "$DMOTD" >/dev/null
dc /gpo.sh setinheritance "$LINUX" block >/dev/null
upd
for c in "${CLIENTS[@]}"; do
  check 4 "$c" "Domain MOTD missing from the applied GPOs" "$APPLIED | grep -q 'Linux Base' && ! $APPLIED | grep -q 'Domain MOTD'"
done
dc /gpo.sh setinheritance "$LINUX" inherit >/dev/null

# --- 5: security filtering to ROCKY01 ---
dc /lab.py secfilter "$BASE" ROCKY01 >/dev/null
upd
check 5 rocky01 "Linux Base applied" "$APPLIED | grep -q 'Linux Base'"
check 5 ubu01 "Linux Base Denied (Security)" "$DENIED | grep -q 'Linux Base.*Denied (Security)'"
dc /lab.py secreset "$BASE" >/dev/null

# --- 6: WMI filter for ubuntu ---
dc /lab.py wmi "$BASE" "SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'ubuntu'" >/dev/null
upd
check 6 ubu01 "Linux Base applied" "$APPLIED | grep -q 'Linux Base'"
check 6 rocky01 "Linux Base Denied (WMI Filter)" "$DENIED | grep -q 'Linux Base.*Denied (WMI Filter)'"
dc /lab.py wmiclear "$BASE" >/dev/null

# --- 7, 8, 9: Linux Hardening (firewall, SSH AllowGroups, htop, cron) ---
HARD=$(dc /mkgpo.sh "Linux Hardening" "$LINUX" /gpos/hardening.json)
upd
for c in "${CLIENTS[@]}"; do
  o=$(other "$c")
  check 7 "$c" "table inet lgp: policy drop, tcp 443 open" \
    "nft list table inet lgp | grep -q 'policy drop' && nft list table inet lgp | grep -q 'dport 443'"
  check 7 "$o" "ssh to $c through its firewall" "$SSH jdoe@${IP[$c]} true"
  check 8 "$c" "ssh: jdoe in, asmith refused" "$SSH jdoe@localhost true && ! $SSH asmith@localhost true"
  check 9 "$c" "htop installed" 'command -v htop'
done

# --- 10: startup script, then a restart ---
dc /addscript.py "$BASE" Machine Startup /gpos/hello.sh >/dev/null
upd
both 'rm -f /var/tmp/startup-ran'
for c in "${CLIENTS[@]}"; do docker restart "lgplab-$c" >/dev/null & done; wait
for c in "${CLIENTS[@]}"; do
  if wait_for 120 "docker exec lgplab-$c test -s /var/tmp/startup-ran"; then
    check 10 "$c" "startup script ran at boot, as root" 'grep -q "as root" /var/tmp/startup-ran'
  else report 10 "$c" FAIL "startup script ran at boot, as root"; on "$c" 'journalctl -b -u lgp-scripts --no-pager | tail -n 5' | sed 's/^/        | /'; fi
done

# --- 11: logon script for jdoe (in OU=Linux) ---
dc /addscript.py "$BASE" User Logon /gpos/logon.sh >/dev/null
upd
for c in "${CLIENTS[@]}"; do
  on "$c" 'rm -f /home/jdoe/logon-ran'
  on "$c" "$SSH jdoe@localhost true" >/dev/null 2>&1
  if wait_for 60 "docker exec lgplab-$c test -s /home/jdoe/logon-ran"; then
    check 11 "$c" "logon script ran as jdoe" 'grep -q "as jdoe" /home/jdoe/logon-ran'
  else report 11 "$c" FAIL "logon script ran as jdoe"; fi
done

# --- 12: unlink everything: rows 1, 2, 7, 8 revert ---
dc /gpo.sh dellink "$LINUX" "$BASE" >/dev/null; dc /gpo.sh dellink "$LINUX" "$HARD" >/dev/null
dc /gpo.sh dellink "$B" "$DMOTD" >/dev/null
upd
for c in "${CLIENTS[@]}"; do
  check 12 "$c" "sudo rule, motd, firewall, AllowGroups reverted" \
    "! sudo -l -U jdoe | grep -qE '\) ALL$' && ! nft list table inet lgp >/dev/null 2>&1 && $SSH asmith@localhost true && \
     if [ -e /var/tmp/motd.orig ]; then [ \"\$(sha256sum < /etc/motd)\" = \"\$(sha256sum < /var/tmp/motd.orig)\" ]; else [ ! -e /etc/motd ]; fi"
done

# --- 13: offline: motd restored from the cache ---
dc /gpo.sh setlink "$LINUX" "$BASE" >/dev/null
upd
for c in "${CLIENTS[@]}"; do docker network disconnect lgplab_lab "lgplab-$c"; done
both 'echo x > /etc/motd; lgp update >/dev/null 2>&1; true'
for c in "${CLIENTS[@]}"; do
  check 13 "$c" "motd from the cache, result OFFLINE" "grep -q 'OU message' /etc/motd && lgp result | grep -q OFFLINE"
done
for c in "${CLIENTS[@]}"; do docker network connect --ip "${IP[$c]}" lgplab_lab "lgplab-$c"; done

# --- 14: update --force downloads again ---
both 'touch /var/tmp/mark; sleep 1; lgp update --force >/dev/null 2>&1; true'
for c in "${CLIENTS[@]}"; do
  check 14 "$c" "GPOs downloaded again" 'lgp result | grep -q "(from dc0" && find /var/cache/lgp/gpo -type f -newer /var/tmp/mark | grep -q .'
done

# --- 15: environment variables and proxy ---
ENV=$(dc /mkgpo.sh "Linux Env" "$LINUX" /gpos/env.json)
upd
for c in "${CLIENTS[@]}"; do
  check 15 "$c" "LGP_TEST in an ssh session and systemd-run, with the proxy" \
    "$SSH jdoe@localhost 'echo \$LGP_TEST' | grep -qx 'hello world' && \
     systemd-run --wait -P -q sh -c 'echo \$LGP_TEST \$http_proxy' | grep -qx 'hello world http://proxy.corp.example.com:3128'"
done
dc /gpo.sh dellink "$LINUX" "$ENV" >/dev/null

# SSSD registers the client in DNS (dyndns_update) about 5 minutes after it starts
# (after row 10's restart); before the two-DC rows, which stop dc01 for a while.
for c in "${CLIENTS[@]}"; do
  if wait_for 400 "docker exec lgplab-dc01 host $c.corp.example.com 127.0.0.1 | grep -q '${IP[$c]}'"; then
    report J "$c" PASS "$c.corp.example.com in DNS (SSSD's update)"
  else report J "$c" FAIL "$c.corp.example.com in DNS (SSSD's update)"; fi
done

# --- two DCs: dc02 in site Branch, rocky01's subnet in Branch ---
if [ "$TWO_DC" = 1 ]; then
  declare -A SITE=([ubu01]=Default-First-Site-Name [rocky01]=Branch)
  for c in "${CLIENTS[@]}"; do
    check T1 "$c" "adcli info: both DCs, computer-site ${SITE[$c]}" \
      "adcli info corp.example.com > /var/tmp/adcli.txt && grep -E '^domain-controllers = ' /var/tmp/adcli.txt | grep -q dc01 && \
       grep -E '^domain-controllers = ' /var/tmp/adcli.txt | grep -q dc02 && grep -qx 'computer-site = ${SITE[$c]}' /var/tmp/adcli.txt"
    check T2 "$c" "lgp result: Site ${SITE[$c]}" "lgp result | grep -qE '^  Site: +${SITE[$c]}\$'"
    echo "INFO $c: lgp's DC $(on "$c" "lgp result | grep -o '(from [^)]*)'"), adcli's $(on "$c" "grep '^domain-controller = ' /var/tmp/adcli.txt")"
  done
  # A GPO linked to the site Branch.
  SITEGPO=$(dc /mkgpo.sh "Branch Site" "CN=Branch,CN=Sites,CN=Configuration,$B" /gpos/pkg.json)
  upd
  check T3 rocky01 "GPO linked to site Branch applied" "$APPLIED | grep -q 'Branch Site' || { lgp result | sed -n '1,12p;/^Errors/,\$p'; false; }"
  check T3 ubu01 "GPO linked to site Branch not applied" "! $APPLIED | grep -q 'Branch Site'"
  # A GPO made on dc01 reaches dc02: the directory by DRS, SYSVOL by the rsync pull.
  dc /gpo.sh dellink "CN=Branch,CN=Sites,CN=Configuration,$B" "$SITEGPO" >/dev/null
  DC2GPO=$(dc /mkgpo.sh "Linux Base 2" "$LINUX" /gpos/domain-motd.json)
  if wait_for 120 "docker exec lgplab-dc02 test -s /var/lib/samba/sysvol/corp.example.com/Policies/$DC2GPO/Machine/Registry.pol && \
       docker exec lgplab-dc02 samba-tool gpo show '$DC2GPO' -H /var/lib/samba/private/sam.ldb"; then
    report T4 dc02 PASS "GPO from dc01 replicated (directory and SYSVOL)"
  else report T4 dc02 FAIL "GPO from dc01 replicated (directory and SYSVOL)"; fi
  # dc01 away: both clients refresh from dc02. The clients ask the DNS servers
  # themselves here, as a host does: Docker's resolver (127.0.0.11) asks the stopped
  # dc01 first on every query, which no real resolver does (see docs/LAB.md, 7).
  sync_dcs
  # refresh_without_dc01 <row> <what>: with dc02's DNS first, then (row b) with dc01's.
  refresh_without_dc01() {
    local order row c
    for order in "172.30.50.11 172.30.50.10" "172.30.50.10 172.30.50.11"; do
      row=$1; [ "${order%% *}" = 172.30.50.10 ] && row=$1b
      both "cp /etc/resolv.conf /var/tmp/resolv.docker; { echo 'search corp.example.com'; for n in $order; do echo nameserver \$n; done; } > /etc/resolv.conf
            s=\$(date +%s); lgp update >/dev/null 2>&1; echo \$(( \$(date +%s) - s )) > /var/tmp/upd.secs; cat /var/tmp/resolv.docker > /etc/resolv.conf"
      for c in "${CLIENTS[@]}"; do
        check "$row" "$c" "$2, DNS $order: refresh online from dc02 ($(on "$c" 'cat /var/tmp/upd.secs')s)" \
          "lgp result | grep -q '(from dc02' && $APPLIED | grep -q 'Linux Base 2' || { lgp result | sed -n '1,12p;/^Errors/,\$p'; false; }"
      done
    done
  }
  docker stop lgplab-dc01 >/dev/null
  refresh_without_dc01 T5 "dc01 stopped"
  docker start lgplab-dc01 >/dev/null
  wait_for 120 "docker logs --since 2m lgplab-dc01 2>&1 | grep -q 'samba version .* started'"
  sleep 10
  # A stopped container's address fails fast (no ARP answer). Dropped replies do not:
  # each lookup and connection to dc01 waits out its own timeout.
  both "nft add table inet labdrop && nft add chain inet labdrop in '{ type filter hook input priority -300; }' && nft add rule inet labdrop in ip saddr 172.30.50.10 drop"
  refresh_without_dc01 T6 "dc01's packets dropped"
  both "nft delete table inet labdrop"
  dc /gpo.sh dellink "$LINUX" "$DC2GPO" >/dev/null
fi

# --- 16: leave, deleting the computer account ---
both 'echo "$P" | lgp leave -U Administrator --password-stdin > /var/tmp/leave.log 2>&1; echo $? > /var/tmp/leave.rc'
sync_dcs   # rocky01 in Branch leaves through dc02; the check reads dc01
for c in "${CLIENTS[@]}"; do
  if dc samba-tool computer show "${c^^}" >/dev/null 2>&1; then report 16 "$c" FAIL "computer account deleted"
  else report 16 "$c" PASS "computer account deleted"; fi
  check 16 "$c" "leave exits 0" 'exit $(cat /var/tmp/leave.rc)'
  check 16 "$c" "jdoe unknown, lgp files gone" '! id jdoe && [ ! -e /etc/sudoers.d/lgp ] && [ ! -e /var/lib/lgp/rsop/machine.json ]'
done

echo "LEVEL $LEVEL: $FAILS failed"
[ "$KEEP" = 1 ] || docker compose --profile twodc down -v >/dev/null 2>&1
[ "$FAILS" = 0 ]
