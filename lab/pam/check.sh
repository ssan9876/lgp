#!/bin/sh
# Logons through the PAM stack `lgp join` edits on SUSE and Arch, in a throwaway
# container (as root): join's PAM steps, logons of a local user through login and
# sshd with lgp's hook logging each call, a wrong password refused, on SUSE a later
# pam-config run, then leave's PAM steps and /etc/pam.d compared with before.
# Needs in /opt/lgp: lgp (static build), lgp-tests (crates/lgp's test binary,
# static), pamcheck.c; installed: gcc, the PAM headers, diffutils, sssd (pam_sss.so,
# not running), on SUSE pam-config. See README.md.
set -eu
. /etc/os-release
echo "== $PRETTY_NAME"
gcc -o /usr/local/bin/pamcheck /opt/lgp/pamcheck.c -lpam
id alice >/dev/null 2>&1 || useradd -m alice
echo 'alice:Al1ce-pass' | chpasswd

# lgp's hook path: a line in a log, then the real binary.
install -m 755 /opt/lgp/lgp /usr/sbin/lgp.real
printf '#!/bin/sh\necho "lgp hook: $PAM_TYPE service=$PAM_SERVICE user=$PAM_USER" >> /var/log/lgp-hook.log\nexec /usr/sbin/lgp.real "$@"\n' > /usr/sbin/lgp
chmod 755 /usr/sbin/lgp
mkdir -p /etc/lgp
: > /etc/lgp/environment
rm -f /var/log/lgp-hook.log

rm -rf /root/pam.d.before
cp -a /etc/pam.d /root/pam.d.before
step() {
    LGP_PAM_STEP=$1 /opt/lgp/lgp-tests --ignored --exact pam_setup::tests::container_join_and_leave --nocapture 2>&1 |
        grep -vE '^(running|test result|$)'
}
echo "== join"
step join
echo "== lgp's lines"
grep -rn -A2 '^# lgp:' /etc/pam.d || true

logons() {
    for s in login sshd; do
        pamcheck "$s" alice Al1ce-pass
    done
    if pamcheck login alice wrong-pass; then
        echo "FAIL: a wrong password was accepted"
        exit 1
    fi
}
echo "== logons (sssd installed, not running)"
logons
echo "== hook log"
cat /var/log/lgp-hook.log

if command -v pam-config >/dev/null; then
    echo "== pam-config -a --group, then --update (lgp's lines must stay)"
    pam-config -a --group
    pam-config --update || true
    grep -rln '^# lgp:' /etc/pam.d
    step refresh
    : > /var/log/lgp-hook.log
    pamcheck login alice Al1ce-pass
    cat /var/log/lgp-hook.log
    pam-config -d --group
fi

echo "== leave"
step leave
grep -rn 'lgp' /etc/pam.d && { echo "FAIL: lgp lines left"; exit 1; }
diff -r /root/pam.d.before /etc/pam.d && echo "/etc/pam.d is byte for byte as before join"
pamcheck login alice Al1ce-pass
