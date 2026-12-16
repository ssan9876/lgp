#!/bin/bash
# Logons through the PAM stack `lgp join` edits on SUSE and Arch, in a throwaway
# container (as root): join's PAM steps; logons of a local user (alice) and root
# through login and sshd, and sudo, with lgp's hook logging each call, while SSSD is
# not running, running, and killed (kill -9, its sockets left behind); a wrong
# password refused; on SUSE a later pam-config run; then leave's PAM steps and
# /etc/pam.d compared with before. Any failure stops the script with exit 1 and a
# line starting FAIL. Needs in /opt/lgp: lgp (static build), lgp-tests (crates/lgp's
# test binary, static), pamcheck.c; installed: gcc, the PAM headers, diffutils,
# sssd, sudo, on SUSE pam-config. See README.md.
set -euo pipefail
. /etc/os-release
echo "== $PRETTY_NAME"
fail() {
    echo "FAIL: $*"
    exit 1
}
gcc -o /usr/local/bin/pamcheck /opt/lgp/pamcheck.c -lpam
id alice >/dev/null 2>&1 || useradd -m alice
echo 'alice:Al1ce-pass' | chpasswd
echo 'root:R00t-pass' | chpasswd

# lgp's hook path: a line in a log, then the real binary.
install -m 755 /opt/lgp/lgp /usr/sbin/lgp.real
printf '#!/bin/sh\necho "lgp hook: $PAM_TYPE service=$PAM_SERVICE user=$PAM_USER" >> /var/log/lgp-hook.log\nexec /usr/sbin/lgp.real "$@"\n' > /usr/sbin/lgp
chmod 755 /usr/sbin/lgp
mkdir -p /etc/lgp
: > /etc/lgp/environment
: > /var/log/lgp-hook.log

# An SSSD that starts but has no server to ask (its domain is offline).
mkdir -p /etc/sssd
printf '[sssd]\nservices = nss, pam\ndomains = lab.test\n\n[domain/lab.test]\nid_provider = ldap\nldap_uri = ldap://127.0.0.1\nldap_search_base = dc=lab,dc=test\n' > /etc/sssd/sssd.conf
chmod 600 /etc/sssd/sssd.conf
# As root (Arch); SUSE's SSSD 2.10 refuses that (its databases are the sssd user's),
# so then as the sssd user.
sssd_start() {
    /usr/sbin/sssd -D 2>/dev/null && return
    chown root:sssd /etc/sssd/sssd.conf
    chmod 640 /etc/sssd/sssd.conf
    runuser -u sssd -- /usr/sbin/sssd -D
}

rm -rf /root/pam.d.before
cp -a /etc/pam.d /root/pam.d.before

# One of join's, the daemon's start's (refresh) or leave's PAM steps: the ignored
# test asserts they run without a warning (and refresh without a change).
step() {
    if ! LGP_PAM_STEP=$1 /opt/lgp/lgp-tests --ignored --exact pam_setup::tests::container_join_and_leave --nocapture > /root/step.out 2>&1; then
        cat /root/step.out
        fail "the $1 step"
    fi
    grep -vE '^(running|test result|$)' /root/step.out
}

# pamcheck: authenticate, acct_mgmt, open_session, close_session; exit 0 only if all succeed.
logon() {
    pamcheck "$@" || fail "pamcheck $*"
}

# The hook log holds exactly these lines (in any order); then it is emptied.
hook_log_is() {
    sort /var/log/lgp-hook.log > /root/hook.got
    printf '%s\n' "$@" | sort > /root/hook.want
    diff /root/hook.want /root/hook.got || fail "the hook log is not as expected"
    echo "hook log: $# lines, as expected"
    : > /var/log/lgp-hook.log
}

logons() {
    logon login alice Al1ce-pass
    logon sshd alice Al1ce-pass
    logon login root R00t-pass
    logon sudo alice Al1ce-pass
    if pamcheck login alice wrong-pass; then
        fail "a wrong password was accepted"
    fi
    hook_log_is \
        "lgp hook: open_session service=login user=alice" "lgp hook: close_session service=login user=alice" \
        "lgp hook: open_session service=sshd user=alice" "lgp hook: close_session service=sshd user=alice" \
        "lgp hook: open_session service=login user=root" "lgp hook: close_session service=login user=root"
}

# Running SSSD processes (a killed one stays a zombie: the container's init, sleep, does not reap it).
sssd_pids() {
    for p in /proc/[0-9]*; do
        case "$(cat "$p/comm" 2>/dev/null)" in
            sssd*) grep -q '^State:[[:space:]]*Z' "$p/status" 2>/dev/null || echo "${p#/proc/}" ;;
        esac
    done
}

echo "== join"
step join
echo "== lgp's lines"
grep -rn -A3 '^# lgp:' /etc/pam.d

echo "== logons (sssd installed, not running)"
logons

echo "== logons (sssd running, its domain offline)"
sssd_start
sleep 3
[ -S /var/lib/sss/pipes/pam ] && [ -n "$(sssd_pids)" ] || fail "sssd did not start"
echo "sssd processes: $(sssd_pids | wc -l)"
logons

echo "== logons (sssd killed with kill -9, its sockets left behind)"
sssd_pids | xargs kill -9
sleep 1
[ -z "$(sssd_pids)" ] || fail "sssd still runs"
[ -S /var/lib/sss/pipes/pam ] || fail "the pam socket is gone"
echo "sssd processes: 0; /var/lib/sss/pipes/pam is still there"
logons

if command -v pam-config >/dev/null; then
    echo "== pam-config -a --group, then --update (lgp's lines must stay)"
    pam-config -a --group
    if pam-config --update; then echo "pam-config --update: exit 0"; else echo "pam-config --update: exit $? (not lgp's)"; fi
    grep -rln '^# lgp:' /etc/pam.d
    step refresh
    logon login alice Al1ce-pass
    hook_log_is "lgp hook: open_session service=login user=alice" "lgp hook: close_session service=login user=alice"
    pam-config -d --group
fi

echo "== leave"
step leave
if grep -rn 'lgp' /etc/pam.d; then
    fail "lgp's lines are left"
fi
diff -r /root/pam.d.before /etc/pam.d || fail "/etc/pam.d is not as before join"
echo "/etc/pam.d is byte for byte as before join"
logon login alice Al1ce-pass
logon login root R00t-pass
logon sudo alice Al1ce-pass
[ ! -s /var/log/lgp-hook.log ] || fail "the hook ran after leave"
echo "== PASS"
