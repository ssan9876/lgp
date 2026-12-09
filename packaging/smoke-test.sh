#!/bin/sh
# Installs and removes an lgp package in a throwaway container, as root:
#
#   docker run --rm -v "$PWD:/src:ro" -w /src debian:trixie sh packaging/smoke-test.sh dist/lgp_<version>-1_amd64.deb
#   docker run --rm -v "$PWD:/src:ro" -w /src rockylinux/rockylinux:9 sh packaging/smoke-test.sh dist/lgp-<version>-1.x86_64.rpm
#
# Checks: the package manager resolves the dependencies without asking anything,
# the files are in place and nothing is enabled, removal while "joined" warns and
# succeeds, keeps what `lgp leave` owns, leaves no directories behind, and (Debian
# family) PAM logins still work with the lgp hook and no /usr/sbin/lgp.
# There is no systemd in the container: the scripts' systemctl calls are skipped.
set -eu

pkg=$1
fail() {
    echo "smoke-test: FAIL: $*" >&2
    exit 1
}
step() { echo "smoke-test: $*"; }

if command -v apt-get >/dev/null 2>&1; then
    debian=1
    apt-get update -qq
    # DEBIAN_FRONTEND stays unset, as for an admin: a debconf question shown at
    # the default priority would stop here (stdin is closed, so it fails instead).
    step "apt-get install $pkg"
    apt-get install -y -q "./$pkg" </dev/null
    if dpkg -s krb5-config >/dev/null 2>&1; then
        fail "krb5-config was installed: its debconf question would prompt during apt install"
    fi
else
    debian=
    step "dnf install $pkg"
    dnf install -y -q "./$pkg"
fi

lgp --version
# Not /usr/share/doc: Ubuntu's container images tell dpkg to skip it.
for f in /usr/sbin/lgp /usr/lib/systemd/system/lgp.service /usr/lib/systemd/system/lgp-scripts.service \
    /usr/share/lgp/admx/LinuxGP.admx /usr/share/lgp/admx/en-US/LinuxGP.adml; do
    [ -f "$f" ] || fail "$f is missing"
done
for f in /etc/systemd/system/multi-user.target.wants/lgp.service /etc/systemd/system/multi-user.target.wants/lgp-scripts.service /etc/lgp/lgp.toml; do
    [ ! -e "$f" ] || fail "the package created $f: only lgp join may"
done

if [ -n "$debian" ]; then
    # The hooks `lgp join` adds (pam_env for the Environment policy, then lgp), on
    # top of pam_sss (enabled by libpam-sss, with no sssd running, as after leave).
    printf 'Name: lgp smoke test\nDefault: yes\nPriority: 0\nSession-Type: Additional\nSession:\n\toptional\t\t\tpam_env.so readenv=1 envfile=/etc/lgp/environment\n\toptional\t\t\tpam_exec.so quiet /usr/sbin/lgp pam\n' \
        >/usr/share/pam-configs/lgp
    pam-auth-update --enable lgp
    grep -q 'pam_env.so readenv=1 envfile=/etc/lgp/environment' /etc/pam.d/common-session || fail "the pam_env line is not in common-session"
    grep -q 'pam_exec.so quiet /usr/sbin/lgp pam' /etc/pam.d/common-session || fail "the PAM hook is not in common-session"
    apt-get install -y -q pamtester </dev/null >/dev/null
    useradd -m smoke
    echo 'smoke:Sm0ke-test-pw' | chpasswd
    printf '@include common-auth\n@include common-account\n@include common-session\n' >/etc/pam.d/lgp-smoke
fi

# AC5: removing the package while joined warns, succeeds and keeps leave's files.
mkdir -p /etc/lgp /var/lib/lgp
printf 'domain = "corp.example.com"\nrealm = "CORP.EXAMPLE.COM"\ncomputer_account = "SMOKE$"\n' >/etc/lgp/lgp.toml
echo '{}' >/var/lib/lgp/state.json
echo '# environment variables for PAM sessions; none are set by policy' >/etc/lgp/environment
out=$(mktemp)
if [ -n "$debian" ]; then
    step "apt-get remove lgp"
    apt-get remove -y -q lgp </dev/null >"$out" 2>&1 || {
        cat "$out"
        fail "apt-get remove failed"
    }
else
    step "rpm -e lgp"
    rpm -e lgp >"$out" 2>&1 || {
        cat "$out"
        fail "rpm -e failed"
    }
fi
cat "$out"
grep -q "still joined to corp.example.com" "$out" || fail "no warning that the computer is still joined"
[ ! -e /usr/sbin/lgp ] || fail "/usr/sbin/lgp survived the removal"
[ ! -e /usr/lib/systemd/system/lgp.service ] || fail "lgp.service survived the removal"
[ -f /etc/lgp/lgp.toml ] && [ -f /etc/lgp/environment ] && [ -f /var/lib/lgp/state.json ] || fail "the removal deleted what lgp leave owns"
if [ -n "$debian" ]; then
    apt-get purge -y -q lgp </dev/null
    [ -f /etc/lgp/lgp.toml ] && [ -f /etc/lgp/environment ] && [ -f /var/lib/lgp/state.json ] || fail "purge deleted what lgp leave owns"
fi
for d in /usr/share/lgp /usr/share/doc/lgp; do
    [ ! -e "$d" ] || fail "$d was left behind"
done

if [ -n "$debian" ]; then
    # AC5: the hook is still in common-session but /usr/sbin/lgp is gone; a local
    # user still logs in (pamtester reads the password from stdin).
    step "PAM login without /usr/sbin/lgp"
    echo 'Sm0ke-test-pw' | pamtester -v lgp-smoke smoke authenticate acct_mgmt open_session close_session ||
        fail "PAM login failed after removing lgp"
fi
step "OK"
