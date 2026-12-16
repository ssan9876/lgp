# PAM check: SUSE and Arch containers

`check.sh` runs the PAM steps of `lgp join` and `lgp leave` (no domain: only PAM) in a
throwaway container, then logs on a local user through `login` and `sshd` with
`pamcheck` (a pamtester-like logon: authenticate, account, open and close a session),
and root (and alice through `sudo`), with lgp's hook logging every call, while SSSD is
not running, running with an offline domain, and killed with `kill -9` (its sockets left
behind). It checks each step's exit, that the hook log holds exactly the expected lines,
that a wrong password is still refused, that a later `pam-config` run keeps lgp's lines
(SUSE), and that `/etc/pam.d` is byte for byte as before once leave has run. Any failure
ends it with a `FAIL:` line and exit 1; success ends with `== PASS`.

Build the static binaries in WSL or on Linux (x86_64):

```bash
cargo build --release --target x86_64-unknown-linux-musl -p lgp
cargo test --no-run --target x86_64-unknown-linux-musl -p lgp   # prints the test binary's path
mkdir -p lab/pam/bin
cp target/x86_64-unknown-linux-musl/release/lgp lab/pam/bin/lgp
cp <test binary> lab/pam/bin/lgp-tests
cp lab/pam/pamcheck.c lab/pam/bin/
```

Then, for each image (`opensuse/leap:15.6`, `opensuse/leap:16.0`, `opensuse/tumbleweed`,
`archlinux:latest`):

```bash
docker run -d --init --name pamcheck --cap-add AUDIT_CONTROL -v "$PWD/lab/pam/bin:/opt/lgp:ro" \
    -v "$PWD/lab/pam/check.sh:/check.sh:ro" opensuse/tumbleweed sleep infinity
# SUSE:
docker exec pamcheck zypper -n in -y pam-config gcc pam-devel shadow diffutils sssd sssd-ldap openssh-server sudo
# Arch:
docker exec pamcheck pacman -Sy --noconfirm gcc diffutils sssd openssh sudo
docker exec pamcheck bash /check.sh
docker rm -f pamcheck
```

`AUDIT_CONTROL` lets pam_loginuid (required in SUSE's `login`) set the login uid, as
on a real machine. `bin/` is not committed.
