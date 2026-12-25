# Troubleshooting

* [When something fails](#when-something-fails): what to collect for a bug report
* [Common problems](#common-problems)

## When something fails

Collect this and open an issue (https://github.com/ssan9876/lgp/issues, "Bug report"):

```bash
sudo lgp -vv update 2>&1 | tee lgp-debug.txt          # the failing refresh with debug output
sudo lgp result --json > lgp-result.json
journalctl -u lgp -u lgp-scripts -u sssd -b --no-pager > journal.txt
cat /etc/os-release; lgp --version
```

Add the GPO setup from GPMC (Settings report: right-click the GPO > Save Report).
Check the files for anything private before attaching them (host names, user names,
addresses); lgp never logs passwords.

A security problem goes to [SECURITY.md](../SECURITY.md), not to a public issue.

## Common problems

Each entry points to the section of the guides that explains it.

### ssh with Kerberos is refused on a computer with a short host name

sshd accepts a ticket only for the name the host name resolves to
(`GSSAPIStrictAcceptorCheck`). What `lgp join` does about it, and what to give
cloud-init: [Join and leave](admin-guide.md#join-and-leave).

### Edits in GPMC do not reach the computer, or the journal says "change watch: the last N checks could not read the domain"

The change watch, its Kerberos ticket (`/var/lib/lgp/watch.ccache`), the errors it
cures by itself (`Clock skew too great`, `Ticket not yet valid` after the computer's
clock stepped, `Ticket expired`) and what it does not see (security filtering, group
membership): [Refreshing from Windows](admin-guide.md#refreshing-from-windows). Each
failed check is logged at debug level only (`RUST_LOG=debug`).

### Invoke-LgpUpdate.ps1 says "unknown host key" or "host key changed"

`-AcceptNewHostKey`, `ssh-keygen -R <host>`, and what each Linux computer needs (SSH
with Kerberos, a sudo rule without a password):
[Refreshing from Windows](admin-guide.md#refreshing-from-windows).

### Software or scripts were skipped: "skipped: slow link"

[Slow links](admin-guide.md#slow-links): how lgp measures the link, and the policies that
run them anyway.

### A preference item is neither applied nor removed

A targeting item lgp does not support, or a target that depends on something lgp does
not know yet: [Targeting and removal](admin-guide.md#targeting-and-removal).

### Password quality: "written, but not enforced"

pam_pwquality is not in the PAM password stack (Ubuntu servers until `libpam-pwquality`
is installed): [Security Settings](admin-guide.md#security-settings).

### Logoff scripts run after the session ends, on RHEL, Rocky or Alma

SELinux keeps the logoff hook from lgp's files and the daemon does the work instead:
[Logoff under SELinux](admin-guide.md#logoff-under-selinux).

### A user's GNOME settings do not show

How to look at what a user gets without a desktop (`DCONF_PROFILE=/run/dconf/user/<uid>`),
and when a running session sees a change: [User policy](admin-guide.md#user-policy).

### Smart-card logon is refused

An empty NTAuth store refuses smart-card logon:
[Trusted root certificates](admin-guide.md#trusted-root-certificates).

### Time servers: `chronyc sources` shows `^?` or `^x`, or timesyncd says "root distance"

What to report: [docs/LAB.md, row 87 and the notes after section 5's table](LAB.md#5-things-to-try).

### Known open issues

The lab's issues per distribution (an environment `PATH` lost over ssh on Ubuntu 22.04;
`dnf remove lgp` taking SSSD with it, fixed since but not yet re-run in the lab) are in the
[distribution matrix](LAB.md#distribution-matrix).
