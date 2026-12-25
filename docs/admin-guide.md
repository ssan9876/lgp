# Administrator's guide

How lgp applies each kind of Group Policy on Linux, and what it changes. Installing:
[install.md](install.md). Problems: [troubleshooting.md](troubleshooting.md). Every
policy under Administrative Templates > Linux, with its options, defaults and registry
names: [policies.md](policies.md).

* [Join and leave](#join-and-leave)
* [The HTML report](#the-html-report)
* [User policy](#user-policy)
* [Slow links](#slow-links)
* [Refreshing from Windows](#refreshing-from-windows)
* [Group Policy Preferences](#group-policy-preferences)
* [Security Settings](#security-settings)
* [AppArmor and SELinux mode](#apparmor-and-selinux-mode)
* [Trusted root certificates](#trusted-root-certificates)

## Join and leave

`lgp join` asks for the password (at the terminal, or from standard input with
`--password-stdin`) before its first change, so the checks that need the domain (a
wrong domain, a domain controller that does not answer) and the package install come
after the prompt; what needs no network, such as an empty domain name or a computer name
that is too long, is refused before it.

A computer whose host name is short, as on cloud images (`/etc/hosts` maps
`lgp-ubu24` to 127.0.1.1 or 127.0.0.1 without the domain), would refuse ssh with
Kerberos: sshd accepts a ticket only for the name the host name resolves to
(`GSSAPIStrictAcceptorCheck`, on by default), and the computer's keytab holds its FQDN.
So join puts the FQDN first on the host's own line
(`127.0.1.1 lgp-ubu24.corp.example.com lgp-ubu24`) and prints the line before and
after. `GSSAPIStrictAcceptorCheck` stays on. `lgp leave` puts that line back byte for
byte, unless it changed since (then it says so and leaves it). A host name that is an
FQDN already, or one `/etc/hosts` does not name on a line of its own, is not touched.
cloud-init with `manage_etc_hosts: true` writes `/etc/hosts` again at each boot: give
it the FQDN there (`fqdn:` in the user data).

On RHEL-family computers join selects lgp's authselect profile, `custom/lgp`, and
records the profile selected before it (with its features), also across a failed
attempt and its retry (a profile you select between the two is recorded instead);
`lgp leave` selects that profile again. When there was none
(the Rocky 9 cloud image has none), when only `custom/lgp` was selected, or when the
profile is no longer available, leave selects the local-users-only profile (`local`,
or `minimal` on authselect 1.2, RHEL 9) and says so in a warning; to use another, run
`authselect select <profile> --force` (`authselect list` lists them):

```text
    warning: the authselect profile in use before join is not known (none was selected, or only lgp's own custom/lgp), so leave selected `minimal` (local users only); to use another, run `authselect select <profile> --force` (`authselect list` lists them)
```

SSSD is the computer's own only when `/etc/sssd/sssd.conf`, or a `*.conf` drop-in in
`/etc/sssd/conf.d/` other than lgp's own (`90-lgp-*`), existed before the first join
attempt: then `lgp leave` keeps it enabled with its other domains, its `sss` entries
in nsswitch.conf and its `sss` PAM profile as they were; without one (installing
lgp's package, or SSSD by hand, enables SSSD and adds `sss` to NSS and PAM but
configures nothing), leave disables SSSD, clears its caches and takes `sss` out of
NSS and PAM, also after a failed join.

`lgp join --dc <DC>` finds the domain and creates the computer account through that
domain controller, like `Add-Computer -Server` on Windows. It covers the join and its
first refresh only: the account is new, and the other domain controllers may not
have it until replication brings it there (across sites, that can take until the
next scheduled replication). Join hands the domain controller to that refresh, which
`lgp.service` runs, in `/run/lgp/join-dc` (0600, gone at reboot); the refresh removes
the file before it reads, and asks that domain controller first, like a preferred one
(below): when it does not answer, the refresh uses the one discovery finds and warns
once. A file older than 10 minutes, or about another domain, is ignored and removed;
`lgp leave` removes one left. `--dc` is not written to `/etc/lgp/lgp.toml`: every
later refresh finds a domain controller the way Windows does (DNS and the computer's
site). A later refresh that finds the account missing on its own site's domain
controller is offline and says so, and one after replication finds it.

To prefer a domain controller, set `domain_controller = "<DC>"` in
`/etc/lgp/lgp.toml` (earlier releases wrote it for `--dc`). It is a preference, not
a pin: a refresh, the change watch and `lgp leave -U` try it first, and use the
domain controller discovery finds when it fails: when it does not answer `adcli info`
within `network_timeout_secs` (20 seconds by default), or answers it but its LDAP
read of the rootDSE fails, which can take up to `network_timeout_secs` plus 10
seconds more. So the refresh that finds it failing takes at most that one attempt
longer: 20 seconds by default when it answers nothing, 50 when only its LDAP fails.
lgp then remembers the failure in `/run/lgp/preferred-dc.json` (gone at reboot): for
an hour no refresh or change watch check asks it again, and once a failure is
recorded, a user's refresh at logon does not ask it again until it answers. The first
logon after it starts failing, before a refresh or the change watch has recorded
that, does ask it and waits up to that one attempt; it records the failure too.
A refresh warns once when it starts failing, naming both, for example `the preferred
domain controller dcb.corp.example.com (domain_controller in /etc/lgp/lgp.toml) did
not answer (...); reading from dca.corp.example.com, which discovery found, instead,
and asking dcb.corp.example.com again after 60 minutes`, and once when it answers
again; the change watch logs it at debug only. When `/run/lgp` cannot be written,
nothing is remembered: every refresh asks the preferred domain controller again, and
every one that falls back warns, saying that lgp cannot record the failure and why.
`lgp leave -U` deletes the computer account through the preferred domain controller
when it answers `adcli info` and accepts a connection on its LDAP port (below); when it does not, or the delete through it fails
because of that domain controller, adcli finds a writable one itself, and leave's
warnings name the preferred domain controller and why. lgp tells by adcli's exit
code, not its message (AD words its own): 4, a directory error such as a referral
from a read-only domain controller, a busy or unavailable server, or no LDAP
answer; 5, no usable domain controller; or lgp's own timeout. Any other failure is
not tried again: adcli's 6 (credentials refused, AD's `data 52e` included, or
insufficient access), 3 (a failed Kerberos login, also when the KDC does not
answer) and any code lgp does not know. A second attempt with a wrong password
would count toward the account's lockout. The delete's attempts share the 120
seconds the step had before.

When adcli searches for a domain controller itself (`adcli info`, and `adcli
delete-computer` without a domain controller named; lgp always names one to `adcli
join`), lgp has it wait at most a
quarter of `network_timeout_secs` (2 to 10 seconds; 5 by default) for each one, so one
that drops packets (off behind a router, a firewall's `DROP`) costs those seconds
before adcli tries the next, not the kernel's two minutes of connection retries (a
silent domain controller of the computer's site costs them twice, as adcli asks the
site's again before it uses one elsewhere: about 10 seconds by default). With the
site's domain controller dropping packets, `lgp leave -U` deletes the account through
another one in seconds. adcli has no such limit for a domain controller it is
named (`--domain-controller`; adcli 0.9.2 on Ubuntu 26.04 waited 140 s for one that
drops packets), so
before naming one lgp checks that it accepts a connection on its LDAP port (389) within
those same few seconds:

* `lgp leave -U` skips a preferred domain controller that fails the check, with the
  one warning naming it, and lets adcli search. The delete through a preferred domain
  controller that passes it gets a third of the time left: by default 31 seconds, after
  up to 20 for its `adcli info` and 5 for the check; the search gets the remaining 64.
  So one that accepts the connection and then answers nothing costs at most those 31
  seconds before the search, and the step takes at most its 120 seconds.
* `lgp join` stops, before it creates the computer account, when the domain controller
  it found (or `--dc`) fails the check, and says to name another with `--dc`. Join asks
  for the password first, before its first change, so this comes after it. A domain
  controller that passes it and then answers nothing still holds `adcli join` to its
  limit, 180 seconds.

When no domain controller deletes the account, or adcli cannot be started, leave still
finishes on the computer (Group Policy reverted, SSSD and Kerberos put back,
`/etc/lgp/lgp.toml` removed), then says so in a warning with the command that deletes
the account by hand, and exits 1:

```text
    warning: could not delete the computer account UBU01 (adcli timed out after 120s); delete it by hand: `adcli delete-computer --domain=corp.example.com UBU01`, or `Remove-ADComputer UBU01` on Windows
Left corp.example.com on this computer, but its computer account is still in the domain. /usr/sbin/lgp was kept so the computer can join again.
lgp: the computer account UBU01 was not deleted from corp.example.com: delete it by hand (see the warning above)
```

When the account is already gone (someone deleted it), leave says so and exits 0:
``the computer account UBU01 is not in corp.example.com: it was deleted before, or the
domain controller asked does not have it yet`` (the second when the computer joined
minutes ago through another domain controller).

Once leave has finished, another `lgp leave -U` cannot retry the delete: the computer
is no longer joined. If leave kept `lgp.toml` because policy is left to revert, the
next `lgp leave -U` tries the delete again.

### Removing the package from a joined computer

`sssd`, `adcli` and the other packages the join uses came with lgp's package as its
dependencies, and `dnf remove lgp` removes those along with it (dnf's
`clean_requirements_on_remove`, on by default); on Debian and Ubuntu a later `apt
autoremove` would. So `lgp join` marks them, and `nftables` and `libpam-pwquality`,
which some policies need, as installed by you (`dnf mark install`, dnf5's `dnf mark
user`, `apt-mark manual`): domain users can still log on after `dnf remove lgp`, though
Group Policy no longer applies. It marks only packages that were marked as dependencies,
and `lgp leave` marks just those as dependencies again. A computer joined by an earlier
lgp gets the marks when `lgp.service` starts after the upgrade. When the mark fails,
join goes on and a warning names the packages and the command to run. On SUSE and Arch
removing a package leaves its dependencies installed, so nothing is marked there.

To remove lgp for good, run `lgp leave` first, then remove the package.

### Undoing a failed join

A join that fails before it writes `/etc/lgp/lgp.toml` (a binary it cannot install,
SSSD that does not restart, a wrong password) leaves what it changed so far, its
record of it in `/var/lib/lgp/state.json`, and `/var/lib/lgp/join-before.json`. `lgp
leave` then puts that back as a leave does, holding the refresh lock: PAM and NSS
(with the authselect profile from before join), the `/etc/hosts` line, `krb5.conf`,
`sssd.conf` and lgp's units, SSSD enabled or not as before join, and
`/etc/krb5.keytab` when the failed attempt made it. It reverts no Group Policy (a join
applies none before `lgp.toml` is written) and keeps Local Group Policy. It then
removes the record and `join-before.json`; another `lgp leave` says the computer is
not joined, as it does when no join was tried. When the record does not say how join
set up PAM (PAM setup failed part way, as `pam-config -a` can on SUSE, or an older lgp
wrote the record), leave says `PAM may be partly set up by join: check it with ...`,
naming `pam-auth-update`, `authselect current` or `pam-config -q`.

`lgp leave`, of a joined computer or of a failed join, waits for a join, another leave
or a refresh in progress. When a join or leave still holds `/run/lgp-join.lock` after a
second, it says ``Waiting for another `lgp join` or `lgp leave` to finish (/run/lgp-join.lock)``. `lgp join` and `lgp leave` each hold
that lock for their whole run (join through the start of `lgp.service` and its last
line). Neither holds the refresh lock while it asks for the password or installs
packages, so a logon is not held up by them. Join holds it while it changes lgp's state
and join's files, and releases it before it starts `lgp.service`, whose first refresh
takes it. Leave of a joined computer holds it from just before it stops `lgp.service`
until lgp's PAM hook is removed; leave of a failed join holds it while it puts back what
the join changed. A join started during a join or leave waits for it too (and then says the computer
is already joined, if it is), and waits for a refresh in progress before it changes
lgp's state or join's files. So a leave run while a join is still going
starts only once the join has finished: it leaves a successful join as any joined
computer (`lgp.service` disabled, nothing of join's kept), and undoes a failed one as
above; it never takes a join in progress for a failed one, or for no join.

A successful join removes `join-before.json`. So when `lgp.toml` is missing but join's
record is a successful join's, leave changes nothing and fails, saying why: there is no
`join-before.json`, the last computer result (`/var/lib/lgp/rsop/machine.json`)
applied a GPO or does not read (damaged, or written by a newer lgp), GPOs are cached
in `/var/cache/lgp/gpo`, or `lgp.service` is enabled (only a successful join enables
it). Policy that `lgp leave --keep-policy` kept does not count: a failed join after
such a leave is undone, and the kept policy stays. To leave, put `lgp.toml` back (it
needs `domain`, `realm` and `computer_account`; see
[COMPATIBILITY.md](COMPATIBILITY.md#5-files-and-paths)), or run `lgp join <domain>`
again, then `lgp leave`:

```text
lgp: /etc/lgp/lgp.toml is missing, but join's record is from a successful join (lgp.service is enabled), not a failed one, so leave would strand its Group Policy: put /etc/lgp/lgp.toml back (it needs domain, realm and computer_account) and run `lgp leave`, or run `lgp join <domain>` again, then `lgp leave`
```

leave cannot delete the computer account without `lgp.toml`. When the failed attempt
got past `adcli join` (join records its files only after it) or wrote the keytab, the
account may be in the domain, so leave names it, from join's record or the keytab, with
the commands that delete it by hand. It does so too when `adcli join` gave no answer
within its 180 seconds, or join could not save its answer (a full disk):

```text
    warning: the failed join's computer account UBU01 may still be in corp.example.com, and without lgp.toml leave cannot delete it; delete it by hand: `adcli delete-computer --domain=corp.example.com UBU01`, or `Remove-ADComputer UBU01` on Windows
Put back what the failed join changed, but its computer account may still be in the domain.
```

It exits 0, or 1 with `-U` (the delete it asked for was not done), after it has put
everything back. With `-U`, after a join that stopped before `adcli join` or that adcli
refused (a wrong password), it says it deleted no account and exits 0.

## The HTML report

`lgp result --html report.html` writes the same result as one self-contained HTML file
to attach to a ticket, like `gpresult /h` (`-` writes it to stdout). The file must be
new or a regular file, which is replaced whole (or, when lgp may write the file but not
create files in its directory, written in place); lgp refuses a symlink, directory,
device, fifo or socket there and leaves it as it is, and its directory must not be a
symlink itself. It holds the
computer's result: name, time, domain controller, site, online or offline, the link
to the domain controller ([Slow links](#slow-links)), the change watch, the
applied GPOs in order with their link and Enforced, the GPOs not applied with the
reason, each extension with its status, changes, items and warnings, every setting
with its values and the GPO that won it, and the errors. Add `--user <name>` for one
user's result, or `--all-users` for every user with a saved result. The report is made
from the results the last refreshes saved, so it refreshes nothing, reads nothing from
the domain and also works offline. It needs no network to open either: the style is
inline, and there is no script and no remote font or image. Errors and warnings
are marked with a word as well as a colour, so they still show when printed in
black and white.

## User policy

User Configuration applies to domain users (SSSD; local accounts get none) from the
GPOs linked to the user's OU, or to the computer's with loopback processing. It is
applied **at logon**, by the PAM session hook, and then **in the background** while the
user has a session: the lgp daemon refreshes each domain user with an open logind
session every 90 minutes plus a random 0-30 minutes per user, counted from the logon,
like Windows. Change that with *Linux > Group Policy > User Group Policy refresh
interval* (Computer Configuration; Disabled = at logon only); when it is not configured,
the Windows *Set Group Policy refresh interval for users* in the user's GPOs applies,
and *Turn off background refresh of Group Policy* stops it too. The background refresh
is `sudo lgp update --user <name>`: it reads the user's OU, groups (nested, from
`tokenGroups` or a transitive member search) and GPOs with the **computer's** Kerberos
ticket, so it needs nothing from the user. Only uids SSSD resolves, that are not in
`/etc/passwd`, and that the system resolves to the same name are refreshed; a lookup
that fails is tried again later. One user's failed refresh does not hold up the others,
and a logon waiting for the refresh lock goes first: the background refresh gives way
before it starts and between extensions, and is due again two minutes later.
Nothing user policy does depends on the logoff hook (which SELinux may
keep from lgp's files on RHEL). `lgp result --user <name>` shows the last user
refresh, with every user setting and the GPO that won it.

User Configuration > Policies > Administrative Templates > Linux:

| Policy | Linux |
|---|---|
| Desktop (GNOME) > Desktop wallpaper | `org/gnome/desktop/background` `picture-uri`, `picture-uri-dark` (a path becomes a `file://` URI), `picture-options` |
| Desktop (GNOME) > Screen saver (blank the screen when idle) | `org/gnome/desktop/session/idle-delay`, `org/gnome/desktop/screensaver/idle-activation-enabled`; Disabled: never blanks |
| Desktop (GNOME) > Password protect the screen (lock screen) | `org/gnome/desktop/screensaver` `lock-enabled`, `lock-delay`; Disabled: does not lock |
| Desktop (GNOME) > Favorite applications | `org/gnome/shell/favorite-apps` (the dash, Ubuntu Dock) |
| Desktop (GNOME) > Network proxy (GNOME) | `org/gnome/system/proxy` `mode`, `autoconfig-url`, `ignore-hosts` (an empty box: GNOME's default `localhost, 127.0.0.0/8, ::1`), and `http`/`https` `host` and `port` |
| Desktop (GNOME) > GNOME settings for the user (dconf) | any dconf key, as a GVariant literal |
| Environment > User environment variables | the user's variable file, shared with Environment preferences ([below](#environment)) |

**GNOME, per user.** Each user with GNOME settings gets a dconf database: lgp writes
its key files to `/etc/lgp/dconf/lgp-user-<uid>.d/90-lgp` (and `locks/90-lgp`) and
compiles them with `dconf compile` into `/etc/dconf/db/lgp-user-<uid>`. They are kept
out of `/etc/dconf/db` so that `dconf update` never compiles them: `dconf update`
compiles every changed `*.d` folder, skips one it cannot parse (its old database stays)
and exits 1, so one bad user value would fail every update. A user database that does
not compile fails that user's refresh only (lgp puts the key files back; the compiled
database in place stays). Values are checked first (no control character, quotes
closed, brackets matched), and choices such as the wallpaper style must be one of the
policy's. The user reads the database through a **runtime profile**
`/run/dconf/user/<uid>`, which dconf reads instead of `/etc/dconf/profile/user` when
`DCONF_PROFILE` is not set (dconf 0.19 and later). lgp writes it at every user refresh
(`/run` is emptied at boot) as a copy of the profile the user would get otherwise
(`/etc/dconf/profile/user`, else the distribution's in `/usr/share/dconf/profile`, else
`user-db:user`), with the user's database right above `system-db:local`, which it always
lists (lgp compiles an empty `local` database when there is none, and removes it, with
the dconf folders it made, along with the last GNOME policy, unless the admin has put
key files into `local.d` since):

```text
user-db:user                 the user's own changes
system-db:lgp-user-<uid>     User Configuration
system-db:local              Computer Configuration (lgp's 90-lgp, and the admin's local.d)
system-db:site ...           what the profile lists after local (Fedora, RHEL)
```

dconf takes each key from the first database that has it, unless a database locks it:
then from the lowest database that locks it. So a user's own change wins over a policy
value that is not locked, and a key is locked only when the policy says so ("Prevent
users from changing it"). With `local` below the user's database, a key the computer
locks is the computer's whatever the user's database holds. A key the computer sets
without a lock would be the user database's, so every key the computer sets or locks
(`local.d` and `local.d/locks`, lgp's and the admin's) is left out of the user's
database with a warning naming it: the computer wins, as on Windows. When Computer
Configuration changes the computer's database or the default profile, lgp filters every
user database again and rewrites every runtime profile; an admin's own edit of `local.d`
or of the profile reaches the users at their next refresh (the computer's locks win
meanwhile). Users with no user GNOME settings get no profile and no database: nothing
changes for them. A running session sees changed values at once (lgp marks the
replaced database stale, as `dconf update` does), but dconf reads the profile once,
when a program starts: a new or changed profile (the user's first GNOME settings, a
new profile from the computer) reaches a running session at its next logon. GNOME's
own programs ignore keys of schemas they do not have; computers without `dconf` skip
these policies. To look at what a user gets without a desktop:
`sudo DCONF_PROFILE=/run/dconf/user/<uid> dconf dump /` and `... dconf list-locks /`.
A uid's files belong to whoever has the uid now: after a rename or a reused uid, the
new name takes them over.

**Removal.** When a user policy stops applying (the GPO is unlinked or filtered out, the
user moves to another OU), the next refresh for that user, at logon or in the
background, removes what it set: the keys, and with the last one the user's database,
its compiled file and the runtime profile; the user's variable file loses the variables.
`lgp leave` does this for every user lgp holds something for, also users SSSD no longer
knows. It takes the refresh lock, stops the daemon, reverts, and keeps the lock until
lgp's PAM hook is gone, so no refresh can put policy back.

## Slow links

Like Windows, each refresh that reaches the domain first decides whether the link to the
domain controller is slow. Over a slow link (a VPN, a mobile modem) lgp does not install
software or run scripts. lgp measures the link the way Windows Vista and later do: from the
network adapter, not by timing pings. It finds the interface that routes to the DC
(`ip route get`) and reads its speed from `/sys/class/net/<dev>/speed`, or for Wi-Fi the
`iw` "tx bitrate". A speed that cannot be read counts as fast. That covers VPN and other
virtual devices, tun/tap and WireGuard, and NICs that report `-1`, such as virtio until
it is given a speed. An offline refresh has no link to measure, so it skips nothing.

* **Threshold.** The link is slow below *Computer Configuration > Administrative
  Templates > System > Group Policy > Configure Group Policy slow link detection*
  (`GroupPolicyMinTransferRate`, in kbps; default 500; `0` turns detection off). The same
  policy in User Configuration sets the threshold for user refreshes. *Always treat WWAN
  connections as a slow link* (computer) makes a mobile broadband device slow whatever
  speed it reports. lgp counts a device as mobile broadband if its name starts with `wwan`
  or the kernel marks it `DEVTYPE=wwan`. Only those are recognised: a modem driven by
  pppd (`ppp0`) is not, and as it reports no speed it counts as fast.
* **What waits for a fast link.** Software (`packages`) and both Scripts extensions are
  not run at all over a slow link, as Windows does not run Software Installation and
  Scripts. They keep everything they did before: nothing is reverted, and logon scripts
  already queued still run. *Configure scripts policy processing* and *Configure software
  Installation policy processing* (same folder, computer) with *Allow processing across a
  slow network connection* ticked run them anyway. The computer's setting also governs
  the user's logon and logoff scripts, as on Windows. Everything else runs over any link,
  and `lgp leave` always reverts everything.
* **`lgp result`** shows the link, for example
  `Link to DC: 1000000 kbps via eth0 (fast; threshold 500 kbps)`,
  `Link to DC: 400 kbps via wlan0 (SLOW: 400 kbps < 500 kbps)` or
  `Link to DC: unknown (offline)`. A skipped extension is `N/A` with
  "skipped: slow link (400 kbps < 500 kbps)". `lgp result --json` has the same as
  `link`: `kbps` (`null` when unknown), `slow`, `threshold_kbps` and `device`.

## Refreshing from Windows

GPMC's *Group Policy Update...* (right-click an OU) schedules a task on each Windows
computer over RPC; Linux computers do not answer it. lgp has two replacements.

**Edits apply within minutes on their own.** The lgp daemon checks Active Directory
every 5 minutes, with the computer's Kerberos ticket, for a change to the GPOs that
apply to the computer and to each domain user who is logged on: a GPO edited (its
version number goes up), linked, unlinked, enforced, its link or one of its halves
disabled, its WMI filter changed, *Block Inheritance* turned on or off, the computer
or user moved to another OU. It reads only the `gPLink` and `gPOptions` of the site,
the domain and each OU above the account, and the version, flags and WMI filter link
of each GPO linked there, and compares a fingerprint of them with the one the last
refresh saved. It reads each object once per check, even when the computer and users
share it, and several at once: the account, the domain and its OUs in one search, the
site, the GPOs in one search (the numbers are below). It keeps the computer's Kerberos
ticket in its own cache, `/var/lib/lgp/watch.ccache` (`kinit` only when it has less
than 10 minutes left or the domain refused it, below), and the naming contexts it found (`adcli info` and the rootDSE
again after a check failed, every hour, and when `domain_controller` in
`/etc/lgp/lgp.toml` changes); it reads from the domain controller and site the last
refresh used (the preferred domain controller of `lgp.toml` while it answers: see
[Join and leave](#join-and-leave)). It takes no refresh lock,
so a slow domain controller never keeps a logon waiting, and it stops its check when
a logon is waiting. When the fingerprints differ, the computer,
or that user, refreshes after a random wait of up to two minutes, so that a whole OU
does not ask the domain controller in the same second; a user's refresh runs like the
background user refresh ([above](#user-policy)) and gives way to a logon. It
refreshes once per change: when that refresh cannot reach the domain (it applies the
cached GPOs), the regular refresh tries again, not every check. A logon reads the
user's GPOs with the user's own ticket, which may not see what the computer's sees (a
GPO the user may not read): the first check after it takes what it reads as the
starting point instead of refreshing. A check that fails (the domain controller is
away) triggers nothing and is tried again at the next one. When the domain refuses
the watch's ticket with a Kerberos error a new ticket cures (`Clock skew too great` or
`Ticket not yet valid` after the computer's clock stepped, `Ticket expired`, a ticket
cache it cannot use), the check removes `watch.ccache`, gets a new ticket and reads
again at once. When checks keep failing for 3 intervals or 15 minutes, whichever is
longer, the journal says so once, as a warning: `change watch: the last N checks could
not read the domain, so changes in Group Policy are not seen until the next regular
refresh (...)`, with the cause; and once, when a check works again, `change watch:
reading the domain again after N failed checks`. Each failed check is logged at debug
level only (`RUST_LOG=debug`). So an edit in GPMC reaches the Linux
computers within about 7 minutes; the journal (`journalctl -u lgp`) says `change watch:
Group Policy for this computer changed in the domain; refreshing it in N seconds`.
Changes the check does not see, such as a GPO's security filtering or a group
membership, apply at the next regular refresh (90 minutes plus up to 30), or at once
with `-OU` below.

Computer Configuration > Policies > Administrative Templates > Linux > Group Policy >
*Refresh when Group Policy changes*: Enabled sets how often to check (1 to 1440
minutes); Disabled turns the check off; Not Configured checks every 5 minutes. A
new interval or Disabled takes effect within a minute of the refresh that applies it.
*Turn off background refresh of Group Policy* (Windows) turns it off too. `lgp result`
shows it as `Change watch: every 5 minutes` (or `off`). The check writes nothing to
Active Directory, and it is small: 4 LDAP searches (each a connection and a bind) per
check for up to 49 OUs and 50 GPOs (3 without a site): the computer's account; its
domain and OUs at once; its site; its GPOs at once. Each logged-on user adds 3 (its
account, its OUs, its GPOs; fewer for what the computer's search already read). One
more search for each further 50 OUs (with the domain) or 50 GPOs, and one for each
GPO linked from another domain (none when the link is disabled); finding a domain controller again, every hour, adds
a rootDSE read. The domain controller finds each object of a search by index, so a
search costs the same in a large domain.

**On demand: `tools/windows/Invoke-LgpUpdate.ps1`** (in the repository and in the
release tarball), run on a Windows computer with RSAT:

```powershell
# Every lgp computer a GPO applies to refreshes at its next check (GroupPolicy module):
.\Invoke-LgpUpdate.ps1 -Gpo "Linux Baseline"

# Each Linux computer in an OU runs `sudo lgp update` now, over SSH (ActiveDirectory module):
.\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com" -WhatIf
.\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com"
.\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com" -Computer linux01 -Force
```

* `-Gpo` *touches* the GPO: it writes the value `RefreshRequest` (the time, UTC) under
  `HKLM\Software\Policies\LinuxGP\GroupPolicy` in its Computer Configuration with
  `Set-GPRegistryValue`. No lgp setting reads that value (GPMC's settings report lists
  it under *Extra Registry Settings*); writing it raises the GPO's version, which the
  change watch sees. It needs the right to edit the GPO, and the change watch on.
* `-OU` finds the Linux computers in the OU and below by `operatingSystem` (`lgp join`
  writes the distribution's name there, such as `Ubuntu` or `Rocky Linux`; every
  computer whose `operatingSystem` is set and does not start with `Windows` is taken),
  narrowed with `-Computer` (a name, DNS host name or sAMAccountName, in any case), and
  runs `ssh -- <host> sudo -n lgp update` on them, 10 at
  a time (`-ThrottleLimit`). It signs in with your Kerberos ticket and does not hand
  the ticket to the computer (`GSSAPIDelegateCredentials=no`: lgp update needs no
  credentials of yours). A computer whose `dNSHostName` is not a plain host name
  (letters, digits, dots and hyphens) is skipped, never passed to ssh. It shows one
  row per computer: `Computer`, `Status` (`Succeeded`, `Failed`, `Failed (ssh)`,
  `Failed (timeout; ssh stopped)` after `-TimeoutSeconds`, 300 by default, `Skipped
  (invalid host name)`, and `Skipped` with `not found in <OU> or not a Linux computer`
  for a name in `-Computer` that found none), `ExitCode` and a `Detail` line. The
  script exits with code 1 when a computer was skipped or failed, 0 when every one
  succeeded, also run with `powershell -File` (a scheduled task). A timeout stops `ssh.exe` on
  your computer only: `lgp update` on the Linux computer may still finish (its journal
  says so). A job that fails gives its own `Failed` row; the others still run. `-Force` runs `lgp update
  --force` (every GPO downloaded again);
  `-User` signs in as another account; `-WhatIf` lists the computers and the commands
  without running them. ssh runs in batch mode, so a host key it does not know yet
  fails (`unknown host key`): connect once with `ssh <host>`, or pass
  `-AcceptNewHostKey` to trust new keys. A changed key is still refused, also with
  `-AcceptNewHostKey` (`host key changed`): it may mean another computer answers under
  that name, so check the computer, then remove the old key with `ssh-keygen -R <host>`
  in the account that runs the script. Each Linux computer needs SSH with Kerberos
  (`GSSAPIAuthentication yes` in `sshd_config`: Rocky and RHEL ship it on, Ubuntu and
  Debian off; *Linux > SSH Server > Additional sshd directives* can add the line), your
  account allowed to log in, and a
  sudo rule that lets it run lgp without a password: *Linux > Privileges (sudo) > Grant
  full sudo rights* with *Do not ask for a password* for your admin group, or an
  *Additional sudoers rules* line such as `%linux\ admins ALL=(root) NOPASSWD:
  /usr/sbin/lgp update, /usr/sbin/lgp update --force`. On Windows it needs the OpenSSH
  client (`ssh.exe`) and a Kerberos ticket, which a domain logon has.

To check the script without a domain: `powershell -NoProfile -File
tools\windows\Test-InvokeLgpUpdate.ps1` (it parses the script, runs PSScriptAnalyzer
when it is installed, runs `-WhatIf` against stub modules, and runs the script with a
stand-in for `ssh.exe`; about half a minute).

## Group Policy Preferences

lgp reads the preferences GPMC writes (Computer and User Configuration > Preferences,
stored in `<GPO>\{Machine,User}\Preferences\<Type>\<Type>.xml`; user preferences are
applied at logon and at the background refresh of user policy, where drives already
mapped stay and new ones wait for the next logon) and applies them like Windows: GPO by
GPO in link order, items in the order GPMC lists them, so for the same account or group
the item processed last wins. Supported so far:

| Preference (GPMC) | Computer | User | Linux |
|---|---|---|---|
| Control Panel Settings > Local Users and Groups | yes | listed as "not supported yet" | accounts, groups, sudo (below) |
| Control Panel Settings > Scheduled Tasks | yes | listed as "not supported yet" | systemd services and timers ([below](#scheduled-tasks)) |
| Windows Settings > Drive Maps | no | yes, at logon | SMB shares mounted with the user's Kerberos ticket ([below](#drive-maps)) |
| Windows Settings > Environment | yes | yes | environment variables of new sessions ([below](#environment)) |
| Windows Settings > Files | yes | yes, as the user | files copied from an SMB share ([below](#files-folders-and-shortcuts)) |
| Windows Settings > Folders | yes | yes, as the user | folders created, emptied, deleted |
| Windows Settings > Shortcuts | yes | yes, as the user | freedesktop `.desktop` launchers |

Other preference types are not applied yet.

### Local Users and Groups

| GPMC | Linux |
|---|---|
| New Local Group: Administrators (built-in) | the admin group: `sudo` (Debian, Ubuntu), `wheel` (RHEL family and others) |
| New Local Group: Users (built-in) | `users`; other built-in groups are skipped with a warning |
| Group members (users, local or domain) | added to / removed from the group as NSS spells them (`gpasswd`) |
| Group members that are groups | Linux groups cannot contain groups: a group added to Administrators gets the admins' sudo rights in `/etc/sudoers.d/lgp-admins` (checked with `visudo`); for other groups it is skipped with a warning |
| Delete all member users / groups, Replace | the member list becomes exactly the listed members |
| New Local User | `useradd`, password locked (a password in the GPO is ignored with a warning: MS14-025) |
| Full name, Description | GECOS `Full name,,,,Description` |
| Account is disabled / Account expires / Password never expires | `chage -E 1` / `chage -E <date>` / `chage -M -1` |
| User must change password at next logon / User cannot change password | not applied: `lgp result` warns |
| Rename to, Delete | `usermod -l` / `groupmod -n`, `userdel` / `groupdel` |

Deleting a user (Delete, or removing an item that created it) keeps its home
directory, like Windows keeps the profile: on Rocky and other distributions where
`useradd` creates `/home/<user>`, it stays after `userdel`.

### Environment

Computer Configuration items with "System variable" (`user="0"`) are written where the
Environment policy writes its variables, so every new session and service sees them
(but for a service's `PATH` on systemd 262, below):
`/etc/lgp/environment` (pam_env: ssh, su, cron), `/etc/environment.d/99-lgp.conf`
(systemd user managers; after Ubuntu's `99-environment.conf`, whose `PATH` would
otherwise win), `/etc/profile.d` (login shells) and systemd's `DefaultEnvironment`. A
variable that `/etc/environment` also sets loses over ssh on Debian and Ubuntu:
[An environment variable is lost over ssh](troubleshooting.md#an-environment-variable-is-lost-over-ssh-on-debian-or-ubuntu). A
variable set both by a preference and by the Environment policy takes the **policy's
value** (on Windows, policy is applied after preferences), with a warning. User
Configuration items with "User variable" (`user="1"`) are written at logon (the `lgp
pam` session hook) and at the background refresh of user policy, together with the
*User environment variables* policy (User Configuration > Linux > Environment), to one
file per user; there too the **policy's value** wins for a variable both set, with a
warning naming it. The file, `/etc/lgp/user-environment/<uid>.sh`, is what login shells read
through `/etc/profile.d/lgp-user-environment.sh` and the user's systemd manager
(graphical sessions, user services) through a user environment generator, when it
starts; at the first logon the manager is already running, so lgp has it re-run its
generators (`systemctl --user daemon-reload` with the user's ids through `setpriv`, which
opens no logon session; best effort). They override
system variables; a user `PATH` is appended to the system `PATH`, as on Windows, each
element only when `PATH` does not have it yet. Non-login sessions (`ssh host command`) do not see user
variables. The file is owned by the user, mode 0600, and names them: the hooks read it
only when the running user owns it and is the one named (a uid used again by someone
else gets nothing), and lgp removes it with the user's last variable. The generator
prints `NAME="value"` lines with `\`, `"`, `` ` `` and `$` escaped; systemd reads a
generator's output literally (it expands variables only in `environment.d` files).

systemd 262 (Arch Linux, in lgp's lab) gives every system service its own `PATH`
(`/usr/local/sbin:/usr/local/bin:/usr/bin`), whatever `DefaultEnvironment` says: a `PATH`
set by policy or preference reaches sessions there, but not services. Every other variable
reaches both. A service that needs more in its `PATH` takes it from its own unit
(`Environment=PATH=...` through `systemctl edit <service>`).

* Create sets a variable that is not set yet (by preferences or `/etc/environment`);
  Update and Replace set it; Delete removes it.
* **Partial** (for lists such as `PATH`) adds or removes one element (several when
  separated by `;` or `:`), joined with `:`; an element already in the list is not
  added again. A system variable starts from its value
  in `/etc/environment`, and `PATH` without one from systemd's default
  (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`).
* `%NAME%` in a value expands: the GPP variables in the table below, then the
  variables lgp sets and `/etc/environment`; an unknown one stays as it is, with a
  warning. `%%` is a literal `%`.
* Skipped with a warning: a user variable in Computer Configuration (on Windows it
  belongs to the SYSTEM account), a system variable in User Configuration, invalid
  names, values with line breaks.
* Refused as **system** variables, since they would reach root's sessions and every
  service: `LD_*` (`LD_PRELOAD`, `LD_LIBRARY_PATH`, ...), `BASH_ENV`, `ENV`,
  `BASH_FUNC_*`, `SHELLOPTS`, `PS4`, `PROMPT_COMMAND`, `IFS`, the glibc loader and
  resolver variables (`GCONV_PATH`, `LOCPATH`, `HOSTALIASES`, `RES_OPTIONS`, ...),
  interpreter paths and options (`PYTHONPATH`, `PERL5LIB`, `PERL5OPT`, `RUBYOPT`,
  `NODE_OPTIONS`, ...) and Kerberos/TLS locations (`KRB5_CONFIG`, `KRB5CCNAME`,
  `SSL_CERT_FILE`, ...). Windows has no such variables.
* Variables set outside lgp (`/etc/environment`, `/etc/profile`) are never edited;
  deleting one only warns. Items without "Remove this item when it is no longer
  applied" stay set (tattooed) until a Delete item removes them. `lgp leave` removes
  every variable lgp set, tattooed or not, since they live only in lgp's own files.

### Files, Folders and Shortcuts

These write and delete files as root from SYSVOL data, so they follow strict rules.

**Paths.** GPMC expects Windows paths; lgp accepts a target only when, after variable
expansion, it is an **absolute Linux path**. Backslashes count as separators, so
`%ProgramData%\Acme\app.conf` is `/var/lib/Acme/app.conf`, and `\etc\acme\app.conf`
is `/etc/acme/app.conf`. Type paths with backslashes in the Files dialog: GPMC refuses
a `/` there ("A character in the file name is invalid"); the Folders and Scheduled
Tasks dialogs take `/` as it is (checked with Windows Server 2025). Anything else
(`C:\...`, `\\server\...`, relative paths, `..`) is skipped with a warning naming the
item. The GPP variables (also used by Environment values) are:

| Variable | Computer Configuration | User Configuration |
|---|---|---|
| `%ComputerName%` | NetBIOS name (`LINUX01`) | same |
| `%DomainName%` | DNS domain (`corp.example.com`) | same |
| `%LogonUser%`, `%UserName%` | not mapped | the user's name |
| `%ProgramData%`, `%CommonAppDataDir%`, `%AllUsersProfile%` | `/var/lib` | `/var/lib` |
| `%UserProfile%`, `%HomeDrive%%HomePath%` | not mapped | the user's home |
| `%AppDataDir%` / `%LocalAppDataDir%` | not mapped | `~/.config` / `~/.local/share` |
| `%DesktopDir%` | not mapped (Linux has no shared desktop) | the XDG desktop folder (`~/Desktop`) |
| `%MyDocumentsDir%` | not mapped | the XDG documents folder |
| `%StartMenuDir%`, `%ProgramsDir%` | `/usr/local/share/applications` | `~/.local/share/applications` |
| `%CommonStartMenuDir%`, `%CommonProgramsDir%` | `/usr/local/share/applications` | same |
| `%StartUpDir%` / `%CommonStartUpDir%` | `/etc/xdg/autostart` | `~/.config/autostart` / `/etc/xdg/autostart` |
| `%TempDir%`, `%Temp%`, `%Tmp%` | not mapped (`/tmp` is anyone's) | `/tmp` |
| `%SystemDrive%`, `%WinDir%`, `%SystemRoot%`, `%ProgramFiles%`, `%CommonDesktopDir%`, ... | not mapped | not mapped |

A path with a variable that is not mapped, or unknown, is skipped with a warning. Every
preference type (Drive Maps and Scheduled Tasks too) uses this one table. `%Temp%` is
not known in Computer Configuration, so a root task or a computer file item cannot use
what a user planted in `/tmp`; `%SystemDrive%` is not mapped, so lgp does not guess a
Linux path for `%SystemDrive%\...` (write `\opt\...` or `/opt/...`). `%%` is a literal `%`.
Computer shortcuts go to `/usr/local/share/applications`: every desktop reads it and the
package manager never touches it.

**Safety rails.** lgp never writes or deletes under `/proc`, `/sys`, `/dev`, `/run`,
`/boot`, `/bin`, `/sbin`, `/lib*`, `/usr` (`/usr/local` is allowed), `/root`,
`/etc/sudoers.d`, `/etc/pam.d`, `/etc/security`, `/etc/systemd`, `/etc/sssd`,
`/etc/selinux`, `/etc/apparmor*`, `/etc/cron*`, `/var/spool/cron`, `/etc/lgp`,
`/var/lib/lgp`, `/var/cache/lgp`; never `/etc/passwd`, `/etc/shadow`, `/etc/group`,
`/etc/gshadow`, `/etc/sudoers`, `/etc/krb5.keytab`, `/etc/krb5.conf` or their siblings
(`passwd-`, `shadow.lock`, `.pwd.lock`, `krb5.conf.d`, ...), nor
`/etc/ssh/sshd_config*`; and it never deletes `/` or anything directly in it (a Folder
item does not empty `/etc` or `/home` either).

* **Symbolic links** are resolved before these checks. In Computer Configuration lgp
  follows only a link root owns; a link anyone else owns refuses the item, naming the
  link (a stricter `protected_symlinks`). The operation then walks the path without
  following any link, so a link swapped in afterwards makes it fail instead of
  escaping, and a deletion removes a link, never its target.
* **Folders other users can write to** (Computer Configuration): lgp changes and
  deletes only in folders root owns that nobody else can write to, and in a sticky
  root folder such as `/tmp`, only entries root owns. There it leaves the content and
  mode of an existing file with more than one link as they are: a Replace item, or an
  Update item that would change its mode, is reported as refused, and removing an item that changed its mode leaves
  that mode, with a warning. A Delete item, or removing an item that created the file or
  replaced it (lgp's backup goes back as a new file), acts on that name only; the
  file's other names stay as they were. Elsewhere (a home folder, a
  world-writable folder) it only creates new files and folders, exclusively, and
  refuses the rest: use User Configuration for users' files.
* Every write is atomic (a temporary file renamed into place).
* In User Configuration every file operation runs **as the user**: on a thread whose
  file-system ids and groups are the user's (`setfsuid`), so the kernel checks the
  user's rights and new files are theirs, while the user still cannot signal or
  `prlimit` lgp. It never runs as root: during `lgp leave`, the items of a user who
  cannot be resolved are kept, and leave names them.
* Bounded: files open without blocking (a FIFO is refused, not waited on), each
  operation gives up after 30 s (a hung network or FUSE mount in a home folder fails
  the item instead of stalling the logon), `~/.config/user-dirs.dirs` is read as the
  user up to 64 KiB, and files over 16 MiB are not replaced (nor backed up).

A Delete action deletes what is there whoever created it, as on Windows, within these
rules.

**Files.** The source is a network path, `\\server\share\dir\file` or a wildcard such
as `\\server\share\conf\*.conf` (the target is then a folder), fetched with
`smbclient` and the computer's Kerberos ticket like SYSVOL; a path on the domain name
(`\\corp.example.com\NETLOGON\...`) is read from the domain controller the refresh reads
from (offline, the last online computer refresh's). Like
SYSVOL, the download requires Kerberos (no NTLM or guest fallback) and SMB signing.
In User Configuration it also uses the **computer's** ticket, where Windows uses the
user's: the share must let the computer account read it. Local sources are refused. Create copies a missing file, Replace copies it (keeping the
file's owner and mode), Update copies a missing file and otherwise only sets the
attributes, Delete deletes (wildcards allowed, folders never). Read-only removes every
write bit (new files are 0644, or 0444); Archive and Hidden are ignored; missing
folders are created.

**Folders.** Create and Update make the folder and missing parents (Update also sets
Read-only on an existing one); Delete follows the item's options (delete the files,
recurse into subfolders, delete the folder if emptied, allow read-only, ignore
errors); Replace deletes that way, then creates.

**Shortcuts** become freedesktop `.desktop` launchers (`.desktop` is added to the
name). A file system target gives `Type=Application`, `Exec=` the target (an absolute
Linux path) with its arguments quoted, and `Path=` the "Start in" folder; a URL gives
`Type=Link`; a shell object (Control Panel, ...) is skipped with a warning. `Name=` is
the shortcut's name; `Comment=` and `Icon=` (a Linux path or an icon name) come from
the item. Every value is checked (no line breaks) and escaped as the Desktop Entry
Specification says. Window style and shortcut key are ignored. Launchers outside an
`applications` or `autostart` folder (the desktop) are executable, as desktops require.

**Removing** a File, Folder or Shortcut item ("Remove this item when it is no longer
applied") deletes the files and empty folders it created, restores a file it replaced
from lgp's backup (content, mode, owner) and restores a mode it changed. What Delete
and Replace deleted is not brought back. If the folder lgp wrote a file in was removed
or replaced since (by another folder, or a link), the file went with it: the removal
ends with a warning, and nothing is deleted or restored through the new path.

### Targeting and removal

**Item-level targeting** (Common tab > Item-level targeting) works with: Computer
name (NetBIOS or DNS, wildcards), Security Group (by SID, from the computer's or
user's AD token), User, Organizational Unit, Site, IP address range, File/Folder
exists (Linux paths), Environment variable, and the AND/OR, "Item is not" and
collection logic. "Apply once and do not reapply" is remembered. An Operating System
target is always false (no Windows version matches Linux). An item that uses any
other targeting item (WMI query, language, battery...) is **not applied**, with a
warning in `lgp result`. Computer preferences run as SYSTEM on Windows, so a Security
Group target in user context ("the user is in group", GPMC's default) is simply false
for them on Linux too; in User Configuration the user's token decides. A target that depends on something lgp does not know (a
Security Group without a SID, a computer token never read from the domain, no DN or
site yet) is neither true nor false, also under "Item is not": the item is then
neither applied nor removed, with a warning, until lgp knows.

**Removing preferences works as on Windows.** An item with "Remove this item when it is
no longer applied" (Common tab) is undone when it stops applying: GPO unlinked or
filtered out, item deleted or disabled, targeting now false. lgp records what each such
item changed and reverts exactly that (deletes the group or user it created, takes back
the members it added, puts back the ones it removed, restores names and account
settings). Items **without** that option stay as they are ("tattooed"), exactly like
Windows. `lgp leave` therefore reverts only the items with that option. Nothing is
removed while lgp cannot tell whether an item still applies: its GPO could not be read,
or the refresh is offline and the GPO is not in the cache. An item edited to target
another group or account has its old target reverted first. A removal that fails, or
that a safety rail refuses, keeps its record: it is reported and tried again at every
refresh. `lgp leave` then keeps its state and `lgp.toml` and names each such item and why:
fix it (in GPMC or on the computer) and run `lgp leave` again, or use `--keep-policy`.

**Safety rails**: lgp never changes, renames, locks or deletes root or a system account
(uid outside `UID_MIN`..`UID_MAX` of `/etc/login.defs`), never removes root from a
group, and never deletes or renames the admin group, `users`, a system group, a group
that is some user's primary group or a group that sudoers names. It never leaves the
admin group without a member: neither by removing members nor by deleting or disabling (or expiring) its last
member (groups in `/etc/sudoers.d/lgp-admins` count only when `/etc/sudoers` includes
`/etc/sudoers.d`). When a refresh both removes and adds administrators (Delete all
member users + new members), members that stay are never touched and additions are
written before removals, so there is no moment without administrators. A domain member
(`CORP\name`) is never matched to a local account of the same name, also when NSS
cannot find it; an item with a member that cannot be resolved changes nothing. The
sudoers file is checked with `visudo` before it is moved into place, and not written
at all without `visudo`. Each refused action is a warning in `lgp result`, which lists
every preference item as applied, skipped (and why), failed or removed. Where
[Restricted Groups](#restricted-groups) set a group's members, they win over these items.

### Drive Maps

User Configuration > Preferences > Windows Settings > Drive Maps. At the user's logon
the PAM session hook (`lgp pam`, which runs the user refresh as root) mounts each share
with `mount.cifs` and **the user's own Kerberos ticket**; nothing else is used to
authenticate.

| GPMC | Linux |
|---|---|
| Location `\\server\share\folder` (with `%LogonUser%` and other variables) | `mount.cifs //server/share/folder` with `sec=krb5,cruid=<uid>,uid=<uid>,gid=<gid>,file_mode=0600,dir_mode=0700,vers=3,nosuid,nodev` |
| Label, drive letter | mount point `/media/<user>/<label>` (else the letter, else the share name), owned by the user, and a link `~/<label>` (e.g. `~/Home Drive`, `~/H`) |
| Hide this drive | no link in the home folder; Show all / Hide all drives are ignored |
| Reconnect | ignored: lgp connects the drive at every logon while the item applies |
| Connect as (user name and password) | ignored with a warning: the password in a GPO is readable by every user (MS14-025); the user's ticket is used |
| Create / Update, Replace / Delete | connect, leave a connected drive / connect, reconnect if the share changed / disconnect and remove the link |

The drives are unmounted when the user has **no session left**: no session lgp
recorded at logon (open or still logging off) and no open logind session of class user.
The PAM hook decides at the last logoff; where it cannot read lgp's files (RHEL with
SELinux enforcing, see [Logoff under SELinux](#logoff-under-selinux)) the lgp daemon does
it a few seconds after logind ends the session. When logind's sessions cannot be read the
drives stay mounted; a drive mapped in a logon logind does not know (no `XDG_SESSION_ID`)
stays until reboot. They also go when an item with "Remove this item when it is no
longer applied" stops applying, and `lgp leave` disconnects every drive lgp mapped and
removes the links, also for items without that option. The link stays after logoff,
like a disconnected drive letter, and goes with the item. A logon without a ticket (SSH
with a key) skips the drives with that reason in `lgp result --user <name>`;
`lgp update --user` connects nothing. lgp never mounts over a folder that is not empty
or a mount it did not make, never writes through an existing `~/<name>` (only its own
link is replaced or removed), and needs `/media` and `/media/<user>` to be root's. A
mount the user stacks on the share (FUSE) is unmounted first; lgp keeps its record until
its own CIFS mount is really gone. `mount.cifs`, `umount` and `klist` run with a clean
environment (`PATH`, `LANG` and the session's `KRB5CCNAME` only). Paths are checked
before anything runs: a host name or IPv4 address, a share name, folders without `..`;
commas and line breaks are refused (they would end the mount options). GPMC has no
computer Drive Maps.

### Scheduled Tasks

Computer Configuration > Preferences > Control Panel Settings > Scheduled Tasks: Task
(At least Windows 7), Immediate Task (At least Windows 7), and the Windows XP Task and
Immediate Task. Each task becomes systemd units in `/etc/systemd/system`,
`lgp-task-<name>-<hash of the name>.service` plus a `.timer` for the schedule and a
`-boot.timer` for "At startup", checked with `systemd-analyze verify` when it is
installed. Task Scheduler keys tasks by name (without case): when several GPOs or items
define a task of the same name, the one with precedence is the task, the others are
listed as overridden, and the unit names stay the same whichever wins.

| Task Scheduler | systemd |
|---|---|
| One time | `OnCalendar=2026-12-24 18:00:00` (`UTC` when synchronized across time zones) |
| Synchronize across time zones (recurring) | the start's zone: `02:00:00 Etc/GMT+5` for `-05:00` (a fixed offset, as Task Scheduler keeps it), `UTC`, or a zone such as `Asia/Kolkata` for `+05:30` |
| Activate / Expire (start and end dates; Windows XP: begin and end dates) | `ExecCondition=` on the dates when every trigger has one (systemd timers have no such bounds); otherwise a warning |
| Daily (every day), Weekly (every week, days), Monthly (months, days, Last) | `OnCalendar=*-*-* 02:00:00`, `Mon,Fri *-*-* ...`, `*-01,07-01,15 ...` / `*-*~01 ...` |
| Monthly on (first...fourth, last) (days of the week) | `OnCalendar=Mon *-*-01..07 ...` / `Mon *-*~07/1 ...` |
| At startup (delay) | `OnBootSec=` in `-boot.timer`, enabled for the next boot (never started at once) |
| On registration (delay) | the service is started when the units are written or changed |
| Delay task for up to (random delay) | `RandomizedDelaySec=` |
| Start a program: Program, Arguments, Start in | `ExecStart=` (arguments split the way Windows splits them, each quoted for systemd), `WorkingDirectory=` |
| SYSTEM / LOCAL SERVICE, NETWORK SERVICE / a user | root / `DynamicUser=yes` / `User=` (as NSS spells it) |
| Enabled unticked | the timers are disabled and stopped |
| Stop the task if it runs longer than | `RuntimeMaxSec=` (`TimeoutStartSec=` with several programs) |
| Run task as soon as possible after a scheduled start is missed | `Persistent=true` |
| Allow task to be run on demand unticked | `RefuseManualStart=yes` |
| If the task is not scheduled to run again, delete it after | the units of an expired task are removed |
| Do not start a new instance | what systemd does anyway |

An Immediate Task runs once when it applies (`systemctl start --no-block` of its
service), and again only when the item is edited in GPMC. The program must be an
absolute Linux path (`/usr/local/bin/backup.sh`), or a Windows path without a drive
letter to a `.sh` file or a file without an extension, which maps through the
preference variables (`\opt\backup.sh` is `/opt/backup.sh`; `%SystemDrive%` is not
mapped, see [the variables](#files-folders-and-shortcuts)). Anything else
(`C:\Windows\...\x.exe`), and the Send an e-mail,
Display a message and COM actions, is skipped with a warning. Triggers lgp cannot map
(At log on, On an event, On idle, On workstation lock/unlock, every N days or weeks,
repetition) are skipped or ignored with a warning naming them; a task with no trigger
lgp supports is not applied. "Run with highest privileges", power, idle and network
conditions have no Linux meaning and are ignored. A task for a domain or local user runs
as that user without their password, so it has **no Kerberos ticket** (a warning says
so); a domain user is never matched to a local account of the same name, and a local one
(`.\name`, `<computer>\name`, `%ComputerName%\name`) comes from `/etc/passwd` only. A
task that runs as root may only run a program, and start in a folder, that root alone
can change: the file (where its links lead too) and every folder above it must be root's
and writable by nobody else, or the task is not applied; `%Temp%` is not known in
computer scope (`/tmp` is anyone's). A task lgp does not apply (refused, or not
understood) never keeps running in an earlier version: its timers are stopped until lgp
can apply it. Delete removes the lgp units of every task with that name. Removing an
item with "Remove this item when it is no longer applied" disables the timers and
deletes the units; a run in progress finishes. `lgp leave` removes every lgp task unit,
also those of items without that option: leaving the domain leaves no domain-defined
task running.

### Logoff under SELinux

On RHEL, Rocky and Alma with SELinux enforcing, the login program runs the PAM hook at
logoff in its own SELinux domain (`sshd_t` for ssh, `local_login_t` at the console,
`xdm_t` for GDM), which may not read lgp's files in `/run/lgp` and `/var/lib/lgp`. The hook then exits quietly and the lgp daemon (`lgp.service`), which
watches logind's sessions, does the logoff work instead: **logoff scripts run right
after the session ends** rather than inside it, and the user's drives are disconnected
when no session is left. No policy module or permissive mode is needed. Elsewhere (Debian,
Ubuntu, SELinux off) the hook does it inside the session, as on Windows. Either way each
session's logoff work runs once.

A domain user mapped to a confined SELinux user (`semanage login`, `user_u` or `staff_u`)
gets **no user policy at logon**: the hook runs in that user's domain, which may not create
or write lgp's refresh lock in `/run`. Computer policy is not affected. The default mapping
(`unconfined_u`) is the one the lab tested.

## Security Settings

lgp reads the security template GPMC writes for Computer Configuration > Policies >
Windows Settings > Security Settings (`<GPO>\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf`)
from every applied GPO and merges it per setting like Windows: the GPO with precedence
wins each setting. So far it applies **Account Policies to local accounts**, as a
Windows member computer does (domain accounts follow the domain's policy on the domain
controllers), and **Restricted Groups** ([below](#restricted-groups)).

| Setting (GPMC) | Linux |
|---|---|
| Minimum password length | pwquality `minlen` |
| Password must meet complexity requirements | pwquality `minclass = 3` (pwquality also refuses the user name) |
| Maximum password age | `PASS_MAX_DAYS` in `/etc/login.defs` (new accounts; openSUSE without that file: `/etc/login.defs.d/60-lgp.defs`); 0 = never (`99999`). On openSUSE a `login.defs.d` file read later can override either age: `lgp result` then shows it skipped and names the file. Existing accounts: see below |
| Minimum password age | `PASS_MIN_DAYS` (new accounts); skipped where shadow-utils keeps no minimum (`chage` without `-m`, shadow-utils 4.20 on Fedora 45) |
| Enforce password history | pam_pwhistory `remember` |
| Account lockout threshold | pam_faillock `deny`, local accounts only |
| Reset account lockout counter after | pam_faillock `fail_interval` |
| Account lockout duration | pam_faillock `unlock_time`; "until an administrator unlocks it" (`-1` or `0`) = `0` (`faillock --user <name> --reset`) |
| Allow Administrator account lockout | not set (the default): members of `sudo` (Debian, Ubuntu) or `wheel` (RHEL family) are never locked out (`admin_group`) |

`lgp result` lists each setting under "Security Settings" with its value, what it
became and the GPO that won it. Settings that mean nothing on Linux (renaming the
Administrator or Guest account, reversible encryption, ...) are listed as "not
applicable on Linux"; the other sections (User Rights Assignment, Security Options in
the registry, audit policy) are listed as not applied yet, except
the logon rights ("Allow log on locally", "Deny log on through Remote Desktop
Services", ...), which SSSD enforces. The minimum length and complexity share
`/etc/security/pwquality.conf.d/90-lgp.conf` with the Linux policy *Password quality for
local accounts*: when that policy is enabled it wins, and `lgp result` says so. They are
enforced only where pam_pwquality is in the PAM password stack: Ubuntu servers lack it
until `libpam-pwquality` is installed (the lgp package recommends it), and `lgp result`
says "written, but not enforced" until then.

**Existing local accounts keep their password ages** unless the Linux policy *Apply
password age policy to existing local accounts* (Linux > Security) is enabled.
Windows applies the domain's maximum password age to every local account at once,
except those with "Password never expires"; on Linux that would let the Default Domain
Policy (42 days) start expiring the passwords of accounts that never expired before. With
the policy enabled, `chage -M` / `-m` changes local accounts with a password and a uid
from `UID_MIN` to `UID_MAX`, except:

* root, system accounts, and accounts with a locked password (`!`, `*`: key-only
  accounts, which an expired password would lock out of SSH);
* accounts whose password never expires (maximum empty, `-1` or `99999`, the Linux
  "Password never expires"; Debian and Ubuntu create every account that way), which keep
  their maximum; `lgp result` gives their number;
* accounts whose password the new maximum would expire within `PASS_WARN_AGE` days (7
  by default) or has already: `lgp result` names them, and they get the maximum once
  their password changes (Windows would make the user change it at the next logon).

Safety rails, since this is the login path:

* **pam_faillock never locks root** (no `even_deny_root`) **and never counts domain
  users** (`local_users_only`, both in `/etc/security/faillock.conf` and on every
  pam_faillock line, so it holds even without the file). The local administrators
  (`sudo` or `wheel`) are never locked either, unless a GPO enables *Allow Administrator
  account lockout*.
* **The PAM lines lgp writes are optional or guarded**: a missing module or file is
  ignored, never a refused logon. On Debian and Ubuntu the lines are lgp's own
  pam-auth-update profiles, enabled only while a GPO sets the policy: `lgp-faillock`
  (`preauth` before pam_unix and pam_sss), `lgp-faillock-authfail` (`authfail`, last before
  pam_deny), `lgp-faillock-authsucc` (`authsucc` in the Additional block, which only a
  logon with the right password reaches: it clears the user's failures) and
  `lgp-pwhistory` (before pam_unix). There is no pam_faillock account line, so cron and
  other account checks do not clear the failures.
* On RHEL, Rocky and Alma they are the `with-faillock` and `with-pwhistory` features of
  lgp's authselect profile `custom/lgp`. While lgp has `with-faillock` on, it rewrites
  authselect's three pam_faillock lines (and only those) to the same guarded form, and
  puts them back when it turns the feature off. Any other pam_faillock line in that
  profile is left exactly as it is and reported as not managed by lgp; lgp then leaves
  the feature off. authselect's structure stays: its account line clears a local user's
  failures at every account check, cron's included, as on any RHEL computer with
  `with-faillock`. Its pam_pwhistory line (`requisite`, local users only, password
  changes only) is left as authselect has it; it takes `remember` from
  `/etc/security/pwhistory.conf`, which pam reads from RHEL 9.2 on (lgp leaves
  `with-pwhistory` off before that, and says so). Features that were on before are left
  on. Other distributions, and RHEL computers with another authselect profile selected,
  get the password ages and quality but not lockout and history (`lgp result` says why).
* **A policy never expires a password** (see above). A revert that would put back a
  maximum the password is already older than leaves the current one.
* pam_pwhistory on Debian and Ubuntu sees domain users' password changes made on this
  computer too; their passwords are not in `/etc/shadow`, so it never refuses theirs,
  but it adds a row with a `*` for them to `/etc/security/opasswd`.

**Unlike Windows, lgp reverts these settings** when the GPO no longer applies and on
`lgp leave`: Windows leaves most security settings in place ("tattooing"). lgp puts
back each `login.defs` line and each account's password ages as they were, removes its
PAM profiles or turns off the authselect features it turned on, and restores
`faillock.conf` and `pwhistory.conf`. When it cannot tell what applies (a template that
cannot be read, or offline a GPO that set security settings and is not in the cache),
it changes nothing.

### Restricted Groups

Computer Configuration > Policies > Windows Settings > Security Settings > Restricted
Groups sets the members of local groups, with the mapping of the
[Local Users and Groups preference](#group-policy-preferences): Administrators is `sudo`
(Debian, Ubuntu) or `wheel` (RHEL family), Users is `users`, other local groups by
name; other built-in groups have no Linux counterpart and are skipped with a warning.

* **Members of this group** makes the members **exactly** the list: listed accounts are
  added, every other member is removed; an empty list empties the group (within the
  rails below). For one group the GPO with precedence wins with its whole list; lists
  are not merged across GPOs, as on Windows.
* **This group is a member of** adds the group (or account) to the groups listed and
  removes nothing; these add up across GPOs and with "Members of this group".
* Accounts are found as the preference finds them: a SID is named by the domain, then
  every account through NSS (SSSD), written the way NSS spells it. Linux groups cannot
  contain groups: a group (domain or local) in Administrators gets the administrators'
  sudo rights in `/etc/sudoers.d/lgp-admins` (checked with `visudo`); in any other
  group it is skipped with a warning. lgp cannot change the members of a domain group,
  so "Members of this group" of a domain group, and "This group is a member of" into
  one, are skipped (the empty "Members" line GPMC writes next to every "Member of" is
  not even a warning).

Safety rails:

* **Administrators never loses its last local administrator.** That is a local account
  from `UID_MIN` to `UID_MAX` that can log in with a password: a password hash that is
  not locked (`!`, `*`, empty), not expired or inactive, and a shell `/etc/shells`
  lists that is not nologin, false, true or git-shell. If Administrators had one before
  lgp changed it, at least one stays: when a list would remove them all, lgp keeps the
  one with the lowest uid ("kept <user>: last local administrator"). If it had none (a
  cloud image whose account logs in with an SSH key only), every local member that may
  log in (the same test without the password and `/etc/shells`) stays, with a warning.
  Domain users and groups, and a locked account in the list, do not count, so a domain
  outage cannot shut every administrator out. Applying a policy never leaves
  Administrators with no member and no sudo group at all; reverting may, if that is how
  it was before lgp changed it (an empty `wheel` on a cloud image whose user gets sudo
  rights from a file of cloud-init's). On Debian and Ubuntu the same holds for the
  `admin` group when `/etc/sudoers` names it (`%admin`).
* **Reverting** (a line no longer applies, the GPO is unlinked, `lgp leave`) goes back
  to the members from before: a member lgp added is removed as long as a local member
  who may log in (the test without the password and `/etc/shells`) stays, or if there
  was none before lgp changed the group either. If a rail still keeps a member lgp
  added (it would leave the group with nobody), lgp says so once, stops removing it,
  and `lgp result` lists it as "kept by a safety rail when reverted" without a warning
  at later refreshes.
* Root is never removed from a group; system accounts (uid outside `UID_MIN`..`UID_MAX`)
  are never added or removed; no user is removed from their primary group.
* A member lgp cannot resolve now (offline, where the domain cannot name a SID; a name
  NSS does not find) holds back the group's removals, with a warning: what is resolved
  is added, and what lgp added for an entry no line names any more is still taken
  out. A SID the domain does not know, and a built-in principal (Everyone,
  Authenticated Users, ...), are skipped with a warning and the rest applies.
* Additions are written first, then the sudo rights, then removals; a sudoers file
  `visudo` rejects is not written, and then nobody is removed. The state is saved
  around each change, so an interrupted refresh loses no record.

**With the Local Users and Groups preference**: Security Settings apply after
preferences and win, as on Windows. A preference item that changes the members of a
group "Members of this group" sets is skipped and reported as overridden by Restricted
Groups (the removal of its members waits while it is). A member that "This group is a
member of" adds is never removed by a preference item, and a member both add stays when
Restricted Groups stops applying (the item takes it over). `/etc/sudoers.d/lgp-admins`
has one part for each, and each changes and reverts only its own: the file is the
preference's part, minus the groups a "Members of this group" list for Administrators
leaves out (kept in the file, commented out), plus Restricted Groups' part. So the two
never undo each other's change at every refresh, and a group keeps no sudo rights once
neither applies.

**Unlike Windows, which leaves Restricted Groups in place**, lgp records every member it
added and removed, with its uid and whether it is a local or a domain account, and when
the setting no longer applies (and on `lgp leave`) it puts back the members it removed
and removes the ones it added, not the ones that were there before, and only if the
account of that name is still the one recorded (else a warning). A member a preference
item had removed is not lgp's addition. `lgp result` lists each group with the GPO that
set it, the members it was given, what was added and removed, and who was kept by a
rail.

## AppArmor and SELinux mode

**Both settings weaken the computer's security.** SELinux in Permissive mode, and an
AppArmor profile in complain mode, log what they would deny but do not enforce it: the
services they confine are no longer confined. They are meant for a limited time, while
an application is being fixed, across many computers at once, and for being undone
everywhere when the GPO goes.

Computer Configuration > Policies > Administrative Templates > Linux >
Security:

| Policy | Linux |
|---|---|
| *SELinux mode*: Enforcing or Permissive (SELinux systems: RHEL, Rocky, Alma, Fedora) | `setenforce 1` or `0`, and the `SELINUX=` line of `/etc/selinux/config` (the line libselinux reads at boot), with a comment above it saying lgp set it |
| *AppArmor profiles in complain mode*: profile file names in `/etc/apparmor.d`, such as `usr.sbin.cupsd` (AppArmor systems: Ubuntu, Debian) | a symlink per profile in `/etc/apparmor.d/force-complain`, which `apparmor_parser` honours whenever it loads the profile (also at boot); then `apparmor_parser -r -C <profile>` |

The revert is exact, unlike Windows, which leaves (tattoos) such settings. lgp saves
its record of each change before making it, so a crash in between still leaves it
what to put back. When the policy is disabled, unlinked or no longer applies, and on
`lgp leave`, lgp puts the original `SELINUX=` line back byte for byte. It also runs
`setenforce` to the mode SELinux ran in before lgp first changed it, even when that
differs from what the line names (an earlier `setenforce` by hand). That record holds
only until the computer restarts, since a restart starts SELinux in the mode of the
file: without a record from the current boot, lgp uses the mode the line names, or, when
that boot started from a line that is not lgp's, leaves the running mode alone. It removes the force-complain symlinks it
created, told apart from others by device, inode and change time, not just by name.
It reloads those profiles as their files say (`apparmor_parser -r`). A force-complain
symlink lgp did not create is never removed, and neither is a `SELINUX=` line someone
changed after lgp set it. While the policy still applies, lgp sets its line again over
such a line when the line names another mode, and puts that line back when the policy
goes. When lgp's own symlink was changed since (for example by
`chown -h`), lgp can no longer tell it from someone else's: it stays, and the refresh
and `lgp leave` warn by name that it keeps that profile in complain mode. If
`setenforce`, `apparmor_parser` or a file write fails, lgp undoes that change only
towards enforcing, keeps its record and tries again at the next refresh. Where
`apparmor_parser` is missing, profiles stay in complain mode, with a warning, until a
refresh can reload them. A profile disabled in `/etc/apparmor.d/disable` (as `aa-disable`
leaves it) is not loaded at all, so lgp leaves it alone and warns that it is not put in
complain mode; for a profile lgp put in complain mode and someone disabled since, lgp
removes its symlink and runs no reload.

lgp never enables or disables SELinux or AppArmor and never writes `SELINUX=disabled`.
Where SELinux is disabled (enabling it needs a relabel and a reboot) or AppArmor is not
enabled, the policy changes nothing and `lgp result` shows a warning. Profile names with
`/` or `..` are refused, and unknown names give a warning. `lgp result` shows the mode
before and after under "AppArmor and SELinux Mode".

## Trusted root certificates

A Windows domain member trusts the domain's root CAs without anyone copying files; lgp
does the same for the system trust store, which OpenSSL, GnuTLS, NSS (through p11-kit
on RHEL), curl, package managers and most programs read.

* **Roots in a GPO**: Computer Configuration > Policies > Windows Settings > Security
  Settings > Public Key Policies > Trusted Root Certification Authorities (right-click,
  *Import*). GPMC stores each certificate in the GPO's Registry.pol under
  `Software\Policies\Microsoft\SystemCertificates\Root\Certificates\<SHA-1 thumbprint>`;
  lgp merges them across GPOs like any registry policy, so unlinking the GPO removes them.
* **Enterprise roots**: the certificates in `CN=Certification Authorities,CN=Public Key
  Services,CN=Services` of the configuration partition, where an enterprise CA (AD CS)
  publishes itself and `certutil -dspublish -f ca.cer RootCA` puts a CA. They are trusted
  by default; Administrative Templates > Linux > Security > *Trust the
  enterprise root CAs published in Active Directory* Disabled turns them off. When the
  domain cannot be reached, the set read last stays.
* **NTAuth (opt-in)**: *Trust the NTAuth store for smart-card logon (SSSD)* Enabled writes
  the CAs of `CN=NTAuthCertificates` (`certutil -dspublish -f ca.cer NTAuthCA`) to
  `/etc/sssd/pki/lgp-ntauth.pem` and sets SSSD's `pam_cert_db_path` to it in
  `/etc/sssd/conf.d/90-lgp-ntauth.conf`, unless the computer already sets
  `pam_cert_db_path`, which lgp then leaves alone (with a warning). Turning smart-card
  logon on in SSSD (`pam_cert_auth`) is up to you.

  An empty NTAuth store refuses smart-card logon. While the policy is Enabled and the
  store has no CA that passes the checks below (it was emptied, or every CA in it is
  expired, not yet valid or refused),
  lgp still writes `lgp-ntauth.pem`, with no certificate in it, keeps `pam_cert_db_path`
  pointing at it and warns: SSSD then trusts no CA for smart-card logon, as Windows does
  with an empty NTAuth store, instead of falling back to its default database. sssd
  keeps running and password logon is not affected.

  This is not quite what Windows does. On Windows, NTAuth is an extra filter: a
  smart-card logon certificate must chain to a trusted root *and* its issuing CA must
  be in NTAuth. SSSD has one list, so on Linux the NTAuth CAs *are* the trust anchors
  for smart-card logon, and the system trust store plays no part in it. SSSD then no
  longer reads its default database, `/etc/sssd/pki/sssd_auth_ca_db.pem`; lgp warns
  when that file is not empty.

Before a certificate is trusted, OpenSSL must parse it, it must be a CA
(`basicConstraints CA:TRUE`) that is valid now (a CA not valid yet is trusted at the first
refresh after its start date), and a GPO's certificate must have the SHA-1 its registry
key names (`sha1sum`). A GPO's certificate with *Certificate purposes* set in GPMC
("Enable only the following purposes", or purposes disabled) is refused too: Windows
trusts it only for those purposes, and the Linux trust store cannot limit a root that
way, so it would trust it for everything. One that fails is skipped with a warning naming
the GPO and thumbprint. Intermediate CAs, Enterprise Trust, Trusted Publishers,
Untrusted Certificates, per-user stores and certificate autoenrollment are not handled.

| Distribution | lgp writes | then runs |
|---|---|---|
| Debian, Ubuntu | `/usr/local/share/ca-certificates/lgp/<sha1>.crt` | `update-ca-certificates` |
| RHEL, Rocky, Alma, Fedora | `/etc/pki/ca-trust/source/anchors/lgp-<sha1>.pem` | `update-ca-trust extract` |
| SUSE, openSUSE | `/etc/pki/trust/anchors/lgp-<sha1>.pem` | `update-ca-certificates` |
| Arch | `/etc/ca-certificates/trust-source/anchors/lgp-<sha1>.pem` | `update-ca-trust extract` |
| Others | nothing: "Trusted Root Certificates" is Not applicable there, with a warning naming the roots it did not add | |

The update tool runs only when the set changed (and again at the next refresh if it
failed; `lgp leave` then keeps its state and says what to run, because until it runs the
bundle may still trust the roots lgp removed). lgp only ever removes its own files: CA files an admin put in those folders stay.
`lgp result` lists each root with its subject, thumbprint and where it came from (the GPO,
or "AD enterprise root"); `lgp leave` removes them all.
