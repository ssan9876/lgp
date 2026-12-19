# lgp: Linux Group Policy

[![CI](https://github.com/ssan9876/lgp/actions/workflows/ci.yml/badge.svg)](https://github.com/ssan9876/lgp/actions/workflows/ci.yml)

> **Alpha.** lgp has been tested against Windows Server 2025 (domain functional level
> 2025) with Debian 13, Ubuntu 24.04 and Rocky Linux 9 clients, and against Samba 4.19
> (domain functional levels 2008 R2, 2012, 2012 R2 and 2016, and two DCs in two sites)
> with Ubuntu 24.04 and Rocky Linux 9 clients. It is still alpha: try it in a lab first ([docs/LAB.md](docs/LAB.md)),
> not in production.

Join Linux computers to Active Directory and manage them with **Group Policy, the
same way you manage Windows**: the same domain controllers, the same GPMC, the same
GPOs, links, OUs, security filtering and precedence rules. lgp adds a **Linux**
section to the GPMC editor and an agent that applies it on any major distribution.

```
GPMC (Windows)                       Domain controllers                 Linux computer
──────────────                       ──────────────────                 ──────────────
Administrative Templates > Linux ──▶ SYSVOL: Registry.pol, scripts ◀─── lgp (Kerberos, as the computer account)
Scripts (Startup/Logon/...)          LDAP: GPOs, links, filters    ◀───   resolve → merge → client-side extensions
Security filtering, WMI filters                                         sshd, sudo, sssd, nftables, systemd, dconf, ...
```

## What it does

* **`lgp join corp.example.com`** — all-in-one domain join: installs what is needed,
  creates the computer account (adcli), configures Kerberos, SSSD, NSS and PAM
  (home directories, logon rights), installs the lgp service and applies policy.
  `lgp leave` undoes all of it, including every setting GPOs applied (preference
  items stay unless they are set to be removed, as on Windows: see below).
* **Windows-identical GPO processing** — Local → Site → Domain → OUs; link order;
  Enforced; Block Inheritance; disabled links; computer/user halves disabled;
  security filtering on the *Apply Group Policy* right; WMI filters (with a Linux
  WMI namespace); loopback Merge/Replace; background refresh every 90 min ± 30
  (honoring the Windows refresh-interval policy), for the computer and for each
  logged-on domain user ([User policy](#user-policy)); cached processing when the
  domain is unreachable; version-based SYSVOL caching.
* **`lgp update`** / **`lgp result`** — `gpupdate` and `gpresult`: applied and
  filtered GPOs with reasons, each extension's outcome, every setting and the GPO
  that won it; `lgp result --html` writes it as one HTML file, like `gpresult /h`.
* **46 Linux policies** in 13 areas (see `lgp policies`): SSH server, sudo, logon
  restrictions, login banners, sysctl, kernel modules / USB storage, packages,
  systemd services, nftables firewall, environment and proxy, local password
  quality and password ages of existing local accounts, SELinux mode and AppArmor
  complain mode, trust of the domain's enterprise root CAs and NTAuth store, GNOME
  settings and screen
  lock, Group Policy (the user refresh interval and the change watch), and System:
  time servers (chrony or systemd-timesyncd: up to four domain controllers of the
  domain, the one in the computer's site first, or a list), automatic updates (unattended-upgrades, dnf-automatic, or dnf5's automatic plugin on Fedora 41 and later:
  off, download only, security or all updates, run and restart times) and the
  system journal (journald storage, size, retention); and in User Configuration, per
  user: GNOME wallpaper, screen saver, screen lock, favorite applications, network
  proxy and dconf keys, and user environment variables.
* **Native Windows features that just work** — GPMC's Scripts extension
  (Startup/Shutdown/Logon/Logoff: `.sh` scripts run on Linux, `.bat`/`.ps1` are
  skipped, so one GPO serves both), Windows logon rights ("Allow log on locally",
  "Deny log on through Remote Desktop Services" → SSH) via SSSD, the Group
  Policy refresh / loopback settings, slow link detection (no software installs or
  scripts over a slow link: [Slow links](#slow-links)), and "Configure Windows NTP
  Client" (the time servers, when the Linux policy *Time servers* is not configured).
* **Group Policy Preferences** — Local Users and Groups and Scheduled Tasks
  (computer: accounts, groups, `sudo`, systemd timers), Drive Maps (user: SMB shares
  mounted at logon with the user's Kerberos ticket), Environment, Files, Folders and
  Shortcuts (computer and user), with item-level targeting: add a domain group to
  Administrators and its members get `sudo` on Linux; copy a file from a share, put a
  launcher in the application menu. See
  [Preferences](#group-policy-preferences).
* **Security Settings** — the password and account lockout policy of Computer
  Configuration > Windows Settings > Security Settings > Account Policies, applied to
  local accounts (pwquality, `login.defs`, pam_pwhistory, pam_faillock; `chage` on request),
  and Restricted Groups (the exact members of Administrators, which is `sudo` or
  `wheel`, and other local groups). See [Security Settings](#security-settings).
* **Trusted root certificates** — the root CAs of a GPO's Public Key Policies and the
  enterprise roots published in Active Directory go into the system trust store, as
  on Windows; the NTAuth store can feed SSSD's smart-card logon. See
  [Trusted root certificates](#trusted-root-certificates).
* **No tattooing** — every file lgp writes is tracked with a backup of the original;
  when a GPO stops applying, its settings are removed and originals restored.
  Services, sysctl values and lgp-installed packages are returned to their previous
  state too, and so are Security Settings, which Windows leaves in place. (Preference
  items follow Windows instead: see below.)

## Quick start

On a Windows admin machine (once per domain):

```text
lgp admx --out admx          # or use the pre-generated files in admx/
copy admx\LinuxGP.admx        \\corp.example.com\SYSVOL\corp.example.com\Policies\PolicyDefinitions\
copy admx\en-US\LinuxGP.adml  \\corp.example.com\SYSVOL\corp.example.com\Policies\PolicyDefinitions\en-US\
```

On each Linux computer (its DNS must point at the domain controllers):

```bash
sudo lgp join corp.example.com -U Administrator --ou "OU=Linux,DC=corp,DC=example,DC=com"
```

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

Then create a GPO, link it to the OU, edit **Computer Configuration > Policies >
Administrative Templates > Linux**, and run `sudo lgp update` (or wait for the
background refresh). `lgp result` shows what applied.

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
refresh used (the configured domain controller, if one is). It takes no refresh lock,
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
GPO linked from another domain; finding a domain controller again, every hour, adds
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
| Rename to, Delete | `usermod -l` / `groupmod -n`, `userdel` / `groupdel` |

Deleting a user (Delete, or removing an item that created it) keeps its home
directory, like Windows keeps the profile: on Rocky and other distributions where
`useradd` creates `/home/<user>`, it stays after `userdel`.

### Environment

Computer Configuration items with "System variable" (`user="0"`) are written where the
Environment policy writes its variables, so every new session and service sees them:
`/etc/lgp/environment` (pam_env: ssh, su, cron), `/etc/environment.d/99-lgp.conf`
(systemd user managers; after Ubuntu's `99-environment.conf`, whose `PATH` would
otherwise win), `/etc/profile.d` (login shells) and systemd's `DefaultEnvironment`. A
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
  root folder such as `/tmp`, only entries root owns. Elsewhere (a home folder, a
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
(`\\corp.example.com\NETLOGON\...`) is read from the domain controller lgp uses. Like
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

On RHEL, Rocky and Alma with SELinux enforcing, sshd runs the PAM hook at logoff in its
own SELinux domain (`sshd_t`), which may not read lgp's files in `/run/lgp` and
`/var/lib/lgp`. The hook then exits quietly and the lgp daemon (`lgp.service`), which
watches logind's sessions, does the logoff work instead: **logoff scripts run right
after the session ends** rather than inside it, and the user's drives are disconnected
when no session is left. No policy module or permissive mode is needed. Elsewhere (Debian,
Ubuntu, SELinux off) the hook does it inside the session, as on Windows. Either way each
session's logoff work runs once.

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
| Maximum password age | `PASS_MAX_DAYS` in `/etc/login.defs` (new accounts); 0 = never (`99999`). Existing accounts: see below |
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

Computer Configuration > Policies > Administrative Templates > Linux > Local Account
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
file: without a record from the current boot, lgp uses the mode the line names. It removes the force-complain symlinks it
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
| SUSE, Arch, others | nothing: "Trusted Root Certificates" is Not applicable there, with a warning naming the roots it did not add | |

The update tool runs only when the set changed (and again at the next refresh if it
failed; `lgp leave` then keeps its state and says what to run, because until it runs the
bundle may still trust the roots lgp removed). lgp only ever removes its own files: CA files an admin put in those folders stay.
`lgp result` lists each root with its subject, thumbprint and where it came from (the GPO,
or "AD enterprise root"); `lgp leave` removes them all.

## Supported distributions

| Family | Tested as | Join | PAM hook (user policy, logon scripts) |
|---|---|---|---|
| Debian, Ubuntu, Mint, ... | Debian 12 and 13, Ubuntu 22.04 and 24.04 | automatic | automatic (`pam-auth-update`) |
| RHEL, Rocky, Alma, Fedora, CentOS Stream | Rocky Linux 9, AlmaLinux 10, Fedora 45 | automatic | automatic (`authselect` custom profile) |
| SUSE, openSUSE | — | automatic | automatic (`pam-config`, and lgp's lines in each logon service's file) |
| Arch and derivatives | — | automatic | automatic (`/etc/pam.d/system-login`, `/etc/pam.d/system-auth`) |
| Others | — | install adcli, sssd, krb5, ldapsearch, smbclient yourself (`--no-install`) | manual |

On SUSE and Arch, `lgp join` adds its PAM lines itself, each block after a comment
line starting `# lgp:`, and `lgp leave` takes out exactly those lines:

- **SUSE, openSUSE** (Leap 15.6, Leap 16, Tumbleweed): `pam-config -a --sss --mkhomedir`
  for SSSD, and lgp's two session lines (pam_env for the Environment policy, the
  `lgp pam` hook) at the end of the session stack of every service that includes
  `common-session`: `/etc/pam.d/login`, `remote`, `sshd` and the display managers' files
  (not su, sudo, cron and the other services `lgp pam` ignores, nor the account tools
  `passwd`, `chfn`, `chsh`, `chage` and `chpasswd`). They do not go in
  `common-session`: that file links to pam-config's `common-session-pc`, which pam-config
  rewrites at every run, dropping or merging lines it did not write. Where a service has
  only a vendor file (`/usr/lib/pam.d` on Tumbleweed and Leap 16), lgp writes an
  `/etc/pam.d` copy of it with its lines; while joined, the daemon makes the copy again
  when the vendor file changes, and `lgp leave` deletes it (an admin's edits keep it). A service
  installed after join gets the lines at the next start of `lgp.service`. Leave runs
  `pam-config -d` for what join turned on; a `pam-config` that fails stops the join, as
  `authselect` does on RHEL. Without `/etc/nsswitch.conf` (Tumbleweed,
  Leap 16), join writes one from `/usr/etc/nsswitch.conf` with `sss`, and leave deletes it.
- **Arch**: lgp's two session lines at the end of `/etc/pam.d/system-login` (every logon:
  login, sshd and display managers include it); in `/etc/pam.d/system-auth`, pam_sss first
  in auth, account and password, each after a pam_localuser line that skips it for users
  of `/etc/passwd` (root and local users never ask SSSD, so a stopped, broken or killed
  SSSD cannot refuse their logon, su or sudo; a domain user's password change goes to
  SSSD), and pam_mkhomedir and pam_sss last in session.

A stack that already has lgp's lines added by hand, or lgp's lines edited, is left as it
is with a warning; pam_sss added by hand on Arch, likewise. That counts in any file of the
same logons: on Arch, lgp's hook by hand in `/etc/pam.d/sshd` keeps it out of
`system-login`, so it never runs twice. A service file that is a link is not written
through: lgp names it in a warning. Backups there (a name with a dot, such as
`sshd.bak`, or ending in `~`) are not PAM files to lgp: it neither edits them nor
lets them keep its lines out. If lgp's lines go missing, the next start of
`lgp.service` puts them back and logs a warning.

Automatic updates on an Ubuntu derivative (Linux Mint, Pop!_OS: `ID_LIKE=ubuntu`)
install from Ubuntu's archive: lgp names Ubuntu's origins literally with the
`UBUNTU_CODENAME` of `/etc/os-release` (`Ubuntu:noble-security` on Linux Mint 22), as
unattended-upgrade would otherwise read `${distro_id}:${distro_codename}` as the
derivative's (`Linuxmint:wilma`) and install nothing. A Debian derivative (LMDE:
`ID_LIKE=debian`) likewise gets Debian's origins with the `DEBIAN_CODENAME` of
`/etc/os-release` (`origin=Debian,codename=bookworm-security` on LMDE 6, not `faye`).
The derivative's own repositories are not added. On a derivative with no
`UBUNTU_CODENAME` or `DEBIAN_CODENAME` (Kali, Raspbian), Install security or all
updates gets a warning, lgp leaves automatic updates to the distribution, and
*Automatic Updates* is reported not applicable.

Computer policy works everywhere systemd does. Tested domain controllers: Windows
Server 2025 (Debian 13, Ubuntu 24.04 and Rocky Linux 9 clients) and Samba 4.19
(Ubuntu 24.04 and Rocky Linux 9 clients) at the domain functional levels 2008 R2, 2012,
2012 R2 and 2016, with one DC and with two in two sites (results in
[docs/LAB.md, section 7](docs/LAB.md#7-samba-functional-levels-docker-lab)); see
[docs/LAB.md](docs/LAB.md) to set up a lab of your own.
Ubuntu 22.04, Debian 12, AlmaLinux 10 and Fedora 45 ran the lab's core rows against
Windows Server 2025; the per-row results, with the two open issues (an environment
`PATH` lost over ssh on Ubuntu 22.04, and `dnf remove lgp` taking SSSD with it), are in
the [distribution matrix](docs/LAB.md#distribution-matrix).

## Installing

Each [release](https://github.com/ssan9876/lgp/releases) has `.deb` and `.rpm` packages
for x86_64 and aarch64 (one static binary for every distribution of a family), with a
`SHA256SUMS` file. Installing one pulls in the dependencies; it does not enable or start
anything until `lgp join`:

```bash
sudo apt install ./lgp_0.1.0-alpha.8-1_amd64.deb      # Debian 12/13, Ubuntu 22.04/24.04
sudo dnf install ./lgp-0.1.0-alpha.8-1.x86_64.rpm     # RHEL, Rocky, Alma 9/10, Fedora
sudo lgp join corp.example.com -U Administrator
```

The packages install `/usr/sbin/lgp`, the `lgp` and `lgp-scripts` systemd units in
`/usr/lib/systemd/system`, and the ADMX templates in `/usr/share/lgp/admx`. The .deb
leaves out the MIT Kerberos client (`krb5-user`), whose setup would ask for a default
realm during `apt install`; `lgp join` installs it without asking. Run `sudo lgp leave`
before removing the package: removal only stops and disables the service (logins keep
working). It does not run the computer shutdown scripts, then or at the next shutdown.

Upgrade by installing the newer package over the older one (`sudo apt install
./lgp_<new>.deb`, `sudo dnf upgrade ./lgp-<new>.rpm`): the running service restarts on
the new binary, and a refresh the older lgp is still running finishes before the new lgp
starts one. Going back to 0.1.0-alpha.8 works the same way (`apt install
--allow-downgrades`, `dnf downgrade`), without the format check of later releases; both
were tested on Ubuntu 24.04 and Rocky Linux 9 ([docs/LAB.md](docs/LAB.md#upgrades)).

A computer joined with the tarball moves to the package by installing it: the running
service restarts on the package's `/usr/sbin/lgp`. The unit files that join wrote to
`/etc/systemd/system` (same text) stay in front of the package's until `lgp leave`.

Elsewhere (SUSE, Arch, others), use the static binary from the release tarball:
`lgp join` copies itself to `/usr/sbin/lgp`, writes the units to `/etc/systemd/system`
and installs the dependencies: adcli, sssd (AD provider), MIT Kerberos client (`kinit`),
OpenLDAP client (`ldapsearch`), Samba client (`smbclient`), cifs-utils (Drive Maps).

```bash
tar xf lgp-v0.1.0-alpha.8-x86_64-unknown-linux-musl.tar.gz && cd lgp-*/
sudo ./lgp join corp.example.com -U Administrator
```

### Installing from the package repositories

The same packages are in signed apt and dnf repositories at `https://ssan9876.github.io/lgp`,
for x86_64 and aarch64, so `apt upgrade` and `dnf upgrade` keep lgp current. They
are published by the release workflow, which takes a release's packages only after
checking them as [Verifying a release](#verifying-a-release) does, and signs the
repositories with lgp's repository key: apt checks the signed `InRelease` and through
it every package's hash; dnf checks the signed `repomd.xml` and each package's own
signature. The repositories appear with the first release made after the key is set
up ([docs/maintainers.md](docs/maintainers.md)); until then, use the packages from the
release page as above.

There are two channels: `stable` has releases, `testing` has releases and
pre-releases; each keeps its ten newest. A pre-release is a tag with a `-`
(`v0.1.0-alpha.9`, `v1.0.0-rc.1`). Every tag so far is one, so for now only `testing`
has packages.

Debian 12/13, Ubuntu 22.04/24.04 (install `curl` first if it is missing):

```bash
sudo curl -fsSLo /usr/share/keyrings/lgp-archive-keyring.gpg https://ssan9876.github.io/lgp/lgp-archive-keyring.gpg
sudo tee /etc/apt/sources.list.d/lgp.sources >/dev/null <<'EOF'
Types: deb
URIs: https://ssan9876.github.io/lgp/deb
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/lgp-archive-keyring.gpg
EOF
sudo apt update && sudo apt install lgp
```

RHEL, Rocky, Alma 9/10, Fedora (`dnf` shows the key's fingerprint and asks before
importing it):

```bash
sudo tee /etc/yum.repos.d/lgp.repo >/dev/null <<'EOF'
[lgp]
name=lgp
baseurl=https://ssan9876.github.io/lgp/rpm/stable
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://ssan9876.github.io/lgp/RPM-GPG-KEY-lgp
EOF
sudo dnf install lgp
```

For the testing channel, write `Suites: testing` in `lgp.sources`, or end the
`baseurl` with `/rpm/testing` in `lgp.repo`. The key's fingerprint is in
[docs/maintainers.md](docs/maintainers.md#the-repository-key). Then join as above.
`packaging/repo/e2e-test.sh` runs these exact steps against a local copy of the
repositories in Debian 12 and AlmaLinux 10 containers.

### Verifying a release

lgp runs as root, so check what you downloaded before installing it. Releases after
0.1.0-alpha.8 are signed by the release workflow itself, keylessly with
[Sigstore](https://www.sigstore.dev/): there is no long-lived key to steal, and a
signature only verifies if it was made by `.github/workflows/release.yml` in this
repository, running for a release tag on GitHub's runners.

Every file of a release (tarballs, packages, `SHA256SUMS`) has build provenance, which
the [GitHub CLI](https://cli.github.com/) checks. Use gh 2.102.0 or later: older
versions matched `--signer-workflow` against only the start of the signer's identity
([GHSA-wjmr-j3rp-mh2g](https://github.com/cli/cli/security/advisories/GHSA-wjmr-j3rp-mh2g)),
and `--source-ref` needs 2.68.0. Name the release's tag in `--source-ref`, so that a
file built by the workflow for a branch, or for another tag, does not pass:

```bash
gh attestation verify lgp_0.1.0-alpha.9-1_amd64.deb --repo ssan9876/lgp \
  --signer-workflow ssan9876/lgp/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0-alpha.9
```

Without the GitHub CLI, check `SHA256SUMS` with [cosign](https://github.com/sigstore/cosign)
3 or later and its signature bundle, `SHA256SUMS.sigstore.json` (signature, short-lived
certificate and transparency log entry), both from the release, then check your files
against the list:

```bash
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/ssan9876/lgp/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c SHA256SUMS
```

cosign prints `Verified OK`, and `sha256sum` prints `OK` for each file you have. To
accept one release only, replace the regexp option with the exact identity, for example
`--certificate-identity https://github.com/ssan9876/lgp/.github/workflows/release.yml@refs/tags/v0.1.0-alpha.9`.

## Building

```bash
cargo build --release      # target/release/lgp, needs Rust 1.85+
cargo test                 # no domain needed
```

To build the packages, install nfpm (`packaging/install-nfpm.sh` fetches the pinned
version) and run `packaging/build.sh <version> <x86_64|aarch64> <lgp binary> <output dir>`.

## Compatibility

From 1.0, lgp follows semantic versioning.
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) lists what it keeps stable: the Linux
policies' names and registry values (what GPOs store), the subcommands, flags and exit
codes, `lgp result --json`, the files under `/etc/lgp` and `/var/lib/lgp`, the units and
PAM lines, `Invoke-LgpUpdate.ps1`, the WMI namespace `root\LinuxGP` and the packages,
with what a patch, minor or major release may change in each. Human-readable output,
the HTML report and log lines are not stable: scripts should read `--json` and the exit
code.

## Documentation

* [docs/policies.md](docs/policies.md) — every Linux policy: its GPMC path, options and defaults, and registry names
* [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — what 1.0 keeps stable, and the semver rules
* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how it works, file layout, how to add a policy
* [docs/LAB.md](docs/LAB.md) — build a test domain on Hyper-V
* [lab/docker](lab/docker/README.md) — or a Samba AD test domain in Docker, in minutes
* [docs/ROADMAP.md](docs/ROADMAP.md) — parity with Windows Group Policy: done and to do
* [CHANGELOG.md](CHANGELOG.md) — what changed in each release
* [CONTRIBUTING.md](CONTRIBUTING.md) — building, testing and adding a policy
* [docs/maintainers.md](docs/maintainers.md) — releases, the package repositories and their signing key
* [SECURITY.md](SECURITY.md) — reporting a vulnerability

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
