# lgp: Linux Group Policy

[![CI](https://github.com/ssan9876/lgp/actions/workflows/ci.yml/badge.svg)](https://github.com/ssan9876/lgp/actions/workflows/ci.yml)

> **Alpha.** lgp has been tested against Windows Server 2025 (domain functional level
> 2025) with Debian 13, Ubuntu 24.04 and Rocky Linux 9 clients, and against Samba 4.19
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
  (honoring the Windows refresh-interval policy); cached processing when the domain
  is unreachable; version-based SYSVOL caching.
* **`lgp update`** / **`lgp result`** — `gpupdate` and `gpresult`: applied and
  filtered GPOs with reasons, each extension's outcome, every setting and the GPO
  that won it.
* **29 Linux policies** in 11 areas (see `lgp policies`): SSH server, sudo, logon
  restrictions, login banners, sysctl, kernel modules / USB storage, packages,
  systemd services, nftables firewall, environment and proxy, local password
  quality, GNOME settings and screen lock.
* **Native Windows features that just work** — GPMC's Scripts extension
  (Startup/Shutdown/Logon/Logoff: `.sh` scripts run on Linux, `.bat`/`.ps1` are
  skipped, so one GPO serves both), Windows logon rights ("Allow log on locally",
  "Deny log on through Remote Desktop Services" → SSH) via SSSD, and the Group
  Policy refresh / loopback settings.
* **Group Policy Preferences** — Local Users and Groups (computer), Drive Maps
  (user: SMB shares mounted at logon with the user's Kerberos ticket) and Scheduled
  Tasks (computer: systemd timers), with item-level targeting: add a domain group to
  Administrators and its members get `sudo` on Linux. See
  [Preferences](#group-policy-preferences).
* **No tattooing** — every file lgp writes is tracked with a backup of the original;
  when a GPO stops applying, its settings are removed and originals restored.
  Services, sysctl values and lgp-installed packages are returned to their previous
  state too. (Preference items follow Windows instead: see below.)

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

Then create a GPO, link it to the OU, edit **Computer Configuration > Policies >
Administrative Templates > Linux**, and run `sudo lgp update` (or wait for the
background refresh). `lgp result` shows what applied.

## Group Policy Preferences

lgp reads the preferences GPMC writes (Computer Configuration > Preferences, stored in
`<GPO>\Machine\Preferences\<Type>\<Type>.xml`) and applies them like Windows: GPO by
GPO in link order, items in the order GPMC lists them, so for the same account or group
the item processed last wins. Supported so far: **Local Users and Groups**
(Control Panel Settings > Local Users and Groups), computer scope; **Drive Maps**
(Windows Settings > Drive Maps), user scope; **Scheduled Tasks** (Control Panel
Settings > Scheduled Tasks), computer scope. User Configuration Local Users and Groups
and Scheduled Tasks are read and listed as "not supported yet".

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
every preference item as applied, skipped (and why), failed or removed.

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
preference variables (`%SystemDrive%` is empty: `%SystemDrive%\opt\backup.sh` is
`/opt/backup.sh`). Anything else (`C:\Windows\...\x.exe`), and the Send an e-mail,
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

## Supported distributions

| Family | Tested as | Join | PAM hook (user policy, logon scripts) |
|---|---|---|---|
| Debian, Ubuntu, Mint, ... | Debian 13, Ubuntu 24.04 | automatic | automatic (`pam-auth-update`) |
| RHEL, Rocky, Alma, Fedora, CentOS Stream | Rocky Linux 9 | automatic | automatic (`authselect` custom profile) |
| SUSE, openSUSE | — | automatic | manual line in the session stack |
| Arch and derivatives | — | automatic | manual line in the session stack |
| Others | — | install adcli, sssd, krb5, ldapsearch, smbclient yourself (`--no-install`) | manual |

Computer policy works everywhere systemd does. Tested domain controllers: Windows
Server 2025 (Debian 13, Ubuntu 24.04 and Rocky Linux 9 clients) and Samba 4.19
(Ubuntu 24.04 and Rocky Linux 9 clients); see [docs/LAB.md](docs/LAB.md) to set up a lab of your own.

## Installing

Each [release](https://github.com/ssan9876/lgp/releases) has `.deb` and `.rpm` packages
for x86_64 and aarch64 (one static binary for every distribution of a family), with a
`SHA256SUMS` file. Installing one pulls in the dependencies; it does not enable or start
anything until `lgp join`:

```bash
sudo apt install ./lgp_0.1.0-alpha.3-1_amd64.deb      # Debian 12/13, Ubuntu 22.04/24.04
sudo dnf install ./lgp-0.1.0-alpha.3-1.x86_64.rpm     # RHEL, Rocky, Alma 9/10, Fedora
sudo lgp join corp.example.com -U Administrator
```

The packages install `/usr/sbin/lgp`, the `lgp` and `lgp-scripts` systemd units in
`/usr/lib/systemd/system`, and the ADMX templates in `/usr/share/lgp/admx`. The .deb
leaves out the MIT Kerberos client (`krb5-user`), whose setup would ask for a default
realm during `apt install`; `lgp join` installs it without asking. Run `sudo lgp leave`
before removing the package: removal only stops and disables the service (logins keep
working). It does not run the computer shutdown scripts, then or at the next shutdown.

A computer joined with the tarball moves to the package by installing it: the running
service restarts on the package's `/usr/sbin/lgp`. The unit files that join wrote to
`/etc/systemd/system` (same text) stay in front of the package's until `lgp leave`.

Elsewhere (SUSE, Arch, others), use the static binary from the release tarball:
`lgp join` copies itself to `/usr/sbin/lgp`, writes the units to `/etc/systemd/system`
and installs the dependencies: adcli, sssd (AD provider), MIT Kerberos client (`kinit`),
OpenLDAP client (`ldapsearch`), Samba client (`smbclient`), cifs-utils (Drive Maps).

```bash
tar xf lgp-v0.1.0-alpha.3-x86_64-unknown-linux-musl.tar.gz && cd lgp-*/
sudo ./lgp join corp.example.com -U Administrator
```

## Building

```bash
cargo build --release      # target/release/lgp, needs Rust 1.85+
cargo test                 # no domain needed
```

To build the packages, install nfpm (`packaging/install-nfpm.sh` fetches the pinned
version) and run `packaging/build.sh <version> <x86_64|aarch64> <lgp binary> <output dir>`.

## Documentation

* [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how it works, file layout, how to add a policy
* [docs/LAB.md](docs/LAB.md) — build a test domain on Hyper-V
* [lab/docker](lab/docker/README.md) — or a Samba AD test domain in Docker, in minutes
* [docs/ROADMAP.md](docs/ROADMAP.md) — parity with Windows Group Policy: done and to do
* [CHANGELOG.md](CHANGELOG.md) — what changed in each release
* [CONTRIBUTING.md](CONTRIBUTING.md) — building, testing and adding a policy
* [SECURITY.md](SECURITY.md) — reporting a vulnerability

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual
licensed as above, without any additional terms or conditions.
