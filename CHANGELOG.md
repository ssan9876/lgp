# Changelog

All notable changes to lgp are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-27

The first stable release: the same program as 1.0.0-rc.1, whose entry below has the changes
since 0.1.0-alpha.8. From here on, the policies, the command line, the JSON, the state files
and the packages keep to [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md). Upgrading:
[docs/upgrading.md](docs/upgrading.md#100). What it was tested with, and what is known to
fail: [docs/support.md](docs/support.md).

### Added

- The signed apt and dnf repositories are online at `https://ssan9876.github.io/lgp`, with
  releases in the `stable` channel ([docs/install.md](docs/install.md#installing-from-the-package-repositories)).

## [1.0.0-rc.1] - 2026-12-25

The release candidate for 1.0. From 1.0.0 on, the policies, the command line, the JSON,
the state files and the packages keep to
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md); this release already does. Upgrading from
an alpha: [docs/upgrading.md](docs/upgrading.md#100-rc1).

### Added

- **`values_by_name` in `lgp result --json`**: each `settings[]` entry now also has
  `values_by_name`, the policy's values keyed by their frozen value name (such as
  `SshPermitRootLogin_Mode`) and typed: bool, number, string, array of strings (lists and
  multi-line text, no longer joined) or an object (explicit-value lists). Scripts should
  read it instead of `values`, whose labels are display text a patch release may reword
  ([docs/COMPATIBILITY.md, section 4](docs/COMPATIBILITY.md#4-machine-readable-output)).
  `values` is unchanged. A result saved before the upgrade shows `values_by_name` empty
  (`{}`) until the next refresh.
- **Policy reference**: [docs/policies.md](docs/policies.md) lists every Linux policy with
  its GPMC path, class, options (type, range, default), registry key and value names, and
  what it does. It is generated from `policies/linux.yaml`, and a test fails when it is out
  of date (`LGP_BLESS=1 cargo test -p lgp-core policy_doc` rewrites it). The help text of
  *Turn on the lgp firewall*, *Install packages* and *Remove packages* now also says what
  Not Configured does (regenerated `LinuxGP.adml`).
- **apt and dnf repositories**: the release workflow publishes signed repositories on
  GitHub Pages (`https://ssan9876.github.io/lgp`), channel `stable` for releases and
  `testing` for releases and pre-releases, for x86_64 and aarch64, so `apt upgrade` and
  `dnf upgrade` keep lgp current. apt checks the signed `InRelease`; dnf checks the
  signed `repomd.xml` and each package's signature. Setup in [docs/install.md, "Installing from
  the package repositories"](docs/install.md#installing-from-the-package-repositories); they go live once the repository key is set up
  ([docs/maintainers.md](docs/maintainers.md)).
- **`schema_version` in `lgp result --json`**: the JSON now starts with
  `"schema_version": 1`, and [docs/schema/rsop.schema.json](docs/schema/rsop.schema.json)
  (JSON Schema draft 2020-12) describes it. The saved results in `/var/lib/lgp/rsop/`
  carry the field too; a result saved by an earlier release prints it as well, and one
  saved by a newer release (a higher `schema_version`) is refused (exit 1) rather than
  printed as version 1. The version changes only with a breaking change to the JSON.
  Upgrade note: a script that rejects unknown fields must accept `schema_version`.
- **The command line is a tested contract**: every exit code comes from one definition
  (`Exit`, `crates/lgp/src/exit.rs`), and golden files in `crates/lgp/tests/cli/` hold
  the `--help` of every subcommand, so a flag cannot be removed or renamed by
  accident. The exit codes themselves are unchanged (0 success, 1 error, 2 usage); see
  [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md#exit-codes).
- **`lgp join` sets up PAM on SUSE and Arch**, as it does on Debian and RHEL. Before, it
  printed "This distribution needs manual PAM setup", and until an admin edited PAM,
  logons ran no user policy and no logon scripts (and on Arch no domain user could log
  on). Each block of lgp's lines follows a `# lgp:` comment line, and `lgp leave` takes
  out exactly those lines. On SUSE (Leap 15.6, Leap 16, Tumbleweed), join keeps `pam-config -a --sss
  --mkhomedir` for SSSD and adds lgp's session lines (pam_env for the Environment
  policy, the `lgp pam` hook) to every logon service's file that includes
  `common-session` (`login`, `remote`, `sshd`, display managers; not account tools such as
  `passwd` and `chfn`, which include it too). Where a service has only a
  vendor file in `/usr/lib/pam.d`, join writes an `/etc/pam.d` copy, and leave deletes it.
  They do not go in `common-session` because pam-config rewrites `common-session-pc` at
  every run, dropping or merging lines it did not write. On Arch, join adds lgp's
  session lines to `/etc/pam.d/system-login`, and pam_sss (auth, account, password,
  session, each skipped for local users by pam_localuser, so root and local users log on
  and use sudo with SSSD stopped or broken) and pam_mkhomedir to
  `/etc/pam.d/system-auth`. lgp's lines added by hand, or edited, in the file or in
  another file of the same logons, are left alone with a warning and never added twice;
  a PAM file that is a link is named in a warning. A `pam-config` that fails stops the
  join. Join adds lgp's lines after SSSD restarted and `lgp.toml` is written, so a join
  that fails earlier leaves them out and one that fails while adding them can be left. The lgp service puts back lines that went missing and adds
  them to a logon service installed since join, at each start. Joins made by an earlier
  version keep their manual setup.
- **Signed releases**: every release file (tarballs, .deb, .rpm, `SHA256SUMS`) has
  Sigstore build provenance, checked with `gh attestation verify` (gh 2.102.0 or later,
  with `--signer-workflow` and the release's tag in `--source-ref`), and `SHA256SUMS` is
  signed keylessly with cosign (`SHA256SUMS.sigstore.json`, checked with `cosign
  verify-blob`); see [docs/install.md, "Verifying a release"](docs/install.md#verifying-a-release). No signing key exists to leak: the
  signature binds the file to the release workflow running for a tag in this
  repository. The release workflow runs those checks before publishing, and the publish
  job checks the signature, every hash and that it uploads only the files
  `SHA256SUMS` lists. Only the signing job can request the OIDC token that signing
  needs; the job that publishes the release cannot. Releases up to 0.1.0-alpha.8 are
  not signed.

### Changed

- **The README is split into guides**: [docs/install.md](docs/install.md) (requirements,
  supported distributions, packages, the package repositories, verifying a release,
  building), [docs/admin-guide.md](docs/admin-guide.md) (every policy area, moved as it
  was), [docs/troubleshooting.md](docs/troubleshooting.md),
  [docs/upgrading.md](docs/upgrading.md) (with the upgrade notes of each release) and
  [docs/support.md](docs/support.md) (the tested domain controllers and distributions).
  CI checks every relative link and anchor of the README and `docs/`
  (`scripts/check-links.py`).
- **The policy names are frozen for 1.0.** Every Linux policy was reviewed before its
  names are frozen; no policy id, element, registry key, value name or enum value was
  renamed, so GPOs edited with an alpha release keep working unchanged.
  `policies/frozen.txt` lists the names GPOs store (key, value names, list subkeys,
  types, enum values), and a test fails when `policies/linux.yaml` no longer matches it,
  saying whether the change is minor (a new name) or major (a renamed or removed one).
- **The category Linux > Local Account Security is now Linux > Security** in GPMC, in
  `lgp result` and in the `category` of `lgp result --json`: it holds SELinux, AppArmor
  and the certificate policies, which are not about local accounts. Only the display
  name changed (the category id `Linux_Security` and every stored name stay), so GPOs
  are unaffected. Upgrade note: copy the new `admx/en-US/LinuxGP.adml` to the Central
  Store; a script that matched the category text `Linux > Local Account Security` in the
  JSON should match `Linux > Security`.
- **`/var/lib/lgp/state.json` and `/var/lib/lgp/join-before.json` carry a format
  number** (`"format": 1`; `join-before.json` is at 2). A file without one (every alpha) is read as before and written
  at the current format at the next save. A file of a newer format than the running lgp knows (a
  downgrade after an upgrade) is refused: `lgp update`, `lgp leave`, `lgp join` and the
  daemon's refreshes stop before they change anything, with an error naming both formats,
  and leave the file as it is (the daemon logs at start that a newer lgp wrote it, and to
  install that version or a newer one); installing the newer lgp again continues. The result files,
  the scripts manifests and the credential caches are caches a refresh writes again
  ([docs/COMPATIBILITY.md](docs/COMPATIBILITY.md#state-varliblgp)). Upgrade note: the
  refusal protects downgrades to this release or a later one. An alpha has no format
  check: it reads a format 1 file as its own (it ignores the field) and writes it back
  without one, so going back to an alpha works as before, with no protection.
- **The change watch says when it starts watching a logged-on user**: after a logon, the
  daemon logs "change watch: watching jdoe's Group Policy from now on" at the check that
  takes the user's baseline, once (again after a logoff and a logon; not while it cannot
  read the user's GPOs). A GPO edited after that line is seen at the next check; one
  edited before it waits for the regular refresh. The lab's change-watch test
  ([LAB row 99](docs/LAB.md)) waits for that line instead of a fixed time, which a check
  that also refreshed the computer could exceed.
- **The minimum Rust version rule is settled** (#88): a minor release may raise the
  minimum Rust version, with a CHANGELOG entry naming the new one; a patch release never
  raises it ([docs/COMPATIBILITY.md, Semver rules](docs/COMPATIBILITY.md#semver-rules)).
  The semver table listed it as both major and minor. ROADMAP.md now says 1.85, as
  `Cargo.toml` does.

### Fixed

- **Removing lgp's package no longer takes SSSD along**: `dnf remove lgp` on a joined
  computer (or a later `apt autoremove`) also removed sssd, adcli and the other packages
  lgp had pulled in, so domain logins stopped. `lgp join` now marks them as installed by
  the user, `lgp leave` puts the marks back, and a computer joined by an earlier release
  gets them at the upgrade ([#98](https://github.com/ssan9876/lgp/issues/98)).
- **`lgp join` run again keeps the first join's record**: after lgp.toml was lost, join and
  then leave kept SSSD and mkhomedir in PAM on Debian, Ubuntu and SUSE ([#149](https://github.com/ssan9876/lgp/issues/149)). An
  authselect profile you select between a failed join and its retry is the one leave
  selects again ([#148](https://github.com/ssan9876/lgp/issues/148)). The sssd.conf of a failed 0.1.0-alpha.8 join no longer counts as
  the computer's own ([#201](https://github.com/ssan9876/lgp/issues/201)).
- **A damaged `join-before.json` or `state.json`** that is JSON but no object is refused as
  corrupt; join panicked, or took `null` as a record ([#147](https://github.com/ssan9876/lgp/issues/147)).
- **`lgp join ""`** is refused before the password prompt ([#204](https://github.com/ssan9876/lgp/issues/204)).
- **`lgp leave -U` says what is known of the computer account**: it warns of the account
  when `adcli join` gave no answer in time or join could not save its answer ([#150](https://github.com/ssan9876/lgp/issues/150), [#207](https://github.com/ssan9876/lgp/issues/207)),
  and exits 0 when the account is already gone ([#151](https://github.com/ssan9876/lgp/issues/151)).
- **Arch PAM**: `lgp leave` takes its pam_sss lines out of a block you changed, and warns of
  a changed pam_sss account line it keeps, which could refuse local users with SSSD stopped
  ([#100](https://github.com/ssan9876/lgp/issues/100)). systemd-homed users can log on while SSSD is stopped ([#101](https://github.com/ssan9876/lgp/issues/101)). A PAM file that is a
  link now is left alone, with a warning ([#102](https://github.com/ssan9876/lgp/issues/102)).
- **Documentation**: why a variable of `/etc/environment` wins over the GPO's over ssh on
  Debian and Ubuntu, and what to do ([#97](https://github.com/ssan9876/lgp/issues/97)); what pam_sss first in Arch's auth section means
  for lines after it ([#99](https://github.com/ssan9876/lgp/issues/99)).
- **A disabled link to another domain's GPO no longer takes the refresh offline** when that
  domain's controllers do not answer: the GPO is not read, and `lgp result` lists the link
  by its GUID and domain ([#119](https://github.com/ssan9876/lgp/issues/119)).
- **A user GPO's cached copy left aside by an interrupted download is kept**: the next
  online computer refresh deleted it, so the user's next offline logon lost its settings ([#118](https://github.com/ssan9876/lgp/issues/118)).
- **State files: an added field raises the file's format**, so going back to an older 1.x is
  refused instead of silently losing what lgp recorded ([#112](https://github.com/ssan9876/lgp/issues/112)).
- **A computer result the daemon cannot read** (damaged, or saved by a newer lgp) no longer
  turns background refresh or the change watch back on when policy turned them off: the
  settings last read still hold, with one warning in the journal ([#156](https://github.com/ssan9876/lgp/issues/156)).
- **The change watch no longer marks a healthy preferred domain controller as down** for an
  hour when only its reused ticket was refused, after a clock step for example ([#153](https://github.com/ssan9876/lgp/issues/153)).
- **Warnings about a failing preferred domain controller give the cause**, not only the
  first line of ldapsearch's error ([#154](https://github.com/ssan9876/lgp/issues/154)).
- **A `scripts.ini` with very many entries no longer hangs policy processing** ([#89](https://github.com/ssan9876/lgp/issues/89)).
- **A GPO link whose name is not a GUID is ignored, with one warning**; most such names
  failed every refresh ([#90](https://github.com/ssan9876/lgp/issues/90)).
- **`lgp result --user --html` says when the computer's saved result is not the computer's**,
  instead of leaving its section out ([#135](https://github.com/ssan9876/lgp/issues/135)).
- **A restored original keeps its owner**: a file lgp had replaced came back as root's own
  when its policy went or at `lgp leave`, so one that was `root:sssd` 0640 was closed to
  the service that reads it. It now comes back with its user and group. Originals saved
  by an earlier lgp still come back as root's ([#152](https://github.com/ssan9876/lgp/issues/152)).
- **`lgp leave` names what blocks a pending sshd reload**: when `sshd -t` rejected the
  configuration at the retry, lgp kept the reload's old error and told the admin to fix
  the unit. It now names the rejected configuration; a rejection while lgp takes its own
  settings out no longer blames the GPO settings ([#155](https://github.com/ssan9876/lgp/issues/155)).
- **An unlink leaves the SELinux mode the admin set**: with no refresh between a restart
  and the unlink, lgp ran `setenforce` to the mode the `SELINUX=` line names, even when
  that boot had not started from lgp's line ([#134](https://github.com/ssan9876/lgp/issues/134)).
- **openSUSE: a password age another file overrides is no longer reported applied**: when a
  `login.defs.d` file read after lgp's sets another `PASS_MAX_DAYS` or `PASS_MIN_DAYS`,
  `lgp result` shows the setting skipped, with a warning naming the file
  ([#131](https://github.com/ssan9876/lgp/issues/131)). An administrator's `UID_MIN` or
  `PASS_WARN_AGE` there is honored too when lgp picks the local accounts a policy covers.
- **A masked `systemd-journald` counts as restarted**, as the time and update units already
  did: every refresh failed, and `lgp leave` never finished ([#110](https://github.com/ssan9876/lgp/issues/110)).
- **`Invoke-LgpUpdate.ps1 -OU` exits 1 when the OU has no Linux computer** (it warned and
  exited 0, so a wrong OU in a scheduled task looked like success), and a run that
  succeeds sets `$LASTEXITCODE` to 0 instead of leaving the caller's last one
  ([#113](https://github.com/ssan9876/lgp/issues/113), [#114](https://github.com/ssan9876/lgp/issues/114)).
- **The packages and the release tarball carry the guides**: `/usr/share/doc/lgp/docs/`
  (`docs/` in the tarball) and `SECURITY.md`. They held only the README, whose links to
  the guides went nowhere ([#128](https://github.com/ssan9876/lgp/issues/128)).
- **GPMC's help matches what lgp does**: *Automatic updates* names dnf5 on Fedora, the
  password age policy says where there is no minimum age and where openSUSE keeps the
  setting, and *Trust the enterprise root CAs* covers SUSE and Arch. A wrapped list item
  is one line, as in docs/policies.md. Copy the new `admx/en-US/LinuxGP.adml` to the
  Central Store ([#94](https://github.com/ssan9876/lgp/issues/94), [#130](https://github.com/ssan9876/lgp/issues/130), [#132](https://github.com/ssan9876/lgp/issues/132)).
- **A refresh stays online when the first DNS server drops packets**: each lookup of
  `kinit` and the other tools waited 5 seconds for it, so `kinit` ran into its 30-second
  limit and policy came from the cache, though a second domain controller answered. With
  two or more DNS servers in `/etc/resolv.conf`, lgp has its tools ask the next after 2
  seconds; a `timeout:` you set there wins ([#93](https://github.com/ssan9876/lgp/issues/93)).
- **An expired or revoked repository key is named as such** by the release workflow, not
  as a wrong passphrase ([#126](https://github.com/ssan9876/lgp/issues/126)).
- **Support claims match the recorded lab runs**: openSUSE and Arch are listed as tested,
  Debian 13 as not ([#129](https://github.com/ssan9876/lgp/issues/129)).
- **After a join stopped past `adcli join`, `lgp leave` said it most likely made no
  computer account** (#198): on a computer with a keytab from before the join, a join
  stopped by Ctrl-C right after `adcli join` said its account was in the domain, but the
  leave that followed said nothing of it, or with `-U` that the join most likely made
  none. A join that failed there was left the same way, without the line. Join now records the account in its record as soon as `adcli join`
  succeeds, and the leave of that failed join warns that the account may still be in the
  domain, naming it and its domain (with `-U` it then fails, exit 1, as for a join that
  wrote the keytab).
- **An enum value the policy does not define is no longer applied without a warning**
  (#193): SSH root login, the firewall's inbound default and the automatic-updates reboot
  setting applied their default (`PermitRootLogin no`, `policy drop`, no restart) for such
  a value with no warning, while `lgp result` showed the stored value. They apply the same
  default and now warn, naming the stored value and the value used.
- **Logon and logoff scripts stay in their user's folder** (#175): a user named `.` or
  `..` got the scripts folder of no user (`..` wrote them into
  `/var/lib/lgp/scripts/` itself). Such a user now gets no logon or logoff scripts, and a
  warning names the user. Every path lgp derives under `/var/lib/lgp` is now built in one
  place, which a test holds to docs/COMPATIBILITY.md section 5; that section now says
  that a crash can leave a temporary dot-file there, safe to delete.
- **Backups stay in the backup folder** (#195): the names of a managed file's backup and
  kept copies are refused for a path that is no file name (`/`, `/.`, `/..`), which would
  have named the backup folder itself or its parent; lgp then does not take the path over.
  No policy writes such a path today, and other names are unchanged. The test that keeps
  derived paths in one place now also finds `FILE:{}`-style names and `format!(..) + ".."`.
- **A managed path that was a link goes back as the link** (#171): Fedora's
  `/etc/issue -> ../usr/lib/issue` stayed a regular file holding the vendor text after
  the banner policy was removed, or after a sync that wrote it failed, so package updates
  of `/usr/lib/issue` no longer showed. Writing the policy still replaces the link with a
  file; a failed sync and a release now make the same link again (through a new name
  renamed over the path, never writing through it), even when its target or its backup
  is gone. `state.json` records the link in a new optional `link` field.
- **A managed link whose text is not UTF-8 goes back as that link** (#190): lgp did not
  record such a link. One that pointed to nothing was deleted when its policy was
  removed, and one that pointed to a file came back as a regular file holding that
  file's content. lgp now records the text, byte for byte, in a new optional
  `link_bytes` field of `state.json` (an array of numbers), and a release makes the same
  link again. Records without it read and save unchanged. Upgrade note: going back to
  0.1.0-alpha.8, or to any build before #171, drops `link` and `link_bytes`: such a link
  then comes back as a regular file, or is deleted if it pointed to nothing, and
  upgrading again does not bring the fields back
  ([docs/upgrading.md](docs/upgrading.md#unreleased)).
- **Two managed files no longer share one backup** (#170): a backup's name is the path with
  each `/` made `%`, so `/etc/a/b` and `/etc/a%b` had the same one, and managing the
  second wrote its original over the first's; releasing either then put back the other
  file's original. A new backup now takes the first of that name, `~1`, `~2`, ... that
  no file, folder or record has, and is never written over. Backups made before keep
  their names.
- **Files and Shortcuts preferences: backup names follow the same rule as lgp's own
  backups**: a backup of a replaced file now takes the first of its names that no file,
  folder or link has and no Files or Shortcuts record names, also when that record's
  backup has gone missing, and is created new rather than written over a name. Names
  that were free before are unchanged. A record in a newer lgp's shape keeps every name
  it holds, and a refresh reads the held names once however many backups it makes.
- **`lgp result` shows an enum value the policy does not define as stored** (#172): when
  Registry.pol held such a value (only possible when another tool wrote it), `values_by_name`,
  `values`, `lgp result -v` and the HTML report showed the element's default, such as
  SELinux mode `enforcing`, though the extension ignored the value with a warning and
  applied nothing. They now show the stored value.
- **A failed sync no longer rewrites a released file the release left alone** (#169): when
  lgp stopped managing a file whose backup was missing, it left the file as it was but
  reported "removed", and if a later step of the same sync failed, it rewrote the file,
  giving it a new inode and mode 0644. It now reports "left P as it is: its backup is
  missing", or "P was already gone" for a file with no original that is gone already, and
  a failed sync puts back only the files the release restored or removed.
- **Files, Shortcuts and Folders preferences: a refused change leaves no removal record**: when a
  path or folder rule refused a write or a mode change after lgp had looked at the file,
  the item was skipped but what lgp would have changed was still recorded, so removing
  the item later deleted, restored or reset the mode of a file or folder lgp never
  changed. A refused change now records nothing (and keeps no backup); an error partway
  through a write still keeps its record, so removal cleans up after it. Folders a
  read-only Folder item created are recorded even when setting their mode then fails,
  so removing the item deletes them.
- **Files, Shortcuts and Folders preferences: removing an item after a failed apply undoes
  only what the apply did**: a write or mode change that failed before it changed
  anything (for example a folder lgp could not write to at the time) now records
  nothing and keeps no backup, so removing the item later leaves a file someone else put
  there. Folders made before a write or a Folder item failed are recorded, so removing the
  item deletes them. A record of a path whose name is too long to exist is removed without
  an error.
- **Files, Shortcuts and Folders preferences: removing an item removes every folder lgp
  made**: when a later refresh made again a folder above one lgp had made (someone removed
  it meanwhile), removing the item kept that folder, and a Folder item warned it was not
  empty. Folders lgp made are now removed deepest first, whatever order the record lists
  them in; a folder that still holds something is kept as before.
- **Files and Shortcuts preferences: removing an item removes a file lgp wrote again in a
  folder made again**: when someone removed the folder of a file lgp had created and the
  next refresh made the folder and wrote the file again, removing the item warned that the
  folder was gone or replaced and kept the file and its folders. A file lgp writes again
  now records the folder it was written in. A folder someone else put in its place, holding their
  own file, is still left as it is, with the warning.
- **Files and Shortcuts preferences: temporary names are unique per write**: a write
  went through a fixed temporary name next to the target (`.<name>.lgp-tmp`, or
  `.lgp-tmp` for a long name) and first removed any file that had that name, so a file
  with that name was lost and two writes in one folder at once could share it. Each
  write now creates a temporary file under a name of its own (`.<name>.lgp-tmp.<pid>-<n>`,
  within the 255-byte name limit), skips a name that is taken, and removes only the
  temporary file it made.
- **A leave during a join no longer undoes it** ([#142](https://github.com/ssan9876/lgp/issues/142)):
  an `lgp leave` run while `lgp join` was between `adcli join` and writing
  `/etc/lgp/lgp.toml` took the failed-join path: it removed the keytab and `sssd.conf`
  and put `krb5.conf` and `/etc/hosts` back, and join then said "Joined". `lgp join` and
  `lgp leave` now each hold a join lock, `/run/lgp-join.lock`, for their whole run.
  Neither holds the refresh lock while it asks for the password or installs packages,
  so a logon is not held up: join holds it while it changes lgp's state and join's files
  (and releases it before it starts `lgp.service`), leave from just before it stops
  `lgp.service` until lgp's PAM hook is removed. A leave run during a join says it waits, then leaves the joined
  computer as any leave does (or undoes the join, if it failed); a second join waits,
  then says the computer is already joined.
- **`lgp leave` undoes a failed join** ([#84](https://github.com/ssan9876/lgp/issues/84)):
  a join that failed before it wrote `/etc/lgp/lgp.toml` (for example at the binary
  install, or at `systemctl restart sssd`) left `/etc/hosts`, `/etc/krb5.conf`, SSSD and
  PAM as it had changed them, and `lgp leave` refused to run ("this computer is not
  joined to a domain") until a later join succeeded. leave now puts back what join's
  record of the failed attempt says it changed: PAM and NSS (the authselect profile
  from before join included), the `/etc/hosts` line, `krb5.conf`, `sssd.conf` and the
  units from their backups, SSSD enabled or not as before, and the keytab when the
  attempt made it; then it removes the record and `/var/lib/lgp/join-before.json`, so
  a second leave says "not joined" again. It holds the refresh lock meanwhile, and
  reverts no Group Policy: a failed join has applied none. Only a failed join's record
  is undone: with no `join-before.json` (a successful join removes it), or with signs of
  a successful join (a computer result that applied a GPO or does not read, cached
  GPOs, an enabled `lgp.service`), leave changes nothing and says to put `lgp.toml`
  back or to join again and then leave. It
  cannot delete the computer account without `lgp.toml`: when the attempt got past
  `adcli join` or wrote the keytab, a warning names the account with the commands that
  delete it by hand, and `lgp leave -U` then exits 1. A record that does not say how join
  set up PAM (PAM setup failed part way, or an older lgp wrote it) gets a warning to
  check PAM, with the command. On Debian and Ubuntu join also records
  that it ran `pam-auth-update` as soon as it has, not only once `lgp.toml` is written,
  so this leave takes SSSD and lgp out of PAM. With no record and no `lgp.toml`, leave
  still says "not joined".
- **`lgp leave` on RHEL-family computers gives back the authselect profile after a
  failed join and its retry** ([#83](https://github.com/ssan9876/lgp/issues/83)): a
  join that failed after it selected lgp's profile (`custom/lgp`), for example at
  `systemctl restart sssd`, was retried, and the retry recorded `custom/lgp` as the
  computer's own profile, so leave selected `minimal` instead of the profile the
  computer had (such as `sssd with-fingerprint`, with its features). Join now records
  the profile before authselect changes anything, a retry keeps the failed attempt's,
  and `custom/lgp` is never recorded as the computer's. When lgp does not know the
  profile from before join (none was selected, only `custom/lgp` was, or it is no
  longer available), leave selects the local-users-only profile as before, now with a
  warning that names it and the command to select another.
- **`lgp leave` on Debian and Ubuntu kept SSSD running when `lgp join` had installed it**
  ([#82](https://github.com/ssan9876/lgp/issues/82)): join checked whether SSSD was
  enabled, and whether `/etc/krb5.keytab` existed, after it installed the packages, and
  sssd-common enables `sssd.service` when it is installed. A computer that never had SSSD
  was recorded as having it enabled, so leave restarted SSSD instead of disabling it and
  kept every other domain's cache. Join now checks both before it installs anything,
  next to PAM and NSS, and keeps them in `/var/lib/lgp/join-before.json` (now format 2)
  for a retry after a failed attempt. A format 1 file, left by a failed attempt of an
  earlier build, gets them as that build checked them (from its join record, or from
  the system now).
- **`lgp leave` kept SSSD, and `sss` in NSS and PAM, when lgp's .deb or .rpm had
  installed SSSD** ([#146](https://github.com/ssan9876/lgp/issues/146)): the packages
  depend on SSSD, and installing them enables `sssd.service` (sssd-common on Debian and
  Ubuntu, the systemd preset on the RHEL family) and, on Debian and Ubuntu, adds `sss` to
  nsswitch.conf and turns on the `sss` PAM profile before `lgp join` runs, so join
  recorded all of it as the computer's own and leave kept it. SSSD now counts as the
  computer's own only when `/etc/sssd/sssd.conf`, or a drop-in SSSD reads in
  `/etc/sssd/conf.d/` other than lgp's own (`90-lgp-*`, which Local Group Policy can
  write before join), existed before the first join attempt; without one, join records
  SSSD as not enabled and leaves out the `sss` entries and profile the packages add on
  Debian and Ubuntu (on the RHEL family, SUSE and Arch they add none: see #168 below),
  and leave disables SSSD, clears its caches and removes those entries. This holds also
  for an SSSD installed by hand but never configured. A leave
  after a failed join on Debian and Ubuntu now also turns off the `sss` PAM profile
  the package install turned on (it removed `sss` from NSS only). A computer joined
  before this fix keeps its old record, and what it says, until it leaves.
- **Leave after a failed join no longer removes `sss` entries the distribution's own
  nsswitch.conf already had** ([#168](https://github.com/ssan9876/lgp/issues/168)): on
  the RHEL family glibc's nsswitch.conf lists `sss` (passwd, group, services, netgroup,
  automount) before SSSD is installed, and the fix for #146 took those for the SSSD
  packages' and removed them (`netgroup: sss` became `netgroup: files`). Without an SSSD
  configuration, join now leaves out only what installing the SSSD packages adds on that
  family, measured in containers: on Debian and Ubuntu `sss` on passwd, group, shadow,
  services, netgroup and automount and the `sss` PAM profile; on the RHEL family, SUSE and
  Arch nothing. A `join-before.json` of format 1 now records SSSD as enabled only with a
  configuration, as a new one does. SSSD's configuration means the same files everywhere
  lgp looks: `sssd.conf` and the drop-ins SSSD reads (`*.conf`, not hidden; with SSSD
  before 2.10, which skips the others, also owned by root:root and not readable by group
  or others), so a drop-in alone sets the group-name case and a hidden file is never
  read. lgp's own drop-ins alone are no SSSD configuration: group names stay as typed.
- **Leave after a retried join kept the SSSD packages' `sss` in NSS and PAM when an
  alpha's failed attempt had left `join-before.json`** ([#183](https://github.com/ssan9876/lgp/issues/183)):
  on Debian and Ubuntu, a file 0.1.0-alpha.8 (or a build before format 2) wrote after the .deb's install
  records `sss` on six databases and the `sss` PAM profile. Read again without an SSSD
  configuration, it had SSSD recorded as not enabled but kept those entries, so leave
  disabled SSSD and left `sss` in nsswitch.conf and `pam_sss` in PAM. Such a file now
  leaves out what the SSSD packages add, as a new one does. A file a development build
  wrote at format 2 is kept as it is.
- **`lgp leave -U` no longer keeps the computer account when the site's domain
  controller drops packets** ([#70](https://github.com/ssan9876/lgp/issues/70),
  docs/LAB.md row M5b): `adcli delete-computer` searched for a domain controller with
  no connect timeout (`adcli join`, which lgp always gives a domain controller, gets
  the same setting), so adcli waited out the kernel's connection retries (about two
  minutes) on one that answers nothing before it tried another, and lgp's 120-second
  limit ended the delete first. adcli's search now waits at most a quarter of
  `network_timeout_secs` (2 to 10 seconds, 5 by default) for each domain controller,
  as `adcli info`'s already did (`LDAPNETWORK_TIMEOUT`), so with the site's domain
  controller dropping packets the delete goes through another one within seconds.
  That variable does not bound adcli's connection to a domain controller lgp names
  with `--domain-controller` (adcli 0.9.2 on Ubuntu 26.04 connects to it without a
  timeout: 140 s measured), so lgp first checks that the named one accepts a
  connection on its LDAP port (389) within the same few seconds: `lgp leave -U` skips
  a preferred domain controller that fails the check, and `lgp join` stops before it
  asks for the password and says to name another with `--dc`. The delete through the preferred domain
  controller now gets a third of the time left (31 of the 120 seconds by default, after
  20 for its `adcli info` and 5 for the check), so one that accepts the connection and
  then answers nothing leaves the rest to adcli's search; the step's worst case stays
  120 seconds. `adcli join` keeps its 180 seconds, which a domain controller that
  accepts the connection and then answers nothing can still take. When no domain
  controller deletes the account, or adcli cannot be started, leave still finishes on
  the computer and removes `/etc/lgp/lgp.toml`, then prints a `warning:` with the
  command that deletes the account by hand (`adcli delete-computer --domain=<domain>
  <name>`, or `Remove-ADComputer <name>`) and exits 1; before, it printed a plain line
  and exited 0 (and a delete adcli could not start stopped leave halfway). A script
  that runs `lgp leave -U` can now tell by the exit code that the account is still in
  AD ([COMPATIBILITY.md, Exit codes](docs/COMPATIBILITY.md#exit-codes)).
- **Files and Folders preferences in folders other users can write to** (`/tmp`): lgp no
  longer reads or changes the mode of an existing file with more than one link there: a
  Replace item, or an Update item that would change its mode, reports it as refused, and
  removing an item that changed its mode leaves that mode, with a warning, and undoes
  the rest. A Delete item, or removing an item that created or replaced the file (lgp's
  backup goes back as a new file), acts on that name only; its other names stay as they
  are. A file lgp opens there is checked again once open, and refused if it is no longer
  the file that was checked.
- **Commands lgp runs are bounded**: a command that outlives its time limit is stopped
  with the processes in its group, and lgp no longer waits for its output past the
  limit: once a command has ended, its output is read for at most 2 seconds more. A
  program it left running in the background keeps running, also when it writes to the
  output it was given: what it writes after the 2 seconds is discarded (a detached
  `cat` reads it to /dev/null until the program closes it). Each of a command's stdout
  and stderr keeps at most 16 MiB; a command whose output went past that counts as
  failed. Ctrl-C (SIGINT) and SIGTERM that lgp gets while a command runs are passed on
  to the command, so it stops with lgp rather than carrying on alone (except during
  `lgp join` and `lgp leave`, which let the step's command finish: see below).
- **`lgp join --dc` no longer holds every refresh to that domain controller**
  ([#69](https://github.com/ssan9876/lgp/issues/69), docs/LAB.md row M5c): join wrote
  `--dc` to `/etc/lgp/lgp.toml` as `domain_controller`, so when that domain controller
  stopped, every refresh and the change watch went offline although others were up.
  `--dc` now covers the join and its first refresh only, as `Add-Computer -Server` on
  Windows: join hands it to that refresh (run by lgp.service) in `/run/lgp/join-dc`,
  0600, which the refresh removes before it asks that domain controller first (falling
  back to discovery with one warning); a file older than 10 minutes or about another
  domain is ignored and removed, and `lgp leave` removes one left. Later refreshes
  find a domain controller by DNS and site. A `domain_controller` already in `lgp.toml`
  (an earlier join's, or set by hand) is now a preferred domain controller, not a pin:
  a refresh, the change watch and `lgp leave -U` try it first, and use the one
  discovery finds when it does not answer `adcli info` within `network_timeout_secs`
  or its LDAP read fails. The refresh that finds it failing takes at most that one
  attempt longer (20 seconds by default when it answers nothing; 50 when only its LDAP
  fails, which waits for the LDAP limit, `network_timeout_secs` plus 10 seconds). The
  failure is then remembered in `/run/lgp/preferred-dc.json` for an hour, so later
  refreshes and the change watch do not ask it again, and once a failure is recorded,
  a logon does not ask it again (the first logon before any record does). A refresh
  warns once when it starts failing, naming both, and once when it answers again; the
  change watch logs it at debug only. When `/run/lgp` cannot be written, every refresh
  that falls back warns, saying why the failure cannot be recorded.
  `lgp leave -U` deletes through the preferred domain controller when it answers, and
  lets adcli find a writable one when the delete through it fails because of that
  domain controller (adcli's exit code 4, such as a read-only domain controller's
  referral or a busy server; 5, no usable domain controller; or lgp's timeout),
  within the step's 120 seconds; any other failure, a refused login or permission
  error included, is not tried again, so a wrong password counts once toward
  lockout. Preference Files read
  a path on the domain name from the domain controller the refresh reads from.
  Computers joined with `--dc` need no change.
- **Putting files back after a failed policy write**: when a step fails, lgp puts back
  the files it was changing. It no longer restores set-uid, set-gid or sticky bits or
  group and other write permission, from those files or from the originals it saved, and
  a file another user owns (a user's environment variable file) comes back with that
  owner rather than recreated as root. What is put back comes from the
  same read that decides the write, and a link at a managed path is followed only when
  root made it.
  Only the files the failed step had already written are put back: one it never wrote
  keeps its mode, owner and inode. A file that cannot be written back is left as it is,
  never removed, and the error names it and where its earlier content was saved
  (`/var/lib/lgp/kept`); so is a new file it cannot remove. The backup of an original
  that a step restored is deleted only once the whole step succeeds: before, a later
  failure in the same step lost the original.
- **The .rpm installs on openSUSE**: zypper refused it on Leap 16 and Tumbleweed
  (nothing provides `authselect`; `krb5-workstation` and `openldap-clients` have other
  names there). Its dependencies now name both families' packages with rpm's rich
  dependencies (`(krb5-workstation or krb5-client)`, `(openldap-clients or
  openldap2-client)`, `(authselect or pam-config)`, oddjob only with authselect), so
  `zypper install ./lgp-<version>-1.x86_64.rpm` pulls in what `lgp join` installs on
  SUSE, and dnf on Rocky 8 and 9, AlmaLinux 10 and Fedora 45 pulls in the same packages
  as before.
- **SSH Server and sudo policies on openSUSE Tumbleweed and Leap 16**: these ship
  `sshd_config` and `sudoers` only in `/usr/etc`. The SSH Server policies failed
  ("/etc/ssh/sshd_config does not include /etc/ssh/sshd_config.d/*.conf") and wrote
  nothing, and sudo rules came with a false warning that sudo ignores them. lgp now reads
  the file the program reads (`/etc`'s, else `/usr/etc`'s); the vendor files include
  `/etc/ssh/sshd_config.d` and `/etc/sudoers.d`, so the policies apply.
- **`lgp join` on Arch Linux stopped at `pacman -S ... adcli`** ("target not found"):
  adcli is not in Arch's repositories, only in the AUR, and `pacman -S` refuses it even
  when it is installed from there. Join now leaves out the packages already installed
  (`pacman -Q`), takes an adcli from the AUR or built by hand, and without one stops
  before pacman runs, naming https://aur.archlinux.org/packages/adcli.
- **Time servers on openSUSE Tumbleweed and Leap 16**: chronyd reads
  `/usr/etc/chrony.conf` there (there is no `/etc/chrony.conf`), so lgp found no chrony,
  warned "neither chrony nor systemd-timesyncd is installed" and set no time servers.
  lgp now finds the vendor file, writes its servers to `/etc/chrony.d/lgp.conf`, and,
  when the distribution's servers are to go, writes a copy of
  `/usr/etc/chrony.d/pool.conf` with its pool commented out as
  `/etc/chrony.d/pool.conf`, which chrony reads instead; nothing below `/usr` is written,
  and leave deletes both.
- **Trusted Root Certificates on SUSE and Arch**: the policy was "Not applicable" there
  ("no supported system trust store"), so neither GPO roots nor the AD enterprise roots
  were trusted. lgp now writes `/etc/pki/trust/anchors/lgp-<sha1>.pem` and runs
  `update-ca-certificates` on SUSE, and `/etc/ca-certificates/trust-source/anchors/lgp-<sha1>.pem`
  with `update-ca-trust extract` on Arch.
- **The password quality hint on Arch Linux**: when pam_pwquality is not in the PAM
  password stack, `lgp result` said "install libpam-pwquality", Debian's package. Arch
  has neither the module nor the line, so the hint now says to install `libpwquality` and
  add `password requisite pam_pwquality.so retry=3` before `pam_unix.so` in
  `/etc/pam.d/system-auth`; other distributions without it are told to add
  `pam_pwquality.so` to the password stack.
- **`ksu`, `run0`, `run_init` and `vlock` are no logon**: on openSUSE Leap 16 and
  Tumbleweed their PAM files include `common-session`, so join added lgp's session
  hook to them, and `ksu <domain user>` or `run0 -u <domain user>` would have applied
  that user's policy and started their logon scripts (`su` and `sudo` do not). lgp's
  hook now ignores them, as it ignores su and sudo, and join leaves their files alone.
- **Password ages for new accounts on openSUSE Tumbleweed and Leap 16**: there is no
  `/etc/login.defs` there (shadow-utils reads `/usr/etc/login.defs`, then
  `/etc/login.defs.d`), and lgp reported *Maximum password age* as applied ("PASS_MAX_DAYS
  42 for new accounts") while it wrote nothing. lgp now writes `PASS_MAX_DAYS` and
  `PASS_MIN_DAYS` to `/etc/login.defs.d/60-lgp.defs` when there is no `/etc/login.defs`,
  and deletes the file when no GPO sets them; `UID_MIN`, `UID_MAX` and `PASS_WARN_AGE`
  are read from the vendor file. With neither file nor directory, the ages are reported
  skipped. When the administrator makes or deletes `/etc/login.defs` while a GPO sets
  the ages, they move to the file now in use: they leave the drop-in (left behind, they
  would override `/etc/login.defs`), which is deleted when nothing else is in it (lines
  the administrator added stay, with a warning when lgp had not recorded the file), and lgp records which file each saved line came
  from, so a revert puts back the administrator's own `PASS_MAX_DAYS` instead of deleting it.
- **A join run again after a failed one lost `sss` in `/etc/nsswitch.conf`**: the
  failed attempt had added it, so the retry left the file out of what it writes and
  put back the file from before the join (on Tumbleweed and Leap 16 it deleted the
  file it had written): no domain user was known. The retry now keeps the file;
  `lgp leave` still restores the one from before the first attempt.
- **`lgp join` and `lgp leave` no longer stop part way when their output's reader goes
  away**: with `lgp join ... | head`, or `ssh host sudo lgp join ...` (no terminal) whose
  connection closed during a join, the next progress line panicked ("failed printing to
  stdout: Broken pipe", exit 101), which could leave a join or leave half done (packages
  installed, keytab written, PAM or SSSD half configured). Both now drop the lines they
  cannot print and run to the end with their own exit code; for an interactive ssh
  session that drops (SIGHUP), see the entry below. A closed standard error no longer
  turns a command's exit code into 101 either: the `lgp: <message>` line is dropped and
  the command exits 1.
- **`lgp join` and `lgp leave` no longer stop part way when an interactive ssh session
  drops, and Ctrl-C no longer cuts a step in half**: the session's SIGHUP ended lgp where
  it was, which could leave a join half done (packages installed, keytab written, PAM or
  SSSD half configured). From their first change to the computer (for join, noting how
  PAM, NSS, SSSD and the keytab were in `join-before.json`, then the package install) to
  their end, the first refresh join starts included, both now ignore SIGHUP and run to
  the end, dropping what they cannot print. Over that span Ctrl-C (SIGINT) and SIGTERM
  let the step under way finish, which can take up to that step's time limit (the
  package install: up to 10 minutes for `apt-get update`, then 30 for the install;
  `adcli join`: 180 s; each `systemctl` call: 300 s, the stop of `lgp-scripts.service`
  35 minutes), and stop the command at the next
  stop point, with exit code 130 or 143 and a line saying what is left. Join stops
  between its steps from after the package install up to just before its first refresh:
  stopped there, the computer is joined and `lgp.service` runs the first refresh
  (if systemctl cannot start it, a warning names the error; otherwise `systemctl status
  lgp.service` shows how it went); stopped after its record is saved, `lgp leave` undoes the join; stopped
  before, only packages and `join-before.json` were written. Leave stops only once,
  before it puts back PAM, SSSD and join's files, and the command its line names (`lgp
  leave` with the `-U`, `--keep-policy` and `--password-stdin` given, #184 below) finishes it.
  With no stop point left (the first refresh, leave putting things back, a failed join's
  leave), lgp says it cannot stop now and exits with the command's own result. A second
  Ctrl-C changes nothing. The commands lgp runs never get the terminal's Ctrl-C (each
  runs in a process group of its own), and lgp does not pass it on during join and
  leave. While they wait with no step running (the password prompt, the wait for the
  refresh lock) Ctrl-C and a dropped terminal still end lgp at once; in its wait for the
  lock, join first says it changed nothing but the packages it installed and
  `join-before.json` ([docs/COMPATIBILITY.md, section 3](docs/COMPATIBILITY.md#3-command-line)).
- **`lgp join` asks for the password first, so a session that drops during the package
  install no longer ends the join at the prompt** (#185): join asked for it after the
  install and failed there with no terminal ("cannot read the password"), leaving the
  packages installed and the computer not joined. It now asks before its first change,
  at the terminal or with `--password-stdin`; a dropped terminal after that does not stop
  join. A wrong domain or a domain controller that does not answer is now said after the
  password is typed.
- **A `systemctl` call that systemd did not finish could hold a refresh, `lgp join` or
  `lgp leave` for as long as systemd let it**, which can be without end
  (`TimeoutStartSec=infinity`, a stuck `daemon-reload`): every `systemctl` call lgp runs
  now has a time limit, 300 s unless
  [docs/COMPATIBILITY.md, section 3](docs/COMPATIBILITY.md#3-command-line) names
  another. A call past it fails as any failed call. `lgp leave` waits up to 35 minutes
  for `lgp-scripts.service` to stop (its shutdown scripts may take the unit's 15), and
  keeps `/var/lib/lgp/scripts` if it has not stopped by then.
- **After a Ctrl-C, `lgp leave` said to run plain `lgp leave` again, dropping `-U` and
  `--keep-policy`** (#184): run as said, the second leave never deleted the computer
  account `-U` asked for, and then removed `lgp.toml`, so no later `lgp leave -U` could;
  with `--keep-policy` it reverted the Group Policy that was to be kept. The stop line now
  names the command that finishes the leave, with the `-U`, `--keep-policy` and
  `--password-stdin` given. A join stopped after `adcli join` now names the computer
  account it left in the domain and how to delete it. As before the change above, a bad
  `--computer-name`, a `join-before.json` that does not read and, with `--no-install`, a
  missing program are refused before the password prompt.
- **A refresh that could not read the domain undid every domain GPO when the saved result
  was unreadable**: a refresh took an unreadable saved result in `/var/lib/lgp/rsop/` for
  no result. That covers a damaged one, and one a newer lgp wrote (a higher
  `schema_version`, after a downgrade). Offline, that left it no cached GPOs to apply
  again, so the extensions reverted everything those GPOs had set. On a joined computer,
  such a refresh now stops before any extension runs and changes nothing. The error gives
  why the domain could not be read and names the file. A refresh with the domain
  reachable replaces the file, as before; for a newer one, upgrading lgp works too. A user
  refresh builds on the computer's result (loopback processing, slow link settings, the
  computer for item-level targeting). It now stops on an unreadable computer result,
  online too, and names `sudo lgp update`, which replaces it. The daemon names newer
  results once at start. Online, and on a computer not joined to a domain, an unreadable
  result is still treated as absent and replaced. See
  [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md#5-files-and-paths), "Caches".
- **A failed reload of sshd was never tried again**: when `systemctl reload sshd` (or
  `ssh`) failed after the SSH Server extension changed its drop-in, the refresh failed,
  but the next refresh found the files already in place and did not reload, and nor did
  `lgp leave`, so sshd kept running the old settings while the files and `lgp result`
  said the new ones applied. lgp now records the failed reload and tries it again at
  every refresh and at `lgp leave` until it succeeds, as it does for journald, the time
  service and automatic updates (`lgp leave` names it while it is owed). With neither
  `sshd` nor `ssh` active the record is dropped: sshd reads the files when it starts.
  Each retry first checks the configuration with `sshd -t`, since `sshd_config` may have
  been edited since lgp wrote its drop-in: a configuration `sshd -t` rejects is never
  loaded, and the reload stays owed until it passes.
- **`lgp result --user <name> --html` contradicted itself when the computer's saved
  result was corrupt**: the report listed `machine.json` under Errors and also said, in
  the computer's place, "No policy has been applied yet". The computer section now says
  the saved result could not be read, shows the error and links to Errors. With no
  computer result saved, the note is unchanged; the plain-text `lgp result --user` output
  is unchanged too.
- **SELinux mode after a restart and a hand edit of lgp's line** (#44): with SELinux mode
  set to Permissive on a computer whose `/etc/selinux/config` says enforcing, a restart
  (which starts SELinux permissive, from lgp's line), then an edit by hand of lgp's line
  back to enforcing, lgp took that permissive start for the mode before lgp. Unlinking
  the policy in the same boot then left SELinux permissive while the config it put back
  says enforcing, or, with the policy switched to Enforcing first, ran `setenforce 0`
  against it. When a refresh finds lgp's line in force in a config not changed since the
  boot began (its change time is before the boot time in `/proc/stat`), lgp now notes
  that this boot started from its line, and a later hand edit in the same boot no longer
  hides it: the unlink leaves SELinux in the mode the restored line names. lgp's daemon
  refreshes at boot, so this covers an edit made after that refresh; an edit made before
  any refresh in the boot is judged by the file as it is, as before.
- **Changed user environment variables made lgp take its own helper for a logon**:
  after writing a user's variable file, lgp reloaded the user's systemd manager with
  `systemctl --user -M <uid>@`, which systemd runs through a bridge started with PAM
  service `login`. lgp's session hook took that for a logon of the user: it waited 15 s
  for the refresh lock (so every logon and background user refresh that changed the
  file took 15 s longer), started the user's logon scripts again, and when the bridge
  ended the daemon ran the user's logoff work while they were still logged on. lgp now
  runs `systemctl --user` with the user's ids through `setpriv`, which opens no PAM
  session. Found in the multi-day soak (docs/LAB.md, "Soak") on Ubuntu 24.04 and Rocky 9.
- **The service's journal on RHEL-family systems was mostly SASL debug lines**: the
  `adcli` and `ldapsearch` that lgp runs at every refresh and change-watch check log
  each GSSAPI step ("GSSAPI client step 1") at debug priority through cyrus-sasl,
  448 of the 455 lines an hour in `journalctl -u lgp` on Rocky 9. `lgp.service`
  now stores info and above (`LogLevelMax=info`); lgp's own lines, debug output
  included, are stored at info as before.
- **The change watch's warning blamed a refused ticket when kinit had failed**: with the
  clock off and no ticket to reuse, every check's kinit failed with "Clock skew too great
  while getting initial credentials", and the warning for checks that keep failing said
  "the domain controller refused the watch's ticket", though no ticket was ever got. It
  now says "the watch could not get a ticket: the clock differs from the domain
  controller's" (or only that no ticket was got, for another kinit error), and names a
  refused ticket only when the last check had one; with several domain controllers, the
  last check's cause is named. Retries are unchanged.
- **A GPO copied while SYSVOL replication was behind is downloaded again** (several
  domain controllers): when the domain controller's `gpt.ini` had another version than
  its AD object (DFS-R not caught up yet), lgp applied that copy, as Windows does, but
  cached it under the AD version, so later refreshes kept applying the old settings
  until the GPO was edited again or `lgp update --force` ran. The copy is now downloaded
  again at each refresh until both versions agree; the warning says so. When that
  download cannot reach SYSVOL (no connection, a network status such as
  `NT_STATUS_IO_TIMEOUT`, or no answer in time), the cached copy is applied and the
  refresh stays online as it did before, but the run counts as failed: the reason is in
  the refresh's errors (`lgp result`), `lgp update` exits 1 and `Invoke-LgpUpdate.ps1`
  reports `Failed` for that computer, although its policy was applied. Any other failure
  (a refused logon, an access denied, a GPO folder deleted, a Kerberos failure) takes the
  refresh offline, as before. The cached copy stays in place until the new one replaces
  it, and one left aside by an interrupted download is put back.
- **The change watch reads from another domain controller when the last refresh's is
  away** (several domain controllers): it read only from the domain controller of the
  last computer refresh, so after that one stopped every check failed, and changes went
  unseen until the next regular refresh (up to two hours). It now reads from the domain
  controller a new discovery finds, with the refresh's site, until the next computer
  refresh, and says so once in the journal.
- **GPOs of another domain of the forest apply** (a child domain's computer, with a GPO
  of the parent domain linked to its OU, or a site's GPO kept in the forest root): lgp
  read them from its own domain's controller, which only refers to the other domain
  (LDAP "Referral (10)"), so the whole refresh went offline. lgp now reads such a GPO,
  and downloads its SYSVOL folder, from a domain controller of the GPO's domain, found
  once for each connection (the change watch's polls keep it). That domain must be one
  of the forest's, as its crossRef in the configuration's Partitions container names it
  (read once for each connection); a link to a GPO in any other DN is ignored with a
  warning (once for each connection), since whoever may link GPOs to an OU writes it.
  The own domain's name need not be a DNS name (a legacy `DC=corp_x`). Such a GPO is keyed by its
  domain and GUID (cached in `/var/cache/lgp/gpo/{GUID}@DOMAIN`), so the forest root's
  Default Domain Policy linked to a site no longer hides the child domain's own (every
  domain has one of the same GUID); the own domain's GPOs keep their folders. When no
  domain controller of that domain answers, the refresh fails and runs offline on the
  cached GPOs, as Windows stops its processing then.
- **A domain controller that answers nothing no longer stops lgp from finding another**
  (several domain controllers): `adcli info` waited about two minutes for a TCP
  connection to the site's domain controller when it was stopped behind a router or a
  firewall dropped its packets, and lgp gave up after 30 seconds, so the refresh went
  offline although another domain controller was up. lgp now gives `adcli` a connect
  timeout (libldap's `LDAPNETWORK_TIMEOUT`) of a quarter of `network_timeout_secs`,
  2 to 10 seconds (5 at the default 20); the lab found the other domain controller in
  about 10 seconds. The domain is now passed to `adcli info` after `--`, and adcli must
  answer for that domain.
- **A failed read of a domain controller's rootDSE named nothing**: the error said
  "LDAP search of  on dc02... failed"; it now says "LDAP search of the rootDSE on
  dc02... failed". Seen in the two-DC Samba lab with the other DC stopped.
- **Any local user could stop every policy refresh**: the refresh lock `/run/lgp.lock`
  was made readable by all (0644), and `flock` needs only a file opened for reading, so
  a user who held the lock (`flock /run/lgp.lock sleep infinity`) made the service's
  computer refreshes and `lgp update` wait for ever and logons give up on user policy.
  The lock is now `/run/lgp-refresh.lock`, root's alone (0600), and never deleted or
  replaced, so every lgp locks the same file. The old `/run/lgp.lock` is still taken
  after it, so an older lgp's daemon running during the upgrade and the new lgp never
  refresh at once (the wait is logged with the older lgp's pid); a lock on it is ignored
  unless `/proc/locks` lists an older lgp running as root as its holder (a user who
  opened it before the upgrade, also one who then started a set-uid program, or a holder
  the kernel does not list on two checks in a row), and it is made 0600. Checked on Rocky 9
  with SELinux enforcing: the logon hook (ssh, console, GDM) makes and takes the new lock
  on a fresh boot before the daemon, and waits for an older lgp during an upgrade. That is
  for a domain user under the default `semanage login` mapping (`unconfined_t`); users
  mapped to `user_u` or `staff_u` are untested ([LAB.md, SELinux](docs/LAB.md#selinux-rocky-9)).
- **Any local user could make a refresh run out of memory**: lgp read the files it
  manages whole, and the user's own environment file
  (`/etc/lgp/user-environment/<uid>.sh`, User Configuration > Preferences > Environment)
  was read twice per user refresh with no size check, so `truncate -s 1G` on it made
  root's refresh take 2.1 GB. A managed file is now read through one descriptor: a regular
  file of at most 16 MiB, never from a fifo; anything else fails that file's extension
  with an error and changes nothing. A symlink root put there is followed and replaced by
  the file, as before (Fedora's `/etc/issue -> ../usr/lib/issue`).
- **`lgp admx --out link/` wrote the templates through the symlink** (issue #46): with
  a trailing `/` or `/.` (as shell completion writes a symlink to a directory) the
  symlink was followed, and under sudo its owner chose where root wrote. A directory
  named with a trailing `/` or `/.` is now checked as the symlink it is and refused; the
  same goes for `lgp result --html link/./report.html`.
- **A GPO whose name in AD is not a GUID is refused** before anything is downloaded: its
  `cn` named the cache folder as it was, so a `/` and `..` in it made, filled and
  replaced folders outside `/var/cache/lgp/gpo` as root.
- **lgp's own file writes never write through their temporary file**: the temporary
  file next to a file lgp replaces (`.<name>.lgp-tmp`) was opened following a symlink
  and blocking on a fifo left under its name. It is now created new after whatever had
  its name is removed, and removed again when the write fails.
- **`lgp join` on a tarball install replaces `/usr/sbin/lgp` with a new file** instead of
  copying over it: the copy failed with "Text file busy" while the service ran the old
  binary, and a copy cut short left a broken one.
- **`lgp leave` on SUSE turns off what join turned on in pam-config** (`pam-config -d
  --sss --mkhomedir`, only for what was off before join); it left pam_sss in PAM.
- **`lgp join` on Tumbleweed and Leap 16 adds `sss` to NSS**: these ship
  `/usr/etc/nsswitch.conf` and no `/etc/nsswitch.conf`, and join edited only the latter,
  so domain users did not resolve. Join now writes `/etc/nsswitch.conf` from the vendor
  file with `sss`, and leave deletes it. `pam-config` is now one of the packages join installs on SUSE.
- **Automatic Updates, a failing timer reload blocked turning updates off or on** (RHEL
  family, a regression in 0.1.0-alpha.8): since a failed `systemctl daemon-reload` or
  `systemctl try-restart dnf-automatic.timer` is retried at each refresh, the refresh
  stopped at that failure before enabling or disabling the timer, so while it kept
  failing, *Off* never ran `systemctl disable --now dnf-automatic.timer` (dnf-automatic
  kept installing updates the policy turned off), a first apply never enabled the timer,
  and removing the policy never put the timer back as it was. The timer is now enabled or
  disabled whatever the reload did, the failure is still retried and reported Error until
  it succeeds, and a timer being disabled is no longer restarted first.
- **`lgp leave` forgot a timer or service that did not restart**: when leave's revert
  removed lgp's update timer drop-in, time server file or journald drop-in and the
  restart that makes systemd or the service read it again failed (`systemctl try-restart
  apt-daily-upgrade.timer`, `dnf-automatic.timer` or the time service, `systemctl
  restart systemd-journald`), leave still deleted `/var/lib/lgp/state.json` and
  `/etc/lgp/lgp.toml`, so the timer kept lgp's run time (the time service lgp's servers,
  journald lgp's limits) until a reboot and a second `lgp leave` could not retry it.
  Leave now keeps both, names the failed restart in its "policy was not fully reverted"
  list with what else that extension still holds, and the next `lgp leave` tries it
  again. A unit that is not there or masked has nothing to restart, so its failed
  restart no longer counts, at leave or at a refresh. State saved by earlier versions is
  still read.
- **Invoke-LgpUpdate.ps1 -Computer with an empty list**: `-Computer @()` (from an empty
  CSV, say) refreshed nothing, printed nothing and exited 0, so a scheduled task looked
  successful. It now gives what `-Computer ''` and `-Computer $null` give: one `Skipped` row
  with a blank `Computer`, and exit code 1. It never refreshes the whole OU.
  `docs/COMPATIBILITY.md` now lists the script's output properties in order and its exit
  codes in a table, and `Test-InvokeLgpUpdate.ps1` holds a golden list of the parameter
  sets, parameters, output properties and `Status` values, so a rename fails it (under
  PowerShell 7 and Windows PowerShell 5.1).
- **`lgp result --all-users --json` is a usage error (exit 2)**, as documented: the
  parser waived `--all-users`' need for `--html` because `--html` conflicts with
  `--json`, so the command printed the computer's JSON and exited 0, leaving out the
  users it was asked for. `--all-users` has no JSON form; read each user's result with
  `lgp result --user <USER> --json`.
- **`lgp result --json | head -1` no longer panics**: when the reader closed the pipe,
  lgp printed "failed printing to stdout: Broken pipe" and exited 101. `lgp result`,
  `update`, `admx` and `policies` now stop printing quietly and exit with the command's
  own code.
- **Password ages on Fedora 45 (shadow-utils 4.20)**: its `chage` has no `-m` and keeps no
  minimum password age, so with *Apply password age policy to existing local accounts*
  enabled every refresh failed with an ERROR on `chage -m 1 -M 60 <user>` (the Default
  Domain Policy's minimum age of 1 day is enough), and the maximum age never reached
  existing accounts either. lgp now asks `chage --help` when a minimum is set: where `-m`
  is missing, *Minimum password age* is reported as skipped ("this system keeps no
  minimum password age"), `PASS_MIN_DAYS` is not written, a minimum lgp recorded earlier
  is forgotten instead of put back, and the maximum applies as before. Found in the
  distribution lab (row 53).
- **Automatic updates on Fedora 41 and later (dnf5)**: Fedora ships no dnf-automatic
  package and no `/etc/dnf/automatic.conf` any more, so *Automatic updates* warned
  "dnf-automatic is not installed" and changed nothing even with dnf5's plugin
  installed (`dnf install dnf-automatic` installs `dnf5-plugin-automatic`). lgp now
  recognises `dnf5-plugin-automatic`: it writes the same `[commands]` keys to its own
  drop-in `/etc/dnf/automatic.conf.d/60-lgp.conf`, the run time to
  `/etc/systemd/system/dnf5-automatic.timer.d/60-lgp.conf`, and enables, disables and
  re-arms `dnf5-automatic.timer` (`dnf-automatic.timer` is only an alias there, which
  `systemctl enable` refuses) by the same rules as `dnf-automatic.timer`; unlinking
  removes both drop-ins and puts the timer back as it was. Found in the distribution lab
  (rows 91-93).
- **An extension's record in `state.json` that does not read is no longer taken for an
  empty one.** lgp read such a record (written by a newer lgp, or damaged) as "nothing to
  undo", so the next refresh or `lgp leave` could forget packages lgp installed, services
  and kernel parameters to put back, and the like. That extension now fails with an
  error in `lgp result` naming the record, does nothing, and the record is kept in the
  file unchanged. The other extensions apply, except those that read that record too,
  which fail with it by design: Security Settings (Restricted Groups) with the Local
  Users and Groups preferences' record, Local Users and Groups and (offline) Local
  Account Security with the Security Settings record, Environment with the Environment
  preferences' variables, and Desktop (GNOME) for the computer and for users with each
  other's. `lgp join` and `lgp leave` stop before they change anything when join's own
  record does not read, and `lgp leave` when a Drive Maps record does not; `lgp leave`
  keeps `state.json` and `lgp.toml`, and names the record, while a record could not be
  read, whatever it holds. A damaged `join-before.json` stops `lgp join` instead of
  being measured again from what a failed attempt left.

## [0.1.0-alpha.8] - 2026-12-15

### Changed

- **`lgp result` exits 1 when no result is saved**, as `lgp result --html` does. It
  printed "No policy has been applied yet. Run `sudo lgp update`." and exited 0, also for
  `--user` and `--json`, so a script read success for a user never refreshed, and the hint
  named the computer. Text, `--json` and `--html` now give the same message on standard
  error and exit 1: for the computer "No policy has been applied yet. Run `sudo lgp
  update`.", for a user "no policy result is saved for user <name>: run `sudo lgp update
  --user <name>`, or log in as <name>". Upgrade note: a script that ran `lgp result` and
  relied on exit 0 before the first refresh now sees exit 1.

### Fixed

- **`lgp leave` after a failed `lgp join`**: a join that failed after configuring Kerberos
  and SSSD (the binary could not be installed, say) had already edited `/etc/hosts` and
  written `/etc/krb5.conf` and `/etc/sssd/sssd.conf`, but recorded nothing. The next join
  took those files as the computer's own, so `lgp leave` kept the FQDN on the host's
  `/etc/hosts` line and put back join's `krb5.conf` instead of the original. Join now
  saves its record (the files it manages with their backups, and the `/etc/hosts` line
  before it is written) as it goes, a later attempt keeps it, and leave restores the
  files as they were before the first attempt.
- **`lgp leave` kept `/etc/krb5.keytab` and SSSD after a failed `lgp join`**: join
  checked on every attempt whether `/etc/krb5.keytab` existed and SSSD was enabled. A
  join that failed after `adcli` wrote the keytab, or after it enabled SSSD, made the next
  attempt record both as the computer's own, so `lgp leave` kept the computer account's
  key in `/etc/krb5.keytab` and left SSSD enabled. Join now records them before `adcli`
  runs, a later attempt keeps that record, and leave removes the keytab and disables SSSD
  unless the computer had them before the first attempt.
- **SELinux mode after a restart and a policy change**: with SELinux mode set to
  Permissive on a computer whose `/etc/selinux/config` says enforcing, a restart (which
  starts SELinux permissive, from lgp's line), then the policy switched to Enforcing, lgp
  took that permissive start for the mode before lgp. Unlinking the policy in the same
  boot then ran `setenforce 0`, leaving SELinux permissive while the config it put back
  says enforcing (likewise `setenforce 1` against a config that says permissive). While
  lgp's own `SELINUX=` line is in force, the mode to put back is now the one the
  original line names, so the unlink leaves SELinux in that mode.
- **`lgp result --html <FILE> --user <name>` on a computer with no saved computer
  result** failed with "No policy has been applied yet. Run `sudo lgp update`." (exit 1),
  while `lgp result --user <name>` and `--json` showed the user's result (exit 0), or,
  with no user result either, named the user. One rule now holds for every form: `lgp
  result` requires the result it is about, the user's with `--user` and the computer's
  otherwise. With `--user`, the HTML report shows the user's result and, in place of the
  computer's section, that no computer result is saved; an unreadable computer result
  is listed under Errors at the top instead of failing the command. Without `--user`
  (also with `--all-users`) the computer's result is still required.
- **`lgp admx --out <DIR>` refused through a symlink no longer leaves anything behind.**
  With `--out` naming a symlink to a directory, the run was refused but had already
  made `<lang>/` (`en-US/`) in the directory the symlink points to (as root, under
  sudo); with `<DIR>/<lang>` a symlink, it wrote `LinuxGP.admx` and then refused
  `LinuxGP.adml`, leaving half the templates. `--out` and the language folder are now
  each opened (or made) from the directory above, never through a symlink, and both
  targets are checked before anything is made or written: a refused run makes and
  writes nothing. `--lang` must be a folder name (no `..`).
- **`lgp result --html <FILE>` writes another user's writable file in a sticky
  directory**, as a plain write does. In a shared folder such as `/tmp` (mode 1777)
  holding a file another user owns and lets others write (mode 666), it failed with
  "Operation not permitted": its temp file was made, but the sticky directory refused
  the rename over the other user's file, and lgp fell back to writing in place only when
  it could not make the temp file. It now also does so when the rename is refused: the
  temp file is removed and the file truncated and written in place (opened without
  following a symlink, and refused unless it is a regular file). The same holds for
  `lgp admx --out`.
- **Automatic Updates, a failed timer restart**: when the policy's run time changed or
  the policy was removed and `systemctl daemon-reload` or `systemctl try-restart` of
  `dnf-automatic.timer` (or `apt-daily.timer`, `apt-daily-upgrade.timer`) failed, that
  refresh reported Error, but the next one ran no systemctl and reported OK, since the
  timer drop-in was already written or removed: the running timer kept lgp's old time
  until a reboot. The failure is now remembered and the reload and restart are tried
  again at each refresh, reported Error, until they succeed.
- **Change watch after a clock step**: when the computer's clock stepped (a time sync
  correcting it by an hour, say), the change watch kept reusing its ticket
  (`/var/lib/lgp/watch.ccache`, up to 10 hours) and every check failed with
  `Clock skew too great`, logged at debug level only, so GPO edits were not seen until
  the next regular refresh. A check whose reused ticket the domain refuses with a
  Kerberos error a new ticket cures (clock skew, ticket not yet valid or expired, an
  unusable ticket cache) now removes `watch.ccache`, gets a new ticket and checks again
  at once. A check that had no ticket to reuse is not retried: when its own kinit fails
  (the clock still wrong, say), it asks the domain controller once, not twice. Checks that
  keep failing for 3 intervals or 15 minutes, whichever is longer, are logged once as a
  warning with the cause, and the first check that works again once at info level.
- **Invoke-LgpUpdate.ps1, changed host key**: a computer whose SSH host key changed
  (re-created, say) was reported as `unknown host key: connect once with ssh, or use
  -AcceptNewHostKey`, also with `-AcceptNewHostKey`, which cannot help: it trusts new
  keys only. Its row now says `host key changed: check the computer (it may not be the
  one you expect), then remove the old key with ssh-keygen -R <host>`.
- **Invoke-LgpUpdate.ps1 -Computer**: a name that found no Linux computer in the OU (a
  typo, a computer in another OU, a Windows computer) was left out without a word, and
  the script exited 0, so it looked refreshed. It now gets its own row, `Skipped` with
  `not found in <OU> or not a Linux computer`. `-Computer` also takes a sAMAccountName
  (with or without its `$`). The script exits with code 1 when a computer was skipped
  or failed (0 when every one succeeded), also under `powershell -File`.
- **Invoke-LgpUpdate.ps1 -Computer with a blank name**: `-Computer ''` (a name from an
  empty CSV cell, say) was taken as no `-Computer` at all, and every Linux computer in
  the OU was refreshed, while `-Computer '', 'nothere'` gave the blank name its own row.
  A blank or whitespace name is now a name that finds no computer: a `Skipped` row
  (`not found in <OU> or not a Linux computer`), exit code 1, and nothing else
  refreshed.
- **Invoke-LgpUpdate.ps1 -Computer naming only missing computers**: besides their
  `Skipped` rows, the script warned `No Linux computer found in <OU>`, also when the OU
  has Linux computers, sending the admin to check operatingSystem attributes that were
  fine. That warning now comes only when the OU itself has no Linux computer; when only
  the names given are missing, their `Skipped` rows say so.
- **ssh with Kerberos to a computer with a short host name**: on cloud images
  (`/etc/hosts` maps the short host name to 127.0.1.1 or 127.0.0.1 without the domain)
  sshd refused every Kerberos login after `lgp join` ("No key table entry found matching
  host/<name>@"), because the name resolved to itself while the keytab holds the FQDN.
  `lgp join` now puts the FQDN first on the host's own `/etc/hosts` line and prints the
  line before and after; `lgp leave` puts it back byte for byte. sshd's
  `GSSAPIStrictAcceptorCheck` stays on. Computers joined by an earlier version: run
  `lgp leave` and `lgp join` again, or put the FQDN first on that line yourself.
- **Change watch, a GPO edited while the domain was away**: for a user whose last
  online read was a logon, an offline refresh of the user's policy meanwhile (a second
  logon, or the background user refresh) was taken for a new logon, so when the domain
  was back the watch took the edited directory as its starting point and never
  refreshed the user (the edit came with the regular refresh, 90 to 120 minutes later).
  The RSOP now keeps when its fingerprint was read online (`watch_read_at`), unchanged
  by offline refreshes, and the watch's starting point follows that: the edit is seen
  at the first check after the domain is back.
- **`lgp result --html <FILE> --all-users` writes the report when one user's saved
  result cannot be read** (a truncated file, or one from another lgp version). It
  failed on that file and wrote nothing, not even the computer's section. It now
  leaves that user out, lists the file and the reason under Errors at the top of the
  report, warns on standard error, and writes the computer and the other users (exit 0).
  An unreadable computer result still fails the command (with `--all-users`; see above
  for `--user`).
- **`lgp result --html <FILE>` can no longer be raced into replacing a device.** It
  checked the target by path and then renamed over it by path, so a user who controls
  a directory on the path could swap it for a symlink in between, and root's rename
  replaced a device elsewhere with the report. lgp now opens the target's directory
  once and checks, writes and renames in that open directory. The directory itself
  must not be a symlink (`lgp result --html /tmp/link/report.html`, with `link` a
  symlink, is refused; a symlink further up the path is followed as before).
- **`lgp admx --out <DIR>` no longer writes through a symlink or into a device or fifo.**
  It wrote `LinuxGP.admx` and `<lang>/LinuxGP.adml` with a plain write, so run with sudo
  a symlink planted at either name overwrote the file it pointed to, and a device or fifo
  there was written into. It now writes them as `lgp result --html` writes its report:
  each must be new or a regular file, which is replaced whole; anything else there is
  refused and left as it is. As there, the directory a file goes into must not itself
  be a symlink (`--out` naming a symlink to a directory is refused).
- **`lgp result --html <FILE>` writes where a plain write would.** It refused a writable
  file in a directory the user cannot write ("cannot create a file in <dir>: Permission
  denied"), and a legal file name over about 230 bytes ("File name too long"), because
  its temp file is made next to the target and its name grew with the target's. The temp
  name is now `.lgp-tmp.<pid>-<n>`, whatever the target's length, and when the directory
  does not let lgp create it but the target is a regular file lgp may write, the file is
  truncated and written in place (opened without following a symlink, and refused unless
  it is a regular file). A failure names the target as well as the directory. The same
  holds for `lgp admx --out`.
- *AppArmor and SELinux Mode*: after a restart, unlinking the SELinux mode policy (or
  `lgp leave`) no longer runs `setenforce` to the running mode lgp recorded before the
  restart. With SELINUX=enforcing in `/etc/selinux/config` and a `setenforce 0` by hand,
  an Enforcing policy, a restart and then an unlink left SELinux Permissive against its
  own config. lgp now keeps the boot id with the recorded running mode, drops a record
  from an earlier boot, and then returns SELinux to the mode the restored `SELINUX=` line
  names. A record from an older lgp without a boot id is dropped when SELinux already
  runs the mode of the restored line.
- *AppArmor and SELinux Mode*: a `SELINUX=` line changed by hand while the SELinux mode
  policy still applies no longer gets the warning "that line stays" in the refresh that
  replaces it. lgp sets its line again and reports one change naming the replaced line,
  which it puts back when the policy goes. A hand edit to the other mode's plain line
  (`SELINUX=enforcing` over lgp's `SELINUX=permissive`) is now told from lgp's own line
  by lgp's record, so it is treated as the admin's line instead of being reverted.
- *AppArmor and SELinux Mode*: a profile listed in *AppArmor profiles in complain mode*
  that is disabled (an entry in `/etc/apparmor.d/disable`, as `aa-disable` makes) is no
  longer reported as put in complain mode. `apparmor_parser` skips such a profile with
  exit 0, so it was not loaded at all. lgp now leaves it alone with a warning: no
  force-complain symlink, no reload, no record. A profile lgp put in complain mode and
  someone disabled since loses lgp's symlink without a reload, and the change says so
  instead of "the mode its file sets".
- **Automatic updates on the RHEL family**: setting the policy back to Not configured
  on a host whose `dnf-automatic.timer` was enabled before lgp removed lgp's run-time
  drop-in and reloaded systemd, but the running timer kept lgp's time until the next
  reboot. lgp now restarts the timer (`systemctl try-restart`) whenever it writes or
  removes its drop-in and the timer is enabled, as it already did for apt's timers.
- **Automatic updates on Debian derivatives** (LMDE): Install security updates and
  Install all updates installed nothing while `lgp result` said OK, because
  unattended-upgrade read `codename=${distro_codename}` as the derivative's (`faye` on
  LMDE 6), which matches no Debian archive. lgp now writes Debian's origins literally
  with the `DEBIAN_CODENAME` of os-release (`origin=Debian,codename=bookworm-security`).
  A Debian derivative without `DEBIAN_CODENAME` (Kali, Raspbian) gets a warning and
  *Automatic Updates* reported not applicable instead of OK; Download only still
  applies. Debian and Ubuntu themselves are unchanged.

## [0.1.0-alpha.7] - 2026-12-12

### Fixed

- *Trust the NTAuth store for smart-card logon (SSSD)*: an NTAuth store with no CA to
  trust (emptied, or every CA in it expired, not yet valid or refused) no longer removes
  `90-lgp-ntauth.conf`, which made SSSD trust its default database
  (`/etc/sssd/pki/sssd_auth_ca_db.pem`) again. lgp now keeps `pam_cert_db_path` on
  `/etc/sssd/pki/lgp-ntauth.pem`, writes that file with no certificate and warns that
  the store has no certificate to trust. SSSD then refuses smart-card logon, as Windows
  does with an empty NTAuth store. Password logon is not affected. Upgrade note: a host
  with the policy Enabled whose NTAuth store is empty, holds only CAs that are expired,
  not yet valid or refused, or has never been read from Active Directory (each read failed
  or the host was offline), used to stay on `sssd_auth_ca_db.pem`; from the first refresh
  after the upgrade it refuses smart-card logon until the store has a CA lgp accepts.
- **Automatic updates on Ubuntu derivatives** (Linux Mint, Pop!_OS): Install security
  updates and Install all updates installed nothing while `lgp result` said OK, because
  unattended-upgrade read the origins `${distro_id}:${distro_codename}` as the
  derivative's (`Linuxmint:wilma`), which match no Ubuntu archive. lgp now writes
  Ubuntu's origins literally with the `UBUNTU_CODENAME` of os-release
  (`Ubuntu:noble-security`, `UbuntuESMApps:noble-apps-security`,
  `UbuntuESM:noble-infra-security`, and for all updates `Ubuntu:noble` and
  `Ubuntu:noble-updates`). A derivative without `UBUNTU_CODENAME` gets a warning and
  the extension is reported not applicable. Ubuntu's and Debian's files are unchanged.
- **`lgp result --html <FILE>` no longer replaces what is not a regular file.** It wrote
  a temp file and renamed it over the target whatever it was, so `sudo lgp result --html
  /dev/null` turned /dev/null into a regular file, and `--html /dev/stdout` replaced the
  symlink. It now refuses a symlink, directory, device, fifo or socket at the target,
  leaves it as it is, and names `--html -` for standard output. A new file or an
  existing regular file is written as before.

## [0.1.0-alpha.6] - 2026-12-10

### Added

- **`lgp result --html <FILE>`**: the result of the last refresh as one self-contained
  HTML file to attach to a ticket, like `gpresult /h` (`-` writes it to stdout). It has
  the computer's section (name, time, DC, site, online or offline, the link to the DC,
  the change watch, applied and
  not-applied GPOs, each extension's status, changes, items and warnings, every setting
  with its winning GPO, the native Group Policy settings, the errors), plus one user's
  with `--user <name>` or every saved user's with `--all-users`. It is made from the
  saved results only (no refresh, no domain access), states the lgp version and when it
  was written, uses inline CSS only (no script, no remote resource), and marks errors
  and warnings with a word, not colour alone. Every text from the results is
  HTML-escaped. `--json` with `--html` is an error.
- **Slow link detection**, as on Windows. Each online refresh finds the interface that
  routes to the domain controller (`ip route get`) and reads its speed: sysfs, or `iw`
  for Wi-Fi. It does not time pings. A speed that cannot be read (VPN, virtual devices)
  counts as fast. lgp honours *Configure Group Policy slow link detection*
  (`GroupPolicyMinTransferRate`, default 500 kbps, 0 = off; the User Configuration
  policy sets the threshold for user refreshes; *Always treat WWAN connections as a slow
  link*). Over a slow link Software and both Scripts extensions are not run, so they
  keep what they applied before and nothing is reverted. *Allow processing across a slow
  network connection* in *Configure scripts policy processing* / *Configure software
  Installation policy processing* runs them anyway. Offline refreshes and `lgp leave`
  skip nothing. `lgp result` shows `Link to DC: <kbps> via <device> (fast|SLOW ...)`,
  and the RSOP JSON has `link`.
- New category **Linux > System** with three Computer Configuration policies, each
  reverted when unset and on `lgp leave`:
  - **Time servers**: up to four domain controllers of the domain, found with `adcli
    info` at each refresh (the one in the computer's site first), or a list of servers,
    for the time service in use. For domain controllers lgp allows a root distance of
    16 s (chrony `maxdistance 16`, timesyncd `RootDistanceMaxSec=16`), which a DC on its
    local clock needs; listed servers keep the defaults. chrony gets `lgp.sources` in its sourcedir (else
    `lgp.conf` in its confdir, else the servers appended to chrony.conf) and a reload;
    systemd-timesyncd gets `/etc/systemd/timesyncd.conf.d/60-lgp.conf` and a restart.
    The distribution's servers are turned off unless asked to stay: chrony's `pool` and
    `server` lines are commented out with `#lgp-off:` and restored byte for byte.
    When the policy is not configured, the Windows policy **Configure Windows NTP
    Client** applies: `NT5DS`/`AllSync` = the domain controllers, `NTP` = the hosts of
    `NtpServer` without their flags, `NoSync` = left alone.
  - **Automatic updates**: Off, Download only, Install security updates or Install
    all updates, a daily run time and an optional restart time. Debian and Ubuntu:
    `/etc/apt/apt.conf.d/52lgp-unattended-upgrades` (the origins replace those of
    50unattended-upgrades) and a drop-in for `apt-daily-upgrade.timer`; RHEL family:
    `/etc/dnf/automatic.conf` (restored byte for byte) and `dnf-automatic.timer` with a
    drop-in, enabled by lgp and disabled again only if lgp enabled it. "Off" also stops
    Ubuntu's default security updates. A missing unattended-upgrades or dnf-automatic
    is a warning naming the package.
  - **System journal (journald)**: storage, maximum disk use, space to keep free,
    retention, forwarding to syslog and compression, in
    `/etc/systemd/journald.conf.d/60-lgp.conf` with only the settings given.
- **Refreshing from Windows**, in place of GPMC's *Group Policy Update...*, which Linux
  computers do not answer. The daemon's **change watch** checks Active Directory every
  5 minutes, with the computer's ticket and read only, for a change to the GPOs of the
  computer and of each logged-on domain user (a GPO's version or flags, its WMI filter
  link, a link added, removed, enforced or disabled, Block Inheritance, a move to
  another OU): it compares a fingerprint of the SOM chain and the linked GPOs with the
  one the last refresh saved in the RSOP (`watch_fingerprint`), and on a difference
  refreshes that computer or user after a random wait of 0 to 120 seconds. A user's
  refresh goes through the background user refresh and gives way to a logon; a check
  that fails triggers nothing, and a change triggers one refresh even when that
  refresh cannot reach the domain. A check takes no refresh lock (it has its own ticket
  cache, `/var/lib/lgp/watch.ccache`, which `lgp leave` removes, and stops when a logon
  waits), reuses the computer's ticket while valid, reads from the domain controller
  and site of the last refresh, and finds a domain controller again every hour; after a logon, which reads with the user's own ticket, the first check sets
  the user's starting point (`watch_user_ticket` in the RSOP). New policy *Linux > Group Policy > Refresh when Group
  Policy changes* (Enabled: 1 to 1440 minutes; Disabled: off; Not Configured: 5
  minutes); *Turn off background refresh of Group Policy* turns it off too. `lgp
  result` shows `Change watch: every N minutes` or `off`. Security filtering and group
  membership are not watched. A check makes 4 LDAP searches for up to 49 OUs and 50
  GPOs (3 without a site): the account, the domain and its OUs in one, the site, the
  GPOs in one; plus 3 per logged-on user. Each further 50 OUs or GPOs add one search,
  each GPO linked from another domain one, and the hourly domain controller
  rediscovery a rootDSE read.
- `tools/windows/Invoke-LgpUpdate.ps1`, shipped in the release tarball: `-Gpo <name>`
  touches a GPO (the value `RefreshRequest` under
  `HKLM\Software\Policies\LinuxGP\GroupPolicy`, which no setting reads) so that every
  lgp computer it applies to refreshes at its next check; `-OU <dn> [-Computer <name>]`
  runs `sudo -n lgp update` (`-Force`: `--force`) over SSH with Kerberos (without
  delegating your ticket) on the OU's Linux computers, several at a time, and shows
  one result row per computer (an unknown host key fails unless `-AcceptNewHostKey`;
  a host name that is not plain is skipped; ssh is stopped after `-TimeoutSeconds`); `-WhatIf` lists what it
  would do. `tools/windows/Test-InvokeLgpUpdate.ps1` checks it
  without a domain.
- **AppArmor and SELinux mode** (Linux > Local Account Security), two policies that
  weaken security for a limited time and are undone exactly. *SELinux mode* (Enforcing
  or Permissive) runs `setenforce` and sets the `SELINUX=` line of
  `/etc/selinux/config`, marked by a comment. *AppArmor profiles in complain mode* puts
  each listed profile in complain mode with a symlink in
  `/etc/apparmor.d/force-complain` and `apparmor_parser -r -C`. When a policy goes, and
  on `lgp leave`, lgp puts the original line back byte for byte and returns SELinux to
  the mode it ran in before. It also removes only the symlinks it created and reloads
  those profiles with `apparmor_parser -r`. Each record is saved before its change. lgp never enables or disables SELinux or AppArmor and never
  writes `SELINUX=disabled`. Profile names with `/` or `..` are refused.
- **Trusted root certificates** (new extension "Trusted Root Certificates", run first so
  packages can come from a repository behind an internal CA). The roots of a GPO's
  Computer Configuration > Windows Settings > Security Settings > Public Key Policies >
  Trusted Root Certification Authorities (read from Registry.pol, merged across GPOs) and
  the enterprise roots published in Active Directory (`CN=Certification Authorities` in
  Public Key Services, trusted by default as on Windows; the new Linux policy
  *Trust the enterprise root CAs published in Active Directory* Disabled turns them off;
  offline the set read last stays) go to `/usr/local/share/ca-certificates/lgp/` with
  `update-ca-certificates` (Debian, Ubuntu) or `/etc/pki/ca-trust/source/anchors/lgp-*.pem`
  with `update-ca-trust extract` (RHEL family), the tool run only when the set changed.
  Each certificate must parse (`openssl x509`), be a CA (`basicConstraints CA:TRUE`) that
  is valid now, and for a GPO match the SHA-1 thumbprint it is stored under (`sha1sum`)
  and carry no *Certificate purposes* (the Linux trust store cannot limit a root to some
  purposes); one that fails is skipped with a warning naming the GPO and thumbprint. A
  failed `update-ca-certificates`/`update-ca-trust` is retried, and `lgp leave` keeps its
  state until it succeeds. Not applicable on SUSE and Arch.
  The new policy *Trust the NTAuth store for smart-card logon (SSSD)* writes the NTAuth
  store to `/etc/sssd/pki/lgp-ntauth.pem` and points SSSD's `pam_cert_db_path` at it
  (`/etc/sssd/conf.d/90-lgp-ntauth.conf`) unless the computer already sets it. `lgp
  result` lists each root with its subject, thumbprint and source; unlinking, Disabled
  and `lgp leave` remove them, and CA files lgp did not write are never touched.

### Changed

- After an upgrade, the computer and each logged-on domain user may refresh once at
  the first check: an RSOP saved by an older lgp has no fingerprint to compare with.

### Fixed

- A directory lgp made for several files (such as `/usr/local/share/ca-certificates/lgp`)
  is removed with the last of them, by `lgp leave`, unlinking or a policy change. Only
  the first file written into it recorded the directory, so it was left behind,
  empty, when that file was not the last to go. A directory that holds a file lgp did
  not write, or that was there before lgp, still stays.

## [0.1.0-alpha.5] - 2026-12-10

### Added

- **Security Settings**, first part: Account Policies for local accounts. lgp reads each
  applied GPO's security template (`Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf`,
  UTF-16LE or 8-bit) and merges it per setting, the GPO with precedence winning.
  Minimum password length and complexity go to pwquality (`minlen`, `minclass = 3`;
  the Linux policy "Password quality for local accounts" wins when enabled; `lgp result`
  says "written, but not enforced" where pam_pwquality is not in the PAM stack); maximum
  and minimum password age to `PASS_MAX_DAYS`/`PASS_MIN_DAYS` in `/etc/login.defs`
  (edited in place, the line in effect); password history to pam_pwhistory `remember`;
  the lockout threshold, reset time and duration to pam_faillock
  (`/etc/security/faillock.conf`), with the local administrators (`sudo` or `wheel`,
  `admin_group`) never locked unless the GPO allows Administrator lockout.
  PAM: on Debian and Ubuntu lgp's own pam-auth-update profiles `lgp-faillock`,
  `lgp-faillock-authfail`, `lgp-faillock-authsucc` (failures cleared only by a logon
  with the right password, not by cron's account checks) and `lgp-pwhistory`, enabled
  only while a GPO sets the policy; on RHEL, Rocky and Alma the `with-faillock` and
  `with-pwhistory` features of lgp's authselect profile, whose three authselect
  pam_faillock lines lgp guards while it has `with-faillock` on (other pam_faillock lines
  there are left alone and reported). Safety rails: pam_faillock never locks root and
  never counts domain users (`local_users_only`, also on every pam_faillock line); the
  PAM lines lgp writes are optional or guarded against a missing module. `lgp result`
  lists each setting with its value, what it became and its GPO; Windows-only settings
  are listed as not applicable on Linux.
- Linux policy **Apply password age policy to existing local accounts** (Local Account
  Security): only with it does the password age policy reach existing local accounts
  (`chage -M`/`-m`, local accounts with a password and a uid from `UID_MIN` to
  `UID_MAX`), and never an account whose password never expires or would expire within
  `PASS_WARN_AGE` days (`lgp result` counts and names them). Without it a Default Domain
  Policy changes only what new accounts get.
- `lgp-core::inf`: the security template parser and per-setting merge, which keeps
  every section (Restricted Groups and User Rights Assignment come next).
- The Debian package recommends `libpam-pwquality`.
- **Security Settings > Restricted Groups** (`[Group Membership]`). "Members of this
  group" sets a local group's members exactly (the GPO with precedence wins with its
  whole list); "This group is a member of" adds and removes nothing (additive across
  GPOs). Administrators is `sudo` or `wheel`, Users is `users`; SIDs are named by the
  domain (LDAP), accounts found through NSS; a group in Administrators gets the
  administrators' sudo rights in its own part of `/etc/sudoers.d/lgp-admins`. Safety
  rails: Administrators never loses its last local administrator who can log in with
  a password (not locked, expired or inactive, a shell from `/etc/shells`; "kept
  <user>: last local administrator"), or, with none such (a key-only cloud image),
  any local member who may log in; the same for Debian's `admin` group when sudoers
  names it; it is never left with no member and no sudo group; root is never removed;
  system accounts are never added or removed; nobody is removed from their primary
  group; a member lgp cannot resolve now (offline, a name NSS does not find) holds
  back the group's removals, and a SID the domain does not know is skipped with a
  warning; additions, then sudo rights, then removals, with the state saved around
  each. `lgp result` lists each group with its GPO, members, what was added and
  removed and who a rail kept.
- **User Administrative Templates** (User Configuration > Policies > Administrative
  Templates > Linux; regenerate or copy the new `admx/` files): Desktop (GNOME) >
  *Desktop wallpaper*, *Screen saver (blank the screen when idle)*, *Password protect
  the screen (lock screen)*, *Favorite applications*, *Network proxy (GNOME)*, *GNOME
  settings for the user (dconf)*; Environment > *User environment variables*. 38
  policies now.
- GNOME settings per user: a dconf database per user (key files in
  `/etc/lgp/dconf/lgp-user-<uid>.d`, compiled on their own with `dconf compile` into
  `/etc/dconf/db/lgp-user-<uid>`, so `dconf update` never sees them and a value dconf
  cannot parse fails that user's refresh only) and a dconf runtime profile
  `/run/dconf/user/<uid>`: the user's default profile with that database right above
  `system-db:local`, which it always lists (an empty `local` database is compiled when
  there is none; it and the dconf folders lgp made go with the last GNOME policy, also
  at `lgp leave`, unless the admin has put key files into `local.d`). Empty lists are
  written typed (`@as []`); an empty *Bypass the proxy for* box means GNOME's default
  `localhost, 127.0.0.0/8, ::1`. The computer's settings win: its locks structurally (dconf takes a
  locked key from the lowest database that locks it), and a key Computer Configuration
  sets or locks (`local.d`, `local.d/locks`) is left out of the user's database, with a
  warning naming it; when Computer Configuration changes, every user database is
  filtered again and every runtime profile rewritten. Keys are locked only when the
  policy says so. Users without user GNOME settings get no profile and no database. A
  uid's files are taken over by whoever has the uid now (rename, reused uid).
- *User environment variables* go to the user's variable file of Environment
  preferences (`/etc/lgp/user-environment/<uid>.sh`, same hooks, same user manager
  refresh); for a variable both set, the policy's value wins, with a warning, as on the
  computer side.
- **Background refresh of user policy**: the daemon refreshes user policy for each
  domain user (SSSD) with an open logind session every 90 minutes plus a random 0-30 per
  user, with the computer's credentials. Only uids SSSD resolves, that are not in
  `/etc/passwd` and that the system resolves to the same name; a failed lookup is
  tried again after 5 minutes, doubling up to an hour. One user's failure, even a
  crash, does not stop the others, and the thread is started again if it stops. A logon
  waiting for the refresh lock goes first: the background refresh gives way before it
  starts and between extensions, and is due again two minutes later. New computer policy Linux > Group Policy > *User Group Policy refresh interval*
  (Disabled: at logon only); when it is not configured, the Windows *Set Group Policy
  refresh interval for users* applies; *Turn off background refresh of Group Policy*
  stops it too. Preferences apply at that refresh too; drive maps already connected
  stay, new ones wait for the next logon.
- `lgp result --user <name>` lists the user templates and their winning GPOs; `lgp
  result` shows the user refresh interval; `lgp policies` names the configuration
  (Computer or User) and hive of each policy.
- When a user template stops applying, the next refresh for that user removes what it
  set (database, compiled file, runtime profile, variables); `lgp leave` does it for
  every user lgp holds something for.

### Changed

- **Local accounts now follow the domain's account policy.** Once upgraded, a joined
  machine applies the account policy of its GPOs (normally the Default Domain Policy:
  password history, minimum length and complexity, minimum password age, and account
  lockout if the domain sets it) to local accounts' password changes and logons, as
  Windows does; domain accounts keep following the domain. The maximum password age
  applies only to accounts created afterwards, unless the Linux policy **Apply
  password age policy to existing local accounts** is enabled. Unlinking the GPO, or
  `lgp leave`, puts everything back.
- Restricted Groups are reverted when they stop applying and on `lgp leave` (the
  members lgp removed come back, the ones it added go, each only if it is still the
  same account by uid and local or domain), where Windows leaves them in place. Where
  they set a group's members they win over the Local Users and Groups preference,
  whose items for that group are reported as overridden; a member "This group is a
  member of" adds is never removed by a preference item, and one a preference item
  adds too stays when Restricted Groups goes.
- `/etc/sudoers.d/lgp-admins` has one part for the preference and one for Restricted
  Groups, each changed and reverted on its own; the file is the preference's part,
  minus the groups an Administrators "Members of this group" list leaves out
  (commented out), plus Restricted Groups' part. A file written by an earlier version
  is the preference's part.
- Local Users and Groups: a member named `name@domain` is a domain member.
- Security settings are reverted when their GPO stops applying and on `lgp leave`
  (login.defs lines, each account's password ages, PAM profiles and features,
  authselect's pam_faillock lines, `faillock.conf`, `pwhistory.conf`), where Windows
  leaves most of them in place.
- `lgp leave` takes the refresh lock, stops `lgp.service`, then reverts, and keeps the
  lock until lgp's PAM hook is gone (a refresh waiting for the lock could write policy
  back after the revert).
- The user's variable file is written by the new Environment (user) CSE, after
  Environment preferences; a file lgp 0.1.0-alpha.4 recorded under the preferences'
  CSE is taken over, with the variables it lists (so the ones that are gone are unset
  in the user's systemd manager).
- dconf keys in *GNOME settings (dconf)* with `[`, `]`, `=`, `#`, a control character or
  an empty path segment, and values that cannot be GVariant text (a control character,
  an unclosed quote, unmatched brackets), are ignored with a warning (they would break
  the key file, or `dconf update` for every database).

### Fixed

- An enum value in Registry.pol that is none of the policy's choices (such as one with
  a newline) is no longer written as is: the default choice applies (SSH *Permit root
  login*, firewall default policy), or, for the user GNOME policies, the setting is
  skipped with a warning.

## [0.1.0-alpha.4] - 2026-12-10

### Added

- Group Policy Preferences, first type: **Local Users and Groups** (Computer
  Configuration > Preferences > Control Panel Settings), read from each applied GPO's
  `Machine/Preferences/Groups/Groups.xml` (UTF-8 with or without BOM, or UTF-16).
  Users: create (password locked; GPO passwords are ignored with a warning, MS14-025),
  full name and description, disabled, account expiry, password never expires, rename,
  delete. Groups: create, rename, delete, add and remove members (local or domain users,
  written as NSS spells them), delete all member users/groups. Administrators
  (S-1-5-32-544) is `sudo` or `wheel`, Users (S-1-5-32-545) is `users`; a group added
  to Administrators gets the administrators' sudo rights in `/etc/sudoers.d/lgp-admins`,
  since Linux groups cannot contain groups (checked with `visudo` before it is moved
  into place). Safety rails: root and system accounts are never changed, renamed or
  deleted; root is never removed from a group; primary groups, system groups, groups
  sudoers names and the admin group are never deleted or renamed; the admin group is
  never emptied, by removals or by deleting or disabling its last member; members are added before
  any are removed; a domain member is never matched to a local account; an item with a
  member that cannot be resolved changes nothing. Deleted users keep their home
  directory.
- Item-level targeting for preferences: computer name, security group (AD token SIDs),
  user, OU, site, IP range, file/folder exists, environment variable, "Apply once and
  do not reapply", AND/OR/NOT and collections. Operating System targets are false; any
  other targeting item keeps the item from applying, with a warning. Facts lgp does
  not know (no SID, no token yet) are neither true nor false: such an item is neither
  applied nor removed.
- Preference items processed like Windows: GPO link order, then file order (the last
  item wins); "Remove this item when it is no longer applied" reverts exactly what the
  item changed when it stops applying; items without it stay (tattooed), and
  `lgp leave` reverts only the former. Nothing is removed for a GPO that could not be
  read or, offline, is not in the cache; an item retargeted to another group or
  account reverts its old target first; a removal that fails or is refused is kept and
  retried at every refresh, and `lgp leave` names it and why.
- `lgp result` lists each preference item: applied, skipped (with the reason), failed
  or removed. User-scope Local Users and Groups items are listed as not supported yet.
- Preferences: **Drive Maps** (User Configuration). At the user's logon the PAM session
  hook mounts each share with `mount.cifs` and the user's own Kerberos ticket
  (`sec=krb5,cruid=<uid>`, the user's uid/gid, files 0600, folders 0700, `vers=3`,
  `nosuid,nodev`) at `/media/<user>/<label, letter or share>`, with a link in the home
  folder (`~/H`, `~/Home Drive`; none for "Hide this drive"). The drives are unmounted
  when the user has no session left (lgp records each logon's logind session; when
  logind cannot be read they stay), and with the link when the item is removed
  (removePolicy) or deleted; `lgp leave` disconnects every drive and removes the links,
  tattooed items' too. `mount.cifs`, `umount` and `klist` run with a clean environment;
  a mount the user stacks on a share is unmounted first. A logon without a ticket (SSH with a key) skips them with
  that reason. Passwords in the GPO are ignored with a warning (MS14-025). lgp never
  mounts over a folder that is not empty or a mount it did not make, never writes
  through an existing file or link in the home folder, and refuses paths with commas,
  line breaks or `..`. `lgp join` and the packages now install `cifs-utils`.
- Preferences: **Scheduled Tasks** (Computer Configuration): Task and Immediate Task
  (Windows 7 and Windows XP formats) become systemd units
  `lgp-task-<name>-<hash>.service` with a `.timer` (one time, daily, weekly, monthly,
  monthly day-of-week, random delay, run when missed, synchronized across time zones)
  and a `-boot.timer` (at startup), checked with `systemd-analyze verify`; start and end
  dates become `ExecCondition=`. Tasks are keyed by name: of same-named tasks the one
  with precedence wins. A task lgp does not apply stops its earlier schedule; root tasks
  refuse programs and start folders others can change; local accounts come from
  `/etc/passwd` only; `lgp leave` removes every lgp task unit. Programs run as root, a DynamicUser (LOCAL
  SERVICE, NETWORK SERVICE) or the task's user, with their arguments split as on Windows
  and passed as an argv; the time limit, Enabled, run-on-demand and delete-when-expired
  settings are honoured. Immediate tasks run once per version of the item. Windows
  programs, other action types and triggers lgp cannot map (at log on, events, idle,
  session changes, every N days or weeks) are skipped with a warning. User-scope tasks
  are listed as not supported yet.
- Preference variables (`%LogonUser%`, `%ComputerName%`, `%UserProfile%`,
  `%ProgramData%`, `%DesktopDir%`, ...): one map, shared by every preference type, and
  the mapping of Windows paths without a drive letter to Linux paths. `%Temp%` is known
  in user scope only (`/tmp` is anyone's, so root tasks and computer file items never
  use it); `%SystemDrive%` and other Windows folders are not mapped; `%%` is a literal `%`.
- Logoff work (logoff scripts, disconnecting drives) is done by the lgp daemon when the
  PAM hook cannot read lgp's files at logoff: on RHEL-family systems with SELinux
  enforcing, sshd runs the hook in `sshd_t`. There logoff scripts run right after the
  session ends instead of inside it. Each session's logoff work runs once.
- Preferences: **Environment** (Computer and User Configuration). System variables go
  where the Environment policy writes its own (pam_env, environment.d, profile.d,
  systemd), and the policy wins for a variable both set. User variables are written at
  logon for login shells and the user's systemd manager; a user `PATH` is appended to
  the system one. Create, Replace, Update, Delete; partial items add or remove one
  element of a list such as `PATH`; `%NAME%` references expand.
- Preferences: **Files** (copied from an SMB share with the computer's Kerberos ticket,
  wildcard sources, Read-only, Delete with wildcards), **Folders** (create, attributes,
  delete with GPMC's options) and **Shortcuts** (freedesktop `.desktop` launchers for
  file and URL targets; shell objects are skipped), in Computer and User Configuration,
  user items running as the user. Targets must be absolute Linux paths after variable
  expansion (`%ProgramData%` is `/var/lib`, `%DesktopDir%` the user's XDG desktop,
  `%StartMenuDir%` the application menu; Windows folders are not mapped). Safety rails:
  never under `/proc`, `/sys`, `/dev`,
  `/run`, `/boot`, `/etc/sudoers.d`, `/etc/pam.d` or lgp's own folders, never the
  account and sudoers files or the SSH server configuration, never deleting `/` or a
  folder directly in it; symbolic links are resolved before the checks and never
  followed while writing; writes are atomic; removing an item restores a file it
  replaced from a backup.
- `lgp leave` also removes the variables that tattooed Environment preference items
  set, since they live only in lgp's own files.
- Preference file safety: in Computer Configuration lgp follows only symbolic links root
  owns and changes files only in folders no other user can write to (elsewhere it only
  creates new ones); the deny-list also covers the Kerberos keytab and configuration,
  `/etc/security`, `/etc/cron*`, `/etc/systemd`, `/etc/sssd`, `/etc/selinux`,
  `/etc/apparmor*`, `/root`, `/usr` (not `/usr/local`), `/var/spool/cron`, `/lib*`,
  `/bin` and `/sbin`. User Configuration switches only the file-system credentials, so
  users cannot signal lgp; reads are bounded and operations time out after 30 s. User
  environment files are owned by the user (0600) and read only by them. `LD_*`,
  `BASH_ENV` and similar variables are refused as system variables.
- User environment variables reach the user's already running systemd manager at the
  first logon (`daemon-reload` re-runs its environment generators). A partial element
  is never added twice. A preference removal whose folder was replaced since ends with
  a warning instead of being retried forever.

### Changed

- The Environment policy's systemd user-manager file is now
  `/etc/environment.d/99-lgp.conf` (was `90-lgp.conf`, removed on upgrade): on Ubuntu,
  `99-environment.conf` (`/etc/environment`) sorted after it and its `PATH` replaced
  lgp's.
- The RSoP keeps the computer's and user's token SIDs, so an offline refresh can still
  evaluate item-level targeting.
- smbclient downloads (SYSVOL and preference Files) require Kerberos and SMB signing;
  there is no fallback to `-k` any more (Samba 4.15 or later is needed).

### Fixed

- Computers joined by an earlier lgp get this version's PAM setup on upgrade, without
  `lgp leave` and `lgp join`: when the daemon starts (the packages restart it after an
  upgrade) it adds the pam_env line for the Environment policy to the Debian PAM profile
  (then runs `pam-auth-update --package`) or to the authselect `custom/lgp` profile (then
  runs `authselect apply-changes`), and creates `/etc/lgp/environment` when it is missing.
- `lgp leave` after a join that only succeeded on a second attempt left SSSD in PAM and
  NSS on Debian and Ubuntu: the first attempt had installed the SSSD packages (which turn
  `sss` on themselves) before failing, and the retry recorded that as the computer's own
  setup. Join now keeps the record from before the first attempt until a join succeeds.
- `lgp join -U DOMAIN\user` (and `lgp leave -U`) failed with "not found in Kerberos
  database": the `DOMAIN\` prefix is now dropped, like Windows does.
- On SELinux systems (RHEL, Rocky), files lgp writes keep their SELinux label: a replaced
  file keeps the label it had, and a new one gets the label the policy names for its path.
  `/etc/krb5.conf` used to become `etc_t` instead of `krb5_conf_t`, and SSSD was denied on it.

## [0.1.0-alpha.3] - 2026-12-08

### Added

- `.deb` and `.rpm` packages for x86_64 and aarch64 on every release, listed in
  `SHA256SUMS`: `sudo apt install ./lgp_<version>-1_amd64.deb` or
  `sudo dnf install ./lgp-<version>-1.x86_64.rpm` installs `/usr/sbin/lgp`, the systemd
  units in `/usr/lib/systemd/system`, the ADMX templates in `/usr/share/lgp/admx` and
  the dependencies `lgp join` needs (on Debian, `krb5-user` is left to join so that
  `apt install` asks nothing). The package enables and starts nothing; `lgp join` does.
  Removing it while joined warns to run `lgp leave` first, stops and disables the
  service without running the computer shutdown scripts, and keeps logins working.
  Installing or upgrading it restarts a running service onto the package's binary
  (also on a computer joined with the tarball), and on a joined computer whose service
  is disabled it says how to turn it back on. Built with nfpm (`packaging/`); CI builds
  the packages on every push and installs and removes them on Ubuntu 24.04, Debian 13
  and Rocky Linux 9.
- On Debian and Ubuntu, lgp's apt calls (join and the Packages policy) wait up to 10
  minutes for the dpkg lock instead of failing while another apt or dpkg runs.
- `lgp join` on a package install no longer copies the binary or writes its own units
  to `/etc/systemd/system`; tarball installs work as before. Join also compares files,
  not paths, before copying itself, so it no longer tries to copy `/usr/sbin/lgp` onto
  itself where `/usr/sbin` links to `/usr/bin` (Fedora 42 and later).

### Changed

- README: the notice and the distribution table now say what lgp has been tested
  against (Windows Server 2025 with Debian 13; Samba 4.19 with Ubuntu 24.04 and
  Rocky Linux 9) instead of "not yet tested against a real domain". Still alpha.
- A unit test pins the committed `admx/` files to `lgp admx` output, so a hand edit
  or a forgotten regeneration fails CI.

### Fixed

- "System environment variables" and "Proxy server" only reached login shells and
  systemd user sessions: `ssh host 'command'`, su, cron and system services did not
  see them, unlike a Windows system variable. lgp now also writes them to
  `/etc/lgp/environment`, read by a new optional `pam_env` session line in lgp's PAM
  profile (pam-auth-update profile on Debian/Ubuntu, `custom/lgp` authselect profile
  on RHEL), and to `/etc/systemd/system.conf.d/90-lgp.conf` (`DefaultEnvironment=`,
  followed by `systemctl daemon-reload`) for services started from then on. A value
  containing `#` cannot be carried by pam_env and is left out of PAM sessions with a
  warning. `%` is written as `%%` for systemd (it expands specifiers there) and `$` as
  `$$` in environment.d (it expands variables), so values arrive unchanged; until now
  a `$` in a value was lost in systemd user sessions. The PAM line is added at join:
  computers joined with an earlier version get it after leaving and joining again.
- Policy help texts in the GPMC editor broke lines mid-sentence: the line wrapping of
  `policies/linux.yaml` was carried into the ADML, and GPMC shows every newline. `lgp
  admx` now joins wrapped lines into paragraphs, keeps blank lines as paragraph breaks
  and indented example lines (port lists, dconf keys) on lines of their own.
  Regenerate the ADMX/ADML in your Central Store to get the new texts.
- `/var/cache/lgp/gpo` kept every GPO ever downloaded, including unlinked ones. After
  an online computer policy refresh, lgp now deletes the cached GPOs that neither the
  computer's nor any user's last policy result refers to (applied or denied), and logs
  each one. Never after an offline refresh or in `--dry-run`, and users' cached GPOs
  stay so their offline logons keep working.
- `lgp leave` left lgp's state behind: `/var/lib/lgp/state.json` still listed users'
  logon scripts and `/var/lib/lgp/backup` stayed as an empty folder. Leave now
  reverts user policy too (every user lgp holds logon scripts for), then deletes
  the state, the empty backup folder, `/var/lib/lgp` itself and an empty `/etc/lgp`
  (`/etc/lgp/local` stays), so a later join starts clean. If something could not be
  reverted (a file not released, or a record such as packages lgp installed), leave
  says so and keeps the state and `/etc/lgp/lgp.toml`, so that running `lgp leave`
  again finishes the job. `--keep-policy` keeps the state as before.
- WMI filters created in GPMC were ignored and the GPO applied on every machine:
  lgp read msWMI-Parm2 in a format of its own instead of the one GPMC writes
  (`<count>;` then `<len(lang)>;<len(namespace)>;<len(query)>;<lang>;<namespace>;<query>;`
  per query). lgp now reads GPMC's format, and a filter that does not parse, or has
  fewer queries than it says, denies the GPO as "Denied (WMI Filter)" with the
  filter's name instead of letting it apply. The Docker lab writes the same format.
- The help text of "Restrict SSH logins to groups" now warns that local accounts,
  root included, are restricted too, and to list a local group such as `sudo` or
  `wheel` to keep local administrators' SSH access.

## [0.1.0-alpha.2] - 2026-12-08

### Added

- `lab/docker`: a Docker test lab with a Samba AD domain controller and Ubuntu 24.04
  and Rocky Linux 9 clients, with helpers to create GPOs, security and WMI filters
  and scripts.

### Fixed

- SSH "Restrict SSH logins to groups" and sudo group grants write group names the
  way NSS reports them (`getent group`). SSSD reports AD names in lower case and sshd
  compares them case-sensitively, so `AllowGroups "Linux Admins"` locked every user
  out. A name NSS does not know is lower-cased when SSSD lower-cases names, with a
  warning.
- User policy at logon and logon scripts: pam_exec starts `lgp pam` with no PATH, so
  adcli, kinit, ldapsearch and runuser were not found and user policy always fell
  back to the offline cache. lgp now adds the standard system directories to PATH.
- `lgp leave` on RHEL/Rocky 9 left PAM and NSS on SSSD: it selected authselect's
  `local` profile, which authselect 1.2 does not have. It now restores the previous
  profile, or `local` or `minimal`, reports a failure as a warning, and deletes the
  `custom/lgp` profile. `lgp join` no longer replaces authselect's nsswitch.conf
  symlink with a file.
- `lgp leave` on Debian and Ubuntu left domain users resolvable: the SSSD packages
  enable `sss` in nsswitch.conf and pam_sss in PAM on install, before join took its
  backups. Join now records what was enabled before, and leave disables only what
  join brought in. On every distribution leave also clears SSSD's caches.
- SSH Server policies failed after every reboot on Ubuntu 22.10 and later ("Missing
  privilege separation directory: /run/sshd"): sshd is socket-activated there, and
  `sshd -t` needs /run/sshd, which only appears with the first connection. lgp now
  creates it (mode 0755) before validating.
- Removing the last startup script no longer leaves an empty script folder behind.
- The offline error hint names an unreachable domain controller as a cause.

## [0.1.0-alpha.1] - 2026-12-07

First public version. Experimental: unit-tested only, not yet validated against a real
domain controller.

### Added

- `lgp join` / `lgp leave`: all-in-one Active Directory join (installs dependencies,
  creates the computer account with adcli, configures Kerberos, SSSD, NSS and PAM,
  installs the lgp service, applies policy) and a leave that undoes all of it, including
  every setting GPOs applied.
- Windows-identical GPO processing: Local, Site, Domain and OU order; link order;
  Enforced; Block Inheritance; disabled links and disabled computer/user halves;
  security filtering on the Apply Group Policy right; WMI filters with a Linux WMI
  namespace; loopback Merge/Replace; background refresh every 90 minutes ± 30, honoring
  the Windows refresh-interval policy; cached processing when the domain is unreachable;
  version-based SYSVOL caching.
- `lgp update` and `lgp result`, the equivalents of `gpupdate` and `gpresult`.
- 29 Linux policies in 11 areas (SSH server, sudo, logon restrictions, login banners,
  sysctl, kernel modules and USB storage, packages, systemd services, nftables firewall,
  environment and proxy, local password quality, GNOME settings and screen lock), with
  ADMX/ADML files for the GPMC editor (`lgp admx`).
- Native Windows features: GPMC Scripts (Startup/Shutdown/Logon/Logoff, `.sh` scripts
  run on Linux), Windows logon rights via SSSD, and the Group Policy refresh and loopback
  settings.
- No tattooing: every file lgp writes is tracked with a backup of the original and
  restored when the GPO stops applying; services, sysctl values and lgp-installed
  packages return to their previous state.
- CI (rustfmt, clippy, tests on stable and the minimum supported Rust version) and a
  release workflow that publishes static musl binaries for x86_64 and aarch64 with
  SHA256 checksums. Building from source needs Rust 1.85 or newer.

[Unreleased]: https://github.com/ssan9876/lgp/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/ssan9876/lgp/compare/v1.0.0-rc.1...v1.0.0
[1.0.0-rc.1]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.8...v1.0.0-rc.1
[0.1.0-alpha.8]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.7...v0.1.0-alpha.8
[0.1.0-alpha.7]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.6...v0.1.0-alpha.7
[0.1.0-alpha.6]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.5...v0.1.0-alpha.6
[0.1.0-alpha.5]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.4...v0.1.0-alpha.5
[0.1.0-alpha.4]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.3...v0.1.0-alpha.4
[0.1.0-alpha.3]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.2...v0.1.0-alpha.3
[0.1.0-alpha.2]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.1...v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/ssan9876/lgp/releases/tag/v0.1.0-alpha.1
