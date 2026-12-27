# Upgrading lgp

* [How upgrades work](#how-upgrades-work)
* [State files and going back](#state-files-and-going-back)
* [Upgrade notes by release](#upgrade-notes-by-release)

Installing: [install.md](install.md). Every change of each release:
[CHANGELOG.md](../CHANGELOG.md).

## How upgrades work

Upgrade by installing the newer package over the older one (`sudo apt install
./lgp_<new>.deb`, `sudo dnf upgrade ./lgp-<new>.rpm`): the running service restarts on
the new binary, and a refresh the older lgp is still running finishes before the new lgp
starts one. Going back to 0.1.0-alpha.8 works the same way (`apt install
--allow-downgrades`, `dnf downgrade`), without the format check of later releases; both
were tested on Ubuntu 24.04 and Rocky Linux 9 ([docs/LAB.md](LAB.md#upgrades)).

A computer joined with the tarball moves to the package by installing it: the running
service restarts on the package's `/usr/sbin/lgp`. The unit files that join wrote to
`/etc/systemd/system` (same text) stay in front of the package's until `lgp leave`.

A computer set up with the
[package repositories](install.md#installing-from-the-package-repositories) upgrades
with `apt upgrade` or `dnf upgrade`.

## State files and going back

What lgp keeps in `/var/lib/lgp`, and which of those files carry a format number, is in
[COMPATIBILITY.md, "State: /var/lib/lgp"](COMPATIBILITY.md#state-varliblgp): every
release reads the state files of earlier ones, and a file written by a newer format (a
downgrade after an upgrade) is refused before anything changes. A release that adds a
field to one of them raises its format, so that going back never loses what lgp recorded. What a patch, minor or
major release may change in them: [Semver rules](COMPATIBILITY.md#semver-rules).

## Upgrade notes by release

The upgrade notes of [CHANGELOG.md](../CHANGELOG.md), collected; each release's entry
has the whole change.

### 1.0.0

From 1.0.0-rc.1: nothing to do. From an alpha: the notes of 1.0.0-rc.1 below. A computer
on the `testing` channel gets 1.0.0 there too; to get releases only, change it to `stable`
([install.md](install.md#installing-from-the-package-repositories)).

### 1.0.0-rc.1

From [1.0.0-rc.1](../CHANGELOG.md#100-rc1---2026-12-25):

* `schema_version` in `lgp result --json`: a script that rejects unknown fields must
  accept `schema_version`.
* The category Linux > Local Account Security is now Linux > Security: copy the new
  `admx/en-US/LinuxGP.adml` to the Central Store; a script that matched the category
  text `Linux > Local Account Security` in the JSON should match `Linux > Security`.
* `/var/lib/lgp/state.json` and `/var/lib/lgp/join-before.json` carry a format number:
  the refusal protects downgrades to this release or a later one. An alpha has no
  format check: it reads a format 1 file as its own (it ignores the field) and writes it
  back without one, so going back to an alpha works as before, with no protection.
* `state.json` records a managed path that was a link in `link` or `link_bytes` (#171,
  #190). Going back to 0.1.0-alpha.8, or to any build before #171, drops both fields:
  when its policy is removed, a link that pointed to a file comes back as a regular file
  holding that file's content, and one that pointed to nothing is deleted. Upgrading
  again does not bring the fields back.
* Going back to 0.1.0-alpha.8 while a service reload or restart is still owed (`lgp
  result` shows Automatic Updates, Time Servers or System Journal as failed) makes the
  alpha forget it, and for Automatic Updates also that lgp enabled or disabled
  `dnf-automatic.timer`, which then stays so when the GPO goes. Run `sudo lgp update`
  until those extensions succeed before going back. After such a downgrade, set the timer
  by hand when the GPO goes (`systemctl disable --now dnf-automatic.timer`).

### 0.1.0-alpha.8

From [0.1.0-alpha.8](../CHANGELOG.md#010-alpha8---2026-12-15):

* `lgp result` exits 1 when no result is saved: a script that ran `lgp result` and
  relied on exit 0 before the first refresh now sees exit 1.

### 0.1.0-alpha.7

From [0.1.0-alpha.7](../CHANGELOG.md#010-alpha7---2026-12-12):

* *Trust the NTAuth store for smart-card logon (SSSD)*: a host with the policy Enabled
  whose NTAuth store is empty, holds only CAs that are expired, not yet valid or
  refused, or has never been read from Active Directory (each read failed or the host
  was offline), used to stay on `sssd_auth_ca_db.pem`; from the first refresh after the
  upgrade it refuses smart-card logon until the store has a CA lgp accepts.

### 0.1.0-alpha.6

From [0.1.0-alpha.6](../CHANGELOG.md#010-alpha6---2026-12-10):

* After an upgrade, the computer and each logged-on domain user may refresh once at
  the first check: an RSOP saved by an older lgp has no fingerprint to compare with.

### 0.1.0-alpha.5

From [0.1.0-alpha.5](../CHANGELOG.md#010-alpha5---2026-12-10):

* Local accounts now follow the domain's account policy. Once upgraded, a joined
  machine applies the account policy of its GPOs (normally the Default Domain Policy)
  to local accounts' password changes and logons; the maximum password age applies
  only to accounts created afterwards, unless the Linux policy **Apply password age
  policy to existing local accounts** is enabled.

### 0.1.0-alpha.4

From [0.1.0-alpha.4](../CHANGELOG.md#010-alpha4---2026-12-10):

* The Environment policy's systemd user-manager file is now
  `/etc/environment.d/99-lgp.conf` (was `90-lgp.conf`, removed on upgrade).
* smbclient downloads (SYSVOL and preference Files) require Kerberos and SMB signing;
  there is no fallback to `-k` any more (Samba 4.15 or later is needed).
* Computers joined by an earlier lgp get this version's PAM setup on upgrade, without
  `lgp leave` and `lgp join`.
