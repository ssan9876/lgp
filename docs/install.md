# Installing lgp

* [Requirements](#requirements)
* [Supported distributions](#supported-distributions)
* [Installing](#installing): the release packages and the tarball
  * [Installing from the package repositories](#installing-from-the-package-repositories)
  * [Verifying a release](#verifying-a-release)
* [Building](#building)

Upgrading: [upgrading.md](upgrading.md). What is tested and supported:
[support.md](support.md).

## Requirements

* A Linux computer with systemd, on one of the
  [supported distributions](#supported-distributions).
* DNS that points at the domain controllers.
* A domain controller: Windows Server or Samba AD ([support.md](support.md) says which
  were tested).
* To build from source: Rust 1.85 or later ([Building](#building)).

## Supported distributions

| Family | Tested as | Join | PAM hook (user policy, logon scripts) |
|---|---|---|---|
| Debian, Ubuntu, Mint, ... | Debian 12 and 13, Ubuntu 22.04 and 24.04 | automatic | automatic (`pam-auth-update`) |
| RHEL, Rocky, Alma, Fedora, CentOS Stream | Rocky Linux 9, AlmaLinux 10, Fedora 45 | automatic | automatic (`authselect` custom profile) |
| SUSE, openSUSE | openSUSE Leap 16.0 (SELinux enforcing) and Tumbleweed 20261216, from the `.rpm` ([LAB.md](LAB.md#distribution-matrix)); Tumbleweed needs the SELinux workaround below | automatic | automatic (`pam-config`, and lgp's lines in each logon service's file) |
| Arch and derivatives | Arch Linux (cloud image of 2026-12-15, updated 2026-12-19, systemd 262), from the release tarball ([LAB.md](LAB.md#distribution-matrix)); password quality needs pam_pwquality added by hand (`lgp result` says how) | automatic, after [adcli from the AUR](https://aur.archlinux.org/packages/adcli) (it is not in Arch's repositories; join stops and says so) | automatic (`/etc/pam.d/system-login`, `/etc/pam.d/system-auth`) |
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

  **Tumbleweed with SELinux** (selinux-policy 20261211, sssd 2.13.2): the policy does not
  let SSSD read the `/etc/krb5.conf.d/crypto-policies` link (`sssd_t` reading an
  `lnk_file` labeled `krb5_conf_t`), so SSSD does not start ("Included profile file could
  not be read") and `lgp join` stops at `systemctl restart sssd`. Until openSUSE's policy
  allows it, add a local module before the join (Leap 16 labels the link `etc_t` and
  needs nothing):

  ```bash
  echo '(allow sssd_t krb5_conf_t (lnk_file (read getattr)))' > sssd-krb5-conf-link.cil
  sudo semodule -i sssd-krb5-conf-link.cil
  ```
- **Arch**: lgp's two session lines at the end of `/etc/pam.d/system-login` (every logon:
  login, sshd and display managers include it); in `/etc/pam.d/system-auth`, pam_sss first
  in auth, account and password, each after a pam_localuser line that skips it for users
  of `/etc/passwd` (root and local users never ask SSSD, so a stopped, broken or killed
  SSSD cannot refuse their logon, su or sudo; a domain user's password change goes to
  SSSD), and pam_mkhomedir and pam_sss last in session. In account a pam_systemd_home
  line skips it for systemd-homed users too. Users defined only in `/etc/userdb` are
  refused while SSSD is stopped: nothing then tells them from a domain user. For a
  domain user pam_sss ends system-auth's auth section, so a line after it there does
  not run (a gnome-keyring line of your own, for example; one in a service's own file
  runs), and pam_faillock's lock does not stop a domain user whom SSSD accepts (the
  domain's own account lockout does).

A stack that already has lgp's lines added by hand, or lgp's lines edited, is left as it
is with a warning; pam_sss added by hand on Arch, likewise. That counts in any file of the
same logons: on Arch, lgp's hook by hand in `/etc/pam.d/sshd` keeps it out of
`system-login`, so it never runs twice. A service file that is a link is not written
through, by join or by leave: lgp names it in a warning. If you change lgp's lines,
`lgp leave` still takes out its pam_sss lines, and names any pam_sss account line it
keeps. Backups there (a name with a dot, such as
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
[docs/LAB.md, section 7](LAB.md#7-samba-functional-levels-docker-lab)); see
[docs/LAB.md](LAB.md) to set up a lab of your own.
Ubuntu 22.04, Debian 12, AlmaLinux 10 and Fedora 45 ran the lab's core rows against
Windows Server 2025; the per-row results are in the
[distribution matrix](LAB.md#distribution-matrix). Of the two issues they found, one is
open (an environment `PATH` lost over ssh on Ubuntu 22.04) and one is fixed since but not
yet re-run there (`dnf remove lgp` taking SSSD with it).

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

Upgrading, going back to an older release, and moving from the tarball to a package:
[upgrading.md](upgrading.md#how-upgrades-work).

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
up ([docs/maintainers.md](maintainers.md)); until then, use the packages from the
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
[docs/maintainers.md](maintainers.md#the-repository-key). Then join as above.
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
