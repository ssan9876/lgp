# lgp: Linux Group Policy

[![CI](https://github.com/ssan9876/lgp/actions/workflows/ci.yml/badge.svg)](https://github.com/ssan9876/lgp/actions/workflows/ci.yml)

> **Release candidate for 1.0.** lgp has been tested against Windows Server 2025 (domain functional level
> 2025) with Ubuntu 24.04 and Rocky Linux 9 clients, and its core features also with
> Ubuntu 22.04, Debian 12, AlmaLinux 10, Fedora 45, openSUSE and Arch; and against Samba
> 4.19 (domain functional levels 2008 R2, 2012, 2012 R2 and 2016, and two DCs in two
> sites) with Ubuntu 24.04 and Rocky Linux 9 clients ([docs/support.md](docs/support.md)). Try it on a
> few computers first, and read what it was [not tested with](docs/support.md).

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
  items stay unless they are set to be removed, as on Windows: see
  [Targeting and removal](docs/admin-guide.md#targeting-and-removal)).
* **Windows-identical GPO processing** — Local → Site → Domain → OUs; link order;
  Enforced; Block Inheritance; disabled links; computer/user halves disabled;
  security filtering on the *Apply Group Policy* right; WMI filters (with a Linux
  WMI namespace); loopback Merge/Replace; background refresh every 90 min ± 30
  (honoring the Windows refresh-interval policy), for the computer and for each
  logged-on domain user ([User policy](docs/admin-guide.md#user-policy)); cached processing when the
  domain is unreachable; version-based SYSVOL caching.
* **`lgp update`** / **`lgp result`** — `gpupdate` and `gpresult`: applied and
  filtered GPOs with reasons, each extension's outcome, every setting and the GPO
  that won it; `lgp result --html` writes it as one HTML file, like `gpresult /h`
  ([The HTML report](docs/admin-guide.md#the-html-report)).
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
  scripts over a slow link: [Slow links](docs/admin-guide.md#slow-links)), and "Configure Windows NTP
  Client" (the time servers, when the Linux policy *Time servers* is not configured).
* **Group Policy Preferences** — Local Users and Groups and Scheduled Tasks
  (computer: accounts, groups, `sudo`, systemd timers), Drive Maps (user: SMB shares
  mounted at logon with the user's Kerberos ticket), Environment, Files, Folders and
  Shortcuts (computer and user), with item-level targeting: add a domain group to
  Administrators and its members get `sudo` on Linux; copy a file from a share, put a
  launcher in the application menu. See
  [Preferences](docs/admin-guide.md#group-policy-preferences).
* **Security Settings** — the password and account lockout policy of Computer
  Configuration > Windows Settings > Security Settings > Account Policies, applied to
  local accounts (pwquality, `login.defs`, pam_pwhistory, pam_faillock; `chage` on request),
  and Restricted Groups (the exact members of Administrators, which is `sudo` or
  `wheel`, and other local groups). See [Security Settings](docs/admin-guide.md#security-settings).
* **Trusted root certificates** — the root CAs of a GPO's Public Key Policies and the
  enterprise roots published in Active Directory go into the system trust store, as
  on Windows; the NTAuth store can feed SSSD's smart-card logon. See
  [Trusted root certificates](docs/admin-guide.md#trusted-root-certificates).
* **No tattooing** — every file lgp writes is tracked with a backup of the original;
  when a GPO stops applying, its settings are removed and originals restored.
  Services, sysctl values and lgp-installed packages are returned to their previous
  state too, and so are Security Settings, which Windows leaves in place. (Preference
  items follow Windows instead: see
  [Targeting and removal](docs/admin-guide.md#targeting-and-removal).)

## Quick start

Install lgp from a release package or the package repositories:
[docs/install.md](docs/install.md).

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

A computer with a short host name (cloud images): see
[Join and leave](docs/admin-guide.md#join-and-leave).

## Guides

* [docs/install.md](docs/install.md) — requirements, supported distributions, packages,
  the package repositories, verifying a release, building
* [docs/admin-guide.md](docs/admin-guide.md) — join and leave, the HTML report, user
  policy, slow links, refreshing from Windows, Group Policy Preferences, Security
  Settings, AppArmor and SELinux mode, trusted root certificates
* [docs/policies.md](docs/policies.md) — every Linux policy: its GPMC path, options and
  defaults, and registry names
* [docs/troubleshooting.md](docs/troubleshooting.md) — what to collect when something
  fails, and common problems
* [docs/upgrading.md](docs/upgrading.md) — how upgrades work, and the upgrade notes of
  each release
* [docs/support.md](docs/support.md) — the tested domain controllers and distributions,
  the minimum Rust version, which releases get fixes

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
