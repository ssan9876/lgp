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
  `lgp leave` undoes all of it, including every setting GPOs applied.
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
* **No tattooing** — every file lgp writes is tracked with a backup of the original;
  when a GPO stops applying, its settings are removed and originals restored.
  Services, sysctl values and lgp-installed packages are returned to their previous
  state too.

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
OpenLDAP client (`ldapsearch`), Samba client (`smbclient`).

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
