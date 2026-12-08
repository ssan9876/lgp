# Changelog

All notable changes to lgp are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-alpha.1] - unreleased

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

[Unreleased]: https://github.com/ssan9876/lgp/compare/v0.1.0-alpha.1...HEAD
[0.1.0-alpha.1]: https://github.com/ssan9876/lgp/releases/tag/v0.1.0-alpha.1
