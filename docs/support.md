# Support

What lgp has been tested with, what it needs, and which releases get fixes. lgp is
**alpha**: try it in a lab first ([LAB.md](LAB.md)), not in production.

* [Domain controllers](#domain-controllers)
* [Linux distributions](#linux-distributions)
* [Rust](#rust)
* [Releases that get fixes](#releases-that-get-fixes)
* [Security problems](#security-problems)

"Tested" below means the lab's rows were run and their results recorded in
[LAB.md](LAB.md); "untested" means they were not. An untested combination may work, but
nobody has checked it.

## Domain controllers

| Domain controller | Domain functional level | Status | Results |
|---|---|---|---|
| Windows Server 2025 | 2025 (domain and forest) | tested | [LAB.md](LAB.md) sections 4 and 5, the [distribution matrix](LAB.md#distribution-matrix), [several domain controllers](LAB.md#several-domain-controllers), [upgrades](LAB.md#upgrades) |
| Samba 4.19 (4.19.5, Ubuntu 24.04's package) | 2008 R2, 2012, 2012 R2 and 2016; one DC, and two DCs in two sites (2016) | tested: the join checks and rows 1-16 (rows 17 and up need GPMC and are tested against Windows Server 2025 only) | [LAB.md, section 7](LAB.md#7-samba-functional-levels-docker-lab) |
| Windows Server 2022, 2019, 2016 and earlier | | untested | |
| Other Samba versions | | untested | |

The older domain functional levels are covered through Samba rather than through Windows
Server 2016-2022 ([LAB.md, section 7](LAB.md#7-samba-functional-levels-docker-lab)).

## Linux distributions

| Distribution | Windows Server 2025 | Samba 4.19 |
|---|---|---|
| Ubuntu 24.04 | tested: sections 4 and 5, upgrades, several domain controllers | tested: every level above, and two DCs |
| Rocky Linux 9 | tested: sections 4 and 5, upgrades | tested: every level above, and two DCs |
| Debian 13 | tested (1) | untested |
| Ubuntu 22.04 | tested: the core rows of the [distribution matrix](LAB.md#distribution-matrix); row 39 fails (bug #28) | untested |
| Debian 12 | tested: the core rows of the distribution matrix | untested |
| AlmaLinux 10 | tested: the core rows of the distribution matrix; row 17 fails (bug #36) | untested |
| Fedora 45 | tested: the core rows of the distribution matrix; row 17 fails (bug #36) | untested |
| SUSE, openSUSE; Arch | untested (join and the PAM hook are automatic) | untested |
| Others | untested (dependencies and the PAM hook by hand) | untested |

1. Named in the README's alpha notice as tested against Windows Server 2025;
   [LAB.md](LAB.md) keeps no per-row results for it.

What each family needs, and how join sets up PAM there:
[install.md, Supported distributions](install.md#supported-distributions). Packages are
built for x86_64 and aarch64 ([install.md](install.md#installing)).

## Rust

Building lgp needs Rust 1.85 or later: `rust-version` in `Cargo.toml`, which CI tests
along with the latest stable. When a release may raise it:
[COMPATIBILITY.md, Semver rules](COMPATIBILITY.md#semver-rules) (Packages).

## Releases that get fixes

Only the latest release gets fixes, security fixes included. The 0.1.0 alphas have no
long-term support branches and make no compatibility promise
([SECURITY.md](../SECURITY.md#supported-versions)). From 1.0, what each release may
change is in [COMPATIBILITY.md](COMPATIBILITY.md).

## Security problems

Report them privately, as [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) says,
not in a public issue.
