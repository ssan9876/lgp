# Support

What lgp has been tested with, what it needs, and which releases get fixes. Try it on
a few computers first ([LAB.md](LAB.md) has a lab to try it in).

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
| Windows Server 2025 | 2025 (domain and forest) | tested | [LAB.md](LAB.md) sections 4 and 5, the [distribution matrix](LAB.md#distribution-matrix), [several domain controllers](LAB.md#several-domain-controllers), [upgrades](LAB.md#upgrades), [1.0.0-rc.1](LAB.md#release-candidate-100-rc1) |
| Samba 4.19 (4.19.5, Ubuntu 24.04's package) | 2008 R2, 2012, 2012 R2 and 2016; one DC, and two DCs in two sites (2016) | tested: the join checks and rows 1-16 (rows 17 and up need GPMC and are tested against Windows Server 2025 only) | [LAB.md, section 7](LAB.md#7-samba-functional-levels-docker-lab) |
| Windows Server 2022, 2019, 2016 and earlier | | untested | |
| Other Samba versions | | untested | |

The older domain functional levels are covered through Samba rather than through Windows
Server 2016-2022 ([LAB.md, section 7](LAB.md#7-samba-functional-levels-docker-lab)).

## Linux distributions

| Distribution | Windows Server 2025 | Samba 4.19 |
|---|---|---|
| Ubuntu 24.04 | tested: sections 4 and 5, upgrades, several domain controllers (M5b, M5c fail: [below](#known-failures)) | tested: every level above, and two DCs (T5 failed in the first run, passes on a re-run: [below](#known-failures)) |
| Rocky Linux 9 | tested: sections 4 and 5, upgrades (U4a: [below](#known-failures)) | tested: every level above, and two DCs |
| Debian 13 | untested (1) | untested |
| Ubuntu 22.04 | tested: the core rows of the [distribution matrix](LAB.md#distribution-matrix) (row 39 fails: [below](#known-failures)) | untested |
| Debian 12 | tested: the core rows of the distribution matrix | untested |
| AlmaLinux 10 | tested: the core rows of the distribution matrix (row 17 fails: [below](#known-failures)) | untested |
| Fedora 45 | tested: the core rows of the distribution matrix (row 17 fails: [below](#known-failures)) | untested |
| openSUSE Leap 16.0 and Tumbleweed | tested: the core rows of the distribution matrix; Tumbleweed needs an [SELinux workaround](install.md#supported-distributions) | untested |
| Arch Linux | tested: the core rows of the distribution matrix, from the release tarball | untested |
| SUSE Linux Enterprise, Leap 15.6 | untested (join and the PAM hook are automatic) | untested |
| Others | untested (dependencies and the PAM hook by hand) | untested |

1. The first alphas were tried on Debian 13, but [LAB.md](LAB.md) has no recorded results
   for it. CI installs and removes the package there.

### Known failures

Every row the lab recorded as failing in a combination marked tested above. The bug
numbers of LAB.md are lgp's own bug ledger, not GitHub issue numbers.

| Where | Row | What fails | Issue |
|---|---|---|---|
| Windows Server 2025, Ubuntu 22.04 | [distribution matrix](LAB.md#distribution-matrix), row 39 | over ssh the GPO's `PATH` is lost: sshd's own pam_env reads `/etc/environment` after lgp's; a known limitation, with a [workaround](troubleshooting.md#an-environment-variable-is-lost-over-ssh-on-debian-or-ubuntu) | [#97](https://github.com/ssan9876/lgp/issues/97) |
| Windows Server 2025, AlmaLinux 10 and Fedora 45 | [distribution matrix](LAB.md#distribution-matrix), row 17 | `dnf remove lgp` also removes sssd, adcli and the other packages lgp pulled in, so domain logins stop; fixed (`lgp join` marks them as installed by the user) and shown fixed on Rocky Linux 9 ([LAB.md, Release candidate](LAB.md#release-candidate-100-rc1)), not re-run on these two | [#98](https://github.com/ssan9876/lgp/issues/98) |
| Windows Server 2025, Rocky Linux 9 | [upgrades](LAB.md#upgrades), U4a | the same `dnf remove lgp` problem; fixed: with 1.0.0-rc.1 sssd and adcli stay ([LAB.md, Release candidate](LAB.md#release-candidate-100-rc1)) | [#98](https://github.com/ssan9876/lgp/issues/98) |
| Windows Server 2025, two DCs, Ubuntu 24.04 | [several domain controllers](LAB.md#several-domain-controllers), M5b | with the site's DC dropping packets, `lgp leave` takes 124 s and keeps the computer account (LAB.md bug #40); fixed (adcli's own search for a DC waits at most a quarter of `network_timeout_secs` for each one; before naming a DC to adcli, lgp checks its LDAP port within the same time, and the preferred DC's delete gets a third of the step's time; a leave that could not delete the account says how to by hand and exits 1), shown fixed with two Samba DCs on Rocky Linux 9 ([LAB.md, Release candidate](LAB.md#release-candidate-100-rc1)), not re-run with Windows | [#70](https://github.com/ssan9876/lgp/issues/70) |
| Windows Server 2025, two DCs, Ubuntu 24.04 | [several domain controllers](LAB.md#several-domain-controllers), M5c | after `lgp join --dc`, every refresh stays on that DC and goes offline when it stops (LAB.md bug #39); fixed (`--dc` is for the join only, and `domain_controller` in `lgp.toml` is a preference with fallback to discovery), shown fixed with two Samba DCs on Rocky Linux 9 ([LAB.md, Release candidate](LAB.md#release-candidate-100-rc1)), not re-run with Windows | [#69](https://github.com/ssan9876/lgp/issues/69) |
| Samba 4.19, two DCs, Ubuntu 24.04 | [section 7](LAB.md#7-samba-functional-levels-docker-lab), T5 | failed in the original run (the refresh went offline while the site's DC was stopped); passes on a re-run on main (b358219): `adcli info` 4-10 s, the refresh online from the other DC; the slow case was not reproduced on the re-run, so not shown fixed: see [LAB.md section 7](LAB.md#7-samba-functional-levels-docker-lab) | [#68](https://github.com/ssan9876/lgp/issues/68) (closed) |
| Windows Server 2025, Rocky Linux 9 | [1.0.0-rc.1](LAB.md#release-candidate-100-rc1), DC silent | domain password logons are refused for up to about a minute after the domain controller comes back from a short outage; SSSD 2.9.9's, seen without lgp running too; it ends by itself | [#216](https://github.com/ssan9876/lgp/issues/216) |
| Windows Server 2025, Rocky Linux 9 | [1.0.0-rc.1](LAB.md#release-candidate-100-rc1) | SELinux logs a `setpgid` denial at each ssh logout; only the log is affected, logoff scripts run | [#215](https://github.com/ssan9876/lgp/issues/215) |

What each family needs, and how join sets up PAM there:
[install.md, Supported distributions](install.md#supported-distributions). Packages are
built for x86_64 and aarch64 ([install.md](install.md#installing)).

## Rust

Building lgp needs Rust 1.85 or later: `rust-version` in `Cargo.toml`, which CI tests
along with the latest stable. A minor release may raise it, with a CHANGELOG entry; a
patch release does not ([COMPATIBILITY.md, Semver rules](COMPATIBILITY.md#semver-rules),
Packages).

## Releases that get fixes

Only the latest release gets fixes, security fixes included
([SECURITY.md](../SECURITY.md#supported-versions)): there are no long-term support
branches. From 1.0, what each release may change is in
[COMPATIBILITY.md](COMPATIBILITY.md), so taking the next 1.x breaks nothing listed there.
The 0.1.0 alphas make no such promise.

## Security problems

Report them privately, as [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) says,
not in a public issue.
