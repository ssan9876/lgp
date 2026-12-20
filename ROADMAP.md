# Roadmap

<!-- orchid:purpose (set with orchid purpose set; Orchid keeps this section) -->
**Purpose:** Join Linux computers to Active Directory and manage them with Group Policy the same way as Windows: same DCs, GPMC, GPOs and precedence.
<!-- /orchid:purpose -->

<!-- orchid:out-of-scope (from your answer; Orchid keeps this section) -->
**Out of scope:** Replacing SSSD/adcli with our own Kerberos/LDAP/SMB stack (lgp keeps using adcli, SSSD, ldapsearch, smbclient); macOS and BSD clients (Linux only).
<!-- /orchid:out-of-scope -->

The orchestrator works through this file. Keep phases small, each with a done
criterion, so a cleared orchestrator can pick up from the ledger and this file alone.

Purpose: let admins manage Linux computers with the same Active Directory domain
controllers, GPMC and Group Policy rules they use for Windows.

## 1. Public repository basics (done)

The repository is public; make it safe and easy to use and contribute to.

* CI on every push and pull request: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`, on the minimum supported Rust (1.85) and stable.
* Release workflow: pushing a `v*` tag builds static `x86_64` and `aarch64` musl
  binaries and attaches them, with SHA-256 sums, to a GitHub release.
* `SECURITY.md` (private vulnerability reporting), `CONTRIBUTING.md`, issue templates
  (bug report, policy request), `CHANGELOG.md`.
* README: an "experimental, not yet tested against a real domain" notice and CI badge.

Done when: CI passes on main, and a `v0.1.0-alpha.1` tag produces a release with
both binaries and checksums.

Status 2026-12-10: CI (fmt, clippy, tests on 1.85 and stable, packages) and the release
workflow run on every push and tag; v0.1.0-alpha.1 through alpha.5 are released.

## 2. Lab validation against real domain controllers (done)

Run docs/LAB.md on Windows Server 2025 with Ubuntu 24.04 and Rocky 9 clients and fix
what it finds.

Done when: every row of the LAB.md "Things to try" table passes on both clients.

Status 2026-12-08: all rows pass on Windows Server 2025 (DC-01, ssander.local) with a
Debian 13 client after dc-fixes-1 (WMI filter format), and on Samba 4.19 with Ubuntu 24.04
and Rocky 9 (Docker lab). 2026-12-10: all rows pass on the Windows DC with Ubuntu 24.04
and Rocky 9 too, including package install, upgrade from a tarball join and removal.
2026-12-10: preference items made in the GPMC editor pass too.

## 3. Packaging (done)

`.deb` and `.rpm` packages with the systemd units and PAM profiles.

Done when: `apt install ./lgp_*.deb` and `dnf install ./lgp-*.rpm` give a working `lgp join`.

## 4. Group Policy Preferences (done)

Local Users and Groups, Drive Maps, Files, Folders, Environment, Scheduled Tasks,
Shortcuts, with item-level targeting.

Done when: each preference type configured in GPMC applies and reverts in the lab.

Status 2026-12-10: on main (a11449e). Every type applies and reverts on Ubuntu 24.04 and
Rocky 9 (SELinux enforcing) against Windows Server 2025, including items made in the
GPMC editor itself (fixtures in crates/lgp-core/tests/fixtures/gpp/gpmc).

## 5. Security Settings and user policy (done)

GptTmpl.inf (Restricted Groups, account lockout, password policy) and user-scope
Administrative Templates with periodic user refresh.

Done when: each setting applies and reverts in the lab.

Status 2026-12-10: on main (0a422ac, 654355c); every setting applies and reverts on Ubuntu
24.04 and Rocky 9 against Windows Server 2025. Released in v0.1.0-alpha.5.

## 6. Windows parity extras

Things Windows admins expect that are not policies themselves.

* **Remote refresh from GPMC**: "Group Policy Update…" on an OU (it schedules a task on each
  computer over RPC). Find a Linux-friendly equivalent that GPMC can trigger, or document the
  closest one (`lgp update` over SSH, a refresh signal in AD the daemon watches).
* **Slow link detection**: measure the link to the DC like Windows (default 500 kbps) and skip
  the heavy extensions (software, scripts) on a slow link, with the policy to change the
  threshold; show it in `lgp result`.
* **HTML report**: `lgp result --html` like `gpresult /h`, for attaching to tickets.
* **More Administrative Templates**: time synchronisation (chrony servers), automatic updates
  (unattended-upgrades / dnf-automatic), journald limits, AppArmor/SELinux mode, trusted root
  certificates (from the policy and from AD's NTAuth/Enterprise roots).

Done when: each item works in the lab and is documented in README and LAB.md.

Status 2026-12-12: landed on main and released in v0.1.0-alpha.6 (54be993): remote refresh
(change watch and Invoke-LgpUpdate.ps1, 49e21b7), slow link detection (05a81f7), `lgp result
--html` (d0dff13), time sync, automatic updates and journald (b659cfd), AppArmor/SELinux mode
(ded2121), trusted root certificates (a801e96). Blind reviews of the six streams are pending.

## 7. Phase 6 verification

Phase 6 is landed and released; check it on main before building on it.

* **Blind reviews**: a fresh reviewer for each Phase 6 stream (remote-refresh, slow-link,
  html-report, templates-system, trusted-roots, mac-mode), seeing only the goal and the diff.
  Each reproduced finding is fixed or filed as a bug.
* **Lab re-run on main**: the Phase 6 rows of docs/LAB.md, run from the v0.1.0-alpha.6 (or later)
  packages on Ubuntu 24.04 and Rocky 9 against Windows Server 2025.

Done when: all six blind reviews are finished with every finding fixed or filed, and every
Phase 6 row of docs/LAB.md passes on both clients from a released package.
