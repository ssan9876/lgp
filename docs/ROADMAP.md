# Parity with Windows Group Policy

## Done

Each row names where it is documented: a section of the [README](../README.md), of the
[admin guide](admin-guide.md), of the [install guide](install.md) or of
[docs/ARCHITECTURE.md](ARCHITECTURE.md), the module docs of the code, or the policy's
own help text (shown in the GPMC editor and by `lgp policies`, from
`policies/linux.yaml`).

| Windows | lgp | Documented in |
|---|---|---|
| Domain join (`Add-Computer`) | `lgp join` (adcli + SSSD), `lgp leave` | README [What it does](../README.md#what-it-does), [Quick start](../README.md#quick-start) |
| LSDOU processing, link order, Enforced, Block Inheritance, disabled links | `lgp-core::resolve` | README [What it does](../README.md#what-it-does); ARCHITECTURE [A refresh, step by step](ARCHITECTURE.md#a-refresh-step-by-step); module docs of `crates/lgp-core/src/resolve.rs` |
| GPO status (computer/user settings disabled), empty GPOs | yes | README [What it does](../README.md#what-it-does); module docs of `crates/lgp-core/src/resolve.rs` |
| Security filtering (Apply Group Policy) incl. deny ACEs | `lgp-core::secdesc` | README [What it does](../README.md#what-it-does); ARCHITECTURE [Components](ARCHITECTURE.md#components) |
| WMI filtering | `root\LinuxGP` namespace; Windows-namespace filters deny | README [What it does](../README.md#what-it-does); ARCHITECTURE [A refresh, step by step](ARCHITECTURE.md#a-refresh-step-by-step) |
| Loopback processing (Merge/Replace) | yes, from the native Windows setting | admin guide [User policy](admin-guide.md#user-policy); ARCHITECTURE [Where the native Windows settings come from](ARCHITECTURE.md#where-the-native-windows-settings-come-from) |
| Local Group Policy | `/etc/lgp/local/{Machine,User}/Registry.pol` | ARCHITECTURE [A refresh, step by step](ARCHITECTURE.md#a-refresh-step-by-step) |
| Background refresh 90 ± 30 min, refresh-interval and turn-off policies | `lgp daemon`, for the computer and each logged-on domain user | README [What it does](../README.md#what-it-does); admin guide [User policy](admin-guide.md#user-policy) |
| Cached processing when offline | re-applies the last GPO list from the SYSVOL cache | README [What it does](../README.md#what-it-does); ARCHITECTURE [A refresh, step by step](ARCHITECTURE.md#a-refresh-step-by-step) |
| `gpupdate` / `gpupdate /force` / `gpresult /v` | `lgp update [--force]` / `lgp result` | README [What it does](../README.md#what-it-does), [Quick start](../README.md#quick-start) |
| `gpresult /h` (HTML report) | `lgp result --html <FILE>`, with `--user` or `--all-users` | admin guide [The HTML report](admin-guide.md#the-html-report) |
| GPMC *Group Policy Update...* (remote refresh) | the daemon's change watch; `tools/windows/Invoke-LgpUpdate.ps1` (`-Gpo`, `-OU`) | admin guide [Refreshing from Windows](admin-guide.md#refreshing-from-windows) |
| Slow link detection; Software and Scripts skipped over a slow link | speed of the interface that routes to the DC; *Configure Group Policy slow link detection* | admin guide [Slow links](admin-guide.md#slow-links) |
| Administrative Templates | `policies/linux.yaml` → ADMX/ADML, 46 policies (computer and user) | README [What it does](../README.md#what-it-does), [Quick start](../README.md#quick-start); each policy's help text |
| Time sync (*Configure Windows NTP Client*) | *Linux > System > Time servers* (chrony or systemd-timesyncd); the Windows policy when it is not configured | README [What it does](../README.md#what-it-does); the policy's help text |
| Automatic updates | *Linux > System > Automatic updates* (unattended-upgrades or dnf-automatic) | README [What it does](../README.md#what-it-does); install guide [Supported distributions](install.md#supported-distributions); the policy's help text |
| Event log size and retention | *Linux > System > System journal (journald)* | README [What it does](../README.md#what-it-does); the policy's help text |
| (no Windows equivalent) SELinux and AppArmor mode | *SELinux mode*, *AppArmor profiles in complain mode*, undone exactly | admin guide [AppArmor and SELinux mode](admin-guide.md#apparmor-and-selinux-mode) |
| User Administrative Templates | GNOME settings per user (a dconf database per user), user environment variables, background refresh of user policy | admin guide [User policy](admin-guide.md#user-policy) |
| Scripts: Startup, Shutdown, Logon, Logoff | native GPMC Scripts extension, `.sh`/shebang entries | README [What it does](../README.md#what-it-does); ARCHITECTURE [Where the native Windows settings come from](ARCHITECTURE.md#where-the-native-windows-settings-come-from) |
| Logon rights (Allow/Deny log on locally / via RDS) | SSSD `ad_gpo_access_control` + *Restrict which domain accounts can log on* policy | README [What it does](../README.md#what-it-does); admin guide [Security Settings](admin-guide.md#security-settings) |
| Settings removed when a GPO no longer applies | managed files with backups; services/sysctl/packages restored | README [What it does](../README.md#what-it-does) (No tattooing) |
| Group Policy Preferences: Local Users and Groups (computer) | accounts and groups; Administrators → `sudo`/`wheel` | admin guide [Local Users and Groups](admin-guide.md#local-users-and-groups) |
| Group Policy Preferences: Scheduled Tasks (computer) | systemd services and timers | admin guide [Scheduled Tasks](admin-guide.md#scheduled-tasks) |
| Group Policy Preferences: Drive Maps (user) | CIFS mounts at logon with the user's Kerberos ticket | admin guide [Drive Maps](admin-guide.md#drive-maps) |
| Group Policy Preferences: Environment (computer and user) | the Environment policy's files; the user's variable file | admin guide [Environment](admin-guide.md#environment) |
| Group Policy Preferences: Files, Folders, Shortcuts (computer and user) | files copied from an SMB share, folders, `.desktop` launchers | admin guide [Files, Folders and Shortcuts](admin-guide.md#files-folders-and-shortcuts) |
| Group Policy Preferences: item-level targeting, "Remove this item when it is no longer applied" | `cse::gpp` | admin guide [Targeting and removal](admin-guide.md#targeting-and-removal) |
| Security Settings > Account Policies (password and account lockout), for local accounts | `GptTmpl.inf` → pwquality, `login.defs`, pam_pwhistory, pam_faillock (`chage` on request) | admin guide [Security Settings](admin-guide.md#security-settings) |
| Security Settings > Restricted Groups | the exact members of local groups; Administrators → `sudo`/`wheel` | admin guide [Restricted Groups](admin-guide.md#restricted-groups) |
| Public Key Policies > Trusted Root Certification Authorities; enterprise roots and NTAuth in AD | the system trust store; NTAuth → SSSD smart-card logon (opt-in) | admin guide [Trusted root certificates](admin-guide.md#trusted-root-certificates) |

Not Group Policy features, but done:

| What | Documented in |
|---|---|
| Packages: `.deb` and `.rpm` for x86_64 and aarch64 on every release; a static musl tarball for other distributions | install guide [Installing](install.md#installing), [Building](install.md#building) |
| Tested against real domain controllers: Windows Server 2025 with Ubuntu 24.04 and Rocky Linux 9 clients, and the core rows with six more distributions; Samba 4.19 with Ubuntu 24.04 and Rocky Linux 9 clients | [docs/support.md](support.md); install guide [Supported distributions](install.md#supported-distributions); [docs/LAB.md](LAB.md) |

## 1.0

1.0 is the release whose interfaces stay stable across 1.x. What it freezes is listed
in [docs/COMPATIBILITY.md](COMPATIBILITY.md). What is supported (distributions, domain
controllers) is listed in [docs/support.md](support.md).

## After 1.0 (1.x)

New features, highest value first:

1. **Certificate auto-enrollment** (certmonger + AD CS).
2. **auditd rules**.
3. **Package repositories** (apt sources, dnf repositories) as a policy.
4. **Firefox and Chromium policies**.
5. **cron access** (`cron.allow` / `cron.deny`).
6. **Central RSoP reporting**: optional collection of the results (an AD attribute, a
   share, or an HTTP endpoint) so admins see Linux fleet compliance in one place.
7. **Winbind join option** for computers that serve SMB shares to Windows users.
8. **`lgp local`** to edit Local Group Policy without a domain (gpedit.msc equivalent).
9. **Default browser** user policies.

Gaps left in what is done:

* Group Policy Preferences in User Configuration: Local Users and Groups and Scheduled
  Tasks (`lgp result` lists them as not supported yet); preference types not in the
  Done table.
* Security Settings: User Rights Assignment (other than the logon rights), Security
  Options (such as "Interactive logon: Message text"; the Linux policy *Pre-login
  message (/etc/issue)* covers it meanwhile) and audit policy, which `lgp result` lists
  as not applied yet.
* Public Key Policies: intermediate CAs, Enterprise Trust, Trusted Publishers,
  Untrusted Certificates and per-user stores.
* SUSE and Arch: *Automatic updates* is not applicable there, and account lockout and
  password history are not applied (lgp sets them up through pam-auth-update and
  authselect only). Arch has no package: lgp comes from the release tarball there.

Not planned: replacing adcli, SSSD, `ldapsearch` and `smbclient` with lgp's own Kerberos,
LDAP or SMB code; macOS and BSD clients.
