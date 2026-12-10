# Parity with Windows Group Policy

## Done

| Windows | lgp |
|---|---|
| Domain join (`Add-Computer`) | `lgp join` (adcli + SSSD), `lgp leave` |
| LSDOU processing, link order, Enforced, Block Inheritance, disabled links | `lgp-core::resolve` |
| GPO status (computer/user settings disabled), empty GPOs | yes |
| Security filtering (Apply Group Policy) incl. deny ACEs | `lgp-core::secdesc` |
| WMI filtering | `root\LinuxGP` namespace; Windows-namespace filters deny |
| Loopback processing (Merge/Replace) | yes, from the native Windows setting |
| Local Group Policy | `/etc/lgp/local/{Machine,User}/Registry.pol` |
| Background refresh 90 ± 30 min, refresh-interval and turn-off policies | `lgp daemon`, for the computer and each logged-on domain user |
| Cached processing when offline | re-applies the last GPO list from the SYSVOL cache |
| `gpupdate` / `gpupdate /force` / `gpresult /v` | `lgp update [--force]` / `lgp result` |
| Administrative Templates | `policies/linux.yaml` → ADMX/ADML, 44 policies (computer and user) |
| Scripts: Startup, Shutdown, Logon, Logoff | native GPMC Scripts extension, `.sh`/shebang entries |
| Logon rights (Allow/Deny log on locally / via RDS) | SSSD `ad_gpo_access_control` + *Restrict logons* policy |
| Settings removed when a GPO no longer applies | managed files with backups; services/sysctl/packages restored |
| Group Policy Preferences: Local Users and Groups (computer), item-level targeting, "Remove this item when it is no longer applied" | `cse::gpp`; Administrators → `sudo`/`wheel` |

## Next (highest value first)

1. **Test against real domain controllers** (docs/LAB.md) on Ubuntu, RHEL-family,
   SUSE and Arch; fix what reality finds.
2. **Packaging**: `.deb` and `.rpm` with the units and PAM profiles, so `lgp` comes
   from a repository instead of being copied around; a static musl build.
3. **Group Policy Preferences** (`Preferences\*.xml`, edited in GPMC as on Windows):
   Files, Folders, Environment, Drive Maps (CIFS mounts at logon), Scheduled Tasks
   (systemd timers), Shortcuts (`.desktop`), user-scope Local Users and Groups. (Local
   Users and Groups for the computer and item-level targeting are done.)
4. **Security Settings** (`GptTmpl.inf`): Restricted Groups → local groups; account
   lockout and password policy → `faillock` / `pwquality` for local accounts;
   "Interactive logon: Message text" → `/etc/issue`. (The parser, the account
   lockout and password policy for local accounts, and Restricted Groups are done.)
5. **User Administrative Templates**: GNOME per-user settings, user environment and
   the periodic user refresh are done; default browser policies are left.
6. **More computer policies**: automatic updates (unattended-upgrades /
   dnf-automatic), time sync servers, trusted CA certificates, certificate
   auto-enrollment (certmonger + AD CS), SELinux/AppArmor mode, auditd rules,
   package repositories, Firefox/Chromium policies, journald limits, cron access.
7. **Reporting**: optional central collection of RSoP (an AD attribute, a share, or
   an HTTP endpoint) so admins see Linux fleet compliance in one place.
8. **Native LDAP/SMB** in Rust instead of `ldapsearch`/`smbclient` (fewer
   dependencies, one static binary), keeping the CLI tools as a fallback.
9. **Winbind join option** for computers that serve SMB shares to Windows users.
10. `lgp local` to edit Local Group Policy without a domain (gpedit.msc equivalent).
