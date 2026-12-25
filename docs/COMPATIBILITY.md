# Compatibility: what lgp 1.0 keeps stable

From 1.0.0, lgp follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). This
file lists every interface that promise covers, where each one is defined in the code,
and what a patch, minor or major release may change in it ([Semver rules](#semver-rules)).
Anything not listed here, and everything under [Not stable](#not-stable), may change in
any release.

The 0.1.0 alpha releases make no promise: [CHANGELOG.md](../CHANGELOG.md) gives an
upgrade note for every change an alpha makes to these interfaces.

A test keeps this file current: `crates/lgp/src/compat_doc_tests.rs` fails when a subcommand,
flag, Linux policy, `/var/lib/lgp` path or `Invoke-LgpUpdate.ps1` parameter in the code is
missing here. Run it with `cargo test -p lgp compat_doc`.

Contents:

1. [Linux policies (ADMX/ADML)](#1-linux-policies-admxadml)
2. [Windows settings lgp reads](#2-windows-settings-lgp-reads)
3. [Command line](#3-command-line)
4. [Machine-readable output](#4-machine-readable-output)
5. [Files and paths](#5-files-and-paths)
6. [Invoke-LgpUpdate.ps1](#6-invoke-lgpupdateps1)
7. [WMI namespace root\LinuxGP](#7-wmi-namespace-rootlinuxgp)
8. [Packages and building](#8-packages-and-building)
9. [Semver rules](#semver-rules)
10. [Not stable](#not-stable)

## 1. Linux policies (ADMX/ADML)

Defined in `policies/linux.yaml`, compiled into the binary (`lgp_core::defs`), rendered by
`lgp admx` (`crates/lgp-core/src/admx.rs`). The pre-generated `admx/` folder and
`/usr/share/lgp/admx` hold the same output.

GPOs store these settings in their `Registry.pol` under the names below. A GPO edited
with one release must mean the same with every later 1.x release, so the names are
frozen:

* ADMX namespace `LinuxGP.Policies`, prefix `linuxgp`, file names `LinuxGP.admx` and
  `<lang>/LinuxGP.adml`.
* Registry root `Software\Policies\LinuxGP`, under `HKLM` (Computer Configuration) or
  `HKCU` (User Configuration).
* The category tree: `Linux` and its children SSH Server, Privileges (sudo), Logon,
  Messages and Banners, Kernel and Devices, Software, Services, Firewall, Environment,
  Security, Desktop (GNOME), Group Policy, System (category ids
  `Linux_<Area>` in `linux.yaml`).
* Under `<root>\<key>`: the value `<PolicyId>` is DWORD 1 (Enabled) or 0 (Disabled); absent
  means Not Configured. Each element is the value `<PolicyId>_<ElementId>`; a list element
  is the subkey `<PolicyId>_<ElementId>` with one value per item (`Item1`, `Item2`, ... for
  a plain list; the item's own name for a name/value list).
* Value types: boolean is DWORD 1 or 0; decimal is DWORD; text is REG_SZ; multitext is
  REG_MULTI_SZ; enum is REG_SZ holding the item's value (the strings listed below, not
  its position).

`policies/frozen.txt` lists every stored name of the table below: each policy and element
with its class, key, value name (or list subkey), type and enum values. It also lists the
category ids and their place in the tree. The tests
`cargo test -p lgp-core admx_freeze` fail when `linux.yaml` no longer matches it, naming
each policy and whether the change is minor (a new policy, element or enum value: add the
line the test prints) or major (a name renamed or removed, a key, class or type changed:
only a major release may do that, by editing the file by hand).

The 46 policies as of 0.1.0-alpha.8:

| Policy id | Hive | Category | Key under `Software\Policies\LinuxGP` | Element value names (type) |
|---|---|---|---|---|
| `SshPermitRootLogin` | HKLM | Linux > SSH Server | `SSH` | `SshPermitRootLogin_Mode` (enum: `no`, `prohibit-password`, `yes`) |
| `SshPasswordAuthentication` | HKLM | Linux > SSH Server | `SSH` | none |
| `SshAllowGroups` | HKLM | Linux > SSH Server | `SSH` | `SshAllowGroups_Groups` (list) |
| `SshMaxAuthTries` | HKLM | Linux > SSH Server | `SSH` | `SshMaxAuthTries_Tries` (decimal) |
| `SshX11Forwarding` | HKLM | Linux > SSH Server | `SSH` | none |
| `SshIdleTimeout` | HKLM | Linux > SSH Server | `SSH` | `SshIdleTimeout_IntervalSeconds` (decimal)<br>`SshIdleTimeout_CountMax` (decimal) |
| `SshBanner` | HKLM | Linux > SSH Server | `SSH` | `SshBanner_Text` (multitext) |
| `SshCustomDirectives` | HKLM | Linux > SSH Server | `SSH` | `SshCustomDirectives_Lines` (list) |
| `SudoAdmins` | HKLM | Linux > Privileges (sudo) | `Sudo` | `SudoAdmins_Groups` (list)<br>`SudoAdmins_Users` (list)<br>`SudoAdmins_NoPassword` (boolean) |
| `SudoRules` | HKLM | Linux > Privileges (sudo) | `Sudo` | `SudoRules_Rules` (list) |
| `LogonRestrict` | HKLM | Linux > Logon | `Logon` | `LogonRestrict_AllowGroups` (list)<br>`LogonRestrict_AllowUsers` (list)<br>`LogonRestrict_DenyGroups` (list) |
| `LogonBanner` | HKLM | Linux > Messages and Banners | `Messages` | `LogonBanner_Text` (multitext) |
| `Motd` | HKLM | Linux > Messages and Banners | `Messages` | `Motd_Text` (multitext) |
| `SysctlSettings` | HKLM | Linux > Kernel and Devices | `Kernel` | `SysctlSettings_Parameters` (list, name/value) |
| `BlockedKernelModules` | HKLM | Linux > Kernel and Devices | `Kernel` | `BlockedKernelModules_Modules` (list) |
| `BlockUsbStorage` | HKLM | Linux > Kernel and Devices | `Kernel` | none |
| `SoftwareInstall` | HKLM | Linux > Software | `Software` | `SoftwareInstall_Packages` (list)<br>`SoftwareInstall_UninstallWhenRemoved` (boolean) |
| `SoftwareRemove` | HKLM | Linux > Software | `Software` | `SoftwareRemove_Packages` (list) |
| `ServicesEnable` | HKLM | Linux > Services | `Services` | `ServicesEnable_Units` (list) |
| `ServicesDisable` | HKLM | Linux > Services | `Services` | `ServicesDisable_Units` (list) |
| `ServicesMask` | HKLM | Linux > Services | `Services` | `ServicesMask_Units` (list) |
| `FirewallEnable` | HKLM | Linux > Firewall | `Firewall` | `FirewallEnable_DefaultInbound` (enum: `drop`, `accept`)<br>`FirewallEnable_AllowPing` (boolean)<br>`FirewallEnable_AlwaysAllowSsh` (boolean) |
| `FirewallAllowTcp` | HKLM | Linux > Firewall | `Firewall` | `FirewallAllowTcp_Rules` (list) |
| `FirewallAllowUdp` | HKLM | Linux > Firewall | `Firewall` | `FirewallAllowUdp_Rules` (list) |
| `EnvironmentVariables` | HKLM | Linux > Environment | `Environment` | `EnvironmentVariables_Variables` (list, name/value) |
| `Proxy` | HKLM | Linux > Environment | `Environment` | `Proxy_HttpProxy` (text)<br>`Proxy_HttpsProxy` (text)<br>`Proxy_NoProxy` (text) |
| `UserEnvironmentVariables` | HKCU | Linux > Environment | `Environment` | `UserEnvironmentVariables_Variables` (list, name/value) |
| `PasswordQuality` | HKLM | Linux > Security | `Security` | `PasswordQuality_MinLength` (decimal)<br>`PasswordQuality_MinClasses` (decimal)<br>`PasswordQuality_MaxRepeat` (decimal)<br>`PasswordQuality_DictionaryCheck` (boolean)<br>`PasswordQuality_EnforceForRoot` (boolean) |
| `PasswordAgeExistingAccounts` | HKLM | Linux > Security | `Security` | none |
| `SelinuxMode` | HKLM | Linux > Security | `Security` | `SelinuxMode_Mode` (enum: `enforcing`, `permissive`) |
| `AppArmorComplainProfiles` | HKLM | Linux > Security | `Security` | `AppArmorComplainProfiles_Profiles` (list) |
| `EnterpriseRoots` | HKLM | Linux > Security | `Certificates` | none |
| `SmartcardNtAuth` | HKLM | Linux > Security | `Certificates` | none |
| `GnomeScreenLock` | HKLM | Linux > Desktop (GNOME) | `Desktop\GNOME` | `GnomeScreenLock_IdleDelaySeconds` (decimal)<br>`GnomeScreenLock_LockDelaySeconds` (decimal) |
| `GnomeSettings` | HKLM | Linux > Desktop (GNOME) | `Desktop\GNOME` | `GnomeSettings_Settings` (list, name/value)<br>`GnomeSettings_Lock` (boolean) |
| `UserGnomeWallpaper` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | `UserGnomeWallpaper_Picture` (text)<br>`UserGnomeWallpaper_Style` (enum: `zoom`, `scaled`, `stretched`, `centered`, `wallpaper`, `spanned`)<br>`UserGnomeWallpaper_Lock` (boolean) |
| `UserGnomeScreenSaver` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | `UserGnomeScreenSaver_IdleDelaySeconds` (decimal)<br>`UserGnomeScreenSaver_Lock` (boolean) |
| `UserGnomeScreenLock` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | `UserGnomeScreenLock_LockDelaySeconds` (decimal)<br>`UserGnomeScreenLock_Lock` (boolean) |
| `UserGnomeFavoriteApps` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | `UserGnomeFavoriteApps_Apps` (list)<br>`UserGnomeFavoriteApps_Lock` (boolean) |
| `UserGnomeProxy` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | `UserGnomeProxy_Mode` (enum: `manual`, `auto`, `none`)<br>`UserGnomeProxy_HttpProxy` (text)<br>`UserGnomeProxy_HttpsProxy` (text)<br>`UserGnomeProxy_AutoConfigUrl` (text)<br>`UserGnomeProxy_IgnoreHosts` (text)<br>`UserGnomeProxy_Lock` (boolean) |
| `UserGnomeSettings` | HKCU | Linux > Desktop (GNOME) | `Desktop\GNOME` | `UserGnomeSettings_Settings` (list, name/value)<br>`UserGnomeSettings_Lock` (boolean) |
| `TimeServers` | HKLM | Linux > System | `System` | `TimeServers_Source` (enum: `dcs`, `list`)<br>`TimeServers_Servers` (list)<br>`TimeServers_KeepDistributionServers` (boolean) |
| `AutomaticUpdates` | HKLM | Linux > System | `System` | `AutomaticUpdates_Mode` (enum: `off`, `download`, `security`, `all`)<br>`AutomaticUpdates_Time` (text)<br>`AutomaticUpdates_Reboot` (enum: `never`, `when-needed`)<br>`AutomaticUpdates_RebootTime` (text) |
| `JournaldLimits` | HKLM | Linux > System | `System` | `JournaldLimits_Storage` (enum: `default`, `auto`, `persistent`, `volatile`)<br>`JournaldLimits_MaxUseMB` (decimal)<br>`JournaldLimits_KeepFreeMB` (decimal)<br>`JournaldLimits_MaxRetentionDays` (decimal)<br>`JournaldLimits_ForwardToSyslog` (enum: `default`, `yes`, `no`)<br>`JournaldLimits_Compress` (enum: `default`, `yes`, `no`) |
| `UserPolicyRefresh` | HKLM | Linux > Group Policy | `GroupPolicy` | `UserPolicyRefresh_IntervalMinutes` (decimal)<br>`UserPolicyRefresh_OffsetMinutes` (decimal) |
| `ChangeWatch` | HKLM | Linux > Group Policy | `GroupPolicy` | `ChangeWatch_IntervalMinutes` (decimal) |

`HKLM\Software\Policies\LinuxGP\GroupPolicy` `RefreshRequest` is written by
`Invoke-LgpUpdate.ps1 -Gpo` ([section 6](#6-invoke-lgpupdateps1)); no lgp setting reads it,
and no policy may take that name.

The display names, explain texts and labels are text, not storage: a patch release may
reword them ([Not stable](#not-stable)). Rewording one is not a contract change, because
`lgp result --json` keys each value by its value name in `values_by_name`
([section 4](#4-machine-readable-output)), never by its label. Element ranges and
defaults are not text: lgp applies a default when a GPO stores no value, so it shows in
`values_by_name`. The [semver table](#semver-rules) says which release may change them
(widen a range: minor; narrow a range or change a default: major).

## 2. Windows settings lgp reads

These formats and names are Microsoft's; lgp does not define them. They are listed so
that an admin knows which settings lgp honors. A minor release may add support for more;
dropping support for one is a breaking change. Parsers are in `crates/lgp-core/src`
(`regpol.rs`, `inf.rs`, `gpp/`, `inifile.rs`, `certblob.rs`, `secdesc.rs`, `wmi.rs`).

| Source in the GPO | What lgp reads | Code |
|---|---|---|
| `Machine/Registry.pol`, `User/Registry.pol` | The Linux policies above; `Software\Policies\Microsoft\Windows\System` `GroupPolicyRefreshTime`, `GroupPolicyRefreshTimeOffset`, `UserPolicyMode`, `GroupPolicyMinTransferRate`, `SlowLinkDefaultFor3G`; `Software\Microsoft\Windows\CurrentVersion\Policies\System` `DisableBkGndGroupPolicy`; `Software\Policies\Microsoft\Windows\Group Policy\{CSE GUID}` `NoSlowLink`; `Software\Policies\Microsoft\W32time\Parameters` `Type`, `NtpServer`; `Software\Policies\Microsoft\SystemCertificates\Root\Certificates\<SHA-1>` `Blob` | `engine.rs`, `cse/time.rs`, `cse/certs.rs` |
| `Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf` | `[System Access]` (password and lockout policy: `MinimumPasswordLength`, `PasswordComplexity`, `MaximumPasswordAge`, `MinimumPasswordAge`, `PasswordHistorySize`, `LockoutBadCount`, `ResetLockoutCount`, `LockoutDuration`, `AllowAdministratorLockout`), `[Group Membership]` (Restricted Groups) | `cse/security/` |
| `{Machine,User}/Scripts/scripts.ini` | `[Startup]`, `[Shutdown]`, `[Logon]`, `[Logoff]`: `<n>CmdLine`, `<n>Parameters` | `cse/scripts.rs` |
| `{Machine,User}/Preferences/...` (GPP XML) | `Groups/Groups.xml`, `Drives/Drives.xml`, `EnvironmentVariables/EnvironmentVariables.xml`, `Files/Files.xml`, `Folders/Folders.xml`, `Shortcuts/Shortcuts.xml`, `ScheduledTasks/ScheduledTasks.xml`, with item-level targeting | `cse/gpp/` |
| The GPO's `nTSecurityDescriptor`, `gPCWQLFilter`, the site's, domain's and OUs' `gPLink` and `gPOptions` (LDAP) | Security filtering (*Apply Group Policy*), WMI filters, link order, Enforced, Block Inheritance | `lgp-core/src/resolve.rs`, `crates/lgp/src/ad/` |
| Public Key Services in the configuration partition (LDAP) | Enterprise root CAs and the NTAuth store | `cse/certs.rs` |

Logon rights (*Allow/Deny log on locally*, *... through Remote Desktop Services*) are
enforced by SSSD (`ad_gpo_access_control = enforcing`), not by lgp.

## 3. Command line

Defined with clap in `crates/lgp/src/main.rs` (`Cli`, `Command`) and
`crates/lgp/src/join.rs` (`JoinArgs`, `LeaveArgs`).

| Command | Arguments and flags |
|---|---|
| `lgp` (global, before or after the subcommand) | `-v`/`--verbose` (repeatable: `-v` info, `-vv` debug), `--root <ROOT>` (a directory; hidden, for tests; not stable), `-h`/`--help`, `-V`/`--version` |
| `lgp join` | `<DOMAIN>`, `-U`/`--user <USER>` (default `Administrator`), `--ou <OU>` (a DN), `--computer-name <COMPUTER_NAME>`, `--dc <DC>` (the join and its first refresh, handed over in `/run/lgp/join-dc`, as Windows' `Add-Computer -Server`: not written to `lgp.toml`, so later refreshes discover a domain controller), `--password-stdin`, `--no-install`, `--fully-qualified-names` |
| `lgp leave` | `-U`/`--user <USER>`, `--password-stdin`, `--keep-policy` |
| `lgp update` | `--force`, `--user <USER>`, `--dry-run` |
| `lgp result` | `--user <USER>`, `--json`, `--html <FILE>` (`-` for stdout; not with `--json`), `--all-users` (needs `--html`; not with `--user` or `--json`) |
| `lgp admx` | `--out <OUT>` (a directory, default `admx`), `--lang <LANG>` (default `en-US`) |
| `lgp policies` | none |
| `lgp daemon` (hidden) | none. Run by `lgp.service`. |
| `lgp scripts` (hidden) | `<PHASE>`: `startup`, `shutdown`, `logon`, `logoff`; `--user <USER>` (needed for `logon` and `logoff`). Run by `lgp-scripts.service` and by `lgp pam`. |
| `lgp pam` (hidden) | none. Run by `pam_exec` from the PAM line ([section 5](#5-files-and-paths)); reads `PAM_USER`, `PAM_TYPE`, `PAM_SERVICE` and `KRB5CCNAME`. |

The hidden subcommands are not for admins to run, but the units and PAM lines that call
them are written to disk by `lgp join` and by the packages, so their names and arguments
are as stable as the visible ones: a 1.x binary must accept what an earlier 1.x join
wrote.

Root: `join`, `leave`, `update`, `daemon` and `scripts` refuse to run unless the
effective user is root. `result`, `admx` and `policies` run as any user.

The `--help` text of `lgp` and of every subcommand is kept in golden files,
`crates/lgp/tests/cli/<command>.help`, and `crates/lgp/src/cli_contract_tests.rs` fails
when the parser prints anything else, so a flag cannot be removed or renamed by
accident. A deliberate change rewrites them (`LGP_BLESS=1 cargo test -p lgp
cli_contract`) and is reviewed in the diff. The wording of the help is not stable
([Not stable](#not-stable)); the subcommands and flags it lists are.

### Exit codes

Defined in one place, the enum `Exit` in `crates/lgp/src/exit.rs`; `main()` exits only
through it, and a test fails on a `process::exit` or a numeric `exit(` anywhere else.
The second column names the `Exit` reasons that give each code. The code is the stable
interface: a reason may be added under an existing code in a minor release, and giving
an existing condition another code is a breaking change ([Semver rules](#semver-rules)).

| Code | `Exit` | Meaning |
|---|---|---|
| 0 | `Success` | Success. `lgp update`: the refresh ran with no error. `lgp result`: the requested result was printed or written. `--help` and `--version`. |
| 1 | `Failed`, `RefreshErrors` | An error, printed to standard error as `lgp: <message>`: not root, not joined, the domain refused, a file lgp may not write, and so on. `lgp update` also exits 1 when the refresh ran but recorded an error (the domain could not be reached and cached GPOs were applied, a GPO's SYSVOL did not answer and its cached copy was applied, or an extension's status is `error`). `lgp result` exits 1 when no result is saved for the computer or for `--user` (since 0.1.0-alpha.8). `lgp leave -U` exits 1 when the computer account could not be deleted, after it has finished leaving locally (`lgp.toml` is not kept); a `warning:` line on standard output gives the command that deletes it by hand (before, it exited 0). An account that is already gone counts as deleted: a line says so, and it exits 0. After a failed join (no `lgp.toml`; join's record and `/var/lib/lgp/join-before.json` left), `lgp leave` undoes the attempt and exits 0, and `lgp leave -U` exits 1 when the attempt got past `adcli join`, got no answer from it, or wrote the keytab (leave cannot delete the account without `lgp.toml`), after it has undone the attempt; a `warning:` line gives the commands that delete it by hand (before, both exited 1 with "not joined" and undid nothing). Without `lgp.toml` but with the record of a successful join (no `join-before.json`, a computer result that applied a GPO or does not read, cached GPOs, or an enabled `lgp.service`; policy that `lgp leave --keep-policy` kept does not count), `lgp leave` changes nothing and exits 1, saying to put `lgp.toml` back or to join again and then leave. |
| 2 | `Usage` | A usage error from the argument parser: an unknown subcommand or flag, a missing argument, flags that conflict (`--json` with `--html`, `--all-users` without `--html`, `--all-users` with `--json`). |
| 130 | `Interrupted` | `lgp join` or `lgp leave` stopped between two steps on Ctrl-C (SIGINT), after the `lgp: <message>` line. lgp ends by the signal, as any program Ctrl-C ends: 130 is what the shell shows (128 + 2), as it did before lgp caught the signal. |
| 143 | `Terminated` | The same on SIGTERM (128 + 15). |

`lgp pam` always exits 0, so that it never fails a session; its errors go to the
journal. `lgp scripts` exits 0 when a script fails (each failure is logged, and later
scripts still run, as on Windows); it exits 1 only when it cannot run the phase.

A reader that closes standard output early (`lgp result --json | head -1`) is no
error: `lgp result`, `update`, `admx` and `policies` stop printing and exit with the
command's own code, with nothing on standard error. `lgp join` and `lgp leave` drop
what they cannot print and run to the end, exiting with their own code; their log
warnings still go to standard error. A closed standard error does not change the exit
code either: the `lgp: <message>` line is dropped.

Signals during `lgp join` and `lgp leave`, from their first change to the computer to
their end. Join asks for the password (at the terminal, or from standard input with
`--password-stdin`) before its first change, so that no step after it needs the
terminal; a wrong domain or a domain controller that does not answer is therefore said
after the password is typed. What needs no network is refused before the prompt: an
empty domain name, a computer name that is not 1 to 15 characters (`--computer-name`, or the host name), a
`join-before.json` that does not read, and with `--no-install` a missing program.
Join's first change is noting how PAM, NSS, SSSD and the keytab were
(`join-before.json`) and installing packages; leave changes nothing before
the refresh lock, which it takes after its password prompt. Both let signals act at
once while they wait with no step running: Ctrl-C (SIGINT), SIGTERM and a dropped
terminal (an interactive ssh session that closed, which sends SIGHUP) end lgp at once
during join's and leave's password prompts, with nothing changed, and during leave's
wait for the refresh lock, as before, and during join's wait for the lock; there, on
Ctrl-C or SIGTERM, lgp first says that join changed nothing but the packages it
installed and `join-before.json` (how the computer was before them, which the next join
reuses), and that `lgp join` run again joins. Over the rest:

- A dropped terminal does not stop them: they run to the end, the first refresh join
  starts included, and what they print is dropped; check the result with `lgp result`
  or the journal. Join's password was asked before, so a session that drops during
  the package install does not leave join waiting at a prompt.
- Ctrl-C (SIGINT) and SIGTERM never stop them in the middle of a step (a file half
  written). lgp says `lgp: stopping when this step ends (once is enough)`, the running
  step finishes, and the command stops at the next stop point with exit code 130 or 143
  and a `lgp: stopped by ... between two steps: ...` line that says what is left. A step
  that fails meanwhile fails as before (exit 1). A second Ctrl-C changes nothing.
- Join's stop points are between its steps, from after the package install up to just
  before its first refresh. Stopped before it saves its record (before it creates the
  computer account), join changed nothing but the packages it installed and
  `join-before.json`, which the next join reuses, and `lgp join` run again joins.
  Stopped before the first refresh, the computer is joined: join starts `lgp.service` without waiting
  for it, and the service runs the first refresh. If systemctl cannot start it, a
  `warning:` line names the error; otherwise `systemctl status lgp.service` shows how it
  went. Either way join stops with 130 or 143 and its line. Stopped in between, the computer is
  part way joined, and `lgp leave` puts it back. Once `adcli join` has created the
  computer account, the line names it and what deletes it: before join has written
  `lgp.toml`, deleting it by hand (the leave of a failed join cannot), and after,
  `lgp leave -U <user>`.
- Leave has one stop point, after it has reverted Group Policy (unless
  `--keep-policy`) and stopped `lgp.service`, before it puts back PAM, SSSD and join's files; stopped there, the
  computer is still joined, and the line names the command that finishes it: `lgp leave`
  with the `-U`, `--keep-policy` and `--password-stdin` it was given. Run again, it
  still deletes the computer account `-U` asked for, and keeps Group Policy if
  `--keep-policy` asked for that.
- With no stop point left (join's first refresh, leave putting things back, and the
  leave of a failed join, which has none), Ctrl-C and SIGTERM do not stop the command:
  lgp says `lgp: cannot stop now: this part runs to its end, then lgp exits with its
  result`, and the command exits with its own result (join's first refresh may take up
  to its 30-minute limit).
- The wait for the running step can be as long as that step's time limit (the package
  install: up to 10 minutes for `apt-get update`, then 30 for the install; `adcli join`:
  180 s; every `systemctl` call lgp runs: 300 s (enabling and restarting SSSD, reloading
  systemd, enabling and starting `lgp.service`, leave's first `systemctl stop
  lgp.service`, and those of the Group Policy revert), except: leave's later `systemctl
  disable --now lgp.service lgp-scripts.service`, whose stop runs the shutdown scripts
  for up to the unit's 15 minutes: 35 minutes (2100 s); the first refresh's start of
  `lgp.service`: 30 minutes; `systemctl --user` in a logged-on user's session
  (Environment preferences): 30 s). A `systemctl` call that takes longer is stopped and
  counts as failed, as any failed call of that step would. When the stop of
  `lgp-scripts.service` takes longer, the shutdown scripts may still be running: leave
  keeps `/var/lib/lgp/scripts` and says so.
- The commands lgp runs (adcli, apt, dnf, systemctl) never get the terminal's Ctrl-C or
  hang-up: each runs in a process group of its own, which the terminal does not signal,
  and lgp passes neither on during join and leave. The running command finishes.

## 4. Machine-readable output

`lgp result --json` (and `--user <USER> --json`) prints the saved Resultant Set of Policy,
the struct `Rsop` in `crates/lgp/src/rsop.rs`, as pretty-printed JSON. It reads the result from
`/var/lib/lgp/rsop/<key>.json` ([section 5](#5-files-and-paths)), but that file is
state, not the interface: one saved by an earlier release may lack fields, and the
command prints it in this release's shape. Scripts read the command. No other
command has a machine-readable output (`--all-users` has no JSON form: it needs
`--html`); the text of `lgp update`, `lgp result` and `lgp policies` is for people
([Not stable](#not-stable)).

Schemas, one per `--json` output (JSON Schema draft 2020-12):

| Output | Schema | `schema_version` |
|---|---|---|
| `lgp result --json`, `lgp result --user <USER> --json` | [docs/schema/rsop.schema.json](schema/rsop.schema.json) | 1 |

`schema_version` is the first field of the output. It changes only with a breaking
change to the JSON (a major release); a field or enum value added in a minor release
keeps it. The published schema leaves additional properties open for that reason, so a
script validating with it keeps working across minor releases.
`crates/lgp/src/json_schema_tests.rs` validates real output against it: from the
engine's test harness (online, offline, a user, and every saved result `--all-users`
reads) and from a fixture with every field and enum value. It fails when the output has
a field the schema does not declare, or the schema declares one the output never has.

Fields of the top-level object (a field marked *omitted* is left out when empty, false
or null):

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | The schema version, 1 (added after 0.1.0-alpha.8). A result saved by an earlier release is printed with this release's version; one saved by a newer release (a higher version) is refused with exit 1. |
| `scope` | `"machine"` or `"user"` | |
| `principal` | string | `LINUX01$`, or the user name |
| `principal_dn` | string or null | Distinguished name |
| `principal_sid` | string, omitted | |
| `sids` | array of strings, omitted | The token's SIDs |
| `time` | string | When the refresh ran, local time with offset |
| `online` | bool | false: the domain was unreachable and cached GPOs applied |
| `dc` | string or null | Domain controller |
| `site` | string or null | AD site |
| `link` | object or null | `kbps` (number or null), `slow` (bool), `threshold_kbps` (number), `device` (string or null) |
| `applied` | array | In order of application: `guid`, `name`, `som` (DN of the linked container), `enforced` (bool), `version` (number) |
| `denied` | array | `guid`, `name`, `som`, `reason`: `{"reason": "<kind>"}` or, for `wmi_filter`, `{"reason": "wmi_filter", "detail": "<why>"}`; kinds `link_disabled`, `inheritance_blocked`, `inaccessible`, `scope_disabled`, `empty`, `security_filtering`, `wmi_filter` |
| `extensions` | array | Per client-side extension: `id`, `name`, `status` (`ok`, `not_applicable`, `error`), `changes` (strings), `warnings` (strings), `detail` (string or null), `items` (omitted; preference items: `gpo`, `kind`, `name`, `outcome` (`applied`, `skipped`, `failed`, `removed`), `detail` (omitted)) |
| `settings` | array | Linux policies in effect: `id`, `category`, `name`, `state` (`NotConfigured`, `Enabled`, `Disabled`), `values` (array of `[label, value]` pairs, for people), `values_by_name` (object, for scripts: see below), `winning_gpo` |
| `native` | object | Windows settings lgp honors: `refresh_minutes`, `refresh_offset_minutes`, `loopback_mode` (1 Merge, 2 Replace) (number or null each), `background_refresh_disabled` (bool); omitted when empty: `user_refresh_minutes`, `user_refresh_offset_minutes`, `user_refresh_disabled`, `slow_link_wwan`, `slow_link_allowed`, `change_watch_minutes`, `change_watch_disabled` |
| `errors` | array of strings | Errors of the refresh |
| `dry_run` | bool | Always false in a saved result: `lgp update --dry-run` saves nothing |
| `watch_fingerprint`, `watch_user_ticket`, `watch_read_at` | omitted | The change watch's own bookkeeping: not stable |

Extension ids (`extensions[].id`) as of 0.1.0-alpha.8, in processing order:
`trusted-roots`, `packages`, `gpp-groups`, `gpp-groups-user`, `gpp-drives`, `services`,
`ssh`, `sudo`, `logon`, `messages`, `sysctl`, `kmod`, `gpp-environment`,
`environment`, `gpp-environment-user`, `environment-user`, `gpp-folders`,
`gpp-folders-user`, `gpp-files`, `gpp-files-user`, `gpp-shortcuts`, `gpp-shortcuts-user`,
`pwquality`, `security`, `mac-mode`, `gnome`, `gnome-user`, `time`, `updates`,
`journald`, `firewall`, `gpp-tasks`, `gpp-tasks-user`, `scripts`, `user-scripts`
(`crates/lgp/src/cse/mod.rs`, `all()`; the test checks this list). The order is not
stable; the ids are, as `state.json` records each extension's state under its id.

The strings inside `changes`, `warnings`, `detail`, `errors` and `denied[].reason.detail`
are messages for people: their wording is not stable.

Scripts read a policy's values from `settings[].values_by_name`. Its keys are the
elements' value names (`<policy>_<element>`, such as `SshPermitRootLogin_Mode`), frozen in
[section 1](#1-linux-policies-admxadml), and its values are typed: a boolean element is a
JSON bool, a decimal element a number, a text element a string, an enum element its
stored value (such as `"prohibit-password"`), a list element or multi-line text an array
of strings, and an explicit-value list an object of value name to value (names and
values trimmed; of two entries whose names are equal once trimmed, the last one in
the natural order of the untrimmed names wins, whatever their order in Registry.pol,
as the sysctl extension applies them; natural order compares runs of digits as numbers,
so `Item2` comes before `Item10`). An enum value the policy does not define (only
possible when Registry.pol is written by other tools) is shown as stored. The extension
ignores it and reports a warning, so the setting's outcome says what applied. `values_by_name` is empty
(`{}`) when the policy is not Enabled. A result saved by a release before it existed
prints it empty until the next refresh. `settings[].values` shows the same values for
people: its labels, like `settings[].name` and `settings[].category`, are display text
whose wording a patch release may change, and its strings join a list's items with
`", "` and multi-line text's lines with `" | "`, so an item that contains either cannot be
told apart.

## 5. Files and paths

### Configuration: /etc/lgp

| Path | What | Code |
|---|---|---|
| `/etc/lgp/lgp.toml` | Written by `lgp join`. Keys: `domain`, `realm`, `computer_account`, `keytab` (default `/etc/krb5.keytab`), `domain_controller` (optional), `site` (optional), `sssd_domain` (optional), `network_timeout_secs` (default 20). An admin may edit `domain_controller`, `site` and `network_timeout_secs`. `domain_controller` is a preferred domain controller, not a pin: a refresh, the change watch and `lgp leave -U` try it first, and use the one discovery finds when it does not answer `adcli info` within `network_timeout_secs` or its LDAP read fails (up to `network_timeout_secs` plus 10 seconds). A failure is remembered for an hour in `/run/lgp/preferred-dc.json` (not asked meanwhile; once a failure is recorded, a logon does not ask it again, though the first logon before any record does); a refresh warns once when it starts failing and once when it answers again, and every time it falls back when `/run/lgp` cannot be written. `lgp leave -U` also skips it when it does not accept a connection on port 389 within a quarter of `network_timeout_secs` (2 to 10 seconds), and gives the delete through it a third of the step's remaining time; it tries the delete without it only when adcli exits 4 (a directory error: a referral, a busy or unavailable server, no LDAP answer) or 5 (no usable domain controller), or lgp's timeout ends it; never after adcli's 6 (credentials or access refused), 3 (a failed Kerberos login) or any other code. `lgp join` does not write it (earlier releases wrote it for `--dc`; such a value now works as a preference). | `config.rs` |
| `/etc/lgp/local/Machine/Registry.pol`, `/etc/lgp/local/User/Registry.pol` | Local Group Policy: applied before every GPO, and alone when the computer is not joined. Kept by `lgp leave`. | `config.rs` (`LOCAL_POLICY_DIR`), `engine.rs` |
| `/etc/lgp/environment` | The Environment policy's variables, read by `pam_env` | `cse/environment.rs` |
| `/etc/lgp/user-environment/<uid>.sh` | A user's variables (Environment preferences) | `cse/gpp/environment.rs` |
| `/etc/lgp/dconf/lgp-user-<uid>.d/` | A user's GNOME settings, compiled to `/etc/dconf/db/lgp-user-<uid>` | `cse/gnome.rs` |

### State: /var/lib/lgp

lgp's own records, read again by later releases. Mode 0600 for `state.json` and the
credential caches. Every path here is built in `state_paths.rs`, whose `DOCUMENTED` list
a test holds to this table both ways.

lgp writes each file here through a temporary dot-file in the same folder, renamed over
the file once complete. The exceptions are the originals in `backup/` and `backup/gpp/`,
each created at a name nothing had and no record names; a backup set aside in `kept/`, a hard
link to it made at a name nothing had; and the credential caches, which `kinit` writes.
A crash can leave a temporary dot-file behind; it is safe to delete.

| Path | What | Format | Code |
|---|---|---|---|
| `/var/lib/lgp/state.json` | Every file lgp manages (owner, backup of the original, and the link text when the original was a link, put back as that link: in `link`, or byte for byte in `link_bytes` when it is not UTF-8), each extension's records of what to undo, the directories lgp made | versioned, `"format": 1` | `state_paths.rs` (`STATE_FILE`), `state.rs` (`STATE_FORMAT`) |
| `/var/lib/lgp/backup/` | Originals of the files lgp replaced, with their owner and mode (without set-uid, set-gid, sticky and group or other write), restored when the policy stops applying | not parsed: copies of files, named in `state.json` | `state.rs` |
| `/var/lib/lgp/backup/gpp/` | Originals that Files preferences replaced | not parsed: copies of files, named in `state.json` | `cse/gpp/files.rs` |
| `/var/lib/lgp/kept/` | The content a file had before a failed policy write that lgp could not put back, named in that write's error: a copy, or the write's backup moved there when no copy could be written. Each takes a name nothing there has yet, and no backup is written there. lgp never reads or removes them; `lgp leave` removes the folder only when it is empty | not parsed: copies of files, written only | `state_paths.rs` (`KEPT_DIR`), `state.rs` |
| `/var/lib/lgp/join-before.json` | PAM, NSS, whether SSSD was enabled, whether `/etc/krb5.keytab` existed and which of the packages join uses were installed as dependencies, as they were before the first `lgp join` attempt installed anything, kept until a join succeeds; without `/etc/sssd/sssd.conf` or a `*.conf` in `/etc/sssd/conf.d/` then, SSSD is recorded as not enabled, with no `sss` in NSS or PAM (files named `90-lgp-*` in `conf.d` are lgp's and do not count, so neither does an admin's file of that name) | versioned, `"format": 2` | `join.rs` (`PENDING_BEFORE_FORMAT`) |
| `/var/lib/lgp/rsop/<key>.json` | The last result of each principal, for `lgp result` ([section 4](#4-machine-readable-output)). `<key>` is `machine` or `user-<name>` (lower case; characters other than letters, digits, `.`, `_` and `-` become `_`). | cache: each refresh writes it again | `rsop.rs` |
| `/var/lib/lgp/scripts/machine/`, `/var/lib/lgp/scripts/user/<user>/` | The GPO scripts of each phase (`<Phase>/NNN-<name>`) and their `manifest.json` | cache: each refresh writes it again from the GPOs | `cse/scripts.rs` |
| `/var/lib/lgp/machine.ccache` | The computer's Kerberos ticket for refreshes | cache: `kinit` gets a new ticket; lgp does not parse it | `ad/mod.rs` |
| `/var/lib/lgp/watch.ccache` | The change watch's own ticket | cache: replaced when it expires or the domain refuses it | `ad/mod.rs` |

The JSON inside these files other than `rsop/*.json` is internal: only lgp reads it.

**Versioned** files start with `"format": <n>`, the format this lgp writes; a file
without one is format 0 (the 0.1.0 alphas). lgp reads every older format, migrating it
one format at a time, and writes the current one at its next save. A file of a format
newer than the running lgp knows is refused: `lgp update`, `lgp leave`, `lgp join` and
the daemon's refreshes stop before they change anything, with an error naming both
formats, and leave the file byte for byte as it was. So a downgrade, after an upgrade,
to a release with format numbers stops safely, and installing the newer lgp again
continues. A field added to a versioned file raises its format too: an lgp that does not
know the field would drop it when it writes the file back. The 0.1.0 alphas have no format check: one reads a format 1 file as its own
(it ignores the field) and writes it back without one. `lgp result` reads only the
result files and keeps working.

An extension's record in `state.json` that does not read (written by a newer lgp, or
damaged) is never taken for an empty one: that extension fails with an error in
`lgp result`, does nothing, and its record is kept in the file unchanged. The other
extensions apply, except those that read that record too, which fail with it by
design: Security Settings (Restricted Groups) reads the Local Users and Groups
preferences' record (`gpp-groups`); Local Users and Groups, and Local Account Security
offline, read the Security Settings record (`security`); Environment reads the
Environment preferences' variables (`gpp-environment-vars`, and per user
`gpp-environment-vars:<user>`); Desktop (GNOME) for the computer and for users share the
record `gnome`. `lgp join` and `lgp leave` stop before they change anything on join's own
record, and `lgp leave` on a Drive Maps record (`gpp-drives:<user>`). `lgp leave` keeps
`state.json` and `lgp.toml` while a record could not be read, whatever it holds, and
names it.

**Caches** may be deleted, or found damaged, at any time: lgp treats a missing or
damaged one as absent and the next refresh writes it again (until then `lgp result`
reports a damaged result file, and `lgp scripts` a damaged manifest).

A result file is the exception to "treated as absent" where absent would change the
system. This covers a result that is damaged, and one a newer lgp wrote (a higher
`schema_version`, after a downgrade). Online, a refresh still replaces it like any
cache. On a joined computer, a refresh that cannot read the domain stops before it
changes anything. The cached GPOs it would apply again are the ones that result lists,
so a refresh that took the result for absent would revert them all. A user refresh also
stops, online too, while the computer's result is such a file, because it reads loopback
processing, the slow link settings and the computer's identity from it. The error gives
why the domain could not be read and names the file. A refresh with the domain reachable
replaces the file, and for the computer's result that is `sudo lgp update`; for a newer
one, upgrading lgp works too. On a computer not joined to a domain, a refresh replaces
such a file.

While the computer's result is such a file, the daemon keeps to the refresh settings it
last read from it (background refresh turned off by policy stays off), runs no background
refresh of user policy, and says so once in the journal, as a warning. A daemon that has
read none since it started does not know what policy says: it uses the defaults, so that
its next refresh, or its change watch within about 7 minutes, replaces the file when the
domain is reachable.

### Cache and runtime

| Path | What |
|---|---|
| `/var/cache/lgp/gpo/{GUID}/` | Each applied GPO's SYSVOL folder, downloaded once per version (`.lgp-version` marks the version); a GPO of another domain of the forest in `{GUID}@DOMAIN/` |
| `/var/cache/lgp/gpp-files/` | Files preferences' downloads, emptied after each item |
| `/run/lgp-refresh.lock` | The refresh lock (`flock`). `/run/lgp.lock`, the lock of lgp 0.1.0-alpha.8 and earlier, is taken too, so an older lgp still running during an upgrade waits |
| `/run/lgp-join.lock` | The join lock (`flock`, made as the refresh lock: 0600, root's, never deleted): `lgp join` and `lgp leave` each hold it for their whole run, before the refresh lock; no refresh takes it |
| `/run/lgp/` | `sessions/`, `logon-pending/`, `drives/`, `verify/`, `preferred-dc.json` (the preferred domain controller's last failure), `join-dc` (0600: the domain controller `lgp join --dc` used, taken and removed by the first computer refresh; ignored and removed when older than 10 minutes or about another domain; removed by `lgp leave`): runtime state, gone at reboot |

The cache may be deleted at any time: the next refresh downloads again. The layout of
`/var/cache/lgp` and `/run/lgp` is not stable.

### systemd units

| Unit | Runs | Installed |
|---|---|---|
| `lgp.service` | `ExecStartPre=-/usr/sbin/lgp update`, `ExecStart=/usr/sbin/lgp daemon` | `/usr/lib/systemd/system` by the packages, `/etc/systemd/system` by `lgp join` from the tarball; enabled by `lgp join`, disabled by `lgp leave` |
| `lgp-scripts.service` | `ExecStart=/usr/sbin/lgp scripts startup`, `ExecStop=/usr/sbin/lgp scripts shutdown` | as above |

Text in `packaging/systemd/`, compiled in as `units::UNITS` (`crates/lgp/src/units.rs`).
The binary is `/usr/sbin/lgp` (`config::INSTALLED_BINARY`).

### PAM

The session hook, in `crates/lgp/src/units.rs`:

* `PAM_LINE`: `session     optional      pam_exec.so quiet /usr/sbin/lgp pam`
* `PAM_ENV_LINE`: `session     optional      pam_env.so readenv=1 envfile=/etc/lgp/environment`

Installed by `lgp join`: on the Debian family as the pam-auth-update profile
`/usr/share/pam-configs/lgp`; on the Red Hat family in the authselect custom profile
`/etc/authselect/custom/lgp`; on SUSE in each logon service's file in `/etc/pam.d` that
includes `common-session` (an `/etc/pam.d` copy of a service only in `/usr/lib/pam.d`);
on Arch in `/etc/pam.d/system-login`, with the SSSD lines (pam_localuser,
pam_systemd_home, pam_sss, pam_mkhomedir) in `/etc/pam.d/system-auth`; elsewhere the admin adds the lines
(`pam_setup.rs`, `pam_setup/stack.rs`). On SUSE and Arch each block follows a marker line,
by which `lgp leave` finds what to take out, also of an earlier release's join:

* `# lgp: user policy, environment, logon and logoff scripts (added by lgp join, removed by lgp leave)`
* `# lgp: SSSD logons and home directories (added by lgp join, removed by lgp leave)`

The list of files is in `state.json` (join's record). The
account lockout and password history policies add the pam-auth-update profiles
`lgp-faillock`, `lgp-faillock-authsucc`, `lgp-faillock-authfail` and `lgp-pwhistory`, or the
authselect features `with-faillock` and `with-pwhistory`, while they apply.

### Files lgp writes on the system

Each is recorded in `state.json` and removed, or the original restored, when its policy
stops applying or at `lgp leave`. lgp's own files carry `lgp` in their name or folder, so an
admin can tell them apart; that naming is stable, the paths below may grow. The exceptions
are files whose name the program that reads them decides, listed
[below the table](#files-without-lgp-in-their-name):

| Path | Policy | Code |
|---|---|---|
| `/etc/ssh/sshd_config.d/00-lgp.conf`, `/etc/ssh/lgp-banner` | SSH Server | `cse/ssh.rs` |
| `/etc/sudoers.d/lgp`, `/etc/sudoers.d/lgp-admins` | Privileges, Local Users and Groups, Restricted Groups | `cse/sudo.rs`, `cse/gpp/local_users_groups.rs` |
| `/etc/sssd/conf.d/90-lgp-logon.conf` | Logon | `cse/logon.rs` |
| `/etc/sssd/conf.d/90-lgp-ntauth.conf`, `/etc/sssd/pki/lgp-ntauth.pem` | Smart card NTAuth | `cse/certs.rs` |
| `/usr/local/share/ca-certificates/lgp/`, `lgp-<sha1>.pem` in `/etc/pki/ca-trust/source/anchors/` (RHEL family), `/etc/pki/trust/anchors/` (SUSE) or `/etc/ca-certificates/trust-source/anchors/` (Arch) | Trusted root certificates | `cse/certs.rs` |
| `/etc/sysctl.d/90-lgp.conf`, `/etc/modprobe.d/lgp.conf` | Kernel and Devices | `cse/kernel.rs` |
| `/etc/profile.d/lgp-environment.sh`, `/etc/environment.d/99-lgp.conf`, `/etc/systemd/system.conf.d/90-lgp.conf` | Environment | `cse/environment.rs` |
| `/etc/profile.d/lgp-user-environment.sh`, `/etc/systemd/user-environment-generators/90-lgp-user-environment` | Environment preferences | `cse/gpp/environment.rs` |
| `/etc/security/pwquality.conf.d/90-lgp.conf` | Password quality | `cse/pwquality.rs` |
| `/etc/dconf/db/local.d/90-lgp`, `/etc/dconf/db/local.d/locks/90-lgp` | Desktop (GNOME) | `cse/gnome.rs` |
| `/etc/systemd/timesyncd.conf.d/60-lgp.conf`, chrony `lgp.sources` / `lgp.conf` (openSUSE: `/etc/chrony.d/lgp.conf`) | Time servers | `cse/time.rs` |
| `/etc/login.defs.d/60-lgp.defs`, only where there is no `/etc/login.defs` (openSUSE) | Password ages (Security Settings) | `cse/security/account.rs` |
| `/etc/apt/apt.conf.d/52lgp-unattended-upgrades`, `/etc/dnf/automatic.conf.d/60-lgp.conf` (dnf5), `/etc/systemd/system/{apt-daily,apt-daily-upgrade,dnf-automatic,dnf5-automatic}.timer.d/60-lgp.conf` | Automatic updates | `cse/updates.rs` |
| `/etc/systemd/journald.conf.d/60-lgp.conf` | System journal | `cse/journald.rs` |
| nftables table `inet lgp` | Firewall | `cse/firewall.rs` |
| `/etc/systemd/system/lgp-task-<name>-<hash>.{service,timer}` | Scheduled Tasks preferences | `cse/gpp/scheduled_tasks.rs` |

#### Files without lgp in their name

lgp makes these where they are missing, under the only name the program reads; each is in
`state.json` and goes when its policy does, and none is stable as a path:

* `/etc/chrony.d/<name>.conf` on openSUSE: a copy of the vendor's
  `/usr/etc/chrony.d/<name>.conf` (`pool.conf`) with its servers commented out by
  `#lgp-off: `. chrony reads a name once, from `/etc` first, so only a file of the same name
  turns the vendor's off. An admin's own file of that name is edited instead, with a backup.
* `/etc/security/faillock.conf` and `/etc/security/pwhistory.conf` (Security Settings, with
  pam-auth-update or authselect), `/etc/motd`, `/etc/issue` and `/etc/issue.net` (Messages),
  `/etc/dconf/profile/user` (Desktop), and, from `lgp join`, `/etc/krb5.conf`,
  `/etc/sssd/sssd.conf`, `/etc/nsswitch.conf` and the `/etc/pam.d` copies of [PAM](#pam)
  where a distribution has only the vendor's.

lgp also edits files it does not own (`/etc/hosts`, `/etc/krb5.conf`,
`/etc/sssd/sssd.conf`, `/etc/nsswitch.conf`, `/etc/login.defs`, `/etc/selinux/config`,
`/etc/dnf/automatic.conf`, ...), each with a backup in `/var/lib/lgp/backup/`.

## 6. Invoke-LgpUpdate.ps1

`tools/windows/Invoke-LgpUpdate.ps1`, shipped in the repository and the release tarball;
tested by `tools/windows/Test-InvokeLgpUpdate.ps1` under PowerShell 7 and Windows
PowerShell 5.1. That script holds the golden list of the parameter sets, parameters, output
properties and `Status` values below, and fails when the script or this section differs.

Parameters (two parameter sets, `Gpo` the default; a parameter from the other set, or a
value out of range, is a parameter error):

| Parameter | Set | Type | Meaning |
|---|---|---|---|
| `-Gpo` | Gpo (mandatory) | string | Display name of the GPO to touch |
| `-OU` | OU (mandatory) | string | DN of the OU whose Linux computers refresh, with its child OUs |
| `-Computer` | OU | string[] | Only these computers of the OU (name, DNS host name or sAMAccountName) |
| `-Force` | OU | switch | Runs `lgp update --force` |
| `-User` | OU | string | Account to sign in with over SSH |
| `-AcceptNewHostKey` | OU | switch | `StrictHostKeyChecking=accept-new` |
| `-ThrottleLimit` | OU | int, 1 to 100, default 10 | Computers at a time |
| `-TimeoutSeconds` | OU | int, 10 to 3600, default 300 | Wait for one computer |
| `-SshPath` | OU (hidden) | string | Path of `ssh.exe`, for the tests; not stable |
| `-WhatIf`, `-Confirm` | both | | `SupportsShouldProcess` |

Output, properties in this order:

* `-Gpo`: one object with `Gpo`, `ComputerVersion`, `RefreshRequest`, `Note`.
  `RefreshRequest` is the time written, UTC, `yyyy-MM-ddTHH:mm:ssZ`.
* `-OU`: one object per computer with `Computer`, `Status`, `ExitCode`, `Detail`.
  `ExitCode` is the ssh exit code (`lgp update`'s, or 255 from ssh), or empty when ssh did
  not run or was stopped.
  `Status` is `Succeeded`, `Failed`, `Failed (ssh)`, `Failed (timeout; ssh stopped)`,
  `Skipped (invalid host name)` or `Skipped`. A `-Computer` name that finds no Linux
  computer in the OU gets a `Skipped` row; so do a blank name, `$null` and an empty list
  (`-Computer @()`): one `Skipped` row with a blank `Computer`, never the whole OU.
  With `-WhatIf`, only the rows of skipped computers are output.

The `Detail` and `Note` texts are not stable.

| Exit code | When |
|---|---|
| 0 | `-OU`: every computer succeeded (with `-WhatIf`: none was skipped). `-Gpo`: the GPO was touched |
| 1 | `-OU`: a computer was skipped or failed, or the OU has no Linux computer (with `-WhatIf` too). `-Gpo`: a terminating error (the GPO not found, no right to edit it, no GroupPolicy module). Either: a parameter error |

This is the process's exit code under `powershell -File` (a scheduled task, say). At a
prompt or in another script, `$LASTEXITCODE` is set to the same code, 0 included; not by a
terminating error, which is thrown to the caller.

## 7. WMI namespace root\LinuxGP

`crates/lgp-core/src/wmi.rs` (`LINUX_NAMESPACE`, `LINUX_CLASS`); the property values come
from `Distro::wmi_facts` in `crates/lgp/src/distro.rs`. WMI filters stored in AD use
these names, so they are frozen:

* Namespace `root\LinuxGP` (case-insensitive), query language WQL.
* Class `LinuxGP_OperatingSystem`, properties (strings): `ID`, `IDLike`, `VersionID`,
  `VersionCodename`, `Name`, `PrettyName` (from `/etc/os-release`), `Family` (`debian`,
  `redhat`, `suse`, `arch`, `unknown`), `Hostname`, `KernelRelease`, `Architecture` (Rust's
  `std::env::consts::ARCH`: `x86_64`, `aarch64`, ...).
* A filter with a query in any other namespace does not match a Linux computer: the GPO
  is denied, as one whose filter does not parse.

A minor release may add properties, classes and WQL operators.

## 8. Packages and building

| Item | Value | Defined in |
|---|---|---|
| Package name | `lgp` (`.deb`, `.rpm`) | `packaging/nfpm.yaml` |
| Package version | the Cargo version; a prerelease `0.1.0-alpha.8` is `0.1.0~alpha.8-1` | `packaging/nfpm.yaml` |
| Installed files | `/usr/sbin/lgp`, `/usr/lib/systemd/system/lgp.service`, `/usr/lib/systemd/system/lgp-scripts.service`, `/usr/share/lgp/admx/LinuxGP.admx`, `/usr/share/lgp/admx/en-US/LinuxGP.adml`, `/usr/share/doc/lgp/` | `packaging/nfpm.yaml` |
| Release assets | a `.deb` and an `.rpm` per architecture, `lgp-v<version>-<target>.tar.gz` (targets `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`: the binary, `admx/`, `docs/`, `tools/windows/Invoke-LgpUpdate.ps1`), `SHA256SUMS`, `SHA256SUMS.sigstore.json` (cosign bundle) | `.github/workflows/release.yml`, `packaging/build.sh` |
| Release signatures | every asset except `SHA256SUMS.sigstore.json` has Sigstore build provenance in the repository's attestations; `SHA256SUMS` is signed keylessly, `SHA256SUMS.sigstore.json` being that signature; both by the identity `https://github.com/ssan9876/lgp/.github/workflows/release.yml@refs/tags/v<version>`, issuer `https://token.actions.githubusercontent.com` ([docs/install.md, "Verifying a release"](install.md#verifying-a-release)) | `.github/workflows/release.yml`, checked by `release_doc_tests.rs` |
| Package repositories | apt: `https://ssan9876.github.io/lgp/deb`, suites `stable` and `testing`, component `main`, architectures `amd64` and `arm64`; dnf: `https://ssan9876.github.io/lgp/rpm/stable` and `https://ssan9876.github.io/lgp/rpm/testing` (x86_64 and aarch64); public key `lgp-archive-keyring.gpg` (binary) and `RPM-GPG-KEY-lgp` (armored) at the site's root; `stable` has releases, `testing` releases and pre-releases ([docs/install.md, "Installing from the package repositories"](install.md#installing-from-the-package-repositories)) | `.github/workflows/release.yml`, `packaging/repo/`, checked by `packaging/repo/e2e-test.sh` |
| Package dependencies | what `lgp join` installs (`join::required_packages`), minus `krb5-user` on Debian | `packaging/nfpm.yaml`, checked by a test in `units.rs` |
| Minimum Rust version | 1.85 (`rust-version`) | `Cargo.toml` |
| Crates | `lgp` (the binary) and `lgp-core` (the parsers): not published; `lgp-core`'s Rust API is not stable | `Cargo.toml` |

Installing a package starts nothing; `lgp join` does. Removing it stops and disables the
units; `lgp leave` before removal reverts the policy.

## Semver rules

From 1.0.0. *Breaking* means a major release; anything not listed for a surface is a
patch-level change only if it fixes a bug against this document.

| Surface | Patch (1.0.x) | Minor (1.x.0) | Major |
|---|---|---|---|
| Linux policies (ADMX) | Fix a policy's behaviour; reword display names, explain texts and labels (in `lgp result --json` they are display text; scripts key on `values_by_name`) | Add a policy, an element, a category or an enum value; widen a decimal range | Rename or remove a policy id, element id, category id, registry key, value name or enum value; move a category in the tree; change a value's type or meaning; narrow a range; change an element's default |
| Windows settings lgp reads | Fix how one is read | Support another setting or preference type | Stop supporting one |
| Command line | Fix a flag's behaviour; change help text | Add a subcommand, a flag or a value; add an exit-code meaning under an existing code | Rename or remove a subcommand or flag (hidden ones included); change a default; give an existing condition another exit code; make an optional argument required |
| `--json` output | | Add a field; add a value to an enum (`status`, `reason`, `outcome`, `state`); add an extension id | Rename or remove a field; change a field's type; rename an extension id or enum value. Each raises `schema_version` and changes the schema in `docs/schema/`. |
| State files (`/var/lib/lgp`) | | Add a file; add a field to a result or manifest file (a cache); add a field to a versioned file, or change one, by raising its `format` with a migration from every earlier one | Drop the reading of an older format. Every 1.x release reads the state of every earlier 1.x (and of the last alpha, migrated on first run) and refuses a state written by a newer format rather than misread it. |
| Configuration (`/etc/lgp`) | | Add an optional key | Rename or remove a key; change a default's meaning |
| Units, PAM lines, binary path | Change a unit's ordering or timeouts | Add a unit or a PAM line | Rename a unit or move `/usr/sbin/lgp`; change a PAM line so that an earlier join's line stops working |
| Files lgp writes | Change their contents to fix a bug | Write a new file | Rename one in a way that leaves the old one behind on upgrade (an upgrade must take over or remove what an earlier release wrote) |
| `Invoke-LgpUpdate.ps1` | Fix a status or detail | Add a parameter or an output property | Rename or remove a parameter or output property; change an exit code |
| WMI `root\LinuxGP` | | Add a property or class | Rename or remove a namespace, class or property; change a property's values (`Family`) |
| Packages | Change a recommends | Add a dependency the join already needs; raise the minimum Rust version (the CHANGELOG names the new one) | Rename the package; move an installed file; rename a release asset or change the signing identity (scripts verify with it); move a package repository, rename a channel or a key file (clients are configured with them) |

Every change to a stable surface gets a CHANGELOG entry; a breaking one gets an upgrade
note.

## Not stable

These may change in any release, without a major version:

* The human-readable output of every command: `lgp update`, `lgp result` (text),
  `lgp policies`, `lgp join`, `lgp leave`, `lgp admx`, their wording, layout and order.
  Scripts should read `lgp result --json` and the exit code instead.
* The wording and layout of `--help` (the subcommands and flags it lists are stable;
  its golden files change with any wording).
* The HTML report of `lgp result --html`: its layout, sections, CSS and wording.
* Log and journal lines (`journalctl -u lgp`), their wording and levels.
* Error messages, including the `lgp: ` messages on standard error and the strings in
  the JSON's `changes`, `warnings`, `detail` and `errors`.
* The display text in the JSON's settings: `settings[].name`, `settings[].category`,
  and the labels and joined strings of `settings[].values` (scripts read
  `settings[].values_by_name`).
* The order of extensions and of their changes.
* The hidden `--root` flag and `Invoke-LgpUpdate.ps1 -SshPath`, which exist for tests.
* The internal JSON of `state.json`, `join-before.json` and `scripts/*/manifest.json`, the
  layout of `/var/cache/lgp` and `/run/lgp`, and the change watch's fields
  (`watch_fingerprint`, `watch_user_ticket`, `watch_read_at`).
* The Rust API of the `lgp-core` and `lgp` crates.
* Timing: the refresh interval's defaults are Windows', but how lgp schedules a refresh
  within them, how long it waits for a lock, and how many LDAP searches it makes.
