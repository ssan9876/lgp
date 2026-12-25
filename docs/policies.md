# Linux policy reference

<!-- Generated from policies/linux.yaml by `LGP_BLESS=1 cargo test -p lgp-core policy_doc`. Do not edit by hand. -->

Every Linux policy of lgp (46), as the Group Policy Management Editor shows it once `LinuxGP.admx` and `en-US/LinuxGP.adml` are in the domain's Central Store. This page is generated from [policies/linux.yaml](../policies/linux.yaml), the file the templates and the lgp agent are built from; `lgp policies` prints the same list on a Linux computer.

## Reading this page

* **Path**: where the policy is in the editor. Class Machine is under Computer Configuration, class User under User Configuration.
* **Registry**: where a GPO's `Registry.pol` stores the policy, under `HKLM` (Computer Configuration) or `HKCU` (User Configuration). The value named after the policy id is DWORD 1 when the policy is Enabled and 0 when it is Disabled; it is absent when the policy is Not Configured. Each option is the value `<PolicyId>_<OptionId>` under the same key. A list option is the subkey of that name, with one REG_SZ value per entry: `Item1`, `Item2`, ... for a list, the name the admin typed for a name/value list. These names are frozen for lgp 1.x (docs/COMPATIBILITY.md).
* **Default**: what the editor fills in when you enable the policy, and what lgp uses when a GPO stores no value for the option.
* **Not Configured and Disabled**: a policy is Disabled the same as Not Configured unless its description says what Disabled does. When a policy that lgp applied is no longer Enabled (Disabled, Not Configured, or its GPO no longer applies), lgp undoes what it did for it: files it wrote are removed, files it changed are restored, and services and kernel parameters return to their earlier state. Where the description says more (packages, for example), the description applies.

## Policies

| Policy | Class | Path under Linux | Id |
|---|---|---|---|
| [Permit root login over SSH](#SshPermitRootLogin) | Machine | SSH Server | `SshPermitRootLogin` |
| [Allow password authentication over SSH](#SshPasswordAuthentication) | Machine | SSH Server | `SshPasswordAuthentication` |
| [Restrict SSH logins to groups](#SshAllowGroups) | Machine | SSH Server | `SshAllowGroups` |
| [Maximum SSH authentication attempts](#SshMaxAuthTries) | Machine | SSH Server | `SshMaxAuthTries` |
| [Allow X11 forwarding](#SshX11Forwarding) | Machine | SSH Server | `SshX11Forwarding` |
| [Disconnect idle SSH sessions](#SshIdleTimeout) | Machine | SSH Server | `SshIdleTimeout` |
| [SSH pre-login banner](#SshBanner) | Machine | SSH Server | `SshBanner` |
| [Additional sshd directives](#SshCustomDirectives) | Machine | SSH Server | `SshCustomDirectives` |
| [Grant full sudo rights](#SudoAdmins) | Machine | Privileges (sudo) | `SudoAdmins` |
| [Additional sudoers rules](#SudoRules) | Machine | Privileges (sudo) | `SudoRules` |
| [Restrict which domain accounts can log on](#LogonRestrict) | Machine | Logon | `LogonRestrict` |
| [Pre-login message (/etc/issue)](#LogonBanner) | Machine | Messages and Banners | `LogonBanner` |
| [Message of the day (/etc/motd)](#Motd) | Machine | Messages and Banners | `Motd` |
| [Kernel parameters (sysctl)](#SysctlSettings) | Machine | Kernel and Devices | `SysctlSettings` |
| [Prevent kernel modules from loading](#BlockedKernelModules) | Machine | Kernel and Devices | `BlockedKernelModules` |
| [Deny all access to USB storage devices](#BlockUsbStorage) | Machine | Kernel and Devices | `BlockUsbStorage` |
| [Install packages](#SoftwareInstall) | Machine | Software | `SoftwareInstall` |
| [Remove packages](#SoftwareRemove) | Machine | Software | `SoftwareRemove` |
| [Services that must run](#ServicesEnable) | Machine | Services | `ServicesEnable` |
| [Services that must not run](#ServicesDisable) | Machine | Services | `ServicesDisable` |
| [Services that are prohibited](#ServicesMask) | Machine | Services | `ServicesMask` |
| [Turn on the lgp firewall](#FirewallEnable) | Machine | Firewall | `FirewallEnable` |
| [Allow inbound TCP ports](#FirewallAllowTcp) | Machine | Firewall | `FirewallAllowTcp` |
| [Allow inbound UDP ports](#FirewallAllowUdp) | Machine | Firewall | `FirewallAllowUdp` |
| [System environment variables](#EnvironmentVariables) | Machine | Environment | `EnvironmentVariables` |
| [Proxy server](#Proxy) | Machine | Environment | `Proxy` |
| [User environment variables](#UserEnvironmentVariables) | User | Environment | `UserEnvironmentVariables` |
| [Password quality for local accounts](#PasswordQuality) | Machine | Security | `PasswordQuality` |
| [Apply password age policy to existing local accounts](#PasswordAgeExistingAccounts) | Machine | Security | `PasswordAgeExistingAccounts` |
| [SELinux mode](#SelinuxMode) | Machine | Security | `SelinuxMode` |
| [AppArmor profiles in complain mode](#AppArmorComplainProfiles) | Machine | Security | `AppArmorComplainProfiles` |
| [Trust the enterprise root CAs published in Active Directory](#EnterpriseRoots) | Machine | Security | `EnterpriseRoots` |
| [Trust the NTAuth store for smart-card logon (SSSD)](#SmartcardNtAuth) | Machine | Security | `SmartcardNtAuth` |
| [Screen lock](#GnomeScreenLock) | Machine | Desktop (GNOME) | `GnomeScreenLock` |
| [GNOME settings (dconf)](#GnomeSettings) | Machine | Desktop (GNOME) | `GnomeSettings` |
| [Desktop wallpaper](#UserGnomeWallpaper) | User | Desktop (GNOME) | `UserGnomeWallpaper` |
| [Screen saver (blank the screen when idle)](#UserGnomeScreenSaver) | User | Desktop (GNOME) | `UserGnomeScreenSaver` |
| [Password protect the screen (lock screen)](#UserGnomeScreenLock) | User | Desktop (GNOME) | `UserGnomeScreenLock` |
| [Favorite applications](#UserGnomeFavoriteApps) | User | Desktop (GNOME) | `UserGnomeFavoriteApps` |
| [Network proxy (GNOME)](#UserGnomeProxy) | User | Desktop (GNOME) | `UserGnomeProxy` |
| [GNOME settings for the user (dconf)](#UserGnomeSettings) | User | Desktop (GNOME) | `UserGnomeSettings` |
| [User Group Policy refresh interval](#UserPolicyRefresh) | Machine | Group Policy | `UserPolicyRefresh` |
| [Refresh when Group Policy changes](#ChangeWatch) | Machine | Group Policy | `ChangeWatch` |
| [Time servers](#TimeServers) | Machine | System | `TimeServers` |
| [Automatic updates](#AutomaticUpdates) | Machine | System | `AutomaticUpdates` |
| [System journal (journald)](#JournaldLimits) | Machine | System | `JournaldLimits` |

## Linux > SSH Server

<a id="SshPermitRootLogin"></a>

### Permit root login over SSH

| | |
|---|---|
| Id | `SshPermitRootLogin` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshPermitRootLogin` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Root login | choice: `no` (No), `prohibit-password` (Only with SSH keys (prohibit-password)), `yes` (Yes) | `no` (No) | `SshPermitRootLogin_Mode` (REG_SZ: the choice's value) |

Controls whether the root account may log in over SSH (sshd PermitRootLogin).

If you enable this policy, choose No, Only with keys, or Yes.

If you disable this policy, root login over SSH is denied (PermitRootLogin no).

If you do not configure this policy, the distribution's sshd configuration applies.

Written to /etc/ssh/sshd_config.d/00-lgp.conf and validated with `sshd -t` before sshd is reloaded.

<a id="SshPasswordAuthentication"></a>

### Allow password authentication over SSH

| | |
|---|---|
| Id | `SshPasswordAuthentication` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshPasswordAuthentication` (REG_DWORD: 1 Enabled, 0 Disabled) |

No options: the policy is Enabled, Disabled or Not Configured.

If you enable this policy, users may log in over SSH with a password (Kerberos/AD passwords included).

If you disable this policy, SSH requires keys, certificates or GSSAPI (PasswordAuthentication no, KbdInteractiveAuthentication no).

If you do not configure this policy, the distribution's default applies.

<a id="SshAllowGroups"></a>

### Restrict SSH logins to groups

| | |
|---|---|
| Id | `SshAllowGroups` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshAllowGroups` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Groups allowed to log in over SSH | list | empty | subkey `SshAllowGroups_Groups`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, only members of the listed groups may log in over SSH (sshd AllowGroups). Enter group names as Linux sees them (for example "linux admins" or "linux admins@corp.example.com" when fully qualified names are in use).

Local accounts are restricted too, root included: to keep local administrators' SSH access, also list a local group such as "sudo" (Debian/Ubuntu) or "wheel" (RHEL).

Leave the list empty to impose no restriction. If you disable or do not configure this policy, sshd does not restrict logins by group.

<a id="SshMaxAuthTries"></a>

### Maximum SSH authentication attempts

| | |
|---|---|
| Id | `SshMaxAuthTries` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshMaxAuthTries` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Attempts per connection | number, 1 to 100 | 4 | `SshMaxAuthTries_Tries` (REG_DWORD) |

If you enable this policy, sshd disconnects a client after this many failed authentication attempts (MaxAuthTries).

<a id="SshX11Forwarding"></a>

### Allow X11 forwarding

| | |
|---|---|
| Id | `SshX11Forwarding` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshX11Forwarding` (REG_DWORD: 1 Enabled, 0 Disabled) |

No options: the policy is Enabled, Disabled or Not Configured.

If you enable this policy, X11 forwarding over SSH is allowed. If you disable it, X11 forwarding is turned off. If you do not configure it, the distribution's default applies.

<a id="SshIdleTimeout"></a>

### Disconnect idle SSH sessions

| | |
|---|---|
| Id | `SshIdleTimeout` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshIdleTimeout` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Check interval (seconds) | number, 1 to 86400 | 300 | `SshIdleTimeout_IntervalSeconds` (REG_DWORD) |
| Unanswered checks before disconnecting | number, 1 to 100 | 3 | `SshIdleTimeout_CountMax` (REG_DWORD) |

If you enable this policy, sshd checks idle clients every N seconds and disconnects them after the given number of unanswered checks (ClientAliveInterval / ClientAliveCountMax).

<a id="SshBanner"></a>

### SSH pre-login banner

| | |
|---|---|
| Id | `SshBanner` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshBanner` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Banner text | multi-line text | empty | `SshBanner_Text` (REG_MULTI_SZ) |

If you enable this policy, this text is shown to SSH clients before authentication (sshd Banner).

<a id="SshCustomDirectives"></a>

### Additional sshd directives

| | |
|---|---|
| Id | `SshCustomDirectives` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > SSH Server |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\SSH`, value `SshCustomDirectives` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| sshd_config lines | list | empty | subkey `SshCustomDirectives_Lines`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, each list entry is added as one line of sshd configuration, for example "AllowTcpForwarding no". The result is validated with `sshd -t`; if validation fails, the previous configuration is kept and the error is reported by `lgp result`.

## Linux > Privileges (sudo)

<a id="SudoAdmins"></a>

### Grant full sudo rights

| | |
|---|---|
| Id | `SudoAdmins` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Privileges (sudo) |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Sudo`, value `SudoAdmins` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Groups | list | empty | subkey `SudoAdmins_Groups`: values `Item1`, `Item2`, ... (REG_SZ) |
| Users | list | empty | subkey `SudoAdmins_Users`: values `Item1`, `Item2`, ... (REG_SZ) |
| Do not ask for a password (NOPASSWD) | check box | not checked | `SudoAdmins_NoPassword` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, the listed groups and users may run any command as any user with sudo. This is the Linux counterpart of adding them to the local Administrators group.

Enter names as Linux sees them, for example "Linux Admins" or "jdoe". Written to /etc/sudoers.d/lgp and validated with `visudo -c` first.

If you disable or do not configure this policy, lgp grants no sudo rights.

<a id="SudoRules"></a>

### Additional sudoers rules

| | |
|---|---|
| Id | `SudoRules` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Privileges (sudo) |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Sudo`, value `SudoRules` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| sudoers lines | list | empty | subkey `SudoRules_Rules`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, each entry is added as one line of sudoers syntax, for example "%helpdesk ALL=(root) /usr/bin/systemctl restart nginx". The file is validated with `visudo -c`; if validation fails, nothing is changed and the error is reported.

## Linux > Logon

<a id="LogonRestrict"></a>

### Restrict which domain accounts can log on

| | |
|---|---|
| Id | `LogonRestrict` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Logon |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Logon`, value `LogonRestrict` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Allowed groups | list | empty | subkey `LogonRestrict_AllowGroups`: values `Item1`, `Item2`, ... (REG_SZ) |
| Allowed users | list | empty | subkey `LogonRestrict_AllowUsers`: values `Item1`, `Item2`, ... (REG_SZ) |
| Denied groups | list | empty | subkey `LogonRestrict_DenyGroups`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, only members of the allowed groups, or the allowed users, can log on to this computer with a domain account, and members of the denied groups cannot. Names are looked up in Active Directory (nested groups count).

This adds to the Windows logon rights SSSD already enforces from your GPOs ("Allow log on locally", "Deny log on through Remote Desktop Services", ...). Local accounts such as root are not affected.

If an allowed group cannot be found in the directory, the previous configuration is kept and an error is reported, so a typo cannot lock everyone out.

## Linux > Messages and Banners

<a id="LogonBanner"></a>

### Pre-login message (/etc/issue)

| | |
|---|---|
| Id | `LogonBanner` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Messages and Banners |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Messages`, value `LogonBanner` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Message text | multi-line text | empty | `LogonBanner_Text` (REG_MULTI_SZ) |

If you enable this policy, this text is shown on the console and to network logins before the user signs in, like "Interactive logon: Message text for users attempting to log on" on Windows. Written to /etc/issue and /etc/issue.net; the originals are restored when the policy is removed.

<a id="Motd"></a>

### Message of the day (/etc/motd)

| | |
|---|---|
| Id | `Motd` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Messages and Banners |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Messages`, value `Motd` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Message of the day | multi-line text | empty | `Motd_Text` (REG_MULTI_SZ) |

If you enable this policy, this text is shown to users after they log in. The original /etc/motd is restored when the policy is removed.

## Linux > Kernel and Devices

<a id="SysctlSettings"></a>

### Kernel parameters (sysctl)

| | |
|---|---|
| Id | `SysctlSettings` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Kernel and Devices |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Kernel`, value `SysctlSettings` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Kernel parameters | name/value list | empty | subkey `SysctlSettings_Parameters`: one REG_SZ value per name |

If you enable this policy, each entry sets a kernel parameter: the value name is the sysctl key (for example net.ipv4.ip_forward) and the value is its setting (for example 0). Written to /etc/sysctl.d/90-lgp.conf and applied immediately.

When an entry is removed, the value the kernel had before lgp changed it is restored.

<a id="BlockedKernelModules"></a>

### Prevent kernel modules from loading

| | |
|---|---|
| Id | `BlockedKernelModules` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Kernel and Devices |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Kernel`, value `BlockedKernelModules` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Module names | list | empty | subkey `BlockedKernelModules_Modules`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, the listed kernel modules cannot be loaded (for example "firewire_core", "bluetooth", "cramfs"). Written to /etc/modprobe.d/lgp.conf.

<a id="BlockUsbStorage"></a>

### Deny all access to USB storage devices

| | |
|---|---|
| Id | `BlockUsbStorage` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Kernel and Devices |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Kernel`, value `BlockUsbStorage` (REG_DWORD: 1 Enabled, 0 Disabled) |

No options: the policy is Enabled, Disabled or Not Configured.

If you enable this policy, the USB mass-storage drivers (usb_storage, uas) are blocked, like "Removable Storage Access: All Removable Storage classes: Deny all access" on Windows. Devices already mounted stay available until they are removed or the computer restarts.

If you disable or do not configure this policy, USB storage is allowed.

## Linux > Software

<a id="SoftwareInstall"></a>

### Install packages

| | |
|---|---|
| Id | `SoftwareInstall` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Software |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Software`, value `SoftwareInstall` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Packages to install | list | empty | subkey `SoftwareInstall_Packages`: values `Item1`, `Item2`, ... (REG_SZ) |
| Uninstall packages when they leave this list | check box | not checked | `SoftwareInstall_UninstallWhenRemoved` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, the listed packages are installed with the distribution's package manager (apt, dnf, zypper or pacman). Use the package names of your distributions; use WMI filters on the GPO to target a distribution.

"Uninstall packages when they leave this list" mirrors the Windows option "Uninstall this application when it falls out of the scope of management": packages lgp installed are removed again when they are no longer listed or the GPO no longer applies. Packages that were already installed are never removed.

If you disable or do not configure this policy, lgp installs nothing, and the packages it installed are removed only if "Uninstall packages when they leave this list" was checked.

<a id="SoftwareRemove"></a>

### Remove packages

| | |
|---|---|
| Id | `SoftwareRemove` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Software |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Software`, value `SoftwareRemove` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Packages to remove | list | empty | subkey `SoftwareRemove_Packages`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, the listed packages are removed if they are installed. A package listed in both "Install packages" and "Remove packages" is left installed.

If you disable or do not configure this policy, lgp removes nothing, and packages it removed are not installed again.

## Linux > Services

<a id="ServicesEnable"></a>

### Services that must run

| | |
|---|---|
| Id | `ServicesEnable` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Services |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Services`, value `ServicesEnable` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Units (for example chronyd or nginx.service) | list | empty | subkey `ServicesEnable_Units`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, the listed systemd units are enabled and started (startup type Automatic). When a unit leaves the list, it is returned to the state it had before lgp changed it.

<a id="ServicesDisable"></a>

### Services that must not run

| | |
|---|---|
| Id | `ServicesDisable` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Services |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Services`, value `ServicesDisable` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Units | list | empty | subkey `ServicesDisable_Units`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, the listed systemd units are stopped and disabled (startup type Manual). When a unit leaves the list, it is returned to the state it had before lgp changed it.

<a id="ServicesMask"></a>

### Services that are prohibited

| | |
|---|---|
| Id | `ServicesMask` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Services |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Services`, value `ServicesMask` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Units | list | empty | subkey `ServicesMask_Units`: values `Item1`, `Item2`, ... (REG_SZ) |

If you enable this policy, the listed systemd units are stopped and masked so that nothing can start them (startup type Disabled). When a unit leaves the list it is unmasked and returned to its previous state.

## Linux > Firewall

<a id="FirewallEnable"></a>

### Turn on the lgp firewall

| | |
|---|---|
| Id | `FirewallEnable` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Firewall |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Firewall`, value `FirewallEnable` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Inbound connections that do not match a rule | choice: `drop` (Block (default)), `accept` (Allow) | `drop` (Block (default)) | `FirewallEnable_DefaultInbound` (REG_SZ: the choice's value) |
| Allow ping (ICMP echo) | check box | checked | `FirewallEnable_AllowPing` (REG_DWORD: 1 checked, 0 not) |
| Always allow SSH (TCP 22) | check box | checked | `FirewallEnable_AlwaysAllowSsh` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, lgp manages an nftables firewall (table "inet lgp") for inbound traffic. Established connections, loopback and IPv6 neighbor discovery are always allowed. Allowed ports come from "Allow inbound TCP ports" and "Allow inbound UDP ports".

"Always allow SSH" keeps TCP port 22 open even when the default is to block, so a policy mistake cannot lock administrators out of remote servers.

If you disable or do not configure this policy, the lgp table is removed. Other firewalls (firewalld, ufw) keep working alongside it: traffic must be allowed by all of them.

<a id="FirewallAllowTcp"></a>

### Allow inbound TCP ports

| | |
|---|---|
| Id | `FirewallAllowTcp` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Firewall |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Firewall`, value `FirewallAllowTcp` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Ports | list | empty | subkey `FirewallAllowTcp_Rules`: values `Item1`, `Item2`, ... (REG_SZ) |

Each entry opens a TCP port or range, optionally only from one network:

```text
443
8000-8100
5432 10.0.0.0/8
22 2001:db8::/32
```

Applies when "Turn on the lgp firewall" is enabled.

<a id="FirewallAllowUdp"></a>

### Allow inbound UDP ports

| | |
|---|---|
| Id | `FirewallAllowUdp` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Firewall |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Firewall`, value `FirewallAllowUdp` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Ports | list | empty | subkey `FirewallAllowUdp_Rules`: values `Item1`, `Item2`, ... (REG_SZ) |

Same format as "Allow inbound TCP ports", for UDP. Applies when "Turn on the lgp firewall" is enabled.

## Linux > Environment

<a id="EnvironmentVariables"></a>

### System environment variables

| | |
|---|---|
| Id | `EnvironmentVariables` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Environment |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Environment`, value `EnvironmentVariables` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Variables | name/value list | empty | subkey `EnvironmentVariables_Variables`: one REG_SZ value per name |

If you enable this policy, each entry defines an environment variable for every new process, like a Windows system environment variable: the value name is the variable name and the value is its value.

Written to /etc/profile.d/lgp-environment.sh (login shells), /etc/environment.d/90-lgp.conf (systemd user sessions), /etc/lgp/environment (every PAM session through pam_env: ssh commands, su, cron) and /etc/systemd/system.conf.d/90-lgp.conf (system services). Services already running keep their old environment until they are restarted.

A value containing # is not set for PAM sessions (pam_env reads it as a comment); values with line breaks are ignored.

<a id="Proxy"></a>

### Proxy server

| | |
|---|---|
| Id | `Proxy` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Environment |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Environment`, value `Proxy` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| HTTP proxy (http://host:port) | text | empty | `Proxy_HttpProxy` (REG_SZ) |
| HTTPS proxy (http://host:port) | text | empty | `Proxy_HttpsProxy` (REG_SZ) |
| Bypass the proxy for | text | `localhost,127.0.0.1,::1` | `Proxy_NoProxy` (REG_SZ) |

If you enable this policy, the http_proxy, https_proxy and no_proxy variables (both cases) are set for every new process, in the same files as "System environment variables": login shells, systemd user sessions, PAM sessions (ssh commands, su, cron) and system services started after the refresh.

<a id="UserEnvironmentVariables"></a>

### User environment variables

| | |
|---|---|
| Id | `UserEnvironmentVariables` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Environment |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Environment`, value `UserEnvironmentVariables` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Variables | name/value list | empty | subkey `UserEnvironmentVariables_Variables`: one REG_SZ value per name |

If you enable this policy, each entry defines an environment variable for the user, like a Windows user environment variable: the value name is the variable name and the value is its value. User variables override system variables; a user PATH is added to the end of the system PATH, as on Windows, each element only when PATH does not have it yet.

The variables go to the same per-user file as User Configuration > Preferences > Environment (/etc/lgp/user-environment/&lt;uid>.sh), which login shells and the user's systemd manager (graphical sessions, user services) read when they start. Non-login sessions (ssh host command) do not see them. A variable set both here and by a preference item takes this policy's value, with a warning.

Applied at logon and at every background refresh of user policy. Values with line breaks are ignored.

## Linux > Security

<a id="PasswordQuality"></a>

### Password quality for local accounts

| | |
|---|---|
| Id | `PasswordQuality` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Security |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Security`, value `PasswordQuality` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Minimum length | number, 6 to 256 | 14 | `PasswordQuality_MinLength` (REG_DWORD) |
| Character classes required (0-4) | number, 0 to 4 | 3 | `PasswordQuality_MinClasses` (REG_DWORD) |
| Maximum identical consecutive characters (0 = no limit) | number, 0 to 100 | 3 | `PasswordQuality_MaxRepeat` (REG_DWORD) |
| Reject dictionary words | check box | checked | `PasswordQuality_DictionaryCheck` (REG_DWORD: 1 checked, 0 not) |
| Also enforce when root sets a password | check box | not checked | `PasswordQuality_EnforceForRoot` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, new passwords for local Linux accounts must meet these requirements (pam_pwquality, /etc/security/pwquality.conf.d/90-lgp.conf).

Domain account passwords are governed by your domain password policy, not by this setting.

<a id="PasswordAgeExistingAccounts"></a>

### Apply password age policy to existing local accounts

| | |
|---|---|
| Id | `PasswordAgeExistingAccounts` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Security |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Security`, value `PasswordAgeExistingAccounts` (REG_DWORD: 1 Enabled, 0 Disabled) |

No options: the policy is Enabled, Disabled or Not Configured.

The maximum and minimum password age of the Password Policy (Computer Configuration > Windows Settings > Security Settings > Account Policies) always apply to local Linux accounts created afterwards (PASS_MAX_DAYS and PASS_MIN_DAYS in /etc/login.defs, or in /etc/login.defs.d/60-lgp.defs where the distribution has no /etc/login.defs, as openSUSE).

If you enable this policy, they also apply to existing local accounts with a password (chage -M and -m; only the maximum where the distribution keeps no minimum password age, as with shadow-utils 4.20 on Fedora 45), except:

* root and system accounts (uid below UID_MIN), and accounts without a password;
* accounts whose password never expires (maximum age empty, -1 or 99999), as Windows leaves accounts with "Password never expires";
* accounts whose password the new maximum would expire within PASS_WARN_AGE days (7 by default), or has already: they are named in `lgp result` and get the policy once their password changes.

If you disable or do not configure this policy, existing accounts keep their password ages, and values lgp set before are put back (unless that would expire a password).

Unlike Windows, which applies the domain password policy to every local account at once, lgp changes existing accounts only with this policy, so a Default Domain Policy cannot make the passwords of existing local accounts expire.

<a id="SelinuxMode"></a>

### SELinux mode

| | |
|---|---|
| Id | `SelinuxMode` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Security |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Security`, value `SelinuxMode` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| SELinux mode | choice: `enforcing` (Enforcing), `permissive` (Permissive (logs denials, does not enforce them)) | `enforcing` (Enforcing) | `SelinuxMode_Mode` (REG_SZ: the choice's value) |

Sets SELinux's mode on computers that run SELinux (RHEL, Rocky, Alma, Fedora): Enforcing or Permissive. It has no effect on computers without SELinux.

Security impact: in Permissive mode SELinux logs what it would deny but does not enforce it, so SELinux no longer confines any service. This weakens the computer's security. Use Permissive only for a limited time, for example while you fix an application, and then remove this policy.

If you enable this policy, lgp runs setenforce and sets the SELINUX= line of /etc/selinux/config so that the mode survives a restart. lgp records the original line and the mode SELinux ran in first.

If you disable or do not configure this policy, lgp puts the original line back exactly as it was and returns SELinux to the mode it ran in before (after a restart: to the mode that line names). `lgp leave` does the same.

lgp never enables or disables SELinux: on a computer where SELinux is disabled the policy is not applied and `lgp result` shows a warning, because enabling SELinux needs a relabel and a restart.

<a id="AppArmorComplainProfiles"></a>

### AppArmor profiles in complain mode

| | |
|---|---|
| Id | `AppArmorComplainProfiles` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Security |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Security`, value `AppArmorComplainProfiles` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Profiles to run in complain mode | list | empty | subkey `AppArmorComplainProfiles_Profiles`: values `Item1`, `Item2`, ... (REG_SZ) |

Runs the listed AppArmor profiles in complain mode instead of enforce mode, on computers that run AppArmor (Ubuntu, Debian). It has no effect on computers without AppArmor. Each entry is the file name of a profile in /etc/apparmor.d, for example usr.sbin.cupsd.

Security impact: a profile in complain mode logs what it would deny but does not enforce it, so the program it confines is no longer confined. This weakens the computer's security. Use it only for a limited time, for example while you fix an application, and then remove the profile from the list.

If you enable this policy, lgp creates a symlink for each profile in /etc/apparmor.d/force-complain (which AppArmor reads when it loads profiles at startup) and reloads the profile in complain mode (apparmor_parser -r -C).

When a profile leaves the list, or you disable or do not configure this policy, lgp removes the symlinks it created and reloads each profile as its file says (apparmor_parser -r). `lgp leave` does the same. A force-complain symlink that existed before lgp is never removed. Unknown profile names are reported as warnings; names with / or .. are refused.

<a id="EnterpriseRoots"></a>

### Trust the enterprise root CAs published in Active Directory

| | |
|---|---|
| Id | `EnterpriseRoots` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Security |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Certificates`, value `EnterpriseRoots` (REG_DWORD: 1 Enabled, 0 Disabled) |

No options: the policy is Enabled, Disabled or Not Configured.

Windows domain members trust the root certification authorities published in Active Directory without any policy: those in the Certification Authorities container of Public Key Services in the configuration partition, where an enterprise CA publishes its certificate (or `certutil -dspublish -f ca.cer RootCA` puts one). lgp does the same.

If you enable or do not configure this policy, each of them is added to the system trust store (/usr/local/share/ca-certificates/lgp on Debian and Ubuntu, /etc/pki/ca-trust/source/anchors on RHEL, its rebuilds and Fedora, /etc/pki/trust/anchors on SUSE, /etc/ca-certificates/trust-source/anchors on Arch), once it passes the checks: it parses, it is a CA (basicConstraints CA:TRUE) and it is valid now. When the domain cannot be reached, the roots read last stay. Other distributions are not supported.

If you disable this policy, they are not trusted, and those lgp added are removed.

Root certificates in a GPO's Computer Configuration > Windows Settings > Security Settings > Public Key Policies > Trusted Root Certification Authorities are added in either case. `lgp result` lists every root lgp added and where it came from.

<a id="SmartcardNtAuth"></a>

### Trust the NTAuth store for smart-card logon (SSSD)

| | |
|---|---|
| Id | `SmartcardNtAuth` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Security |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Certificates`, value `SmartcardNtAuth` (REG_DWORD: 1 Enabled, 0 Disabled) |

No options: the policy is Enabled, Disabled or Not Configured.

Windows accepts a smart-card logon certificate only from a CA in the domain's NTAuth store (CN=NTAuthCertificates in Public Key Services).

If you enable this policy, the CAs of the NTAuth store that pass the checks (they parse, are CAs and have not expired) are written to /etc/sssd/pki/lgp-ntauth.pem, and SSSD's pam_cert_db_path points at that file (in /etc/sssd/conf.d/90-lgp-ntauth.conf). If the computer already sets pam_cert_db_path, lgp leaves that setting alone and says so in `lgp result`. Smart-card logon itself is turned on in SSSD (pam_cert_auth = True), which this policy does not set.

Unlike Windows, where NTAuth is an extra condition on top of the trusted roots, SSSD has one list: the NTAuth CAs become the only CAs SSSD trusts for smart-card logon, and SSSD's default database (/etc/sssd/pki/sssd_auth_ca_db.pem) is no longer read. lgp warns when that file is not empty.

If you disable or do not configure this policy, lgp removes both files, and SSSD's own setting applies.

## Linux > Desktop (GNOME)

<a id="GnomeScreenLock"></a>

### Screen lock

| | |
|---|---|
| Id | `GnomeScreenLock` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Desktop\GNOME`, value `GnomeScreenLock` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Idle time before the screen blanks (seconds, 0 = never) | number, 0 to 86400 | 900 | `GnomeScreenLock_IdleDelaySeconds` (REG_DWORD) |
| Grace period before locking (seconds) | number, 0 to 3600 | 0 | `GnomeScreenLock_LockDelaySeconds` (REG_DWORD) |

If you enable this policy, GNOME locks the screen after the user is idle, and users cannot change these settings. This is the counterpart of the Windows screen saver timeout and "Password protect the screen saver" policies. Applied with dconf system databases; ignored on computers without dconf.

<a id="GnomeSettings"></a>

### GNOME settings (dconf)

| | |
|---|---|
| Id | `GnomeSettings` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\Desktop\GNOME`, value `GnomeSettings` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Keys and values | name/value list | empty | subkey `GnomeSettings_Settings`: one REG_SZ value per name |
| Lock these settings so users cannot change them | check box | checked | `GnomeSettings_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, each entry sets a dconf key for all users. The value name is the full key path and the value is a GVariant literal, for example:

```text
org/gnome/desktop/background/picture-uri   'file:///usr/share/backgrounds/corp.png'
org/gnome/desktop/interface/clock-format   '24h'
org/gnome/desktop/media-handling/automount false
```

With "Lock these settings" checked, users cannot change them.

<a id="UserGnomeWallpaper"></a>

### Desktop wallpaper

| | |
|---|---|
| Id | `UserGnomeWallpaper` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Desktop\GNOME`, value `UserGnomeWallpaper` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Picture (path or file:// URI) | text | empty | `UserGnomeWallpaper_Picture` (REG_SZ) |
| Style | choice: `zoom` (Fill), `scaled` (Fit), `stretched` (Stretch), `centered` (Center), `wallpaper` (Tile), `spanned` (Span) | `zoom` (Fill) | `UserGnomeWallpaper_Style` (REG_SZ: the choice's value) |
| Prevent users from changing it | check box | checked | `UserGnomeWallpaper_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, the user's GNOME desktop background is this picture, like "Desktop Wallpaper" on Windows, in the light and the dark style. Enter an absolute path on the Linux computer, for example /usr/share/backgrounds/corp.png, or a file:// URI; the user must be able to read the picture.

With "Prevent users from changing it" checked, users cannot pick another background.

User settings are applied at logon and at every background refresh of user policy, with a dconf database for the user; computers without dconf ignore them. A key Computer Configuration also sets (GNOME settings, Screen lock) keeps the computer's value.

<a id="UserGnomeScreenSaver"></a>

### Screen saver (blank the screen when idle)

| | |
|---|---|
| Id | `UserGnomeScreenSaver` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Desktop\GNOME`, value `UserGnomeScreenSaver` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Idle time before the screen blanks (seconds) | number, 1 to 86400 | 900 | `UserGnomeScreenSaver_IdleDelaySeconds` (REG_DWORD) |
| Prevent users from changing it | check box | checked | `UserGnomeScreenSaver_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, GNOME blanks the user's screen after they have been idle for this long, like "Enable screen saver" and "Screen saver timeout" on Windows. Whether it then locks is set by "Password protect the screen (lock screen)".

If you disable this policy, the screen never blanks.

With "Prevent users from changing it" checked, users cannot change these settings. A key Computer Configuration also sets ("Screen lock") keeps the computer's value.

<a id="UserGnomeScreenLock"></a>

### Password protect the screen (lock screen)

| | |
|---|---|
| Id | `UserGnomeScreenLock` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Desktop\GNOME`, value `UserGnomeScreenLock` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Grace period before locking (seconds) | number, 0 to 3600 | 0 | `UserGnomeScreenLock_LockDelaySeconds` (REG_DWORD) |
| Prevent users from changing it | check box | checked | `UserGnomeScreenLock_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, GNOME locks the user's screen when it blanks, after the grace period, like "Password protect the screen saver" on Windows. The idle time comes from "Screen saver (blank the screen when idle)" or the user's own setting.

If you disable this policy, the screen does not lock when it blanks (users can still lock it themselves).

With "Prevent users from changing it" checked, users cannot change these settings. A key Computer Configuration also sets ("Screen lock") keeps the computer's value.

<a id="UserGnomeFavoriteApps"></a>

### Favorite applications

| | |
|---|---|
| Id | `UserGnomeFavoriteApps` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Desktop\GNOME`, value `UserGnomeFavoriteApps` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Applications (desktop file names) | list | empty | subkey `UserGnomeFavoriteApps_Apps`: values `Item1`, `Item2`, ... (REG_SZ) |
| Prevent users from changing them | check box | not checked | `UserGnomeFavoriteApps_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, these applications are the user's favorites in the GNOME dash (Ubuntu Dock), in this order. Enter desktop file names, for example firefox.desktop or org.gnome.Nautilus.desktop (".desktop" is added when missing); an application that is not installed is not shown.

With "Prevent users from changing them" checked, users cannot add or remove favorites.

<a id="UserGnomeProxy"></a>

### Network proxy (GNOME)

| | |
|---|---|
| Id | `UserGnomeProxy` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Desktop\GNOME`, value `UserGnomeProxy` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Proxy | choice: `manual` (Manual), `auto` (Automatic (PAC file)), `none` (None (direct connection)) | `manual` (Manual) | `UserGnomeProxy_Mode` (REG_SZ: the choice's value) |
| HTTP proxy (host:port) | text | empty | `UserGnomeProxy_HttpProxy` (REG_SZ) |
| HTTPS proxy (host:port) | text | empty | `UserGnomeProxy_HttpsProxy` (REG_SZ) |
| Configuration URL (automatic) | text | empty | `UserGnomeProxy_AutoConfigUrl` (REG_SZ) |
| Bypass the proxy for | text | `localhost, 127.0.0.0/8, ::1` | `UserGnomeProxy_IgnoreHosts` (REG_SZ) |
| Prevent users from changing it | check box | checked | `UserGnomeProxy_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, the user's GNOME network proxy (Settings > Network > Network Proxy) is set, which GNOME applications and browsers that follow the desktop settings use, like the Internet Explorer proxy settings on Windows.

Manual: enter proxies as host:port (http://host:port is accepted too). Automatic: enter the URL of the proxy auto-configuration (PAC) file. The hosts to bypass are separated by commas.

Shell programs and system services use the environment instead: see "Proxy server" (Computer Configuration) and "User environment variables".

<a id="UserGnomeSettings"></a>

### GNOME settings for the user (dconf)

| | |
|---|---|
| Id | `UserGnomeSettings` |
| Path | User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME) |
| Class | User |
| Registry | `HKCU\Software\Policies\LinuxGP\Desktop\GNOME`, value `UserGnomeSettings` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Keys and values | name/value list | empty | subkey `UserGnomeSettings_Settings`: one REG_SZ value per name |
| Lock these settings so the user cannot change them | check box | checked | `UserGnomeSettings_Lock` (REG_DWORD: 1 checked, 0 not) |

If you enable this policy, each entry sets a dconf key for the user, like "GNOME settings (dconf)" in Computer Configuration does for every user. The value name is the full key path and the value is a GVariant literal, for example:

```text
org/gnome/desktop/interface/clock-format   '24h'
org/gnome/desktop/interface/color-scheme   'prefer-dark'
```

With "Lock these settings" checked, the user cannot change them. A key Computer Configuration also sets keeps the computer's value.

## Linux > Group Policy

<a id="UserPolicyRefresh"></a>

### User Group Policy refresh interval

| | |
|---|---|
| Id | `UserPolicyRefresh` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Group Policy |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\GroupPolicy`, value `UserPolicyRefresh` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Refresh user policy every (minutes) | number, 0 to 44640 | 90 | `UserPolicyRefresh_IntervalMinutes` (REG_DWORD) |
| Plus a random delay of up to (minutes) | number, 0 to 1440 | 30 | `UserPolicyRefresh_OffsetMinutes` (REG_DWORD) |

User policy (User Configuration) is applied when a domain user logs on, and then again in the background while the user has a session, so that changes made since apply without a new logon, like on Windows. The background refresh runs with the computer's credentials; each user's next one comes after the interval plus a random delay of up to the offset, so that users do not all refresh at once.

If you enable this policy, choose the interval and the largest random offset, in minutes (an interval of 0 is one minute).

If you disable this policy, user policy is applied only at logon.

If you do not configure this policy, the Windows setting "Set Group Policy refresh interval for users" applies when the user's GPOs set it, otherwise every 90 minutes plus up to 30. "Turn off background refresh of Group Policy" (Computer Configuration) turns this refresh off as well.

<a id="ChangeWatch"></a>

### Refresh when Group Policy changes

| | |
|---|---|
| Id | `ChangeWatch` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > Group Policy |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\GroupPolicy`, value `ChangeWatch` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Check for changes every (minutes) | number, 1 to 1440 | 5 | `ChangeWatch_IntervalMinutes` (REG_DWORD) |

Linux computers do not answer "Group Policy Update..." in GPMC. Instead, lgp checks Active Directory every few minutes, with the computer's credentials, for a change to the GPOs that apply: a GPO edited (its version number), linked, unlinked, enforced, disabled or given another WMI filter, Block Inheritance turned on or off, or the computer moved to another OU. The same is checked for each domain user who is logged on. When something changed, the computer (or that user) refreshes policy within the next two minutes, at a random moment so that a whole OU does not ask the domain controller at the same second. The check only reads; nothing is written to Active Directory.

To make the computers a GPO applies to refresh without changing a setting, run Invoke-LgpUpdate.ps1 -Gpo with the GPO's name (shipped with lgp) on a Windows computer with GPMC: it changes the GPO's version.

Changes to security filtering or group membership are not seen by this check: they apply at the next regular refresh.

If you enable this policy, choose how often to check, in minutes.

If you disable this policy, lgp does not check: changes apply at the regular refresh.

If you do not configure this policy, lgp checks every 5 minutes. "Turn off background refresh of Group Policy" turns this check off as well.

## Linux > System

<a id="TimeServers"></a>

### Time servers

| | |
|---|---|
| Id | `TimeServers` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > System |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\System`, value `TimeServers` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Synchronize with | choice: `dcs` (Domain controllers), `list` (These servers) | `dcs` (Domain controllers) | `TimeServers_Source` (REG_SZ: the choice's value) |
| Servers (for These servers) | list | empty | subkey `TimeServers_Servers`: values `Item1`, `Item2`, ... (REG_SZ) |
| Also use the distribution's servers | check box | not checked | `TimeServers_KeepDistributionServers` (REG_DWORD: 1 checked, 0 not) |

Sets the servers the computer synchronizes its clock with. Kerberos needs the clocks of the computer and the domain controllers to be within 5 minutes of each other, so "Domain controllers" is the safe choice.

If you enable this policy, choose where the time comes from:

* Domain controllers: up to four domain controllers of the domain, found at every refresh with adcli info (DNS and CLDAP, as Windows does), the one in the computer's site first.
* These servers: the host names or addresses in the list.

The distribution's own servers are turned off, unless "Also use the distribution's servers" is checked.

Written for the time service in use. chrony: a sources file in its sourcedir (for example /etc/chrony/sources.d/lgp.sources), else a file in its confdir, else its configuration file; the distribution's pool and server lines are commented out with "#lgp-off:" and restored exactly when the policy is removed. systemd-timesyncd: /etc/systemd/timesyncd.conf.d/60-lgp.conf (NTP=, and an empty FallbackNTP= to turn off the distribution's servers). If neither is installed, nothing is changed and lgp result shows a warning.

If you do not configure this policy, the Windows policy "Configure Windows NTP Client" (System > Windows Time Service > Time Providers) applies when a GPO sets it: Type NT5DS or AllSync uses the domain controllers, NTP the servers in NtpServer (flags such as ",0x9" are ignored), and NoSync leaves the time servers alone. So a GPO made for Windows computers also sets the time servers of Linux computers.

If you disable this policy, lgp leaves the time servers alone, also when the Windows policy is set.

A domain controller whose clock is the domain's root, running on its local clock, reports a root distance of about 10 seconds, more than chrony and systemd-timesyncd accept by default. Windows computers take the time from it anyway, so for domain controllers lgp allows up to 16 seconds (chrony: maxdistance 16; systemd-timesyncd: RootDistanceMaxSec=16). The servers of "These servers" or of the Windows policy's NTP type keep the defaults. Giving the PDC emulator a reliable time source, as Windows recommends, is still best.

<a id="AutomaticUpdates"></a>

### Automatic updates

| | |
|---|---|
| Id | `AutomaticUpdates` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > System |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\System`, value `AutomaticUpdates` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Updates | choice: `off` (Off), `download` (Download only), `security` (Install security updates), `all` (Install all updates) | `security` (Install security updates) | `AutomaticUpdates_Mode` (REG_SZ: the choice's value) |
| Run every day at (HH:MM) | text | `03:00` | `AutomaticUpdates_Time` (REG_SZ) |
| Restart after updates | choice: `never` (Never), `when-needed` (When needed, at the restart time) | `never` (Never) | `AutomaticUpdates_Reboot` (REG_SZ: the choice's value) |
| Restart time (HH:MM) | text | `04:00` | `AutomaticUpdates_RebootTime` (REG_SZ) |

Controls the distribution's automatic package updates: unattended-upgrades on Debian and Ubuntu, dnf-automatic on RHEL, Rocky and Alma, and dnf5's automatic plugin on Fedora 41 and later.

If you enable this policy, choose:

* Off: no automatic updates, also not the distribution's default (Ubuntu installs security updates every day by default).
* Download only: updates are downloaded, not installed.
* Install security updates.
* Install all updates: the distribution's updates (on Debian and Ubuntu, not those of other repositories).

The updates run every day at the given time (HH:MM, 24-hour clock, the computer's time zone). With "When needed", the computer restarts at the restart time after an update that needs it (a new kernel, for example).

Debian and Ubuntu: /etc/apt/apt.conf.d/52lgp-unattended-upgrades, and the time in a drop-in for apt-daily-upgrade.timer (apt-daily.timer for Download only). RHEL: /etc/dnf/automatic.conf (the original is restored when the policy is removed), and dnf-automatic.timer with the time in a drop-in. Fedora 41 and later: /etc/dnf/automatic.conf.d/60-lgp.conf, and dnf5-automatic.timer with the time in a drop-in. lgp enables the timer, and disables it again only if lgp enabled it.

The package (unattended-upgrades, dnf-automatic or dnf5-plugin-automatic) must be installed: if it is not, nothing is changed and lgp result shows a warning naming it. Install it with "Software > Install packages".

If you disable this policy, automatic updates are off, as with Off. If you do not configure it, the distribution's settings apply.

The Windows policy "Configure Automatic Updates" does not apply to Linux computers.

<a id="JournaldLimits"></a>

### System journal (journald)

| | |
|---|---|
| Id | `JournaldLimits` |
| Path | Computer Configuration > Policies > Administrative Templates > Linux > System |
| Class | Machine |
| Registry | `HKLM\Software\Policies\LinuxGP\System`, value `JournaldLimits` (REG_DWORD: 1 Enabled, 0 Disabled) |

| Option | Type | Default | Registry value |
|---|---|---|---|
| Storage | choice: `default` (Distribution default), `auto` (Automatic), `persistent` (Persistent (on disk)), `volatile` (Volatile (in memory)) | `default` (Distribution default) | `JournaldLimits_Storage` (REG_SZ: the choice's value) |
| Maximum disk use (MB, 0 = default) | number, 0 to 1048576 | 0 | `JournaldLimits_MaxUseMB` (REG_DWORD) |
| Keep free on disk (MB, 0 = default) | number, 0 to 1048576 | 0 | `JournaldLimits_KeepFreeMB` (REG_DWORD) |
| Delete entries older than (days, 0 = default) | number, 0 to 36500 | 0 | `JournaldLimits_MaxRetentionDays` (REG_DWORD) |
| Forward to syslog | choice: `default` (Distribution default), `yes` (Yes), `no` (No) | `default` (Distribution default) | `JournaldLimits_ForwardToSyslog` (REG_SZ: the choice's value) |
| Compress large entries | choice: `default` (Distribution default), `yes` (Yes), `no` (No) | `default` (Distribution default) | `JournaldLimits_Compress` (REG_SZ: the choice's value) |

Sets where the system journal is kept and how much it may use, like the event log size and retention settings on Windows.

If you enable this policy, only the settings you give are written, to /etc/systemd/journald.conf.d/60-lgp.conf, and journald is restarted:

* Storage: Persistent keeps the journal on disk (/var/log/journal), Volatile in memory only, Automatic on disk only if /var/log/journal exists.
* Maximum disk use and the space to keep free, in MB (SystemMaxUse, SystemKeepFree).
* Delete entries older than a number of days (MaxRetentionSec).
* Forward to syslog (ForwardToSyslog) and compress large entries (Compress).

A value of 0 or "Distribution default" leaves that setting to the distribution.

If you disable or do not configure this policy, the distribution's settings apply. A journal kept on disk stays there when the policy is removed.
