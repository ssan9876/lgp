# Test lab on Hyper-V (Windows 11 Pro)

This lab is how to test lgp against a real domain, and holds the recorded results:
one Windows Server domain controller and two Linux clients (Ubuntu and Rocky) on a
private network on your PC. Plan on ~16 GB of free RAM, ~120 GB of disk and an
afternoon for the first setup.

**No Hyper-V? A Docker lab with Samba AD:** [lab/docker](../lab/docker/README.md) runs
a Samba domain controller and the same two clients as containers, in minutes. It
covers join, GPO processing and leave; GPMC itself still needs this lab. It runs at
the domain functional levels 2008 R2, 2012, 2012 R2 and 2016, and with two domain
controllers in two sites: see [7. Samba functional levels](#7-samba-functional-levels-docker-lab).

Commands marked **Host** run in an elevated PowerShell on your PC, **DC** in an
elevated PowerShell on the domain controller VM, **Linux** on a client VM.

## 0. Take checkpoints

Hyper-V checkpoints make the lab cheap to repeat. Take one at each stage marked
📸 (`Checkpoint-VM -Name <vm> -SnapshotName <name>`) and roll back with
`Restore-VMSnapshot -VMName <vm> -Name <name> -Confirm:$false`. The most useful one
is **"before join"** on each Linux client: every test round can start from a clean,
never-joined machine.

## 1. Private network with internet access (Host)

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All   # reboot if asked
New-VMSwitch -Name LabNAT -SwitchType Internal
New-NetIPAddress -InterfaceAlias "vEthernet (LabNAT)" -IPAddress 192.168.50.1 -PrefixLength 24
New-NetNat -Name LabNAT -InternalIPInterfaceAddressPrefix 192.168.50.0/24
```

The lab gets internet access through your PC (needed for package installs), but
nothing on your home network can see it. There is no DHCP on this network: every VM
gets a static address.

| VM | Address | Role |
|---|---|---|
| (host) | 192.168.50.1 | gateway |
| DC01 | 192.168.50.10 | domain controller + DNS for `corp.example.com` |
| UBU01 | 192.168.50.21 | Ubuntu 24.04 client |
| ROCKY01 | 192.168.50.22 | Rocky Linux 9 client |

## 2. Domain controller

1. Download the **Windows Server 2025 evaluation** ISO (180 days, free) from the
   Microsoft Evaluation Center.
2. **Host** — create the VM:

   ```powershell
   $iso = "D:\ISO\WindowsServer2025_eval.iso"           # your path
   New-VM -Name DC01 -Generation 2 -MemoryStartupBytes 4GB -SwitchName LabNAT -NewVHDPath "D:\HyperV\DC01.vhdx" -NewVHDSizeBytes 60GB
   Set-VMProcessor DC01 -Count 2
   Add-VMDvdDrive DC01 -Path $iso
   Set-VMFirmware DC01 -FirstBootDevice (Get-VMDvdDrive DC01)
   Start-VM DC01; vmconnect localhost DC01
   ```

   Install **Windows Server 2025 Standard Evaluation (Desktop Experience)**.
3. **DC** — network, name, then the forest (it reboots twice):

   ```powershell
   New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 192.168.50.10 -PrefixLength 24 -DefaultGateway 192.168.50.1
   Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 127.0.0.1
   Rename-Computer DC01 -Restart
   # after the reboot:
   Install-WindowsFeature AD-Domain-Services, DNS, GPMC -IncludeManagementTools
   Install-ADDSForest -DomainName corp.example.com -DomainNetbiosName CORP -InstallDns
   ```

4. **DC** — lab objects, and DNS forwarding so clients can reach the internet:

   ```powershell
   Add-DnsServerForwarder -IPAddress 1.1.1.1, 8.8.8.8
   Add-DnsServerPrimaryZone -NetworkId 192.168.50.0/24 -ReplicationScope Domain   # reverse lookups
   New-ADOrganizationalUnit -Name Linux -Path "DC=corp,DC=example,DC=com"
   New-ADOrganizationalUnit -Name Servers -Path "OU=Linux,DC=corp,DC=example,DC=com"
   New-ADGroup -Name "Linux Admins" -GroupScope Global -Path "OU=Linux,DC=corp,DC=example,DC=com"
   $pw = Read-Host -AsSecureString "Password for jdoe and asmith"
   New-ADUser jdoe   -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true
   New-ADUser asmith -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true
   Add-ADGroupMember "Linux Admins" jdoe          # asmith stays a normal user
   ```

5. **DC** — Central Store with the Linux templates. Get `LinuxGP.admx` and
   `en-US\LinuxGP.adml` from the `admx/` folder of the repository or a release
   archive and copy them to the DC (e.g. through the VM's clipboard or a shared folder):

   ```powershell
   $pd = "\\corp.example.com\SYSVOL\corp.example.com\Policies\PolicyDefinitions"
   Copy-Item C:\Windows\PolicyDefinitions $pd -Recurse      # only if the Central Store does not exist yet
   Copy-Item .\LinuxGP.admx $pd\
   Copy-Item .\en-US\LinuxGP.adml $pd\en-US\
   ```

   Open GPMC, create a test GPO, edit it: **Computer Configuration > Policies >
   Administrative Templates > Linux** must show 11 folders. If it does not, the
   files are in the wrong place or GPMC reports a parse error — that is already a bug
   to report.

📸 DC01 "domain ready".

## 3. Linux clients

Do this for UBU01 (Ubuntu Server 24.04 LTS ISO) and ROCKY01 (Rocky Linux 9 minimal ISO).

1. **Host** — VM (Linux on Gen 2 needs the third-party Secure Boot template):

   ```powershell
   $vm = "UBU01"; $iso = "D:\ISO\ubuntu-24.04-live-server-amd64.iso"
   New-VM -Name $vm -Generation 2 -MemoryStartupBytes 2GB -SwitchName LabNAT -NewVHDPath "D:\HyperV\$vm.vhdx" -NewVHDSizeBytes 25GB
   Set-VMFirmware $vm -SecureBootTemplate MicrosoftUEFICertificateAuthority
   Add-VMDvdDrive $vm -Path $iso
   Set-VMFirmware $vm -FirstBootDevice (Get-VMDvdDrive $vm)
   Start-VM $vm; vmconnect localhost $vm
   ```

2. During installation: static address (`192.168.50.21/24`, gateway `192.168.50.1`,
   DNS **`192.168.50.10`**, search domain `corp.example.com`), host name `ubu01`
   (15 characters or fewer — it becomes the NetBIOS computer name), install
   OpenSSH server, create a local admin user.

   Already installed with other settings? Ubuntu: edit `/etc/netplan/*.yaml`,
   `sudo netplan apply`. Rocky:
   `sudo nmcli con mod eth0 ipv4.method manual ipv4.addresses 192.168.50.22/24 ipv4.gateway 192.168.50.1 ipv4.dns 192.168.50.10 ipv4.dns-search corp.example.com && sudo nmcli con up eth0`.

3. **Linux** — check the basics before blaming lgp:

   ```bash
   sudo hostnamectl set-hostname ubu01.corp.example.com
   host -t SRV _ldap._tcp.corp.example.com      # must list dc01.corp.example.com
   ping -c1 dc01.corp.example.com && ping -c1 example.org
   timedatectl                                   # clock must be within 5 minutes of the DC
   ```

   **Domain ends in `.local`?** systemd-resolved (Debian 13, Ubuntu) sends `.local`
   names to multicast DNS, so the SRV lookup fails with "No appropriate name servers".
   Route the domain to the DC:

   ```bash
   sudo mkdir -p /etc/systemd/resolved.conf.d
   printf '[Resolve]\nDNS=192.168.50.10\nDomains=corp.local\nMulticastDNS=no\n' | sudo tee /etc/systemd/resolved.conf.d/ad.conf
   sudo systemctl restart systemd-resolved
   ```

   If the clock is off: point chrony at the DC (`server 192.168.50.10 iburst` in
   `/etc/chrony/chrony.conf` or `/etc/chrony.conf`, then restart chronyd).

4. **Linux** — install the lgp package from a GitHub release (`<version>` is the tag
   without the `v`, e.g. `0.1.0-alpha.3`):

   ```bash
   # Ubuntu / Debian
   curl -LO https://github.com/ssan9876/lgp/releases/download/v<version>/lgp_<version>-1_amd64.deb
   sudo apt install ./lgp_<version>-1_amd64.deb
   # Rocky / RHEL
   curl -LO https://github.com/ssan9876/lgp/releases/download/v<version>/lgp-<version>-1.x86_64.rpm
   sudo dnf install ./lgp-<version>-1.x86_64.rpm
   ```

   Expected: the dependencies (adcli, sssd, ...) come with it, `apt` asks no
   questions, and `systemctl is-enabled lgp` says `disabled` until the join.

   Or build the packages yourself in WSL and copy them over (`scp` works from WSL with
   mirrored networking): `cargo build --release --target x86_64-unknown-linux-musl`,
   `packaging/install-nfpm.sh`, then `packaging/build.sh <version> x86_64
   target/x86_64-unknown-linux-musl/release/lgp dist` and `scp dist/lgp*
   admin@192.168.50.21:`. The release tarball (`lgp-v<version>-x86_64-unknown-linux-musl.tar.gz`,
   run as `sudo ./lgp join ...`) still works without a package.

📸 each client "before join".

## 4. Join

```bash
sudo lgp join corp.example.com -U Administrator --ou "OU=Servers,OU=Linux,DC=corp,DC=example,DC=com"
```

Expected: it asks for the Administrator password, installs packages, joins, and ends
with a `lgp result` report (no GPOs yet). Then:

| Check | Expected |
|---|---|
| **DC**: `Get-ADComputer ubu01 -Properties OperatingSystem,DistinguishedName` | in OU=Servers, OS shows the distribution |
| `id jdoe` | uid/gid and groups including `linux admins` |
| `ssh jdoe@localhost` | password login works, home directory `/home/jdoe` is created |
| `systemctl status lgp sssd` | both active |
| `sudo lgp result` | "Last refresh" recent, not OFFLINE |

## 5. Things to try

Create GPOs in GPMC on the DC, then on the client run `sudo lgp update` (or wait for
the 90-minute background refresh) and check. Each row is independent; restore the
"before join" checkpoint whenever the state gets confusing.

| # | In GPMC | Check on the client | Expected |
|---|---|---|---|
| 1 | GPO "Linux Base" linked to OU=Linux: *Linux > Privileges (sudo) > Grant full sudo rights*, Groups: `Linux Admins` | `sudo -l -U jdoe`; `sudo -l -U asmith` | jdoe may run ALL; asmith may not |
| 2 | In "Linux Base": *Messages and Banners > Message of the day* = "OU message"; new GPO "Domain MOTD" linked to the domain root with "Domain message" | `cat /etc/motd` | OU message (closer link wins) |
| 3 | Set the "Domain MOTD" link to **Enforced** | `cat /etc/motd` | Domain message; `lgp result` lists it last |
| 4 | Undo 3. **Block Inheritance** on OU=Linux | `sudo lgp result` | "Domain MOTD" missing from applied GPOs |
| 5 | "Linux Base" > Delegation/Scope: remove *Authenticated Users* from Security Filtering, add ROCKY01 (keep *Authenticated Users* Read on the Delegation tab) | `sudo lgp result` on both | applied on ROCKY01, "Denied (Security)" on UBU01 |
| 6 | WMI filter: namespace `root\LinuxGP`, query `SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'ubuntu'`, attach to a GPO | `sudo lgp result` on both | applies on UBU01, "Denied (WMI filter)" on ROCKY01 |
| 7 | *Firewall > Turn on the lgp firewall* (Block) + *Allow inbound TCP ports*: `443` | `sudo nft list table inet lgp`; ssh from the other client | rules present; SSH still works; other ports blocked |
| 8 | *SSH Server > Restrict SSH logins to groups*: `Linux Admins` (add `sudo`, or `wheel` on Rocky, too: the restriction applies to local accounts as well, so your local admin is locked out otherwise) | `ssh jdoe@ubu01`, `ssh asmith@ubu01` | jdoe in, asmith refused |
| 9 | *Software > Install packages*: `htop` (Rocky: from EPEL, so `sudo dnf install epel-release` first); *Services > Services that must not run*: `cron` (Rocky: `crond`) | `which htop`; `systemctl is-enabled cron` | installed; disabled |
| 10 | Computer Configuration > Policies > Windows Settings > Scripts > Startup > Show Files: drop in `hello.sh` (`#!/bin/sh` + `echo hi > /tmp/startup-ran`), add it | reboot; `cat /tmp/startup-ran`; `journalctl -u lgp-scripts` | file exists |
| 11 | User Configuration > ... > Scripts > Logon: a `.sh` script, GPO linked to an OU holding jdoe (move jdoe into OU=Linux first: `CN=Users` is a container and cannot have GPO links) | log in as jdoe | script ran as jdoe |
| 12 | Unlink "Linux Base" | `sudo lgp update`; check rows 1, 2, 7, 8 | everything reverted, original `/etc/motd` back, `inet lgp` table gone |
| 13 | Disconnect: **Host** `Disconnect-VMNetworkAdapter UBU01`; on the client `echo x \| sudo tee /etc/motd`; `sudo lgp update` | `cat /etc/motd`; `sudo lgp result` | motd restored from cache, report says OFFLINE. Reconnect with `Connect-VMNetworkAdapter UBU01 -SwitchName LabNAT` |
| 14 | `sudo lgp update --force` | `ls -la /var/cache/lgp/gpo/` | GPOs re-downloaded |
| 15 | *Environment > System environment variables*: `LGP_TEST` = `hello world`; *Proxy server*: `http://proxy.corp.example.com:3128` | `ssh jdoe@ubu01 'echo $LGP_TEST'`; `sudo systemd-run --wait -P sh -c 'echo $LGP_TEST $http_proxy'` | `hello world` both times (the second with the proxy); a service already running sees it only after a restart |
| 16 | `sudo lgp leave -U Administrator` | **DC** `Get-ADComputer ubu01`; `id jdoe`; `/etc/sudoers.d/lgp` | computer account gone, domain users unknown, lgp files gone |
| 17 | `sudo apt remove lgp` / `sudo dnf remove lgp` (join again first to see the warning) | output; `ssh admin@localhost`, `ssh jdoe@localhost` | warns that the computer is still joined, removal succeeds at once without running computer shutdown scripts (nor at the next reboot), both logins still work; installing the package again prints how to re-enable the service |
| 18 | Computer Configuration > Preferences > Control Panel Settings > Local Users and Groups > New > Local Group: *Administrators (built-in)*, Update, Add `Linux Admins` (a group) and `jdoe`; Remove `asmith` | `getent group sudo` (Rocky: `wheel`); `cat /etc/sudoers.d/lgp-admins`; as a member of Linux Admins who is not jdoe: `sudo -l`; `sudo lgp result` | jdoe in the group as `getent passwd jdoe` spells it, asmith not; `%linux\ admins ALL=(ALL:ALL) ALL` (the name as `getent group "Linux Admins"` spells it); the Linux Admins member may run ALL; each item listed as applied |
| 19 | In 18, tick *Delete all member users*, keep your local admin out of the list | `getent group sudo`; `sudo lgp result` | local admin removed, jdoe kept (no `gpasswd -d jdoe` in `journalctl -u lgp`); **keep a root console open** |
| 20 | New > Local Group `lgptest`, Create, Common: *Remove this item when it is no longer applied*, member `jdoe`; and a Local User `svc-test`, Create, Full name `Test`, *Account is disabled*, without that option | `getent group lgptest`; `getent passwd svc-test`; `sudo chage -l svc-test` | group with jdoe; user with GECOS `Test`, account expired |
| 21 | Unlink the GPO of 20 | `sudo lgp update`; `getent group lgptest`; `getent passwd svc-test`; `sudo lgp result` | group gone (listed as removed), user still there (tattooed, as on Windows) |
| 22 | Item-level targeting on the 20 group: Security Group *Linux Servers* (computer), AND a collection (Computer name `LINUX01` OR DNS `*.lab.corp.example.com`), AND NOT Site `Branch`; then add a WMI Query target | `sudo lgp result` | applied only on the matching client; with the WMI target: skipped with a warning naming FilterWmi, and the group removed |
| 23 | New > Local User *Administrator (built-in)*; a Local Group *Remote Desktop Users (built-in)*; Delete action on group `sudo` and user `root` | `sudo lgp result` | all skipped with a warning, nothing changed |
| 24 | `sudo lgp leave` after 18-22 | `getent group sudo`; `getent passwd svc-test`; `ls /etc/sudoers.d/` | removePolicy items reverted, the rest kept (jdoe stays in sudo, `lgp-admins` stays) |
| 25 | On DC01: share `C:\Shares\Home` as `home` (Change: Domain Users; a folder `jdoe` in it, owned by jdoe). User Configuration > Preferences > Windows Settings > Drive Maps > New > Mapped Drive: Update, Location `\\dc01.corp.example.com\home\%LogonUser%`, Label `Home Drive`, Use `H`; Common: *Remove this item when it is no longer applied*. GPO linked to jdoe's OU | log in as jdoe with a **password** (console or `ssh` with a password); `findmnt -t cifs`; `ls -l ~/`; `touch ~/'Home Drive'/x`; `sudo lgp result --user jdoe` | `/media/jdoe/Home Drive` mounted from `//dc01.corp.example.com/home/jdoe` with `sec=krb5,cruid=<jdoe's uid>`, owned by jdoe (mode 0700); `~/Home Drive` links to it; the file appears on the DC; item applied |
| 26 | In 25: a second session (`ssh` with a password), then log out of it; then log out of the first | `findmnt -t cifs` after each (as root, from another account); `ls /run/lgp/sessions` | still mounted after the first logout, gone after the last (on Rocky with SELinux enforcing within ~15 seconds, by the daemon); `/media/jdoe/Home Drive` removed, the link left dangling; no session record left |
| 27 | In 25: `ssh -i key jdoe@ubu01` (no password, no ticket); also a Location with a comma (`\\dc01\home,uid=0`) and a password under "Connect as" | `sudo lgp result --user jdoe` | not connected, "has no Kerberos ticket"; the comma item refused; a MS14-025 warning, the share still connected with jdoe's own ticket |
| 28 | Unlink the GPO of 25, log in as jdoe | `findmnt -t cifs`; `ls -l ~/` | nothing mounted, the link gone (listed as removed) |
| 29 | Computer Configuration > Preferences > Control Panel Settings > Scheduled Tasks > New > Scheduled Task (At least Windows 7): name `lgp test`, user `NT AUTHORITY\System`, Daily at a time 5 minutes from now with *Delay task for up to* 1 minute, Action Start a program `/bin/sh`, arguments `-c "date >> /tmp/lgp-task-ran"`; Settings: *Stop the task if it runs longer than* 1 hour, *Run task as soon as possible after a scheduled start is missed*; Common: *Remove this item when it is no longer applied* | `systemctl list-timers 'lgp-task-*'`; `systemctl cat lgp-task-lgp-test-*`; `cat /tmp/lgp-task-ran` after the time; `sudo lgp result` | timer `OnCalendar=*-*-* HH:MM:00`, `RandomizedDelaySec=60`, `Persistent=true`; service `ExecStart=/bin/sh "-c" "date >> /tmp/lgp-task-ran"`, `RuntimeMaxSec=3600`; the file gets a line; item applied |
| 30 | In 29: a second trigger At startup with a 1-minute delay, and an At log on trigger; untick *Enabled* in a copy of the task | reboot; `systemctl list-timers --all 'lgp-task-*'`; `sudo lgp result` | `-boot.timer` fires one minute after boot (not when it was written); the log on trigger named in a warning; the disabled copy's timer inactive |
| 31 | New > Immediate Task (At least Windows 7): user SYSTEM, program `/usr/bin/logger`, arguments `lgp immediate task ran` | `journalctl -t root --since -10min \| grep lgp`; `sudo lgp update` twice; then edit the item and update again | logged once; not again on the next refreshes; again after the edit |
| 32 | A task as `CORP\jdoe` (Run whether user is logged on or not); a task with program `C:\Windows\System32\cleanmgr.exe`; an e-mail action | `systemctl cat` the jdoe task; `sudo lgp result` | `User=` as `getent passwd 'CORP\jdoe'` spells it, a warning that it has no Kerberos ticket; the Windows program and the e-mail action skipped with warnings |
| 33 | Unlink the GPO of 29-32 (or Delete action on `lgp test`) | `systemctl list-timers --all 'lgp-task-*'`; `ls /etc/systemd/system/lgp-task-*` | removePolicy tasks gone (timers disabled, units removed), the others kept (tattooed, as on Windows); Delete removes the named task |
| 34 | **Rocky, SELinux enforcing** (`getenforce`): a logoff script for jdoe (User Configuration > Policies > Windows Settings > Scripts > Logoff, `logoff.sh`: `logger -t lgp-logoff "bye $USER"`) and the drive of 25; log in over `ssh` with a password, log out | `journalctl -t lgp-logoff -t lgp --since -5min`; `findmnt -t cifs`; `ausearch -m AVC -ts recent \| grep lgp` | the script ran once, a few seconds after the logout (logged by the daemon: "session N ended; running its logoff work"); the share unmounted; AVC denials for the hook may still be logged, nothing else. Same on Ubuntu: the script runs inside the session, once |
| 35 | Two GPOs (Domain, and Servers linked to the OU, which has precedence) each with a task named `lgp dup` (different programs) | `ls /etc/systemd/system/lgp-task-lgp-dup-*`; `sudo lgp result`; unlink Servers, update, `systemctl cat lgp-task-lgp-dup-*` | one service and one timer, with Servers' program; Domain's item "overridden"; after the unlink the same unit names with Domain's program |
| 36 | Edit 29's task: run as `.\Administrator` (no such local account); then back to SYSTEM with program `%TEMP%\x.sh`; then `/opt/tools/x.sh` after `chmod 777 /opt/tools` | `sudo lgp update`; `systemctl is-enabled lgp-task-lgp-test-*.timer`; `sudo lgp result` | each time skipped with the reason ("no local account", "%TEMP%", "writable by users other than root") and "the task's earlier schedule is stopped": the timer disabled, not firing |
| 37 | A daily task synchronized across time zones (*Synchronize across time zones* ticked; the DC in another zone than the client), and one with *Activate* a week ahead and *Expire* a month ahead | `systemctl cat lgp-task-*`; `systemd-analyze calendar "<the OnCalendar= value>"` | `OnCalendar=... Etc/GMT±N` (the DC's offset) that `systemd-analyze` accepts, next elapse at the right moment; the dated task has `ExecCondition=` with the two dates and does not run before the first |
| 38 | With 25 mounted and 29-33 applied (tattooed items included): `sudo lgp leave` | `findmnt -t cifs`; `ls -l ~jdoe/`; `ls /etc/systemd/system/lgp-task-*` | every lgp drive unmounted and its link gone, every lgp task unit removed (timers disabled first) |
| 39 | Computer Configuration > Preferences > Windows Settings > Environment > New: System variable `ACME_HOME` = `%ProgramData%/Acme`, Update; and `PATH` = `/opt/acme/bin`, *Partial*, Update, Common: *Remove this item when it is no longer applied* | `ssh jdoe@ubu01 'echo $ACME_HOME $PATH'`; `sudo systemd-run --wait -P sh -c 'echo $ACME_HOME'`; `sudo lgp result` | `/var/lib/Acme` and the old PATH plus `:/opt/acme/bin`, both times |
| 40 | In 39, also set `ACME_HOME` in *Linux > Environment > System environment variables* (policy) to `policy` | `ssh jdoe@ubu01 'echo $ACME_HOME'`; `sudo lgp result` | `policy`, with a warning naming ACME_HOME |
| 41 | User Configuration > Preferences > Windows Settings > Environment > New: User variable `EDITOR` = `vim` and `PATH` = `%UserProfile%/bin` (GPO linked to jdoe's OU) | log in as jdoe (ssh, and a desktop session if there is one): `echo $EDITOR $PATH`; `systemctl --user show-environment`; `ls -l /etc/lgp/user-environment/` | `vim`, PATH ends with `:/home/jdoe/bin`, both in the shell and the user manager; `<uid>.sh` owned by jdoe, mode `-rw-------` (0600), in the root-owned folder |
| 42 | Computer Configuration > Preferences > Windows Settings > Files > New: source `\\corp.example.com\NETLOGON\linux\acme.conf` (copy a file there first), destination `%ProgramData%\Acme\acme.conf`, Replace, *Read-only*, *Remove this item...*; a second item with `\\<dc>\NETLOGON\linux\*.conf` → `\etc\acme` (GPMC's Files dialog refuses `/`); a third with destination `C:\ProgramData\x` | `ls -l /var/lib/Acme/acme.conf /etc/acme`; `sudo lgp result` | copied, mode `0444`; every `.conf` in `/etc/acme`; the third skipped as not an absolute Linux path |
| 43 | Unlink the GPO of 42 | `sudo lgp update`; `ls /var/lib/Acme` | the removePolicy file and its folder gone; the second item's files stay (tattooed) |
| 44 | Folders > New: `%ProgramData%\Acme\cache`, Update; and `/srv/acme-old`, Delete with every option ticked (create it with files and a subfolder first, with sudo); `/tmp/jdoe-old` likewise, created by jdoe; and `/etc`, Delete | `ls -ld /var/lib/Acme/cache /srv/acme-old /tmp/jdoe-old`; `sudo lgp result` | created; `/srv/acme-old` deleted; `/tmp/jdoe-old` kept (another user's folder) and `/etc` refused, each with a warning |
| 45 | Shortcuts > New (computer): URL `https://intranet.corp.example.com`, location *Start Menu*, name Intranet; File System Object `/usr/bin/gnome-terminal`, *Programs*; a Control Panel shell object. User Configuration: `/usr/bin/firefox` on the *Desktop* | `cat /usr/local/share/applications/Intranet.desktop`; log in to a desktop as jdoe; `ls -l ~/Desktop` | launchers in the application menu and on jdoe's desktop (executable, owned by jdoe; GNOME may need "Allow Launching"); the shell object skipped |
| 46 | Path rules: Files items with destination `\etc\passwd`, `\etc\sudoers.d\x`, and `\opt\link\passwd` where `sudo ln -s /etc /opt/link` (a link root owns is followed; the rules apply to where it leads) | `sudo lgp result`; `ls -l /etc/passwd /etc/sudoers.d` | all skipped with "refused"; nothing written |
| 47 | A user's link: as jdoe, `mkdir -p /tmp/victim && echo keep > /tmp/victim/a.log && ln -s /tmp/victim /tmp/build`; a computer Files item Delete `/tmp/build/*.log` | `sudo lgp result`; `cat /tmp/victim/a.log` | skipped, naming the link `/tmp/build` and its owner; `keep` |
| 48 | A File item (*Remove this item...*) writes `/opt/dir/x`; then `sudo rm -r /opt/dir && sudo ln -s /etc /opt/dir`; unlink the GPO | `sudo lgp update`, twice; `sudo lgp result` | the item removed with one warning (its folder was replaced), nothing deleted in `/etc`; the second refresh says nothing |
| 49 | First logon with row 41's GPO (no `user@` manager running before) | as jdoe: `systemctl --user show-environment \| grep -E 'EDITOR\|PATH'` | `EDITOR` set and the user PATH element once, without restarting the manager |
| 50 | Local users first: `sudo useradd -m lt1; sudo passwd lt1`, same for `lt2` and `lt3`, then `sudo chage -M 365 lt1`, `sudo chage -M 365 -d $(date -d '-90 days' +%F) lt2` (`lt3` keeps the distribution's maximum, 99999 on Ubuntu: never expires). GPO "Linux Accounts" linked to OU=Linux: Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Password Policy: *Minimum password length* 14, *Password must meet complexity requirements* Enabled | `sudo lgp update`; `cat /etc/security/pwquality.conf.d/90-lgp.conf`; as lt1: `passwd` to a 10-character password; `sudo lgp result` | `minlen = 14`, `minclass = 3`; the password refused (shorter than 14 characters); both settings "applied" under Security Settings with `[GPO Linux Accounts]`. The Default Domain Policy applies too, for what no test GPO sets: by default password history 24, minimum length 7, complexity and minimum password age 1 (`sudo lgp result` names it as their GPO); keep that in mind in rows 50-56 (a second `passwd` the same day is refused by the minimum age, an old password by the history). Ubuntu server without `libpam-pwquality`: the password accepted and both settings "written, but not enforced" (`sudo apt install libpam-pwquality`, then again) |
| 51 | In "Linux Accounts", Account Lockout Policy: *Account lockout threshold* 3 (accept the values GPMC suggests for the other two). **Keep a root console open** | Ubuntu: `grep faillock /etc/pam.d/common-auth /etc/pam.d/common-account`; Rocky: `authselect current`, `grep faillock /etc/pam.d/system-auth`; both: `cat /etc/security/faillock.conf`; `ssh lt1@localhost` three times with a wrong password, then with the right one; `sudo faillock --user lt1` | Ubuntu: `pam_faillock.so preauth local_users_only` first in the auth stack, `authfail` just before `pam_deny.so`, `optional pam_faillock.so authsucc` after `pam_permit.so`, nothing in common-account; Rocky: `with-faillock` listed, authselect's three lines guarded (`preauth` with `[success=ok auth_err=die default=ignore]`, `authfail` and the account line `optional`, all `local_users_only`); `deny = 3`, `fail_interval` and `unlock_time` = the suggested minutes × 60, `local_users_only`, `admin_group = sudo` (Rocky: `wheel`), no `even_deny_root`; the fourth login refused although the password is right; three failures listed. `sudo faillock --user lt1 --reset` lets lt1 in |
| 52 | Row 51 in place: `ssh jdoe@localhost` four times with a wrong password, then the right one; `su -` four times with a wrong root password, then the right one; the same for a local member of `sudo` (Rocky: `wheel`) | `sudo faillock --user jdoe`; `sudo faillock --user root` | jdoe, root and the administrator log in; nothing recorded for jdoe (domain users follow the domain's lockout policy); root and the administrator never locked. Then *Allow Administrator account lockout* Enabled in "Linux Accounts" (Account Lockout Policy): no `admin_group` in faillock.conf, the administrator locked after three failures, root still not |
| 53 | In "Linux Accounts", Password Policy: *Maximum password age* 60, *Minimum password age* 1; `sudo lgp update`; then in a GPO for Linux computers, Administrative Templates > Linux > Security: *Apply password age policy to existing local accounts* Enabled | before and after the Linux policy: `grep -E '^PASS_M(AX\|IN)_DAYS' /etc/login.defs`; `sudo chage -l lt1`, `lt2`, `lt3`, `root`; `sudo lgp result` | `PASS_MAX_DAYS 60`, `PASS_MIN_DAYS 1`. Before: every account unchanged, both settings "for new accounts; existing local accounts are unchanged". After: lt1 maximum 60, minimum 1; lt2 (password 90 days old): minimum 1, maximum 365, a warning naming lt2; lt3: minimum 1, maximum 99999 ("1 left alone: their password never expires"); root and accounts without a password (the cloud image's user) unchanged |
| 54 | In "Linux Accounts": *Enforce password history* 5, and *Minimum password age* 0 (row 53's 1, or the Default Domain Policy's, would refuse the second change of the day); `sudo lgp update`, then `sudo chage -l lt1` shows minimum 0 | as lt1: `passwd` to a new password, then back to the previous one; Rocky: `authselect current`, `cat /etc/security/pwhistory.conf` | the old password refused as already used; Rocky: `with-pwhistory` listed, `remember = 5` |
| 55 | Unlink "Linux Accounts" (rows 50-54 applied) | `sudo lgp update`; then the checks of rows 50-54; `ssh lt1@localhost`, `ssh jdoe@localhost` | no pam_faillock or pam_pwhistory lines left in /etc/pam.d (Ubuntu: `ls /usr/share/pam-configs/lgp-*` shows only `lgp`; Rocky: `authselect current` is `custom/lgp with-mkhomedir` again); `faillock.conf` and `login.defs` as before; `chage -l lt1` back to maximum 365, minimum 0; the pwquality file gone; both logins work |
| 56 | Link "Linux Accounts" again, `sudo lgp update`, then `sudo lgp leave` | the checks of row 55 | the same as row 55, before PAM loses SSSD |
| 57 | Row 18's GPO unlinked. Local administrators first: `sudo useradd -m -s /bin/bash la1; sudo passwd la1; sudo usermod -aG sudo la1` (Rocky: `wheel`; the cloud image's `lgp` user is not in `wheel` on Rocky, so la1 may be its only local member), and note `getent group sudo`. GPO "Linux Restricted" linked to OU=Linux: Computer Configuration > Policies > Windows Settings > Security Settings > Restricted Groups > Add Group `Administrators`, *Members of this group*: `Linux Admins`, `jdoe`. **Keep a root console open** | `sudo lgp update`; `getent group sudo` (Rocky: `wheel`); `cat /etc/sudoers.d/lgp-admins`; `sudo -l -U jdoe`; `sudo lgp result` | jdoe added; of the local members only the one with the lowest uid who can log in with a password stays (la1 if the image's user has none: a locked account never counts), with the warning "kept <user>: last local administrator"; the others removed; root never; lgp-admins has `# Security Settings > Restricted Groups, which sets the members of the administrators group:` and `%linux\ admins ALL=(ALL:ALL) ALL`; jdoe may run ALL; "Administrators (sudo)" listed as applied `[GPO Linux Restricted]` with its members, what was added and removed, and who was kept |
| 58 | In "Linux Restricted", add `la1` to *Members of this group* (typed: GPMC keeps a name it cannot resolve as typed) | `sudo lgp update`; `getent group sudo`; `sudo lgp update` again | la1 back, the member kept in row 57 removed (a local member who can log in is listed), no "last local administrator" warning; the second update changes nothing |
| 59 | Row 18's GPO linked again (Local Users and Groups: Administrators, Update, add `Linux Admins` and `jdoe`, remove `asmith`) | `sudo lgp update` twice; `sudo lgp result`; `cat /etc/sudoers.d/lgp-admins` | the preference item "skipped: overridden by Restricted Groups (Security Settings, GPO Linux Restricted), which sets the members of group sudo", with a warning; no member added or removed by either update; the preference's earlier `%linux\ admins` line (if any) is in its own part of lgp-admins, kept because the list names Linux Admins; remove Linux Admins from the list and update: the preference's line is commented out (`# overridden by Restricted Groups: %linux\ admins ...`), `sudo -l -U` for a member of Linux Admins shows nothing; put it back |
| 60 | DC: `New-ADGroup -Name "Linux Ops" -GroupScope Global -Path "OU=Linux,DC=corp,DC=example,DC=com"; Add-ADGroupMember "Linux Ops" asmith`. Linux: `sudo groupadd devs`. In "Linux Restricted": Add Group `Linux Ops`, *This group is a member of*: `Administrators`; Add Group `devs` (typed), *Members of this group*: `asmith` | `sudo lgp update`; `cat /etc/sudoers.d/lgp-admins`; `sudo -l -U asmith`; `getent group devs`; `sudo lgp result` | `%linux\ ops ALL=(ALL:ALL) ALL` in the Restricted Groups part; asmith may run ALL; devs = asmith; the empty "Members" line of Linux Ops listed as skipped ("a domain group: its members are managed in Active Directory") with no warning; save `GptTmpl.inf` from SYSVOL and compare with `crates/lgp-core/tests/fixtures/inf/GptTmpl-restricted-groups.inf` |
| 61 | Offline: stop the DC VM (or `sudo iptables -I OUTPUT -d <DC IP> -j REJECT`) | `sudo lgp update`; `getent group sudo`; `sudo lgp result`; then start the DC again (or `sudo iptables -D OUTPUT 1`) | nobody removed: Administrators "not fully applied" with a warning (the domain cannot name its SIDs offline); after the DC is back, the next update changes nothing either |
| 62 | Unlink "Linux Restricted" and row 18's GPO | `sudo lgp update`; `getent group sudo`; `getent group devs`; `cat /etc/sudoers.d/lgp-admins` | sudo has exactly the members it had before row 57 (la1, the image's user, ...; jdoe gone); devs empty again; no Restricted Groups part left in lgp-admins (the file is gone if the preference left nothing) |
| 63 | Link "Linux Restricted" again, `sudo lgp update`, then `sudo lgp leave` | the checks of row 62 | the same as row 62 |
| 64 | Join again; row 18's GPO and "Linux Restricted" linked (rows 57-60); unlink row 18's GPO only, update; then unlink "Linux Restricted", update | after each update: `cat /etc/sudoers.d/lgp-admins`; `sudo -l -U` for a member of Linux Admins; `getent group sudo` | after the first: the preference's part gone, the Restricted Groups part as before; after the second: lgp-admins gone, no member of Linux Admins may run sudo, sudo as before row 57 |
| 65 | Both linked again; unlink "Linux Restricted" only, `sudo lgp update` twice | `getent group sudo`; `sudo -l -U jdoe` after each | jdoe (added by both) stays in sudo through both updates (the preference item takes him over), never removed for one refresh |
| 66 | A cloud image whose user logs in with a key only (`sudo passwd -S <user>` shows L or NP) and no other local administrator: "Linux Restricted" with *Members of this group* `Linux Admins` only | `sudo lgp update`; `getent group sudo`; `sudo lgp result` | the image's user kept, with the warning "kept <user>: no local administrator has a password lgp can see, so every local one who may log in stays" |
| 67 | **User Administrative Templates** (Ubuntu 24.04 and Rocky 9; copy the new `admx/` to the Central Store first). On the client `sudo apt install dconf-cli` (Rocky: `sudo dnf install dconf`). User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME), GPO linked to jdoe's OU: *Desktop wallpaper* `/usr/share/backgrounds/corp.png`, Fit; *Screen saver* 300 s, untick *Prevent*; *Password protect the screen* 5 s; *Favorite applications* `firefox.desktop`, `org.gnome.Nautilus`; *Network proxy (GNOME)* Manual, `proxy.corp.example.com:3128` | log in as jdoe (ssh, password); as root: `cat /run/dconf/user/$(id -u jdoe)`; `DCONF_PROFILE=/run/dconf/user/$(id -u jdoe) dconf dump /`; the same with `dconf list-locks /`; `sudo lgp result --user jdoe` | the profile is the distribution's (or `user-db:user`) with `system-db:lgp-user-<uid>` right before `system-db:local` (added after `user-db:user` if the profile lacks it; `/etc/dconf/db/local` exists afterwards); the key files are in `/etc/lgp/dconf/lgp-user-<uid>.d/`; the dump has `picture-uri='file:///usr/share/backgrounds/corp.png'`, `idle-delay=uint32 300`, `lock-delay=uint32 5`, `favorite-apps=['firefox.desktop', 'org.gnome.Nautilus.desktop']`, the proxy; locked: the three background keys, `lock-enabled`, `lock-delay`, the proxy keys, not `idle-delay` nor `favorite-apps`; the result lists "Desktop (GNOME, user)" OK and each setting with its GPO |
| 68 | With 67: Computer Configuration > ... > Linux > Desktop (GNOME) > *Screen lock*, idle 600 s, in a GPO on the computer's OU | `sudo lgp update` (no user refresh); the dump of 67; `sudo cat /etc/lgp/dconf/lgp-user-<uid>.d/90-lgp`; then `sudo lgp update --user jdoe` | right after the computer refresh: `idle-delay=uint32 600` (the computer's value wins, locked by the computer), the user's key file without `idle-delay`, `lock-enabled`, `lock-delay`, and the computer result warns "user jdoe: /org/gnome/desktop/session/idle-delay is also set or locked by Computer Configuration"; the user result warns the same |
| 69 | User Configuration > ... > Linux > Environment > *User environment variables*: `EDITOR` = `nano`, `ACME_MODE` = `user`, in the GPO of row 41 (whose preference sets `EDITOR` = `vim`) | new ssh session as jdoe: `echo $EDITOR $ACME_MODE`; `systemctl --user show-environment`; `ls /etc/lgp/user-environment/`; `grep -rc lgp /etc/pam.d/`; `sudo lgp result --user jdoe` | `nano user` in the shell and the user manager; one `<uid>.sh`, no new PAM line; "Environment (user)" warns that EDITOR is set by a preference and by policy |
| 70 | **Background refresh.** Computer Configuration > ... > Linux > Group Policy > *User Group Policy refresh interval*: 5 minutes, offset 0; `sudo lgp update`; *then* log in as jdoe and keep the session open (also log in as your local admin); change row 67's wallpaper and row 69's `ACME_MODE` in GPMC | `journalctl -u lgp -f`; the dump of 67 after the refresh line; a new ssh session: `echo $ACME_MODE` | about a minute after the logon "jdoe is logged on: next background refresh of their policy in 5 minutes", then every ~5 minutes "user policy refresh for jdoe: N GPO(s) applied, 0 error(s)"; the new values without a new logon of the first session; no line for the local admin |
| 71 | No user ticket: log in as jdoe with an SSH key, and run `sudo lgp update --user asmith` while asmith is logged off; a GPO with a user template whose security filtering is a group jdoe is in through another group (nested) | `sudo lgp result --user jdoe`; `sudo lgp result --user asmith` | not OFFLINE; jdoe's DN in its OU, the nested-group GPO applied (groups read with the computer's ticket); asmith's GPOs applied |
| 72 | Loopback: Computer Configuration > Administrative Templates > System > Group Policy > *Configure user Group Policy loopback processing mode* = Replace, in a GPO on the computer's OU whose User Configuration sets *Desktop wallpaper* `/usr/share/backgrounds/kiosk.png` | `sudo lgp update`; log in as jdoe; wait for one background refresh (70) | the kiosk wallpaper at logon and after the background refresh; `sudo lgp result --user jdoe` lists only the GPOs linked to the computer's OU |
| 73 | Unlink the GPO of 67 and 69 while jdoe stays logged on | wait for the background refresh (70) or `sudo lgp update --user jdoe`; `ls /etc/dconf/db/ /etc/lgp/dconf /run/dconf/user/`; new ssh session: `echo $EDITOR $ACME_MODE` | `lgp-user-<uid>`, its `.d` folder and the runtime profile gone; `vim` from row 41's preference (unlink 41 too: nothing), `ACME_MODE` unset |
| 74 | With 67 and 69 applied and 70's 5-minute interval, jdoe logged on: `sudo lgp leave` while `journalctl -u lgp -f` shows a user refresh starting | `ls -R /etc/dconf; ls /etc/lgp /run/dconf/user /etc/lgp/user-environment`; a minute later the same | nothing of jdoe's left, also a minute later (leave stopped `lgp.service` before reverting); no `/etc/lgp/dconf`; `/etc/dconf` as before the join (on Ubuntu no `db/local`, no `profile` folder, if they were not there) |
| 75 | With 67: *Network proxy (GNOME)* Manual with the *Bypass the proxy for* box emptied, then holding only `, ,`; *Favorite applications* enabled with no entries | `sudo lgp update --user jdoe`; `sudo lgp result --user jdoe`; the dump of 67 | "Desktop (GNOME, user)" OK both times; `ignore-hosts=['localhost', '127.0.0.0/8', '::1']`; `favorite-apps=@as []` |
| 76 | **Desktop only** (Ubuntu 24.04 Desktop, Rocky 9 Workstation; not the lab's server images): log in to GNOME as jdoe with 67 applied, then change the wallpaper in GPMC and wait for the background refresh | look at the desktop, the dock, Settings > Appearance / Network | the wallpaper (greyed out in Settings), the favorites, the screen blanks after 300 s and locks 5 s later, the proxy set and greyed out; the new wallpaper appears without logging out |
| 77 | With 67: the admin locks a key in the computer's database by hand: `echo /org/gnome/shell/favorite-apps \| sudo tee /etc/dconf/db/local.d/locks/0-site; sudo dconf update` | the dump of 67 and `list-locks`; `sudo lgp update --user jdoe`; the user's key file | before the user refresh: `favorite-apps` locked (by `local`, below the user's database) with the schema's default, not row 67's list; after it: the key gone from the user's key file, a warning naming `/org/gnome/shell/favorite-apps` |
| 78 | With 67: User Configuration > ... > *GNOME settings for the user (dconf)* `org/gnome/desktop/interface/clock-format` = `true false` (balanced, but not GVariant), then `'24h` (unclosed) | `sudo lgp update --user jdoe` after each; `sudo lgp result --user jdoe`; the dump of 67; `sudo dconf update; echo $?` | first: "Desktop (GNOME, user)" fails naming `dconf compile`, the key files and the compiled database are those of before, the dump unchanged; second: a warning "ignored org/gnome/desktop/interface/clock-format", the rest applied; `dconf update` exits 0 both times (it never sees the user's key files) |
| 79 | With 70: jdoe logged on; log in as asmith over ssh right when the journal shows "user policy refresh" starting for jdoe (repeat a few times; a slow DC helps) | `journalctl -u lgp`; asmith's `lgp result --user asmith` time | asmith's logon refresh is not refused ("another policy refresh is still running"); when they met, jdoe's line says "stopped to let a logon go first; again in 2 minutes" and jdoe is refreshed two minutes later |
| 80 | HTML report, on Ubuntu 24.04 and Rocky 9, with rows 1-4 applied (one GPO not applied, Block Inheritance) and one extension warning or failing if you have one | `sudo lgp update; sudo lgp result --html /tmp/report.html`; `grep -ciE '<script\|<link\|src=\|href="http' /tmp/report.html`; copy it to the host (`scp`), take the host offline, open it in Edge and Firefox, and print it to PDF | "Wrote /tmp/report.html"; grep prints `0`; the page opens offline and shows the computer name, time, DC, site, Online, lgp's version and the generation time, the applied GPOs in order with their OU and Enforced, the GPOs not applied with the same reasons as `sudo lgp result`, each extension with its status word (WARN and ERROR rows tinted and outlined), its changes, items and warnings, every setting with its values and winning GPO, as in `sudo lgp result`; in the PDF every status word is still readable |
| 81 | HTML report for users, with 67 applied and jdoe and asmith each logged on once | `sudo lgp result --html /tmp/u.html --user jdoe`; `sudo lgp result --html /tmp/all.html --all-users`; `sudo lgp result --html - --user nosuchuser; echo $?`; `sudo lgp result --user nosuchuser; echo $?`; `sudo lgp result --html x --json; echo $?`; `sudo mv /var/lib/lgp/rsop/machine.json /tmp/; sudo lgp result --html x; echo $?; sudo lgp result; echo $?; sudo mv /tmp/machine.json /var/lib/lgp/rsop/` | `u.html`: the computer section, then a USER jdoe section matching `sudo lgp result --user jdoe`; `all.html`: the computer, then asmith and jdoe, with a contents list at the top, each user on a new page when printed; `nosuchuser`: "no policy result is saved for user nosuchuser", exit 1, with and without `--html`; `--json`: a usage error, exit 2; no `machine.json`: "lgp: No policy has been applied yet. Run `sudo lgp update`.", exit 1, no file `x`, and `lgp result` says the same, exit 1 |
| 82 | Slow link detection, nothing configured, with 9 (*Uninstall when removed* ticked, for 86), 10 and 11 applied. First see what the NIC reports: `ip route get <DC address>` names the device (`ens18`), `cat /sys/class/net/ens18/speed` its Mbit/s. A virtio NIC says `-1` until given a speed: `sudo ethtool -s ens18 speed 1000 duplex full` (or use the e1000 model in Proxmox) | `sudo lgp update`; `sudo lgp result` | `Link to DC:          1000000 kbps via ens18 (fast; threshold 500 kbps)` (with `-1`: `unknown speed via ens18 (fast; threshold 500 kbps)`); Software and both Scripts lines OK, none "skipped" |
| 83 | NIC speed known (82). New GPO "Slow Link" on OU=Linux: Computer Configuration > Policies > Administrative Templates > System > Group Policy > *Configure Group Policy slow link detection*: Enabled, *Connection speed (Kbps)* `20000000`. In the GPO of 9 add `tree` to *Install packages*; in the GPO of 10 add a second startup script `two.sh` | `sudo lgp update`; `sudo lgp result`; `which tree`; `ls /var/lib/lgp/scripts/machine/Startup`; `sudo lgp update --user jdoe`; `sudo lgp result --user jdoe` | `Link to DC: 1000000 kbps via ens18 (SLOW: 1000000 kbps < 20000000 kbps)`; Software and Scripts (Startup/Shutdown) `N/A` "skipped: slow link (1000000 kbps < 20000000 kbps)"; `tree` not installed, htop still installed; only `001-hello.sh` (the old scripts stay, `two.sh` waits); every other extension OK. The user's link has its own threshold, from the user's GPOs (as on Windows): with none, `sudo lgp result --user jdoe` says `fast; threshold 500 kbps` and their scripts run. In a GPO linked to jdoe's OU set User Configuration > Policies > Administrative Templates > System > Group Policy > *Configure Group Policy slow link detection* to `20000000` too: then the user's link is SLOW, "Scripts (Logon/Logoff)" skipped the same way, and row 11's logon script still runs at the next logon |
| 84 | With 83: in "Slow Link", System > Group Policy > *Configure scripts policy processing*: Enabled, *Allow processing across a slow network connection* ticked. Then also *Configure software Installation policy processing* the same way | `sudo lgp update`; `sudo lgp result`; `sudo lgp update --user jdoe`; `sudo lgp result --user jdoe`; `ls /var/lib/lgp/scripts/machine/Startup`; after the second: `which tree` | first: both Scripts lines OK (computer and jdoe; the computer's setting governs the user's scripts) and `002-two.sh` there, Software still skipped; second: Software OK and `tree` installed. The link line still says SLOW |
| 85 | With 83: set *Connection speed (Kbps)* to `0`; then put it back to `20000000` and take the DC away: `sudo ip route add blackhole <DC address>` | `sudo lgp update`; `sudo lgp result` after each; at the end `sudo ip route del blackhole <DC address>` | `0`: `1000000 kbps via ens18 (fast; slow link detection is off)`, nothing skipped. Blackhole: the refresh is offline from the cache, `Link to DC: unknown (offline)`, and nothing is skipped (Software and Scripts run from the cached GPOs) |
| 86 | **Last** (it leaves the domain): with 83 applied (slow), and 84's two policies back to Not Configured | `sudo lgp leave`; `which htop tree`; `ls /var/lib/lgp/scripts` | leave reverts Software and Scripts too, whatever the link: the packages lgp installed removed (htop and tree; Ubuntu 24.04 ships htop, so there lgp never installed it and only tree goes), no scripts folder |
| 87 | First, on UBU01 and ROCKY01 `adcli info corp.example.com`: `domain-controllers =` lists the DCs (here dc01.corp.example.com) and `computer-site =` the site, which is what lgp reads. Then on ROCKY01 `sudo cp /etc/chrony.conf /root/chrony.conf.before; sudo cp /etc/dnf/automatic.conf /root/automatic.conf.before` (after `sudo dnf install -y dnf-automatic`; `systemctl is-enabled dnf-automatic.timer` says disabled). GPO "Linux System" linked to OU=Linux: *Linux > System > Time servers* Enabled, *Synchronize with* Domain controllers, *Also use the distribution's servers* unticked | `sudo lgp update`; UBU01 (systemd-timesyncd): `cat /etc/systemd/timesyncd.conf.d/60-lgp.conf; timedatectl show-timesync -p SystemNTPServers -p FallbackNTPServers -p ServerName`; ROCKY01 (chrony): `grep -nE 'lgp\|^pool\|^server\|dir ' /etc/chrony.conf; chronyc sources`; both: `sudo lgp result` | UBU01: `NTP=dc01.corp.example.com`, an empty `FallbackNTP=` and `RootDistanceMaxSec=16`; `SystemNTPServers=dc01.corp.example.com`, `FallbackNTPServers=` empty (Ubuntu 24.04's systemd 255 still lists its built-in `ntp.ubuntu.com` here although the drop-in empties it; timesyncd uses the fallback only when no `NTP=` server is set, so it is never asked), `ServerName=dc01.corp.example.com`. ROCKY01: `#lgp-off: pool 2.rocky.pool.ntp.org iburst`, and at the end "# Time servers set by Linux Group Policy (lgp):" with `server dc01.corp.example.com iburst` and `maxdistance 16` (if this chrony.conf has a `sourcedir` or `confdir` outside `/run`, the server line is in `lgp.sources` / `lgp.conf` there instead, and `maxdistance 16` in `lgp.conf` or at the end of chrony.conf, never in `lgp.sources`: note which); `chronyc sources` lists only dc01 and shows `^*` once synchronized (`^?` or `^x` after a few minutes is a bug to report, see below). "Time Servers" OK, no warning |
| 88 | Set row 87's policy to Not Configured | `sudo lgp update`; the commands of 87; ROCKY01: `sudo cmp /etc/chrony.conf /root/chrony.conf.before && echo same` | UBU01: the drop-in gone, `SystemNTPServers=` empty and `FallbackNTPServers=ntp.ubuntu.com` (the distribution's); ROCKY01: `same`, `chronyc sources` shows the Rocky pool again |
| 89 | In "Linux System": Computer Configuration > Administrative Templates > System > Windows Time Service > Time Providers > *Configure Windows NTP Client* Enabled, Type `NT5DS` (the Linux *Time servers* still Not Configured); then Type `NTP` with NtpServer `pool.ntp.org,0x9 dc01.corp.example.com,0x1`; then Type `NoSync` | `sudo lgp update` after each; the commands of 87 | NT5DS: as in row 87; NTP: UBU01 `NTP=pool.ntp.org dc01.corp.example.com`, ROCKY01 `server pool.ntp.org iburst` and `server dc01.corp.example.com iburst` (no `,0x9` anywhere, and no `RootDistanceMaxSec` or `maxdistance`: listed servers keep the defaults); NoSync: as in row 88 |
| 90 | Keep 89's Type `NTP`; *Time servers* Enabled, *Synchronize with* These servers, Servers `pool.ntp.org`, *Also use the distribution's servers* ticked | `sudo lgp update`; the commands of 87 | the Linux policy wins: only `pool.ntp.org`; UBU01: no `FallbackNTP=` line, `FallbackNTPServers=ntp.ubuntu.com`; ROCKY01: the Rocky `pool` line not commented out, `pool.ntp.org` appended. Then *Time servers* Disabled: the time servers left alone (as row 88), although 89's Windows policy is still set |
| 91 | *Linux > System > Automatic updates* Enabled: Install security updates, run at `03:30`, restart When needed at `04:15` | `sudo lgp update`; UBU01: `apt-config dump \| grep -E 'Periodic\|Allowed-Origins\|Origins-Pattern\|Automatic-Reboot'; systemctl cat apt-daily-upgrade.timer; systemctl list-timers apt-daily-upgrade.timer`; ROCKY01: `grep -E '^(upgrade_type\|download_updates\|apply_updates\|reboot)' /etc/dnf/automatic.conf; systemctl is-enabled dnf-automatic.timer; systemctl cat dnf-automatic.timer; systemctl list-timers dnf-automatic.timer` | UBU01: `Update-Package-Lists "1"`, `Download-Upgradeable-Packages "1"`, `Unattended-Upgrade "1"`; exactly three `Allowed-Origins` (`${distro_id}:${distro_codename}-security`, `...ESMApps...-apps-security`, `...ESM...-infra-security`: 50unattended-upgrades' list cleared, no `-updates`), no `Origins-Pattern`; `Automatic-Reboot "true"`, `Automatic-Reboot-Time "04:15"`; the drop-in `60-lgp.conf` with `OnCalendar=*-*-* 03:30:00`, next run at 03:30. ROCKY01: `upgrade_type = security`, `download_updates = yes`, `apply_updates = yes`, `reboot = when-needed`, `reboot_command = "shutdown -r 04:15 ..."`; `enabled`; the drop-in with 03:30, next run at 03:30 |
| 92 | Row 91 with *Updates* Off (then the policy Disabled: the same) | `sudo lgp update`; the commands of 91 | UBU01: the three `APT::Periodic` values `"0"`, no `Allowed-Origins` from lgp, no timer drop-in; ROCKY01: `download_updates = no`, `apply_updates = no`, the timer `disabled` |
| 93 | Not Configured. Then on ROCKY01 `sudo systemctl enable --now dnf-automatic.timer`, set row 91 again, and Not Configured again | `sudo lgp update` after each; the commands of 91; ROCKY01: `sudo cmp /etc/dnf/automatic.conf /root/automatic.conf.before && echo same` | UBU01: no `52lgp-unattended-upgrades`, `apt-config dump` shows `Unattended-Upgrade "1"` again (20auto-upgrades), no drop-in folder; ROCKY01: `same`, the timer `disabled` the first time (lgp had enabled it), still `enabled` the second (it was enabled before lgp) |
| 94 | Before: `sudo journalctl --header \| grep 'File path'` (Ubuntu 24.04 and Rocky 9 keep the journal in `/var/log/journal`). *Linux > System > System journal (journald)* Enabled: Storage Volatile, Maximum disk use `200`, Delete entries older than `14` days, Forward to syslog No | `sudo lgp update`; `cat /etc/systemd/journald.conf.d/60-lgp.conf; systemctl show systemd-journald -p ActiveEnterTimestamp; sudo journalctl --header \| grep 'File path'` | the drop-in holds only `[Journal]`, `Storage=volatile`, `SystemMaxUse=200M`, `MaxRetentionSec=14day`, `ForwardToSyslog=no`; journald restarted just now; the journal's file path under `/run/log/journal` (`--header` lists the archived files too: look for `system.journal`). Not Configured: the drop-in gone, journald restarted, the path under `/var/log/journal` again (Ubuntu still lists the `/run` file until the next flush, e.g. a reboot) |
| 95 | Rows 87, 91 (with ROCKY01's timer disabled before) and 94 applied: `sudo lgp leave -U Administrator` | the checks of 88, 93 and 94's Not Configured; `ls /etc/systemd/timesyncd.conf.d /etc/apt/apt.conf.d /etc/systemd/journald.conf.d` | everything as before row 87: no lgp file left, ROCKY01's chrony.conf and automatic.conf the same as the saved copies, its timer `disabled`, both journals back in `/var/log/journal` (Ubuntu still lists the `/run` file until the next flush, e.g. a reboot) |
| 96 | **Change watch** (Ubuntu 24.04 and Rocky 9; copy the new `admx/` to the Central Store first). Row 1's "Linux Base" linked, *Refresh when Group Policy changes* (Linux > Group Policy) not configured; on the client `sudo systemctl restart lgp` (its start runs `lgp update`) | `sudo lgp result`; `journalctl -u lgp -f` for 8 minutes | `Change watch:        every 5 minutes`; the journal has "change watch: checking the domain for changed Group Policy every 5 minute(s)" and no "changed in the domain" line: nothing changed, nothing refreshed (the result's time stays the restart's) |
| 97 | Edit "Linux Base" (row 1: add `asmith` to *Users*); do **not** run `lgp update` | `journalctl -u lgp -f`; after the refresh line `sudo -l -U asmith`; `sudo lgp result` | within 5 minutes "change watch: Group Policy for this computer changed in the domain; refreshing it in N seconds" with N from 0 to 120 (different on UBU01 and ROCKY01), N seconds later "policy refresh finished"; asmith may run ALL; one refresh only (no second "changed" line at the next check). Take asmith out again: the same |
| 98 | Link a new GPO "Watch MOTD" (*Messages and Banners > Message of the day* = "watched") to OU=Servers,OU=Linux; then unlink it; then turn *Block Inheritance* on for OU=Servers, then off again (wait for a refresh after each) | the journal; `cat /etc/motd`; `sudo lgp result` | each of the four changes gives one "changed in the domain" line and one refresh within ~7 minutes; "watched" after the link, row 2's message after the unlink; with Block Inheritance on, `lgp result` lists no GPO linked above OU=Servers (unless enforced) |
| 99 | With 67 and 70, but 70's interval set to 60 minutes (at 5 minutes the regular user refresh may apply the edit before the watch looks): jdoe logged on over ssh (session kept open), also your local admin; in `journalctl -u lgp -f` wait for "change watch: watching jdoe's Group Policy from now on": the check that takes jdoe's baseline says it, once, usually within a watch interval and a minute of "jdoe is logged on: next background refresh of their policy in N minutes" (later when the check before it refreshed the computer: that check waits up to 2 minutes, then runs the whole refresh, and only then does the interval start again; or when a check cannot read jdoe's GPOs and leaves it to the next one). An edit made before that line is part of the baseline and waits for the regular refresh. Without the journal, wait the interval plus 3 minutes (8 minutes at 5) after the logon; that can be too short when a check has just begun to refresh the computer (up to 2 minutes and the refresh more) or cannot read jdoe's GPOs (one more interval), so if no "changed" line comes, make a second edit and wait again before calling it a failure. Then change row 67's wallpaper in GPMC, no `lgp update` | `journalctl -u lgp -f`; the dump of 67 after the refresh line | within ~5 minutes "change watch: Group Policy for jdoe changed in the domain; refreshing it in N seconds" (also for each other logged-on domain user under the same GPO), then within N seconds plus a minute "user policy refresh for jdoe"; no computer refresh, nothing for the local admin; the new wallpaper in the dump. A logon at that moment goes first, as in 79 |
| 100 | In "Linux Base": *Refresh when Group Policy changes* **Disabled**; `sudo lgp update`; then edit "Linux Base" again (any setting) | `sudo lgp result`; the journal for 15 minutes; `sudo tcpdump -ni any port 389` for 10 minutes | `Change watch:        off`; within 5 minutes "change watch: off by policy"; no "changed in the domain" line and no LDAP traffic until the regular refresh (90 minutes); the edit applies then, or with `sudo lgp update` |
| 101 | *Refresh when Group Policy changes* **Enabled**, 1 minute; `sudo lgp update`; edit "Linux Base". Then leave it Not Configured and set Windows' *Computer Configuration > Administrative Templates > System > Group Policy > Turn off background refresh of Group Policy* = Enabled; `sudo lgp update` | `sudo lgp result`; the journal | first: `Change watch:        every minute`, the edit refreshed within about 3 minutes; then: `Change watch:        off`, "change watch: off by policy" |
| 102 | Offline: with the watch at 5 minutes, block the DC (`sudo iptables -I OUTPUT -d 192.168.50.10 -j REJECT`), edit "Linux Base", wait 10 minutes; then `sudo iptables -D OUTPUT 1` | `journalctl -u lgp -f` | while blocked: no "changed" line, no refresh started by the watch, the daemon's other lines go on (no "the change watch failed"); after unblocking: within 5 minutes plus up to 2 the change is seen and applied once |
| 103 | **Invoke-LgpUpdate.ps1 -Gpo.** Copy `tools\windows\Invoke-LgpUpdate.ps1` from the release tarball (or the repository) to the DC. As CORP\Administrator: `.\Invoke-LgpUpdate.ps1 -Gpo "Linux Base" -WhatIf`, then without `-WhatIf` | the output; the journal on UBU01 and ROCKY01; `sudo lgp result`; GPMC > "Linux Base" > Settings | `-WhatIf`: one "What if" line naming the GPO and `HKLM\Software\Policies\LinuxGP\GroupPolicy\RefreshRequest`, the GPO's version unchanged; then a row with the new computer version and the UTC time; both clients refresh within ~7 minutes; no new setting, no error and no warning in `lgp result`; the report lists `RefreshRequest` under Extra Registry Settings |
| 104 | **Invoke-LgpUpdate.ps1 -OU, -WhatIf.** On the DC: `.\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com" -WhatIf`; also check what the join wrote: `Get-ADComputer -Filter * -Properties operatingSystem, operatingSystemVersion \| ft Name, operatingSystem, operatingSystemVersion` | the output; the clients' journals | two "What if" lines, `ssh -o GSSAPIAuthentication=yes -o GSSAPIDelegateCredentials=no -o BatchMode=yes -o ConnectTimeout=15 -- ubu01.corp.example.com sudo -n lgp update` and the same for rocky01; nothing for DC01; nothing runs on the clients. `operatingSystem` is `Ubuntu` and `Rocky Linux` (the `NAME` of `/etc/os-release`), the version `24.04` and `9.x`; a computer joined by something else (plain `adcli join`) may show another value or none: report what it shows |
| 105 | **Invoke-LgpUpdate.ps1 -OU.** In "Linux Base": *Privileges (sudo) > Additional sudoers rules* `%domain\ admins ALL=(root) NOPASSWD: /usr/sbin/lgp update, /usr/sbin/lgp update --force`; *SSH Server > Additional sshd directives* `GSSAPIAuthentication yes` (needed on Ubuntu); `sudo lgp update` on both. On the DC as CORP\Administrator: `.\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com"`, then again with `-AcceptNewHostKey`, then with `-Force` | the table; `sudo journalctl -t sudo -n 5` and `ls -l --time-style=full-iso /var/cache/lgp/gpo` on the clients | first run: both rows `Failed (ssh)` 255, "unknown host key" (unless the DC connected before); with `-AcceptNewHostKey`: `UBU01 Succeeded 0` and `ROCKY01 Succeeded 0`, sudo logged `administrator ... COMMAND=/usr/sbin/lgp update` on each, no password asked; with `-Force`: `lgp update --force` in the sudo log and the cached GPOs downloaded again (new times). No ticket reaches the client: `ssh -o GSSAPIAuthentication=yes -o GSSAPIDelegateCredentials=no ubu01.corp.example.com klist` says there is no credentials cache. Report whether the sign-in needed anything else on Server 2025 (an SPN). On a client with a short host name (cloud images): `lgp join` printed `/etc/hosts: <name> now resolves to <fqdn>`, `getent hosts $(hostname)` gives the FQDN first, and the ssh works with sshd's defaults (`sudo sshd -T \| grep -i gssapistrictacceptorcheck` says `yes`); after `lgp leave`, `/etc/hosts` is byte for byte what it was before the join (`cmp` with a copy taken before) |
| 106 | With 105: stop sshd on ROCKY01 (`sudo systemctl stop sshd`); run the script; start it again. Then remove the sudoers line, `sudo lgp update` on UBU01, run the script | the table | first: `UBU01 Succeeded`, `ROCKY01 Failed (ssh) 255` with ssh's "Connection refused", the other row unaffected; second: `UBU01 Failed 1` "sudo refused: give this account a sudo rule for lgp without a password" |
| 107 | With 105: block ssh to ROCKY01 so that it does not answer (`sudo iptables -I INPUT -p tcp --dport 22 -j DROP` on ROCKY01); on the DC `.\Invoke-LgpUpdate.ps1 -OU "OU=Linux,DC=corp,DC=example,DC=com" -Computer rocky01 -TimeoutSeconds 10`, then at once `Get-Process ssh -ErrorAction SilentlyContinue`; then `sudo iptables -D INPUT 1` | the table; the process list | after 10 to 15 seconds `ROCKY01 Failed (timeout; ssh stopped)` "no answer within 10 seconds"; no `ssh` process left (close any other ssh session first); `lgp update` on ROCKY01 may still have run (its journal), which the [admin guide](admin-guide.md#refreshing-from-windows) says |
| 108 | Change watch, a refresh that cannot finish online: the watch at 1 minute (row 101); on UBU01 block SYSVOL only (`sudo iptables -I OUTPUT -d 192.168.50.10 -p tcp --dport 445 -j REJECT`); edit "Linux Base"; wait 10 minutes; then `sudo iptables -D OUTPUT 1` | `journalctl -u lgp -f`; `sudo lgp result` | while blocked: one "changed in the domain" line and one refresh, which applies the cached GPOs (`lgp result` offline, a SYSVOL error); no other "changed" line in the 10 minutes; after unblocking: no refresh until the regular one, or `sudo lgp update`, which applies the edit; a later edit gives one "changed" line again |
| 109 | Change watch after a logon, a GPO only the computer may read: GPO "Hidden From Users" linked to the domain, in its Delegation tab Authenticated Users removed and Domain Computers given Read and Apply; `sudo lgp update` on UBU01. Log jdoe on over ssh (session kept open) | `journalctl -u lgp -f` for 15 minutes; `sudo lgp result --user jdoe` | no "Group Policy for jdoe changed" line and no user refresh for jdoe started by the watch after the logon (the time in `lgp result --user jdoe` stays the logon's, until the regular user refresh); then edit row 67's wallpaper: one "changed" line for jdoe |
| 110 | Change watch load: watch at 1 minute, nothing edited, nobody logged on, for 30 minutes | on UBU01 `sudo tcpdump -ni any 'port 88 or udp port 389'` (Kerberos and adcli's CLDAP ping) and `sudo tcpdump -ni any 'tcp port 389'` side by side; `journalctl -u lgp` | LDAP traffic each minute: 4 new LDAP connections per check for up to 49 OUs and 50 GPOs (3 without a site; count them with `sudo tcpdump -ni any 'tcp dst port 389 and tcp[tcpflags] & (tcp-syn\|tcp-ack) == tcp-syn'`), plus 3 per logged-on user, plus 1 for each GPO linked from another domain, plus a rootDSE read at the hourly domain controller rediscovery (and, with a GPO linked from another domain, a read of the forest's domains at the first check after it); Kerberos and CLDAP only around a refresh, about once an hour (finding a domain controller again) and when the watch's ticket is within 10 minutes of its end, not each minute; no "changed" line. `ls -l /var/lib/lgp/watch.ccache`: `-rw-------` root |
| 111 | Change watch with a domain controller that hangs: watch at 1 minute; on UBU01 `sudo iptables -I OUTPUT -d 192.168.50.10 -p tcp --dport 389 -j DROP` (LDAP hangs until its 20-second timeout); for 5 minutes log jdoe on over ssh every 30 seconds; then `sudo iptables -D OUTPUT 1`. Afterwards `sudo lgp leave` | each logon's `sudo lgp result --user jdoe` and `journalctl -u lgp -t lgp`; after leave `ls /var/lib/lgp` | no logon says "another policy refresh is still running" (the watch takes no refresh lock); the logons apply the cached GPOs (offline); after unblocking the watch goes on. After leave neither `machine.ccache` nor `watch.ccache` is left |
| 121 | Change watch, what its search of several objects costs the domain controller (out of order: it belongs with rows 96-111). On the DC as Administrator, note the values first (`Get-ItemProperty` of both keys), then: `Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' '15 Field Engineering' 5`; `$p = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'`; `'Expensive Search Results Threshold', 'Inefficient Search Results Threshold', 'Search Time Threshold (msecs)' \| % { New-ItemProperty $p $_ -PropertyType DWord -Value 1 -Force }` (1, not 0: a threshold of 0 means the default and logs nothing). Then on UBU01 (in OU=Servers,OU=Linux) wait for one check of the watch at 1 minute (row 101), or run its search by hand: `sudo KRB5CCNAME=FILE:/var/lib/lgp/watch.ccache ldapsearch -LLL -Q -N -Y GSSAPI -H ldap://dc01.corp.example.com -b DC=corp,DC=example,DC=com -s sub '(\|(distinguishedName=DC=corp,DC=example,DC=com)(distinguishedName=OU=Linux,DC=corp,DC=example,DC=com)(distinguishedName=OU=Servers,OU=Linux,DC=corp,DC=example,DC=com))' gPLink gPOptions` (`-N` as lgp does: without it ldapsearch asks for a ticket for the name the DC's IP resolves back to, "Server not found in Kerberos database" when the DC has no PTR record) | DC: `Get-WinEvent -LogName 'Directory Service' -FilterXPath '*[System[EventID=1644]]' -MaxEvents 5 \| fl TimeCreated, Message`; afterwards set the values back (`'15 Field Engineering'` to what it was, usually 0; `Remove-ItemProperty $p` the thresholds that were not there before) | an event 1644 for the search with the filter's `distinguishedName` terms, "Visited entries" equal to the number of terms, and "Used indexes: idx_distinguishedName": each term is found by index, so the search costs the same in a large domain ([admin guide, Refreshing from Windows](admin-guide.md#refreshing-from-windows); `prefetch_chain` in `crates/lgp/src/ad/mod.rs`). Measured on Server 2025: 3 terms, 3 entries visited, 3 returned. A search that visits every entry under the domain ("Used indexes" naming an ancestors index, visited entries in the thousands) is the thing to report |
| 112 | **SELinux mode** (Rocky 9; copy the new `admx/` to the Central Store first). Before: `getenforce` (Enforcing); `sudo cp -a /etc/selinux/config /root/selinux-config.before`. Computer Configuration > ... > Linux > Security > *SELinux mode* = Permissive, GPO on the computer's OU | `sudo lgp update`; `getenforce`; `grep -n SELINUX /etc/selinux/config`; `sudo lgp result`; then unlink the GPO, `sudo lgp update`; `getenforce`; `sudo cmp /etc/selinux/config /root/selinux-config.before && echo same`; `sudo ausearch -m AVC -ts recent \| grep -c lgp` | Permissive, `SELINUX=permissive` with lgp's comment line right above it, "AppArmor and SELinux Mode" lists `SELinux mode: enforcing -> permissive`; after the unlink: Enforcing, `same`, 0 AVC denials naming lgp. Link it again, update, `sudo lgp leave`: Enforcing and `same` again. On Ubuntu the same GPO gives the warning "SELinux is disabled; ..." and changes nothing |
| 113 | **AppArmor complain mode** (Ubuntu 24.04). Before: `sudo aa-status \| grep -A3 cupsd` (cupsd in enforce mode; install `cups` if missing); `ls -l /etc/apparmor.d/force-complain`. *AppArmor profiles in complain mode* = `usr.sbin.cupsd`, `../x`, `usr.sbin.nothere` | `sudo lgp update`; `sudo aa-status`; `ls -l /etc/apparmor.d/force-complain`; `sudo lgp result`; then by hand `sudo ln -s /etc/apparmor.d/usr.sbin.rsyslogd /etc/apparmor.d/force-complain/`; unlink the GPO, `sudo lgp update`; `sudo aa-status`; `ls -l /etc/apparmor.d/force-complain`; reboot, `sudo aa-status` | after the first update: `/usr/sbin/cupsd` in complain mode, the symlink `usr.sbin.cupsd -> /etc/apparmor.d/usr.sbin.cupsd`, warnings refusing `../x` and naming `usr.sbin.nothere`; after the unlink: cupsd back in enforce mode, lgp's symlink gone, the hand-made rsyslogd symlink still there (remove it afterwards); after the reboot cupsd still enforces. Link again, update, `sudo lgp leave`: the same as after the unlink. On Rocky the GPO warns "AppArmor is not enabled" and changes nothing |
| 114 | **Trusted root certificates** (Ubuntu 24.04 and Rocky 9; copy the new `admx/` to the Central Store first). Make two throwaway CAs on a Linux box: `openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/O=example/CN=lgp lab enterprise CA" -addext basicConstraints=critical,CA:TRUE -keyout ent.key -out ent.pem` and the same with `CN=lgp lab GPO root` into `gpo.key`/`gpo.pem`; `openssl x509 -in ent.pem -outform DER -out ent.cer` (and `gpo.cer`). Copy `ent.cer` to the DC. DC: `certutil -dspublish -f ent.cer RootCA` | `certutil -viewstore "ldap:///CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com?cACertificate?one?objectClass=certificationAuthority"` on the DC; on the client `sudo lgp update`; Ubuntu: `ls /usr/local/share/ca-certificates/lgp/`, `grep -c BEGIN /etc/ssl/certs/ca-certificates.crt` before and after; Rocky: `ls /etc/pki/ca-trust/source/anchors/`, `trust list \| grep -B1 -A2 'lgp lab'`; both: `sudo lgp result` | the DC lists the CA; one `<sha1>.crt` (Rocky: `lgp-<sha1>.pem`) whose `openssl x509 -noout -fingerprint -sha1` is `certutil -hashfile ent.cer SHA1`; the bundle has one certificate more (Rocky: `trust list` shows "lgp lab enterprise CA" as an anchor); "Trusted Root Certificates" OK with `* applied Trusted root "CN=lgp lab enterprise CA,O=example": AD enterprise root, thumbprint ...` and "ran update-ca-certificates" (Rocky: `update-ca-trust extract`) |
| 115 | A TLS service signed by the GPO root: on the client, `openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout srv.key -out srv.csr; openssl x509 -req -in srv.csr -CA gpo.pem -CAkey gpo.key -days 30 -copy_extensions copy -out srv.pem; openssl s_server -accept 8443 -cert srv.pem -key srv.key -www &`. GPMC: GPO "Linux PKI" linked to OU=Linux, Computer Configuration > Policies > Windows Settings > Security Settings > Public Key Policies > Trusted Root Certification Authorities > right-click *Import* > `gpo.cer` | before and after `sudo lgp update`: `curl -sS https://localhost:8443/ -o /dev/null && echo trusted`; `sudo lgp result`; save `<GPO>\Machine\Registry.pol` from SYSVOL | before: curl fails ("unable to get local issuer certificate"); after: `trusted`, a second anchor file, `Trusted root "CN=lgp lab GPO root,O=example" [GPO Linux PKI]: thumbprint ...`; the second refresh runs no update tool. Copy the Registry.pol to `crates/lgp-core/tests/fixtures/certs/Registry-gpmc.pol` and compare its blob layout with `root-ca.blob` (property ids, the reserved field) |
| 116 | Copy `srv.pem` (a leaf, not a CA) to the DC as `srv.cer`; in "Linux PKI" also import it into Trusted Root Certification Authorities | `sudo lgp update`; `sudo lgp result`; the anchor folder | the leaf skipped with the warning `GPO "Linux PKI": root certificate <thumbprint> is not trusted: ... is not a CA`; no file for it; row 115's root still there. Delete the leaf from the GPO again |
| 117 | An admin's own CA beside lgp's: Ubuntu `sudo cp gpo.pem /usr/local/share/ca-certificates/corp.crt` (Rocky: `/etc/pki/ca-trust/source/anchors/corp.pem`). Then unlink "Linux PKI"; then in a GPO on OU=Linux, Administrative Templates > Linux > Security > *Trust the enterprise root CAs published in Active Directory* Disabled | `sudo lgp update` after each; the anchor folder; `curl` of row 115; `sudo lgp result` | after the unlink: the GPO root's file gone and the update tool ran, `corp.crt` (`corp.pem`) untouched so curl still works (remove it and run the update tool yourself: curl fails); after Disabled: the enterprise root's file gone (Ubuntu: no `lgp/` folder left). Set the policy back to Not Configured: the enterprise root returns |
| 118 | Offline, with row 114's root trusted: stop the DC VM (or `sudo iptables -I OUTPUT -d <DC IP> -j REJECT`) | `sudo lgp update`; the anchor folder; `sudo lgp result`; then start the DC again | OFFLINE, the enterprise root still trusted, no update tool run |
| 119 | **NTAuth**: DC `certutil -dspublish -f ent.cer NTAuthCA`; in a GPO on OU=Linux, Administrative Templates > Linux > Security > *Trust the NTAuth store for smart-card logon (SSSD)* Enabled | `sudo lgp update`; `cat /etc/sssd/conf.d/90-lgp-ntauth.conf`; `openssl x509 -in /etc/sssd/pki/lgp-ntauth.pem -noout -subject`; `sudo sssctl config-check`; `systemctl show sssd -p ActiveEnterTimestamp` before and after; `sudo lgp result` | the snippet has `[pam]` and `pam_cert_db_path = /etc/sssd/pki/lgp-ntauth.pem` (mode 600); the PEM is the lgp lab enterprise CA; config-check passes; sssd restarted once; `* applied NTAuth CA "CN=lgp lab enterprise CA,O=example": smart-card logon (SSSD), ...`. Then add `[pam]` `pam_cert_db_path = /etc/sssd/pki/sssd_auth_ca_db.pem` to `/etc/sssd/sssd.conf` and update: the warning "pam_cert_db_path is already set in /etc/sssd/sssd.conf", lgp's snippet gone, sssd.conf as you left it. Take your line out again. Then empty the store (the `certutil -viewdelstore` of row 120) and update: the warning "the NTAuth store has no certificate to trust: ... SSSD refuses smart-card logon until the store has one", the snippet still there, `grep -c BEGIN /etc/sssd/pki/lgp-ntauth.pem` is 0. Then add `pam_cert_auth = True` to `[pam]` in `/etc/sssd/sssd.conf` (without it SSSD never runs p11_child, which reads the PEM), `sudo systemctl restart sssd`: `systemctl is-active sssd` is active; on both, log a domain user on with a password through `su - <user>` (not `ssh`: `sshd` is not in SSSD's default `pam_p11_allowed_services`): the logon succeeds. The evidence that SSSD trusts no smart-card CA differs by host. ROCKY01: that `su` ran p11_child (authselect's `sssd` profile skips `pam_unix` for a domain user, and `pam_sss.so forward_pass` asks SSSD's preauth, which runs p11_child), so `/var/log/sssd/p11_child.log` has `X509_LOOKUP_load_file [/etc/sssd/pki/lgp-ntauth.pem] failed`. UBU01: `su` never runs p11_child (Ubuntu's `common-auth` has `pam_sss.so use_first_pass`, which sends no preauth, and a password check never runs p11_child), so p11_child.log stays silent; run p11_child by hand as root instead: `sudo /usr/libexec/sssd/p11_child --pre --ca_db=/etc/sssd/pki/lgp-ntauth.pem --debug-level=2 --debug-fd=2; echo "exit $?"`. It prints `5` (EIO) on stdout, then `exit 1`; stderr has `X509_LOOKUP_load_file [/etc/sssd/pki/lgp-ntauth.pem] failed [...][...no certificate or crl found]`, `init_verification failed.` and `p11_child failed (5)`. It fails before it looks for a card, so no reader is needed. Testing a real smart-card logon needs a card (or virtual card) setup, which this lab does not have. Take `pam_cert_auth` out again and restart sssd. Publish the CA again and update before row 120 |
| 120 | With rows 114, 115 and 119 applied: `sudo lgp leave` | the anchor folders; `ls /etc/sssd/pki /etc/sssd/conf.d`; Ubuntu `grep -c BEGIN /etc/ssl/certs/ca-certificates.crt`; Rocky `trust list \| grep 'lgp lab'`; `curl` of row 115 | no lgp file left in the anchor folders (Ubuntu: no `lgp/` folder, also when row 117's Not Configured made it again; Rocky: `anchors/` itself stays), the bundle back to its count before row 114 (Rocky: no "lgp lab" anchor), no `lgp-ntauth.pem` or `90-lgp-ntauth.conf`; leave printed "ran update-ca-certificates" (Rocky: `update-ca-trust extract`); curl fails. DC cleanup: `Remove-ADObject "CN=lgp lab enterprise CA,CN=Certification Authorities,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com"`, and `certutil -viewdelstore "ldap:///CN=NTAuthCertificates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=example,DC=com?cACertificate?base?objectClass=certificationAuthority"` (pick the lab CA in the dialog) |

Things worth watching closely because they are guesses until tested:
* **Change watch and Invoke-LgpUpdate.ps1** (rows 96-111): that a poll's fingerprint
  equals the one the refresh saved on a real DC (a second "changed in the domain" line
  right after a refresh, or one every 5 minutes with nothing edited, would say
  otherwise: report the journal); that `Set-GPRegistryValue` raises `versionNumber`
  on the container at once (GPMC's *Details* tab, "Computer version: AD"); what
  `operatingSystem` adcli writes (lgp passes `--os-name`, the os-release `NAME`); that
  Windows OpenSSH with `GSSAPIAuthentication=yes` (no delegation) gets a ticket for
  `host/ubu01.corp.example.com` and sshd accepts it (a `Failed (ssh)` row with
  "Permission denied (gssapi-with-mic)" is the thing to report, with `ssh -vvv`); that
  the `klist` the watch reads the computer's ticket expiry from prints the dates lgp
  parses (row 110: a `kinit` each minute would say it does not); the load: 4 LDAP
  searches per computer per check (row 110), each found by index (row 121), and no
  `kinit` or `adcli info`.
* **Security Settings** (rows 50-56): the `GptTmpl.inf` fixture
  (`crates/lgp-core/tests/fixtures/inf/`) is hand-written; save the real one from
  SYSVOL and compare, including what GPMC writes for "until an administrator unlocks
  it" (lgp reads 0 and -1 the same). That a locked account is refused relies on
  pam_faillock's `preauth` returning `PAM_AUTH_ERR` (the guarded line dies only on
  that): if row 51's fourth login succeeds, that is why. Check where pam-auth-update
  puts the lines (`preauth` first, `authfail` right before `pam_deny.so`, `authsucc` in the block after `pam_permit.so`, the
  pwhistory line after pam_pwquality and before pam_unix), that a domain user's
  `passwd` still works with the history line in place, and on Rocky 9 that authselect
  lists `with-pwhistory` and pam_pwhistory reads `/etc/security/pwhistory.conf` (9.2 and later; lgp checks the module for the file name). That a cron job does not clear lt1's failures on Ubuntu (no account line) but does on Rocky (authselect's account line).
* **Restricted Groups** (rows 57-66): that GPMC writes both lines for each group (the
  unset one empty) and SIDs with `*` as in the hand-written fixture; that the domain
  controller answers `(objectSid=S-1-5-21-...)` in a filter (lgp names SIDs that way)
  and SSSD finds `corp.example.com\name`; what GPMC writes for a typed local name
  (`la1`, `devs`). That `/etc/shells` lists the image's shell (a strict local
  administrator needs it), and that `passwd -S` agrees with what lgp counts as a
  password. Row 65: jdoe must not leave sudo for one refresh (the preference item
  takes over the member Restricted Groups added); if he does, the item's record did
  not see him.
* **Drive Maps** (rows 25-28): that `cifs.upcall` finds the ticket through the
  `KRB5CCNAME` lgp sets on `mount.cifs` (SSSD's `KCM:` cache on Rocky,
  `FILE:/tmp/krb5cc_*` on Debian/Ubuntu); that `vers=3` negotiates SMB 3.1.1 with
  Server 2025 and Samba; that pam_exec passes `XDG_SESSION_ID` at close_session and
  logind's `/run/systemd/sessions/<id>` shows the closing session as `STATE=closing`;
  and whether GDM's session makes the mount visible in Files. On Rocky with SELinux
  (row 34): that the open hook (in the user's context) may write `/run/lgp/sessions`,
  and that the daemon picks up the ended session (both held on Rocky 9.9:
  [SELinux](#selinux-rocky-9)). The `Drives.xml` fixture is hand-written to
  GPMC's format: save the real one from SYSVOL and compare (attribute names, `useLetter`).
* **Scheduled Tasks** (rows 29-33): the `ScheduledTasks.xml` fixture
  (`crates/lgp/src/cse/gpp/scheduled_tasks/fixtures/`) is hand-written. Compare the
  real file, especially the Windows XP task's trigger attributes (`days`, `months`,
  `week`, `interval`), which lgp reads from [MS-GPPREF] without a GPMC sample, and what
  GPMC writes for an Immediate Task's trigger. Check `systemd-analyze calendar` accepts
  every `OnCalendar=` lgp writes (`*-*~07/1`, `01..07`) on Debian 13, Ubuntu 24.04 and
  Rocky 9.
* **Preference files and folders** (rows 42-48): that `smbclient` reaches
  `\\corp.example.com\NETLOGON` through the domain controller lgp uses and a file
  server by its own name with the computer's ticket (the computer account needs read
  access to the share); that user-scope items create files owned by the user (the file
  operations run on a thread with the user's file-system ids); what GPMC writes for each
  Shortcut location (`%DesktopDir%`, `%StartMenuDir%`, `%ProgramsDir%`, ...).
* **SMB signing and Kerberos** (rows 42-43 and every refresh): SYSVOL and Files
  downloads pass `--use-kerberos=required --option='client signing=required'`; check
  both work on Samba 4.19 (Ubuntu 24.04, Rocky 9) against Server 2025.
* **User-scope file operations** (rows 42-45 in User Configuration): created files
  belong to the user; while one runs, `kill -STOP <lgp pid>` as the user fails; a
  computer-scope item into `/tmp/<user's link>` or a home folder is refused.
* **The user manager refresh** (row 49): after writing a user's variable file lgp runs
  `systemctl --user daemon-reload` as the user through `setpriv` (after
  `unset-environment` for variables that went), which opens no PAM session: no
  `session opened for user ... (login:session)` line in the journal and no "session N
  ended; running its logoff work" from the daemon while the user stays logged on. On systemd 259 that re-runs the environment generators and drops what
  they no longer print; check 252 (Rocky 9) and 255 (Ubuntu 24.04), and SELinux on
  Rocky (the hook runs from pam_exec; held for ssh, console and GDM logons on systemd 252:
  [SELinux](#selinux-rocky-9)).
* **User environment variables** (row 41): that the systemd user generator in
  `/etc/systemd/user-environment-generators/` runs (check `systemctl --user
  show-environment` after a fresh login with no lingering user manager), and whether
  GNOME on Wayland and Xorg sessions pick the values up.
* **User Administrative Templates** (rows 67-79): that GNOME reads the runtime profile
  `/run/dconf/user/<uid>` (nothing in the session should set `DCONF_PROFILE`; GDM's
  greeter does, for itself), on Wayland and Xorg; that a running session sees a
  changed value without a logout (row 76): lgp compiles each user database with
  `dconf compile` and then zeroes the header of the file it replaced, as `dconf update`
  does, which tells running programs to reopen it (dconf 0.49 tested from the CLI
  only); the default profile on Rocky 9 (`/etc/dconf/profile/user`: which `system-db`
  lines it lists, so the user's database lands right before `local`); SELinux on Rocky: lgp (in `lgp.service`) creates
  `/run/dconf/user` and the user's GNOME processes must be able to read it; GNOME 40
  (Rocky 9) has no `picture-uri-dark` and ignores it. That the daemon sees logind
  sessions of class `user` for console, GDM and ssh logons, and that `getent -s sss
  passwd <uid>` answers for domain users on both distributions.
* **Preferences** (rows 18-24, 39-49): the fixtures in `crates/lgp-core/tests/fixtures/gpp/`
  are hand-written to GPMC's format; save the real `Groups.xml`,
  `EnvironmentVariables.xml`, `Files.xml`, `Folders.xml` and `Shortcuts.xml` from
  SYSVOL and compare (attribute names, the `image` numbers, what GPMC writes for the
  Folder delete options and for each Shortcut location in `shortcutPath`).
  Check how SSSD spells domain users and groups in `/etc/group` and sudoers (`jdoe` or
  `jdoe@corp.example.com`, lower case), that `getent passwd 'CORP\jdoe'` resolves (lgp
  tries `DOMAIN\name`, then `name@domain`, then `name`), that `gpasswd -a/-d` accepts the
  SSSD names on both Debian and Rocky, and what `bypassErrors` GPMC writes.
* **Trusted root certificates** (rows 114-120): `crates/lgp-core/tests/fixtures/certs/Registry.pol`
  is built to the layout GPMC is documented to save (properties of u32 id, u32 reserved,
  u32 length, the certificate as property 32): row 115 captures the real one; check the
  value is named `Blob` and the key's thumbprint is upper case, which property ids GPMC
  writes besides 32 (lgp refuses any outside its harmless list, naming the id: a warning
  "carries property N" on row 115's root means the list needs that id), and that setting
  the root's *Certificate purposes* in GPMC writes property 9 (or 122), which lgp refuses. That
  `update-ca-certificates` picks up `*.crt` in the `lgp/` subfolder and drops the
  bundle's copy when the file goes; that `openssl x509 -ext` exists on every client
  (OpenSSL 1.1.1 and later); that `certutil -dspublish ... RootCA` lands in
  `CN=Certification Authorities` and the computer account may read `cACertificate`
  there; that SSSD reads the 0600 conf.d snippet and `sssctl config-check` accepts it.
* **Group name case** (row 1, 8): SSSD reports AD names in lower case (`linux admins`)
  while GPMC entries are typed as `Linux Admins`. If sudo or SSH ignores the group,
  that is the cause — report it.
* **Server 2025 LDAP signing / channel binding**: lgp uses Kerberos with sealing,
  which should satisfy it; an LDAP error 8 ("strongerAuthRequired") would say otherwise.
  Tested on 2026-12-08 against Windows Server 2025 (domain level 2025, LDAP signing
  "negotiate"): join, LDAP and SYSVOL all worked; "require signing" is untested.
* **Security filtering that removes sudo** (row 5): when the GPO granting sudo stops
  applying, the sudo rule goes with it at the next refresh. Keep another way in (a
  local admin key, the console) before testing it.
* **SYSVOL over SMB**: `smbclient` must negotiate SMB3 with Kerberos. A
  `NT_STATUS_ACCESS_DENIED` or `LOGON_FAILURE` on download is a bug to report.
* **System policies** (rows 87-95): lgp finds the domain controllers with `adcli info`
  (the same DNS SRV and CLDAP lookup as `lgp join`); a warning "cannot find the domain
  controllers" in row 87 is a bug to report, with the output of `adcli info
  corp.example.com`. Rocky 9's real chrony.conf layout (rows 87-88: a `sourcedir` or
  `confdir` outside `/run`?). Whether chrony and timesyncd accept DC01: a DC that runs on
  its local clock reports a root distance near 10 s, more than chrony (`maxdistance` 3 s)
  and timesyncd (`RootDistanceMaxSec=5`) accept by default, so lgp allows 16 s for DCs.
  If `chronyc sources` still shows `^?` or `^x`, or `journalctl -u systemd-timesyncd`
  says "root distance", report it with `chronyc ntpdata dc01.corp.example.com` (Root
  delay and Root dispersion) or `timedatectl timesync-status`. That Rocky
  9's dnf-automatic reads `reboot` and `reboot_command`, and that unattended-upgrades
  honors `#clear` across files (row 91: three origins, not six).

### Distribution matrix

The core rows run on 2026-12-16 against Windows Server 2025 (domain and forest level
2025), from Proxmox cloud images with 1 GB of RAM: OU=Linux was `OU=lgp-test`, "Linux
Base" was `lgp-test Base`, "Domain MOTD" was `lgp-test Parent` (linked to `OU=lgp-test`,
which the clients' OU inherits from), and the domain ends in `.local` (systemd-resolved
routing as in section 3). PASS means the row's *Expected* column held; FAIL names its
bug; n/a says why the row does not apply. lgp commits: Ubuntu 22.04 and Debian 12 ran
`8972141` (0.1.0-alpha.8); AlmaLinux 10 and Fedora 45 ran `4afce8f` up to row 44,
`f3f29b6` for rows 50-58, 70 and 112-117, and `e858d00` for rows 87-94, 16 and 17.

openSUSE Leap 16.0 and Tumbleweed 20261216 ran on 2026-12-19 the same way (both with
SELinux enforcing, chronyd and NetworkManager), with the automatic PAM hook and lgp
installed from the `.rpm` built from the branch (`zypper install --allow-unsigned-rpm`):
`2baae63` from the join to row 70, `ea95a0a` for rows 87-117, 24, 16 and 17. Rows 5-12
ran with Block Inheritance still on at `OU=Servers` (the lab script's undo after row 4
did not take: on this DC `Set-GPInheritance -IsBlocked No` left the OU's `gPOptions` at
1; the Arch run set `gPOptions` itself): the GPOs of those rows are linked to
`OU=Servers` itself, so only the Parent GPO and the Default Domain Policy were missing;
row 13 ran again once it was off. Arch Linux (cloud image of 2026-12-15, brought up to
date with `pacman -Syu` on 2026-12-19: systemd 262, systemd-resolved and
systemd-timesyncd, no SELinux or AppArmor) ran on 2026-12-19 with the automatic PAM hook,
one client, adcli built from the AUR and lgp from the release tarball (`lgp join`):
`96696c1` from the join to row 58, `db33230` for rows 50-55 again and for rows 70-117,
24 and 16. Fixes: CHANGELOG.md.

| Row | Ubuntu 22.04 | Debian 12 | AlmaLinux 10.3 | Fedora 45 | openSUSE Leap 16.0 | openSUSE Tumbleweed | Arch Linux |
|---|---|---|---|---|---|---|---|
| 4 Join, `lgp result` | PASS | PASS | PASS | PASS | PASS (10) | PASS (10, 11) | FAIL, fixed; PASS (19) |
| 4 `lgp doctor` | n/a: lgp has no `doctor` subcommand | n/a | n/a | n/a | n/a | n/a | n/a |
| 1-4 sudo, MOTD, Enforced, Block Inheritance | PASS | PASS | PASS | PASS | PASS (12) | PASS (12) | PASS |
| 5 Security filtering | PASS | PASS | PASS | PASS | PASS | PASS | PASS (20) |
| 6 WMI filter (`ID`) | PASS | PASS | PASS | PASS | PASS | PASS | PASS (20) |
| 7 Firewall | PASS | PASS | PASS | PASS | PASS | PASS | PASS (20) |
| 8 SSH groups | PASS | PASS | PASS (1) | PASS | PASS (1) | PASS (1) | PASS (1) |
| 9 Install packages, services | PASS (2) | PASS (3) | PASS | PASS (3) | PASS (3) | PASS (3) | PASS (3) |
| 10-11 Startup and logon scripts | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 12 Unlink | PASS | PASS | PASS | PASS | PASS (12) | PASS (12) | PASS (3) |
| 13-14 Offline, `--force` | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 15 Environment | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 18, 20 Local Users and Groups | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 29, 31, 33 Scheduled Tasks | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 39 Environment preferences | FAIL: [#97](https://github.com/ssan9876/lgp/issues/97) (4) | PASS | PASS | PASS | PASS | PASS | PASS (21) |
| 42-44 Files, Folders | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 50-55 Account Policies | PASS | PASS | PASS | PASS (5) | PASS (13) | PASS (13, 5) | PASS (22, 5) |
| 57-58 Restricted Groups | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 70 Background user refresh | PASS (6) | PASS (6) | PASS (6) | PASS (6) | PASS (6) | PASS (6) | PASS (6) |
| 87 Time servers (88 too) | PASS | PASS | PASS | PASS | PASS (14) | PASS (14) | PASS |
| 91-93 Automatic updates | PASS | PASS | PASS | PASS (7) | n/a: Debian and RHEL only (15) | n/a (15) | n/a (15) |
| 94 System journal | PASS | PASS | PASS | PASS | PASS | PASS | PASS |
| 112 SELinux mode | n/a: no SELinux (lgp warns, changes nothing) | n/a: as Ubuntu | PASS | PASS | PASS | PASS | n/a: as Ubuntu |
| 113 AppArmor complain mode | PASS | PASS | n/a: no AppArmor (lgp warns, changes nothing) | n/a: as Alma | n/a: as Alma | n/a: as Alma | n/a: AppArmor not enabled (lgp warns, changes nothing) |
| 114-117 Trusted root certificates | PASS | PASS | PASS | PASS | PASS (16) | PASS (16) | PASS (16) |
| 24, 16 `lgp leave` | PASS (8) | PASS (8) | PASS (8) | PASS (8) | PASS (8, 17) | PASS (8, 17) | PASS (8, 23) |
| 17 Package removal | PASS | PASS | FAIL: [#98](https://github.com/ssan9876/lgp/issues/98) (9) | FAIL: [#98](https://github.com/ssan9876/lgp/issues/98) (9) | PASS (18) | PASS (18) | n/a: no package (23) |

1. AlmaLinux's cloud-init user is not in `wheel` (its sudo comes from
   `/etc/sudoers.d/90-cloud-init-users`), so the row's own warning applies: add the local
   admin to `wheel` before restricting SSH to `sudo`/`wheel`, or it is locked out.
2. Ubuntu 22.04 ships htop already; the rest of the row (cron disabled, put back) held.
3. Debian 12's and Fedora 45's cloud images have no cron: install `cron` / `cronie`
   first (on Arch install `cronie` and enable it: the package leaves it disabled, and a
   disabled unit shows nothing when the GPO disables it; enabled, it was disabled and
   stopped, and enabled and running again after the unlink). On every client the second service name (`cron` or `crond`) warns that the
   unit does not exist, as expected.
4. Over ssh on Ubuntu 22.04 the GPO's `PATH` is lost: Debian-family `/etc/pam.d/sshd`
   reads `/etc/environment` (pam_env) after `common-session`, and Ubuntu's sets `PATH`.
   `ACME_HOME`, `systemd-run` and `su -` are right. Debian 12's `/etc/environment` sets
   no `PATH`, so it passes.
5. Fedora 45's shadow-utils 4.20 has no minimum password age (`chage -m`, `passwd -n`
   are gone): with *Apply password age policy to existing local accounts* each refresh
   failed on `chage -m` until `f3f29b6`, which reports the minimum as skipped and
   applies the maximum.
6. lgp's user environment reaches login shells (`bash -l`, an interactive ssh session),
   as the [admin guide](admin-guide.md#environment) says; `ssh host 'echo $ACME_MODE'` runs no login shell and shows
   nothing.
7. Fedora 41 and later have dnf5: no dnf-automatic package or `/etc/dnf/automatic.conf`.
   Before `e858d00` lgp warned "dnf-automatic is not installed" and changed nothing; it
   now writes `/etc/dnf/automatic.conf.d/60-lgp.conf` and drives `dnf5-automatic.timer`.
8. `lgp-admins` stays and jdoe stays in `sudo`/`wheel` (row 24). `/etc/pam.d` differs
   from before the join only by what packages added (libpam-sss and libpam-pwquality
   enabled their pam-auth-update profiles when the lgp package pulled them in; `ksu`,
   `crond`). cloud-init rewrites `/etc/hosts` at each boot on these images, so leave
   warns that the join's line "was changed since" and leaves the file, which already
   matches the one from before the join.
9. `dnf remove lgp` also removes sssd, adcli and the other packages the lgp package
   pulled in (dnf's `clean_requirements_on_remove`), so the domain user's ssh login
   fails; the warning, the local admin's login and the re-enable hint on reinstall held.
10. zypper refused the `.rpm` before `3355516` ("nothing provides `authselect`"); its
    dependencies now name the SUSE packages too. A build without a signature needs
    `zypper install --allow-unsigned-rpm`. The cloud images' user is not in `wheel`, as on
    Alma (1). Join put lgp's PAM lines in `/etc/pam.d` copies of `login`, `remote` and
    `sshd`; before `bc18a2d` also of `ksu`, `run_init`, `vlock` and Tumbleweed's
    `systemd-run0`, which are no logon.
11. Tumbleweed's SELinux policy (20261211) does not let SSSD read the
    `/etc/krb5.conf.d/crypto-policies` link, so the first join failed at `systemctl
    restart sssd`. With the local module in [install.md](install.md#supported-distributions)
    the join was run again and passed, but that retry had left out `/etc/nsswitch.conf`,
    so no domain user was known (fixed in `6aa1015`). The rows ran after a leave and a new
    join with the fixed build.
12. openSUSE's own sudoers has `ALL ALL=(ALL) ALL` with `Defaults targetpw` (anyone may
    run anything as root with root's password), so `sudo -l -U lgp-asmith` lists `(ALL)
    ALL` before, during and after the GPO; lgp's rule is the `(ALL : ALL) ALL` line, gone
    after the unlink. Before `79dcc93` the SSH and sudo rows failed: openSUSE has
    `sshd_config` and `sudoers` only in `/usr/etc`, and lgp read `/etc`'s.
13. Lockout (rows 51 and 52) and password history (row 54) are n/a: lgp sets up
    pam_faillock and pam_pwhistory only with pam-auth-update or authselect, and `lgp
    result` says "not applied" for them ([install.md](install.md) says so too). Password
    quality (row 50), the ages (row 53) and the revert (row 55) held. There is no
    `/etc/login.defs`: before `ef28ade` lgp reported the ages for new accounts applied and
    wrote nothing; it now writes `/etc/login.defs.d/60-lgp.defs`.
14. chronyd reads `/usr/etc/chrony.conf` there: before `750293c` lgp found no chrony and
    set no servers. Now its servers go to `/etc/chrony.d/lgp.conf`, and a copy of
    `/usr/etc/chrony.d/pool.conf` with the pool commented out, in `/etc/chrony.d`, turns
    off openSUSE's pool. chrony took the DC as its source; Not Configured removed both
    files and the openSUSE pool came back. The vendor files were not touched.
15. lgp's Automatic Updates is for Debian, Ubuntu and the RHEL family: on SUSE and Arch it
    reports Not applicable for Security, Off and Disabled and changes nothing.
16. Before `2baae63` Trusted Root Certificates was Not applicable on SUSE and Arch. It now
    writes `/etc/pki/trust/anchors/lgp-<sha1>.pem` and runs `update-ca-certificates` (on
    Arch `/etc/ca-certificates/trust-source/anchors`, with `update-ca-trust extract`). The
    AD enterprise root was the DC's own CA (`ssander-DC-01-CA`), already published: no lab
    root was added to the domain's Certification Authorities, since another lab used the
    domain at the same time. The rest (the GPO root, the leaf refused as not a CA, the
    admin's `corp.pem` kept, Disabled and Not Configured) held as on the others.
17. `/etc/pam.d` was the same as before the join. `/etc/motd` came back as the `x` that
    row 13's first try wrote while no GPO managed it, which lgp then kept as the original.
18. `zypper remove lgp` removes lgp only (zypper keeps what it pulled in), so domain logins
    kept working; the warning and the re-enable hint on reinstall held.
19. Arch has adcli only in the AUR, not in its repositories: `lgp join` stopped at
    `pacman -S ... adcli` ("target not found"). From `74b0e1a` it installs only what is
    missing, takes an adcli from the AUR, and without one stops before pacman with the
    AUR's address (checked on the VM). With adcli built from the AUR (`makepkg -si`,
    0.9.3.1.r1.g9c31bb0) the join from the tarball passed: it installed sssd only, put
    lgp's PAM lines in `/etc/pam.d/system-login` and `system-auth`, and trusted the AD
    enterprise root. As on Alma (1), the local admin was put in `wheel` before row 8.
20. One Arch client, so each row's other case ran on the same one: security filtering
    with the filter group empty ("Denied (Security)", the Parent MOTD), a WMI filter
    `ID = 'debian'` ("Denied (WMI Filter) ... evaluated to false"), and row 7's ports
    probed from the Proxmox host (22 and 443 open, 8080 blocked). Row 7 first failed with
    nft's "cache initialization failed": `pacman -Syu` had replaced the running kernel's
    modules (7.3.8 by 7.3.9), so nf_tables could not load; after a reboot it passed.
    That is Arch's, not lgp's; rows 8 and 9 of that refresh exited 1 for it.
21. systemd 262 gives services its own `PATH` (`/usr/local/sbin:/usr/local/bin:/usr/bin`):
    neither `DefaultEnvironment=` nor `ManagerEnvironment=` changes it (checked with a
    drop-in of its own). `systemd-run` saw `ACME_HOME`, which is what the row checks
    there, but not `/opt/acme/bin`; ssh had both.
22. Lockout (rows 51 and 52) and password history (row 54) are n/a, as on SUSE (13):
    `lgp result` says "not applied". Arch's own `system-auth` runs pam_faillock with its
    built-in `deny = 3`, so lt1 was locked after three wrong passwords and jdoe's failures
    were recorded too (and OpenSSH's per-source penalties reset the fourth connection);
    neither is lgp's. Password quality was "written, but not enforced": Arch has no
    pam_pwquality (lt1 changed to a 10-character password, and rows 51-55 then failed
    on lt1's changed password). Before `db33230` the hint said to install Debian's
    `libpam-pwquality`; it now says to install `libpwquality` and add
    `password requisite pam_pwquality.so retry=3` before `pam_unix.so` in `system-auth`.
    Done so, rows 50-55 ran again with new local users: the 10-character password was
    refused, the ages and the revert held, and both logins worked after the unlink.
23. No package: lgp came from the tarball, so row 17 has nothing to remove; leave kept
    `/usr/sbin/lgp` and said so ("was kept so the computer can join again"), and removed
    the units it had written. `/etc/pam.d` differed from before the join only by
    `sssd-shadowutils` (from the sssd package) and the pam_pwquality line of (22).
    `/etc/motd` is gone, as before the join (no package owns it on Arch).

### Several domain controllers

Run on 2026-12-16 against a throwaway Windows Server 2025 forest (Server Core, domain and
forest level 2025) on Proxmox, on one bridge without uplink: `lgpmulti.test` with DCA
(10.230.1.10, site Hub, subnet 10.230.1.0/24) and DCB (10.230.2.10, site Branch, subnet
10.230.2.0/24), SYSVOL replicated by DFS-R, the site link at its 15-minute minimum; for
row 4 a child domain `child.lgpmulti.test` with DCC (10.230.1.30, site Hub). One Ubuntu
24.04 client (1 GB) moves between 10.230.1.50 (Hub) and 10.230.2.50 (Branch) and uses
DCB, then DCA, as DNS. GPOs: "MDC Base" (MOTD, change watch at 1 minute) on OU=Linux,
"MDC Site Hub" and "MDC Site Branch" (logon banner naming the site) linked to the sites.
"Stopped" means the DC drops everything from the client (`iptables -I OUTPUT -d <DC> -j
DROP`, as a DC that is off behind a router), unless it says powered off; `REJECT` is the
quick case. lgp `d291771` for rows 1-2, `13bffea` for rows 3 and 5, `1739ed5` for
row 4 (fixes in CHANGELOG.md).

| Row | What | How | Result |
|---|---|---|---|
| M1 | Site-aware DC choice | client in Branch: `adcli info`; `lgp join` without `--dc`; `lgp result`; move to Hub, `lgp update`; back to Branch | PASS: Branch gives "from DCB", Site Branch, "MDC Site Branch" applied; in Hub "from DCA", Site Hub, "MDC Site Hub" (1); back in Branch DCB again |
| M2 | Replication lag: GPT.INI against the AD version | on DCB stop DFS-R (`Stop-Service DFSR`), edit "MDC Base" on DCA, `repadmin /replicate DCB DCA` for AD only (DCB: AD 5, SYSVOL 4); client in Branch; then start DFS-R, `lgp update`. Then the other way: DCB's inbound AD replication off (`repadmin /options DCB +DISABLE_INBOUND_REPL`), edit (DCB: AD 5, SYSVOL 6) | PASS after `d291771` (2), run again with `1739ed5`: the watch sees the AD change, the refresh warns "GPO MDC Base is version 9 in AD but 8 in SYSVOL on DCB.lgpmulti.test: replication in progress; applying the SYSVOL copy, downloaded again at the next refresh" and keeps the old MOTD; the first refresh after DFS-R caught up applies the new one. AD behind SYSVOL: the refresh keeps the cache (AD version unchanged) until AD catches up; `--force` takes SYSVOL's copy |
| M3a | Failover between refreshes | after a refresh from DCB, stop DCB, edit "MDC Base" on DCA; wait for the watch | PASS after `d291771` (3): within a minute "change watch: DCB.lgpmulti.test, the domain controller of the last refresh, does not answer (...); reading from DCA.lgpmulti.test until the next refresh", "changed", and the refresh 18 s later applies the edit (the new MOTD) from DCA |
| M3b | Failover mid-refresh | `lgp update` with 150 ms latency (`tc qdisc add dev eth1 root netem delay 150ms`), DCB stopped 3 s in; then `lgp update` again with DCB still stopped | PASS after `13bffea` (4): the refresh DCB left goes offline on the cached GPOs (exit 1, the error names DCB); the next one finds DCA in about 10 s and applies, "(from DCA.lgpmulti.test)" |
| M4 | GPO linked from the parent domain | DCB shut down, DCC built (`Install-ADDSDomain -DomainType ChildDomain`, site Hub). GPO "MDC Parent" (MOTD) made on DCA and linked to `OU=Linux,DC=child,...` (its `gPLink` names the parent's DN, as GPMC writes it), "MDC Child" (logon banner, watch at 1 minute) linked there too; client in Hub, DNS DCC then DCA, `lgp join child.lgpmulti.test`; `lgp result`; row 110's SYN count for 4 minutes; then edit "MDC Parent" on DCA | PASS after `1739ed5` (5): "(from DCC.child.lgpmulti.test)", Site Hub, applied "MDC Site Hub" (the site's GPO lives in the parent too), Default Domain Policy, "MDC Parent", "MDC Child"; MOTD "parent GPO v1". Each watch check makes 4 LDAP connections to DCC and 1 to DCA for each of the 2 parent GPOs (row 110's count holds), with no Kerberos traffic between refreshes (the cross-realm tickets stay in the watch's cache); the edit on DCA is seen within a minute and applied, "parent GPO v2". Measured before the forest check of (5) was added, which reads the forest's domains once for each connection (each hour) |
| M5a | Join and leave naming a DC | `lgp join --dc dcb.lgpmulti.test`; `Get-ADComputer` on each DC; `lgp leave -U`; `lgp join --dc dca...` | PASS: `--dc dcb` creates the account on DCB; `--dc dca` refreshes from DCA, and `leave -U` deletes the account there. lgp's option is `--dc` (Windows: `Add-Computer -Server`). Since the fix of bug #39 (M5c) `--dc` covers the join and its first refresh only, so the refreshes after that one read from the domain controller discovery finds: re-run with M5c |
| M5b | Join and leave with the preferred DC stopped | client in Branch, DCB stopped: `lgp leave -U`, `lgp join` without `--dc`; DCB `REJECT`ed, then `DROP`ped | REJECT: PASS, leave in 5 s, join in about 40 s through DCA (the account is on DCA). DROP: leave takes 124 s and keeps the computer account ("could not delete the computer account: adcli timed out after 120s"), bug #40. Fixed (issue #70), not yet re-run in the lab: `adcli delete-computer` and `adcli join` now get the connect timeout `adcli info` got in `13bffea` (4), from one helper (`discover::adcli`), so adcli's search passes over DCB in about 10 s: 5 s for each ping of a silent DC (measured on Ubuntu 26.04 with adcli 0.9.2 in the strict review), and adcli pings DCB again before it uses DCA, outside the client's site (row M3b's "about 10 s"); the whole leave was not timed there. The variable does not bound a DC named with `--domain-controller` (adcli 0.9.2 on Ubuntu 26.04: 140 s with it set), so lgp first checks the named DC's port 389 within the same 5 s: leave skips a preferred DC that fails it, join stops and says to use `--dc`; the preferred DC's delete gets a third of the time left (31 s by default). When no DC deletes the account, leave still finishes locally, warns with the command that deletes it by hand (`adcli delete-computer --domain=<domain> <name>`, or `Remove-ADComputer`) and exits 1, where it exited 0. Checked with a model of a DC that drops packets in `join/silent_dc_tests.rs`. Needs a lab re-run: DCB `DROP`ped, `lgp leave -U` (the account gone from DCA in about 11 s, exit 0); with `domain_controller = "dcb..."`, `lgp leave -U` (one warning naming DCB, about 16 s), and with DCB dropped just after its `adcli info` (DCB skipped after lgp's 5 s check, about 17 s); then with DCA dropped too (the warning, exit 1) |
| M5c | After `join --dc`, the named DC stopped | `lgp join --dc dcb.lgpmulti.test`; stop DCB; `lgp update` | FAIL: `/etc/lgp/lgp.toml` keeps `domain_controller = "dcb.lgpmulti.test"`, so every refresh and the watch stay on DCB and go offline though DCA is up, bug #39. Windows uses `-Server` for the join only. Fixed (issue #69), not yet re-run in the lab: `--dc` is no longer written to `lgp.toml` (join hands it to its first refresh only, in `/run/lgp/join-dc`), and a `domain_controller` there (an earlier join's) is a preferred DC that a refresh, the watch and `leave -U` fall back from to discovery when it does not answer (a refresh warns once; the failure is remembered for an hour in `/run/lgp/preferred-dc.json`); checked with a fake DCB in `join/dc_pin_tests.rs` and the daemon's tests. Needs a lab re-run: join with `--dc dcb`, stop DCB, `lgp update` (online from DCA, no warning); then with `domain_controller = "dcb.lgpmulti.test"` set by hand (online from DCA, one warning) |

1. The first refresh in Hub was offline, "computer MDC-CLI$ not found": the join had
   created the account on DCB, and it reached DCA only with the next inter-site
   replication. lgp kept the cached GPOs and said so; after `repadmin /replicate DCA DCB`
   the refresh found it. A Windows client that moves sites right after its join meets
   the same replication window.
2. Before `d291771` the copy taken while DCB's SYSVOL was behind was cached under the AD
   version, and every later refresh reused it: the old MOTD stayed until `--force`.
   Windows also applies a GPO whose GPT is behind its GPC (since Server 2003) and reads
   it again at the next refresh, which `d291771` now does: a copy whose GPT.INI version
   differs from AD's is downloaded again.
3. Before `d291771` the watch kept polling the last refresh's DC and, when that failed,
   waited for its next rediscovery an hour later: the edit stayed unseen for the whole
   7 minutes watched.
4. Before `13bffea` the second refresh was offline too, "cannot find a domain
   controller for lgpmulti.test: adcli timed out after 30s": `adcli info` waited for
   the kernel's SYN retries (about two minutes) on DCB's LDAP port before it asked DCA.
   With DCB powered off and DCB REJECTed, discovery found DCA at once. The connect
   timeout is a quarter of `network_timeout_secs`, 2 to 10 seconds (5 at the default
   20, as measured).
5. Before `1739ed5` the join's first refresh was offline ("local policy only"): "LDAP
   search of cn={...},cn=policies,cn=system,DC=lgpmulti,DC=test on
   DCC.child.lgpmulti.test failed: Referral (10)", `ref 1: 'lgpmulti.test'`. A DC holds
   only its own domain's objects, and its SYSVOL share only its own domain's GPOs; lgp
   now reads such a GPO, and downloads it, from a DC of the GPO's domain, as Windows
   does, when that domain is one of the forest's (its crossRef in
   `CN=Partitions,CN=Configuration,...`; a link naming any other domain is ignored with
   a warning, once for each connection). Such a GPO is cached as `{GUID}@DOMAIN`, apart
   from the own domain's GPO of the same GUID. When the child's DC is new, DCA may answer NXDOMAIN for
   `_ldap._tcp.child.lgpmulti.test` for up to 15 minutes (it cached the answer from
   before DCC registered): `Clear-DnsServerCache` on DCA, or wait.
6. A computer account deleted while a DC is off lives on there: a join through that DC
   reuses it, and replication deletes it again a moment later ("Client 'MDC-CLI$' not
   found in Kerberos database"; `lgp leave` and join again). This is AD's, not lgp's;
   delete accounts with every DC up.

### Upgrades

From the released 0.1.0-alpha.8 packages to a package built from main at `9669a6a`,
on 2026-12-16, against Windows Server 2025 as in the matrix above (Proxmox cloud images,
1 GB of RAM, `OU=lgp-test`). The branch's package was built as version
`0.1.0-alpha.8.main` (`packaging/build.sh 0.1.0-alpha.8.main ...`), which dpkg and rpm
sort after `0.1.0~alpha.8`, so `apt` and `dnf` treat it as an upgrade; `lgp --version`
still says 0.1.0-alpha.8, the Cargo version. Sixteen GPOs linked to the clients' OU set
every extension that keeps state: sudo and MOTD, SSH (password logins, `AllowGroups`),
the firewall, *Install packages* (`tree`, *Uninstall when removed*), *Services that must
not run* (`cron`, `crond`), a startup script, environment variables, Local Users and
Groups (row 18's Administrators item, group `lgptest` removed with the GPO, user
`svc-test`), Scheduled Tasks (a daily task removed with the GPO and an Immediate Task),
Environment, Files and Folders preferences (one item of each removed with the GPO, one
tattooed), Security Settings (password length, complexity, lockout, maximum age,
history), Restricted Groups (Administrators = `LGP Linux Admins`, `lgp-jdoe`, the
image's `lgpadmin`), time servers (domain controllers), automatic updates, journald,
SELinux permissive (Rocky), AppArmor complain for cupsd (Ubuntu) and a trusted root
imported into a GPO. Each step compared every file under `/etc`, `/usr/local`,
`/var/lib/lgp`, `/srv`, `/opt` and the lgp package's paths (type, mode, owner, SHA-256),
the package list, unit states, the nftables ruleset and the SELinux and AppArmor modes
before and after it.

| Step | Ubuntu 24.04.5 | Rocky Linux 9.9 |
|---|---|---|
| U1: alpha.8 `.deb`/`.rpm` installed, joined, the 16 GPOs applied; a second `lgp update` changes nothing | PASS | PASS |
| U2a: upgrade window: an alpha.8 `lgp -v update` holding `/run/lgp.lock`, stopped with `kill -STOP`; `apt install ./lgp_0.1.0-alpha.8.main-1_amd64.deb` / `dnf upgrade ./lgp-0.1.0-alpha.8.main-1.x86_64.rpm`; then a new `lgp -v update` and a new `lgp update` | PASS (1) | PASS (1) |
| U2b: after the upgrade `/run/lgp.lock` and `/run/lgp-refresh.lock` are `0600 root`; the daemon runs the new `/usr/sbin/lgp` | PASS | PASS |
| U2c: `state.json` gains `"format": 1` with nothing lost: the same 24 / 20 managed files, 16 / 17 extension records and 8 / 5 made-directory lists, every record equal | PASS (2) | PASS (2) |
| U2d: the first refresh by the new lgp changes no file, package, unit, firewall rule or mode | PASS | PASS |
| U2e: unlinking the GPOs one by one, an `lgp update` after each: every refresh exit 0, and the system ends as it was right after the join, but for what stays by design (3) | PASS | PASS |
| U3a: GPOs linked again; downgrade to alpha.8 (`apt install --allow-downgrades ./lgp_0.1.0-alpha.8-1_amd64.deb`, `dnf downgrade ./lgp-0.1.0-alpha.8-1.x86_64.rpm`): the service restarts on alpha.8, which reads the format 1 `state.json`, refreshes and changes nothing, and writes the file back without `format` | PASS (4) | PASS (4) |
| U3b: upgrade again: `state.json` and every file, package and unit as before the downgrade | PASS | PASS |
| U4a: `apt remove lgp` / `dnf remove lgp` while joined: the "still joined" warning, units disabled and gone, `/usr/sbin/lgp` gone; `/etc/lgp`, `/var/lib/lgp`, `/var/cache/lgp` and every applied setting kept; SSSD running, `id lgp-jdoe` resolves | PASS | PASS, but bug #36 (5) |
| U4b: `apt purge lgp`: removes nothing more (no package conffiles); rpm has no purge | PASS | n/a |
| U4c: reinstall the package: the hint to re-enable the service, `lgp.service` disabled; `lgp leave`: every policy reverted, the computer account deleted, the system as before the join but for what stays by design (3) and what the packages added | PASS (6) | PASS (7) |

1. The service's restart by the package (`try-restart --no-block`, so `apt` and `dnf`
   returned in 3 to 8 s) ran the new `lgp update` (`ExecStartPre`), which took the new lock
   and logged `waiting for lgp process <pid>, an older lgp, to release /run/lgp.lock`; the
   old process's program then read `/usr/sbin/lgp (deleted)`. The two `lgp update` started
   by hand waited behind it on `/run/lgp-refresh.lock`. 20 seconds later nothing had
   ended; after `kill -CONT` the old refresh ended first (exit 0), then the service's,
   then the two by hand, one after the other (exit 0 each). A plain `lgp update` logs at
   warning level, so its wait is silent: the line shows with `-v` (the lab set
   `RUST_LOG=info` in systemd's environment to see it from the service).
2. The only difference: `false` values of the time and automatic-update records'
   `reload_pending` are no longer written (the field is now a reason, absent when no
   reload is pending), and the automatic-update record gains `"dnf5": false` on Rocky.
3. As the rows of section 5 say: the tattooed preference items (Files' `/etc/acme/*.conf`,
   Folders' `/var/lib/Acme/cache`, `ACME_HOME` in `/etc/lgp/environment` and its
   `environment.d`, `profile.d` and `system.conf.d` files, the Immediate Task's unit, the
   user `svc-test`). On Ubuntu `/etc/ssl/certs` keeps two dangling links per removed
   trusted root, because `update-ca-certificates` without `--fresh` leaves them: bug #44,
   the same in alpha.8.
4. alpha.8 does as COMPATIBILITY.md says: no format check, the field ignored and dropped
   at the next save. It also drops record fields it does not know: the automatic-update
   record's `dnf5` (false on Rocky 9, so the next upgrade reads the same default; on a
   dnf5 system, Fedora 41 and later, not tested). No protection, but nothing lost on
   these two clients.
5. dnf also removed the 35 packages the lgp package had pulled in (adcli, sssd, sssd-ad,
   krb5-workstation, samba-client, oddjob-mkhomedir, nftables, ...): [#98](https://github.com/ssan9876/lgp/issues/98). SSSD kept
   running from sssd-common, which stayed. Reinstalling the package installed them again,
   and `lgp leave` then worked.
6. `krb5-user` and the MIT Kerberos alternatives stay (join installed them), and
   `/etc/krb5.conf` is krb5-config's own file, which join backed up and leave restored.
7. The Rocky 9 cloud image has no authselect profile before the join; leave selects
   `minimal` (`restore_authselect` in `crates/lgp/src/pam_setup.rs`), so `/etc/pam.d/system-auth`
   and its siblings and `/etc/nsswitch.conf` become authselect's links, with a local-only
   stack.

### Soak

The daemon ran for 72 hours on two clients, from 2026-12-16 10:38 to 2026-12-19 10:38
UTC. The DC was Windows Server 2025 (DC-01, domain `ssander.local`), the only DC. The
clients were Proxmox cloud images with 1 GB of RAM each: Ubuntu 24.04.5 and Rocky
Linux 9.9 (SELinux enforcing). Both were joined to `OU=Servers,OU=lgp-test` and ran
lgp `58c63f3`, built as a `.soak` package by `packaging/build.sh`. Their GPOs were the
sixteen machine GPOs from [Upgrades](#upgrades) and a user GPO, "lgp-test User",
linked to the users' OU. That GPO set `ACME_MODE` and `EDITOR` for `lgp-jdoe`.
`lgp-jdoe` stayed logged on throughout over an ssh password logon to localhost, whose
service restarted it after each logoff event. The daemon ran with default settings: the
machine refresh at 90 minutes plus up to 30, the change watch every 5 minutes, and the
user refresh.

Each client took a sample every 10 minutes and wrote it to a CSV on the client. A sample
recorded the daemon's RSS, fds, threads, CPU time, pid and restarts, and its child
processes (any older than 10 minutes, and zombies). It also recorded other `lgp`
processes, the size of `/var/lib/lgp`, the journal's lines and warnings, `lgp result`
for the machine and the user, each ticket cache's end time, the applied edit number,
SSSD's RSS and free memory. The events ran from a timer on each client. The GPO edits
ran from the host. Each edit set `SOAK_EDIT=<n>` in "lgp-test Env" (machine) and
`ACME_MODE=user-<n>` in "lgp-test User". The client checked every 2 minutes for when
`/etc/lgp/environment` and the user's environment file had the edit.

| Hour | Event | Ubuntu 24.04 | Rocky 9 |
|---|---|---|---|
| 0-69 | 19 GPO edits, about every 4 hours (two at hours 2 and 3) | every edit applied, machine and user, with no manual action (1) | the same (1) |
| 6 | Clock 10 minutes forward, back after 30 minutes, time daemon left running | timesyncd set the clock back at once (2) | chronyd slewed 600 s to 451 s, then back |
| 7 | Clock 10 minutes forward with the time daemon stopped, back after 21 minutes; edit 4 during the skew, edit 5 after the step back | edit 4 applied in 3.2 minutes (machine) and 2.5 (user), edit 5 in 3.3 and 5.3; no warning | 5.0 and 4.2, 6.3 and 6.3; no warning |
| 10 | Machine ticket expiry (10 h) | lgp took new tickets as they ran out: the machine cache changed 103 times in 72 hours and the watch's cache 9 times, with no failed refresh outside the network loss | 98 and 11 times |
| 10, 22, 46 | `lgp-jdoe`'s ticket (10 h, from the logon) expires | not renewed (SSSD's default); the user refresh and the edits after it went on, because user policy is read with the computer's credentials | the same |
| 12 and 36 | `lgp-jdoe` logoff, logon about 15 minutes later | logoff work at logoff, the user's policy at logon (3) | the same |
| 20-22 | Network loss: nftables on the client drops all traffic to the DC for 2 hours; edit 8 at hour 21 | see (4) | see (4) |
| 60 | DC-01 rebooted (`Restart-Computer`, 22:35:55): WinRM closed at 22:36:22, NTDS, KDC, DNS and Netlogon up at 22:37:04 | nothing logged: the 70 s outage fell between two watch checks; edit 17 (22:42) applied in 5.0 and 4.3 minutes, 0 errors | the same, 5.0 and 7.0 minutes |

| Pass criterion | Ubuntu 24.04 | Rocky 9 |
|---|---|---|
| RSS flat (least-squares slope over hours 2-72) | PASS: 4.0-5.8 MiB, -0.4 MiB per 24 h (5) | PASS: 3.5-8.0 MiB, -0.1 MiB per 24 h (5) |
| fds and threads flat | PASS: 3 and 4 in all but 4 samples, which caught a refresh (7 and 6) | PASS: 3 and 4 in all but 1 (8 and 7) |
| No zombie or leftover processes | PASS: one daemon pid, 0 restarts; no child older than 10 minutes, no zombie; no other `lgp` process older than 8 s | PASS: the same; no other `lgp` process |
| Every edit applied in the expected interval: up to 10 minutes. That is the watch's 5 minutes, its 2 minutes of jitter, the refresh, and the client's 2-minute check | PASS: machine 2.0-6.7 minutes, user 2.0-8.7 (edits 2-19, apart from 4 and 8; see (1)) | PASS: machine 1.4-7.2, user 3.4-7.2 |
| Every outage recovered from without manual action | PASS: network loss, clock steps, DC reboot, logoffs | PASS |
| No error lines once the condition ended | PASS: the last error or non-standing warning was at 07:24 on day 2, during the network loss (6) | PASS: 07:29 on day 2 (6) |

The numbers come from 445 (Ubuntu) and 442 (Rocky) samples. The daemon's CPU time
grew by 9.6 and 8.6 s a day. SSSD's RSS stayed between 100 and 166 MB. `/var/lib/lgp`
stayed between 50 and 57 KB.

1. Edit 1, made one minute after the start, reached the user only at the regular user
   refresh, 92 and 103 minutes later. The watch's first check after a logon takes the
   user's baseline, so an edit before that check waits for the refresh: this is row 99.
   Edit 4's times take off the 10 minutes the client's clock was ahead. Edit 8 was made
   during the network loss; it applied 2 to 6 minutes after the loss ended.
2. `date -s` on Ubuntu is undone by systemd-timesyncd within a second (it steps when
   the offset is over 0.4 s). Stop the time daemon to hold a skew.
3. On `58c63f3` a logon took 16-19 s. After a refresh that changed the user's
   environment, the logon scripts also ran a second time: see the first fix below.
4. After 3 failed checks (12 minutes) the watch warned once that changes are not seen
   until the next refresh. The regular refresh during the loss (07:23 Ubuntu, 07:29
   Rocky) went offline on the cached GPOs, as row 13 expects. Its errors were kinit's
   timeout ("cannot find KDC" on Rocky), Files' two network items and Time Servers'
   DC lookup. `lgp result` showed `online: no` until the loss ended. Within a minute
   of `net_up` the watch said "reading the domain again after 23 failed checks" (24 on
   Rocky), and the refresh it started applied edit 8 with 0 errors.
5. RSS held level between two steps down. Ubuntu fell from 5.8 to 4.0 MiB at hour 17
   and stayed near 4.7. At hour 65 Rocky fell from 7.8 to 3.5 MiB and was back at
   7.3 MiB at hour 66. The kernel had reclaimed pages: available memory was at its
   lowest at hours 17 and 18 (472 MiB on Ubuntu, 415 MiB on Rocky), and Rocky had 4 MiB
   of swap in use at hour 65. The steps make both slopes negative.
6. Four warnings stand at every refresh on both clients, as the lab expects: Restricted
   Groups overriding the membership, the `cron`/`crond` unit that does not exist, the
   `wheel`/`sudo` group unknown to NSS, and SELinux on Ubuntu or AppArmor on Rocky not
   present. The first refresh after the join also failed Files' two items once
   (`NT_STATUS_UNSUCCESSFUL`); the next one worked.

Two bugs found by the soak, fixed on this branch after it:

- **The user manager's refresh opened a logon session.** When a refresh changed a
  logged-on user's environment, lgp ran `systemctl --user -M <uid>@ daemon-reload`.
  systemd serves that through a `systemd-stdio-bridge` unit with `PAMName=login`, so the
  call opened a real PAM session, and lgp's own PAM hook saw it as a logon. The hook
  waited 15 s for the refresh's lock, ran the logon scripts again, and when the bridge
  exited the daemon ran logoff work for a user who was still logged on. The journal
  showed this on both clients after every change to the user's environment.
  `af4835b` reaches the manager with `setpriv` (the user's uid and gid, a clean
  environment, `XDG_RUNTIME_DIR` and the session bus), which opens no session. It was
  checked on a third VM per distribution against the soak clients. The result had no
  bridge session and no logoff work, the manager had the new `ACME_MODE`, there were no
  AVC denials on Rocky, and logon took about 2 s.
- **Rocky's journal was nearly all SASL debug lines.** `journalctl -u lgp` grew by
  about 448 lines an hour on Rocky against 9 on Ubuntu. Nearly all were cyrus-sasl's
  "GSSAPI client step" lines (priority 7) from the `adcli` and `ldapsearch` that every
  refresh and watch check runs. `3626cb5` sets `LogLevelMax=info` in `lgp.service`.
  lgp's own lines, debug ones too (`-v`, `-vv`, `RUST_LOG=debug`), reach the journal
  through stderr at info, so they still show.
  It was checked on the soak's Rocky client after the soak, with a drop-in that set the
  same line. In the hour before, the journal had 455 lines, 448 of them GSSAPI steps.
  In the 27 minutes after, it had 1 line: the daemon's own info line, across 5 watch
  checks.

The soak ran `58c63f3`. Later changes it did not exercise: the two fixes above (checked
as described), and what came from main with them, merged at `e8c7856`. That covers
several domain controllers (#64: DC discovery with a connect timeout, GPOs linked from
another domain, SYSVOL behind AD, the watch's failover, all tested under
[Several domain controllers](#several-domain-controllers)) and the signed apt and dnf
repositories (#67, packaging only).

### SELinux (Rocky 9)

The refresh lock moved to `/run/lgp-refresh.lock` (the old `/run/lgp.lock` is still
taken after it, and its holder's `/proc/<pid>/exe` and `status` read to tell an older lgp
from anything else), and the user manager is reloaded through `setpriv` (`systemctl
--user`, as the user). Both were checked on 2026-12-19 with SELinux enforcing, on a
Proxmox cloud image of Rocky Linux 9.9 (kernel 5.14.0-741.37, selinux-policy-targeted
38.1.86, systemd 252, OpenSSH 9.9p1, SSSD 2.9.9; 1.25 GB of RAM and no display for every
check but M2, which ran with 2 GB and a display, `qm set --vga std`) joined to Windows
Server 2025 (DC-01, `ssander.local`) in `OU=selinux,OU=lgp-test`. lgp was `633f4bb`,
built as package `0.1.0-alpha.8.se` so that it sorts after alpha.8: `cargo build
--release --locked --target x86_64-unknown-linux-musl`, then `packaging/build.sh
0.1.0-alpha.8.se x86_64 target/x86_64-unknown-linux-musl/release/lgp <out dir>` (the
`.rpm`, installed with `dnf`; U1 upgrades to it from alpha.8). Two user GPOs were linked to
that OU: row 25's drive (`\\dc-01.ssander.local\lgp-se-home\%LogonUser%`, H:, *Remove
this item...*) and row 34's logoff script with *User environment variables*
`ACME_MODE` and `EDITOR`. The domain user logged on with a password over ssh, at the
serial console (agetty, `login`), and through GDM's automatic logon. An audit rule
(`-a always,exit -F arch=b64 -S execve -F exe=/usr/sbin/lgp -k lgpexec`) showed the
SELinux domain of every lgp start. "No AVC" means `ausearch --input-logs -m
avc,user_avc,selinux_err` over the step found no denial naming lgp, apart from the one
in (3) (over ssh, without `--input-logs`, `ausearch` reads its standard input and finds
nothing).

| Check | Rocky 9.9, enforcing |
|---|---|
| L1: fresh boot with `lgp.service` disabled (no daemon, no lock file): first ssh password logon of the domain user | PASS: the hook made `/run/lgp-refresh.lock` and `/run/lgp.lock` (`-rw------- root`, `unconfined_u:object_r:var_run_t`), applied the user's policy (drive mapped, variables in the shell and the user manager); logon 2.9 s; no AVC (1) |
| L2: the same after another fresh boot, with a console logon first | PASS: the same, logon 2.1 s (1) |
| L3: then `systemctl enable --now lgp` | PASS: the daemon took the same locks, and ran the logoff work of the session that ended while it was not running ("session 5 ended; running its logoff work": the logoff script, the drive disconnected) |
| Row 25 | PASS: `//dc-01.ssander.local/lgp-se-home/lgp-se-jdoe` at `/media/lgp-se-jdoe/Home Drive`, `vers=3.1.1,sec=krb5,cruid=<uid>`, `drwx------` of the user, `~/Home Drive` linked to it; the file written there is on the DC, owned by `SSANDER\lgp-se-jdoe`; "applied Drive map H:" |
| Row 26 | PASS: still mounted after the second session's logout; unmounted 13 s after the last, by the daemon; no session record left, the link left dangling |
| Row 27 | PASS (2): key logon: "not connected: lgp-se-jdoe has no Kerberos ticket"; the comma item "not a share lgp can connect: it contains a comma"; the *Connect as* password: the MS14-025 warning, H: connected with the user's ticket |
| Row 28 | PASS: nothing mounted, `~/Home Drive` "removed" |
| Row 34 | PASS: the logoff script ran once, 14 s after the logout ("session 19 ended; running its logoff work"), the share unmounted; one AVC, the hook's (3) |
| U1: upgrade window: alpha.8's `lgp -v update` holding `/run/lgp.lock`, run as a transient service (`sudo systemd-run --unit lgp-old-hold -p Type=exec /usr/sbin/lgp -v update`: `unconfined_service_t`, as `lgp.service`) and stopped with `kill -STOP` once `/proc/locks` lists it as the holder of `/run/lgp.lock`'s inode; `dnf upgrade` to the branch's package | PASS: the holder's program read `/usr/sbin/lgp (deleted)`; the restarted service's `lgp update` held the new lock and waited; an ssh logon then waited 15 s and refreshed nothing (4) |
| U2: the same with `lgp.service` stopped (the new lock free): an ssh logon; `lgp -v update` by hand | PASS: the hook took the new lock, saw the older lgp and waited (no refresh at once: the user's result kept its earlier time); the update by hand logged "waiting for lgp process 6664, an older lgp, to release /run/lgp.lock" |
| U3: `/proc/<pid>/exe` and `status` of that holder read in `sshd_t` and `local_login_t` (copies of `readlink` and `grep` labelled `sshd_exec_t` / `login_exec_t`, run with `runcon`) | PASS: both read in both domains (`/usr/sbin/lgp (deleted)`, `Uid: 0`; exit codes for `local_login_t`, which may not write to the ssh session's pipe), no AVC for the reads (only `execmem` for the probe's own `grep -P`); the policy allows it (`allow login_pgm domain:file read`, `lnk_file read`, also for `xdm_t`) (5) |
| U4: `kill -CONT` | PASS: the old refresh ended (unit result `success`), the service started, the pending logoff work ran |
| M1: user manager reload at a console logon: the manager running from an ssh session, `ACME_MODE` changed in the GPO, then a console logon | PASS: the manager logged "Reloading." at the logon and `systemctl --user show-environment` had the new value; "Environment (user)" OK with no warning; no `systemd-stdio-bridge` session; no AVC at the logon |
| M2: the same at a GDM logon: `gdm` and `gnome-shell` 40 installed (316 MB to download), GDM's automatic logon of the user (`gdm-autologin`, Wayland) (6) | PASS: the manager reloaded, `gnome-shell` had the new `ACME_MODE`, no warning, no AVC at the logon; at the logoff (gdm stopped) the hook's AVC (3) and the daemon's logoff work 15 s later |

1. The logon hook does not run in the login program's domain. `/etc/pam.d/sshd`, `login` and
   `gdm-autologin` call `pam_selinux.so open` before `session include password-auth` (or
   `system-auth`), which holds lgp's `pam_exec` line, so lgp starts in the user's
   context: `unconfined_u:unconfined_r:unconfined_t` for a domain user under the default
   `semanage login` mapping (hence the files' `unconfined_u`). The logoff hook runs after
   `pam_selinux.so close`, in `sshd_t`, `local_login_t` or `xdm_t`. The daemon makes the
   locks as `system_u:object_r:var_run_t` when it starts first. A domain user mapped to a
   confined SELinux user (`user_u`, `staff_u`) was not tried; the policy does not let
   those domains create the lock in `/run`, so expect no user policy at their logon
   ([admin guide](admin-guide.md#logoff-under-selinux)). The only other denials of
   the lab were SSSD's own `adcli` (`sssd_t`), about a minute after each boot, also with
   lgp disabled: `getattr` on debugfs, devpts, devtmpfs, hugetlbfs, pstore and tracefs,
   `read` of `customizable_types`.
2. Rocky's SSSD keeps the user's ticket in `KCM:` across sessions, so a key logon soon
   after a password logon still has one: run `kdestroy -A` as the user first.
3. At every logoff the hook in `sshd_t` (`local_login_t` at the console, `xdm_t` for GDM)
   is denied `read` of its session record: `avc: denied { read } ... name="<session id>"
   scontext=system_u:system_r:sshd_t ... tcontext=unconfined_u:object_r:var_run_t
   tclass=file`, which setroubleshoot also reports ("SELinux is preventing /usr/sbin/lgp
   from read access on the file 19"). The hook then exits and the daemon does the logoff
   work, as row 34 and the [admin guide](admin-guide.md#logoff-under-selinux) say. It is
   the only lgp denial of the lab, one per logoff.
4. The lock wait is 15 s at logon; then the hook gives up ("another policy refresh is
   still running"): the shell kept the variables of the previous refresh (their file
   stays), the drive was not mapped for that session. This is the upgrade lab's U2a
   behaviour, not SELinux's.
5. lgp never takes the lock in those domains: run as `sshd_t` or `local_login_t` (lgp
   labelled `sshd_exec_t` or `login_exec_t`, `runcon`), `lgp -v update` stopped at "cannot
   open /run/lgp-refresh.lock: Permission denied" (`write` on `var_run_t` denied), and the
   logoff hook stops earlier, at its session record (3).
6. GDM's automatic logon was set in `/etc/gdm/custom.conf`: `AutomaticLoginEnable=True`
   and `AutomaticLogin=lgp-se-jdoe` under `[daemon]`; the default target stayed
   `multi-user.target` and `gdm` was started by hand (`systemctl start gdm`). SSSD's GPO
   access control denies GDM's automatic logon of a domain user
   (`pam_sss(gdm-autologin:account): Access denied ... 6`) until the line
   `ad_gpo_map_interactive = +gdm-autologin` is in the `[domain/ssander.local]` section of
   `/etc/sssd/sssd.conf` (set by hand for the lab, then `systemctl restart sssd`);
   `gdm-password`, a logon at the login screen, is in SSSD's default list.

### Release candidate (1.0.0-rc.1)

The published 1.0.0-rc.1 packages, installed from the `testing` channel of the package
repositories, on 2026-12-27 (UTC) against Windows Server 2025 (DC-01, the only DC). The clients
were new Proxmox cloud images with 1 GB of RAM, in an OU of their own: Ubuntu 24.04.5 and
Rocky Linux 9.9 (SELinux enforcing, SSSD 2.9.9). The join account was an ordinary user
allowed only to create and manage computers in that OU.

| Check | Ubuntu 24.04 | Rocky 9.9 |
|---|---|---|
| Join: exit 0, lgp and sssd active, `lgp result` online, the user's groups resolve | PASS (22 s) | PASS (14 s) |
| ssh password logon of two domain users, a wrong password refused | PASS | PASS |
| sudo for one group only, `/etc/motd`, a computer variable over ssh, a user variable in a login shell | PASS | PASS |
| A GPO linked later (firewall, SSH `AllowGroups`, *Install packages*, *Services that must not run*), found by the change watch alone; ports 22 and 443 open and 8080 blocked from another host | PASS (within 6 minutes) | PASS (within 5 minutes) |
| The DC's packets dropped on the client: `lgp update` says OFFLINE, policies stay, a cached domain logon and the local admin work, then online again | PASS (19 s) | PASS (18 s); domain logons after the DC's return: (1) |
| The GPO unlinked: firewall and package gone, the cron service back | PASS | PASS |
| `apt remove lgp` and `apt autoremove`, or `dnf remove lgp`, while joined (row 17, U4a, bug #36): sssd and adcli stay, the settings stay | PASS, and a domain user logs on | PASS; the logon right after it fell in (1) |
| Installed again, refreshed, rebooted: online, a domain user logs on | PASS | PASS |
| A Logon and a Logoff script over ssh | not run | PASS, the Logoff script 14 s after the logout, from the daemon (2) |
| `lgp leave -U`: exit 0, the computer account deleted, domain users unknown, the local admin works | PASS (7 s) | PASS (5 s) |

1. For up to about a minute after the DC came back, domain password logons were refused
   ("System error"): SSSD still took itself for offline and its `krb5_child` could not read
   the keytab. The same happened with `lgp.service` stopped and no lgp command run, so it is
   SSSD's ([#216](https://github.com/ssan9876/lgp/issues/216)). Two rows of the first run
   failed for it: the logon after the GPO was unlinked and the one after `dnf remove lgp`.
   That sssd and adcli stayed installed and running was checked there; a domain logon after
   `dnf remove lgp` passed in the Docker lab (below).
2. SELinux denies the logoff hook `setpgid` in `sshd_t` at every ssh logout, a line in the
   audit log with no other effect while the daemon runs
   ([#215](https://github.com/ssan9876/lgp/issues/215)).

The same release in the Docker lab (Samba 4.19.5, section 7) on 2026-12-25: every row passed at 2008 R2,
2012, 2012 R2 and with two DCs at 2016. A run there of its own, with two DCs, also passed on
Rocky 9: `dnf remove lgp` while joined, then a domain logon (also on Ubuntu 24.04 with `apt
remove` and `apt autoremove`); M5c, `lgp join --dc dc02`, then dc02's packets dropped:
refreshed online from dc01 in 19 s, and `lgp.toml` names no DC; M5b, `lgp leave -U` with dc02
still silent: 16 s, the computer account deleted. M5b and M5c were not run again with Windows.

## 6. When something fails

What to collect for a bug report, and common problems:
[troubleshooting.md](troubleshooting.md#when-something-fails).

## 7. Samba functional levels (Docker lab)

lgp 1.0 covers the older domain functional levels through Samba rather than Windows
Server 2016-2022 VMs. The [Docker lab](../lab/docker/README.md) provisions Samba
4.19.5 (Ubuntu 24.04's package) at a level set by `LEVEL`, and `lab/docker/rows.sh
<level>` runs the core rows on Ubuntu 24.04 and Rocky Linux 9 clients from scratch:
the join checks of section 4 (J) and rows 1-16 of section 5, done with `samba-tool`
and the lab helpers instead of GPMC. Rows 17 and up need GPMC (preferences, security
settings), packages, a desktop or Windows tools, and stay with the Windows lab.

One command per level, from a clean checkout with `lab/docker/bin/lgp` in place
(Linux, WSL or Git Bash; it takes the lab down and up again):

```bash
lab/docker/rows.sh 2012_R2          # 2008_R2, 2012, 2012_R2 or 2016; --two-dc adds dc02
```

Results of 2026-12-16 (lgp at commit 5923c11, Samba 4.19.5-Ubuntu, Ubuntu 24.04.5 and
Rocky Linux 9.9 clients; each cell is both clients, `orchid run` ids in brackets):

| Row | 2008 R2 [#429] | 2012 [#430] | 2012 R2 [#432] | 2016 [#433] |
|---|---|---|---|---|
| J: join, computer account in OU=Servers with `operatingSystem`, `id jdoe`, ssh with a password, services, `lgp result` online, the client's A record (SSSD) | PASS | PASS | PASS | PASS |
| 1: sudo for Linux Admins | PASS | PASS | PASS | PASS |
| 2: closer link wins (motd) | PASS | PASS | PASS | PASS |
| 3: Enforced | PASS | PASS | PASS | PASS |
| 4: Block Inheritance | PASS | PASS | PASS | PASS |
| 5: security filtering | PASS | PASS | PASS | PASS |
| 6: WMI filter | PASS | PASS | PASS | PASS |
| 7: firewall, ssh from the other client | PASS | PASS | PASS | PASS |
| 8: SSH AllowGroups | PASS | PASS | PASS | PASS |
| 9: install htop (Rocky: EPEL); disable cron | PASS; cron n/a: not installed in the images | PASS; n/a | PASS; n/a | PASS; n/a |
| 10: startup script, after a restart | PASS | PASS | PASS | PASS |
| 11: logon script for jdoe | PASS | PASS | PASS | PASS |
| 12: unlink: everything reverted | PASS | PASS | PASS | PASS |
| 13: offline (network disconnected): motd from the cache | PASS | PASS | PASS | PASS |
| 14: `update --force` downloads again | PASS | PASS | PASS | PASS |
| 15: environment variable and proxy | PASS | PASS | PASS | PASS |
| 16: `leave -U Administrator` | PASS | PASS | PASS | PASS |

**Two domain controllers** (`rows.sh --two-dc 2016`): dc02 joined as a DC in a site
`Branch`, rocky01's address in `Branch`, ubu01's in the default site. First run #428
(2026-12-16, lgp at 5923c11); re-run on main `b358219` on 2026-12-19, "0 failed".
Every row above passes again with both DCs up (both clients), and, in the re-run:

| Row | ubu01 (default site, dc01's) | rocky01 (site Branch, dc02's) |
|---|---|---|
| T1: `adcli info` lists both DCs and the client's site | PASS | PASS |
| T2: `lgp result` shows that site | PASS (reads from dc01) | PASS (reads from dc02) |
| T3: a GPO linked to the site `Branch` | PASS (not applied) | PASS (applied) |
| T4: a GPO made on dc01 reaches dc02 (directory by DRS, SYSVOL by rsync) | PASS | PASS |
| T5: dc01 stopped, the resolver asks dc02's DNS first: refresh online from dc02 | PASS (15 s): `adcli info` 4.0-10.4 s, `lgp update` 6.8-7.8 s | PASS (2 s): `adcli info` 0.8 s, `lgp update` 1.2 s |
| T5b: dc01 stopped, the resolver asks the stopped dc01's DNS first | PASS, but 126 s: `adcli info` 21.9 s, `lgp update` 117 s | PASS, but 141 s: `adcli info` 9.0-10.0 s, `lgp update` 131-132 s |

How T5 and T5b were measured: the time in brackets is `rows.sh`'s, one `lgp update` per
row. A second script then built the same two-DC lab, stopped dc01 and timed, on each
client, `LDAPNETWORK_TIMEOUT=5 adcli info corp.example.com` (the connect bound lgp
itself gives adcli at the default network timeout) and `lgp update`: five runs each for
T5, two for T5b. Every run exited 0, and every refresh was online, "(from
dc02.corp.example.com)". With both DCs up, `adcli info` took 0.8 s on each client.

T5 failed in the first run, before `13bffea` (section 5, *Several domain controllers*,
row M3b), which bounds each of adcli's connections to a DC: on ubu01, whose site has no
DC left, `adcli info` took 15 to 35 s, around lgp's 30-second limit, and the refresh
ran offline (bug `dc-down-slow-dns`, [#68](https://github.com/ssan9876/lgp/issues/68),
closed after the re-run). The re-run did **not** reproduce that 15-35 s case, so it is
not shown fixed either. Why it did not recur is not known. Both runs stopped the same
dc01 container; between them `13bffea` landed, which limits each of adcli's connections
to a DC (5 s at lgp's default network timeout). That ubu01's `adcli info` took 10.4 s in
four of five T5 runs, about two of those 5 s limits, suggests its connections to dc01
now wait out that limit rather than run on. That a stopped container's address fails
fast (no ARP answer) is a guess, not measured. `13bffea` limits connections, not DNS
lookups, so a slow lookup is not limited by it.

T5b's long updates (117 s on ubu01, 131 s on rocky01, against 7 s and 1.2 s in T5) are
flagged, not explained by measurement: no step timed out, and the per-lookup cost was
not timed. The likely cause is the resolver, not a timeout path in lgp: with the
stopped dc01 first in `resolv.conf`, every name lookup of the refresh asks dc01 first
and waits for it to fail before dc02 answers, so the cost grows with the number of
lookups.

T6 and T6b repeat T5 and T5b with dc01 running but its packets dropped by nftables on the
clients, so that every lookup and connection to it waits out its own timeout (GitHub's
runners, the *Lab* workflow, 2026-12-25). Times are of one `lgp update`:

| Row | ubu01 | rocky01 |
|---|---|---|
| T6: dc02's DNS first | PASS (13 s) | PASS (1 s) |
| T6b: dc01's DNS first, before the fix | FAIL: offline, `kinit` stopped after 30 s | FAIL: the same |
| T6b, with it | PASS (93 s) | PASS (96 s) |
| T5b in the same runs, before and with the fix | 154 s, 79 s | 141 s, 73 s |

The fix ([#93](https://github.com/ssan9876/lgp/issues/93)): with two or more servers in
`/etc/resolv.conf`, lgp runs its domain tools with `RES_OPTIONS=timeout:2 attempts:3`, so a
lookup asks the next server after 2 seconds instead of glibc's 5. A `timeout:` in
`resolv.conf`'s `options` is left as it is.

Behind Docker's own resolver
(127.0.0.11), which asks the stopped DC first on every query, both clients ran offline
in the first run: `rows.sh` points the clients' resolver at the DCs directly for T5 and
T5b, as a host's resolver would be.

What the Samba lab taught, beyond lgp:

* Samba 4.19 provisions at 2008 R2 or 2016 only; 2012 and 2012 R2 are a
  `samba-tool domain level raise` after provisioning. Every level above 2008 R2 also
  needs `ad dc functional level` in smb.conf, on every DC.
* Samba never replicates SYSVOL. The lab follows the Samba wiki: dc01 serves SYSVOL
  read-only over rsync, dc02 pulls it every minute with its ACLs (xattrs), after
  copying dc01's `idmap.ldb` at the join. A GPO edited on dc02 is overwritten.
* `samba-tool sites create` puts the new site in no site link; a DC in it loses its
  replication partners at the first KCC run. Add the site to `DEFAULTIPSITELINK`.
* Samba 4.19 does not prefer the longest matching subnet: with `172.30.50.0/24` in
  the default site, `172.30.50.22/32` in `Branch` lost. Keep subnets disjoint.
* A DC must resolve the other DCs' `<guid>._msdcs` names through the domain's DNS, or
  inbound replication fails with `WERR_FILE_NOT_FOUND`.
* SSSD registers the client's A record (`dyndns_update`, on by default) about 5
  minutes after it starts, not at the join; the PTR update fails without a reverse
  zone, which the lab does not have.
