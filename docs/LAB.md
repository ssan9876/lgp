# Test lab on Hyper-V (Windows 11 Pro)

lgp has only been unit-tested. This lab is how to test it against a real domain:
one Windows Server domain controller and two Linux clients (Ubuntu and Rocky) on a
private network on your PC. Plan on ~16 GB of free RAM, ~120 GB of disk and an
afternoon for the first setup.

**No Hyper-V? A Docker lab with Samba AD:** [lab/docker](../lab/docker/README.md) runs
a Samba domain controller and the same two clients as containers, in minutes. It
covers join, GPO processing and leave; GPMC itself still needs this lab.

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

Expected: it installs packages, asks for the Administrator password, joins, and ends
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
| 50 | **User Administrative Templates** (Ubuntu 24.04 and Rocky 9; copy the new `admx/` to the Central Store first). On the client `sudo apt install dconf-cli` (Rocky: `sudo dnf install dconf`). User Configuration > Policies > Administrative Templates > Linux > Desktop (GNOME), GPO linked to jdoe's OU: *Desktop wallpaper* `/usr/share/backgrounds/corp.png`, Fit; *Screen saver* 300 s, untick *Prevent*; *Password protect the screen* 5 s; *Favorite applications* `firefox.desktop`, `org.gnome.Nautilus`; *Network proxy (GNOME)* Manual, `proxy.corp.example.com:3128` | log in as jdoe (ssh, password); as root: `cat /run/dconf/user/$(id -u jdoe)`; `DCONF_PROFILE=/run/dconf/user/$(id -u jdoe) dconf dump /`; the same with `dconf list-locks /`; `sudo lgp result --user jdoe` | the profile is the distribution's (or `user-db:user`) with `system-db:lgp-user-<uid>` right before `system-db:local` (added after `user-db:user` if the profile lacks it; `/etc/dconf/db/local` exists afterwards); the key files are in `/etc/lgp/dconf/lgp-user-<uid>.d/`; the dump has `picture-uri='file:///usr/share/backgrounds/corp.png'`, `idle-delay=uint32 300`, `lock-delay=uint32 5`, `favorite-apps=['firefox.desktop', 'org.gnome.Nautilus.desktop']`, the proxy; locked: the three background keys, `lock-enabled`, `lock-delay`, the proxy keys, not `idle-delay` nor `favorite-apps`; the result lists "Desktop (GNOME, user)" OK and each setting with its GPO |
| 51 | With 50: Computer Configuration > ... > Linux > Desktop (GNOME) > *Screen lock*, idle 600 s, in a GPO on the computer's OU | `sudo lgp update` (no user refresh); the dump of 50; `sudo cat /etc/lgp/dconf/lgp-user-<uid>.d/90-lgp`; then `sudo lgp update --user jdoe` | right after the computer refresh: `idle-delay=uint32 600` (the computer's value wins, locked by the computer), the user's key file without `idle-delay`, `lock-enabled`, `lock-delay`, and the computer result warns "user jdoe: /org/gnome/desktop/session/idle-delay is also set or locked by Computer Configuration"; the user result warns the same |
| 52 | User Configuration > ... > Linux > Environment > *User environment variables*: `EDITOR` = `nano`, `ACME_MODE` = `user`, in the GPO of row 41 (whose preference sets `EDITOR` = `vim`) | new ssh session as jdoe: `echo $EDITOR $ACME_MODE`; `systemctl --user show-environment`; `ls /etc/lgp/user-environment/`; `grep -rc lgp /etc/pam.d/`; `sudo lgp result --user jdoe` | `nano user` in the shell and the user manager; one `<uid>.sh`, no new PAM line; "Environment (user)" warns that EDITOR is set by a preference and by policy |
| 53 | **Background refresh.** Computer Configuration > ... > Linux > Group Policy > *User Group Policy refresh interval*: 5 minutes, offset 0; `sudo lgp update`; *then* log in as jdoe and keep the session open (also log in as your local admin); change row 50's wallpaper and row 52's `ACME_MODE` in GPMC | `journalctl -u lgp -f`; the dump of 50 after the refresh line; a new ssh session: `echo $ACME_MODE` | about a minute after the logon "jdoe is logged on: next background refresh of their policy in 5 minutes", then every ~5 minutes "user policy refresh for jdoe: N GPO(s) applied, 0 error(s)"; the new values without a new logon of the first session; no line for the local admin |
| 54 | No user ticket: log in as jdoe with an SSH key, and run `sudo lgp update --user asmith` while asmith is logged off; a GPO with a user template whose security filtering is a group jdoe is in through another group (nested) | `sudo lgp result --user jdoe`; `sudo lgp result --user asmith` | not OFFLINE; jdoe's DN in its OU, the nested-group GPO applied (groups read with the computer's ticket); asmith's GPOs applied |
| 55 | Loopback: Computer Configuration > Administrative Templates > System > Group Policy > *Configure user Group Policy loopback processing mode* = Replace, in a GPO on the computer's OU whose User Configuration sets *Desktop wallpaper* `/usr/share/backgrounds/kiosk.png` | `sudo lgp update`; log in as jdoe; wait for one background refresh (53) | the kiosk wallpaper at logon and after the background refresh; `sudo lgp result --user jdoe` lists only the GPOs linked to the computer's OU |
| 56 | Unlink the GPO of 50 and 52 while jdoe stays logged on | wait for the background refresh (53) or `sudo lgp update --user jdoe`; `ls /etc/dconf/db/ /etc/lgp/dconf /run/dconf/user/`; new ssh session: `echo $EDITOR $ACME_MODE` | `lgp-user-<uid>`, its `.d` folder and the runtime profile gone; `vim` from row 41's preference (unlink 41 too: nothing), `ACME_MODE` unset |
| 57 | With 50 and 52 applied and 53's 5-minute interval, jdoe logged on: `sudo lgp leave` while `journalctl -u lgp -f` shows a user refresh starting | `ls -R /etc/dconf; ls /etc/lgp /run/dconf/user /etc/lgp/user-environment`; a minute later the same | nothing of jdoe's left, also a minute later (leave stopped `lgp.service` before reverting); no `/etc/lgp/dconf`; `/etc/dconf` as before the join (on Ubuntu no `db/local`, no `profile` folder, if they were not there) |
| 62 | With 50: *Network proxy (GNOME)* Manual with the *Bypass the proxy for* box emptied, then holding only `, ,`; *Favorite applications* enabled with no entries | `sudo lgp update --user jdoe`; `sudo lgp result --user jdoe`; the dump of 50 | "Desktop (GNOME, user)" OK both times; `ignore-hosts=['localhost', '127.0.0.0/8', '::1']`; `favorite-apps=@as []` |
| 58 | **Desktop only** (Ubuntu 24.04 Desktop, Rocky 9 Workstation; not the lab's server images): log in to GNOME as jdoe with 50 applied, then change the wallpaper in GPMC and wait for the background refresh | look at the desktop, the dock, Settings > Appearance / Network | the wallpaper (greyed out in Settings), the favorites, the screen blanks after 300 s and locks 5 s later, the proxy set and greyed out; the new wallpaper appears without logging out |
| 59 | With 50: the admin locks a key in the computer's database by hand: `echo /org/gnome/shell/favorite-apps \| sudo tee /etc/dconf/db/local.d/locks/00-site; sudo dconf update` | the dump of 50 and `list-locks`; `sudo lgp update --user jdoe`; the user's key file | before the user refresh: `favorite-apps` locked (by `local`, below the user's database) with the schema's default, not row 50's list; after it: the key gone from the user's key file, a warning naming `/org/gnome/shell/favorite-apps` |
| 60 | With 50: User Configuration > ... > *GNOME settings for the user (dconf)* `org/gnome/desktop/interface/clock-format` = `true false` (balanced, but not GVariant), then `'24h` (unclosed) | `sudo lgp update --user jdoe` after each; `sudo lgp result --user jdoe`; the dump of 50; `sudo dconf update; echo $?` | first: "Desktop (GNOME, user)" fails naming `dconf compile`, the key files and the compiled database are those of before, the dump unchanged; second: a warning "ignored org/gnome/desktop/interface/clock-format", the rest applied; `dconf update` exits 0 both times (it never sees the user's key files) |
| 61 | With 53: jdoe logged on; log in as asmith over ssh right when the journal shows "user policy refresh" starting for jdoe (repeat a few times; a slow DC helps) | `journalctl -u lgp`; asmith's `lgp result --user asmith` time | asmith's logon refresh is not refused ("another policy refresh is still running"); when they met, jdoe's line says "stopped to let a logon go first; again in 2 minutes" and jdoe is refreshed two minutes later |

Things worth watching closely because they are guesses until tested:
* **Drive Maps** (rows 25-28): that `cifs.upcall` finds the ticket through the
  `KRB5CCNAME` lgp sets on `mount.cifs` (SSSD's `KCM:` cache on Rocky,
  `FILE:/tmp/krb5cc_*` on Debian/Ubuntu); that `vers=3` negotiates SMB 3.1.1 with
  Server 2025 and Samba; that pam_exec passes `XDG_SESSION_ID` at close_session and
  logind's `/run/systemd/sessions/<id>` shows the closing session as `STATE=closing`;
  and whether GDM's session makes the mount visible in Files. On Rocky with SELinux
  (row 34): that the open hook (in the user's context) may write `/run/lgp/sessions`,
  and that the daemon picks up the ended session. The `Drives.xml` fixture is hand-written to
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
  `systemctl --user -M <uid>@ daemon-reload` (after `unset-environment` for variables
  that went). On systemd 259 that re-runs the environment generators and drops what
  they no longer print; check 252 (Rocky 9) and 255 (Ubuntu 24.04), and SELinux on
  Rocky (the hook runs from pam_exec).
* **User environment variables** (row 41): that the systemd user generator in
  `/etc/systemd/user-environment-generators/` runs (check `systemctl --user
  show-environment` after a fresh login with no lingering user manager), and whether
  GNOME on Wayland and Xorg sessions pick the values up.
* **User Administrative Templates** (rows 50-62): that GNOME reads the runtime profile
  `/run/dconf/user/<uid>` (nothing in the session should set `DCONF_PROFILE`; GDM's
  greeter does, for itself), on Wayland and Xorg; that a running session sees a
  changed value without a logout (row 58): lgp compiles each user database with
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

## 6. When something fails

Collect this and open an issue (https://github.com/ssan9876/lgp/issues, "Bug report"):

```bash
sudo lgp -vv update 2>&1 | tee lgp-debug.txt          # the failing refresh with debug output
sudo lgp result --json > lgp-result.json
journalctl -u lgp -u lgp-scripts -u sssd -b --no-pager > journal.txt
cat /etc/os-release; lgp --version
```

Add the GPO setup from GPMC (Settings report: right-click the GPO > Save Report).
Check the files for anything private before attaching them; in this lab there is
nothing secret except the passwords you chose, which lgp never logs.
