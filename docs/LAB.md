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

Things worth watching closely because they are guesses until tested:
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
