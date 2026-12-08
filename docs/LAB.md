# Test lab on Hyper-V (Windows 11 Pro)

lgp has only been unit-tested; this lab is how to test it against a real domain.
You need ~16 GB RAM free and ~100 GB disk.

## 1. Domain controller

1. Enable Hyper-V (`Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`, reboot).
2. Download the **Windows Server 2025 evaluation** ISO (180-day, free) from Microsoft's Evaluation Center.
3. Create a VM (Generation 2, 4 GB RAM, 60 GB disk) on an **internal or NAT switch**
   so the lab domain stays off your home network. Install "Desktop Experience".
4. Give it a static IP (e.g. `192.168.50.10/24`), then in an admin PowerShell:

```powershell
Install-WindowsFeature AD-Domain-Services, DNS, GPMC -IncludeManagementTools
Install-ADDSForest -DomainName corp.example.com -DomainNetbiosName CORP -InstallDns
# reboots; then:
New-ADOrganizationalUnit -Name Linux -Path "DC=corp,DC=example,DC=com"
New-ADGroup -Name "Linux Admins" -GroupScope Global -Path "OU=Linux,DC=corp,DC=example,DC=com"
New-ADUser jdoe -AccountPassword (Read-Host -AsSecureString) -Enabled $true
Add-ADGroupMember "Linux Admins" jdoe
```

5. Create the Central Store and add the Linux templates:

```powershell
Copy-Item C:\Windows\PolicyDefinitions \\corp.example.com\SYSVOL\corp.example.com\Policies\ -Recurse
Copy-Item .\admx\LinuxGP.admx \\corp.example.com\SYSVOL\corp.example.com\Policies\PolicyDefinitions\
Copy-Item .\admx\en-US\LinuxGP.adml \\corp.example.com\SYSVOL\corp.example.com\Policies\PolicyDefinitions\en-US\
```

## 2. Linux clients

Make one VM per distribution you care about (Ubuntu 24.04/26.04, Rocky 9, openSUSE
Leap, Arch). For each:

* Same virtual switch, DNS server = the DC (`192.168.50.10`), a unique host name.
* Clock in sync (they use NTP; the DC is a time source too).
* Copy the binary: build with `cargo build --release` (in WSL) and `scp target/release/lgp`.
  The binary is dynamically linked against glibc only; build on the oldest distro
  you target, or use `--target x86_64-unknown-linux-musl` for a static binary.

```bash
sudo ./lgp join corp.example.com -U Administrator --ou "OU=Linux,DC=corp,DC=example,DC=com"
id jdoe                       # domain user resolves
ssh jdoe@localhost            # domain login, home directory created
sudo lgp result
```

## 3. Things to try

| Test | Expected |
|---|---|
| GPO on OU=Linux: *Linux > Privileges > Grant full sudo rights*, group `Linux Admins` | `sudo -l -U jdoe` shows ALL after `sudo lgp update` |
| Second GPO on the domain setting *Message of the day* differently | the OU GPO wins; set the domain link to **Enforced** → domain wins |
| Block Inheritance on OU=Linux | domain GPO shows "Inheritance Blocked" in `lgp result` |
| Security filtering: remove Authenticated Users, add one computer | GPO "Denied (Security)" on the others |
| WMI filter, namespace `root\LinuxGP`, `SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'ubuntu'` | applies to Ubuntu only |
| Startup script: GPMC > Scripts > Startup > Show Files, drop `hello.sh`, add it | runs at next boot (`journalctl -u lgp-scripts`) |
| *Turn on the lgp firewall* with Block + 443 | `nft list table inet lgp`; SSH still works |
| Unlink the GPO, `sudo lgp update` | every setting is removed, originals restored |
| Disconnect the network, tamper with `/etc/motd`, `sudo lgp update` | restored from cached GPOs ("OFFLINE") |
| `sudo lgp leave -U Administrator` | computer account deleted, system as before the join |
