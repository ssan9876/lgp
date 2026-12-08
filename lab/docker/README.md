# Docker lab: Samba AD with Ubuntu and Rocky clients

A small test domain that starts in a few minutes, for when Hyper-V and Windows Server
([docs/LAB.md](../../docs/LAB.md)) are not at hand:

| Container | Address | Role |
|---|---|---|
| `lgplab-dc01` | 172.30.50.10 | Samba 4.19 AD domain controller and DNS for `corp.example.com` (realm `CORP.EXAMPLE.COM`, NetBIOS `CORP`) |
| `lgplab-ubu01` | 172.30.50.21 | Ubuntu 24.04 client |
| `lgplab-rocky01` | 172.30.50.22 | Rocky Linux 9 client |

The clients run systemd as PID 1 in privileged containers, so `lgp join` can install
packages, enable services and configure PAM as on a real machine. There is no GPMC:
GPOs are made with `samba-tool` and the helper scripts below. Testing with Windows
Server and GPMC is still needed for anything GPMC-specific.

The administrator password is `Passw0rd!Lab` (`ADMIN_PASS` in `compose.yaml`); the
lab users have the same one. Lab use only.

## Start

Needs Docker with Compose v2 on a host with cgroup v2 (any current Linux, or Docker
Desktop with the WSL 2 backend).

```bash
cd lab/docker
mkdir -p bin && cp /path/to/lgp bin/lgp     # the binary under test (x86_64, static musl build)
docker compose up -d --build
docker logs -f lgplab-dc01                   # wait for "samba version ... started"
docker exec lgplab-dc01 /setup.sh            # OUs, the Linux Admins group, users jdoe and asmith
```

`bin/` is mounted read-only at `/opt/lgp` in both clients and is not committed. To
start over with a fresh domain and never-joined clients:
`docker compose down && docker compose up -d`, then `/setup.sh` again.

`setup.sh` creates the same objects as section 2 of docs/LAB.md:
`OU=Linux` and `OU=Servers,OU=Linux` under `DC=corp,DC=example,DC=com`, the group
`Linux Admins` (in `OU=Linux`) with member `jdoe`, and the user `asmith`.

## Join

```bash
docker exec -it lgplab-ubu01 bash            # or lgplab-rocky01
echo 'Passw0rd!Lab' | /opt/lgp/lgp join corp.example.com -U Administrator --password-stdin \
    --ou "OU=Servers,OU=Linux,DC=corp,DC=example,DC=com"
lgp result                                    # join copied itself to /usr/sbin/lgp
id jdoe
```

Test logins over SSH between the clients, for example from ubu01:
`ssh jdoe@rocky01.corp.example.com`. `lgp update --user jdoe` refreshes user policy
without a login. Leave with `lgp leave` (add `-U Administrator` to delete the computer
account too).

## GPOs

The helpers are in the DC image at `/`, and `gpos/` is mounted at `/gpos`:

```bash
# Create a GPO from a policy file, load it and link it (prints the GPO GUID). Use - to skip linking.
docker exec lgplab-dc01 /mkgpo.sh "Linux Base" "OU=Linux,DC=corp,DC=example,DC=com" /gpos/base.json

# Any other samba-tool gpo command, with the lab credentials added
docker exec lgplab-dc01 /gpo.sh listall
docker exec lgplab-dc01 /gpo.sh getlink "OU=Linux,DC=corp,DC=example,DC=com"

# Security filtering and WMI filters, which samba-tool cannot set
docker exec lgplab-dc01 /lab.py secfilter <guid> UBU01     # only UBU01$ applies the GPO
docker exec lgplab-dc01 /lab.py secreset  <guid>           # Authenticated Users apply it again
docker exec lgplab-dc01 /lab.py wmi       <guid> "SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'rocky'"
docker exec lgplab-dc01 /lab.py wmiclear  <guid>
docker exec lgplab-dc01 /lab.py fixext    <guid>           # see the first caveat below

# Add a startup, shutdown, logon or logoff script the way GPMC does
docker exec lgplab-dc01 /addscript.py <guid> Machine Startup /gpos/hello.sh
docker exec lgplab-dc01 /addscript.py <guid> User Logon /gpos/logon.sh
```

The policy files in `gpos/` are `samba-tool gpo load` JSON. Their `keyname` values
use `/` between key names; `mkgpo.sh` turns them into backslashes, which saves
escaping them in JSON. `lgp policies` lists every Linux policy with its key and value
names. The files here:

| File | Contents |
|---|---|
| `base.json` | sudo for Linux Admins, a message of the day |
| `domain-motd.json` | a different message of the day (precedence tests) |
| `hardening.json` | firewall, SSH AllowGroups for Linux Admins, install htop, disable cron |
| `pkg.json` | install tree |
| `hello.sh`, `logon.sh` | a startup and a logon script that leave a file behind |

## Caveats

- `samba-tool gpo load` writes extension names as `[{cse}]` without the tool GUID that
  GPMC always adds, and SSSD 2.9's GPO-based access control crashes on that, so domain
  logins fail. `mkgpo.sh` runs `lab.py fixext` to write what GPMC writes; run it
  yourself after loading a GPO any other way.
- `samba-tool gpo setlink` cannot change an existing link. To set Enforced or change
  a link, remove it first: `/gpo.sh dellink <dn> <guid>`, then
  `/gpo.sh setlink <dn> <guid> --enforce`.
- `htop` (in `hardening.json`) is in EPEL, not in Rocky's own repositories, so the
  package install reports an error on rocky01 unless EPEL is enabled
  (`dnf install -y epel-release`).
- cron is not installed in the client images, so disabling `cron`/`crond` has nothing
  to act on.
