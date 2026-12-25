# Docker lab: Samba AD with Ubuntu and Rocky clients

A small test domain that starts in a few minutes, for when Hyper-V and Windows Server
([docs/LAB.md](../../docs/LAB.md)) are not at hand:

| Container | Address | Role |
|---|---|---|
| `lgplab-dc01` | 172.30.50.10 | Samba 4.19 AD domain controller and DNS for `corp.example.com` (realm `CORP.EXAMPLE.COM`, NetBIOS `CORP`) |
| `lgplab-dc02` | 172.30.50.11 | a second Samba DC, in site `Branch` (only with `--profile twodc`) |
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
echo LEVEL=2016 > .env                       # the domain's functional level: see below
docker compose up -d --build
docker logs -f lgplab-dc01                   # wait for "samba version ... started"
docker exec lgplab-dc01 /setup.sh            # OUs, the Linux Admins group, users jdoe and asmith
```

`bin/` is mounted read-only at `/opt/lgp` in both clients and is not committed. To
start over with a fresh domain and never-joined clients:
`docker compose down && docker compose up -d`, then `/setup.sh` again.

### Functional levels

`LEVEL` sets the domain and forest functional level when the domain is provisioned:
`2008_R2`, `2012`, `2012_R2` or `2016`. Compose reads it from `.env` (not committed) at
every command and refuses to run without it: a `docker compose up` at another level than
the running domain's makes dc01 again, and the domain is gone.

```bash
docker exec lgplab-dc01 samba-tool domain level show
```

The level is read only when the domain is made: to change it, `docker compose down`,
then edit `.env`. Samba 4.19 (Ubuntu 24.04's) provisions at 2008_R2 or 2016 and raises the
domain to 2012 and 2012_R2 (`samba-tool domain level raise`); every level above
2008_R2 also needs `ad dc functional level` in smb.conf, which the entrypoint sets.

### Two domain controllers

`docker compose --profile twodc up -d --build` adds `lgplab-dc02`, which joins the
domain as a DC (`samba-tool domain join ... DC`) in a new site `Branch`, at the same
`LEVEL`. The clients ask dc01's DNS first and dc02's second. Before joining, dc02
adds `Branch` to the site link `DEFAULTIPSITELINK` (with change notification and a
15-minute interval): `samba-tool sites create` puts a new site in no site link, and
a DC in such a site loses its replication partners at the first KCC run, so it
never receives another change. Half a minute after it starts, dc02 also asks both
KCCs to run: dc01 replicates from dc02 only once its KCC has made a connection
for it, otherwise at its next run, up to 5 minutes later. Samba replicates the
directory between DCs but **not SYSVOL**: as the Samba wiki says ("Rsync based SysVol
replication workaround"), dc01 serves SYSVOL read-only over rsync and dc02 pulls it
every minute, ACLs included (`docker exec lgplab-dc02 /sysvol-sync.sh` pulls at
once). Make and edit GPOs on dc01 only: a change made on dc02's SYSVOL is overwritten.
To put a client in `Branch`, map its address to the site on dc01:
`docker exec lgplab-dc01 samba-tool sites subnet create 172.30.50.22/32 Branch`,
and the others to the default site with subnets that do not contain it
(`172.30.50.0/28`, `172.30.50.20/31`): Samba 4.19 does not prefer the longest
matching subnet as Windows does, so with `172.30.50.0/24` in the default site
rocky01 is placed there too.

### The core rows, scripted

`rows.sh <level>` starts the lab from scratch at that level, joins both clients and
runs the core rows of docs/LAB.md on both (the join checks and rows 1-16), one
`PASS` or `FAIL` line per row and client; `--two-dc` adds dc02 and the rows T1-T6b
below; `--keep` leaves the lab running afterwards. It takes 5 to 7 minutes a level,
about 10 with `--two-dc`, and exits 1 if a row failed. The *Lab* workflow
(`.github/workflows/lab.yml`) runs it on GitHub at every level, by hand (Actions > Lab >
Run workflow), every week and for pull requests that change the lab.

| Row | Checks |
|---|---|
| T1 | `adcli info` lists dc01 and dc02 and the client's site (ubu01 the default site, rocky01 `Branch`) |
| T2 | `lgp result` shows the same site |
| T3 | a GPO linked to the site `Branch` applies on rocky01 only |
| T4 | a GPO made on dc01 reaches dc02: the directory by replication, SYSVOL by the rsync pull |
| T5 | with dc01 stopped and the client's resolver asking dc02's DNS first, both clients refresh online from dc02 |
| T5b | the same with the stopped dc01's DNS first: online from dc02, slowly (every lookup waits for dc01 first) |
| T6, T6b | as T5 and T5b with dc01 running but its packets dropped, so nothing is refused and every lookup and connection waits out its timeout |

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
| `env.json` | the system variable `LGP_TEST` = `hello world` and an HTTP proxy (row 15) |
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
