# Architecture

## Components

```
crates/lgp-core   I/O-free Group Policy logic (unit-tested without a domain)
  regpol.rs       Registry.pol (PReg) reader/writer — MS-GPREG
  registry.rs     merged policy registry with per-value provenance (**del, **delvals, ...)
  certblob.rs     the certificate in a Public Key Policies blob (Registry.pol, property 32)
  gplink.rs       gPLink / gPOptions parsing
  resolve.rs      which GPOs apply and in what order — MS-GPOL 3.2.5.1
  secdesc.rs      security filtering: "Apply Group Policy" right from nTSecurityDescriptor
  wmi.rs          msWMI-Parm2 parsing and a WQL evaluator for root\LinuxGP
  gpp.rs, gpp/    Group Policy Preferences XML (items, common options),
                  item-level targeting, and vars.rs: the one map of GPP variables
                  (%LogonUser%, %ProgramData%, %DesktopDir%...) to Linux, per scope
  defs.rs         policy definitions (policies/linux.yaml) and typed setting access
  admx.rs         ADMX/ADML rendering of the same definitions
  policydoc.rs    the same definitions as the policy reference, docs/policies.md
  sid.rs, dn.rs, gpo.rs, inifile.rs

crates/lgp        the agent and CLI
  ad/             Kerberos machine ticket, DC/site discovery (adcli info),
                  LDAP via ldapsearch -Y GSSAPI (signing/sealing), SYSVOL via smbclient (Kerberos + signing required)
  engine.rs       gather (online or cached) → resolve → merge → run CSEs → RSoP
  cse/            client-side extensions, one per policy area
  cse/gpp/        Group Policy Preferences: order, targeting, removePolicy records
                  (shared), and one module per preference type; vars.rs fills in
                  the facts for lgp-core's variable map (computer, domain, the user's
                  home and XDG folders, read as the user), fsops.rs holds the path
                  rules and symlink-safe, per-user file operations
  state.rs        managed files with backups, per-CSE state  (/var/lib/lgp/state.json)
  join.rs         lgp join / lgp leave
  daemon.rs       background refresh (the computer, and each logged-on domain
                  user), the change watch (a poll of the SOM chains and GPOs that
                  refreshes soon when their fingerprint changed), and the session
                  watch;  pam.rs  user policy
                  (and drive maps) at logon, logoff work at logoff
  sessions.rs     logon sessions: recorded at logon, logoff work (logoff scripts,
                  drive disconnection) claimed once by the close hook or the daemon
  sys.rs          every path and command goes through Sys (fake root + fake runner in tests)

policies/linux.yaml   the single source of truth for Linux policies
admx/                 generated LinuxGP.admx + en-US/LinuxGP.adml
```

## A refresh, step by step

1. **Credentials.** `kinit -k` gets a ticket for the computer account (`LINUX01$`)
   from `/etc/krb5.keytab` into lgp's own cache. User refreshes at logon prefer the
   user's own ticket from SSSD (as Windows processes user policy in the user's
   context); `lgp update --user` and the daemon's background user refresh use the
   computer's, which may read the user's OU, groups and GPOs.
2. **Discovery.** `adcli info` finds a domain controller and the computer's site with
   the same DNS SRV + CLDAP ping Windows uses.
3. **Directory.** Over LDAP: the principal's DN, SID and `tokenGroups` (nested
   groups), the `gPLink`/`gPOptions` of its site, domain and each OU above it, then
   every linked GPO including its DACL (via the SD-flags control).
4. **Resolution** (`lgp-core::resolve`): the Windows rules — see the module docs.
   WMI filters in namespace `root\LinuxGP` are evaluated against `/etc/os-release`
   facts; filters for Windows namespaces, and filters whose msWMI-Parm2 does not
   parse, deny the GPO.
5. **SYSVOL.** Each applied GPO is downloaded once per version into
   `/var/cache/lgp/gpo/{GUID}` (`gpupdate /force` ↔ `lgp update --force`).
6. **Merge.** Local Group Policy (`/etc/lgp/local/Machine/Registry.pol`), then each
   GPO's `Registry.pol` in order; later values win; each value remembers its GPO.
7. **CSEs** run in a fixed order. Each converges the system to the settings,
   including "nothing", which is how removed policies are undone. A CSE failure is
   reported and does not stop the others. Config files are validated (`sshd -t`,
   `visudo -c`) and rolled back if rejected.
8. **RSoP** is saved to `/var/lib/lgp/rsop/*.json` for `lgp result`, with the
   fingerprint of step 3's SOMs and GPO versions (`watch_fingerprint`), which the
   daemon's change watch compares with a cheaper poll of the same objects
   (`PolicySource::fingerprint`: no token groups, no DACLs), and whether it was read
   with the user's own ticket (`watch_user_ticket`: the watch then takes its own
   first read as the baseline). The poll takes no refresh lock (its own ticket
   cache, `watch.ccache`; it stops when a logon waits), reuses the ticket and the
   naming contexts (`ad::Connection`, found again hourly) across polls,
   and starts at most one refresh per polled fingerprint (`daemon::Watched`).

If the domain cannot be reached, steps 1–5 are skipped and the GPO list of the last
successful refresh is re-applied from the cache (so drift is still corrected).

## Where the native Windows settings come from

| Windows setting | Where lgp reads it |
|---|---|
| Group Policy refresh interval for computers / offset | `HKLM\Software\Policies\Microsoft\Windows\System` `GroupPolicyRefreshTime(Offset)` |
| Turn off background refresh of Group Policy (also turns off the change watch) | `...\CurrentVersion\Policies\System` `DisableBkGndGroupPolicy` |
| User Group Policy loopback processing mode | `...\Windows\System` `UserPolicyMode` |
| Scripts (Startup/Shutdown/Logon/Logoff) | `<GPO>\{Machine,User}\Scripts\scripts.ini` |
| Allow/Deny log on locally, through RDS | evaluated by SSSD (`ad_gpo_access_control = enforcing`) |
| Public Key Policies > Trusted Root Certification Authorities | `HKLM\Software\Policies\Microsoft\SystemCertificates\Root\Certificates\<SHA-1>` `Blob` (`lgp-core::certblob`); enterprise roots and NTAuth from Public Key Services over LDAP |

## Adding a policy

1. Add it to `policies/linux.yaml` (id, category, key, elements, explain text).
2. Read it in a CSE: `ctx.settings.policy("MyPolicy")` → `.enabled()`, `.text("Elem")`,
   `.list("Elem")`, `.pairs("Elem")`, ... Produce `DesiredFile`s and call
   `ctx.sync_files(...)`; for things that are not files, keep the original state in
   `ctx.state.cse_get/cse_set` and restore it when the policy goes away.
3. Add a test with `cse::testing::Harness` (enable → assert → clear → assert reverted).
4. `lgp admx --out admx` and copy the new ADMX/ADML to the Central Store;
   `LGP_BLESS=1 cargo test -p lgp-core policy_doc` rewrites [policies.md](policies.md).

Policy ids, keys and element ids are a stable contract: GPOs store values under them.

## Security notes

* SYSVOL is readable by every authenticated user: never put secrets in GPOs.
* lgp runs as root; every value from a GPO is validated before use (package, unit,
  module, variable and sysctl names; port/CIDR syntax). Arguments are passed to
  programs directly, never through a shell; scripts run only from the GPO folder.
* Where another user can reach the path (a folder they can write to, a path named on
  the command line, a path from SYSVOL), lgp writes as root only through helpers that
  never write through a symlink, fifo or device put in the way; elsewhere it writes in
  folders only root can write to, some sites directly.
  [security/write-paths.md](security/write-paths.md) lists each place lgp writes, who
  controls the path, what lgp assumes there, and the direct call sites with why they may.
* Logon restrictions fail safe: an unknown allowed group keeps the previous
  configuration instead of allowing everyone or locking everyone out.
* The firewall always allows established traffic, loopback and IPv6 neighbor
  discovery, and SSH unless the admin unticks "Always allow SSH".
