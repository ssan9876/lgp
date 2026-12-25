# Where lgp writes as root

An inventory of every place lgp creates, replaces, renames, removes, chmods or chowns a
file on the system, who controls the path, what lgp assumes there, and the verdict of
the review that made it (task harden-root-writes, December 2026). The class it guards
against: **root writes through a path another user controls** (a symlink followed, a
device or fifo written, a directory swapped between check and use, a partial write).

Keep it current: a new write site goes through one of the helpers below, or gets a row
here saying why it does not.

## The helpers the rule lives in

| Helper | For | What it guarantees |
|---|---|---|
| `sys::write_atomic`, `Sys::write_file` (crates/lgp/src/sys.rs) | lgp's own files and every fixed system path | A temp file `.<name>.lgp-tmp` next to the target, made new (`O_EXCL\|O_NOFOLLOW`) after whatever had that name is unlinked, written, synced, chmodded through its fd, renamed over the target; the SELinux label of the file it replaces is copied. A failed write or rename removes the temp file and leaves the target as it was. The rename replaces a symlink at the target rather than following it. Parents are made with `create_dir_all` and resolved by path: **only for directories no one but root can write to.** |
| `state::sync_files` (crates/lgp/src/state.rs) | policy-managed files (what a CSE wants to exist) | `write_atomic` for the file; its backup under `/var/lib/lgp/backup` made new (`O_EXCL`, never through a link) at the first name that nothing has and no record names (#170: two paths can share one); the files the attempt wrote restored from a snapshot when a step or the validator fails (a file it did not write is left alone; one that cannot be written back is left as it is, and its earlier content saved in `/var/lib/lgp/kept`, a 0700 folder that must not be a link and that no backup name reaches, at a name not yet used: with `write_atomic`, or, when that fails, by hard-linking the attempt's backup there, which never replaces or follows what has the name). Reads the current file and its backup through one descriptor (`O_NONBLOCK`): a regular file of at most 16 MiB (`MAX_MANAGED`), else the sync fails and changes nothing. A symlink is followed (only root can put one in these folders; Fedora ships `/etc/issue -> ../usr/lib/issue`) and replaced by the file on write. The directories are resolved by path: same root-only-directory assumption. |
| `outfile::write`, `outfile::write_tree` (crates/lgp/src/outfile.rs) | paths named on the command line (`lgp result --html FILE`, `lgp admx --out DIR`) | The directory is opened once (`O_NOFOLLOW`, after a trailing `/` or `/.` is taken off); the check, temp file (`O_EXCL\|O_NOFOLLOW`) and rename happen in that open directory; the target must be missing or a regular file; a refused rename falls back to an in-place write of a regular file only. |
| `cse::gpp::fsops::Fs` (crates/lgp/src/cse/gpp/fsops.rs) | GPP Files, Folders, Shortcuts: paths from SYSVOL, with `%`-variables | Path rules (never `/etc/passwd`, `/etc/sudoers.d`, `/usr`, ...), links resolved and only root's followed (Computer Configuration), then a walk of every component with `O_NOFOLLOW`; in folders others can write to only new files (`O_EXCL`), or root's own entries in a sticky root folder; user scope runs on a thread with the user's fsuid/fsgid; bounded reads, `O_NONBLOCK`, a time limit. |
| `drives::prepare_mountpoint`, `drives::make_link` (crates/lgp/src/cse/gpp/drives.rs) | Drive Maps: `/media/<user>/<name>` and the `~/<name>` link | `/media` and `/media/<user>` must be root's and writable only by root; the mount point is made there and given to the user with `lchown`; the home link is made with `symlinkat` in the home folder opened `O_NOFOLLOW`, never following what is there. Names pass `folder_name` (no `/`, no leading `.`). |

## Write sites

"Root's" means the path and every directory above it belong to root and only root can
write to them, so the path cannot change under lgp; that is the assumption every row
marked *safe* rests on.

### Command line paths

| Path | Who controls it | lgp assumes | Verdict |
|---|---|---|---|
| `lgp admx --out DIR` (main.rs → `outfile::write_tree`) | the invoking user (often under sudo), and whoever can write the directories on the way (`/tmp`) | the directories above the one named, and a trailing `..`, are resolved by path when it is opened, so they are trusted (a symlink there is followed, as the user typed it); the named directory itself is never a symlink, and everything after the open (check, temp file, rename) happens in it | **fixed here** (issue #46): `--out link/` and `link/.` were followed. Probe: `lgp admx --out link/` (`link/.`, `./link/`, `link//./`) now refused, target empty |
| `lgp result --html FILE` (rsop_html.rs → `outfile::write`) | as above | as above | safe; `link/./report.html` and `link//report.html` refused (test `a_symlinked_directory_is_refused`) |

### GPP items with paths from SYSVOL

| Path | Who controls it | lgp assumes | Verdict |
|---|---|---|---|
| Files, Folders, Shortcuts targets (`Fs::write`, `chmod`, `unlink`, `mkdirs`, `rmdir`, `delete_tree`) | GPO author (path, `%`-variables); any local user for `/tmp` and other folders others can write to; the user for their home (user scope) | see fsops above | safe |
| GPP Files backups `/var/lib/lgp/backup/gpp/<path with %>` (files.rs `save_backup`) | root's | `write_atomic`; name cut to 180 bytes | safe |
| GPP Files downloads `/var/cache/lgp/gpp-files` (files.rs `fetch`, smbclient `lcd`) | root's; file names from the file server | `remove_dir_all` then `create_dir_all`, 0700 | safe (`remove_dir_all` does not follow links) |
| Scheduled task units `/etc/systemd/system/<base>.{service,timer}` (`Sys::write_file`) | root's; unit names built from the task name (lower-case letters, digits, `-`) | `root_only` checks the program a root task runs | safe |
| `systemd-analyze verify` scratch `/run/lgp/verify/<base>` (`std::fs::write`) | root's | plain writes in a folder lgp just made | safe |
| Local Users and Groups: `/etc/sudoers.d/lgp-admins` via `.lgp-admins.new` (`write_atomic`, visudo, `rename`) | root's | the `.new` name is never read by sudo (a `.` in it) | safe |
| Drive Maps: `/media/<user>/<name>`, `~/<name>`, `/run/lgp/drives/<user>.json` | `/media/<user>` root's (checked); the home is the user's; the runtime record root's | see drives above; user and drive names sanitized | safe |

### Paths built from directory or account data

| Path | Built from | Verdict |
|---|---|---|
| `/var/cache/lgp/gpo/<GUID>` and `.<GUID>.download` (ad/sysvol.rs: `remove_dir_all`, `create_dir_all`, smbclient `mget`, `rename`) | the GPO's `cn` from AD | **fixed here**: a `cn` that is not `{letters, digits, -}` is refused before anything is made; before, `{X}/../../../../escape/{Y}` made, filled and renamed folders outside the cache (test `a_gpo_whose_cn_is_not_a_guid_writes_nothing`) |
| `/var/lib/lgp/scripts/{machine,user/<name>}/<phase>/<n>-<base>` (scripts.rs, `sync_files`) | user name (characters outside `[A-Za-z0-9._@-]` become `_`), script name (last component, prefixed `NNN-`) | safe: a script name cannot leave its phase folder. A user named `..` would share the machine's folder, but no account can have that name (AD refuses all-dot names, useradd too) |
| `/var/lib/lgp/rsop/user-<name>.json` (rsop.rs) | user name, sanitized, prefixed `user-` | safe |
| `/run/lgp/sessions/<id>`, `<id>.closing` (sessions.rs: write, `rename`, remove) | `XDG_SESSION_ID` from the PAM environment (the user's) | safe: only `[A-Za-z0-9]{1,64}` and only an id logind knows as this user's |
| `/etc/lgp/user-environment/<uid>.sh` (gpp/environment.rs, `sync_files`, `lchown` to the user) | uid | file owned by the user in root's folder, so the user cannot swap the name; read only when a small regular file. **Fixed here**: `sync_files` read it whole by path, with no size check, twice per user refresh; a user who made it sparse at 1 GB made root peak at 2.1 GB. Now read bounded through one descriptor (test `a_managed_file_is_read_bounded_and_only_when_regular`) |
| `/etc/lgp/dconf/lgp-user-<uid>.d/...`, `/run/dconf/user/<uid>` (gnome.rs) | uid | safe |
| Trusted root certificates `<anchor dir>/<thumbprint>.crt` (certs.rs) | hex thumbprint | safe |
| chrony `sourcedir`/`confdir` files (time.rs, `sync_files`) | the directories `chrony.conf` names (root's file) | safe when those are root's; a directory a service account owns was the reason to harden `write_atomic`'s temp file |

### Fixed system paths (all `sync_files` or `Sys::write_file` → `write_atomic`)

Root's directories, written only by root: `/etc/lgp/lgp.toml`, `/etc/lgp/environment`,
`/etc/hosts`, `/etc/krb5.conf`, `/etc/sssd/sssd.conf`, `/etc/sssd/conf.d/90-lgp-*.conf`,
`/etc/sssd/pki/lgp-ntauth.pem`, `/etc/nsswitch.conf` (left alone when it is a symlink:
authselect's), `/etc/pam.d/*` and the Debian/SUSE profiles (`pam_setup`, `stack.rs`),
`/etc/login.defs`, `/etc/security/{faillock,pwhistory}.conf` and
`pwquality.conf.d/90-lgp.conf`, `/etc/sudoers.d/lgp` (visudo-checked),
`/etc/ssh/sshd_config.d/00-lgp.conf`, `/etc/ssh/lgp-banner`, `/etc/issue{,.net}`,
`/etc/motd`, `/etc/profile.d/lgp-*.sh`, `/etc/environment.d/99-lgp.conf`,
`/etc/systemd/{system.conf.d,journald.conf.d,timesyncd.conf.d}/*lgp*.conf`,
`/etc/systemd/user-environment-generators/90-lgp-user-environment`,
`/etc/systemd/system/lgp*.service` (tarball installs), `/etc/sysctl.d/90-lgp.conf`,
`/etc/modprobe.d/lgp.conf`, `/etc/selinux/config`, `/etc/apt/apt.conf.d/52lgp-*`,
`/etc/dnf/automatic.conf`, `/etc/dconf/{db/local.d,profile}/...`,
`/var/lib/lgp/{state.json,join-before.json,rsop/*,backup/*,kept/*}`. Verdict: safe.

### Call sites that do not go through a helper

| Site | What it does | Why it may |
|---|---|---|
| engine.rs `open_lock`, `open_old_lock` (`/run/lgp-refresh.lock`, `/run/lgp.lock`) | create and `flock` the refresh lock | **fixed here**: `/run/lgp.lock` was made 0644 (the umask's), so any user could open it, hold the lock, and stop every refresh (probe below). The lock is now `/run/lgp-refresh.lock`, directly in `/run` like the old one: `/run` must be root's and writable by root only, the file is made 0600 (`O_EXCL\|O_NOFOLLOW`), must be root's and 0600, and is never unlinked or replaced, so every lgp locks the same file. The old `/run/lgp.lock` is opened `O_NOFOLLOW` (made 0600 when missing, chmodded 0600 when others can read it, never unlinked) and locked after it, so an older lgp running during an upgrade still excludes the new one. When it is held, the holders' pids come from `/proc/locks`; lgp waits only for an older lgp: a holder other than itself that runs as root, whose `/proc/<pid>/exe` is `/usr/sbin/lgp` or this lgp's program (` (deleted)` taken off), and that is an older build (replaced since it started, ` (deleted)`, or another file than this program's, which alone proves a holder current: run from a tarball, the new lgp may be newer than `/usr/sbin/lgp`; a current lgp never holds the old lock while this one holds the new, so a reused pid is not waited for), logging its pid once. Any other holder (a user's process, a set-uid program a user started) is ignored, and so is a busy lock with no holder listed on two checks in a row (its locker exited and a child kept the descriptor, or another pid namespace). **Checked on Rocky 9 with SELinux enforcing** ([LAB.md, SELinux](../LAB.md#selinux-rocky-9)): on a fresh boot before the daemon, the logon hook (ssh, console, GDM) creates and takes both locks; it runs after `pam_selinux open`, in the user's domain (`unconfined_t` under the default `semanage login` mapping; confined users are untested, see "SELinux and `/proc/<pid>/exe`" under [Assumptions](#assumptions)), and in an upgrade window it waited for the older lgp holding `/run/lgp.lock`. The logoff hook runs in `sshd_t`, `local_login_t` or `xdm_t`, which may not open the lock, and stops earlier, at its session record |
| engine.rs `join_lock` (`/run/lgp-join.lock`) | create and `flock` the join lock (#142), held by `lgp join` and `lgp leave` | through `open_lock`, as the refresh lock: `/run` root's and writable by root only, the file made 0600 (`O_EXCL\|O_NOFOLLOW`), root's and 0600 or refused, never unlinked or replaced. Only join and leave (root) take it; a user who could open it could only delay a join or leave, and cannot |
| engine.rs `LogonPending` (`/run/lgp/logon-pending/<pid>`) | empty marker file, removed on drop | root's folder; content does not matter |
| engine.rs `prune_gpo_cache` | `remove_dir_all` of `/var/cache/lgp/gpo/<entry>` | root's folder; `remove_dir_all` does not follow links |
| join.rs `install_binary` (`/usr/sbin/lgp`) | installs the running binary on tarball installs | **moved onto `write_atomic`**: `std::fs::copy` over it failed with "Text file busy" while the service ran it (probe below), and a copy cut short left a broken binary |
| join.rs leave: `remove_file`/`remove_dir_all` of lgp's own state and cache, `/var/lib/sss/{mc,db}/*` | clears SSSD's caches | `/var/lib/sss/db` may belong to the `sssd` account; `unlink` never follows a link, and only entries read as regular files are removed |
| ad/mod.rs `kinit` | `set_permissions` 0600 on `/var/lib/lgp/*.ccache` | root's folder |
| ad/mod.rs `new_watch_ccache` | `remove_file` of `/var/lib/lgp/watch.ccache` before a new `kinit` | root's folder; `unlink` never follows a link |
| `Sys::remove_file`, `Sys::create_dir_all` (sys.rs), e.g. join.rs leave: `/etc/krb5.keytab`, `/etc/lgp/lgp.toml`, `/etc/lgp/environment`, `/etc/lgp` | path-based remove (missing is fine) and `create_dir_all`, both honoring dry-run | root's folders: an unlink removes the name, never a link's target; folders are made with the umask (see Assumptions) |
| ssh.rs `ensure_privsep_dir` | makes `/run/sshd` 0755 | root's folder |
| gnome.rs `compile` | opens the old compiled database for writing to zero its header after `dconf compile` replaced it | root's folder; only when the inode changed |
| mac.rs `make_link` | AppArmor force-complain symlink | root's folder |
| pam_setup.rs | `remove_dir_all` of `/etc/authselect/custom/lgp` | root's folder |
| drives.rs, environment.rs `lchown` | gives the mount point / variable file to the user | `lchown` never follows a link; the folders are root's |
| state.rs restore and rollback (`std::fs::remove_file`) | deletes a managed file | root's folders |

### External programs that write

`adcli` (keytab), `kinit -c` (lgp's ccache), `dconf compile`, `update-ca-certificates`
/ `update-ca-trust`, `authselect`, `pam-auth-update`, `pam-config`, `useradd`/`usermod`/
`groupadd`/`gpasswd`, `visudo -c`, `sysctl`, `nft`, `apparmor_parser`, `mount.cifs`
(as root, with the user's `cruid`, `uid`, `gid`, `nosuid,nodev`), `smbclient mget` into lgp's own cache folders. All take
their arguments directly (no shell) and write to root's paths or a folder lgp just made.
No `cp`, `mv`, `install`, `tee` or `sed -i` is run.

## Assumptions

- **The umask.** lgp sets none: folders it makes get `0777 & ~umask`. Under the PAM hook
  that is the logon's umask; `pam_umask`'s usual 002 gives 0775 root:root, which still
  only root can write. Every file lgp writes has its mode set explicitly.
- **`fs.protected_hardlinks=1` and `fs.protected_symlinks=1`** (systemd's defaults). fsops
  does not rely on them: in a folder others can write to, it neither reads nor changes
  the mode of an existing file with more than one link (replacing or deleting its name
  leaves the other names as they are), and a file it opens there is refused if it is no
  longer the file that was checked.
- **Old-lock holders lgp does not recognize**: an older lgp run as root from another
  path than `/usr/sbin/lgp` and the new lgp's own (a tarball unpacked elsewhere) is not
  waited for during the upgrade, so the two may refresh at once.
- **SELinux and `/proc/<pid>/exe`**: checked on Rocky 9 (targeted policy 38.1): the logon
  hook runs in the user's domain and read the older lgp's `/proc/<pid>/exe` and `status`;
  `sshd_t`, `local_login_t` and `xdm_t` may read them too (`allow login_pgm domain:file
  read`), but lgp never takes the lock in those domains. A domain user mapped to a confined
  SELinux user (`semanage login`, `user_u` or `staff_u`) runs the logon hook in that user's
  domain (`user_t` or `staff_t`), which Rocky 9's policy does not let create or write the
  lock in `/run`: the logon applies no user policy (fail closed, not tried in the lab).
- Paths under a root-only directory cannot change between check and use; the review
  found no fixed system path whose parent another account owns, apart from
  `/var/lib/sss/db` (unlink only) and the chrony directories a site may configure.

## Probes run (WSL, Ubuntu 26.04, as user and root against temp dirs)

- **Refresh lock**: as root `lgp --root R update` made `R/run/lgp.lock` `-rw-r--r--`;
  `su nobody -c "flock -x -n R/run/lgp.lock sleep 8"` held it, and root's next
  `lgp --root R update` was still waiting when `timeout 5` killed it (exit 124). After
  the fix: `-rw-------`, nobody's flock "Permission denied", root's update exit 0.
  With an old 0644 `/run/lgp.lock` that `nobody` had already locked: root's update
  exits 0 at once, and the old lock is chmodded `-rw-------`. Holders of the old lock
  (`target/probes/lock-holders.sh` in the task's worktree): `nobody` locked it and
  exec'd the set-uid `passwd` (uids `65534 0 0 0`): ignored, exit 0; a shell kept the
  descriptor `flock(1)` locked and exited (no line in `/proc/locks`): ignored, exit 0;
  an lgp started from a copy that was then replaced (`exe` reads `... (deleted)`) held
  it: the new lgp from that path waited (exit 124 at `timeout 3`) and logged "waiting
  for lgp process <pid>". Tests: `the_refresh_lock_is_root_only`,
  `flock_holders_are_read_from_proc_locks`.
- **User environment file** (found by the review of this task): `truncate -s 1G` on
  the user's own `/etc/lgp/user-environment/<uid>.sh` made root's refresh peak at
  2.1 GB; now the sync fails at once with "larger than 16 MiB".
- **`lgp admx --out link/`** (issue #46): before, both templates landed in the symlink's
  target (exit 0, run #254); after, `link`, `link/`, `link/.`, `./link/` and `link//./`
  are refused (exit 1) and the target stays empty; `--out real/` still writes.
- **Copy over a running binary**: `cp new lgp` while a copy of bash runs as `lgp`:
  "Text file busy" (exit 1).
- Unit tests for each fix (named in the rows above, and
  `write_atomic_never_writes_through_its_temp_name`,
  `write_atomic_leaves_no_temp_file_when_it_fails`, `the_refresh_lock_is_root_only`,
  `a_managed_file_is_read_bounded_and_only_when_regular`,
  `ac3_join_copies_the_binary_only_on_tarball_installs`,
  `admx_out_through_a_symlink_makes_and_writes_nothing`).
