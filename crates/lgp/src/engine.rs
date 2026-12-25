//! The Group Policy engine: gather (online or from cache) -> resolve ->
//! merge Registry.pol -> run CSEs -> save RSoP.

#[cfg(test)]
use crate::ad::sysvol::gpo_cache_dir;
use crate::ad::sysvol::{aside_of, cached_dir, find_case_insensitive};
use crate::config::{Config, CACHE_DIR, LOCAL_POLICY_DIR};
use crate::cse::{self, Cse, CseCtx, CseResult, CseStatus, GpoDir, Identity, Logon, SlowLink, Target, UserInfo};
use crate::distro::Distro;
use crate::link::{self, LinkInfo};
use crate::rsop::{self, NativeSettings, Rsop};
use crate::source::{PolicySource, Principal};
use crate::state::State;
use crate::sys::Sys;
use anyhow::{Context, Result};
use lgp_core::defs::{Definitions, Settings};
use lgp_core::gpo::{Gpo, Scope};
use lgp_core::registry::{PolicyRegistry, Source};
use lgp_core::regpol;
use lgp_core::resolve::{resolve, AppliedGpo, Resolution};
use lgp_core::sid::Sid;
use lgp_core::wmi;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::os::fd::AsRawFd;

/// `Computer Configuration\Administrative Templates\System\Group Policy` values.
pub const SYSTEM_POLICIES: &str = r"Software\Policies\Microsoft\Windows\System";
pub const SYSTEM_POLICIES_LEGACY: &str = r"Software\Microsoft\Windows\CurrentVersion\Policies\System";
/// Per-extension processing policies (GroupPolicy.admx `CSE_*`): `<key>\{GUID}`.
pub const EXTENSION_POLICIES: &str = r"Software\Policies\Microsoft\Windows\Group Policy";

struct Gathered {
    online: bool,
    dc: Option<String>,
    site: Option<String>,
    dn: Option<String>,
    /// The principal's own SID and token SIDs (item-level targeting).
    sid: Option<Sid>,
    sids: Option<Vec<Sid>>,
    resolution: Resolution,
    dirs: Vec<GpoDir>,
    /// The change watch's fingerprint of what was gathered online, and whether
    /// it was read with the user's own ticket.
    fingerprint: Option<String>,
    user_ticket: bool,
}

pub struct Engine<'a> {
    pub sys: &'a Sys,
    pub cfg: Option<&'a Config>,
    pub distro: Distro,
    pub defs: &'a Definitions,
    /// A user refresh at the user's logon (the PAM session hook).
    pub logon: Option<Logon>,
    /// A background refresh: asked after gathering and between extensions
    /// whether to stop (a logon waits for the lock), failing with [`Yielded`].
    pub yield_to: Option<&'a dyn Fn() -> bool>,
}

/// A background refresh stopped to let a logon go first: the extensions it
/// ran are recorded, the others keep what the last refresh did, and the
/// previous RSOP stays; the refresh is due again shortly.
#[derive(Debug)]
pub struct Yielded;

impl std::fmt::Display for Yielded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped to let a logon go first")
    }
}

impl std::error::Error for Yielded {}

/// Where a logon waiting for the refresh lock says so (a file named by its pid),
/// so that a background user refresh lets it go first.
const LOGON_PENDING_DIR: &str = "/run/lgp/logon-pending";
/// A mark older than this is left over (a logon waits 15 seconds at most).
const LOGON_PENDING_STALE: std::time::Duration = std::time::Duration::from_secs(60);

/// A logon waiting for the refresh lock, from [`LogonPending::new`] until dropped.
pub struct LogonPending {
    path: std::path::PathBuf,
}

impl LogonPending {
    pub fn new(sys: &Sys) -> Option<LogonPending> {
        if sys.dry_run {
            return None;
        }
        let path = sys.path(format!("{LOGON_PENDING_DIR}/{}", std::process::id()));
        std::fs::create_dir_all(path.parent()?).ok()?;
        std::fs::write(&path, b"").ok()?;
        Some(LogonPending { path })
    }
}

impl Drop for LogonPending {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Whether a logon is waiting for the refresh lock.
pub fn logon_pending(sys: &Sys) -> bool {
    let Ok(dir) = std::fs::read_dir(sys.path(LOGON_PENDING_DIR)) else { return false };
    dir.flatten().any(|e| e.metadata().ok().and_then(|m| m.modified().ok()).and_then(|t| t.elapsed().ok()).is_some_and(|age| age < LOGON_PENDING_STALE))
}

/// The refresh lock. `flock` needs only an open file, so the lock must be one
/// no other user can open: made 0600, root's, and never unlinked or replaced,
/// so every lgp locks the same file. Directly in `/run`, which only root can
/// write to, like the old lock. Under SELinux (Rocky 9 lab, docs/LAB.md
/// "SELinux") the logon hook runs after `pam_selinux open`, in the user's
/// domain, and makes and takes it: checked for `unconfined_t`, a domain user
/// under the default `semanage login` mapping. Users mapped to `user_u` or
/// `staff_u` are untested: the hook would run in `user_t` or `staff_t`, which
/// may not be allowed to create files in `/run`. The logoff hook runs in the login
/// program's domain (`sshd_t`, `local_login_t`, `xdm_t`), which may not open
/// it, and never takes it: it stops at its session record ([`crate::sessions`]).
pub const LOCK: &str = "/run/lgp-refresh.lock";
/// The lock of lgp 0.1.0-alpha.8 and earlier, made 0644, so any user could
/// hold it and stop every refresh. Still taken after [`LOCK`], so an older lgp
/// running during an upgrade (its daemon until the restart) and this one never
/// refresh at once; a lock on it that no root lgp process holds is ignored.
pub const OLD_LOCK: &str = "/run/lgp.lock";

/// Serializes refreshes (daemon, `lgp update`, PAM) with an exclusive flock.
#[derive(Debug)]
pub struct RefreshLock {
    /// [`OLD_LOCK`], when this lgp holds it too. Released first (fields drop
    /// in order), so no lgp of this version holds it without [`LOCK`].
    _old: Option<std::fs::File>,
    _file: std::fs::File,
}

pub fn lock(sys: &Sys) -> Result<RefreshLock> {
    lock_within(sys, None)
}

/// Like [`lock`], but gives up after `timeout` (used at login, which must not
/// wait behind a long machine refresh).
pub fn lock_within(sys: &Sys, timeout: Option<std::time::Duration>) -> Result<RefreshLock> {
    let start = std::time::Instant::now();
    let busy = || -> Result<()> {
        match timeout {
            Some(t) if start.elapsed() >= t => anyhow::bail!("another policy refresh is still running"),
            _ => {
                std::thread::sleep(std::time::Duration::from_millis(200));
                Ok(())
            }
        }
    };
    let p = sys.path(LOCK);
    let file = open_lock(&p)?;
    loop {
        let flags = if timeout.is_some() { libc::LOCK_EX | libc::LOCK_NB } else { libc::LOCK_EX };
        if flock(&file, flags).with_context(|| format!("cannot lock {}", p.display()))? {
            break;
        }
        busy()?;
    }
    let old_path = sys.path(OLD_LOCK);
    let Some(old) = open_old_lock(&old_path)? else { return Ok(RefreshLock { _file: file, _old: None }) };
    let (mut unlisted, mut logged) = (0, false);
    let ignored = loop {
        if flock(&old, libc::LOCK_EX | libc::LOCK_NB).with_context(|| format!("cannot lock {}", old_path.display()))? {
            return Ok(RefreshLock { _file: file, _old: Some(old) });
        }
        match old_lock_holder(&old) {
            OldHolder::Lgp(pid) => {
                unlisted = 0;
                if !logged {
                    log::info!("waiting for lgp process {pid}, an older lgp, to release {}", old_path.display());
                    logged = true;
                }
            }
            OldHolder::Other => break "a process that is not an older lgp running as root",
            // Released between the try and the read, or held by a process the
            // kernel does not list (it exited, its child kept the descriptor;
            // or another pid namespace). An older lgp is always listed.
            OldHolder::Unlisted => {
                unlisted += 1;
                if unlisted >= 2 {
                    break "no process listed in /proc/locks";
                }
            }
        }
        busy()?;
    };
    log::warn!("{} is locked by {ignored}; ignored (an older lgp made it readable by every user)", old_path.display());
    Ok(RefreshLock { _file: file, _old: None })
}

/// Serializes `lgp join` and `lgp leave` (#142): each holds it for its whole run
/// (join through the start of lgp.service and its last line), so a leave never
/// finds a join half done, nor a join a leave. Always taken before [`LOCK`],
/// and never by a refresh (the daemon, `lgp update`, a logon): lgp.service's
/// first refresh, which join starts while holding this, takes only [`LOCK`].
/// Made and checked as [`LOCK`] is.
pub const JOIN_LOCK: &str = "/run/lgp-join.lock";

/// Held while a join or leave runs ([`JOIN_LOCK`]).
#[derive(Debug)]
pub struct JoinLock {
    _file: std::fs::File,
}

/// Takes [`JOIN_LOCK`], waiting as long as another join or leave holds it;
/// `waiting` is called once when it is still held after a second, to say so. Not
/// at once: a lock held only for a moment (by a child forked while its holder
/// had it, until the child execs; bug #6) is not worth a line.
pub fn join_lock(sys: &Sys, waiting: &mut dyn FnMut()) -> Result<JoinLock> {
    let p = sys.path(JOIN_LOCK);
    let file = open_lock(&p)?;
    let lock = |flags| flock(&file, flags).with_context(|| format!("cannot lock {}", p.display()));
    let start = std::time::Instant::now();
    while !lock(libc::LOCK_EX | libc::LOCK_NB)? {
        if start.elapsed() >= std::time::Duration::from_secs(1) {
            waiting();
            lock(libc::LOCK_EX)?;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Ok(JoinLock { _file: file })
}

/// `flock` with `flags`: `Ok(false)` when another holds it (`LOCK_NB`).
fn flock(file: &std::fs::File, flags: i32) -> std::io::Result<bool> {
    // SAFETY: flock on a file descriptor we own for the lifetime of the guard.
    if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(err)
    }
}

/// Opens [`LOCK`] (or [`JOIN_LOCK`]), making it (0600, `O_EXCL|O_NOFOLLOW`) the first time. Its
/// folder must be one only root can write to, and the file root's and private:
/// anything else is an error, never fixed by replacing the file, which another
/// lgp may hold.
fn open_lock(p: &std::path::Path) -> Result<std::fs::File> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // SAFETY: geteuid has no preconditions.
    let owner = unsafe { libc::geteuid() };
    let dir = p.parent().context("the lock has no folder")?;
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let d = std::fs::symlink_metadata(dir).with_context(|| format!("cannot read {}", dir.display()))?;
    if !d.is_dir() || d.uid() != owner || d.mode() & 0o002 != 0 || (d.mode() & 0o020 != 0 && d.gid() != 0) {
        anyhow::bail!("{} must be a folder that only root can write to, for the refresh lock", dir.display());
    }
    let file = match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(p)
            .with_context(|| format!("cannot open {}", p.display()))?,
        Err(e) => return Err(e).with_context(|| format!("cannot create {}", p.display())),
    };
    let m = file.metadata().with_context(|| format!("cannot read {}", p.display()))?;
    if !m.is_file() || m.uid() != owner || m.mode() & 0o077 != 0 {
        anyhow::bail!("{} must be a file only root can open (mode 0600); remove it and try again", p.display());
    }
    Ok(file)
}

/// Opens [`OLD_LOCK`] (made 0600 when missing, so an older lgp started later
/// still sees this one's lock), and takes away the read bits an older lgp gave
/// it, so no user opens it from now on. `None` when it is not a regular file.
fn open_old_lock(p: &std::path::Path) -> Result<Option<std::fs::File>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = match std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p)
    {
        Ok(f) => f,
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("cannot open {}", p.display())),
    };
    let m = file.metadata().with_context(|| format!("cannot read {}", p.display()))?;
    if !m.is_file() {
        return Ok(None);
    }
    if m.permissions().mode() & 0o077 != 0 {
        file.set_permissions(std::fs::Permissions::from_mode(0o600)).with_context(|| format!("cannot set the mode of {}", p.display()))?;
    }
    Ok(Some(file))
}

/// Who holds the flock on [`OLD_LOCK`], as `/proc/locks` lists it.
#[derive(Debug, PartialEq)]
enum OldHolder {
    /// An older lgp running as root ([`is_root_lgp`]), waited for.
    Lgp(u32),
    /// Only other processes: a user's (or a set-uid program a user started
    /// while holding it), a current lgp's, this one's; ignored.
    Other,
    /// No holder listed.
    Unlisted,
}

fn old_lock_holder(file: &std::fs::File) -> OldHolder {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = file.metadata() else { return OldHolder::Unlisted };
    #[cfg(test)]
    let locks = LOCK_TEST.with(|t| t.borrow().proc_locks.clone()).map_or_else(|| std::fs::read_to_string("/proc/locks"), Ok);
    #[cfg(not(test))]
    let locks = std::fs::read_to_string("/proc/locks");
    let Ok(locks) = locks else { return OldHolder::Unlisted };
    let holders = flock_holders(&locks, dev_major(m.dev()), dev_minor(m.dev()), m.ino());
    if holders.is_empty() {
        return OldHolder::Unlisted;
    }
    holders.into_iter().find(|pid| is_root_lgp(*pid)).map_or(OldHolder::Other, OldHolder::Lgp)
}

/// Whether process `pid` is an older lgp running as root. Its euid is root's
/// (a set-uid program started by a user has it too), its program is lgp's
/// (`/usr/sbin/lgp` or this one's), and it is an older build: replaced since
/// it started (`/proc/<pid>/exe` reads `<path> (deleted)`), or another file
/// than this program's. Only this program's file proves a holder current: run
/// from a tarball, this lgp may be newer than `/usr/sbin/lgp`. A current lgp
/// never holds the old lock while this one holds [`LOCK`], so a holder that is
/// one (a dead locker's pid reused, this process itself) is not waited for.
/// lgp is not set-uid, so a user cannot pass all of these.
fn is_root_lgp(pid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    #[allow(unused_mut)]
    // SAFETY: geteuid has no preconditions.
    let mut root = unsafe { libc::geteuid() };
    #[allow(unused_mut)]
    let mut current = std::path::PathBuf::from("/proc/self/exe");
    #[allow(unused_mut)]
    let mut installed = std::path::PathBuf::from(crate::config::INSTALLED_BINARY);
    #[cfg(test)]
    LOCK_TEST.with(|t| {
        let t = t.borrow();
        root = t.root.unwrap_or(root);
        if let Some(c) = &t.current {
            current.clone_from(c);
        }
        if let Some(i) = &t.installed {
            installed.clone_from(i);
        }
    });
    let mut programs = vec![installed];
    programs.extend(std::fs::read_link("/proc/self/exe").ok().map(|p| program_of(&p)));
    if pid == std::process::id() || euid_of(pid) != Some(root) {
        return false;
    }
    let exe = format!("/proc/{pid}/exe");
    let Ok(link) = std::fs::read_link(&exe) else { return false };
    if !programs.contains(&program_of(&link)) {
        return false;
    }
    if link.as_os_str().as_encoded_bytes().ends_with(b" (deleted)") {
        return true;
    }
    let Ok(theirs) = std::fs::metadata(&exe).map(id) else { return false };
    std::fs::metadata(&current).map(id).ok() != Some(theirs)
}

/// A `/proc/<pid>/exe` link's program, without the ` (deleted)` the kernel adds
/// once the file was replaced.
fn program_of(exe: &std::path::Path) -> std::path::PathBuf {
    let s = exe.as_os_str().as_encoded_bytes();
    let s = s.strip_suffix(b" (deleted)").unwrap_or(s);
    // SAFETY: a prefix of an OsStr's bytes cut before an ASCII suffix is still valid.
    std::path::PathBuf::from(unsafe { std::ffi::OsStr::from_encoded_bytes_unchecked(s) })
}

#[cfg(test)]
#[derive(Default)]
struct LockTest {
    /// The euid a root lgp holder must have (default: the test's own).
    root: Option<u32>,
    /// The installed lgp's program (default: `/usr/sbin/lgp`).
    installed: Option<std::path::PathBuf>,
    /// The file of the current lgp (default: the test binary's).
    current: Option<std::path::PathBuf>,
    /// `/proc/locks` as read (default: the real one).
    proc_locks: Option<String>,
}

#[cfg(test)]
thread_local! {
    static LOCK_TEST: std::cell::RefCell<LockTest> = std::cell::RefCell::default();
}

/// The pids holding a flock on inode `ino` of device `major:minor`, from `/proc/locks`
/// (`1: FLOCK  ADVISORY  WRITE 1234 08:01:5678 0 EOF`; waiters, `->`, are not holders).
fn flock_holders(locks: &str, major: u64, minor: u64, ino: u64) -> Vec<u32> {
    let id = format!("{major:02x}:{minor:02x}:{ino}");
    locks
        .lines()
        .filter(|l| !l.contains("->"))
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.get(1) == Some(&"FLOCK") && f.get(5) == Some(&id.as_str())).then(|| f.get(4)?.parse().ok()).flatten()
        })
        .collect()
}

/// glibc's `major()`.
fn dev_major(dev: u64) -> u64 {
    ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)
}

/// glibc's `minor()`.
fn dev_minor(dev: u64) -> u64 {
    (dev & 0xff) | ((dev >> 12) & 0xffff_ff00)
}

/// The effective uid of process `pid`, from `/proc/<pid>/status`.
fn euid_of(pid: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|l| l.strip_prefix("Uid:"))?.split_whitespace().nth(1)?.parse().ok()
}

/// Deletes the cached GPOs (`/var/cache/lgp/gpo/<GUID>`) that no stored RSOP refers
/// to, applied or denied, so the cache does not keep every GPO ever downloaded.
/// Users' RSOPs count: their offline logons re-apply from the cache. Run under the
/// refresh lock; leaves the cache alone if an RSOP cannot be read. A copy an
/// interrupted download left aside is put back when it is the only one of a GPO in
/// use (a user's, whose own refresh may be far off). Returns the GUIDs removed.
pub fn prune_gpo_cache(sys: &Sys) -> Vec<String> {
    if sys.dry_run {
        return Vec::new();
    }
    let rsops = match rsop::load_all(sys) {
        Ok(r) => r,
        Err(e) => {
            log::warn!("not pruning the GPO cache: {e:#}");
            return Vec::new();
        }
    };
    let in_use: HashSet<String> =
        rsops.iter().flat_map(|r| r.applied.iter().map(|a| &a.guid).chain(r.denied.iter().map(|d| &d.guid))).map(|g| g.to_ascii_lowercase()).collect();
    let Ok(entries) = std::fs::read_dir(sys.path(format!("{CACHE_DIR}/gpo"))) else { return Vec::new() };
    let mut removed = Vec::new();
    for entry in entries.flatten() {
        let guid = entry.file_name().to_string_lossy().into_owned();
        if in_use.contains(&guid.to_ascii_lowercase()) || !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        // Not put back (which cached_dir warns of): still that GPO's only copy.
        if aside_of(&guid).is_some_and(|g| in_use.contains(&g.to_ascii_lowercase()) && (!cached_dir(sys, g).exists() || !entry.path().exists())) {
            continue;
        }
        match std::fs::remove_dir_all(entry.path()) {
            Ok(()) => {
                log::info!("removed cached GPO {guid}: no longer applies to the computer or any user");
                removed.push(guid);
            }
            Err(e) => log::warn!("cannot remove cached GPO {}: {e}", entry.path().display()),
        }
    }
    removed
}

fn dedupe_keep_last(list: Vec<AppliedGpo>) -> Vec<AppliedGpo> {
    let mut seen = HashSet::new();
    let mut out: Vec<AppliedGpo> = list.into_iter().rev().filter(|a| seen.insert(a.guid.clone())).collect();
    out.reverse();
    out
}

fn native_settings(defs: &Definitions, reg: &PolicyRegistry, scope: Scope) -> NativeSettings {
    let dw = |k: &str, v: &str| reg.get(k, v).and_then(|s| s.value.as_u32());
    let mut n = NativeSettings {
        refresh_minutes: dw(SYSTEM_POLICIES, "GroupPolicyRefreshTime"),
        refresh_offset_minutes: dw(SYSTEM_POLICIES, "GroupPolicyRefreshTimeOffset"),
        background_refresh_disabled: dw(SYSTEM_POLICIES_LEGACY, "DisableBkGndGroupPolicy") == Some(1),
        loopback_mode: dw(SYSTEM_POLICIES, "UserPolicyMode").filter(|m| *m == 1 || *m == 2),
        ..Default::default()
    };
    if scope == Scope::Machine {
        let p = Settings::new(defs, reg).policy("UserPolicyRefresh");
        if p.enabled() {
            n.user_refresh_minutes = Some(p.decimal("IntervalMinutes"));
            n.user_refresh_offset_minutes = Some(p.decimal("OffsetMinutes"));
        }
        n.user_refresh_disabled = p.disabled();
        // Computer-only: GPTransferRate_2's WWAN box, and the CSE_* policies,
        // which on Windows also govern each extension's user half.
        n.slow_link_wwan = dw(SYSTEM_POLICIES, "SlowLinkDefaultFor3G") == Some(1);
        let mut allowed: Vec<String> = cse::all()
            .iter()
            .filter_map(|c| match c.slow_link() {
                SlowLink::Skip(guid) => Some(guid.to_ascii_lowercase()),
                SlowLink::Process => None,
            })
            .filter(|guid| dw(&format!(r"{EXTENSION_POLICIES}\{guid}"), "NoSlowLink") == Some(0))
            .collect();
        allowed.sort();
        allowed.dedup();
        n.slow_link_allowed = allowed;
        let watch = Settings::new(defs, reg).policy("ChangeWatch");
        if watch.enabled() {
            n.change_watch_minutes = Some(watch.decimal("IntervalMinutes"));
        }
        n.change_watch_disabled = watch.disabled();
    }
    n
}

/// "Configure Group Policy slow link detection" (GPTransferRate_2 for the
/// computer, GPTransferRate_1 for users): kbps, 0 = never slow.
fn slow_link_threshold(reg: &PolicyRegistry) -> u32 {
    reg.get(SYSTEM_POLICIES, "GroupPolicyMinTransferRate").and_then(|s| s.value.as_u32()).unwrap_or(link::DEFAULT_THRESHOLD_KBPS)
}

/// The one rule for slow links: why `cse` is not run this refresh, or `None`
/// to run it. Only extensions that wait for a fast link are skipped, unless the
/// computer's policy allows their Windows extension across a slow link.
/// `computer` holds the computer's settings (the last computer refresh's, on a
/// user refresh).
pub fn slow_link_skips(cse: &dyn Cse, link: &LinkInfo, computer: &NativeSettings) -> Option<String> {
    let SlowLink::Skip(guid) = cse.slow_link() else { return None };
    if !link.slow || computer.slow_link_allowed.contains(&guid.to_ascii_lowercase()) {
        return None;
    }
    Some(format!("skipped: slow link ({})", link.why_slow()))
}

impl<'a> Engine<'a> {
    pub fn new(sys: &'a Sys, cfg: Option<&'a Config>) -> Self {
        Engine { sys, cfg, distro: Distro::detect(sys), defs: Definitions::builtin(), logon: None, yield_to: None }
    }

    fn should_yield(&self) -> bool {
        self.yield_to.is_some_and(|f| f())
    }

    /// One complete policy refresh for `principal`. `source` is `None` when
    /// the domain is unreachable (`errors` then says why); cached GPOs are used,
    /// and the RSOP keeps the watch fingerprint of the last online read, and when.
    /// What the source took in its stride (a cached GPO copy applied because
    /// SYSVOL did not answer) joins `errors`, so the RSOP shows it. A saved
    /// result this lgp cannot read fails it before anything changes where this
    /// refresh would build on it (see `saved_result`).
    pub fn refresh(&self, source: Option<&dyn PolicySource>, principal: &Principal, user: Option<&UserInfo>, errors: Vec<String>) -> Result<Rsop> {
        let scope = match principal {
            Principal::Machine => Scope::Machine,
            Principal::User { .. } => Scope::User,
        };
        let key = rsop::key_for(principal);
        let previous = self.saved_result(&key);
        // A user refresh builds on the computer's last result: without it, it
        // would apply the user's GPOs without loopback processing, judge the link
        // without the computer's settings and target no computer.
        let machine = match scope {
            Scope::Machine => None,
            Scope::User => self.saved_result("machine").context(
                "the computer's last result, which a user refresh builds on (loopback processing, slow link settings, \
                 the computer for item-level targeting), cannot be read; nothing was changed. A computer refresh with \
                 the domain reachable (`sudo lgp update`) replaces it",
            )?,
        };
        let mut errors = errors;
        let online = source.and_then(|src| match self.gather_online(src, principal, scope, machine.as_ref().and_then(|m| m.native.loopback_mode)) {
            Ok(g) => Some(g),
            Err(e) => {
                log::error!("cannot read policy from the domain: {e:#}");
                errors.push(format!("{e:#}"));
                None
            }
        });
        // Offline, the GPOs to apply again are the ones the last result lists:
        // one this lgp cannot read is not taken for none, which would undo them.
        // Online it is replaced (a cache).
        let previous = match previous {
            Ok(p) => p,
            Err(e) if online.is_none() => {
                let why = if errors.is_empty() { String::new() } else { format!(" ({})", errors.join("; ")) };
                return Err(e.context(format!(
                    "the domain cannot be read{why}, and the GPOs to apply again from the cache are listed in a result \
                     this lgp cannot read; nothing was changed. A refresh with the domain reachable replaces it"
                )));
            }
            Err(_) => None,
        };
        let gathered = match online {
            Some(g) => g,
            None => self.gather_cached(previous.as_ref(), &mut errors),
        };
        if let Some(src) = source {
            errors.extend(src.take_warnings());
        }

        let (reg, has_local) = self.merge(scope, &gathered.dirs, &mut errors);
        let directory = if gathered.online { source.and_then(|s| s.directory()) } else { None };
        let target = self.target(principal, &gathered, machine.as_ref());
        if self.should_yield() {
            return Err(Yielded.into());
        }
        let native = native_settings(self.defs, &reg, scope);
        let computer = match scope {
            Scope::Machine => native.clone(),
            Scope::User => machine.map(|m| m.native).unwrap_or_default(),
        };
        let link = gathered.online.then(|| self.measure_link(gathered.dc.as_deref(), &reg, &computer));
        let mut state = State::load(self.sys)?;
        let (results, stopped) = self.run_cses(scope, &reg, &mut state, directory, &gathered.dirs, (user, &target, link.as_ref().map(|l| (l, &computer))));
        state.save(self.sys)?;
        if stopped {
            return Err(Yielded.into());
        }

        let mut applied = gathered.resolution.applied.clone();
        if has_local {
            applied.insert(0, AppliedGpo { guid: "Local".into(), name: "Local Group Policy".into(), som: "Local".into(), enforced: false, version: 0 });
        }
        let principal_name = match principal {
            Principal::Machine => self.cfg.map(|c| c.computer_account.clone()).unwrap_or_else(|| "local".into()),
            Principal::User { name, .. } => name.clone(),
        };
        // Offline: the last online read's, so that the watch still sees a
        // change made while the domain was away, and nothing else.
        let time = chrono::Local::now().format("%Y-%m-%d %H:%M:%S %:z").to_string();
        let (watch_fingerprint, watch_user_ticket, watch_read_at) = match gathered.fingerprint {
            Some(fp) => (Some(fp), gathered.user_ticket, Some(time.clone())),
            None => previous.as_ref().map(|p| (p.watch_fingerprint.clone(), p.watch_user_ticket, Some(p.watch_read().to_owned()))).unwrap_or_default(),
        };
        let rsop = Rsop {
            schema_version: rsop::SchemaVersion,
            scope,
            principal: principal_name,
            principal_dn: gathered.dn,
            principal_sid: gathered.sid.as_ref().map(Sid::to_string),
            sids: gathered.sids.iter().flatten().map(Sid::to_string).collect(),
            time,
            online: gathered.online,
            dc: gathered.dc,
            site: gathered.site,
            link,
            applied,
            denied: gathered.resolution.denied,
            extensions: results,
            settings: Settings::new(self.defs, &reg).summaries(scope),
            native,
            errors,
            dry_run: self.sys.dry_run,
            watch_fingerprint,
            watch_user_ticket,
            watch_read_at,
        };
        if !self.sys.dry_run {
            rsop::save(self.sys, &key, &rsop)?;
            // Only after an online refresh: offline, the cache is all there is.
            if scope == Scope::Machine && rsop.online {
                prune_gpo_cache(self.sys);
            }
        }
        Ok(rsop)
    }

    /// Runs every CSE of `scope` with no settings, undoing everything lgp did
    /// (what `lgp leave` runs, through [`Engine::revert`]).
    #[cfg(test)]
    pub fn revert_all(&self, scope: Scope, user: Option<&UserInfo>) -> Result<Vec<CseResult>> {
        Ok(self.revert(scope, user)?.0)
    }

    /// [`Engine::revert_all`], with the records an extension could not read (`lgp
    /// leave` keeps the state for them, whatever they hold).
    pub fn revert(&self, scope: Scope, user: Option<&UserInfo>) -> Result<(Vec<CseResult>, BTreeSet<String>)> {
        let reg = PolicyRegistry::new();
        let mut state = State::load(self.sys)?;
        // No link: leaving reverts everything, whatever the link.
        let (results, _) = self.run_cses(scope, &reg, &mut state, None, &[], (user, &Target { leaving: true, ..Default::default() }, None));
        state.save(self.sys)?;
        Ok((results, std::mem::take(&mut state.unreadable)))
    }

    /// The link to the DC, once per online refresh, judged by this refresh's
    /// threshold and the computer's WWAN setting.
    fn measure_link(&self, dc: Option<&str>, reg: &PolicyRegistry, computer: &NativeSettings) -> LinkInfo {
        let measured = dc.map(|dc| link::measure(self.sys, dc)).unwrap_or_default();
        let info = link::assess(measured, slow_link_threshold(reg), computer.slow_link_wwan);
        log::info!(
            "link to the domain controller: {} kbps via {} ({}; threshold {} kbps)",
            info.kbps.map_or("unknown".into(), |k| k.to_string()),
            info.device.as_deref().unwrap_or("an unknown device"),
            if info.slow { "slow" } else { "fast" },
            info.threshold_kbps
        );
        info
    }

    /// What item-level targeting sees: the principal from this refresh, and for a
    /// user refresh the computer from the last computer refresh (`machine`).
    fn target(&self, principal: &Principal, g: &Gathered, machine: Option<&Rsop>) -> Target {
        let me = |name: String| Identity { name, dn: g.dn.clone(), sid: g.sid.clone(), sids: g.sids.clone() };
        let computer_account = self.cfg.map(|c| c.computer_account.clone()).unwrap_or_default();
        match principal {
            Principal::Machine => Target { computer: me(computer_account), user: None, site: g.site.clone(), offline: !g.online, logon: None, leaving: false },
            Principal::User { name, .. } => {
                let computer = Identity {
                    name: computer_account,
                    dn: machine.and_then(|m| m.principal_dn.clone()),
                    sid: machine.and_then(|m| m.principal_sid.as_deref()?.parse().ok()),
                    sids: machine.filter(|m| !m.sids.is_empty()).map(|m| m.sids.iter().filter_map(|s| s.parse().ok()).collect()),
                };
                Target {
                    computer,
                    user: Some(me(Principal::sam_account_name(name).to_owned())),
                    site: g.site.clone(),
                    offline: !g.online,
                    logon: self.logon.clone(),
                    leaving: false,
                }
            }
        }
    }

    fn run_cses(
        &self,
        scope: Scope,
        reg: &PolicyRegistry,
        state: &mut State,
        directory: Option<&dyn crate::source::Directory>,
        dirs: &[GpoDir],
        (user, target, link): (Option<&UserInfo>, &Target, Option<(&LinkInfo, &NativeSettings)>),
    ) -> (Vec<CseResult>, bool) {
        let settings = Settings::new(self.defs, reg);
        let mut results = Vec::new();
        for (i, c) in cse::all().into_iter().filter(|c| c.scope() == scope).enumerate() {
            if i > 0 && self.should_yield() {
                return (results, true);
            }
            // Like Windows, a skipped extension is not called at all: what it
            // applied before stays, and so does its state.
            if let Some(why) = link.and_then(|(l, computer)| slow_link_skips(c.as_ref(), l, computer)) {
                log::info!("{}: {why}", c.name());
                results.push(CseResult {
                    id: c.id().into(),
                    name: c.name().into(),
                    status: CseStatus::NotApplicable,
                    changes: Vec::new(),
                    warnings: Vec::new(),
                    detail: Some(why),
                    items: Vec::new(),
                });
                continue;
            }
            let owner = match (scope, user) {
                (Scope::User, Some(u)) => format!("{}:{}", c.id(), u.name),
                _ => c.id().to_owned(),
            };
            let ctx = CseCtx {
                sys: self.sys,
                settings,
                state: &mut *state,
                distro: &self.distro,
                cfg: self.cfg,
                directory,
                gpo_dirs: dirs,
                user,
                target,
                changes: Vec::new(),
                warnings: Vec::new(),
                items: Vec::new(),
                owner,
            };
            results.push(cse::run(c.as_ref(), ctx));
        }
        (results, false)
    }

    /// `loopback`: the computer's loopback processing mode, for a user.
    fn gather_online(&self, src: &dyn PolicySource, principal: &Principal, scope: Scope, loopback: Option<u32>) -> Result<Gathered> {
        let snap = src.snapshot(principal)?;
        let facts = self.distro.wmi_facts(self.sys);
        let cache: RefCell<HashMap<String, Result<(), String>>> = RefCell::new(HashMap::new());
        let wmi_check = |g: &Gpo| -> Result<(), String> {
            let Some(reference) = &g.wmi_filter else { return Ok(()) };
            if let Some(v) = cache.borrow().get(reference) {
                return v.clone();
            }
            let v = match src.wmi_filter(reference) {
                // A link to a deleted filter object is stale, not a decision to deny,
                // so the GPO applies (Windows' own behaviour here is unverified).
                Ok(None) => Ok(()),
                // A filter that does not parse denies the GPO, like a query error (fail closed).
                Ok(Some((name, parm2))) => match wmi::parse_parm2(&parm2).and_then(|queries| wmi::evaluate(&queries, &facts)) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(format!("\"{name}\" evaluated to false")),
                    Err(e) => Err(format!("\"{name}\": {e}")),
                },
                Err(e) => Err(format!("cannot read the WMI filter: {e:#}")),
            };
            cache.borrow_mut().insert(reference.clone(), v.clone());
            v
        };
        let mut resolution = resolve(&snap.soms, &snap.gpos, scope, &snap.sids, &wmi_check);
        let mut gpos = snap.gpos.clone();
        // From the snapshot this refresh applies, so that the watch compares
        // the directory with what is in effect.
        let mut fingerprint = crate::source::fingerprint(&snap.soms, &snap.gpos);

        if let Principal::User { .. } = principal {
            if let Some(mode) = loopback {
                // Loopback: the user sections of the GPOs that apply to the
                // computer, filtered with the user's token.
                let msnap = src.snapshot(&Principal::Machine)?;
                let mres = resolve(&msnap.soms, &msnap.gpos, Scope::User, &snap.sids, &wmi_check);
                fingerprint = crate::source::with_loopback(&fingerprint, &crate::source::fingerprint(&msnap.soms, &msnap.gpos));
                gpos.extend(msnap.gpos);
                resolution = if mode == 2 {
                    mres
                } else {
                    let mut denied = resolution.denied;
                    denied.extend(mres.denied);
                    Resolution { applied: dedupe_keep_last(resolution.applied.into_iter().chain(mres.applied).collect()), denied }
                };
            }
        }

        let mut dirs = Vec::new();
        for a in &resolution.applied {
            let g = gpos.get(&a.guid).context("resolved GPO is missing")?;
            dirs.push(GpoDir { applied: a.clone(), dir: src.fetch_gpo(g)? });
        }
        Ok(Gathered {
            online: true,
            dc: Some(snap.dc),
            site: snap.site,
            dn: Some(snap.principal_dn),
            sid: snap.principal_sid,
            sids: Some(snap.sids),
            resolution,
            dirs,
            fingerprint: Some(fingerprint),
            user_ticket: matches!(principal, Principal::User { ccache: Some(_), .. }),
        })
    }

    /// The result saved under `key`, for a refresh to build on: `None` when there
    /// is none. One this lgp cannot read (damaged, or a [`rsop::NewerResult`]) is
    /// an error on a joined computer, which the caller decides on; on one not
    /// joined (`lgp leave` removed the results, and there is no domain to have
    /// cached GPOs from) it is none, and replaced.
    fn saved_result(&self, key: &str) -> Result<Option<Rsop>> {
        match rsop::load(self.sys, key) {
            Err(_) if self.cfg.is_none() => Ok(None),
            r => r,
        }
    }

    /// Offline: re-apply the GPOs of the last successful refresh from the cache.
    fn gather_cached(&self, previous: Option<&Rsop>, errors: &mut Vec<String>) -> Gathered {
        let mut g = Gathered {
            online: false,
            dc: None,
            site: None,
            dn: None,
            sid: None,
            sids: None,
            resolution: Resolution::default(),
            dirs: Vec::new(),
            fingerprint: None,
            user_ticket: false,
        };
        let Some(prev) = previous else { return g };
        g.dc = prev.dc.clone();
        g.site = prev.site.clone();
        g.dn = prev.principal_dn.clone();
        g.sid = prev.principal_sid.as_deref().and_then(|s| s.parse().ok());
        g.sids = (!prev.sids.is_empty()).then(|| prev.sids.iter().filter_map(|s| s.parse().ok()).collect());
        g.resolution.denied = prev.denied.clone();
        for a in prev.applied.iter().filter(|a| a.guid != "Local") {
            let dir = cached_dir(self.sys, &a.guid);
            let cached = std::fs::read_to_string(dir.join(".lgp-version")).ok();
            if cached.as_deref().map(str::trim) == Some(a.version.to_string().as_str()) {
                g.resolution.applied.push(a.clone());
                g.dirs.push(GpoDir { applied: a.clone(), dir });
            } else {
                errors.push(format!("no cached copy of GPO {} ({}); its settings are not applied", a.name, a.guid));
            }
        }
        g
    }

    /// Builds the policy registry: Local Group Policy first, then each GPO.
    fn merge(&self, scope: Scope, dirs: &[GpoDir], errors: &mut Vec<String>) -> (PolicyRegistry, bool) {
        let mut reg = PolicyRegistry::new();
        let mut has_local = false;
        let local = format!("{LOCAL_POLICY_DIR}/{}/Registry.pol", scope.folder());
        match self.sys.read_opt(&local) {
            Ok(Some(bytes)) => match regpol::parse(&bytes) {
                Ok(entries) => {
                    reg.apply(&entries, &Source::new("Local", "Local Group Policy"));
                    has_local = true;
                }
                Err(e) => errors.push(format!("{local}: {e}")),
            },
            Ok(None) => {}
            Err(e) => errors.push(format!("{e:#}")),
        }
        for gd in dirs {
            let Some(path) = find_case_insensitive(&gd.dir, &format!("{}/Registry.pol", scope.folder())) else { continue };
            match std::fs::read(&path).map_err(anyhow::Error::from).and_then(|b| regpol::parse(&b).map_err(anyhow::Error::from)) {
                Ok(entries) => reg.apply(&entries, &Source::new(&gd.applied.guid, &gd.applied.name)),
                Err(e) => errors.push(format!("GPO {}: cannot read {}: {e:#}", gd.applied.name, path.display())),
            }
        }
        (reg, has_local)
    }
}

#[cfg(test)]
mod slow_link_tests;

#[cfg(test)]
mod state_version_tests;

#[cfg(test)]
mod newer_result_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::testing::Fixture;
    use crate::source::Snapshot;
    use crate::sys::testing;
    use lgp_core::gplink::GpLink;
    use lgp_core::regpol::{PolEntry, RegValue};
    use lgp_core::resolve::{DenyReason, Som, SomKind};
    use lgp_core::sid::{Sid, AUTHENTICATED_USERS};

    /// harden-root-writes AC2: the refresh lock was made 0644 (the umask's), so
    /// any user could open it read-only, flock it, and hold every refresh off
    /// (run in WSL: `nobody` held it, root's `lgp update` waited past its timeout).
    #[test]
    fn the_refresh_lock_is_root_only() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let (_d, sys, _) = testing::sys();
        let mode = |p: &str| std::fs::metadata(sys.path(p)).unwrap().permissions().mode() & 0o777;
        let ino = |p: &str| std::fs::metadata(sys.path(p)).unwrap().ino();
        drop(lock(&sys).unwrap());
        assert_eq!((mode(LOCK), mode(OLD_LOCK)), (0o600, 0o600));
        let first = ino(LOCK);

        // Two refreshes of this lgp share one lock file, which is never replaced
        // (review of de67f9b: replacing it let two processes lock two files).
        let held = lock_within(&sys, Some(std::time::Duration::from_secs(1))).unwrap();
        assert!(lock_within(&sys, Some(std::time::Duration::from_millis(300))).unwrap_err().to_string().contains("still running"));
        drop(held);
        drop(lock_within(&sys, Some(std::time::Duration::from_secs(1))).unwrap());
        assert_eq!(ino(LOCK), first);

        // Holders of the old lock are played by util-linux's flock (another
        // process; this one is never waited for). `outcome` is what a refresh
        // does with `set` applied: `Some(held old lock)` or `None` if it waited
        // until its timeout.
        let outcome = |set: &dyn Fn(&mut LockTest)| {
            LOCK_TEST.with(|t| set(&mut t.borrow_mut()));
            let start = std::time::Instant::now();
            let held = lock_within(&sys, Some(std::time::Duration::from_millis(1500)));
            LOCK_TEST.with(|t| *t.borrow_mut() = LockTest::default());
            (held.ok().map(|h| h._old.is_some()), start.elapsed())
        };
        std::fs::set_permissions(sys.path(OLD_LOCK), std::fs::Permissions::from_mode(0o644)).unwrap();
        let mut holder = std::process::Command::new("flock")
            .args(["-x", "-o"])
            .arg(sys.path(OLD_LOCK))
            .args(["sleep", "30"])
            // The orphaned sleep must not keep the test's output open.
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("util-linux flock");
        let probe = std::fs::File::open(sys.path(OLD_LOCK)).unwrap();
        let t0 = std::time::Instant::now();
        while flock(&probe, libc::LOCK_EX | libc::LOCK_NB).unwrap() {
            flock(&probe, libc::LOCK_UN).unwrap();
            assert!(t0.elapsed() < std::time::Duration::from_secs(5), "flock never took the lock");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let program = program_of(&std::fs::read_link(format!("/proc/{}/exe", holder.id())).unwrap());
        // SAFETY: geteuid has no preconditions.
        let me = unsafe { libc::geteuid() };
        // The holder plays the installed lgp; this test, run from another path,
        // a newer one (`./lgp update` from a tarball).
        let results = [
            // An older lgp (its daemon during an upgrade): the installed
            // program, not this one's file. Waited for, though installed.
            outcome(&|t| t.installed = Some(program.clone())),
            // A current lgp (a dead locker's pid reused): never holds the old lock while this one holds the new.
            outcome(&|t| (t.installed, t.current) = (Some(program.clone()), Some(program.clone()))),
            // A user's process (opened before the upgrade).
            outcome(&|t| (t.installed, t.root) = (Some(program.clone()), Some(me.wrapping_add(1)))),
            // A set-uid program a user started: root's euid, not lgp's program.
            outcome(&|_| {}),
            // Busy but no holder listed (the locker exited and its child kept
            // the descriptor, or another pid namespace): after two checks.
            outcome(&|t| t.proc_locks = Some(String::new())),
        ];
        holder.kill().unwrap();
        holder.wait().unwrap();
        assert_eq!(results.iter().map(|r| r.0).collect::<Vec<_>>(), [None, Some(false), Some(false), Some(false), Some(false)]);
        assert!(results[4].1 >= std::time::Duration::from_millis(200), "{results:?}");
        assert_eq!(mode(OLD_LOCK), 0o600, "the read bits an older lgp gave it are taken away");

        // Nor this process itself, though it runs lgp's program (a reused pid),
        // also were its file not the current one's.
        assert!(flock(&probe, libc::LOCK_EX | libc::LOCK_NB).unwrap());
        assert_eq!(outcome(&|_| {}).0, Some(false));
        assert_eq!(outcome(&|t| t.current = Some("/nonexistent".into())).0, Some(false));
        drop(probe);
        assert_eq!(outcome(&|_| {}).0, Some(true));
        assert_eq!(ino(LOCK), first);
    }

    /// `/proc/locks` lines: holders of a flock on the inode, not its waiters nor
    /// POSIX locks; device numbers split as glibc does, minors past 255 too.
    #[test]
    fn flock_holders_are_read_from_proc_locks() {
        let locks = "1: FLOCK  ADVISORY  WRITE 1234 08:01:5678 0 EOF\n1: -> FLOCK  ADVISORY  WRITE 99 08:01:5678 0 EOF\n2: POSIX  ADVISORY  WRITE 7 08:01:5678 0 EOF\n3: FLOCK  ADVISORY  WRITE 55 08:01:9999 0 EOF\n4: FLOCK  ADVISORY  WRITE 66 103:02:5678 0 EOF\n";
        assert_eq!(flock_holders(locks, 8, 1, 5678), [1234]);
        assert_eq!(flock_holders(locks, 0x103, 2, 5678), [66]);
        assert!(flock_holders(locks, 8, 1, 1).is_empty());
        for (major, minor) in [(8, 1), (259, 70_000), (0x12345, 0x123456)] {
            let dev = libc::makedev(major, minor);
            assert_eq!((dev_major(dev), dev_minor(dev)), (u64::from(major), u64::from(minor)));
        }
        // An older lgp's program after an upgrade replaced it.
        assert_eq!(program_of(std::path::Path::new("/usr/sbin/lgp (deleted)")), std::path::PathBuf::from("/usr/sbin/lgp"));
        assert_eq!(program_of(std::path::Path::new("/usr/sbin/lgp")), std::path::PathBuf::from("/usr/sbin/lgp"));
    }

    fn fixture<'a>(sys: &'a Sys, snap: Snapshot, wmi: HashMap<String, (String, String)>, fail: bool) -> Fixture<'a> {
        Fixture { wmi, fail, ..Fixture::new(sys, snap) }
    }

    pub(super) fn add_gpo(sys: &Sys, snap: &mut Snapshot, name: &str, wmi: Option<&str>, entries: &[PolEntry]) -> GpLink {
        let guid = format!("{{{}}}", name.to_ascii_uppercase().replace(' ', "-"));
        let dir = sys.path(gpo_cache_dir(&guid));
        std::fs::create_dir_all(dir.join("Machine")).unwrap();
        std::fs::write(dir.join("Machine/Registry.pol"), regpol::write(entries)).unwrap();
        std::fs::write(dir.join(".lgp-version"), "1").unwrap();
        snap.gpos
            .insert(guid.clone(), Gpo { guid: guid.clone(), display_name: name.into(), version: 1, wmi_filter: wmi.map(str::to_owned), ..Default::default() });
        GpLink { gpo_dn: format!("cn={guid},cn=policies"), guid, options: 0 }
    }

    pub(super) fn motd(text: &str) -> Vec<PolEntry> {
        let d = Definitions::builtin();
        let p = d.policy("Motd").unwrap();
        let k = d.policy_key(p);
        vec![PolEntry::new(&k, "Motd", &RegValue::Dword(1)), PolEntry::new(&k, "Motd_Text", &RegValue::MultiString(vec![text.into()]))]
    }

    /// A background refresh lets a waiting logon go first: before it applies
    /// anything, or between extensions; the previous RSOP stays.
    #[test]
    fn a_background_refresh_yields_to_a_logon() {
        let (_d, sys, _fake) = testing::sys();
        let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
        let link = add_gpo(&sys, &mut snap, "Base", None, &motd("hello"));
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link], block_inheritance: false }];
        let src = fixture(&sys, snap, HashMap::new(), false);
        let (always, never) = (|| true, || false);
        let asked = std::cell::Cell::new(0);
        let after_one = || {
            asked.set(asked.get() + 1);
            asked.get() > 2
        };
        let yielded = |e: anyhow::Error| e.downcast_ref::<Yielded>().is_some();

        let mut engine = Engine::new(&sys, None);
        engine.yield_to = Some(&always);
        assert!(yielded(engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap_err()));
        assert!(!sys.exists("/etc/motd") && rsop::load(&sys, "machine").unwrap().is_none());
        // Asked after gathering and before every extension but the first: a logon
        // comes while the second runs, and the third is not started.
        engine.yield_to = Some(&after_one);
        assert!(yielded(engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap_err()));
        assert_eq!(asked.get(), 3);
        assert!(rsop::load(&sys, "machine").unwrap().is_none());
        engine.yield_to = Some(&never);
        engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(sys.exists("/etc/motd") && rsop::load(&sys, "machine").unwrap().is_some());
    }

    /// "Set Group Policy refresh interval for users" (GroupPolicy.admx,
    /// GroupPolicyRefreshRateUser: class User, the System policies key):
    /// interval and offset both come from the user's GPOs and both count.
    #[test]
    fn the_windows_user_refresh_interval_and_offset() {
        let mut reg = PolicyRegistry::new();
        let entries = [
            PolEntry::new(SYSTEM_POLICIES, "GroupPolicyRefreshTime", &RegValue::Dword(20)),
            PolEntry::new(SYSTEM_POLICIES, "GroupPolicyRefreshTimeOffset", &RegValue::Dword(10)),
        ];
        reg.apply(&entries, &Source::new("{G}", "Staff"));
        let n = native_settings(Definitions::builtin(), &reg, Scope::User);
        assert_eq!((n.refresh_minutes, n.refresh_offset_minutes), (Some(20), Some(10)));
        let none = NativeSettings::default();
        assert_eq!(crate::daemon::user_delay(&none, Some(&n), 600), Some(30 * 60), "the whole offset");
        assert_eq!(crate::daemon::user_delay(&none, Some(&n), 601), Some(20 * 60));
        assert_eq!(crate::daemon::user_delay(&none, Some(&n), 300), Some(25 * 60));
    }

    /// Linux > Group Policy > "Refresh when Group Policy changes", and what
    /// `lgp result` says of it (AC4, AC8).
    #[test]
    fn the_change_watch_policy_and_its_result_line() {
        let (_d, sys, _fake) = testing::sys();
        let d = Definitions::builtin();
        let p = d.policy("ChangeWatch").unwrap();
        let k = d.policy_key(p);
        let shown = |entries: &[PolEntry]| {
            let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
            let link = add_gpo(&sys, &mut snap, "Linux Baseline", None, entries);
            snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link], block_inheritance: false }];
            let r = Engine::new(&sys, None).refresh(Some(&fixture(&sys, snap, HashMap::new(), false)), &Principal::Machine, None, vec![]).unwrap();
            let line = rsop::render(&r, false).lines().find(|l| l.contains("Change watch:")).map(str::to_owned);
            (r.native.change_watch(), line.unwrap_or_default())
        };
        assert_eq!(shown(&[]), (Some(5), "  Change watch:        every 5 minutes".into()), "not configured");
        let enabled = [PolEntry::new(&k, "ChangeWatch", &RegValue::Dword(1)), PolEntry::new(&k, "ChangeWatch_IntervalMinutes", &RegValue::Dword(15))];
        assert_eq!(shown(&enabled), (Some(15), "  Change watch:        every 15 minutes".into()));
        assert_eq!(shown(&[PolEntry::new(&k, "ChangeWatch", &RegValue::Dword(0))]), (None, "  Change watch:        off".into()), "disabled");
        let bg_off = [PolEntry::new(SYSTEM_POLICIES_LEGACY, "DisableBkGndGroupPolicy", &RegValue::Dword(1))];
        assert_eq!(shown(&bg_off), (None, "  Change watch:        off".into()), "background refresh turned off");
        // A user's result does not show it.
        let user = Rsop { scope: Scope::User, ..rsop::load(&sys, "machine").unwrap().unwrap() };
        assert!(!rsop::render(&user, false).contains("Change watch"));
    }

    /// Invoke-LgpUpdate.ps1 -Gpo writes `RefreshRequest` beside the Linux >
    /// Group Policy settings to raise the GPO's version: no setting reads it.
    #[test]
    fn the_refresh_request_value_is_no_setting() {
        let (_d, sys, _fake) = testing::sys();
        let d = Definitions::builtin();
        let key = d.policy_key(d.policy("ChangeWatch").unwrap());
        assert_eq!(key, r"Software\Policies\LinuxGP\GroupPolicy", "the key the script writes to");
        let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
        let link = add_gpo(&sys, &mut snap, "Linux Baseline", None, &[PolEntry::new(&key, "RefreshRequest", &RegValue::String("2026-12-10T09:30:00Z".into()))]);
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link], block_inheritance: false }];
        let r = Engine::new(&sys, None).refresh(Some(&fixture(&sys, snap, HashMap::new(), false)), &Principal::Machine, None, vec![]).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        assert!(r.settings.is_empty(), "{:?}", r.settings);
        assert!(r.extensions.iter().all(|x| x.status != crate::cse::CseStatus::Error && x.warnings.is_empty()), "{:?}", r.extensions);
        assert_eq!(r.native, NativeSettings::default());
    }

    /// A GPO's cached copy applied because SYSVOL did not answer is no clean
    /// refresh: why is in the RSOP's errors, which `lgp result` shows.
    #[test]
    fn a_cached_copy_applied_for_sysvol_is_in_the_refreshs_errors() {
        let (_d, sys, _fake) = testing::sys();
        let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
        let link = add_gpo(&sys, &mut snap, "Linux Baseline", None, &motd("hello"));
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link], block_inheritance: false }];
        let src = fixture(&sys, snap, HashMap::new(), false);
        let why = "cannot download GPO Linux Baseline from SYSVOL on dc1.corp.example.com: timed out; applying the cached copy";
        src.warnings.borrow_mut().push(why.into());
        let r = Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(r.online);
        assert_eq!(r.applied.len(), 1, "{:?}", r.applied);
        assert_eq!(r.errors, [why]);
        assert!(rsop::render(&r, false).contains(why), "{}", rsop::render(&r, false));
        let again = Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(again.errors.is_empty(), "taken once: {:?}", again.errors);
    }

    /// A user GPO's cached copy left aside by an interrupted download is not
    /// deleted by an online computer refresh, which prunes the cache without
    /// reading that GPO (#118): it is put back. One beside the GPO's folder, or
    /// of a GPO nobody uses, goes.
    #[test]
    fn a_computer_refresh_keeps_a_users_copy_left_aside() {
        let (_d, sys, _fake) = testing::sys();
        let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
        let base = add_gpo(&sys, &mut snap, "Linux Baseline", None, &motd("hello"));
        let staff = add_gpo(&sys, &mut snap, "Staff", None, &[]);
        let gone = add_gpo(&sys, &mut snap, "Gone", None, &[]);
        let som = |links| vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links, block_inheritance: false }];
        snap.gpos.get_mut(&staff.guid).unwrap().version = 1 << 16;
        std::fs::write(sys.path(gpo_cache_dir(&staff.guid)).join(".lgp-version"), (1 << 16).to_string()).unwrap();
        let users = Snapshot { soms: som(vec![staff.clone()]), ..snap.clone() };
        snap.soms = som(vec![base.clone()]);
        let mut src = fixture(&sys, snap, HashMap::new(), false);
        src.users.insert("jdoe".into(), users);
        let engine = Engine::new(&sys, None);
        let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let jdoe = Principal::User { name: "jdoe".into(), ccache: None };
        engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        std::fs::create_dir_all(sys.path(gpo_cache_dir(&staff.guid)).join("User")).unwrap();
        std::fs::write(sys.path(gpo_cache_dir(&staff.guid)).join(".lgp-version"), (1 << 16).to_string()).unwrap();
        assert_eq!(engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).unwrap().applied.len(), 1);

        let aside = |guid: &str| sys.path(format!("{CACHE_DIR}/gpo/.{guid}.old"));
        std::fs::rename(sys.path(gpo_cache_dir(&staff.guid)), aside(&staff.guid)).unwrap();
        for leftover in [&base.guid, &gone.guid] {
            std::fs::create_dir_all(aside(leftover)).unwrap();
        }
        engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(sys.path(gpo_cache_dir(&staff.guid)).join(".lgp-version").exists(), "the user's copy is put back");
        assert!(sys.path(gpo_cache_dir(&base.guid)).join(".lgp-version").exists());
        assert!([&staff.guid, &base.guid, &gone.guid].iter().all(|g| !aside(g).exists()), "nothing left aside");
        src.fail = true;
        let offline = engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).unwrap();
        assert_eq!((offline.online, offline.applied.len()), (false, 1), "{:?}", offline.errors);
    }

    /// lgp stopped mid-download, the GPO's cached copy left aside: an offline
    /// refresh puts it back and applies it.
    #[test]
    fn an_offline_refresh_applies_a_copy_left_aside() {
        let (_d, sys, _fake) = testing::sys();
        let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
        let link = add_gpo(&sys, &mut snap, "Linux Baseline", None, &motd("hello"));
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link.clone()], block_inheritance: false }];
        let online = Engine::new(&sys, None).refresh(Some(&fixture(&sys, snap, HashMap::new(), false)), &Principal::Machine, None, vec![]).unwrap();
        assert_eq!(online.applied.len(), 1);
        std::fs::rename(sys.path(gpo_cache_dir(&link.guid)), sys.path(format!("{}/gpo/.{}.old", crate::config::CACHE_DIR, link.guid))).unwrap();
        let offline = Engine::new(&sys, None).refresh(None, &Principal::Machine, None, vec!["the domain is away".into()]).unwrap();
        assert!(!offline.online);
        assert_eq!(offline.applied.len(), 1, "{:?}", offline.errors);
        assert_eq!(offline.errors, ["the domain is away"]);
    }

    /// The fingerprint a refresh saves is the one of what it read online; an
    /// offline refresh keeps the last one read online.
    #[test]
    fn the_refresh_saves_the_watch_fingerprint() {
        let (_d, sys, _fake) = testing::sys();
        let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
        let link = add_gpo(&sys, &mut snap, "Linux Baseline", None, &motd("hello"));
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link], block_inheritance: false }];
        let expected = crate::source::fingerprint(&snap.soms, &snap.gpos);
        let mut src = fixture(&sys, snap, HashMap::new(), false);
        let engine = Engine::new(&sys, None);
        assert_eq!(engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap().watch_fingerprint.as_deref(), Some(expected.as_str()));
        src.fail = true;
        let offline = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(!offline.online);
        assert_eq!(offline.watch_fingerprint.as_deref(), Some(expected.as_str()));
        assert_eq!(rsop::load(&sys, "machine").unwrap().unwrap().watch_fingerprint, Some(expected));
    }

    #[test]
    fn logon_pending_marks() {
        let (_d, sys, _fake) = testing::sys();
        assert!(!logon_pending(&sys));
        let mark = LogonPending::new(&sys).unwrap();
        assert!(logon_pending(&sys));
        drop(mark);
        assert!(!logon_pending(&sys));
        // One left by a logon that was killed: ignored after a minute.
        let old = sys.path(format!("{LOGON_PENDING_DIR}/99999"));
        std::fs::write(&old, b"").unwrap();
        assert!(logon_pending(&sys));
        let f = std::fs::File::options().write(true).open(&old).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(120)).unwrap();
        assert!(!logon_pending(&sys));
    }

    #[test]
    fn end_to_end_precedence_filtering_offline_and_revert() {
        let (_d, sys, _fake) = testing::sys();
        let mut snap = Snapshot {
            dc: "dc1.corp.example.com".into(),
            principal_dn: "CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com".into(),
            sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
            ..Default::default()
        };
        let dom = add_gpo(&sys, &mut snap, "Default Domain Policy", None, &motd("from domain"));
        let mut native = motd("from Linux Baseline");
        native.push(PolEntry::new(SYSTEM_POLICIES, "GroupPolicyRefreshTime", &RegValue::Dword(30)));
        let ou = add_gpo(&sys, &mut snap, "Linux Baseline", None, &native);
        let win = add_gpo(&sys, &mut snap, "Windows 11 Only", Some("[corp;{WIN};0]"), &motd("from Windows GPO"));
        snap.soms = vec![
            Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![dom], block_inheritance: false },
            Som { dn: "OU=Linux,DC=corp,DC=example,DC=com".into(), kind: SomKind::Ou, links: vec![win, ou], block_inheritance: false },
        ];
        let mut wmi = HashMap::new();
        wmi.insert(
            "[corp;{WIN};0]".to_string(),
            ("Windows 11".to_string(), r"1;3;10;57;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1;".to_string()),
        );
        let cfg = Config {
            domain: "corp.example.com".into(),
            realm: "CORP.EXAMPLE.COM".into(),
            computer_account: "LINUX01$".into(),
            keytab: "/etc/krb5.keytab".into(),
            domain_controller: None,
            site: None,
            sssd_domain: None,
            network_timeout_secs: 5,
        };
        let engine = Engine::new(&sys, Some(&cfg));
        let read_motd = || std::fs::read_to_string(sys.path("/etc/motd")).ok();

        let mut src = fixture(&sys, snap, wmi, false);
        let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        let names: Vec<_> = r.applied.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, vec!["Default Domain Policy", "Linux Baseline"]);
        assert!(matches!(r.denied[0].reason, DenyReason::WmiFilter(_)));
        assert_eq!(read_motd().as_deref(), Some("from Linux Baseline\n"));
        assert_eq!(r.native.refresh_minutes, Some(30));
        let motd_setting = r.settings.iter().find(|s| s.id == "Motd").unwrap();
        assert_eq!(motd_setting.winning_gpo, "Linux Baseline");
        assert!(rsop::render(&r, true).contains("Denied (WMI Filter)"));

        // Domain unreachable: cached GPOs keep being enforced.
        std::fs::write(sys.path("/etc/motd"), "tampered\n").unwrap();
        src.fail = true;
        let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(!r.online);
        assert_eq!(r.applied.len(), 2);
        assert_eq!(read_motd().as_deref(), Some("from Linux Baseline\n"));

        // GPOs unlinked: their settings are removed.
        src.fail = false;
        src.snap.soms.clear();
        let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert!(r.applied.is_empty());
        assert_eq!(read_motd(), None);

        // Local Group Policy applies with no domain at all.
        let local = format!("{LOCAL_POLICY_DIR}/Machine/Registry.pol");
        std::fs::create_dir_all(sys.path(&local).parent().unwrap()).unwrap();
        std::fs::write(sys.path(&local), regpol::write(&motd("local"))).unwrap();
        let r = engine.refresh(None, &Principal::Machine, None, vec![]).unwrap();
        assert_eq!(r.applied[0].name, "Local Group Policy");
        assert_eq!(read_motd().as_deref(), Some("local\n"));

        engine.revert_all(Scope::Machine, None).unwrap();
        assert_eq!(read_motd(), None);
    }

    /// A user refresh without the user's ticket (`lgp update --user`, the daemon's
    /// background refresh) applies the user's Administrative Templates, which
    /// `lgp result --user` lists, and reverts them when the GPO stops applying.
    #[test]
    fn user_templates_apply_show_in_the_users_result_and_revert() {
        let (_d, sys, _fake) = testing::sys();
        crate::sys::testing::install(&sys, "dconf");
        let d = Definitions::builtin();
        let mut snap = Snapshot {
            dc: "dc1.corp.example.com".into(),
            principal_dn: "CN=John Doe,OU=Staff,DC=corp,DC=example,DC=com".into(),
            sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
            ..Default::default()
        };
        // Computer half: the user refresh interval. User half: two user templates.
        let refresh = d.policy("UserPolicyRefresh").unwrap();
        let k = d.policy_key(refresh);
        let machine = [
            PolEntry::new(&k, "UserPolicyRefresh", &RegValue::Dword(1)),
            PolEntry::new(&k, "UserPolicyRefresh_IntervalMinutes", &RegValue::Dword(45)),
            PolEntry::new(&k, "UserPolicyRefresh_OffsetMinutes", &RegValue::Dword(5)),
        ];
        let link = add_gpo(&sys, &mut snap, "Staff Desktop", None, &machine);
        let (wp, env) = (d.policy("UserGnomeWallpaper").unwrap(), d.policy("UserEnvironmentVariables").unwrap());
        let user_pol = [
            PolEntry::new(d.policy_key(wp), "UserGnomeWallpaper", &RegValue::Dword(1)),
            PolEntry::new(d.policy_key(wp), "UserGnomeWallpaper_Picture", &RegValue::String("/usr/share/backgrounds/corp.png".into())),
            PolEntry::new(d.policy_key(env), "UserEnvironmentVariables", &RegValue::Dword(1)),
            PolEntry::new(d.list_key(env, &env.elements[0]), "EDITOR", &RegValue::String("nano".into())),
        ];
        let dir = sys.path(gpo_cache_dir(&link.guid)).join("User");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Registry.pol"), regpol::write(&user_pol)).unwrap();
        snap.gpos.get_mut(&link.guid).unwrap().version = 1 | (1 << 16); // both halves edited
        snap.soms = vec![Som { dn: "OU=Staff,DC=corp,DC=example,DC=com".into(), kind: SomKind::Ou, links: vec![link], block_inheritance: false }];
        let engine = Engine::new(&sys, None);
        let mut src = fixture(&sys, snap, HashMap::new(), false);

        let m = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        assert_eq!((m.native.user_refresh_minutes, m.native.user_refresh_offset_minutes, m.native.user_refresh_disabled), (Some(45), Some(5), false));
        assert!(rsop::render(&m, false).contains("User policy refresh: at logon, then every 45 minutes (plus up to 5)"));
        assert!(m.settings.iter().all(|s| !s.id.starts_with("UserGnome")), "user templates are not computer settings");

        let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
        let principal = Principal::User { name: "jdoe".into(), ccache: None };
        let r = engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap();
        assert!(r.errors.is_empty(), "{:?}", r.errors);
        let status = |r: &Rsop, id: &str| r.extensions.iter().find(|x| x.id == id).map(|x| (x.status, x.detail.clone()));
        assert_eq!(status(&r, "gnome-user"), Some((crate::cse::CseStatus::Ok, None)));
        assert_eq!(status(&r, "environment-user"), Some((crate::cse::CseStatus::Ok, None)));
        assert!(std::fs::read_to_string(sys.path("/etc/lgp/dconf/lgp-user-1500.d/90-lgp"))
            .unwrap()
            .contains("picture-uri='file:///usr/share/backgrounds/corp.png'"));
        assert!(std::fs::read_to_string(sys.path("/etc/lgp/user-environment/1500.sh")).unwrap().contains("export EDITOR='nano'\n"));
        // `lgp result --user jdoe`: the saved user RSOP lists the user templates.
        let saved = rsop::load(&sys, &rsop::key_for(&principal)).unwrap().unwrap();
        let ids: Vec<&str> = saved.settings.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["UserEnvironmentVariables", "UserGnomeWallpaper"]);
        let shown = rsop::render(&saved, true);
        assert!(shown.starts_with("Linux Group Policy results for USER jdoe\n"), "{shown}");
        assert!(shown.contains("  Linux > Desktop (GNOME) > Desktop wallpaper: Enabled    [Winning GPO: Staff Desktop]\n"), "{shown}");
        assert!(shown.contains("      Picture (path or file:// URI): /usr/share/backgrounds/corp.png\n"), "{shown}");
        assert!(shown.contains("  Linux > Environment > User environment variables: Enabled"), "{shown}");

        // The user leaves the GPO's scope: at the next user refresh everything goes.
        src.snap.soms.clear();
        let r = engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap();
        assert!(r.settings.is_empty());
        for f in ["/etc/lgp/dconf/lgp-user-1500.d/90-lgp", "/run/dconf/user/1500", "/etc/lgp/user-environment/1500.sh"] {
            assert!(!sys.exists(f), "{f} survived");
        }
    }

    #[test]
    fn online_machine_refresh_prunes_cached_gpos_nothing_refers_to() {
        let (_d, mut sys, _fake) = testing::sys();
        let mut snap = Snapshot {
            dc: "dc1.corp.example.com".into(),
            principal_dn: "CN=LINUX01,DC=corp,DC=example,DC=com".into(),
            sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
            ..Default::default()
        };
        let machine = add_gpo(&sys, &mut snap, "Machine GPO", None, &motd("machine"));
        let user = add_gpo(&sys, &mut snap, "User GPO", None, &motd("user"));
        let unlinked = add_gpo(&sys, &mut snap, "Unlinked GPO", None, &motd("gone"));
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![machine.clone()], block_inheritance: false }];
        let cached = |sys: &Sys, l: &GpLink| sys.exists(gpo_cache_dir(&l.guid));

        // A user's last logon applied "User GPO": the cache must keep it for offline logons.
        let user_rsop = Rsop {
            schema_version: rsop::SchemaVersion,
            scope: Scope::User,
            principal: "jdoe".into(),
            principal_dn: None,
            principal_sid: None,
            sids: vec![],
            time: String::new(),
            online: true,
            dc: None,
            site: None,
            link: None,
            applied: vec![AppliedGpo { guid: user.guid.to_ascii_lowercase(), name: "User GPO".into(), som: "corp".into(), enforced: false, version: 1 }],
            denied: vec![],
            extensions: vec![],
            settings: vec![],
            native: NativeSettings::default(),
            errors: vec![],
            dry_run: false,
            watch_fingerprint: None,
            watch_user_ticket: false,
            watch_read_at: None,
        };
        rsop::save(&sys, "user-jdoe", &user_rsop).unwrap();

        sys.dry_run = true;
        Engine::new(&sys, None).refresh(Some(&fixture(&sys, snap.clone(), HashMap::new(), false)), &Principal::Machine, None, vec![]).unwrap();
        assert!(cached(&sys, &unlinked), "dry-run removed a cached GPO");
        sys.dry_run = false;

        let offline = Engine::new(&sys, None).refresh(Some(&fixture(&sys, snap.clone(), HashMap::new(), true)), &Principal::Machine, None, vec![]);
        assert!(!offline.unwrap().online);
        assert!(cached(&sys, &unlinked), "an offline refresh removed a cached GPO");

        let r = Engine::new(&sys, None).refresh(Some(&fixture(&sys, snap, HashMap::new(), false)), &Principal::Machine, None, vec![]).unwrap();
        assert!(r.online);
        assert!(cached(&sys, &machine) && cached(&sys, &user));
        assert!(!cached(&sys, &unlinked), "the unlinked GPO is still cached");

        // An RSOP that cannot be read stops pruning: it might have referred to anything.
        std::fs::write(sys.path(format!("{}/rsop/user-broken.json", crate::state_paths::STATE_DIR)), b"{").unwrap();
        std::fs::remove_file(sys.path(format!("{}/rsop/user-jdoe.json", crate::state_paths::STATE_DIR))).unwrap();
        assert!(prune_gpo_cache(&sys).is_empty());
        assert!(cached(&sys, &user));
    }

    #[test]
    fn wmi_filters_in_gpmc_format_and_unparseable_filters_fail_closed() {
        let (_d, sys, _fake) = testing::sys();
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::write(sys.path("/etc/os-release"), "ID=debian\nVERSION_ID=\"13\"\n").unwrap();
        let mut snap = Snapshot {
            dc: "dc1.corp.example.com".into(),
            principal_dn: "CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com".into(),
            sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
            ..Default::default()
        };
        let os = |id: &str| format!(r"1;3;12;57;WQL;root\LinuxGP;SELECT * FROM LinuxGP_OperatingSystem WHERE ID = '{id}';");
        let filters = [
            ("Debian Only", "Debian", os("debian")),
            ("Ubuntu Only", "Ubuntu", os("ubuntu")),
            ("Old Format", "Old lgp format", r"1;3;10;57;WQL;12;root\LinuxGP;SELECT * FROM LinuxGP_OperatingSystem WHERE ID = 'debian';".to_string()),
            ("Truncated", "Cut short", format!("2;{}", &os("debian")[2..])),
            ("No Queries", "Empty", String::new()),
        ];
        let mut wmi = HashMap::new();
        let mut links = Vec::new();
        for (gpo, filter, parm2) in &filters {
            let reference = format!("[corp;{{{}}};0]", gpo.to_ascii_uppercase());
            links.push(add_gpo(&sys, &mut snap, gpo, Some(&reference), &motd(gpo)));
            wmi.insert(reference, (filter.to_string(), parm2.clone()));
        }
        links.push(add_gpo(&sys, &mut snap, "Deleted Filter", Some("[corp;{GONE};0]"), &motd("Deleted Filter")));
        snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links, block_inheritance: false }];

        let engine = Engine::new(&sys, None);
        let src = fixture(&sys, snap, wmi, false);
        let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
        let mut applied: Vec<_> = r.applied.iter().map(|a| a.name.as_str()).collect();
        applied.sort();
        assert_eq!(applied, vec!["Debian Only", "Deleted Filter", "No Queries"]);
        let denied = |name: &str| match &r.denied.iter().find(|d| d.name == name).unwrap_or_else(|| panic!("{name} not denied: {r:?}")).reason {
            DenyReason::WmiFilter(why) => why.clone(),
            other => panic!("{name} denied for {other:?}"),
        };
        assert_eq!(denied("Ubuntu Only"), "\"Ubuntu\" evaluated to false");
        assert!(denied("Old Format").starts_with("\"Old lgp format\": "), "{}", denied("Old Format"));
        assert!(denied("Truncated").starts_with("\"Cut short\": query 2 of 2"), "{}", denied("Truncated"));
        assert_eq!(r.denied.len(), 3);
        assert!(rsop::render(&r, true).contains("Denied (WMI Filter): \"Old lgp format\""));
    }
}
