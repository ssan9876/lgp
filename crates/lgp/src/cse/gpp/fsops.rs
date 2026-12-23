//! File operations for the preferences that write and delete files as root
//! from SYSVOL data (Files, Folders, Shortcuts).
//!
//! * **Path rules** ([`refused`]): never under `/proc`, `/sys`, `/dev`, `/run`,
//!   `/boot`, `/bin`, `/sbin`, `/lib*`, `/usr` (except `/usr/local`), `/root`,
//!   `/etc/sudoers.d`, `/etc/pam.d`, `/etc/security`, `/etc/systemd`,
//!   `/etc/sssd`, `/etc/selinux`, `/etc/apparmor*`, `/etc/cron*`,
//!   `/var/spool/cron`, `/etc/lgp`, lgp's state folder
//!   ([`crate::state_paths::GUARDED`]), `/var/cache/lgp`; never
//!   `/etc/passwd`, `shadow`, `group`, `gshadow`, `sudoers`, `krb5.keytab`,
//!   `krb5.conf` or their siblings (`passwd-`, `shadow.lock`, `krb5.conf.d`...),
//!   nor `/etc/ssh/sshd_config*`; never delete `/` or anything directly in it.
//! * **Symbolic links** are resolved before the rules are checked
//!   ([`Fs::resolve`]). In Computer Configuration only a link root owns is
//!   followed; a link anyone else owns refuses the item (the kernel's
//!   `protected_symlinks`, made stricter). The operation then walks the
//!   resolved path one component at a time with `O_NOFOLLOW`, so a link
//!   swapped in after the check makes it fail instead of escaping. A deletion
//!   never follows the last component: a link is removed, not its target.
//! * **Folders other users can write to** (Computer Configuration): lgp works
//!   only in folders root owns that no one else can write to. In a sticky one
//!   that root owns (`/tmp`), it also changes entries root owns, which other
//!   users cannot rename or delete. A file there with more than one link (its
//!   other names are outside the folder lgp checked) keeps its content and
//!   mode: lgp does not read it or change its mode, but may still replace or
//!   delete the name, which leaves the other names as they are. A file it opens
//!   there is checked again on the open file. Anywhere else it only creates new files
//!   and folders (`O_EXCL`, `O_NOFOLLOW`), and refuses the rest.
//! * **Writes are atomic**: a temporary file in the same folder, created with
//!   `O_EXCL|O_NOFOLLOW` under a name unique to the write (a name that is
//!   taken is left as it is), then renamed over the target.
//! * **Errors say whether the target changed**: a refusal ([`Refusal`]) or an
//!   error before the first change ([`Unchanged`]) left it as it was
//!   ([`may_have_changed`]). Folders made on the way are handed back whether
//!   the operation succeeds or not. A name too long for any entry is never there.
//! * **User scope**: every operation runs on a thread whose file system
//!   credentials (`setfsuid`, `setfsgid`, supplementary groups) are the user's:
//!   the kernel checks the user's own rights and new files belong to the user,
//!   while the real, effective and saved ids stay root, so the user cannot
//!   signal or `prlimit` the thread (or through it, lgp). Never as uid 0.
//! * **Bounded**: files are opened with `O_NONBLOCK` (a FIFO does not block),
//!   reads have a size limit, and every operation has a time limit
//!   ([`Fs::timeout`]): a hung FUSE or network file system in a home folder
//!   fails the item instead of stalling the logon.

use crate::cse::UserInfo;
use crate::sys::{Cmd, Sys};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

/// Folders lgp never writes or deletes in (nor the folder itself), with
/// [`crate::state_paths::GUARDED`].
pub const NEVER_UNDER: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/boot",
    "/bin",
    "/sbin",
    "/root",
    "/etc/sudoers.d",
    "/etc/pam.d",
    "/etc/security",
    "/etc/systemd",
    "/etc/sssd",
    "/etc/selinux",
    "/etc/lgp",
    "/var/cache/lgp",
    "/var/spool/cron",
];
/// Entries of `/etc` lgp never writes or deletes, with their siblings (`passwd-`, `shadow.lock`, `krb5.conf.d`, ...).
pub const NEVER_ETC_FILES: &[&str] = &["passwd", "shadow", "group", "gshadow", "sudoers", "krb5.keytab", "krb5.conf"];
/// Every entry of `/etc` whose name starts with one of these (`cron.d`, `crontab`, `apparmor.d`, ...).
pub const NEVER_ETC_PREFIXES: &[&str] = &["cron", "apparmor"];
/// The most a backup or a compared file may hold.
pub const MAX_FILE: u64 = 16 << 20;
/// How long one file operation may take by default.
pub const TIMEOUT: Duration = Duration::from_secs(30);

/// Why lgp refuses to write (or with `delete`, delete) the resolved absolute
/// `path`; `None` when it may.
pub fn refused(path: &str, delete: bool) -> Option<String> {
    if path == "/" || !path.starts_with('/') {
        return Some(format!("refused: lgp never writes or deletes {path:?}"));
    }
    let under = |d: &str| path == d || path.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
    if let Some(d) = NEVER_UNDER.iter().chain(crate::state_paths::GUARDED).find(|d| under(d)) {
        return Some(format!("refused: {path} is under {d}, which lgp never writes or deletes in"));
    }
    if under("/usr") && !under("/usr/local") {
        return Some(format!("refused: {path} is under /usr, which belongs to the package manager (/usr/local is allowed)"));
    }
    let top = path[1..].split('/').next().unwrap_or_default();
    if top.starts_with("lib") {
        return Some(format!("refused: {path} is under /{top}, which belongs to the package manager"));
    }
    if path.starts_with("/etc/ssh/sshd_config") {
        return Some(format!("refused: {path} is SSH server configuration, which a preference never changes"));
    }
    if let Some(name) = path.strip_prefix("/etc/").and_then(|r| r.split('/').next()) {
        let sibling = |f: &str| name == f || name.strip_prefix(f).is_some_and(|r| r.starts_with(|c: char| !c.is_ascii_alphanumeric() && c != '_'));
        if name == ".pwd.lock" || NEVER_ETC_FILES.iter().any(|f| sibling(f)) {
            return Some(format!("refused: {path} is an account, sudo or Kerberos file, which a preference never changes"));
        }
        if let Some(p) = NEVER_ETC_PREFIXES.iter().find(|p| name.starts_with(*p)) {
            return Some(format!("refused: {path} is under /etc/{p}*, which a preference never changes"));
        }
    }
    if delete && path.matches('/').count() == 1 {
        return Some(format!("refused: {path} is directly in /, where lgp never deletes"));
    }
    None
}

/// A path rule or a folder-trust rule refused the operation: the item is
/// skipped with this warning (not failed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub why: String,
    /// Refused by `Walk::may_touch_file` only: the file has other links,
    /// in a folder others can write to. An undo can leave such a file as it is.
    pub other_links: bool,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

impl std::error::Error for Refusal {}

fn refuse<T>(why: String) -> Result<T> {
    Err(anyhow::Error::new(Refusal { why, other_links: false }))
}

/// Whether `e` is (or wraps) a [`Refusal`].
pub fn refusal(e: &anyhow::Error) -> Option<String> {
    e.downcast_ref::<Refusal>().map(|r| r.why.clone())
}

/// Whether `e` is (or wraps) a [`Refusal`] of a file with other links.
pub fn other_links(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Refusal>().is_some_and(|r| r.other_links)
}

/// A file operation failed before its first change: its target (the file,
/// or its mode) is as it was. Folders it made on the way are reported on
/// their own (the `made` of [`Fs::write`] and [`Fs::mkdirs`]).
#[derive(Debug)]
pub struct Unchanged(anyhow::Error);

impl std::fmt::Display for Unchanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:#}", self.0)
    }
}

impl std::error::Error for Unchanged {}

/// `r`, with its error marked as one before the operation's first change (a
/// refusal already is one, and stays a refusal).
pub(crate) fn unchanged<T>(r: Result<T>) -> Result<T> {
    r.map_err(|e| if may_have_changed(&e) { anyhow::Error::new(Unchanged(e)) } else { e })
}

/// Whether the operation that failed with `e` may have changed its target:
/// not when it was refused or failed before its first change ([`Unchanged`]),
/// whatever context was added on the way up.
pub fn may_have_changed(e: &anyhow::Error) -> bool {
    refusal(e).is_none() && e.downcast_ref::<Unchanged>().is_none()
}

/// A handler result where a refusal from the file operations becomes a
/// skipped item (`Ok(Some(why))`), like a path rule.
pub fn skip_refusals(r: Result<Option<String>>) -> Result<Option<String>> {
    match r {
        Err(e) => match refusal(&e) {
            Some(why) => Ok(Some(why)),
            None => Err(e),
        },
        ok => ok,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

/// `lstat` of a path: never follows a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta {
    pub kind: Kind,
    /// Permission bits (`0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Device and inode: which file or folder this is.
    pub dev: u64,
    pub ino: u64,
    /// How many names (hard links) it has.
    pub nlink: u64,
}

impl Meta {
    /// No write bit at all: what a read-only file is on Linux.
    pub fn read_only(&self) -> bool {
        self.mode & 0o222 == 0
    }
}

/// What a Folder item's delete options ask for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeleteOptions {
    /// Delete the folder itself (if emptied).
    pub folder: bool,
    /// Recurse into subfolders, deleting them if emptied.
    pub subfolders: bool,
    /// Delete the files in the folder(s).
    pub files: bool,
    /// Also files and folders without write permission.
    pub read_only: bool,
}

/// What a folder deletion did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Deleted {
    pub removed: usize,
    /// Paths the rules kept, with why.
    pub refused: Vec<String>,
    /// Paths that could not be deleted, with the error.
    pub errors: Vec<String>,
}

/// Whose file system credentials a user-scope operation runs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserCreds {
    pub uid: u32,
    pub gid: u32,
    /// Supplementary groups (the primary one included).
    pub groups: Vec<u32>,
}

impl UserCreds {
    /// The user's ids and groups: `id -G` asks NSS (SSSD included); the
    /// primary group alone when that fails.
    pub fn of(sys: &Sys, user: &UserInfo) -> UserCreds {
        let mut groups: Vec<u32> = match sys.query(Cmd::new("id").args(["-G", user.name.as_str()]).timeout_secs(30)) {
            Ok(out) if out.ok() => out.stdout.split_whitespace().filter_map(|g| g.parse().ok()).collect(),
            _ => Vec::new(),
        };
        if !groups.contains(&user.gid) {
            groups.insert(0, user.gid);
        }
        groups.truncate(65536);
        UserCreds { uid: user.uid, gid: user.gid, groups }
    }
}

/// Symlink-safe file operations under `sys.root`, optionally as a user.
pub struct Fs<'a> {
    pub sys: &'a Sys,
    /// User scope: the credentials every operation runs with. `Some` with uid 0
    /// (a user that could not be resolved) refuses every operation.
    pub user: Option<UserCreds>,
    /// The owner trusted like root: root itself (in tests, whoever runs them).
    pub trusted: u32,
    /// The longest one operation may take.
    pub timeout: Duration,
}

#[cfg(test)]
thread_local! {
    /// Tests: the owner [`Fs::new`] trusts (to play an ordinary user's files).
    pub static TRUSTED_FOR_TESTS: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// Tests: where a failure is injected into a file operation.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The step that would make the operation's first change fails (`EACCES`).
    BeforeChange,
    /// The operation fails right after its first change.
    AfterChange,
}

#[cfg(test)]
thread_local! {
    /// Tests: a failure injected into the operations on a path (as errors show
    /// it). Set on the test's thread; [`Fs::run`] carries it to the operation's.
    pub static FAULT_FOR_TESTS: std::cell::RefCell<Option<(Fault, String)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn injected(at: Fault, shown: &str) -> bool {
    FAULT_FOR_TESTS.with(|f| f.borrow().as_ref().is_some_and(|(a, p)| *a == at && p == shown))
}

/// Runs `step`, the operation's first change (in tests, it may fail instead).
fn first_change<T>(shown: &str, step: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    #[cfg(test)]
    if injected(Fault::BeforeChange, shown) {
        return Err(io::Error::from_raw_os_error(libc::EACCES));
    }
    #[cfg(not(test))]
    let _ = shown;
    step()
}

/// Called right after an operation's first change (in tests, it may fail there).
fn after_first_change(shown: &str) -> Result<()> {
    #[cfg(test)]
    if injected(Fault::AfterChange, shown) {
        bail!("a failure injected after the first change of {shown}");
    }
    #[cfg(not(test))]
    let _ = shown;
    Ok(())
}

fn io_ctx<T>(r: io::Result<T>, what: impl FnOnce() -> String) -> Result<T> {
    r.map_err(|e| anyhow!("{}: {e}", what()))
}

fn cname(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in a path"))
}

fn openat(dir: RawFd, name: &str, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let n = cname(name)?;
    // SAFETY: a valid C string and directory fd; the returned fd is owned below.
    let fd = unsafe { libc::openat(dir, n.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        // SAFETY: openat returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

// dev_t, ino_t and nlink_t are u64 on some supported targets, not on every libc.
#[allow(clippy::unnecessary_cast)]
fn meta_of(st: &libc::stat) -> Meta {
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    };
    Meta {
        kind,
        mode: st.st_mode & 0o7777,
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size.max(0) as u64,
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        nlink: st.st_nlink as u64,
    }
}

fn lstat_at(dir: &OwnedFd, name: &str) -> io::Result<Option<Meta>> {
    let n = cname(name)?;
    // SAFETY: zeroed is a valid `stat`; fstatat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd, C string and out pointer.
    match check(unsafe { libc::fstatat(dir.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) {
        Ok(()) => Ok(Some(meta_of(&st))),
        // A name too long for any entry cannot be there either.
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENAMETOOLONG) => Ok(None),
        Err(e) => Err(e),
    }
}

fn fstat(fd: &OwnedFd) -> io::Result<Meta> {
    // SAFETY: as in lstat_at.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and out pointer.
    check(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) })?;
    Ok(meta_of(&st))
}

fn components(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty())
}

/// `(parent, leaf)` of an absolute path that is not `/`.
pub fn split(path: &str) -> Result<(&str, &str)> {
    let (p, l) = path.rsplit_once('/').with_context(|| format!("{path} is not an absolute path"))?;
    if l.is_empty() {
        bail!("{path:?} has no file name");
    }
    Ok((if p.is_empty() { "/" } else { p }, l))
}

fn owned_split(path: &str) -> Result<(String, String)> {
    let (p, l) = split(path)?;
    Ok((p.to_owned(), l.to_owned()))
}

/// How far lgp trusts a folder (Computer Configuration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Trust {
    /// Root's, and no one else can write to it.
    Trusted,
    /// Root's and sticky, but others can write to it (`/tmp`): entries root
    /// owns cannot be renamed or deleted by them.
    Shared,
    /// Someone else's, or writable by others without the sticky bit.
    Untrusted,
}

/// What an operation needs to walk paths: the root, and in Computer
/// Configuration the trusted owner.
#[derive(Debug, Clone)]
struct Walk {
    root: PathBuf,
    /// Computer Configuration: the uid trusted like root (links and folders
    /// are checked). `None` in user scope: the kernel checks the user's rights.
    check: Option<u32>,
}

impl Walk {
    fn owned(&self, m: &Meta) -> bool {
        self.check.is_none_or(|t| m.uid == 0 || m.uid == t)
    }

    fn trust(&self, m: &Meta) -> Trust {
        if self.check.is_none() {
            return Trust::Trusted;
        }
        let others = m.mode & 0o002 != 0 || (m.mode & 0o020 != 0 && m.gid != 0);
        match (self.owned(m), others) {
            (true, false) => Trust::Trusted,
            (true, true) if m.mode & 0o1000 != 0 => Trust::Shared,
            _ => Trust::Untrusted,
        }
    }

    /// May the name of an existing entry `m` (at `shown`) of a folder trusted
    /// `dir` be replaced (a rename over it) or deleted? Neither touches the
    /// file itself, so its other links, if any, keep their content and mode.
    fn may_change(&self, dir: Trust, m: &Meta, shown: &str) -> Result<()> {
        match dir {
            Trust::Trusted => Ok(()),
            Trust::Shared if self.owned(m) => Ok(()),
            _ => refuse(format!("refused: {shown} is in a folder other users can write to; lgp only creates new files there")),
        }
    }

    /// May the file itself of an existing entry `m` be read or have its mode
    /// changed? As [`Walk::may_change`], and in a shared folder a file must
    /// have one link: its other names are outside the folder lgp checked.
    fn may_touch_file(&self, dir: Trust, m: &Meta, shown: &str) -> Result<()> {
        self.may_change(dir, m, shown)?;
        if dir == Trust::Shared && m.kind != Kind::Dir && m.nlink != 1 {
            let why = format!("refused: {shown} has other links, in a folder other users can write to; lgp leaves its content and mode as they are");
            return Err(anyhow::Error::new(Refusal { why, other_links: true }));
        }
        Ok(())
    }

    /// Opens the existing entry `name` of `dir` (`O_NOFOLLOW`, `O_NONBLOCK`)
    /// that `judged` (its `lstat`) describes, and checks the open file again,
    /// since the name could point elsewhere by then: it must be the same file,
    /// and [`Walk::may_touch_file`] must allow the open file. `None`: it is missing.
    fn open_checked(&self, dir: &OwnedFd, trust: Trust, name: &str, judged: &Meta, shown: &str) -> Result<Option<(OwnedFd, Meta)>> {
        let fd = match openat(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0) {
            Ok(fd) => fd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => bail!("{shown} is a symbolic link"),
            Err(e) => bail!("cannot open {shown}: {e}"),
        };
        let m = io_ctx(fstat(&fd), || format!("cannot stat {shown}"))?;
        if (m.dev, m.ino) != (judged.dev, judged.ino) {
            return refuse(format!("refused: {shown} was replaced by another file after lgp checked it"));
        }
        self.may_touch_file(trust, &m, shown)?;
        Ok(Some((fd, m)))
    }

    /// Opens `root` + the directory `path` without following any symbolic
    /// link, creating missing folders with `create` as their mode (their paths
    /// go to `created`), and checking every step against the folder rules.
    fn open_dir(&self, path: &str, create: Option<u32>, created: &mut Vec<String>) -> Result<(OwnedFd, Trust)> {
        let root = self.root.to_string_lossy();
        let mut fd = io_ctx(openat(libc::AT_FDCWD, &root, libc::O_RDONLY | libc::O_DIRECTORY, 0), || format!("cannot open {root}"))?;
        let mut trust = Trust::Trusted;
        let mut cur = String::new();
        for comp in components(path) {
            cur.push('/');
            cur.push_str(comp);
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK;
            let (next, made) = match openat(fd.as_raw_fd(), comp, flags, 0) {
                Ok(f) => (f, false),
                Err(e) if e.kind() == io::ErrorKind::NotFound && create.is_some() => {
                    let mode = create.unwrap_or(0o755);
                    let n = cname(comp)?;
                    // SAFETY: valid fd and C string.
                    let made = match check(unsafe { libc::mkdirat(fd.as_raw_fd(), n.as_ptr(), mode as libc::mode_t) }) {
                        Ok(()) => true,
                        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => false,
                        Err(e) => bail!("cannot create {cur}: {e}"),
                    };
                    if made {
                        // Handed back from here on, so a later step that fails leaves it recorded.
                        created.push(cur.clone());
                        after_first_change(&cur)?;
                    }
                    (io_ctx(openat(fd.as_raw_fd(), comp, flags, 0), || format!("cannot open {cur}"))?, made)
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
                    bail!("{cur} is a symbolic link or not a folder (it changed after it was checked?)")
                }
                Err(e) => bail!("cannot open {cur}: {e}"),
            };
            let m = io_ctx(fstat(&next), || format!("cannot stat {cur}"))?;
            if made {
                if !self.owned(&m) {
                    // The folder lgp made is gone; the one there now is not lgp's to remove.
                    created.pop();
                    return refuse(format!("refused: {cur} was replaced by another user's folder while lgp created it"));
                }
                // The umask may have taken bits away.
                // SAFETY: valid fd.
                io_ctx(check(unsafe { libc::fchmod(next.as_raw_fd(), create.unwrap_or(0o755) as libc::mode_t) }), || format!("cannot set the mode of {cur}"))?;
                trust = Trust::Trusted;
            } else {
                if trust == Trust::Untrusted || (trust == Trust::Shared && !self.owned(&m)) {
                    return refuse(format!("refused: {cur} is in a folder other users can write to, and could be theirs; lgp does not work below it"));
                }
                trust = self.trust(&m);
            }
            fd = next;
        }
        Ok((fd, trust))
    }

    /// [`Walk::open_dir`] of an existing folder: `None` when it is not there.
    fn open_existing(&self, path: &str) -> Result<Option<(OwnedFd, Trust)>> {
        match self.open_dir(path, None, &mut Vec::new()) {
            Ok(d) => Ok(Some(d)),
            Err(e) if refusal(&e).is_some() => Err(e),
            Err(_) if std::fs::symlink_metadata(self.root.join(path.trim_start_matches('/'))).is_err() => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// `path` with every symbolic link resolved, the last component included
    /// (missing trailing components are kept as they are). In Computer
    /// Configuration a link not owned by root refuses.
    fn resolve(&self, path: &str) -> Result<String> {
        let mut todo: VecDeque<String> = components(path).map(str::to_owned).collect();
        let mut done: Vec<String> = Vec::new();
        let mut links = 0;
        while let Some(c) = todo.pop_front() {
            match c.as_str() {
                "." => continue,
                ".." => {
                    done.pop();
                    continue;
                }
                _ => {}
            }
            let cur = format!("/{}", done.iter().chain([&c]).map(String::as_str).collect::<Vec<_>>().join("/"));
            let real = self.root.join(cur.trim_start_matches('/'));
            let m = match std::fs::symlink_metadata(&real) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR) => {
                    done.push(c);
                    done.extend(todo.drain(..));
                    break;
                }
                Err(e) => bail!("cannot resolve {path}: {cur}: {e}"),
            };
            if !m.file_type().is_symlink() {
                done.push(c);
                continue;
            }
            links += 1;
            if links > 40 {
                bail!("cannot resolve {path}: too many symbolic links");
            }
            if let Some(t) = self.check {
                if m.uid() != 0 && m.uid() != t {
                    return refuse(format!(
                        "refused: {cur} is a symbolic link owned by uid {} (on the way to {path}); lgp follows only links that root owns",
                        m.uid()
                    ));
                }
            }
            let target = std::fs::read_link(&real).with_context(|| format!("cannot read the link {cur}"))?;
            let target = target.to_string_lossy();
            if target.starts_with('/') {
                done.clear();
            }
            for x in components(&target).rev() {
                todo.push_front(x.to_owned());
            }
        }
        super::vars::normalize(&format!("/{}", done.join("/"))).map_err(|e| anyhow!("{path} resolves to {e}"))
    }
}

fn read_at(w: &Walk, dir: &OwnedFd, trust: Trust, name: &str, shown: &str, max: u64) -> Result<Option<(Vec<u8>, Meta)>> {
    let Some(m) = io_ctx(lstat_at(dir, name), || format!("cannot stat {shown}"))? else { return Ok(None) };
    w.may_touch_file(trust, &m, shown)?;
    let Some((fd, meta)) = w.open_checked(dir, trust, name, &m, shown)? else { return Ok(None) };
    if meta.kind != Kind::File {
        bail!("{shown} is not a regular file");
    }
    let too_big = || refuse(format!("refused: {shown} is larger than {} KiB, more than lgp reads", max / 1024));
    if meta.size > max {
        return too_big();
    }
    let mut buf = Vec::new();
    io_ctx(std::fs::File::from(fd).take(max + 1).read_to_end(&mut buf), || format!("cannot read {shown}"))?;
    if buf.len() as u64 > max {
        return too_big();
    }
    Ok(Some((buf, meta)))
}

fn finish_file(fd: OwnedFd, content: &[u8], mode: u32, owner: Option<(u32, u32)>, shown: &str) -> Result<()> {
    let raw = fd.as_raw_fd();
    let mut f = std::fs::File::from(fd);
    f.write_all(content)?;
    if let Some((uid, gid)) = owner {
        // SAFETY: valid fd.
        io_ctx(check(unsafe { libc::fchown(raw, uid, gid) }), || format!("cannot set the owner of {shown}"))?;
    }
    // After chown, which clears set-id bits.
    // SAFETY: valid fd.
    io_ctx(check(unsafe { libc::fchmod(raw, mode as libc::mode_t) }), || format!("cannot set the mode of {shown}"))?;
    f.sync_all()?;
    Ok(())
}

/// The longest name of one directory entry (Linux `NAME_MAX`).
const NAME_MAX: usize = 255;
/// How many temporary names [`write_at`] tries before it gives up.
const TEMP_TRIES: usize = 100;
/// Numbers the temporary names of this process, so writes on other threads get other names.
static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `.{name}.lgp-tmp.{unique}`, with `name` cut (at a character boundary) so the
/// whole fits in [`NAME_MAX`]: the unique part is what keeps writes apart, so it is never cut.
fn temp_name(name: &str, unique: &str) -> String {
    let suffix = format!(".lgp-tmp.{unique}");
    let room = NAME_MAX.saturating_sub(1 + suffix.len()).min(name.len());
    let cut = (0..=room).rev().find(|i| name.is_char_boundary(*i)).unwrap_or(0);
    format!(".{}{suffix}", &name[..cut])
}

/// The unique part of the next temporary name: this process and a number.
fn next_unique() -> String {
    format!("{}-{}", std::process::id(), TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed))
}

/// Creates a new temporary file for `name` in `dir` (`O_EXCL|O_NOFOLLOW`) under
/// a name no one has, made with `unique`: a taken name is left as it is and the next one tried.
fn create_temp_at(dir: &OwnedFd, name: &str, mut unique: impl FnMut() -> String) -> io::Result<(String, OwnedFd)> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    for _ in 0..TEMP_TRIES {
        let tmp = temp_name(name, &unique());
        match openat(dir.as_raw_fd(), &tmp, flags, 0o600) {
            Ok(fd) => return Ok((tmp, fd)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("the {TEMP_TRIES} temporary names tried are all taken")))
}

/// Replaces `name` atomically: a temporary file of its own, then a rename (a
/// folder lgp trusts). Until the rename the target is as it was, and a failure
/// removes the temporary file: such an error is [`Unchanged`].
fn write_at(dir: &OwnedFd, name: &str, content: &[u8], mode: u32, owner: Option<(u32, u32)>, shown: &str) -> Result<()> {
    let (tmp, fd) = unchanged(io_ctx(first_change(shown, || create_temp_at(dir, name, next_unique)), || format!("cannot write {shown}")))?;
    let written = (|| -> Result<()> {
        finish_file(fd, content, mode, owner, shown)?;
        let (t, n) = (cname(&tmp)?, cname(name)?);
        // SAFETY: valid fds and C strings.
        io_ctx(check(unsafe { libc::renameat(dir.as_raw_fd(), t.as_ptr(), dir.as_raw_fd(), n.as_ptr()) }), || format!("cannot replace {shown}"))
    })();
    if written.is_err() {
        let _ = unlink_at(dir, &tmp, false);
    }
    unchanged(written.with_context(|| format!("cannot write {shown}")))?;
    after_first_change(shown)
}

/// Creates `name`, which must not exist, in place (`O_EXCL|O_NOFOLLOW`): for
/// folders other users can write to, where a temporary name could be theirs.
/// Once the file is made, an error may leave it incomplete.
fn create_new_at(dir: &OwnedFd, name: &str, content: &[u8], mode: u32, owner: Option<(u32, u32)>, shown: &str) -> Result<()> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    let fd = match first_change(shown, || openat(dir.as_raw_fd(), name, flags, 0o600)) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return refuse(format!("refused: {shown} appeared while lgp created it, in a folder other users can write to"))
        }
        Err(e) => return unchanged(Err(anyhow!("cannot write {shown}: {e}"))),
    };
    after_first_change(shown)
        .and_then(|()| finish_file(fd, content, mode, owner, shown))
        .with_context(|| format!("cannot write {shown} (it may be left incomplete)"))
}

fn unlink_at(dir: &OwnedFd, name: &str, is_dir: bool) -> io::Result<()> {
    let n = cname(name)?;
    // SAFETY: valid fd and C string.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), n.as_ptr(), if is_dir { libc::AT_REMOVEDIR } else { 0 }) })
}

/// Names in a folder (UTF-8 only), and how many others there are.
fn list_at(dir: &OwnedFd) -> io::Result<(Vec<String>, usize)> {
    // A new open file description, so the listing starts at the beginning.
    let fd = openat(dir.as_raw_fd(), ".", libc::O_RDONLY | libc::O_DIRECTORY, 0)?.into_raw_fd();
    // SAFETY: fd is a directory descriptor we own; closedir closes it.
    let d = unsafe { libc::fdopendir(fd) };
    if d.is_null() {
        let e = io::Error::last_os_error();
        // SAFETY: fdopendir failed, so the descriptor is still ours.
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let (mut names, mut other) = (Vec::new(), 0);
    loop {
        // SAFETY: d is a valid DIR stream.
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        // SAFETY: readdir returned a valid entry with a NUL-terminated name.
        let name = unsafe { CStr::from_ptr((*e).d_name.as_ptr()) };
        match name.to_str() {
            Ok(".") | Ok("..") => {}
            Ok(n) => names.push(n.to_owned()),
            Err(_) => other += 1,
        }
    }
    // SAFETY: d is valid and closed once.
    unsafe { libc::closedir(d) };
    names.sort();
    Ok((names, other))
}

/// The calling thread's file system uid and gid (`setfs*id` with an invalid
/// id changes nothing and returns the current one).
fn fs_ids() -> (u32, u32) {
    // SAFETY: plain system calls; -1 is never a valid id, so nothing changes.
    unsafe { (libc::syscall(libc::SYS_setfsuid, -1i64 as libc::c_long) as u32, libc::syscall(libc::SYS_setfsgid, -1i64 as libc::c_long) as u32) }
}

/// Gives this thread (only: raw system calls, not the libc wrappers that
/// change every thread) the user's file system credentials. The real,
/// effective and saved ids stay root, so the user cannot signal the thread or
/// change its limits; with a non-zero fsuid the kernel takes away the thread's
/// file capabilities (`CAP_DAC_OVERRIDE`, `CAP_FOWNER`, ...).
fn switch_fs_creds(c: &UserCreds, set_groups: bool) -> Result<()> {
    // SAFETY: plain system calls with valid arguments.
    unsafe {
        if set_groups && libc::syscall(libc::SYS_setgroups, c.groups.len() as libc::c_long, c.groups.as_ptr()) != 0 {
            bail!("cannot switch to the user's groups: {}", io::Error::last_os_error());
        }
        libc::syscall(libc::SYS_setfsgid, c.gid as libc::c_long);
        libc::syscall(libc::SYS_setfsuid, c.uid as libc::c_long);
    }
    if fs_ids() != (c.uid, c.gid) {
        bail!("cannot switch to uid {} gid {} for file access", c.uid, c.gid);
    }
    Ok(())
}

impl<'a> Fs<'a> {
    pub fn new(sys: &'a Sys, user: Option<UserCreds>) -> Self {
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        #[cfg(test)]
        let euid = TRUSTED_FOR_TESTS.with(|t| t.get()).unwrap_or(euid);
        Fs { sys, user, trusted: euid, timeout: TIMEOUT }
    }

    fn walk(&self) -> Walk {
        Walk { root: self.sys.root.clone(), check: if self.user.is_none() { Some(self.trusted) } else { None } }
    }

    /// Runs `f` on a thread of its own, with the user's file system credentials
    /// in user scope (lgp running as root on the real root), and gives up
    /// after [`Fs::timeout`] (the thread is left to finish on its own). An
    /// error before `f` starts is [`Unchanged`]; a time-out or a panic is not.
    fn run<R: Send + 'static>(&self, f: impl FnOnce(&Walk) -> Result<R> + Send + 'static) -> Result<R> {
        if let Some(u) = &self.user {
            if u.uid == 0 {
                return unchanged(Err(anyhow!("refusing to work on a user's files as root: the user is not known (uid 0)")));
            }
        }
        // SAFETY: geteuid has no preconditions.
        let root_process = unsafe { libc::geteuid() } == 0 && self.sys.is_real_root();
        let creds = self.user.clone().filter(|_| root_process);
        let walk = self.walk();
        #[cfg(test)]
        let fault = FAULT_FOR_TESTS.with(|f| f.borrow().clone());
        let (tx, rx) = std::sync::mpsc::channel();
        unchanged(
            std::thread::Builder::new()
                .name("lgp-files".into())
                .spawn(move || {
                    #[cfg(test)]
                    FAULT_FOR_TESTS.with(|f| *f.borrow_mut() = fault);
                    let r = match &creds {
                        Some(c) => unchanged(switch_fs_creds(c, true)).and_then(|_| f(&walk)),
                        None => f(&walk),
                    };
                    let _ = tx.send(r);
                })
                .context("cannot start a thread for a file operation"),
        )?;
        match rx.recv_timeout(self.timeout) {
            Ok(r) => r,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                bail!("a file operation took longer than {} s (a hung network or FUSE file system?) and was abandoned", self.timeout.as_secs_f32())
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => bail!("a file operation panicked"),
        }
    }

    /// `path` with every symbolic link resolved, the last component included
    /// (missing trailing components are kept as they are). In Computer
    /// Configuration, a link that root does not own is refused ([`Refusal`]).
    pub fn resolve(&self, path: &str) -> Result<String> {
        let path = path.to_owned();
        self.run(move |w| w.resolve(&path))
    }

    /// `path` with its folder resolved and its last component kept (for deletions).
    pub fn resolve_parent(&self, path: &str) -> Result<String> {
        let (parent, leaf) = split(path)?;
        let parent = self.resolve(parent)?;
        Ok(if parent == "/" { format!("/{leaf}") } else { format!("{parent}/{leaf}") })
    }

    pub fn meta(&self, path: &str) -> Result<Option<Meta>> {
        if path == "/" {
            return Ok(Some(Meta { kind: Kind::Dir, mode: 0o755, uid: 0, gid: 0, size: 0, dev: 0, ino: 0, nlink: 2 }));
        }
        let (parent, leaf) = owned_split(path)?;
        let shown = path.to_owned();
        self.run(move |w| match w.open_existing(&parent)? {
            Some((dir, _)) => io_ctx(lstat_at(&dir, &leaf), || format!("cannot stat {shown}")),
            None => Ok(None),
        })
    }

    /// Which folder `path` is now (device, inode), walking it without
    /// following any link: `None` when it is missing (or its name is too long
    /// to exist), or a link or not a folder is on the way. A record keeps it, so a removal can tell that the
    /// folder it wrote in was replaced (and its file went with it).
    pub fn dir_id(&self, path: &str) -> Result<Option<(u64, u64)>> {
        let path = path.to_owned();
        self.run(move |w| {
            let root = w.root.to_string_lossy();
            let mut fd = io_ctx(openat(libc::AT_FDCWD, &root, libc::O_RDONLY | libc::O_DIRECTORY, 0), || format!("cannot open {root}"))?;
            for comp in components(&path) {
                fd = match openat(fd.as_raw_fd(), comp, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0) {
                    Ok(f) => f,
                    Err(e)
                        if e.kind() == io::ErrorKind::NotFound
                            || matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR) | Some(libc::ENAMETOOLONG)) =>
                    {
                        return Ok(None)
                    }
                    Err(e) => bail!("cannot open {path}: {e}"),
                };
            }
            let m = io_ctx(fstat(&fd), || format!("cannot stat {path}"))?;
            Ok(Some((m.dev, m.ino)))
        })
    }

    /// A regular file's content and metadata (`None`: missing), at most `max`
    /// bytes (larger is a [`Refusal`]). A link or anything else is an error.
    pub fn read(&self, path: &str, max: u64) -> Result<Option<(Vec<u8>, Meta)>> {
        let (parent, leaf) = owned_split(path)?;
        let shown = path.to_owned();
        self.run(move |w| match w.open_existing(&parent)? {
            Some((dir, trust)) => read_at(w, &dir, trust, &leaf, &shown, max),
            None => Ok(None),
        })
    }

    /// [`Fs::run`] of `f` with a list for the folders it makes, which go to
    /// `made` when `f` fails or panics too (not when it is abandoned at the
    /// time limit: it may still be making them).
    fn run_making<R: Send + 'static>(&self, made: &mut Vec<String>, f: impl FnOnce(&Walk, &mut Vec<String>) -> Result<R> + Send + 'static) -> Result<R> {
        use std::sync::{Arc, Mutex, PoisonError};
        let shared = Arc::new(Mutex::new(Vec::new()));
        let theirs = Arc::clone(&shared);
        let r = self.run(move |w| {
            let mut mine = Vec::new();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(w, &mut mine)));
            theirs.lock().unwrap_or_else(PoisonError::into_inner).extend(mine);
            r.unwrap_or_else(|p| std::panic::resume_unwind(p))
        });
        made.append(&mut shared.lock().unwrap_or_else(PoisonError::into_inner));
        r
    }

    /// Writes `path` atomically with `mode` (and `owner`), creating missing
    /// folders (mode 0755), which go to `made`, whether the write succeeds or
    /// not. In a folder other users can write to, only a new file is created
    /// (in place, `O_EXCL`). An error before the file was changed is [`Unchanged`].
    /// Gives the folder it wrote in (device, inode), from the handle the write
    /// went through, so that a folder swapped in after the write is never taken
    /// for it; `None` in a dry run.
    pub fn write(&self, path: &str, content: &[u8], mode: u32, owner: Option<(u32, u32)>, made: &mut Vec<String>) -> Result<Option<(u64, u64)>> {
        if self.sys.dry_run {
            log::info!("dry-run: would write {path}");
            return Ok(None);
        }
        let (parent, leaf) = unchanged(owned_split(path))?;
        let (shown, content) = (path.to_owned(), content.to_vec());
        self.run_making(made, move |w, made| {
            let (dir, trust, existing, id) = unchanged((|| {
                let (dir, trust) = w.open_dir(&parent, Some(0o755), made)?;
                let id = io_ctx(fstat(&dir), || format!("cannot stat {parent}"))?;
                let existing = io_ctx(lstat_at(&dir, &leaf), || format!("cannot stat {shown}"))?;
                if let Some(m) = existing {
                    if m.kind != Kind::File {
                        bail!("{shown} exists and is not a regular file");
                    }
                    w.may_change(trust, &m, &shown)?;
                }
                if leaf.len() > NAME_MAX {
                    bail!("cannot write {shown}: {}", io::Error::from_raw_os_error(libc::ENAMETOOLONG));
                }
                Ok((dir, trust, existing, Some((id.dev, id.ino))))
            })())?;
            if existing.is_some() || trust == Trust::Trusted {
                write_at(&dir, &leaf, &content, mode, owner, &shown)?;
            } else {
                create_new_at(&dir, &leaf, &content, mode, owner, &shown)?;
            }
            Ok(id)
        })
    }

    /// Sets the mode of a file or folder. Every error but a time-out is
    /// [`Unchanged`]: a mode that could not be set is the one it was.
    pub fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        if self.sys.dry_run {
            return Ok(());
        }
        let (parent, leaf) = unchanged(owned_split(path))?;
        let shown = path.to_owned();
        self.run(move |w| {
            unchanged((|| {
                let (dir, trust) = w.open_dir(&parent, None, &mut Vec::new())?;
                let m = io_ctx(lstat_at(&dir, &leaf), || format!("cannot stat {shown}"))?.with_context(|| format!("{shown} is not there"))?;
                w.may_touch_file(trust, &m, &shown)?;
                let (fd, now) = w.open_checked(&dir, trust, &leaf, &m, &shown)?.with_context(|| format!("{shown} is not there"))?;
                if !matches!(now.kind, Kind::File | Kind::Dir) {
                    bail!("{shown} is not a file or folder");
                }
                // SAFETY: valid fd.
                io_ctx(first_change(&shown, || check(unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) })), || {
                    format!("cannot set the mode of {shown}")
                })
            })())
        })
    }

    /// Removes a file or symbolic link (never a folder). `Ok(false)`: it was not there.
    pub fn unlink(&self, path: &str) -> Result<bool> {
        let (parent, leaf) = owned_split(path)?;
        let (shown, dry) = (path.to_owned(), self.sys.dry_run);
        self.run(move |w| {
            let Some((dir, trust)) = w.open_existing(&parent)? else { return Ok(false) };
            match io_ctx(lstat_at(&dir, &leaf), || format!("cannot stat {shown}"))? {
                None => Ok(false),
                Some(m) if m.kind == Kind::Dir => bail!("{shown} is a folder"),
                Some(m) => {
                    w.may_change(trust, &m, &shown)?;
                    if !dry {
                        io_ctx(unlink_at(&dir, &leaf, false), || format!("cannot delete {shown}"))?;
                    }
                    Ok(true)
                }
            }
        })
    }

    /// Creates `path` and missing parents with `mode`; the folders it created
    /// go to `made`, whether it succeeds or not.
    pub fn mkdirs(&self, path: &str, mode: u32, made: &mut Vec<String>) -> Result<()> {
        if self.sys.dry_run {
            return Ok(());
        }
        let path = path.to_owned();
        self.run_making(made, move |w, made| w.open_dir(&path, Some(mode), made).map(drop))
    }

    /// Removes an empty folder. `Ok(false)`: not empty, or not there.
    pub fn rmdir(&self, path: &str) -> Result<bool> {
        if self.sys.dry_run {
            return Ok(true);
        }
        let (parent, leaf) = owned_split(path)?;
        let shown = path.to_owned();
        self.run(move |w| {
            let Some((dir, trust)) = w.open_existing(&parent)? else { return Ok(false) };
            match io_ctx(lstat_at(&dir, &leaf), || format!("cannot stat {shown}"))? {
                Some(m) if m.kind == Kind::Dir => w.may_change(trust, &m, &shown)?,
                _ => return Ok(false),
            }
            match first_change(&shown, || unlink_at(&dir, &leaf, true)) {
                Ok(()) => Ok(true),
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST)) => Ok(false),
                Err(e) => bail!("cannot delete {shown}: {e}"),
            }
        })
    }

    /// The entries of folder `path` (never following a link) with their metadata.
    pub fn list(&self, path: &str) -> Result<Vec<(String, Meta)>> {
        let path = path.to_owned();
        self.run(move |w| {
            let (dir, _) = w.open_dir(&path, None, &mut Vec::new())?;
            let (names, _) = io_ctx(list_at(&dir), || format!("cannot list {path}"))?;
            let mut out = Vec::new();
            for n in names {
                if let Some(m) = io_ctx(lstat_at(&dir, &n), || format!("cannot stat {path}/{n}"))? {
                    out.push((n, m));
                }
            }
            Ok(out)
        })
    }

    /// Deletes in folder `path` what `opts` asks for, depth first, never
    /// following a link (a link counts as a file) and checking every path
    /// against [`refused`] and the folder rules. Errors are collected, not fatal.
    pub fn delete_tree(&self, path: &str, opts: DeleteOptions) -> Result<Deleted> {
        let (dry, path) = (self.sys.dry_run, path.to_owned());
        self.run(move |w| {
            let mut out = Deleted::default();
            let (dir, trust) = w.open_dir(&path, None, &mut Vec::new())?;
            let empty = delete_in(w, &dir, trust, &path, opts, dry, &mut out);
            if opts.folder && empty {
                if let Some(why) = refused(&path, true) {
                    out.refused.push(why);
                } else {
                    let (parent, leaf) = split(&path)?;
                    let (pdir, ptrust) = w.open_dir(parent, None, &mut Vec::new())?;
                    let m = lstat_at(&pdir, leaf)?;
                    if let Some(Err(e)) = m.map(|m| w.may_change(ptrust, &m, &path)) {
                        out.refused.push(refusal(&e).unwrap_or_else(|| format!("{e:#}")));
                    } else if m.is_some_and(|m| m.read_only() && !opts.read_only) {
                        out.errors.push(format!("{path}: read-only, kept"));
                    } else if !dry {
                        match unlink_at(&pdir, leaf, true) {
                            Ok(()) => out.removed += 1,
                            Err(e) => out.errors.push(format!("{path}: {e}")),
                        }
                    } else {
                        out.removed += 1;
                    }
                }
            }
            Ok(out)
        })
    }
}

/// Deletes in `dir` (at `path`, trusted `trust`) what `opts` asks for; returns whether it is now empty.
fn delete_in(w: &Walk, dir: &OwnedFd, trust: Trust, path: &str, opts: DeleteOptions, dry: bool, out: &mut Deleted) -> bool {
    let (names, other) = match list_at(dir) {
        Ok(x) => x,
        Err(e) => {
            out.errors.push(format!("{path}: {e}"));
            return false;
        }
    };
    let mut empty = other == 0;
    for name in names {
        let child = if path == "/" { format!("/{name}") } else { format!("{path}/{name}") };
        let meta = match lstat_at(dir, &name) {
            Ok(Some(m)) => m,
            Ok(None) => continue,
            Err(e) => {
                out.errors.push(format!("{child}: {e}"));
                empty = false;
                continue;
            }
        };
        let wanted = if meta.kind == Kind::Dir { opts.subfolders } else { opts.files };
        if !wanted {
            empty = false;
            continue;
        }
        let rule = refused(&child, true).map(Ok).or_else(|| w.may_change(trust, &meta, &child).err().map(|e| refusal(&e).ok_or(e)));
        match rule {
            Some(Ok(why)) => {
                out.refused.push(why);
                empty = false;
                continue;
            }
            Some(Err(e)) => {
                out.errors.push(format!("{e:#}"));
                empty = false;
                continue;
            }
            None => {}
        }
        if meta.kind == Kind::Dir {
            let sub = match openat(dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0) {
                Ok(s) => s,
                Err(e) => {
                    out.errors.push(format!("{child}: {e}"));
                    empty = false;
                    continue;
                }
            };
            let sub_trust = match fstat(&sub) {
                Ok(m) => w.trust(&m),
                Err(e) => {
                    out.errors.push(format!("{child}: {e}"));
                    empty = false;
                    continue;
                }
            };
            if !delete_in(w, &sub, sub_trust, &child, opts, dry, out) {
                empty = false;
                continue;
            }
        }
        if meta.read_only() && meta.kind != Kind::Symlink && !opts.read_only {
            out.errors.push(format!("{child}: read-only, kept"));
            empty = false;
            continue;
        }
        if dry {
            out.removed += 1;
            continue;
        }
        match unlink_at(dir, &name, meta.kind == Kind::Dir) {
            Ok(()) => out.removed += 1,
            Err(e) => {
                out.errors.push(format!("{child}: {e}"));
                empty = false;
            }
        }
    }
    empty
}

/// Whether `name` matches a Windows-style mask with `*` and `?` (case-sensitive).
pub fn wildcard_match(mask: &str, name: &str) -> bool {
    fn go(m: &[char], n: &[char]) -> bool {
        match (m.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => go(&m[1..], n) || (!n.is_empty() && go(m, &n[1..])),
            (Some('?'), Some(_)) => go(&m[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => go(&m[1..], &n[1..]),
            _ => false,
        }
    }
    let (m, n): (Vec<char>, Vec<char>) = (mask.chars().collect(), name.chars().collect());
    // "*.*" means every file on Windows, dotted or not.
    mask == "*.*" || go(&m, &n)
}

pub fn has_wildcard(s: &str) -> bool {
    s.contains(['*', '?'])
}

/// What removing a folder lgp made did to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MadeDir {
    Removed,
    /// Still there: it holds something.
    Kept,
    /// Protected, gone, not a folder, or in a folder that is gone or now a
    /// link (never followed): left alone.
    Skipped,
}

/// Removes the folders lgp made (as an item's record lists them), each only
/// if it is empty: deepest first, so a folder's subfolders go before it
/// whatever order the record has them in (ties newest first), and each once.
/// `each` hears of every folder as it is tried, so what was removed before an
/// error is still reported.
pub(crate) fn remove_made_dirs(fs: &Fs, made: &[String], mut each: impl FnMut(&str, MadeDir)) -> Result<()> {
    let mut order: Vec<&str> = Vec::new();
    for d in made.iter().rev() {
        if !order.contains(&d.as_str()) {
            order.push(d);
        }
    }
    // Stable: folders as deep keep the newest first.
    order.sort_by_key(|d| std::cmp::Reverse(components(d).count()));
    for d in order {
        let what = if refused(d, true).is_some() || fs.dir_id(split(d)?.0)?.is_none() || !fs.meta(d)?.is_some_and(|m| m.kind == Kind::Dir) {
            MadeDir::Skipped
        } else if fs.rmdir(d)? {
            MadeDir::Removed
        } else {
            MadeDir::Kept
        };
        each(d, what);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::testing;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rules() {
        for (p, delete) in [
            ("/", false),
            ("/proc/sys/kernel/x", false),
            ("/sys", false),
            ("/dev/sda", false),
            ("/run/x", false),
            ("/boot/grub/grub.cfg", false),
            ("/etc/passwd", false),
            ("/etc/passwd-", false),
            ("/etc/shadow.lock", false),
            ("/etc/group", false),
            ("/etc/gshadow+", false),
            ("/etc/sudoers", false),
            ("/etc/sudoers.d/x", false),
            ("/etc/sudoers.d", true),
            ("/etc/pam.d/common-auth", false),
            ("/etc/.pwd.lock", false),
            ("/etc/ssh/sshd_config", false),
            ("/etc/ssh/sshd_config.d/50-x.conf", false),
            ("/etc/lgp/environment", false),
            ("/var/lib/lgp/state.json", false),
            ("/var/cache/lgp", true),
            ("/etc", true),
            ("/home", true),
            ("/x.txt", true),
            ("relative", false),
            // The review's additions.
            ("/etc/krb5.keytab", false),
            ("/etc/krb5.conf", false),
            ("/etc/krb5.conf.d/x.conf", false),
            ("/etc/security/limits.conf", false),
            ("/etc/crontab", false),
            ("/etc/cron.d/x", false),
            ("/etc/cron.daily/x", false),
            ("/etc/systemd/system/x.service", false),
            ("/etc/sssd/sssd.conf", false),
            ("/etc/selinux/config", false),
            ("/etc/apparmor.d/x", false),
            ("/etc/apparmor/parser.conf", false),
            ("/root/.bashrc", false),
            ("/usr/bin/sudo", false),
            ("/usr/lib/x", false),
            ("/usr", false),
            ("/var/spool/cron/crontabs/root", false),
            ("/lib/x", false),
            ("/lib64/ld-linux-x86-64.so.2", false),
            ("/libx32/x", false),
            ("/bin/sh", false),
            ("/sbin/init", false),
        ] {
            assert!(refused(p, delete).is_some(), "{p} {delete}");
        }
        for (p, delete) in [
            ("/etc/groups.conf", false),
            ("/etc/passwdqc.conf", false),
            ("/etc/ssh/ssh_config", false),
            ("/var/lib/lgpx", true),
            ("/srv/app/x", true),
            ("/opt/app", true),
            ("/x.txt", false),
            ("/home/jdoe/Desktop/a.desktop", true),
            ("/procfs/x", false),
            ("/usr/local/share/applications/a.desktop", true),
            ("/usr/local/bin/tool", false),
            ("/usrx/y", false),
            ("/etc/xdg/autostart/a.desktop", true),
            ("/etc/acme/acme.conf", true),
            ("/var/lib/Acme/x", true),
        ] {
            assert_eq!(refused(p, delete), None, "{p} {delete}");
        }
    }

    #[test]
    fn wildcards() {
        assert!(wildcard_match("*.conf", "app.conf"));
        assert!(!wildcard_match("*.conf", "app.conf.bak"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(wildcard_match("*.*", "README"));
        assert!(wildcard_match("*", ".hidden"));
        assert!(!wildcard_match("A*", "abc"), "case-sensitive like Linux");
    }

    #[test]
    fn symlinks_are_resolved_and_never_followed() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        std::fs::create_dir_all(sys.path("/etc")).unwrap();
        std::fs::create_dir_all(sys.path("/opt")).unwrap();
        // /opt/app -> /etc: relative, and absolute (both stay under the root).
        std::os::unix::fs::symlink("../etc", sys.path("/opt/app")).unwrap();
        std::os::unix::fs::symlink("/etc", sys.path("/opt/abs")).unwrap();
        assert_eq!(fs.resolve("/opt/app/passwd").unwrap(), "/etc/passwd");
        assert_eq!(fs.resolve("/opt/abs/passwd").unwrap(), "/etc/passwd");
        assert_eq!(fs.resolve("/opt/app/new/dir/f").unwrap(), "/etc/new/dir/f");
        assert_eq!(fs.resolve_parent("/opt/app").unwrap(), "/opt/app");
        // Walking a path with a link in it fails instead of following it.
        assert!(fs.write("/opt/app/x", b"x", 0o644, None, &mut Vec::new()).unwrap_err().to_string().contains("symbolic link"));
        assert!(!sys.path("/etc/x").exists());
        // A link as the last component is removed itself, not its target.
        std::fs::write(sys.path("/etc/target"), "t").unwrap();
        std::os::unix::fs::symlink("../etc/target", sys.path("/opt/link")).unwrap();
        assert_eq!(fs.meta("/opt/link").unwrap().unwrap().kind, Kind::Symlink);
        assert!(fs.read("/opt/link", MAX_FILE).is_err());
        assert!(fs.write("/opt/link", b"x", 0o644, None, &mut Vec::new()).is_err(), "not written through");
        assert!(fs.unlink("/opt/link").unwrap());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/target")).unwrap(), "t");
        // A loop ends.
        std::os::unix::fs::symlink("loop", sys.path("/opt/loop")).unwrap();
        assert!(fs.resolve("/opt/loop/x").unwrap_err().to_string().contains("too many"));
    }

    /// Plays the review's attack: an ordinary user's link (here: every file of
    /// the test run belongs to an "ordinary user", root alone is trusted).
    #[test]
    fn computer_scope_follows_only_roots_links() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/var/log")).unwrap();
        std::fs::write(sys.path("/var/log/syslog.log"), "x").unwrap();
        std::fs::create_dir_all(sys.path("/tmp")).unwrap();
        std::os::unix::fs::symlink("/var/log", sys.path("/tmp/build")).unwrap();
        let mut fs = Fs::new(&sys, None);
        fs.trusted = 0;
        let e = fs.resolve("/tmp/build/syslog.log").unwrap_err();
        assert_eq!(
            refusal(&e).as_deref(),
            Some(&*format!(
                "refused: /tmp/build is a symbolic link owned by uid {} (on the way to /tmp/build/syslog.log); lgp follows only links that root owns",
                unsafe { libc::geteuid() }
            ))
        );
        assert!(fs.resolve_parent("/tmp/build/x").is_err());
        // The same link, when its owner is trusted (root), is followed.
        fs.trusted = unsafe { libc::geteuid() };
        assert_eq!(fs.resolve("/tmp/build/syslog.log").unwrap(), "/var/log/syslog.log");
        // A user's own links are theirs to follow in user scope (as the user).
        let user = Fs::new(&sys, Some(UserCreds { uid: 1500, gid: 1500, groups: vec![1500] }));
        assert_eq!(user.resolve("/tmp/build/syslog.log").unwrap(), "/var/log/syslog.log");
    }

    #[test]
    fn folders_others_can_write_to() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let chmod = |p: &str, m: u32| std::fs::set_permissions(sys.path(p), std::fs::Permissions::from_mode(m)).unwrap();
        // A sticky shared folder (/tmp), and a writable one without the sticky bit.
        fs.mkdirs("/tmp", 0o755, &mut Vec::new()).unwrap();
        chmod("/tmp", 0o1777);
        fs.mkdirs("/srv/drop", 0o755, &mut Vec::new()).unwrap();
        chmod("/srv/drop", 0o777);
        std::fs::write(sys.path("/srv/drop/theirs"), "t").unwrap();

        // New files: created in place (no temporary name).
        fs.write("/tmp/new.txt", b"n", 0o644, None, &mut Vec::new()).unwrap();
        fs.write("/srv/drop/new.txt", b"n", 0o644, None, &mut Vec::new()).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/srv/drop/new.txt")).unwrap(), "n");
        // New folders too; once made, the folder could have been swapped for another, so it is not used again.
        fs.write("/srv/drop/made/f", b"f", 0o644, None, &mut Vec::new()).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/srv/drop/made/f")).unwrap(), "f");
        assert!(refusal(&fs.write("/srv/drop/made/f", b"g", 0o644, None, &mut Vec::new()).unwrap_err())
            .unwrap()
            .contains("/srv/drop/made is in a folder other users can write to"));
        // Existing entries in the non-sticky folder: refused, whoever owns them.
        for e in [
            fs.write("/srv/drop/theirs", b"x", 0o644, None, &mut Vec::new()).unwrap_err(),
            fs.unlink("/srv/drop/theirs").unwrap_err(),
            fs.chmod("/srv/drop/theirs", 0o600).unwrap_err(),
            fs.read("/srv/drop/theirs", MAX_FILE).unwrap_err(),
        ] {
            assert!(refusal(&e).unwrap().contains("/srv/drop/theirs is in a folder other users can write to"), "{e:#}");
        }
        assert_eq!(std::fs::read_to_string(sys.path("/srv/drop/theirs")).unwrap(), "t");
        // The sticky folder: entries the trusted owner has are fine.
        fs.write("/tmp/new.txt", b"m", 0o644, None, &mut Vec::new()).unwrap();
        assert!(fs.unlink("/tmp/new.txt").unwrap());
        // Deleting a tree in the non-sticky folder keeps everything.
        let all = DeleteOptions { folder: true, subfolders: true, files: true, read_only: true };
        let d = fs.delete_tree("/srv/drop", all).unwrap();
        assert!(d.removed == 0 && d.refused.len() == 3, "{d:?}");
        assert!(sys.path("/srv/drop/theirs").exists());

        // An ordinary user's folder (root alone trusted): nothing below it but new entries.
        let mut strict = Fs::new(&sys, None);
        strict.trusted = 0;
        let e = strict.write("/srv/drop/made/f", b"x", 0o644, None, &mut Vec::new()).unwrap_err();
        assert!(refusal(&e).is_some(), "{e:#}");
        fs.write("/tmp/mine", b"m", 0o644, None, &mut Vec::new()).unwrap();
        assert!(refusal(&strict.read("/tmp/mine", MAX_FILE).unwrap_err()).is_some(), "/tmp is an ordinary user's now");
    }

    /// A file with more than one link in a sticky folder others can write to:
    /// its other names are outside what lgp judged, so the file's content and
    /// mode are left as they are. Its name may still be replaced or deleted.
    #[test]
    fn files_with_other_links_in_shared_folders_keep_content_and_mode() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        fs.mkdirs("/tmp", 0o755, &mut Vec::new()).unwrap();
        std::fs::set_permissions(sys.path("/tmp"), std::fs::Permissions::from_mode(0o1777)).unwrap();
        fs.write("/srv/keep/data", b"keep", 0o640, None, &mut Vec::new()).unwrap();
        let link = |name: &str| std::fs::hard_link(sys.path("/srv/keep/data"), sys.path(name)).unwrap();
        let mode = || format!("{:o}", std::fs::metadata(sys.path("/srv/keep/data")).unwrap().permissions().mode() & 0o7777);
        let kept = |after: &str| {
            assert_eq!(mode(), "640", "after {after}: the other name's mode is kept");
            assert_eq!(std::fs::read_to_string(sys.path("/srv/keep/data")).unwrap(), "keep", "after {after}");
        };

        // The file itself: neither read nor its mode changed.
        link("/tmp/data");
        let tries = [("chmod", fs.chmod("/tmp/data", 0o666).err()), ("read", fs.read("/tmp/data", MAX_FILE).err())];
        kept("chmod and read");
        for (op, e) in tries {
            let e = e.unwrap_or_else(|| panic!("{op} of /tmp/data went ahead"));
            assert!(refusal(&e).is_some_and(|r| r.contains("/tmp/data has other links")), "{op}: {e:#}");
        }

        // The name: replaced (a new file renamed over it) or deleted, the other name untouched.
        fs.write("/tmp/data", b"changed", 0o600, None, &mut Vec::new()).unwrap();
        kept("write");
        assert_eq!(std::fs::read_to_string(sys.path("/tmp/data")).unwrap(), "changed");
        assert_eq!(std::fs::metadata(sys.path("/tmp/data")).unwrap().nlink(), 1, "a new file");
        link("/tmp/gone");
        assert!(fs.unlink("/tmp/gone").unwrap());
        kept("unlink");
        assert!(!sys.path("/tmp/gone").exists());
        link("/tmp/swept");
        let d = fs.delete_tree("/tmp", DeleteOptions { files: true, ..Default::default() }).unwrap();
        assert!(d.removed == 2 && d.refused.is_empty() && d.errors.is_empty(), "{d:?}");
        kept("delete_tree");
        assert_eq!(std::fs::metadata(sys.path("/srv/keep/data")).unwrap().nlink(), 1);
        // In a folder no one else can write to, the links are the trusted owner's: unchanged.
        link("/srv/keep/second");
        fs.chmod("/srv/keep/data", 0o600).unwrap();
        assert_eq!(mode(), "600");

        // A file with one link that the trusted owner has is still lgp's to change.
        fs.write("/tmp/mine", b"one", 0o644, None, &mut Vec::new()).unwrap();
        fs.write("/tmp/mine", b"two", 0o600, None, &mut Vec::new()).unwrap();
        fs.chmod("/tmp/mine", 0o640).unwrap();
        let (content, meta) = fs.read("/tmp/mine", MAX_FILE).unwrap().unwrap();
        assert_eq!((content.as_slice(), meta.mode), (&b"two"[..], 0o640));
        assert!(fs.unlink("/tmp/mine").unwrap());
    }

    /// What lgp opens is checked again on the open file: the name may point at
    /// another file by then, or the file may have gained a link.
    #[test]
    fn the_open_file_is_checked_again() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        fs.mkdirs("/tmp", 0o755, &mut Vec::new()).unwrap();
        std::fs::set_permissions(sys.path("/tmp"), std::fs::Permissions::from_mode(0o1777)).unwrap();
        fs.write("/tmp/a", b"a", 0o644, None, &mut Vec::new()).unwrap();
        fs.write("/tmp/b", b"b", 0o644, None, &mut Vec::new()).unwrap();
        let w = fs.walk();
        let (dir, trust) = w.open_dir("/tmp", None, &mut Vec::new()).unwrap();
        assert_eq!(trust, Trust::Shared);
        let judged = lstat_at(&dir, "a").unwrap().unwrap();
        assert_eq!(judged.nlink, 1);
        assert!(w.open_checked(&dir, trust, "a", &judged, "/tmp/a").unwrap().is_some());

        // Another file renamed over the name after the check.
        std::fs::rename(sys.path("/tmp/b"), sys.path("/tmp/a")).unwrap();
        let e = w.open_checked(&dir, trust, "a", &judged, "/tmp/a").unwrap_err();
        assert!(refusal(&e).is_some_and(|r| r.contains("/tmp/a was replaced by another file")), "{e:#}");

        // A second link made after the check.
        let judged = lstat_at(&dir, "a").unwrap().unwrap();
        std::fs::hard_link(sys.path("/tmp/a"), sys.path("/srv-b")).unwrap();
        let e = w.open_checked(&dir, trust, "a", &judged, "/tmp/a").unwrap_err();
        assert!(refusal(&e).is_some_and(|r| r.contains("/tmp/a has other links")), "{e:#}");

        // Gone after the check.
        std::fs::remove_file(sys.path("/tmp/a")).unwrap();
        assert!(w.open_checked(&dir, trust, "a", &judged, "/tmp/a").unwrap().is_none());
    }

    #[test]
    fn reads_are_bounded() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        fs.write("/srv/big", &[b'x'; 2048], 0o644, None, &mut Vec::new()).unwrap();
        assert_eq!(fs.read("/srv/big", 4096).unwrap().unwrap().0.len(), 2048);
        let e = fs.read("/srv/big", 1024).unwrap_err();
        assert!(refusal(&e).unwrap().contains("larger than 1 KiB"), "{e:#}");
        // A sparse giant is refused from its size, without reading it.
        let f = std::fs::File::create(sys.path("/srv/sparse")).unwrap();
        f.set_len(100 << 30).unwrap();
        assert!(refusal(&fs.read("/srv/sparse", MAX_FILE).unwrap_err()).is_some());
        // A FIFO does not block (O_NONBLOCK) and is not a file.
        let fifo = CString::new(sys.path("/srv/fifo").to_string_lossy().into_owned()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        let started = std::time::Instant::now();
        assert!(fs.read("/srv/fifo", MAX_FILE).unwrap_err().to_string().contains("not a regular file"));
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn operations_have_a_time_limit() {
        let (_d, sys, _) = testing::sys();
        let mut fs = Fs::new(&sys, None);
        fs.timeout = Duration::from_millis(100);
        let started = std::time::Instant::now();
        let e = fs.run(|_| -> Result<()> {
            std::thread::sleep(Duration::from_secs(3));
            Ok(())
        });
        assert!(e.unwrap_err().to_string().contains("took longer than"));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn never_as_root_for_a_user() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/home/x")).unwrap();
        std::fs::write(sys.path("/home/x/f"), "f").unwrap();
        let fs = Fs::new(&sys, Some(UserCreds { uid: 0, gid: 0, groups: vec![] }));
        assert!(fs.unlink("/home/x/f").unwrap_err().to_string().contains("as root"));
        assert!(fs.meta("/home/x/f").is_err());
        assert!(sys.path("/home/x/f").exists());
    }

    /// The file system ids change, the real/effective/saved ids do not (so the
    /// user cannot signal or prlimit the thread). As root, the switch is also
    /// checked against the kernel's permission checks.
    #[test]
    fn only_the_file_system_credentials_change() {
        let getres = || {
            let (mut r, mut e, mut s) = (0, 0, 0);
            // SAFETY: valid out pointers.
            unsafe { libc::getresuid(&mut r, &mut e, &mut s) };
            (r, e, s)
        };
        let before = getres();
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let root = euid == 0;
        let target = if root { UserCreds { uid: 65534, gid: 65534, groups: vec![65534] } } else { UserCreds { uid: euid, gid: egid, groups: vec![egid] } };
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("made-by-user");
        std::thread::spawn(move || {
            switch_fs_creds(&target, root).unwrap();
            assert_eq!(fs_ids(), (target.uid, target.gid));
            assert_eq!(getres(), before, "real, effective and saved uid unchanged");
            if root {
                // Root's tempdir is 0700: the user may not write there.
                assert!(std::fs::write(&p, "x").is_err());
            }
        })
        .join()
        .unwrap();
        // The other threads kept their file system ids.
        assert_eq!(fs_ids(), (euid, egid));
    }

    #[test]
    fn writes_are_atomic_and_create_folders() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let mut created = Vec::new();
        fs.write("/srv/a/b/f.txt", b"one", 0o640, None, &mut created).unwrap();
        assert_eq!(created, vec!["/srv".to_string(), "/srv/a".into(), "/srv/a/b".into()]);
        assert_eq!(std::fs::metadata(sys.path("/srv/a")).unwrap().permissions().mode() & 0o777, 0o755);
        let (content, meta) = fs.read("/srv/a/b/f.txt", MAX_FILE).unwrap().unwrap();
        assert_eq!((content.as_slice(), meta.mode, meta.kind, meta.size), (&b"one"[..], 0o640, Kind::File, 3));
        created.clear();
        fs.write("/srv/a/b/f.txt", b"two", 0o444, None, &mut created).unwrap();
        assert!(created.is_empty());
        assert_eq!(std::fs::read_to_string(sys.path("/srv/a/b/f.txt")).unwrap(), "two");
        assert!(fs.meta("/srv/a/b/f.txt").unwrap().unwrap().read_only());
        assert_eq!(std::fs::read_dir(sys.path("/srv/a/b")).unwrap().count(), 1, "no temporary file left");
        fs.chmod("/srv/a/b/f.txt", 0o600).unwrap();
        assert_eq!(fs.meta("/srv/a/b/f.txt").unwrap().unwrap().mode, 0o600);
        assert!(fs.write("/srv/a", b"x", 0o644, None, &mut Vec::new()).is_err(), "a folder is not replaced by a file");
        assert!(!fs.rmdir("/srv/a/b").unwrap(), "not empty");
        assert!(fs.unlink("/srv/a/b/f.txt").unwrap());
        assert!(!fs.unlink("/srv/a/b/f.txt").unwrap());
        assert!(fs.rmdir("/srv/a/b").unwrap());
        assert_eq!(fs.meta("/nope/x").unwrap(), None);
        assert_eq!(fs.read("/nope/x", MAX_FILE).unwrap(), None);
    }

    fn names_in(sys: &Sys, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(sys.path(dir)).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Files that have the names earlier versions of lgp used for their
    /// temporary files are someone's: a write next to them leaves them.
    #[test]
    fn a_write_leaves_files_named_like_temporary_files() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let long = "l".repeat(240);
        std::fs::create_dir_all(sys.path("/srv/d")).unwrap();
        for n in [".f.txt.lgp-tmp", ".lgp-tmp"] {
            std::fs::write(sys.path(format!("/srv/d/{n}")), format!("{n} is mine")).unwrap();
        }
        fs.write("/srv/d/f.txt", b"one", 0o644, None, &mut Vec::new()).unwrap();
        fs.write("/srv/d/f.txt", b"two", 0o644, None, &mut Vec::new()).unwrap();
        fs.write(&format!("/srv/d/{long}"), b"long", 0o644, None, &mut Vec::new()).unwrap();
        assert_eq!(std::fs::read_to_string(sys.path("/srv/d/f.txt")).unwrap(), "two");
        assert_eq!(std::fs::read_to_string(sys.path(format!("/srv/d/{long}"))).unwrap(), "long");
        for n in [".f.txt.lgp-tmp", ".lgp-tmp"] {
            assert_eq!(std::fs::read_to_string(sys.path(format!("/srv/d/{n}"))).unwrap(), format!("{n} is mine"));
        }
        assert_eq!(names_in(&sys, "/srv/d").len(), 4, "no temporary file left: {:?}", names_in(&sys, "/srv/d"));
    }

    /// A temporary name that is taken is skipped, never removed; when every
    /// name tried is taken, the write fails and removes nothing.
    #[test]
    fn taken_temporary_names_are_skipped_not_removed() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/srv/d")).unwrap();
        for n in ["t-0", "t-1"] {
            std::fs::write(sys.path(format!("/srv/d/.f.txt.lgp-tmp.{n}")), n).unwrap();
        }
        let dir = openat(libc::AT_FDCWD, &sys.path("/srv/d").to_string_lossy(), libc::O_RDONLY | libc::O_DIRECTORY, 0).unwrap();
        let mut n = 0;
        let (tmp, fd) = create_temp_at(&dir, "f.txt", || {
            n += 1;
            format!("t-{}", n - 1)
        })
        .unwrap();
        assert_eq!(tmp, ".f.txt.lgp-tmp.t-2");
        drop(fd);
        unlink_at(&dir, &tmp, false).unwrap();
        let e = create_temp_at(&dir, "f.txt", || "t-0".into()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        for n in ["t-0", "t-1"] {
            assert_eq!(std::fs::read_to_string(sys.path(format!("/srv/d/.f.txt.lgp-tmp.{n}"))).unwrap(), n);
        }
        assert_eq!(names_in(&sys, "/srv/d").len(), 2);
    }

    /// Temporary names fit in NAME_MAX whatever the target's name, keep the
    /// part that tells writes apart, and differ from one write to the next.
    #[test]
    fn temporary_names_are_unique_and_fit_in_name_max() {
        // With this unique part 214 bytes of the name fit: "x" + "é"... and both
        // 4-byte names put that cut inside a character, "é"... on a boundary.
        let names = [
            "f".to_string(),
            "a".repeat(200),
            "b".repeat(255),
            "é".repeat(127),
            format!("x{}", "é".repeat(127)),
            "𝄞".repeat(63),
            format!("x{}", "𝄞".repeat(63)),
        ];
        for name in names {
            let t = temp_name(&name, "4294967295-18446744073709551615");
            assert!(t.len() <= NAME_MAX, "{} bytes", t.len());
            if name.len() > 214 {
                assert!(t.len() > NAME_MAX - 4, "cut at the last boundary that fits: {} bytes", t.len());
            }
            assert!(t.starts_with('.') && t.ends_with(".lgp-tmp.4294967295-18446744073709551615"), "{t}");
            assert!(name.starts_with(t[1..].split(".lgp-tmp.").next().unwrap()), "a prefix of the name: {t}");
        }
        assert_eq!(temp_name("f.txt", "1-2"), ".f.txt.lgp-tmp.1-2");

        // Two long names in one folder: both written; each write had a name of its own.
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/srv/d")).unwrap();
        let dir = openat(libc::AT_FDCWD, &sys.path("/srv/d").to_string_lossy(), libc::O_RDONLY | libc::O_DIRECTORY, 0).unwrap();
        let (a, b) = ("a".repeat(255), "b".repeat(255));
        let (ta, fa) = create_temp_at(&dir, &a, next_unique).unwrap();
        let (tb, fb) = create_temp_at(&dir, &b, next_unique).unwrap();
        assert_ne!(ta, tb);
        let (ta2, fa2) = create_temp_at(&dir, &a, next_unique).unwrap();
        assert_ne!(ta, ta2, "the same target, two writes at once");
        drop((fa, fb, fa2));
        for t in [&ta, &tb, &ta2] {
            unlink_at(&dir, t, false).unwrap();
        }
        let fs = Fs::new(&sys, None);
        fs.write(&format!("/srv/d/{a}"), b"A", 0o644, None, &mut Vec::new()).unwrap();
        fs.write(&format!("/srv/d/{b}"), b"B", 0o644, None, &mut Vec::new()).unwrap();
        assert_eq!(names_in(&sys, "/srv/d"), vec![a.clone(), b.clone()]);
        assert_eq!(std::fs::read_to_string(sys.path(format!("/srv/d/{a}"))).unwrap(), "A");
        assert_eq!(std::fs::read_to_string(sys.path(format!("/srv/d/{b}"))).unwrap(), "B");
    }

    /// A write that fails after its temporary file was made removes that file
    /// only: the target and the folder's other files are left as they were,
    /// so the error is [`Unchanged`] (AC1).
    #[test]
    fn a_failed_write_removes_only_its_temporary_file() {
        let (_d, sys, _) = testing::sys();
        std::fs::create_dir_all(sys.path("/srv/d/f.txt/inside")).unwrap();
        std::fs::create_dir_all(sys.path("/srv/d/e.txt")).unwrap();
        std::fs::write(sys.path("/srv/d/.f.txt.lgp-tmp"), "mine").unwrap();
        std::fs::write(sys.path("/srv/d/other"), "other").unwrap();
        let dir = openat(libc::AT_FDCWD, &sys.path("/srv/d").to_string_lossy(), libc::O_RDONLY | libc::O_DIRECTORY, 0).unwrap();
        // The rename is blocked by a folder, empty or not (EISDIR).
        for name in ["f.txt", "e.txt"] {
            let e = write_at(&dir, name, b"x", 0o644, None, &format!("/srv/d/{name}")).unwrap_err();
            assert!(!may_have_changed(&e) && format!("{e:#}").contains("cannot replace"), "{name}: {e:#}");
        }
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            // Giving the file to root is refused when not root: a failure before the rename.
            let e = write_at(&dir, "g.txt", b"x", 0o644, Some((0, 0)), "/srv/d/g.txt").unwrap_err();
            assert!(!may_have_changed(&e), "{e:#}");
        }
        assert_eq!(names_in(&sys, "/srv/d"), vec![".f.txt.lgp-tmp", "e.txt", "f.txt", "other"]);
        assert!(names_in(&sys, "/srv/d/e.txt").is_empty());
        assert_eq!(names_in(&sys, "/srv/d/f.txt"), vec!["inside"]);
        assert_eq!(std::fs::read_to_string(sys.path("/srv/d/.f.txt.lgp-tmp")).unwrap(), "mine");
        assert_eq!(std::fs::read_to_string(sys.path("/srv/d/other")).unwrap(), "other");
    }

    /// A folder made is handed back from the moment it exists: also when a
    /// later step fails (here the reopen right after it was made, injected) or
    /// the operation panics, so the caller records it (AC4, AC5).
    #[test]
    fn made_folders_are_handed_back_from_the_moment_they_exist() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        FAULT_FOR_TESTS.with(|x| *x.borrow_mut() = Some((Fault::AfterChange, "/srv/a".into())));
        let mut made = Vec::new();
        let e = fs.mkdirs("/srv/a/b", 0o755, &mut made).unwrap_err();
        FAULT_FOR_TESTS.with(|x| *x.borrow_mut() = None);
        assert!(format!("{e:#}").contains("injected"), "{e:#}");
        assert_eq!(made, vec!["/srv".to_string(), "/srv/a".into()]);
        assert!(sys.path("/srv/a").is_dir() && !sys.path("/srv/a/b").exists());

        let mut made = Vec::new();
        let e = fs
            .run_making(&mut made, |w, made| -> Result<()> {
                w.open_dir("/srv/c", Some(0o755), made)?;
                panic!("a panic after making a folder");
            })
            .unwrap_err();
        assert!(e.to_string().contains("panicked"), "{e:#}");
        assert_eq!(made, vec!["/srv/c".to_string()]);
    }

    /// A folder lgp made that is another user's by the time it is reopened was
    /// replaced: the operation is refused and the folder is not handed back,
    /// so removing the item never deletes it (AC4, AC5). (Root's folders are
    /// always trusted, so this plays the swap only when not running as root.)
    #[test]
    fn a_made_folder_replaced_by_another_users_is_not_handed_back() {
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        if euid == 0 {
            return;
        }
        let (_d, sys, _) = testing::sys();
        TRUSTED_FOR_TESTS.with(|t| t.set(Some(euid + 1)));
        let fs = Fs::new(&sys, None);
        TRUSTED_FOR_TESTS.with(|t| t.set(None));
        let mut made = Vec::new();
        let e = fs.mkdirs("/srv/x/y", 0o755, &mut made).unwrap_err();
        assert!(refusal(&e).is_some_and(|r| r.contains("/srv was replaced by another user's folder")), "{e:#}");
        assert_eq!(made, Vec::<String>::new());
    }

    /// What an error says about the target: a failure before the first change
    /// is [`Unchanged`] (AC1, AC6), one after it or a time-out is not (AC3);
    /// folders made before a failure are handed back (AC4, AC5); a name too
    /// long for any entry is never there (AC7).
    #[test]
    fn errors_say_whether_the_target_changed() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let inject = |f: Option<(Fault, &str)>| FAULT_FOR_TESTS.with(|x| *x.borrow_mut() = f.map(|(a, p)| (a, p.to_owned())));

        inject(Some((Fault::BeforeChange, "/srv/a/f")));
        let mut made = Vec::new();
        let e = fs.write("/srv/a/f", b"x", 0o644, None, &mut made).unwrap_err();
        assert!(!may_have_changed(&e) && refusal(&e).is_none(), "{e:#}");
        assert!(format!("{e:#}").contains("cannot write /srv/a/f: Permission denied"), "{e:#}");
        assert_eq!(made, vec!["/srv".to_string(), "/srv/a".into()], "handed back on failure");
        assert!(names_in(&sys, "/srv/a").is_empty(), "no temporary file either");

        inject(Some((Fault::AfterChange, "/srv/a/f")));
        let e = fs.write("/srv/a/f", b"x", 0o644, None, &mut Vec::new()).unwrap_err();
        assert!(may_have_changed(&e), "{e:#}");
        assert_eq!(std::fs::read_to_string(sys.path("/srv/a/f")).unwrap(), "x");

        inject(Some((Fault::BeforeChange, "/srv/a/f")));
        let e = fs.chmod("/srv/a/f", 0o600).unwrap_err();
        assert!(!may_have_changed(&e), "{e:#}");
        inject(None);
        assert_eq!(fs.meta("/srv/a/f").unwrap().unwrap().mode, 0o644);

        let mut slow = Fs::new(&sys, None);
        slow.timeout = Duration::from_millis(50);
        let e = slow
            .run(|_| -> Result<()> {
                std::thread::sleep(Duration::from_millis(500));
                Ok(())
            })
            .unwrap_err();
        assert!(may_have_changed(&e), "an abandoned operation may still change it: {e:#}");

        let long = "n".repeat(256);
        let mut made = Vec::new();
        let e = fs.mkdirs(&format!("/srv/b/{long}"), 0o755, &mut made).unwrap_err();
        assert!(format!("{e:#}").contains("too long"), "{e:#}");
        assert_eq!(made, vec!["/srv/b".to_string()], "handed back on failure");
        assert_eq!(fs.meta(&format!("/srv/a/{long}")).unwrap(), None);
        assert!(!fs.unlink(&format!("/srv/a/{long}")).unwrap());
        assert_eq!(fs.dir_id(&format!("/srv/{long}")).unwrap(), None);
    }

    #[test]
    fn delete_tree_follows_the_options_and_the_rules() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let put = |p: &str, mode: u32| {
            fs.write(p, b"x", mode, None, &mut Vec::new()).unwrap();
        };
        put("/srv/data/a.txt", 0o644);
        put("/srv/data/ro.txt", 0o444);
        put("/srv/data/sub/b.txt", 0o644);
        put("/srv/data/sub/deeper/c.txt", 0o644);
        std::fs::create_dir_all(sys.path("/etc/keep")).unwrap();
        std::fs::write(sys.path("/etc/keep/k"), "k").unwrap();
        std::os::unix::fs::symlink("../../etc/keep", sys.path("/srv/data/link")).unwrap();

        // Files only: the subfolders and the read-only file stay.
        let d = fs.delete_tree("/srv/data", DeleteOptions { files: true, ..Default::default() }).unwrap();
        assert_eq!(d.removed, 2, "{d:?}"); // a.txt and the link
        assert!(sys.path("/srv/data/ro.txt").exists() && sys.path("/srv/data/sub/b.txt").exists());
        assert!(sys.path("/etc/keep/k").exists(), "the link was removed, not followed");
        assert_eq!(d.errors.len(), 1, "{d:?}");

        // Everything, read-only included, and the folder.
        let all = DeleteOptions { folder: true, subfolders: true, files: true, read_only: true };
        let d = fs.delete_tree("/srv/data", all).unwrap();
        assert!(d.errors.is_empty() && d.refused.is_empty(), "{d:?}");
        assert!(!sys.path("/srv/data").exists());

        // Protected paths inside are kept, so their folders are too.
        put("/var/lib/lgp/state.json", 0o600);
        put("/var/lib/other/x", 0o644);
        let d = fs.delete_tree("/var/lib", all).unwrap();
        assert_eq!(d.refused.len(), 1, "{d:?}");
        assert!(sys.path("/var/lib/lgp/state.json").exists());
        assert!(!sys.path("/var/lib/other").exists());
        assert!(sys.path("/var/lib").exists());
    }

    /// Folders lgp made go deepest first, whatever the record's order, each
    /// once; as deep ones go newest first. A folder that holds something is
    /// kept, and one that is gone is skipped.
    #[test]
    fn made_folders_are_removed_deepest_first() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        for d in ["/srv/a/b/c", "/srv/c", "/srv/keep"] {
            std::fs::create_dir_all(sys.path(d)).unwrap();
        }
        std::fs::write(sys.path("/srv/keep/f"), "f").unwrap();
        let made: Vec<String> = ["/srv/a/b", "/srv/a", "/srv/c", "/srv/a/b", "/srv/a/b/c", "/srv/keep", "/srv/gone"].map(String::from).into();
        use MadeDir::*;
        let want = [("/srv/a/b/c", Removed), ("/srv/a/b", Removed), ("/srv/gone", Skipped), ("/srv/keep", Kept), ("/srv/c", Removed), ("/srv/a", Removed)];
        assert_eq!(removing(&fs, &made).unwrap(), want.map(|(d, w)| (d.to_string(), w)).to_vec());
        assert!(!sys.path("/srv/a").exists() && !sys.path("/srv/c").exists());
        assert!(sys.path("/srv/keep/f").exists());
    }

    /// Every folder [`remove_made_dirs`] tried, with what became of it.
    fn removing(fs: &Fs, made: &[String]) -> Result<Vec<(String, MadeDir)>> {
        let mut got = Vec::new();
        remove_made_dirs(fs, made, |d, what| got.push((d.to_string(), what)))?;
        Ok(got)
    }

    /// A recorded folder the path rules protect (one directly in `/`) is
    /// left, even when empty.
    #[test]
    fn made_folders_the_rules_protect_are_left() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        for d in ["/srv", "/top"] {
            std::fs::create_dir_all(sys.path(d)).unwrap();
        }
        let made: Vec<String> = ["/srv", "/top"].map(String::from).into();
        let want = [("/top", MadeDir::Skipped), ("/srv", MadeDir::Skipped)];
        assert_eq!(removing(&fs, &made).unwrap(), want.map(|(d, w)| (d.to_string(), w)).to_vec());
        assert!(sys.path("/srv").is_dir() && sys.path("/top").is_dir());
    }

    /// A recorded folder whose parent is now a link (one that operations
    /// would follow) is left: the folder the link leads to survives.
    #[test]
    fn made_folders_behind_a_link_are_left() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        std::fs::create_dir_all(sys.path("/srv/other/d")).unwrap();
        std::os::unix::fs::symlink("other", sys.path("/srv/l")).unwrap();
        let made: Vec<String> = vec!["/srv/l/d".into()];
        assert_eq!(removing(&fs, &made).unwrap(), vec![("/srv/l/d".to_string(), MadeDir::Skipped)]);
        assert!(sys.path("/srv/other/d").is_dir());
    }
}
