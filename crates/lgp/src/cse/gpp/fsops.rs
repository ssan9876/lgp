//! File operations for the preferences that write and delete files as root
//! from SYSVOL data (Files, Folders, Shortcuts).
//!
//! * **Path rules** ([`refused`]): never under `/proc`, `/sys`, `/dev`, `/run`,
//!   `/boot`, `/etc/sudoers.d`, `/etc/pam.d`, `/etc/lgp`, `/var/lib/lgp`,
//!   `/var/cache/lgp`; never `/etc/passwd`, `shadow`, `group`, `gshadow`,
//!   `sudoers` or their siblings (`passwd-`, `shadow.lock`, `.pwd.lock`...), nor
//!   `/etc/ssh/sshd_config*`; never delete `/` or anything directly in it.
//! * **Symbolic links** are resolved before the rules are checked
//!   ([`Fs::resolve`]), so a link cannot lead around them; the operation then
//!   walks the resolved path one component at a time with `O_NOFOLLOW`, so a
//!   link swapped in after the check makes it fail instead of escaping. A
//!   deletion never follows the last component: a link is removed, not its
//!   target.
//! * **Writes are atomic**: a temporary file in the same folder, created with
//!   `O_EXCL|O_NOFOLLOW`, then renamed over the target.
//! * **User scope**: every operation runs on a thread that has dropped to the
//!   user's uid and primary gid (the other threads keep root), so the kernel
//!   checks the user's own rights and new files belong to the user.

use crate::sys::Sys;
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::{CStr, CString};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::Path;

/// Folders lgp never writes or deletes in (nor the folder itself).
pub const NEVER_UNDER: &[&str] = &["/proc", "/sys", "/dev", "/run", "/boot", "/etc/sudoers.d", "/etc/pam.d", "/etc/lgp", "/var/lib/lgp", "/var/cache/lgp"];
/// Files in `/etc` lgp never writes or deletes, with their siblings (`passwd-`, `shadow.lock`, ...).
pub const NEVER_ETC_FILES: &[&str] = &["passwd", "shadow", "group", "gshadow", "sudoers"];

/// Why lgp refuses to write (or with `delete`, delete) the resolved absolute
/// `path`; `None` when it may.
pub fn refused(path: &str, delete: bool) -> Option<String> {
    if path == "/" || !path.starts_with('/') {
        return Some(format!("refused: lgp never writes or deletes {path:?}"));
    }
    let under = |d: &str| path == d || path.strip_prefix(d).is_some_and(|r| r.starts_with('/'));
    if let Some(d) = NEVER_UNDER.iter().find(|d| under(d)) {
        return Some(format!("refused: {path} is under {d}, which lgp never writes or deletes in"));
    }
    if path.starts_with("/etc/ssh/sshd_config") {
        return Some(format!("refused: {path} is SSH server configuration, which a preference never changes"));
    }
    if let Some(name) = path.strip_prefix("/etc/").filter(|n| !n.contains('/')) {
        let sibling = |f: &str| name == f || name.strip_prefix(f).is_some_and(|r| r.starts_with(|c: char| !c.is_ascii_alphanumeric() && c != '_'));
        if name == ".pwd.lock" || NEVER_ETC_FILES.iter().any(|f| sibling(f)) {
            return Some(format!("refused: {path} is an account or sudo database, which a preference never changes"));
        }
    }
    if delete && path.matches('/').count() == 1 {
        return Some(format!("refused: {path} is directly in /, where lgp never deletes"));
    }
    None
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

/// Symlink-safe file operations under `sys.root`, optionally as a user.
pub struct Fs<'a> {
    pub sys: &'a Sys,
    /// User scope: `(uid, gid)` every operation runs as.
    pub user: Option<(u32, u32)>,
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

fn meta_of(st: &libc::stat) -> Meta {
    let kind = match st.st_mode & libc::S_IFMT {
        libc::S_IFREG => Kind::File,
        libc::S_IFDIR => Kind::Dir,
        libc::S_IFLNK => Kind::Symlink,
        _ => Kind::Other,
    };
    Meta { kind, mode: st.st_mode & 0o7777, uid: st.st_uid, gid: st.st_gid }
}

fn lstat_at(dir: &OwnedFd, name: &str) -> io::Result<Option<Meta>> {
    let n = cname(name)?;
    // SAFETY: zeroed is a valid `stat`; fstatat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd, C string and out pointer.
    match check(unsafe { libc::fstatat(dir.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) {
        Ok(()) => Ok(Some(meta_of(&st))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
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

fn components(path: &str) -> impl Iterator<Item = &str> {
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

/// Opens `root` + the directory `path` without following any symbolic link,
/// creating missing folders with `create` as their mode (their paths go to `created`).
fn open_dir(root: &Path, path: &str, create: Option<u32>, created: &mut Vec<String>) -> Result<OwnedFd> {
    let mut fd = io_ctx(openat(libc::AT_FDCWD, &root.to_string_lossy(), libc::O_RDONLY | libc::O_DIRECTORY, 0), || format!("cannot open {}", root.display()))?;
    let mut cur = String::new();
    for comp in components(path) {
        cur.push('/');
        cur.push_str(comp);
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW;
        let next = match openat(fd.as_raw_fd(), comp, flags, 0) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound && create.is_some() => {
                let mode = create.unwrap_or(0o755);
                let n = cname(comp)?;
                // SAFETY: valid fd and C string.
                match check(unsafe { libc::mkdirat(fd.as_raw_fd(), n.as_ptr(), mode as libc::mode_t) }) {
                    Ok(()) => created.push(cur.clone()),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(e) => bail!("cannot create {cur}: {e}"),
                }
                let f = io_ctx(openat(fd.as_raw_fd(), comp, flags, 0), || format!("cannot open {cur}"))?;
                if created.last() == Some(&cur) {
                    // The umask may have taken bits away.
                    // SAFETY: valid fd.
                    io_ctx(check(unsafe { libc::fchmod(f.as_raw_fd(), mode as libc::mode_t) }), || format!("cannot set the mode of {cur}"))?;
                }
                f
            }
            Err(e) if matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR)) => {
                bail!("{cur} is a symbolic link or not a folder (it changed after it was checked?)")
            }
            Err(e) => bail!("cannot open {cur}: {e}"),
        };
        fd = next;
    }
    Ok(fd)
}

fn read_at(dir: &OwnedFd, name: &str, shown: &str) -> Result<Option<(Vec<u8>, Meta)>> {
    let fd = match openat(dir.as_raw_fd(), name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0) {
        Ok(fd) => fd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => bail!("{shown} is a symbolic link"),
        Err(e) => bail!("cannot read {shown}: {e}"),
    };
    let meta = io_ctx(fstat(&fd), || format!("cannot stat {shown}"))?;
    if meta.kind != Kind::File {
        bail!("{shown} is not a regular file");
    }
    let mut buf = Vec::new();
    io_ctx(std::fs::File::from(fd).read_to_end(&mut buf), || format!("cannot read {shown}"))?;
    Ok(Some((buf, meta)))
}

fn write_at(dir: &OwnedFd, name: &str, content: &[u8], mode: u32, owner: Option<(u32, u32)>, shown: &str) -> Result<()> {
    let tmp = if name.len() > 200 { ".lgp-tmp".to_owned() } else { format!(".{name}.lgp-tmp") };
    let _ = unlink_at(dir, &tmp, false);
    let fd =
        io_ctx(openat(dir.as_raw_fd(), &tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW, 0o600), || format!("cannot write {shown}"))?;
    let raw = fd.as_raw_fd();
    let mut f = std::fs::File::from(fd);
    let written = (|| -> Result<()> {
        f.write_all(content)?;
        if let Some((uid, gid)) = owner {
            // SAFETY: valid fd.
            io_ctx(check(unsafe { libc::fchown(raw, uid, gid) }), || format!("cannot set the owner of {shown}"))?;
        }
        // After chown, which clears set-id bits.
        // SAFETY: valid fd.
        io_ctx(check(unsafe { libc::fchmod(raw, mode as libc::mode_t) }), || format!("cannot set the mode of {shown}"))?;
        f.sync_all()?;
        let (t, n) = (cname(&tmp)?, cname(name)?);
        // SAFETY: valid fds and C strings.
        io_ctx(check(unsafe { libc::renameat(dir.as_raw_fd(), t.as_ptr(), dir.as_raw_fd(), n.as_ptr()) }), || format!("cannot replace {shown}"))
    })();
    if written.is_err() {
        let _ = unlink_at(dir, &tmp, false);
    }
    written.with_context(|| format!("cannot write {shown}"))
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

/// Drops this thread (only) to `uid`/`gid`: raw system calls change the
/// calling thread's credentials, unlike the libc wrappers that change every thread.
fn drop_thread_to(uid: u32, gid: u32) -> Result<()> {
    let groups = [gid as libc::gid_t];
    // SAFETY: plain system calls with valid arguments.
    unsafe {
        if libc::syscall(libc::SYS_setgroups, 1 as libc::c_long, groups.as_ptr()) != 0 {
            bail!("cannot drop supplementary groups: {}", io::Error::last_os_error());
        }
        if libc::syscall(libc::SYS_setresgid, gid as libc::c_long, gid as libc::c_long, gid as libc::c_long) != 0 {
            bail!("cannot switch to gid {gid}: {}", io::Error::last_os_error());
        }
        if libc::syscall(libc::SYS_setresuid, uid as libc::c_long, uid as libc::c_long, uid as libc::c_long) != 0 {
            bail!("cannot switch to uid {uid}: {}", io::Error::last_os_error());
        }
    }
    Ok(())
}

impl<'a> Fs<'a> {
    pub fn new(sys: &'a Sys, user: Option<(u32, u32)>) -> Self {
        Fs { sys, user }
    }

    /// Runs `f` as the user (user scope, lgp running as root on the real root), else directly.
    fn run<R: Send>(&self, f: impl FnOnce(&Path) -> Result<R> + Send) -> Result<R> {
        let root = self.sys.root.as_path();
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        match self.user {
            Some((uid, gid)) if euid == 0 && uid != 0 && self.sys.is_real_root() => std::thread::scope(|s| {
                s.spawn(move || {
                    drop_thread_to(uid, gid)?;
                    f(root)
                })
                .join()
                .map_err(|_| anyhow!("a file operation panicked"))?
            }),
            _ => f(root),
        }
    }

    /// `path` with every symbolic link resolved, the last component included
    /// (missing trailing components are kept as they are).
    pub fn resolve(&self, path: &str) -> Result<String> {
        self.run(|root| resolve_in(root, path))
    }

    /// `path` with its folder resolved and its last component kept (for deletions).
    pub fn resolve_parent(&self, path: &str) -> Result<String> {
        let (parent, leaf) = split(path)?;
        let parent = self.resolve(parent)?;
        Ok(if parent == "/" { format!("/{leaf}") } else { format!("{parent}/{leaf}") })
    }

    pub fn meta(&self, path: &str) -> Result<Option<Meta>> {
        if path == "/" {
            return Ok(Some(Meta { kind: Kind::Dir, mode: 0o755, uid: 0, gid: 0 }));
        }
        let (parent, leaf) = split(path)?;
        self.run(|root| {
            let dir = match open_dir(root, parent, None, &mut Vec::new()) {
                Ok(d) => d,
                Err(_) if !root.join(parent.trim_start_matches('/')).exists() => return Ok(None),
                Err(e) => return Err(e),
            };
            io_ctx(lstat_at(&dir, leaf), || format!("cannot stat {path}"))
        })
    }

    /// A regular file's content and metadata (`None`: missing). A link or anything else is an error.
    pub fn read(&self, path: &str) -> Result<Option<(Vec<u8>, Meta)>> {
        let (parent, leaf) = split(path)?;
        self.run(|root| {
            let dir = match open_dir(root, parent, None, &mut Vec::new()) {
                Ok(d) => d,
                Err(_) if !root.join(parent.trim_start_matches('/')).exists() => return Ok(None),
                Err(e) => return Err(e),
            };
            read_at(&dir, leaf, path)
        })
    }

    /// Writes `path` atomically with `mode` (and `owner`), creating missing
    /// folders (mode 0755); returns the folders it created.
    pub fn write(&self, path: &str, content: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<Vec<String>> {
        if self.sys.dry_run {
            log::info!("dry-run: would write {path}");
            return Ok(Vec::new());
        }
        let (parent, leaf) = split(path)?;
        self.run(|root| {
            let mut created = Vec::new();
            let dir = open_dir(root, parent, Some(0o755), &mut created)?;
            if let Some(m) = io_ctx(lstat_at(&dir, leaf), || format!("cannot stat {path}"))? {
                if m.kind != Kind::File {
                    bail!("{path} exists and is not a regular file");
                }
            }
            write_at(&dir, leaf, content, mode, owner, path)?;
            Ok(created)
        })
    }

    pub fn chmod(&self, path: &str, mode: u32) -> Result<()> {
        if self.sys.dry_run {
            return Ok(());
        }
        let (parent, leaf) = split(path)?;
        self.run(|root| {
            let dir = open_dir(root, parent, None, &mut Vec::new())?;
            let fd = io_ctx(openat(dir.as_raw_fd(), leaf, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK, 0), || format!("cannot open {path}"))?;
            if !matches!(fstat(&fd)?.kind, Kind::File | Kind::Dir) {
                bail!("{path} is not a file or folder");
            }
            // SAFETY: valid fd.
            io_ctx(check(unsafe { libc::fchmod(fd.as_raw_fd(), mode as libc::mode_t) }), || format!("cannot set the mode of {path}"))
        })
    }

    /// Removes a file or symbolic link (never a folder). `Ok(false)`: it was not there.
    pub fn unlink(&self, path: &str) -> Result<bool> {
        let (parent, leaf) = split(path)?;
        if self.sys.dry_run {
            return Ok(self.meta(path)?.is_some());
        }
        self.run(|root| {
            let dir = match open_dir(root, parent, None, &mut Vec::new()) {
                Ok(d) => d,
                Err(_) if !root.join(parent.trim_start_matches('/')).exists() => return Ok(false),
                Err(e) => return Err(e),
            };
            match io_ctx(lstat_at(&dir, leaf), || format!("cannot stat {path}"))? {
                None => Ok(false),
                Some(m) if m.kind == Kind::Dir => bail!("{path} is a folder"),
                Some(_) => io_ctx(unlink_at(&dir, leaf, false), || format!("cannot delete {path}")).map(|_| true),
            }
        })
    }

    /// Creates `path` and missing parents with `mode`; returns the folders created.
    pub fn mkdirs(&self, path: &str, mode: u32) -> Result<Vec<String>> {
        if self.sys.dry_run {
            return Ok(Vec::new());
        }
        self.run(|root| {
            let mut created = Vec::new();
            open_dir(root, path, Some(mode), &mut created)?;
            Ok(created)
        })
    }

    /// Removes an empty folder. `Ok(false)`: not empty, or not there.
    pub fn rmdir(&self, path: &str) -> Result<bool> {
        if self.sys.dry_run {
            return Ok(true);
        }
        let (parent, leaf) = split(path)?;
        self.run(|root| {
            let dir = match open_dir(root, parent, None, &mut Vec::new()) {
                Ok(d) => d,
                Err(_) if !root.join(parent.trim_start_matches('/')).exists() => return Ok(false),
                Err(e) => return Err(e),
            };
            match io_ctx(lstat_at(&dir, leaf), || format!("cannot stat {path}"))? {
                Some(m) if m.kind == Kind::Dir => {}
                _ => return Ok(false),
            }
            match unlink_at(&dir, leaf, true) {
                Ok(()) => Ok(true),
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTEMPTY) | Some(libc::EEXIST)) => Ok(false),
                Err(e) => bail!("cannot delete {path}: {e}"),
            }
        })
    }

    /// The entries of folder `path` (never following a link) with their metadata.
    pub fn list(&self, path: &str) -> Result<Vec<(String, Meta)>> {
        self.run(|root| {
            let dir = open_dir(root, path, None, &mut Vec::new())?;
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
    /// against [`refused`]. Errors are collected, not fatal.
    pub fn delete_tree(&self, path: &str, opts: DeleteOptions) -> Result<Deleted> {
        let dry = self.sys.dry_run;
        self.run(|root| {
            let mut out = Deleted::default();
            let dir = open_dir(root, path, None, &mut Vec::new())?;
            let empty = delete_in(&dir, path, opts, dry, &mut out);
            if opts.folder && empty {
                if let Some(why) = refused(path, true) {
                    out.refused.push(why);
                } else {
                    let (parent, leaf) = split(path)?;
                    let pdir = open_dir(root, parent, None, &mut Vec::new())?;
                    let m = lstat_at(&pdir, leaf)?;
                    if m.is_some_and(|m| m.read_only() && !opts.read_only) {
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

/// Deletes in `dir` (at `path`) what `opts` asks for; returns whether it is now empty.
fn delete_in(dir: &OwnedFd, path: &str, opts: DeleteOptions, dry: bool, out: &mut Deleted) -> bool {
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
        if let Some(why) = refused(&child, true) {
            out.refused.push(why);
            empty = false;
            continue;
        }
        if meta.kind == Kind::Dir {
            let sub = match openat(dir.as_raw_fd(), &name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0) {
                Ok(s) => s,
                Err(e) => {
                    out.errors.push(format!("{child}: {e}"));
                    empty = false;
                    continue;
                }
            };
            if !delete_in(&sub, &child, opts, dry, out) {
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

fn resolve_in(root: &Path, path: &str) -> Result<String> {
    let croot = std::fs::canonicalize(root).with_context(|| format!("cannot resolve {}", root.display()))?;
    let mut existing: Vec<&str> = components(path).collect();
    let mut missing: Vec<&str> = Vec::new();
    let resolved = loop {
        let real = existing.iter().fold(root.to_path_buf(), |p, c| p.join(c));
        match std::fs::canonicalize(&real) {
            Ok(c) => break c,
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound) || e.raw_os_error() == Some(libc::ENOTDIR) => match existing.pop() {
                Some(c) => missing.insert(0, c),
                None => bail!("cannot resolve {path}: {e}"),
            },
            Err(e) => bail!("cannot resolve {path}: {e}"),
        }
    };
    let rel = resolved.strip_prefix(&croot).map_err(|_| anyhow!("{path} resolves to {}, outside the root", resolved.display()))?;
    let mut out = format!("/{}", rel.to_string_lossy());
    for m in missing {
        if !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(m);
    }
    super::vars::normalize(&out).map_err(|e| anyhow!("{path} resolves to {e}"))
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
        // /opt/app -> /etc (relative, so it stays under the fake root)
        std::os::unix::fs::symlink("../etc", sys.path("/opt/app")).unwrap();
        assert_eq!(fs.resolve("/opt/app/passwd").unwrap(), "/etc/passwd");
        assert_eq!(fs.resolve("/opt/app/new/dir/f").unwrap(), "/etc/new/dir/f");
        assert_eq!(fs.resolve_parent("/opt/app").unwrap(), "/opt/app");
        // Walking a path with a link in it fails instead of following it.
        assert!(fs.write("/opt/app/x", b"x", 0o644, None).unwrap_err().to_string().contains("symbolic link"));
        assert!(!sys.path("/etc/x").exists());
        // A link as the last component is removed itself, not its target.
        std::fs::write(sys.path("/etc/target"), "t").unwrap();
        std::os::unix::fs::symlink("../etc/target", sys.path("/opt/link")).unwrap();
        assert_eq!(fs.meta("/opt/link").unwrap().unwrap().kind, Kind::Symlink);
        assert!(fs.read("/opt/link").is_err());
        assert!(fs.write("/opt/link", b"x", 0o644, None).is_err(), "not written through");
        assert!(fs.unlink("/opt/link").unwrap());
        assert_eq!(std::fs::read_to_string(sys.path("/etc/target")).unwrap(), "t");
    }

    #[test]
    fn writes_are_atomic_and_create_folders() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let created = fs.write("/srv/a/b/f.txt", b"one", 0o640, None).unwrap();
        assert_eq!(created, vec!["/srv".to_string(), "/srv/a".into(), "/srv/a/b".into()]);
        assert_eq!(std::fs::metadata(sys.path("/srv/a")).unwrap().permissions().mode() & 0o777, 0o755);
        let (content, meta) = fs.read("/srv/a/b/f.txt").unwrap().unwrap();
        assert_eq!((content.as_slice(), meta.mode, meta.kind), (&b"one"[..], 0o640, Kind::File));
        assert!(fs.write("/srv/a/b/f.txt", b"two", 0o444, None).unwrap().is_empty());
        assert_eq!(std::fs::read_to_string(sys.path("/srv/a/b/f.txt")).unwrap(), "two");
        assert!(fs.meta("/srv/a/b/f.txt").unwrap().unwrap().read_only());
        assert_eq!(std::fs::read_dir(sys.path("/srv/a/b")).unwrap().count(), 1, "no temporary file left");
        fs.chmod("/srv/a/b/f.txt", 0o600).unwrap();
        assert_eq!(fs.meta("/srv/a/b/f.txt").unwrap().unwrap().mode, 0o600);
        assert!(fs.write("/srv/a", b"x", 0o644, None).is_err(), "a folder is not replaced by a file");
        assert!(!fs.rmdir("/srv/a/b").unwrap(), "not empty");
        assert!(fs.unlink("/srv/a/b/f.txt").unwrap());
        assert!(!fs.unlink("/srv/a/b/f.txt").unwrap());
        assert!(fs.rmdir("/srv/a/b").unwrap());
        assert_eq!(fs.meta("/nope/x").unwrap(), None);
        assert_eq!(fs.read("/nope/x").unwrap(), None);
    }

    #[test]
    fn delete_tree_follows_the_options_and_the_rules() {
        let (_d, sys, _) = testing::sys();
        let fs = Fs::new(&sys, None);
        let put = |p: &str, mode: u32| {
            fs.write(p, b"x", mode, None).unwrap();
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
}
