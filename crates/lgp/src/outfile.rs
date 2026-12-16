//! Writing a file at a path the user named on the command line (`lgp result
//! --html FILE`, the templates of `lgp admx --out DIR`). lgp often runs as
//! root there, and the path may lead through a directory other users can
//! write to (/tmp), so this is the one place that decides what such a path
//! may be:
//!
//! - The target must be missing or a regular file. A symlink, directory,
//!   device, fifo or socket there is refused and left as it is: root's rename
//!   would otherwise turn `/dev/null` or the `/dev/stdout` symlink into a
//!   regular file.
//! - Its directory is opened once, and everything after that (the check of the
//!   name, the temp file, the rename) happens in that open directory, never by
//!   path again. A user who controls a directory on the path cannot swap it
//!   between the check and the rename and so steer root's rename onto a device
//!   elsewhere. The directory itself must not be a symlink (`O_NOFOLLOW`),
//!   however it is spelled: a trailing `/` or `/.` is taken off first.
//! - Several files below one directory ([`write_tree`], `lgp admx --out`):
//!   each directory from that one down is opened (or made) from the one above
//!   it, never through a symlink, and every target is checked before anything
//!   is made or written, so a refusal leaves nothing behind.
//! - The file is written whole: a fresh temp file (`O_EXCL|O_NOFOLLOW`, so a
//!   file or symlink planted under its name is never written through), synced,
//!   then renamed over the target. A failed write removes its temp file and
//!   leaves the target as it was. The temp name does not grow with the
//!   target's, so any name the filesystem takes can be written.
//! - When the directory does not let lgp create the temp file or rename it over
//!   the target, but the target is a regular file lgp may write (a shared drop
//!   file in a folder it cannot write, or another user's in a sticky one such
//!   as /tmp), the temp file is removed and the target truncated and written in
//!   place instead, as a plain write would: not atomic, and refused unless the
//!   opened file is regular.

use anyhow::{bail, Context, Result};
use std::ffi::{CString, OsStr};
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Writes `content` to `out` as the module doc says. `refusal` follows the
/// reason a target is refused, and says what to do instead.
pub fn write(out: &Path, content: &[u8], refusal: &str) -> Result<()> {
    let name = out.file_name().with_context(|| format!("{} is not a file name", out.display()))?;
    let dir = match out.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    let dirfd = open_dir(dir)?;
    write_in(&dirfd, dir, name, out, content, refusal)
}

/// Writes each of `files` (a path of plain names below `dir`, with its content)
/// as [`write`] does, making `dir` and the directories below it that are
/// missing, as the module doc says.
pub fn write_tree(dir: &Path, files: &[(&Path, &[u8])], refusal: &str) -> Result<()> {
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let files = files.iter().map(|(rel, content)| Ok((plain_names(rel)?, *content))).collect::<Result<Vec<_>>>()?;
    let root = open_or_create_dir(dir)?;
    for (names, _) in &files {
        let (subdirs, name) = names.split_at(names.len() - 1);
        if let Some((fd, at)) = descend(&root, dir, subdirs, false)? {
            target_exists(&fd, name[0], &at.join(name[0]), refusal)?;
        }
    }
    for (names, content) in &files {
        let (subdirs, name) = names.split_at(names.len() - 1);
        let Some((fd, at)) = descend(&root, dir, subdirs, true)? else { unreachable!("descend creates the directories it does not find") };
        write_in(&fd, &at, name[0], &at.join(name[0]), content, refusal)?;
    }
    Ok(())
}

/// The names `rel` is made of; a `..`, `.` or root in it could lead out of the directory it is meant for.
fn plain_names(rel: &Path) -> Result<Vec<&OsStr>> {
    let names: Vec<&OsStr> = rel.components().map_while(|c| if let std::path::Component::Normal(n) = c { Some(n) } else { None }).collect();
    if names.is_empty() || names.len() != rel.components().count() {
        bail!("{} is not a path of plain names below the output directory", rel.display());
    }
    Ok(names)
}

/// Opens `dir` as [`open_dir`] does, first creating it and its missing parents
/// if nothing is there: a symlink there, dangling or not, is refused, not created through.
fn open_or_create_dir(dir: &Path) -> Result<OwnedFd> {
    let named = named_dir(dir);
    if matches!(std::fs::symlink_metadata(&named), Err(e) if e.kind() == io::ErrorKind::NotFound) {
        std::fs::create_dir_all(&named).with_context(|| format!("cannot create the directory {}", dir.display()))?;
    }
    open_dir(dir)
}

/// `dir` without a trailing `/` or `/.`, which make the kernel resolve a
/// symlink at the last name before `O_NOFOLLOW` sees it (issue #46: `--out
/// link/` wrote through the symlink). A last `..` stays: the names before it
/// are further up the path, followed as usual.
fn named_dir(dir: &Path) -> std::path::PathBuf {
    let named: std::path::PathBuf = dir.components().collect();
    if named.as_os_str().is_empty() {
        std::path::PathBuf::from(".")
    } else {
        named
    }
}

/// Opens `subdirs` one below the other from `root` (shown as `dir`), each
/// without following a symlink. `create` makes the missing ones; without it, a
/// missing one gives `None`.
fn descend(root: &OwnedFd, dir: &Path, subdirs: &[&OsStr], create: bool) -> Result<Option<(OwnedFd, std::path::PathBuf)>> {
    let mut fd = root.try_clone()?;
    let mut path = dir.to_path_buf();
    for name in subdirs {
        path.push(name);
        if create {
            match mkdirat(&fd, name) {
                Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e).with_context(|| format!("cannot create the directory {}", path.display())),
                _ => {}
            }
        } else if lstat_at(fd.as_raw_fd(), name).with_context(|| format!("cannot read {}", path.display()))?.is_none() {
            return Ok(None);
        }
        fd = open_dir_in(fd.as_raw_fd(), name, &path)?;
    }
    Ok(Some((fd, path)))
}

/// Opens `dir` once, refusing a symlink as its last component (with or
/// without a trailing `/` or `/.`: [`named_dir`]).
fn open_dir(dir: &Path) -> Result<OwnedFd> {
    open_dir_in(libc::AT_FDCWD, named_dir(dir).as_os_str(), dir)
}

/// Opens the directory `name` in `at` (shown as `shown`), refusing a symlink.
fn open_dir_in(at: RawFd, name: &OsStr, shown: &Path) -> Result<OwnedFd> {
    match openat(at, name, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0) {
        Ok(fd) => Ok(fd),
        // A symlink fails with ENOTDIR (O_DIRECTORY) or ELOOP (O_NOFOLLOW); the lstat only picks the message.
        Err(e)
            if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP))
                && matches!(lstat_at(at, name), Ok(Some(m)) if m & libc::S_IFMT == libc::S_IFLNK) =>
        {
            bail!("{} is a symlink; lgp writes only into a directory named as it is, not through a symlink to one", shown.display())
        }
        Err(e) => Err(e).with_context(|| format!("cannot open the directory {}", shown.display())),
    }
}

/// Whether `name` exists in `dirfd`; refused unless it is missing or a regular file.
fn target_exists(dirfd: &OwnedFd, name: &OsStr, out: &Path, refusal: &str) -> Result<bool> {
    match lstat_at(dirfd.as_raw_fd(), name).with_context(|| format!("cannot read {}", out.display()))? {
        Some(mode) if mode & libc::S_IFMT != libc::S_IFREG => bail!("{} is {}, not a regular file; {refusal}", out.display(), kind(mode)),
        found => Ok(found.is_some()),
    }
}

/// The rest of [`write`], in the directory already open as `dirfd` (shown as
/// `dir`): nothing here resolves a path again.
fn write_in(dirfd: &OwnedFd, dir: &Path, name: &OsStr, out: &Path, content: &[u8], refusal: &str) -> Result<()> {
    write_in_with(dirfd, dir, name, out, content, refusal, renameat)
}

/// [`write_in`] with the rename as a parameter, so a test can make it fail as
/// a sticky directory does without a second user to own the target.
fn write_in_with(
    dirfd: &OwnedFd,
    dir: &Path,
    name: &OsStr,
    out: &Path,
    content: &[u8],
    refusal: &str,
    rename: impl Fn(&OwnedFd, &CString, &OsStr) -> io::Result<()>,
) -> Result<()> {
    let exists = target_exists(dirfd, name, out, refusal)?;
    // The directory may refuse lgp the temp file (one it cannot write) or the
    // rename over the target (another user's file in a sticky directory such
    // as /tmp) where a plain write to the existing file still succeeds.
    let in_place_instead = |e: io::Error, step: String| -> Result<()> {
        if !(exists && matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM | libc::EROFS))) {
            return Err(e).with_context(|| format!("cannot write {}: {step}", out.display()));
        }
        write_in_place(dirfd, name, out, content, refusal)
            .map_err(|in_place| anyhow::anyhow!("cannot write {}: {step} ({e}), nor write it in place ({in_place:#})", out.display()))
    };
    let (tmp, fd) = match create_temp(dirfd) {
        Ok(t) => t,
        Err(e) => return in_place_instead(e, format!("cannot create a temporary file in {}", dir.display())),
    };
    let written = replace_in(dirfd, &tmp, fd, name, content, rename).with_context(|| format!("cannot write {}", out.display()))?;
    written.or_else(|e| in_place_instead(e, format!("cannot rename a temporary file over it in {}", dir.display())))
}

/// Fills the temp file `tmp` (open as `fd`) in `dirfd` and renames it over
/// `name`. The outer error is a failed write, the inner one a failed rename;
/// either way the temp file is removed.
fn replace_in(
    dirfd: &OwnedFd,
    tmp: &CString,
    fd: OwnedFd,
    name: &OsStr,
    content: &[u8],
    rename: impl Fn(&OwnedFd, &CString, &OsStr) -> io::Result<()>,
) -> io::Result<io::Result<()>> {
    let mut f = std::fs::File::from(fd);
    let result = match f.write_all(content).and_then(|_| f.sync_all()) {
        Ok(()) => Ok(rename(dirfd, tmp, name)),
        Err(e) => Err(e),
    };
    if !matches!(result, Ok(Ok(()))) {
        let _ = unlinkat(dirfd, tmp);
    }
    result
}

/// A new temp file in `dirfd`, `.lgp-tmp.<pid>-<n>`: its name does not grow
/// with the target's, so a target name up to NAME_MAX still gets one.
fn create_temp(dirfd: &OwnedFd) -> io::Result<(CString, OwnedFd)> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    for n in 0..100 {
        let tmp = cname(OsStr::new(&format!(".lgp-tmp.{}-{n}", std::process::id())))?;
        match openat(dirfd.as_raw_fd(), OsStr::from_bytes(tmp.as_bytes()), flags, 0o644) {
            Ok(fd) => return Ok((tmp, fd)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "every temporary name is taken"))
}

/// Truncates and writes the existing `name` in `dirfd`. Opened with
/// `O_NOFOLLOW` (a symlink is not followed) and `O_NONBLOCK` (a fifo does not
/// block), then refused unless the open file is regular: what was checked by
/// name may have been replaced since.
fn write_in_place(dirfd: &OwnedFd, name: &OsStr, out: &Path, content: &[u8], refusal: &str) -> Result<()> {
    let flags = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY;
    let fd = openat(dirfd.as_raw_fd(), name, flags, 0)?;
    let mode = fstat_mode(&fd)?;
    if mode & libc::S_IFMT != libc::S_IFREG {
        bail!("{} is {}, not a regular file; {refusal}", out.display(), kind(mode));
    }
    let f = std::fs::File::from(fd);
    f.set_len(0)?;
    (&f).write_all(content)?;
    f.sync_all()?;
    Ok(())
}

fn kind(mode: libc::mode_t) -> &'static str {
    match mode & libc::S_IFMT {
        libc::S_IFLNK => "a symlink",
        libc::S_IFDIR => "a directory",
        libc::S_IFCHR | libc::S_IFBLK => "a device",
        libc::S_IFIFO => "a fifo",
        libc::S_IFSOCK => "a socket",
        _ => "of an unknown type",
    }
}

fn cname(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in a path"))
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn openat(dir: RawFd, name: &OsStr, flags: i32, mode: u32) -> io::Result<OwnedFd> {
    let n = cname(name)?;
    // SAFETY: a valid C string and directory fd (or AT_FDCWD).
    let fd = unsafe { libc::openat(dir, n.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The file type and mode of `name` in `dir`, not following a symlink; `None` if missing.
fn lstat_at(dir: RawFd, name: &OsStr) -> io::Result<Option<libc::mode_t>> {
    let n = cname(name)?;
    // SAFETY: zeroed is a valid `stat`; fstatat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd (or AT_FDCWD), C string and out pointer.
    match check(unsafe { libc::fstatat(dir, n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) {
        Ok(()) => Ok(Some(st.st_mode)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn fstat_mode(fd: &OwnedFd) -> io::Result<libc::mode_t> {
    // SAFETY: zeroed is a valid `stat`; fstat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd and out pointer.
    check(unsafe { libc::fstat(fd.as_raw_fd(), &mut st) })?;
    Ok(st.st_mode)
}

fn renameat(dir: &OwnedFd, from: &CString, to: &OsStr) -> io::Result<()> {
    let to = cname(to)?;
    // SAFETY: valid fd and C strings.
    check(unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) })
}

fn mkdirat(dir: &OwnedFd, name: &OsStr) -> io::Result<()> {
    let n = cname(name)?;
    // SAFETY: valid fd and C string.
    check(unsafe { libc::mkdirat(dir.as_raw_fd(), n.as_ptr(), 0o777) })
}

fn unlinkat(dir: &OwnedFd, name: &CString) -> io::Result<()> {
    // SAFETY: valid fd and C string.
    check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REFUSAL: &str = "use something else";

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    fn open(dir: &Path) -> OwnedFd {
        open_dir(dir).unwrap()
    }

    #[test]
    fn a_failed_write_removes_its_temp_file_and_leaves_the_target() {
        let d = tempfile::tempdir().unwrap();
        // Past the check, a directory at the target: the rename over it fails after the temp file is written.
        let out = d.path().join("report.html");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("keep"), "x").unwrap();
        let dirfd = open(d.path());
        let (tmp, fd) = create_temp(&dirfd).unwrap();
        assert!(replace_in(&dirfd, &tmp, fd, OsStr::new("report.html"), b"<p>report</p>", renameat).unwrap().is_err());
        assert_eq!(entries(d.path()), ["report.html"]);
        assert_eq!(std::fs::read_to_string(out.join("keep")).unwrap(), "x");
    }

    /// The rename as a sticky directory refuses it over another user's file.
    fn sticky_rename(_: &OwnedFd, _: &CString, _: &OsStr) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }

    /// Issue #31: in a sticky directory the temp file is made but the rename
    /// over another user's writable file fails; a plain write succeeds, so lgp
    /// writes it in place.
    #[test]
    fn a_refused_rename_over_a_regular_file_writes_it_in_place() {
        use std::os::unix::fs::MetadataExt;
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("shared.html");
        std::fs::write(&out, "a longer old report").unwrap();
        let ino = std::fs::metadata(&out).unwrap().ino();
        write_in_with(&open(d.path()), d.path(), OsStr::new("shared.html"), &out, b"new", REFUSAL, sticky_rename).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "new");
        assert_eq!(std::fs::metadata(&out).unwrap().ino(), ino, "written in place, not replaced");
        assert_eq!(entries(d.path()), ["shared.html"], "no temp file left");

        // A new file has nothing to write in place: the rename's error stands.
        let new = d.path().join("new.html");
        let err = format!("{:#}", write_in_with(&open(d.path()), d.path(), OsStr::new("new.html"), &new, b"x", REFUSAL, sticky_rename).unwrap_err());
        assert!(err.contains(&format!("cannot write {}: cannot rename a temporary file over it in {}", new.display(), d.path().display())), "{err}");
        assert_eq!(entries(d.path()), ["shared.html"]);
    }

    /// What is swapped in at the target while the rename fails, a symlink or a
    /// fifo, is still refused by the in-place write, and no temp file is left.
    #[test]
    fn a_refused_rename_keeps_the_refusals() {
        use std::os::unix::fs::FileTypeExt;
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep me").unwrap();
        let (link, fifo) = (d.path().join("link.html"), d.path().join("fifo.html"));
        for out in [&link, &fifo] {
            std::fs::write(out, "old").unwrap();
        }
        let swap = |out: &Path| {
            let out = out.to_path_buf();
            let victim = victim.clone();
            move |_: &OwnedFd, _: &CString, _: &OsStr| -> io::Result<()> {
                std::fs::remove_file(&out)?;
                if out.ends_with("link.html") {
                    std::os::unix::fs::symlink(&victim, &out)?;
                } else {
                    let c = CString::new(out.as_os_str().as_bytes()).unwrap();
                    // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
                    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                }
                Err(io::Error::from_raw_os_error(libc::EPERM))
            }
        };
        for out in [&link, &fifo] {
            let name = out.file_name().unwrap();
            let err = format!("{:#}", write_in_with(&open(d.path()), d.path(), name, out, b"new", REFUSAL, swap(out)).unwrap_err());
            assert!(err.contains("nor write it in place"), "{err}");
        }
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        assert_eq!(entries(d.path()), ["fifo.html", "link.html", "victim"], "no temp file left");
    }

    /// The race of REV-html-target-1: the directory is swapped for a symlink to
    /// another one, holding a fifo under the target's name, after it was opened.
    /// The write lands in the directory that was opened; the fifo is untouched.
    #[test]
    fn a_directory_swapped_after_it_is_opened_does_not_redirect_the_write() {
        use std::os::unix::fs::FileTypeExt;
        let d = tempfile::tempdir().unwrap();
        let (a, real, other) = (d.path().join("a"), d.path().join("real"), d.path().join("other"));
        std::fs::create_dir(&a).unwrap();
        std::fs::write(a.join("null"), "old").unwrap();
        std::fs::create_dir(&other).unwrap();
        let fifo = other.join("null");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

        let dirfd = open(&a);
        // The swap: what was opened moves away, and `a` now points at `other`.
        std::fs::rename(&a, &real).unwrap();
        std::os::unix::fs::symlink(&other, &a).unwrap();

        let out = a.join("null");
        write_in(&dirfd, &a, OsStr::new("null"), &out, b"<p>report</p>", REFUSAL).unwrap();
        assert_eq!(std::fs::read_to_string(real.join("null")).unwrap(), "<p>report</p>");
        assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        assert_eq!(entries(&other), ["null"]);
        assert_eq!(entries(&real), ["null"]);
    }

    /// The opened directory holds a fifo at the name: refused there, even when
    /// the path now leads to a directory where the name is a regular file.
    #[test]
    fn the_check_reads_the_opened_directory_not_the_path() {
        let d = tempfile::tempdir().unwrap();
        let (a, moved, other) = (d.path().join("a"), d.path().join("moved"), d.path().join("other"));
        std::fs::create_dir(&a).unwrap();
        let c = std::ffi::CString::new(a.join("null").as_os_str().as_bytes()).unwrap();
        // SAFETY: as above.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        std::fs::create_dir(&other).unwrap();
        std::fs::write(other.join("null"), "keep").unwrap();

        let dirfd = open(&a);
        std::fs::rename(&a, &moved).unwrap();
        std::os::unix::fs::symlink(&other, &a).unwrap();

        let out = a.join("null");
        let err = format!("{:#}", write_in(&dirfd, &a, OsStr::new("null"), &out, b"x", REFUSAL).unwrap_err());
        assert!(err.contains(&format!("{} is a fifo, not a regular file; {REFUSAL}", out.display())), "{err}");
        assert_eq!(std::fs::read_to_string(other.join("null")).unwrap(), "keep");
        assert_eq!(entries(&moved), ["null"]);
    }

    #[test]
    fn a_symlinked_directory_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let real = d.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let link = d.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = format!("{:#}", write(&link.join("report.html"), b"x", REFUSAL).unwrap_err());
        assert!(err.contains(&format!("{} is a symlink", link.display())), "{err}");
        // Issue #46: however the directory is spelled (link/., link//), and for a tree too.
        for out in [link.join(".").join("report.html"), std::path::PathBuf::from(format!("{}//report.html", link.display()))] {
            let err = format!("{:#}", write(&out, b"x", REFUSAL).unwrap_err());
            assert!(err.contains("is a symlink"), "{err}");
        }
        for dir in [std::path::PathBuf::from(format!("{}/", link.display())), link.join(".")] {
            assert!(write_tree(&dir, &[(Path::new("report.html"), b"x")], REFUSAL).is_err(), "{}", dir.display());
        }
        assert!(entries(&real).is_empty());

        // A symlink further up the path is followed as usual: only the directory itself is checked.
        let out = link.join("sub");
        std::fs::create_dir(real.join("sub")).unwrap();
        write(&out.join("report.html"), b"x", REFUSAL).unwrap();
        assert_eq!(std::fs::read_to_string(real.join("sub/report.html")).unwrap(), "x");
    }

    #[test]
    fn a_tree_refused_at_its_last_target_makes_and_writes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let c = std::ffi::CString::new(d.path().join("last").as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let files: [(&Path, &[u8]); 3] = [(Path::new("first"), b"1"), (Path::new("a/b/second"), b"2"), (Path::new("last"), b"3")];
        let err = format!("{:#}", write_tree(d.path(), &files, REFUSAL).unwrap_err());
        assert!(err.contains(&format!("{} is a fifo", d.path().join("last").display())), "{err}");
        assert_eq!(entries(d.path()), ["last"]);

        std::fs::remove_file(d.path().join("last")).unwrap();
        write_tree(&d.path().join("new"), &files, REFUSAL).unwrap();
        assert_eq!(std::fs::read_to_string(d.path().join("new/a/b/second")).unwrap(), "2");
        assert_eq!(entries(&d.path().join("new")), ["a", "first", "last"]);
    }

    /// A name near NAME_MAX (255): the temp name does not grow with it.
    #[test]
    fn a_long_name_is_written() {
        let d = tempfile::tempdir().unwrap();
        let name = format!("{}.html", "a".repeat(240));
        assert_eq!(name.len(), 245);
        write(&d.path().join(&name), b"first", REFUSAL).unwrap();
        write(&d.path().join(&name), b"second", REFUSAL).unwrap();
        assert_eq!(std::fs::read_to_string(d.path().join(&name)).unwrap(), "second");
        assert_eq!(entries(d.path()), [name]);
    }

    /// A directory lgp may not create files in. Root may anyway, so these
    /// tests check the fallback only when run as another user.
    fn read_only_dir() -> Option<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root may create files in a read-only directory");
            return None;
        }
        let d = tempfile::tempdir().unwrap();
        std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        Some(d)
    }

    fn seal(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }

    fn unseal(dir: &Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A writable regular file in a read-only directory: written in place, as a plain write would.
    #[test]
    fn a_writable_file_in_a_read_only_directory_is_written_in_place() {
        use std::os::unix::fs::MetadataExt;
        let Some(d) = read_only_dir() else { return };
        let out = d.path().join("report.html");
        std::fs::write(&out, "a longer old report").unwrap();
        let ino = std::fs::metadata(&out).unwrap().ino();
        seal(d.path());
        let written = write(&out, b"new", REFUSAL);
        unseal(d.path());
        written.unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "new");
        assert_eq!(std::fs::metadata(&out).unwrap().ino(), ino, "written in place, not replaced");
        assert_eq!(entries(d.path()), ["report.html"]);
    }

    /// In a read-only directory: a symlink or fifo is still refused, and a
    /// missing or read-only target fails naming the target and the directory.
    #[test]
    fn a_read_only_directory_keeps_the_refusals_and_names_the_target() {
        use std::os::unix::fs::PermissionsExt;
        let Some(d) = read_only_dir() else { return };
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep me").unwrap();
        let link = d.path().join("link.html");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let locked = d.path().join("locked.html");
        std::fs::write(&locked, "old").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o444)).unwrap();
        seal(d.path());
        let err = |out: &Path| format!("{:#}", write(out, b"new", REFUSAL).unwrap_err());
        let (link_err, missing_err, locked_err) = (err(&link), err(&d.path().join("new.html")), err(&locked));
        unseal(d.path());

        assert!(link_err.contains(&format!("{} is a symlink, not a regular file", link.display())), "{link_err}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        let missing = d.path().join("new.html");
        assert!(
            missing_err.contains(&format!("cannot write {}: cannot create a temporary file in {}", missing.display(), d.path().display())),
            "{missing_err}"
        );
        assert!(locked_err.contains(&format!("cannot write {}: cannot create a temporary file in {}", locked.display(), d.path().display())), "{locked_err}");
        assert!(locked_err.contains("nor write it in place"), "{locked_err}");
        assert_eq!(std::fs::read_to_string(&locked).unwrap(), "old");
        assert_eq!(entries(d.path()), ["link.html", "locked.html", "victim"]);
    }

    /// What was checked by name may be replaced before the in-place open: a
    /// fifo there is not blocked on, written or kept as the target.
    #[test]
    fn writing_in_place_refuses_what_is_not_a_regular_file() {
        use std::os::unix::fs::FileTypeExt;
        let d = tempfile::tempdir().unwrap();
        let fifo = d.path().join("report.html");
        let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path that outlives the call.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert!(write_in_place(&open(d.path()), OsStr::new("report.html"), &fifo, b"x", REFUSAL).is_err());
        let dir = d.path().join("sub");
        std::fs::create_dir(&dir).unwrap();
        assert!(write_in_place(&open(d.path()), OsStr::new("sub"), &dir, b"x", REFUSAL).is_err());
        assert!(std::fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        assert!(entries(&dir).is_empty());
    }
}
