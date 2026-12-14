//! Writing a file at a path the user named on the command line (`lgp result
//! --html FILE`, the templates of `lgp admx --out DIR`). lgp often runs as root there, and the path may lead through
//! a directory other users can write to (/tmp), so this is the one place that
//! decides what such a path may be:
//!
//! - The target must be missing or a regular file. A symlink, directory,
//!   device, fifo or socket there is refused and left as it is: root's rename
//!   would otherwise turn `/dev/null` or the `/dev/stdout` symlink into a
//!   regular file.
//! - Its directory is opened once, and everything after that (the check of the
//!   name, the temp file, the rename) happens in that open directory, never by
//!   path again. A user who controls a directory on the path cannot swap it
//!   between the check and the rename and so steer root's rename onto a device
//!   elsewhere. The directory itself must not be a symlink (`O_NOFOLLOW`).
//! - The file is written whole: a fresh temp file (`O_EXCL|O_NOFOLLOW`, so a
//!   file or symlink planted under its name is never written through), synced,
//!   then renamed over the target. A failed write removes its temp file and
//!   leaves the target as it was.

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

/// Opens `dir` once, refusing a symlink as its last component.
fn open_dir(dir: &Path) -> Result<OwnedFd> {
    match openat(libc::AT_FDCWD, dir.as_os_str(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW, 0) {
        Ok(fd) => Ok(fd),
        // A symlink fails with ENOTDIR (O_DIRECTORY) or ELOOP (O_NOFOLLOW); the lstat only picks the message.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTDIR | libc::ELOOP)) && std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_symlink()) => {
            bail!("{} is a symlink; lgp writes only into a directory named as it is, not through a symlink to one", dir.display())
        }
        Err(e) => Err(e).with_context(|| format!("cannot open the directory {}", dir.display())),
    }
}

/// The rest of [`write`], in the directory already open as `dirfd` (shown as
/// `dir`): nothing here resolves a path again.
fn write_in(dirfd: &OwnedFd, dir: &Path, name: &OsStr, out: &Path, content: &[u8], refusal: &str) -> Result<()> {
    match lstat_at(dirfd, name).with_context(|| format!("cannot read {}", out.display()))? {
        Some(mode) if mode & libc::S_IFMT != libc::S_IFREG => bail!("{} is {}, not a regular file; {refusal}", out.display(), kind(mode)),
        _ => replace_in(dirfd, dir, name, out, content),
    }
}

/// Writes a fresh temp file in `dirfd` and renames it over `name`.
fn replace_in(dirfd: &OwnedFd, dir: &Path, name: &OsStr, out: &Path, content: &[u8]) -> Result<()> {
    let (tmp, fd) = create_temp(dirfd, dir, name)?;
    let mut f = std::fs::File::from(fd);
    let written = f
        .write_all(content)
        .and_then(|_| f.sync_all())
        .with_context(|| format!("cannot write {}", dir.join(OsStr::from_bytes(tmp.as_bytes())).display()))
        .and_then(|_| renameat(dirfd, &tmp, name).with_context(|| format!("cannot write {}", out.display())));
    if written.is_err() {
        let _ = unlinkat(dirfd, &tmp);
    }
    written
}

fn create_temp(dirfd: &OwnedFd, dir: &Path, name: &OsStr) -> Result<(CString, OwnedFd)> {
    let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW;
    for n in 0..100 {
        let mut tmp = b".".to_vec();
        tmp.extend_from_slice(name.as_bytes());
        tmp.extend_from_slice(format!(".{}-{n}.lgp-tmp", std::process::id()).as_bytes());
        let tmp = cname(OsStr::from_bytes(&tmp))?;
        match openat(dirfd.as_raw_fd(), OsStr::from_bytes(tmp.as_bytes()), flags, 0o644) {
            Ok(fd) => return Ok((tmp, fd)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("cannot create a file in {}", dir.display())),
        }
    }
    bail!("cannot create a temporary file in {}", dir.display())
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
fn lstat_at(dir: &OwnedFd, name: &OsStr) -> io::Result<Option<libc::mode_t>> {
    let n = cname(name)?;
    // SAFETY: zeroed is a valid `stat`; fstatat fills it.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid fd, C string and out pointer.
    match check(unsafe { libc::fstatat(dir.as_raw_fd(), n.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) {
        Ok(()) => Ok(Some(st.st_mode)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn renameat(dir: &OwnedFd, from: &CString, to: &OsStr) -> io::Result<()> {
    let to = cname(to)?;
    // SAFETY: valid fd and C strings.
    check(unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) })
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
        let err = format!("{:#}", replace_in(&open(d.path()), d.path(), OsStr::new("report.html"), &out, b"<p>report</p>").unwrap_err());
        assert!(err.contains(&format!("cannot write {}", out.display())), "{err}");
        assert_eq!(entries(d.path()), ["report.html"]);
        assert_eq!(std::fs::read_to_string(out.join("keep")).unwrap(), "x");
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
        assert!(entries(&real).is_empty());

        // A symlink further up the path is followed as usual: only the directory itself is checked.
        let out = link.join("sub");
        std::fs::create_dir(real.join("sub")).unwrap();
        write(&out.join("report.html"), b"x", REFUSAL).unwrap();
        assert_eq!(std::fs::read_to_string(real.join("sub/report.html")).unwrap(), "x");
    }
}
