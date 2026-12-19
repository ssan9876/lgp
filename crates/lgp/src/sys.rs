//! The system boundary: every file path and every external command goes
//! through [`Sys`], so the agent can run against a scratch root with a fake
//! command runner in tests, and in `--dry-run` mode change nothing.

use anyhow::{bail, Context, Result};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct Cmd {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub stdin: Option<Vec<u8>>,
    pub timeout: Option<Duration>,
    /// Run with only [`CLEAN_PATH`], `LANG=C` and [`Cmd::env`], not lgp's own
    /// environment (which, in the PAM hook, the user can influence).
    pub clean_env: bool,
}

/// `PATH` of a command run with [`Cmd::clean_env`].
pub const CLEAN_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

impl Cmd {
    pub fn new(program: impl Into<String>) -> Self {
        Self { program: program.into(), ..Default::default() }
    }
    pub fn arg(mut self, a: impl Into<String>) -> Self {
        self.args.push(a.into());
        self
    }
    pub fn args<I, S>(mut self, it: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(it.into_iter().map(Into::into));
        self
    }
    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.push((k.into(), v.into()));
        self
    }
    pub fn stdin(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(data.into());
        self
    }
    /// Runs the command with a cleared environment: `PATH`, `LANG` and what
    /// [`Cmd::env`] sets.
    pub fn clean_env(mut self) -> Self {
        self.clean_env = true;
        self
    }
    pub fn timeout_secs(mut self, secs: u64) -> Self {
        self.timeout = Some(Duration::from_secs(secs));
        self
    }
    /// For logs. Arguments are shown as-is; never put secrets in arguments.
    pub fn display(&self) -> String {
        std::iter::once(self.program.as_str()).chain(self.args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ")
    }
}

#[derive(Debug, Clone, Default)]
pub struct CmdOut {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CmdOut {
    pub fn ok(&self) -> bool {
        self.code == 0
    }
    pub fn success() -> Self {
        Self::default()
    }
    /// Short error text for messages.
    pub fn error_text(&self) -> String {
        let s = if self.stderr.trim().is_empty() { &self.stdout } else { &self.stderr };
        let s = s.trim();
        let s: String = s.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join("\n");
        if s.is_empty() {
            format!("exit code {}", self.code)
        } else {
            s
        }
    }
}

pub trait Runner: Send + Sync {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut>;
}

/// Runs real processes. Output is captured on threads so a chatty child
/// cannot deadlock on a full pipe while we wait for it.
///
/// Each command runs in its own process group. A command that outlives its
/// time limit is stopped with everything it started (the whole group), and
/// once the command has ended its output is read for at most [`OUTPUT_GRACE`]
/// more, so the runner returns even when a process it started (in or out of
/// the group) still has the output open. Each of stdout and stderr keeps at
/// most [`OUTPUT_CAP`] bytes; a command whose output went past that counts as
/// failed, so a cut output is never read as a whole one.
pub struct RealRunner;

/// The most bytes kept of each of a command's stdout and stderr.
pub const OUTPUT_CAP: usize = 16 << 20;

/// How long the output is still read after the command has ended.
pub const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// What a reader thread sends: bytes it kept, or that the output went past
/// [`OUTPUT_CAP`]. It hangs up at the end of the output.
enum Piece {
    Data(Vec<u8>),
    Cut,
}

/// Reads `r` to its end on a thread, sending at most [`OUTPUT_CAP`] bytes; the
/// rest is read and dropped, so the writer never blocks on a full pipe.
fn read_capped(mut r: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<Piece> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        let mut kept = 0usize;
        let mut cut = false;
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let keep = n.min(OUTPUT_CAP - kept);
            if keep > 0 {
                kept += keep;
                if tx.send(Piece::Data(buf[..keep].to_vec())).is_err() {
                    break;
                }
            }
            if keep < n && !cut {
                cut = true;
                if tx.send(Piece::Cut).is_err() {
                    break;
                }
            }
        }
    });
    rx
}

/// A stream's output as collected by [`collect`].
#[derive(Default)]
struct Collected {
    bytes: Vec<u8>,
    /// Went past [`OUTPUT_CAP`].
    cut: bool,
    /// The reader reached the end of the output before the deadline.
    complete: bool,
}

/// Takes what the reader sent until it hangs up or `deadline` passes.
fn collect(rx: &std::sync::mpsc::Receiver<Piece>, deadline: Instant) -> Collected {
    use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
    let mut c = Collected::default();
    loop {
        let next = match rx.try_recv() {
            Ok(p) => Ok(p),
            Err(TryRecvError::Disconnected) => Err(true),
            Err(TryRecvError::Empty) => match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(p) => Ok(p),
                Err(RecvTimeoutError::Disconnected) => Err(true),
                Err(RecvTimeoutError::Timeout) => Err(false),
            },
        };
        let piece = match next {
            Ok(p) => p,
            Err(complete) => {
                c.complete = complete;
                return c;
            }
        };
        match piece {
            Piece::Data(b) => c.bytes.extend_from_slice(&b),
            Piece::Cut => c.cut = true,
        }
    }
}

impl Runner for RealRunner {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
        use std::os::unix::process::CommandExt;
        let mut c = Command::new(&cmd.program);
        c.args(&cmd.args).stdout(Stdio::piped()).stderr(Stdio::piped());
        c.stdin(if cmd.stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        c.process_group(0);
        if cmd.clean_env {
            c.env_clear().env("PATH", CLEAN_PATH).env("LANG", "C");
        }
        for (k, v) in &cmd.env {
            c.env(k, v);
        }
        let mut child = c.spawn()?;
        if let (Some(data), Some(mut sin)) = (cmd.stdin.clone(), child.stdin.take()) {
            std::thread::spawn(move || {
                let _ = sin.write_all(&data);
            });
        }
        let to = read_capped(child.stdout.take().expect("piped"));
        let te = read_capped(child.stderr.take().expect("piped"));
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if cmd.timeout.is_some_and(|t| start.elapsed() > t) {
                // The child is not reaped yet, so its pid still names its group.
                let pgid = libc::pid_t::try_from(child.id()).unwrap_or(0);
                if pgid > 0 {
                    // SAFETY: killpg only sends a signal.
                    unsafe { libc::killpg(pgid, libc::SIGKILL) };
                }
                // The child itself, should it have left its group.
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let deadline = Instant::now() + OUTPUT_GRACE;
        let out = collect(&to, deadline);
        let err = collect(&te, deadline);
        let stdout = String::from_utf8_lossy(&out.bytes).into_owned();
        let mut stderr = String::from_utf8_lossy(&err.bytes).into_owned();
        let mut code = match status {
            Some(st) => st.code().unwrap_or(-1),
            None => {
                stderr.push_str(&format!("\n{} timed out after {:?}", cmd.program, cmd.timeout.unwrap_or_default()));
                124
            }
        };
        if !(out.complete && err.complete) {
            stderr.push_str(&format!("\n{}: output cut off: still open {OUTPUT_GRACE:?} after the command ended", cmd.program));
        }
        if out.cut || err.cut {
            stderr.push_str(&format!("\n{}: output cut at {} MiB", cmd.program, OUTPUT_CAP >> 20));
            if code == 0 {
                code = 1;
            }
        }
        Ok(CmdOut { code, stdout, stderr })
    }
}

pub struct Sys {
    pub root: PathBuf,
    pub dry_run: bool,
    runner: Box<dyn Runner>,
}

pub const BIN_DIRS: &[&str] = &["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];

impl Sys {
    pub fn real(dry_run: bool) -> Self {
        Self { root: PathBuf::from("/"), dry_run, runner: Box::new(RealRunner) }
    }

    pub fn new(root: PathBuf, dry_run: bool, runner: Box<dyn Runner>) -> Self {
        Self { root, dry_run, runner }
    }

    pub fn is_real_root(&self) -> bool {
        self.root == Path::new("/")
    }

    /// Maps an absolute system path onto the configured root.
    pub fn path(&self, logical: impl AsRef<Path>) -> PathBuf {
        let p = logical.as_ref();
        self.root.join(p.strip_prefix("/").unwrap_or(p))
    }

    /// Runs a command that only reads state. Always runs, even in dry-run mode.
    pub fn query(&self, cmd: Cmd) -> Result<CmdOut> {
        log::debug!("query: {}", cmd.display());
        self.runner.run(&cmd).with_context(|| format!("cannot run {}", cmd.program))
    }

    /// Runs a command that changes the system. Skipped (and reported as
    /// successful) in dry-run mode.
    pub fn exec(&self, cmd: Cmd) -> Result<CmdOut> {
        if self.dry_run {
            log::info!("dry-run: would run {}", cmd.display());
            return Ok(CmdOut::success());
        }
        log::debug!("exec: {}", cmd.display());
        self.runner.run(&cmd).with_context(|| format!("cannot run {}", cmd.program))
    }

    /// [`Sys::exec`], failing on a non-zero exit code.
    pub fn exec_ok(&self, cmd: Cmd) -> Result<CmdOut> {
        let shown = cmd.display();
        let out = self.exec(cmd)?;
        if !out.ok() {
            bail!("`{shown}` failed: {}", out.error_text());
        }
        Ok(out)
    }

    /// [`Sys::query`], failing on a non-zero exit code.
    pub fn query_ok(&self, cmd: Cmd) -> Result<CmdOut> {
        let shown = cmd.display();
        let out = self.query(cmd)?;
        if !out.ok() {
            bail!("`{shown}` failed: {}", out.error_text());
        }
        Ok(out)
    }

    /// Whether a program is installed (looked up in the standard bin dirs under the root).
    pub fn have(&self, program: &str) -> bool {
        BIN_DIRS.iter().any(|d| self.path(Path::new(d).join(program)).is_file())
    }

    pub fn exists(&self, logical: impl AsRef<Path>) -> bool {
        self.path(logical).exists()
    }

    pub fn read_opt(&self, logical: impl AsRef<Path>) -> Result<Option<Vec<u8>>> {
        let p = self.path(logical);
        match std::fs::read(&p) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", p.display())),
        }
    }

    pub fn read_string_opt(&self, logical: impl AsRef<Path>) -> Result<Option<String>> {
        Ok(self.read_opt(logical)?.map(|b| String::from_utf8_lossy(&b).into_owned()))
    }

    /// A configuration file as the program that reads it finds it: `/etc/<name>`, or
    /// when there is none the distribution's default in `/usr/etc/<name>` (openSUSE
    /// Tumbleweed and Leap 16 ship sshd_config, sudoers, login.defs and nsswitch.conf
    /// only there). Returns the path read and its text.
    pub fn read_etc_or_vendor(&self, etc_path: &str) -> Result<Option<(String, String)>> {
        let vendor = etc_path.strip_prefix("/etc/").map(|rest| format!("/usr/etc/{rest}"));
        for path in std::iter::once(etc_path.to_owned()).chain(vendor) {
            if let Some(text) = self.read_string_opt(&path)? {
                return Ok(Some((path, text)));
            }
        }
        Ok(None)
    }

    /// Writes a file atomically (temp file + rename) with the given mode.
    /// Honors dry-run. Used for lgp's own files; policy-managed files go
    /// through `state::sync_files` so they can be reverted.
    pub fn write_file(&self, logical: impl AsRef<Path>, content: &[u8], mode: u32) -> Result<()> {
        if self.dry_run {
            log::info!("dry-run: would write {}", logical.as_ref().display());
            return Ok(());
        }
        write_atomic(&self.path(logical), content, mode)
    }

    pub fn remove_file(&self, logical: impl AsRef<Path>) -> Result<()> {
        if self.dry_run {
            return Ok(());
        }
        let p = self.path(logical);
        match std::fs::remove_file(&p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("cannot remove {}", p.display())),
        }
    }

    pub fn create_dir_all(&self, logical: impl AsRef<Path>) -> Result<()> {
        let p = self.path(logical);
        std::fs::create_dir_all(&p).with_context(|| format!("cannot create {}", p.display()))
    }
}

/// [`write_atomic_as`] with no owner: the file is lgp's own.
pub fn write_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    write_atomic_as(path, content, mode, None)
}

/// Atomically replaces `path` with `content` and sets its mode. The temp file
/// next to it is made new (`O_EXCL|O_NOFOLLOW`) after whatever has its name is
/// unlinked, so a symlink, fifo or hard link left there is never written
/// through; a failed write removes it and leaves `path` as it was. With an
/// `owner` (uid, gid), the temp file is given to it before it takes `path`'s
/// name; when it cannot be (lgp is not root), `path` is left as it was.
pub fn write_atomic_as(path: &Path, content: &[u8], mode: u32, owner: Option<(u32, u32)>) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().context("path has no parent")?;
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let name = path.file_name().context("path has no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.lgp-tmp"));
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(|| format!("cannot remove {}", tmp.display())),
        _ => {}
    }
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(content)?;
        f.sync_all()
    })();
    if let Err(e) = written {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            let _ = std::fs::remove_file(&tmp);
        }
        return Err(e).with_context(|| format!("cannot write {}", tmp.display()));
    }
    let replaced = copy_selinux_label(path, &tmp);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("cannot replace {}", path.display()));
    }
    if !replaced {
        restore_selinux_label(path);
    }
    Ok(())
}

const SELINUX_XATTR: &[u8] = b"security.selinux\0";

/// Gives `tmp` the SELinux label of the file it is about to replace: a file
/// written next to its target gets the directory's default type (etc_t for
/// /etc/krb5.conf instead of krb5_conf_t, which SSSD is then denied). True if
/// `path` existed and had a label; a no-op without SELinux.
fn copy_selinux_label(path: &Path, tmp: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let (Ok(src), Ok(dst)) = (std::ffi::CString::new(path.as_os_str().as_bytes()), std::ffi::CString::new(tmp.as_os_str().as_bytes())) else {
        return false;
    };
    let mut buf = [0u8; 256];
    let name = SELINUX_XATTR.as_ptr().cast();
    // SAFETY: NUL-terminated strings and a buffer of the length passed.
    let n = unsafe { libc::lgetxattr(src.as_ptr(), name, buf.as_mut_ptr().cast(), buf.len()) };
    if n <= 0 {
        return false;
    }
    // SAFETY: as above; n bytes of buf were written by lgetxattr.
    unsafe { libc::lsetxattr(dst.as_ptr(), name, buf.as_ptr().cast(), n as usize, 0) == 0 }
}

/// A new file gets the type the policy names for its path (restorecon), as
/// a package would. Best effort: only when SELinux is on and restorecon exists.
fn restore_selinux_label(path: &Path) {
    if Path::new("/sys/fs/selinux/enforce").exists() && Path::new("/usr/sbin/restorecon").exists() {
        let _ = std::process::Command::new("/usr/sbin/restorecon").arg(path).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    }
}

/// Quotes a string for POSIX sh.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    /// harden-root-writes AC2: the temp name was opened with `File::create`,
    /// which follows a symlink there (root then wrote and chmodded its target)
    /// and blocks on a fifo. Now whatever has the name is unlinked first.
    #[test]
    fn write_atomic_never_writes_through_its_temp_name() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};
        let d = tempfile::tempdir().unwrap();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "keep me").unwrap();
        std::fs::set_permissions(&victim, std::fs::Permissions::from_mode(0o600)).unwrap();
        let out = d.path().join("dir/sources");
        std::fs::create_dir(d.path().join("dir")).unwrap();
        std::os::unix::fs::symlink(&victim, d.path().join("dir/.sources.lgp-tmp")).unwrap();
        write_atomic(&out, b"server dc1\n", 0o644).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        assert_eq!(std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "server dc1\n");
        assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(entries(&d.path().join("dir")), ["sources"]);

        // A fifo at the temp name: no reader, so an open for writing would block for ever.
        let fifo = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(d.path().join("dir/.sources.lgp-tmp").as_os_str())).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (tx, rx) = std::sync::mpsc::channel();
        let o = out.clone();
        std::thread::spawn(move || tx.send(write_atomic(&o, b"server dc2\n", 0o644).is_ok()).unwrap());
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(true), "did not block on the fifo");
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "server dc2\n");
        assert!(!entries(&d.path().join("dir")).iter().any(|n| n.ends_with(".lgp-tmp")));
        assert!(std::fs::symlink_metadata(&out).unwrap().file_type().is_file() && !std::fs::symlink_metadata(&out).unwrap().file_type().is_fifo());
    }

    /// A failed rename (a folder at the target) removes the temp file and keeps the target.
    #[test]
    fn write_atomic_leaves_no_temp_file_when_it_fails() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("conf");
        std::fs::create_dir(&out).unwrap();
        std::fs::write(out.join("keep"), "x").unwrap();
        assert!(format!("{:#}", write_atomic(&out, b"new", 0o644).unwrap_err()).contains("cannot replace"));
        assert_eq!(entries(d.path()), ["conf"]);
        assert_eq!(std::fs::read_to_string(out.join("keep")).unwrap(), "x");
    }

    /// Runs `cmd` through [`RealRunner`] on a thread and fails the test if the
    /// runner has not returned within `limit`, so a runner that waits too long
    /// shows as a failure, not a stuck test. Returns the output and the time taken.
    fn run_within(cmd: Cmd, limit: Duration) -> (CmdOut, Duration) {
        let (tx, rx) = std::sync::mpsc::channel();
        let start = Instant::now();
        std::thread::spawn(move || {
            let _ = tx.send(RealRunner.run(&cmd));
        });
        match rx.recv_timeout(limit) {
            Ok(out) => (out.expect("the command starts"), start.elapsed()),
            Err(_) => panic!("the runner had not returned after {limit:?}"),
        }
    }

    fn sh(script: &str) -> Cmd {
        Cmd::new("sh").args(["-c", script])
    }

    /// Whether the process `pid` has ended (gone, or a zombie waiting to be reaped).
    fn ended(pid: i32) -> bool {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => true,
            Ok(stat) => stat.rsplit_once(')').is_some_and(|(_, rest)| rest.trim_start().starts_with('Z')),
        }
    }

    fn wait_ended(pid: i32) -> bool {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(5) {
            if ended(pid) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// A command that outlives its time limit is stopped with everything it
    /// started, and the runner returns soon after the limit even though a
    /// process the command started had its output open.
    #[test]
    fn a_command_past_its_time_limit_is_stopped_with_what_it_started() {
        let (out, took) = run_within(sh("sleep 60 & echo $!; sleep 60").timeout_secs(1), Duration::from_secs(15));
        assert_eq!(out.code, 124, "{out:?}");
        assert!(took < Duration::from_secs(8), "took {took:?}");
        assert!(out.stderr.contains("timed out"), "{out:?}");
        let pid: i32 = out.stdout.trim().parse().expect("the started process's pid");
        assert!(wait_ended(pid), "process {pid} started by the command still runs");
    }

    /// A stopped process the command started, with its output open, does not
    /// keep the runner past the limit either.
    #[test]
    fn a_stopped_command_past_its_time_limit_is_stopped() {
        let (out, took) = run_within(sh("sleep 60 & echo $!; kill -STOP $!; kill -STOP $$").timeout_secs(1), Duration::from_secs(15));
        assert_eq!(out.code, 124, "{out:?}");
        assert!(took < Duration::from_secs(8), "took {took:?}");
        let pid: i32 = out.stdout.trim().parse().expect("the started process's pid");
        assert!(wait_ended(pid), "process {pid} started by the command still runs");
    }

    /// A command that ends in time keeps what it started in the background (a
    /// logon script may start a program), and the runner returns once the
    /// output grace has passed, with the output written so far and the exit code.
    #[test]
    fn a_command_that_ends_leaves_what_it_started_and_the_runner_returns() {
        for cmd in [sh("sleep 60 & echo $!; echo started; exit 3"), sh("sleep 60 & echo $!; echo started; exit 3").timeout_secs(30)] {
            let (out, took) = run_within(cmd, Duration::from_secs(15));
            assert_eq!(out.code, 3, "{out:?}");
            assert!(took < OUTPUT_GRACE + Duration::from_secs(4), "took {took:?}");
            let mut lines = out.stdout.lines();
            let pid: i32 = lines.next().and_then(|l| l.parse().ok()).expect("the started process's pid");
            assert_eq!(lines.next(), Some("started"), "{out:?}");
            assert!(out.stderr.contains("output cut off"), "{out:?}");
            assert!(!ended(pid), "the command's background process was stopped");
            // SAFETY: only sends a signal to the sleep this test started.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
    }

    /// Ordinary commands: output, exit code and stdin as before, no notes added.
    #[test]
    fn an_ordinary_command_gives_its_output_and_exit_code() {
        let (out, _) = run_within(sh("echo out; echo err >&2; exit 3").timeout_secs(30), Duration::from_secs(15));
        assert_eq!((out.code, out.stdout.as_str(), out.stderr.as_str()), (3, "out\n", "err\n"));
        let (out, _) = run_within(Cmd::new("cat").stdin("from stdin\n"), Duration::from_secs(15));
        assert_eq!((out.code, out.stdout.as_str(), out.stderr.as_str()), (0, "from stdin\n", ""));
        let (out, _) = run_within(sh("kill -KILL $$"), Duration::from_secs(15));
        assert_eq!(out.code, -1, "{out:?}");
    }

    /// Output past the cap is cut, the rest is read and dropped (the command
    /// does not block on a full pipe), and a cut output does not count as a
    /// success.
    #[test]
    fn output_past_the_cap_is_cut_and_the_command_fails() {
        let script = format!("head -c {} /dev/zero; echo done >&2", OUTPUT_CAP + 300_000);
        let (out, _) = run_within(sh(&script).timeout_secs(30), Duration::from_secs(20));
        assert_eq!(out.stdout.len(), OUTPUT_CAP);
        assert!(out.stderr.starts_with("done\n") && out.stderr.contains("output cut at 16 MiB"), "{}", out.stderr);
        assert_eq!(out.code, 1);
        let (out, _) = run_within(sh(&format!("head -c {OUTPUT_CAP} /dev/zero")).timeout_secs(30), Duration::from_secs(20));
        assert_eq!((out.code, out.stdout.len(), out.stderr.as_str()), (0, OUTPUT_CAP, ""));
    }
}

#[cfg(test)]
pub mod testing {
    //! A fake command runner for tests: records every command and answers
    //! from a table of `(program-and-args prefix, output)` rules.
    use super::*;
    use std::sync::{Arc, Mutex};

    type Hook = Arc<dyn Fn() + Send + Sync>;

    #[derive(Clone, Default)]
    pub struct FakeRunner {
        pub log: Arc<Mutex<Vec<String>>>,
        pub rules: Arc<Mutex<Vec<(String, CmdOut)>>>,
        /// Side effects of commands (prefix, effect), e.g. editing a fake `/etc/group`.
        pub hooks: Arc<Mutex<Vec<(String, Hook)>>>,
        /// Every command, with its environment.
        pub cmds: Arc<Mutex<Vec<Cmd>>>,
    }

    impl FakeRunner {
        pub fn respond(&self, prefix: &str, code: i32, stdout: &str) {
            self.rules.lock().unwrap().push((prefix.to_owned(), CmdOut { code, stdout: stdout.into(), stderr: String::new() }));
        }
        pub fn commands(&self) -> Vec<String> {
            self.log.lock().unwrap().clone()
        }
        /// The commands that started with `prefix`, with their environment.
        pub fn cmds_of(&self, prefix: &str) -> Vec<Cmd> {
            self.cmds.lock().unwrap().iter().filter(|c| c.display().starts_with(prefix)).cloned().collect()
        }
        pub fn ran(&self, prefix: &str) -> bool {
            self.commands().iter().any(|c| c.starts_with(prefix))
        }
        /// Runs `effect` whenever a command starting with `prefix` runs.
        pub fn on_run(&self, prefix: &str, effect: impl Fn() + Send + Sync + 'static) {
            self.hooks.lock().unwrap().push((prefix.to_owned(), Arc::new(effect)));
        }
    }

    impl Runner for FakeRunner {
        fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
            let line = cmd.display();
            self.log.lock().unwrap().push(line.clone());
            self.cmds.lock().unwrap().push(cmd.clone());
            let hooks: Vec<Hook> = self.hooks.lock().unwrap().iter().filter(|(p, _)| line.starts_with(p.as_str())).map(|(_, h)| h.clone()).collect();
            for hook in hooks {
                hook();
            }
            let rules = self.rules.lock().unwrap();
            // Most recently added matching rule wins.
            Ok(rules.iter().rev().find(|(p, _)| line.starts_with(p.as_str())).map(|(_, o)| o.clone()).unwrap_or_default())
        }
    }

    /// A Sys rooted in a fresh temp dir, plus its fake runner.
    pub fn sys() -> (tempfile::TempDir, Sys, FakeRunner) {
        let dir = tempfile::tempdir().unwrap();
        let fake = FakeRunner::default();
        let sys = Sys::new(dir.path().to_path_buf(), false, Box::new(fake.clone()));
        (dir, sys, fake)
    }

    /// Makes `program` look installed under the fake root.
    pub fn install(sys: &Sys, program: &str) {
        let p = sys.path(format!("/usr/bin/{program}"));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"").unwrap();
    }
}
