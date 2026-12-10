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
pub struct RealRunner;

impl Runner for RealRunner {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
        let mut c = Command::new(&cmd.program);
        c.args(&cmd.args).stdout(Stdio::piped()).stderr(Stdio::piped());
        c.stdin(if cmd.stdin.is_some() { Stdio::piped() } else { Stdio::null() });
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
        let mut so = child.stdout.take().expect("piped");
        let mut se = child.stderr.take().expect("piped");
        let to = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = so.read_to_end(&mut b);
            b
        });
        let te = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = se.read_to_end(&mut b);
            b
        });
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if cmd.timeout.is_some_and(|t| start.elapsed() > t) {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let stdout = String::from_utf8_lossy(&to.join().unwrap_or_default()).into_owned();
        let mut stderr = String::from_utf8_lossy(&te.join().unwrap_or_default()).into_owned();
        let code = match status {
            Some(st) => st.code().unwrap_or(-1),
            None => {
                stderr.push_str(&format!("\n{} timed out after {:?}", cmd.program, cmd.timeout.unwrap_or_default()));
                124
            }
        };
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

/// Atomically replaces `path` with `content` and sets its mode.
pub fn write_atomic(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let dir = path.parent().context("path has no parent")?;
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let name = path.file_name().context("path has no file name")?.to_string_lossy();
    let tmp = dir.join(format!(".{name}.lgp-tmp"));
    {
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.write_all(content)?;
        f.sync_all()?;
    }
    let replaced = copy_selinux_label(path, &tmp);
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))?;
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
