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

/// How long a `systemctl` call lgp runs may take ([`systemctl`]), unless its
/// caller gives it another limit. Chosen above systemd's own worst case for a
/// restart (the default 90 s to stop, then 90 s to start), so lgp does not cut a
/// job that systemd still allows; not measured. Without a limit only systemd's
/// job timeouts bound the call, which can be none (`TimeoutStartSec=infinity`,
/// a stuck `daemon-reload`), and a Ctrl-C held by join's or leave's step guard
/// waits for it.
pub const SYSTEMCTL_SECS: u64 = 300;

/// `systemctl <args>` within [`SYSTEMCTL_SECS`]: every systemctl lgp runs
/// itself is built here. One that takes longer fails as any failed call
/// ([`CmdOut::timed_out`]).
pub fn systemctl<I, S>(args: I) -> Cmd
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    Cmd::new("systemctl").args(args).timeout_secs(SYSTEMCTL_SECS)
}

/// The exit code [`RealRunner`] gives a command it stopped at its time limit (as `timeout(1)` does).
pub const TIMED_OUT: i32 = 124;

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
    /// Whether the runner stopped the command at its time limit: what it
    /// started may still be running (a systemd job goes on without systemctl).
    pub fn timed_out(&self) -> bool {
        self.code == TIMED_OUT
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
/// time limit is stopped with the processes in its group, and once the
/// command has ended its output is read for at most [`OUTPUT_GRACE`] more, so
/// the runner returns even when a process it started (in or out of the group)
/// still has the output open; the threads reading and writing its pipes then
/// end within [`PIPE_POLL`]. A pipe still open is handed to a drainer
/// ([`drain_detached`]) before the runner returns, so that process keeps
/// running, also after lgp exits, and what it writes later is discarded. Each
/// of stdout and stderr keeps at most
/// [`OUTPUT_CAP`] bytes; a command whose output went past that counts as
/// failed, so a cut output is never read as a whole one. SIGINT and SIGTERM
/// that lgp gets while a command runs are passed on to the command's group,
/// and lgp then ends as it would without it (see [`forward_signal`]), except
/// while `lgp join` or `lgp leave` holds its step guard ([`crate::exit::Steps`]):
/// then none is passed on, the command finishes, and join or leave stops at its
/// next stop point, if any.
pub struct RealRunner;

/// The most bytes kept of each of a command's stdout and stderr.
pub const OUTPUT_CAP: usize = 16 << 20;

/// How long the output is still read after the command has ended.
pub const OUTPUT_GRACE: Duration = Duration::from_secs(2);

/// How long the runner waits for a command it stopped to be reaped; past it a
/// thread reaps it and the runner returns.
pub const REAP_WAIT: Duration = Duration::from_secs(1);

/// How often a pipe thread checks whether the runner has given up on it.
pub const PIPE_POLL: Duration = Duration::from_millis(200);

/// Waits until `fd` is ready for `events`, [`PIPE_POLL`] at most. False on a
/// timeout or an interrupted wait.
fn poll_fd(fd: std::os::fd::RawFd, events: libc::c_short) -> bool {
    let mut p = libc::pollfd { fd, events, revents: 0 };
    // SAFETY: one pollfd, valid for the call.
    unsafe { libc::poll(&mut p, 1, PIPE_POLL.as_millis() as libc::c_int) > 0 }
}

/// The signals passed on to the commands running when lgp gets them. Not
/// SIGHUP: a hang-up goes to the terminal's foreground group (lgp's), and a
/// command lgp runs is left to finish, as join and leave should.
const FORWARDED: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// The process groups of the commands running now (0: a free slot).
static RUNNING: [std::sync::atomic::AtomicI32; 32] = [const { std::sync::atomic::AtomicI32::new(0) }; 32];

/// Passes `sig` on to the groups of the running commands, then takes the
/// signal's default action, as lgp did before it had a handler. Only calls
/// that are safe in a signal handler.
extern "C" fn forward_signal(sig: libc::c_int) {
    for slot in &RUNNING {
        let pgid = slot.load(std::sync::atomic::Ordering::SeqCst);
        if pgid > 0 {
            // SAFETY: killpg is async-signal-safe.
            unsafe { libc::killpg(pgid, sig) };
        }
    }
    // SAFETY: signal and raise are async-signal-safe; the raised signal is
    // delivered with the default action once this handler returns.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Installs [`forward_signal`] for each of [`FORWARDED`] that has its default
/// action; one lgp ignores (`nohup`, a handler of its own) is left alone.
fn forward_signals() {
    // Used up even when the first command runs under join's or leave's
    // exit::Steps (the actions are not the defaults then, so none is set):
    // harmless only because lgp exits once join or leave returns.
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        for sig in FORWARDED {
            // SAFETY: sigaction with zeroed (valid) structs; the handler only
            // makes async-signal-safe calls.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &mut old) != 0 || old.sa_sigaction != libc::SIG_DFL {
                    continue;
                }
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = forward_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                libc::sigemptyset(&mut new.sa_mask);
                libc::sigaction(sig, &new, std::ptr::null_mut());
            }
        }
    });
}

/// A running command's group in [`RUNNING`], taken out again when dropped.
struct Registered(Option<usize>);

impl Registered {
    fn new(pgid: libc::pid_t) -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        Self(RUNNING.iter().position(|s| pgid > 0 && s.compare_exchange(0, pgid, SeqCst, SeqCst).is_ok()))
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        if let Some(i) = self.0.take() {
            RUNNING[i].store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// What a reader thread sends: bytes it kept, or that the output went past
/// [`OUTPUT_CAP`]. It hangs up at the end of the output.
enum Piece {
    Data(Vec<u8>),
    Cut,
}

/// How many drainers ([`drain_detached`]) this process has started.
static DRAINERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Hands `fd`, the read end of a pipe a process still writes to, to `cat`,
/// which reads and discards until the last writer has closed the pipe, so the
/// writer is not killed by SIGPIPE when lgp stops reading. The drainer runs in
/// a session of its own, so neither a time limit's kill of a command's group
/// nor the end of lgp stops it, and it is not lgp's child: an intermediate
/// process forks it and exits at once and is reaped here, so a long-lived lgp
/// keeps no zombie. `fd` moves into the drainer and lgp keeps no copy; when
/// the drainer cannot be started, `fd` is closed (the writer's next write then
/// fails, as before there were drainers).
fn drain_detached(fd: std::os::fd::OwnedFd) {
    drain_with(BIN_DIRS.iter().map(|d| Path::new(d).join("cat")).find(|p| p.is_file()), fd);
}

/// [`drain_detached`] with `cat` at `cat`. True if the drainer was started.
fn drain_with(cat: Option<PathBuf>, fd: std::os::fd::OwnedFd) -> bool {
    use std::os::unix::process::CommandExt;
    let Some(cat) = cat else {
        log::debug!("no cat to drain a command's output with; its pipe is closed");
        return false;
    };
    let mut c = Command::new(cat);
    c.env_clear().current_dir("/").stdin(Stdio::from(fd)).stdout(Stdio::null()).stderr(Stdio::null());
    // SAFETY: setsid, fork and _exit are async-signal-safe, and the error is
    // made from errno without allocating.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            match libc::fork() {
                -1 => Err(std::io::Error::last_os_error()),
                0 => Ok(()),
                // The intermediate, which only lgp waits for.
                _ => libc::_exit(crate::exit::Exit::Success.code()),
            }
        });
    }
    let spawned = c.spawn();
    // The Command holds lgp's copy of the pipe end until it is dropped.
    drop(c);
    match spawned {
        Ok(intermediate) => {
            DRAINERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            reap_within(intermediate, REAP_WAIT);
            true
        }
        Err(e) => {
            log::debug!("cannot start a drainer for a command's output ({e}); its pipe is closed");
            false
        }
    }
}

/// Reads `r` to its end on a thread, sending at most [`OUTPUT_CAP`] bytes; the
/// rest is read and dropped, so the writer never blocks on a full pipe. The
/// thread ends within [`PIPE_POLL`] of `given_up` being set; a pipe still open
/// then (a process the command started holds it) goes to [`drain_detached`],
/// so that process keeps running, and one at its end is closed. The runner
/// joins the thread before it returns, so the handoff is done before lgp can
/// exit (an exit would close the pipe under the writer).
fn read_capped<R>(mut r: R, given_up: std::sync::Arc<std::sync::atomic::AtomicBool>) -> (std::sync::mpsc::Receiver<Piece>, std::thread::JoinHandle<()>)
where
    R: Read + std::os::fd::AsRawFd + Into<std::os::fd::OwnedFd> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        let mut kept = 0usize;
        let mut cut = false;
        // False once the output has ended. The loop is otherwise left when the
        // runner has given up (the receiver is gone only after that too).
        let mut open = true;
        while !given_up.load(std::sync::atomic::Ordering::SeqCst) {
            if !poll_fd(r.as_raw_fd(), libc::POLLIN) {
                continue;
            }
            let n = match r.read(&mut buf) {
                Ok(0) => {
                    open = false;
                    break;
                }
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    open = false;
                    break;
                }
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
        drop(tx);
        if open {
            drain_detached(r.into());
        }
    });
    (rx, thread)
}

/// Writes `data` to the command's stdin on a thread, a pipe-buffer's worth at
/// a time once the pipe has room, so the thread ends, closing the pipe, within
/// [`PIPE_POLL`] of `given_up` being set even when nothing reads it.
fn write_stdin(mut w: std::process::ChildStdin, data: Vec<u8>, given_up: std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::os::fd::AsRawFd;
    std::thread::spawn(move || {
        let mut rest = &data[..];
        while !rest.is_empty() && !given_up.load(std::sync::atomic::Ordering::SeqCst) {
            if !poll_fd(w.as_raw_fd(), libc::POLLOUT) {
                continue;
            }
            // POLLOUT means room for at least PIPE_BUF bytes, so this does not block.
            match w.write(&rest[..rest.len().min(libc::PIPE_BUF)]) {
                Ok(n) => rest = &rest[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
    });
}

/// Reaps `child`, waiting `bound` at most; when it has not ended by then, a
/// thread waits for it. True if it was reaped here.
fn reap_within(mut child: std::process::Child, bound: Duration) -> bool {
    let by = Instant::now() + bound;
    loop {
        if matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
            return true;
        }
        if Instant::now() >= by {
            std::thread::spawn(move || {
                let _ = child.wait();
            });
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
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

/// The commands that look the domain up in DNS, many names each.
const DOMAIN_TOOLS: &[&str] = &["adcli", "kinit", "ldapsearch", "smbclient"];

/// `RES_OPTIONS` for `program`: how long a lookup of a [`DOMAIN_TOOLS`] waits for one
/// DNS server before it asks the next. glibc's 5 s for each lookup made `kinit` alone
/// outlast its 30 s when the first server dropped packets, and the refresh go offline
/// though the second answered (docs/LAB.md section 7, T6b). None, so glibc's own, with
/// a single server in `resolv_conf` (systemd-resolved, for one: there is no next), or
/// when the administrator set a timeout there or in lgp's environment (`inherited`).
fn resolver_options(program: &str, resolv_conf: &str, inherited: bool) -> Option<&'static str> {
    let words = |l: &str| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    let lines: Vec<Vec<String>> = resolv_conf.lines().map(words).collect();
    let servers = lines.iter().filter(|l| l.first().is_some_and(|w| w == "nameserver")).count();
    let set = lines.iter().any(|l| l.first().is_some_and(|w| w == "options") && l.iter().any(|w| w.starts_with("timeout:")));
    (DOMAIN_TOOLS.contains(&program) && !inherited && servers > 1 && !set).then_some("timeout:2 attempts:3")
}

impl Runner for RealRunner {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
        use std::os::unix::process::CommandExt;
        let mut c = Command::new(&cmd.program);
        if DOMAIN_TOOLS.contains(&cmd.program.as_str()) {
            let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
            if let Some(o) = resolver_options(&cmd.program, &resolv_conf, std::env::var_os("RES_OPTIONS").is_some()) {
                c.env("RES_OPTIONS", o);
            }
        }
        c.args(&cmd.args).stdout(Stdio::piped()).stderr(Stdio::piped());
        c.stdin(if cmd.stdin.is_some() { Stdio::piped() } else { Stdio::null() });
        c.process_group(0);
        if cmd.clean_env {
            c.env_clear().env("PATH", CLEAN_PATH).env("LANG", "C");
        }
        for (k, v) in &cmd.env {
            c.env(k, v);
        }
        forward_signals();
        let mut child = c.spawn()?;
        // With process_group(0) the child's pid names its group.
        let pgid = libc::pid_t::try_from(child.id()).unwrap_or(0);
        let registered = Registered::new(pgid);
        let given_up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if let (Some(data), Some(sin)) = (cmd.stdin.clone(), child.stdin.take()) {
            write_stdin(sin, data, given_up.clone());
        }
        let (to, out_thread) = read_capped(child.stdout.take().expect("piped"), given_up.clone());
        let (te, err_thread) = read_capped(child.stderr.take().expect("piped"), given_up.clone());
        let start = Instant::now();
        let status = loop {
            if let Some(st) = child.try_wait()? {
                break Some(st);
            }
            if cmd.timeout.is_some_and(|t| start.elapsed() > t) {
                // The child is not reaped yet, so its pid still names its group.
                if pgid > 0 {
                    // SAFETY: killpg only sends a signal.
                    unsafe { libc::killpg(pgid, libc::SIGKILL) };
                }
                // The child itself, should it have left its group.
                let _ = child.kill();
                reap_within(child, REAP_WAIT);
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        drop(registered);
        let deadline = Instant::now() + OUTPUT_GRACE;
        let out = collect(&to, deadline);
        let err = collect(&te, deadline);
        given_up.store(true, std::sync::atomic::Ordering::SeqCst);
        // Within PIPE_POLL, plus starting a drainer (REAP_WAIT at most).
        let _ = out_thread.join();
        let _ = err_thread.join();
        let stdout = String::from_utf8_lossy(&out.bytes).into_owned();
        let mut stderr = String::from_utf8_lossy(&err.bytes).into_owned();
        let mut code = match status {
            Some(st) => st.code().unwrap_or(-1),
            None => {
                stderr.push_str(&format!("\n{} timed out after {:?}", cmd.program, cmd.timeout.unwrap_or_default()));
                TIMED_OUT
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
pub(crate) fn copy_selinux_label(path: &Path, tmp: &Path) -> bool {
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
pub(crate) fn restore_selinux_label(path: &Path) {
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

    /// #93: a silent first DNS server costs a domain tool's lookup 2 s, not glibc's 5;
    /// nothing changes where there is no second server or the administrator chose.
    #[test]
    fn domain_tools_ask_the_next_dns_server_soon() {
        let two = "search corp.example.com\nnameserver 10.0.0.1\nnameserver 10.0.0.2\n";
        assert_eq!(resolver_options("kinit", two, false), Some("timeout:2 attempts:3"));
        assert_eq!(resolver_options("adcli", &format!("{two}options edns0 rotate\n"), false), Some("timeout:2 attempts:3"));
        assert_eq!(resolver_options("kinit", "# nameserver 10.0.0.1\nnameserver 127.0.0.53\n", false), None);
        assert_eq!(resolver_options("kinit", &format!("{two}options edns0 timeout:4\n"), false), None);
        assert_eq!(resolver_options("kinit", two, true), None);
        assert_eq!(resolver_options("systemctl", two, false), None);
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

    /// A command that outlives its time limit is stopped with the processes in
    /// its group, and the runner returns soon after the limit even though a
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

    /// Lines in the file `mark`, waiting up to `limit` for there to be `want`.
    fn ticks(mark: &Path, want: usize, limit: Duration) -> usize {
        let count = || std::fs::read_to_string(mark).unwrap_or_default().lines().count();
        let t0 = Instant::now();
        while count() < want && t0.elapsed() < limit {
            std::thread::sleep(Duration::from_millis(100));
        }
        count()
    }

    /// REV-user-cmd-1 (#145): a program a script leaves running with the output
    /// open kept running only until its next write after the runner returned
    /// (SIGPIPE: 4 of 10 ticks). Its pipes now go to a drainer, so it writes
    /// to the end, and the runner still returns after the output grace.
    #[test]
    fn a_program_left_writing_keeps_running_after_the_runner_returns() {
        let d = tempfile::tempdir().unwrap();
        let mark = d.path().join("MARK");
        let script = r#"(i=0; while [ $i -lt 6 ]; do echo tick $i >> "$MARK"; echo out $i; echo err $i >&2; i=$((i+1)); sleep 1; done) & exit 0"#;
        let (out, took) = run_within(sh(script).env("MARK", mark.to_str().unwrap()), Duration::from_secs(15));
        assert_eq!(out.code, 0, "{out:?}");
        assert!(took < OUTPUT_GRACE + Duration::from_secs(3), "took {took:?}");
        assert!(out.stdout.starts_with("out 0\n") && out.stderr.contains("output cut off"), "{out:?}");
        assert_eq!(ticks(&mark, 6, Duration::from_secs(15)), 6, "the program died after the runner returned");
    }

    /// Past the time limit the command's group is still stopped, and a writer
    /// that left the group (a session of its own) keeps running and writing to
    /// its end; the runner does not wait for it.
    #[test]
    fn a_writer_outside_the_group_keeps_running_past_the_time_limit() {
        let d = tempfile::tempdir().unwrap();
        let mark = d.path().join("MARK");
        let script = r#"setsid sh -c 'i=0; while [ $i -lt 25 ]; do echo $i >> "$MARK"; echo out $i; i=$((i+1)); sleep 0.2; done' & echo $! >&2; sleep 60 & echo $! >&2; sleep 60"#;
        let (out, took) = run_within(sh(script).env("MARK", mark.to_str().unwrap()).timeout_secs(1), Duration::from_secs(15));
        assert_eq!(out.code, 124, "{out:?}");
        assert!(took < Duration::from_secs(8), "took {took:?}");
        let pids: Vec<i32> = out.stderr.lines().take(2).map(|l| l.trim().parse().expect("a pid")).collect();
        assert!(wait_ended(pids[1]), "sleep {} in the command's group still runs", pids[1]);
        assert!(!ended(pids[0]), "the writer outside the group was stopped");
        assert_eq!(ticks(&mark, 25, Duration::from_secs(15)), 25, "the writer died after the runner returned");
    }

    /// A new pipe: its read end, and its write end as a file.
    fn pipe() -> (std::os::fd::OwnedFd, std::fs::File) {
        use std::os::fd::FromRawFd;
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe(2) writes.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe(2) returned two open descriptors that nothing else owns.
        unsafe { (std::os::fd::OwnedFd::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) }
    }

    /// A drainer reads its pipe to the end, so a writer gets past a full pipe;
    /// when it cannot be started (no cat, or one that does not run) the pipe
    /// end is closed, as before there were drainers, and nothing fails.
    #[test]
    fn a_drainer_reads_its_pipe_or_the_pipe_is_closed() {
        for cat in [None, Some(PathBuf::from("/nonexistent/cat"))] {
            let (r, mut w) = pipe();
            assert!(!drain_with(cat.clone(), r), "{cat:?}");
            // The failed drainer's process may hold the read end a moment longer.
            let t0 = Instant::now();
            let closed = loop {
                match w.write(b"x") {
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => break true,
                    _ if t0.elapsed() > Duration::from_secs(5) => break false,
                    _ => std::thread::sleep(Duration::from_millis(10)),
                }
            };
            assert!(closed, "{cat:?}: the pipe was left open");
        }
        let (r, mut w) = pipe();
        assert!(drain_with(BIN_DIRS.iter().map(|d| Path::new(d).join("cat")).find(|p| p.is_file()), r));
        let (tx, rx) = std::sync::mpsc::channel();
        // Far past a pipe's buffer: gets through only if the drainer reads.
        std::thread::spawn(move || tx.send(w.write_all(&vec![0u8; 4 << 20]).is_ok()));
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)), Ok(true), "the drainer does not read");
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

    /// A child that has not ended within the bound is left to a thread to
    /// reap, and the call returns.
    #[test]
    fn a_child_not_reaped_in_time_is_left_to_a_thread() {
        let child = std::process::Command::new("sleep").arg("2").spawn().unwrap();
        let pid = child.id() as i32;
        let t0 = Instant::now();
        assert!(!reap_within(child, Duration::from_millis(300)));
        assert!(t0.elapsed() < Duration::from_secs(1), "took {:?}", t0.elapsed());
        let t0 = Instant::now();
        while std::fs::metadata(format!("/proc/{pid}")).is_ok() {
            assert!(t0.elapsed() < Duration::from_secs(10), "process {pid} was not reaped");
            std::thread::sleep(Duration::from_millis(50));
        }
        let child = std::process::Command::new("true").spawn().unwrap();
        assert!(reap_within(child, Duration::from_secs(5)));
    }

    /// Runs the ignored test `name` of this test binary alone, in a process of
    /// its own, with `LGP_TEST_DIR` set to `dir`.
    fn spawn_alone(name: &str, dir: &Path) -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([name, "--exact", "--ignored", "--test-threads=1"])
            .env("LGP_TEST_DIR", dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    /// Waits for `child` for `limit` at most, killing it past that.
    fn wait_alone(mut child: std::process::Child, limit: Duration) -> std::process::ExitStatus {
        let t0 = Instant::now();
        loop {
            if let Some(st) = child.try_wait().unwrap() {
                return st;
            }
            if t0.elapsed() > limit {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the test process had not ended after {limit:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The pipe threads of a run end soon after the runner returns and lgp
    /// keeps no end of the pipes, also when a process outside the command's
    /// group keeps them open, writing nothing (sleep) or without end (yes).
    /// Each such pipe goes to a drainer in a session of its own that is not
    /// lgp's child, and the processes keep running. A command whose output
    /// ended starts no drainer.
    #[test]
    fn pipe_threads_end_after_the_runner_returns() {
        let d = tempfile::tempdir().unwrap();
        let mut child = spawn_alone("sys::tests::pipe_threads_alone", d.path());
        let mut err = String::new();
        let mut pipe = child.stderr.take().unwrap();
        let reader = std::thread::spawn(move || {
            let _ = pipe.read_to_string(&mut err);
            err
        });
        let st = wait_alone(child, Duration::from_secs(90));
        let err = reader.join().unwrap();
        assert!(st.success(), "{st:?}\n{err}");
    }

    #[test]
    #[ignore = "run alone by pipe_threads_end_after_the_runner_returns"]
    fn pipe_threads_alone() {
        use std::sync::atomic::Ordering::SeqCst;
        let threads = || std::fs::read_dir("/proc/self/task").unwrap().count();
        // What this process's fds name (pipe:[inode], files), so a pipe end
        // kept shows even if another fd closed meanwhile.
        let fds = || {
            let mut v: Vec<PathBuf> = std::fs::read_dir("/proc/self/fd").unwrap().filter_map(|e| std::fs::read_link(e.ok()?.path()).ok()).collect();
            v.sort();
            v
        };
        let now = || (threads(), fds(), DRAINERS.load(SeqCst));
        let (t0, f0, d0) = now();
        let out = RealRunner.run(&sh("echo out; echo err >&2; exit 3").timeout_secs(30)).unwrap();
        assert_eq!((out.code, out.stdout.as_str(), out.stderr.as_str()), (3, "out\n", "err\n"));
        assert_eq!(DRAINERS.load(SeqCst), d0, "a command whose output ended started a drainer");
        // With their drainers the yes processes never end: killed however the test ends.
        let mut pids = KillOnDrop(Vec::new());
        for run in 1..=6 {
            let script = if run % 2 == 1 { "setsid sleep 60 & echo $! >&2" } else { "setsid yes & echo $! >&2" };
            let out = RealRunner.run(&sh(script).timeout_secs(30)).unwrap();
            pids.0.extend(out.stderr.lines().next().and_then(|l| l.trim().parse::<i32>().ok()));
            assert_eq!(pids.0.len(), run, "the started process's pid: {}", out.stderr);
            assert!(out.stderr.contains("output cut off"), "{}", out.stderr);
        }
        // Each run returned only once its open pipes were handed over (lgp may
        // exit right after): stdout and stderr of each of the 6 runs, none for
        // the ordinary command, and no pipe end left in lgp.
        assert_eq!((fds(), DRAINERS.load(SeqCst)), (f0, d0 + 12), "fds or drainers when the runs returned");
        let settled = Instant::now() + Duration::from_secs(2);
        while threads() != t0 && Instant::now() < settled {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(threads(), t0, "threads left after the runs");
        let me = std::process::id() as i32;
        // SAFETY: getsid only reads.
        let my_session = unsafe { libc::getsid(0) };
        assert_eq!(children_of(me), Vec::<i32>::new(), "lgp has children (a drainer, or one not reaped)");
        for &pid in &pids.0 {
            assert!(!ended(pid), "{pid}, outside the command's group, was stopped");
            let drainer = reader_of(pid).unwrap_or_else(|| panic!("nothing reads the output of {pid}"));
            let (ppid, session) = stat_ids(drainer).expect("the drainer runs");
            assert!(ppid != me && session != my_session && session != drainer, "drainer {drainer}: parent {ppid}, session {session}");
        }
    }

    /// Kills the processes when dropped, also when a test fails before it
    /// could kill them itself.
    struct KillOnDrop(Vec<i32>);

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            for &pid in &self.0 {
                // SAFETY: only signals processes the test started.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
    }

    /// The parent and session of process `pid`; None once it is gone.
    fn stat_ids(pid: i32) -> Option<(i32, i32)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        // After "pid (comm)": state ppid pgrp session ...
        let f: Vec<&str> = stat.rsplit_once(')')?.1.split_whitespace().collect();
        Some((f.get(1)?.parse().ok()?, f.get(3)?.parse().ok()?))
    }

    fn pids() -> Vec<i32> {
        std::fs::read_dir("/proc").unwrap().filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect()
    }

    /// The processes whose parent is `pid`, zombies included.
    fn children_of(pid: i32) -> Vec<i32> {
        pids().into_iter().filter(|&p| stat_ids(p).is_some_and(|(ppid, _)| ppid == pid)).collect()
    }

    /// A process other than `writer` with the pipe `writer` writes its stdout
    /// to as its stdin.
    fn reader_of(writer: i32) -> Option<i32> {
        let pipe = std::fs::read_link(format!("/proc/{writer}/fd/1")).ok()?;
        pids().into_iter().find(|&p| p != writer && std::fs::read_link(format!("/proc/{p}/fd/0")).is_ok_and(|t| t == pipe))
    }

    /// Ctrl-C (SIGINT) that lgp gets while a command runs reaches the command,
    /// and lgp then ends on it as it did without forwarding.
    #[test]
    fn sigint_reaches_the_running_command_and_then_ends_lgp() {
        use std::os::unix::process::ExitStatusExt;
        let d = tempfile::tempdir().unwrap();
        let child = spawn_alone("sys::tests::sigint_alone", d.path());
        let t0 = Instant::now();
        while !d.path().join("ready").exists() {
            assert!(t0.elapsed() < Duration::from_secs(30), "the command did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        // SAFETY: signals the test process started above.
        unsafe { libc::kill(child.id() as i32, libc::SIGINT) };
        let st = wait_alone(child, Duration::from_secs(30));
        assert_eq!(st.signal(), Some(libc::SIGINT), "{st:?}");
        let t0 = Instant::now();
        while std::fs::read_to_string(d.path().join("got")).unwrap_or_default() != "int\n" {
            assert!(t0.elapsed() < Duration::from_secs(10), "the command did not get the SIGINT");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    #[ignore = "run alone by sigint_reaches_the_running_command_and_then_ends_lgp"]
    fn sigint_alone() {
        let dir = std::env::var("LGP_TEST_DIR").expect("LGP_TEST_DIR");
        let d = sh_quote(&dir);
        // Ends by itself after about 10 s, should the signal not reach it.
        let script = format!("trap 'echo int > {d}/got; exit 0' INT; i=0; while [ $i -lt 100 ]; do [ $i = 1 ] && : > {d}/ready; sleep 0.1; i=$((i+1)); done");
        let _ = RealRunner.run(&sh(&script).timeout_secs(30));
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
