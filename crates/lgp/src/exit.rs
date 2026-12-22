//! lgp's exit codes, in one place (docs/COMPATIBILITY.md, "Exit codes"): a test
//! fails on a `process::exit` anywhere else. Reasons share codes because the
//! code is the stable interface; moving a condition to another code breaks scripts.

use std::io::{self, Write};

/// Why lgp exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The command did what it was asked; also `--help` and `--version`.
    Success,
    /// The command failed; `main` prints `lgp: <message>` on standard error.
    Failed,
    /// `lgp update` ran, but its refresh recorded an error.
    RefreshErrors,
    /// The argument parser refused the command line.
    Usage,
    /// `lgp join` or `lgp leave` stopped between two steps on Ctrl-C (SIGINT).
    Interrupted,
    /// `lgp join` or `lgp leave` stopped between two steps on SIGTERM.
    Terminated,
}

impl Exit {
    #[cfg(test)]
    pub const ALL: [Exit; 6] = [Exit::Success, Exit::Failed, Exit::RefreshErrors, Exit::Usage, Exit::Interrupted, Exit::Terminated];

    pub const fn code(self) -> i32 {
        match self {
            Exit::Success => 0,
            Exit::Failed | Exit::RefreshErrors => 1,
            Exit::Usage => 2,
            Exit::Interrupted => 128 + libc::SIGINT,
            Exit::Terminated => 128 + libc::SIGTERM,
        }
    }

    /// The signal lgp ends on instead of exiting, if any.
    const fn signal(self) -> Option<libc::c_int> {
        match self {
            Exit::Interrupted => Some(libc::SIGINT),
            Exit::Terminated => Some(libc::SIGTERM),
            _ => None,
        }
    }

    /// The exit for an error a command returned: [`Stopped`]'s, else [`Exit::Failed`].
    pub fn of_error(e: &anyhow::Error) -> Exit {
        e.downcast_ref::<Stopped>().map_or(Exit::Failed, |s| s.exit)
    }

    /// The exit for a command line clap did not accept: `--help` and
    /// `--version` (printed on standard output) succeed, the rest are usage errors.
    pub fn of_parse_error(e: &clap::Error) -> Exit {
        if e.use_stderr() {
            Exit::Usage
        } else {
            Exit::Success
        }
    }

    /// `process::exit` flushes standard output itself (and ignores a closed pipe there).
    /// [`Exit::Interrupted`] and [`Exit::Terminated`] end lgp by their signal,
    /// as the signal would have without lgp's handler: the shell shows 128 + the
    /// signal's number (130, 143), and a shell script running lgp stops on the
    /// Ctrl-C as well, as it does for a program the signal killed.
    pub fn exit(self) -> ! {
        if let Some(sig) = self.signal() {
            let _ = io::stdout().flush();
            // SAFETY: plain libc calls; the signal's default action ends the process.
            unsafe {
                libc::signal(sig, libc::SIG_DFL);
                libc::raise(sig);
            }
        }
        std::process::exit(self.code())
    }
}

/// Why `lgp join` or `lgp leave` stopped between two steps: a SIGINT or
/// SIGTERM came during the step before. `main` prints it as any error and ends
/// with its [`Exit`].
#[derive(Debug)]
pub struct Stopped {
    pub exit: Exit,
    /// What the computer is left with, and what puts it right.
    pub left: String,
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let by = if self.exit == Exit::Terminated { "SIGTERM" } else { "Ctrl-C (SIGINT)" };
        write!(f, "stopped by {by} between two steps: {}", self.left)
    }
}

impl std::error::Error for Stopped {}

/// The signals [`Steps`] holds: SIGHUP does nothing, SIGINT and SIGTERM wait for the step's end.
const HELD: [libc::c_int; 3] = [libc::SIGHUP, libc::SIGINT, libc::SIGTERM];

/// The SIGINT or SIGTERM that came while a [`Steps`] was held (0: none).
static STOP: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// How many [`Steps`] are held, and the actions they replaced (tests run
/// joins on several threads at once: the first takes over the signals, the
/// last gives them back).
static TAKEN: std::sync::Mutex<(usize, Vec<(libc::c_int, libc::sigaction)>)> = std::sync::Mutex::new((0, Vec::new()));

/// False once the command has passed its last [`Steps::check`]
/// ([`Steps::no_stop_ahead`]): a Ctrl-C then cannot stop it, and says so.
static STOP_AHEAD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// What a Ctrl-C or SIGTERM says while a stop point is ahead.
pub const STOPPING: &str = "\nlgp: stopping when this step ends (once is enough)\n";
/// What it says once none is left.
pub const NOT_STOPPING: &str = "\nlgp: cannot stop now: this part runs to its end, then lgp exits with its result\n";

/// The handler while a [`Steps`] is held. SIGHUP does nothing: a dropped
/// terminal does not stop join or leave, whose output is then dropped. SIGINT
/// and SIGTERM are noted for [`Steps::check`] and said on standard error, as
/// [`STOPPING`] or [`NOT_STOPPING`]. Only async-signal-safe calls (atomics,
/// write); errno is put back, as the code the signal interrupted may read it.
extern "C" fn note_signal(sig: libc::c_int) {
    if sig == libc::SIGHUP {
        return;
    }
    STOP.store(sig, std::sync::atomic::Ordering::SeqCst);
    let said = if STOP_AHEAD.load(std::sync::atomic::Ordering::SeqCst) { STOPPING } else { NOT_STOPPING };
    // SAFETY: __errno_location is this thread's errno; write is
    // async-signal-safe, and a failed write (no terminal) is fine.
    unsafe {
        let errno = *libc::__errno_location();
        libc::write(2, said.as_ptr().cast(), said.len());
        *libc::__errno_location() = errno;
    }
}

/// join-leave-sighup: join and leave from their first change to their end, and
/// never over a wait while no step runs (leave's prompt and lock come before
/// its first change, as join's prompt does; join lets go around its wait for
/// the lock, [`Steps::let_go`]): there
/// Ctrl-C ends lgp at once. While held, SIGHUP (an interactive ssh session
/// that dropped) does not stop the process, and SIGINT and SIGTERM stop it only
/// at the next [`Steps::check`], between two steps, never in the middle of one
/// (a file half written); once no check is left ([`Steps::no_stop_ahead`]) they
/// do not stop it at all. A second Ctrl-C changes nothing. A signal lgp was
/// started with ignored (`nohup`) stays ignored. Commands lgp runs meanwhile get
/// none of them: each runs in a process group of its own, which a terminal's
/// Ctrl-C and hang-up do not reach, and lgp passes on no signal while held, so
/// the step's command finishes. They start with the default actions (a handler
/// is not inherited, as an ignored signal would be).
pub struct Steps(());

impl Steps {
    pub fn hold() -> Steps {
        let mut taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if taken.0 == 0 {
            STOP.store(0, std::sync::atomic::Ordering::SeqCst);
            STOP_AHEAD.store(true, std::sync::atomic::Ordering::SeqCst);
            taken.1 = HELD.iter().filter_map(|&sig| take(sig).map(|old| (sig, old))).collect();
        }
        taken.0 += 1;
        Steps(())
    }

    /// From here the command runs to its end: a Ctrl-C or SIGTERM says
    /// [`NOT_STOPPING`], and the command exits with its own result.
    pub fn no_stop_ahead(&self) {
        STOP_AHEAD.store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Err([`Stopped`]) when a SIGINT or SIGTERM came since [`Steps::hold`]:
    /// the command stops here. `left` says what the computer is left with.
    pub fn check(&self, left: &str) -> Result<(), Stopped> {
        let exit = match STOP.load(std::sync::atomic::Ordering::SeqCst) {
            0 => return Ok(()),
            libc::SIGTERM => Exit::Terminated,
            _ => Exit::Interrupted,
        };
        Err(Stopped { exit, left: left.to_owned() })
    }

    /// Runs `wait` (join's wait for the refresh lock, where no step runs and
    /// nothing changes) with the guard let go: a SIGHUP
    /// takes its earlier action, and a SIGINT or SIGTERM says [`ENDED_WAITING`]
    /// and ends lgp at once by the signal. The guard is taken again when `wait`
    /// returns or unwinds, before the next change.
    pub fn let_go<T>(&self, wait: impl FnOnce() -> T) -> T {
        struct Again;
        impl Drop for Again {
            fn drop(&mut self) {
                let taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                for (sig, _) in &taken.1 {
                    take(*sig);
                }
            }
        }
        {
            let taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            for (sig, old) in &taken.1 {
                if *sig == libc::SIGHUP {
                    // SAFETY: an action sigaction gave back for this signal.
                    unsafe { libc::sigaction(*sig, old, std::ptr::null_mut()) };
                } else {
                    set(*sig, end_waiting);
                }
            }
        }
        let _again = Again;
        wait()
    }
}

/// What a Ctrl-C or SIGTERM during [`Steps::let_go`] says before it ends lgp.
pub const ENDED_WAITING: &str = "\nlgp: stopped while waiting: join changed nothing but the packages it installed and join-before.json \
                                 (how the computer was before them, which the next join reuses); run `lgp join` again to join\n";

/// The SIGINT and SIGTERM handler during [`Steps::let_go`]: says
/// [`ENDED_WAITING`], then ends lgp by the signal's default action (the
/// signal, raised again, is delivered once the handler returns). Only
/// async-signal-safe calls.
extern "C" fn end_waiting(sig: libc::c_int) {
    // SAFETY: write, signal and raise are async-signal-safe.
    unsafe {
        libc::write(2, ENDED_WAITING.as_ptr().cast(), ENDED_WAITING.len());
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

impl Drop for Steps {
    fn drop(&mut self) {
        let mut taken = TAKEN.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        taken.0 -= 1;
        if taken.0 == 0 {
            for (sig, old) in taken.1.drain(..) {
                // SAFETY: an action sigaction gave back for this signal.
                unsafe { libc::sigaction(sig, &old, std::ptr::null_mut()) };
            }
        }
    }
}

/// Sets [`note_signal`] for `sig`, with SA_RESTART (a read or wait it
/// interrupts goes on), unless `sig` is ignored. Returns the action it replaced.
fn take(sig: libc::c_int) -> Option<libc::sigaction> {
    set(sig, note_signal)
}

/// Sets `handler` for `sig` as [`take`] does.
fn set(sig: libc::c_int, handler: extern "C" fn(libc::c_int)) -> Option<libc::sigaction> {
    // SAFETY: sigaction with zeroed (valid) structs; the handlers only make
    // async-signal-safe calls.
    unsafe {
        let mut old: libc::sigaction = std::mem::zeroed();
        if libc::sigaction(sig, std::ptr::null(), &mut old) != 0 || old.sa_sigaction == libc::SIG_IGN {
            return None;
        }
        let mut new: libc::sigaction = std::mem::zeroed();
        new.sa_sigaction = handler as libc::sighandler_t;
        new.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut new.sa_mask);
        (libc::sigaction(sig, &new, std::ptr::null_mut()) == 0).then_some(old)
    }
}

/// Standard output for what a command prints. A reader that went away
/// (`lgp result --json | head -1`) is not an error: the rest of the output is
/// dropped and the command ends with its own exit code, where `println!` would
/// panic and exit 101.
pub struct Stdout;

impl Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        reader_gone_is_ok(io::stdout().write(buf), buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        reader_gone_is_ok(io::stdout().flush(), ())
    }
}

fn reader_gone_is_ok<T>(r: io::Result<T>, dropped: T) -> io::Result<T> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(dropped),
        r => r,
    }
}
