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
}

impl Exit {
    #[cfg(test)]
    pub const ALL: [Exit; 4] = [Exit::Success, Exit::Failed, Exit::RefreshErrors, Exit::Usage];

    pub const fn code(self) -> i32 {
        match self {
            Exit::Success => 0,
            Exit::Failed | Exit::RefreshErrors => 1,
            Exit::Usage => 2,
        }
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
    pub fn exit(self) -> ! {
        std::process::exit(self.code())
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
