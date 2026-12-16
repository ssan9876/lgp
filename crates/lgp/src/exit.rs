//! lgp's exit codes, in one place (docs/COMPATIBILITY.md, "Exit codes"): a test
//! fails on a `process::exit` anywhere else. Reasons share codes because the
//! code is the stable interface; moving a condition to another code breaks scripts.

use std::io::Write;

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

    /// Flushes first: `process::exit` drops what standard output still buffers.
    pub fn exit(self) -> ! {
        let _ = std::io::stdout().flush();
        std::process::exit(self.code())
    }
}
