//! lgp's exit codes, defined in this one place (docs/COMPATIBILITY.md, section 3,
//! "Exit codes"). `main` exits only through [`Exit::exit`]; a test fails on a
//! `process::exit` or a numeric `exit(` anywhere else.
//!
//! Several reasons share a code: the code is the stable interface, and a reason
//! may be added under an existing code in a minor release. Giving an existing
//! condition another code is a breaking change.

use std::io::Write;

/// Why lgp exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// The command did what it was asked; also `--help` and `--version`.
    Success,
    /// The command failed and printed `lgp: <message>` on standard error: not
    /// root, not joined, the domain refused, no result saved (`lgp result`), ...
    Failed,
    /// `lgp update` ran, but its refresh recorded an error (the domain was
    /// unreachable and cached GPOs applied, or an extension's status is `error`).
    RefreshErrors,
    /// The argument parser refused the command line: an unknown subcommand or
    /// flag, a missing argument, flags that conflict.
    Usage,
}

impl Exit {
    /// Every reason, for the tests that keep the document in step.
    #[cfg(test)]
    pub const ALL: [Exit; 4] = [Exit::Success, Exit::Failed, Exit::RefreshErrors, Exit::Usage];

    /// The process exit code.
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

    /// Ends the process with this exit's code, after flushing standard output.
    pub fn exit(self) -> ! {
        let _ = std::io::stdout().flush();
        std::process::exit(self.code())
    }
}
