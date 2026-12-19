//! Task iface-cli-contract, AC1: the exit codes of the real `lgp` process, as
//! scripts see them (docs/COMPATIBILITY.md, section 3, "Exit codes"). The
//! `*.help` files beside this one are the golden `--help` texts that
//! crates/lgp/src/cli_contract_tests.rs compares (AC2).

use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn lgp(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lgp")).args(args).stdin(Stdio::null()).env_remove("RUST_LOG").output().expect("run lgp")
}

fn code(args: &[&str]) -> i32 {
    lgp(args).status.code().expect("lgp was killed by a signal")
}

/// A computer result saved as 0.1.0-alpha.8 wrote it (no `schema_version`).
fn save_machine_result(root: &Path) {
    let dir = root.join("var/lib/lgp/rsop");
    std::fs::create_dir_all(&dir).unwrap();
    let saved = r#"{"scope": "machine", "principal": "LINUX01$", "principal_dn": null, "time": "2026-12-15 09:00:00 +01:00",
        "online": true, "dc": "dc1.corp.example.com", "site": null, "applied": [], "denied": [], "extensions": [], "settings": []}"#;
    std::fs::write(dir.join("machine.json"), saved).unwrap();
}

#[test]
fn ac1_success_is_0() {
    for args in [&["--help"][..], &["--version"], &["result", "--help"], &["policies"]] {
        assert_eq!(code(args), 0, "lgp {args:?}");
    }
}

#[test]
fn ac1_usage_errors_are_2() {
    for args in [
        &[][..],
        &["bogus"],
        &["update", "--bogus"],
        &["join"],
        &["result", "--json", "--html", "-"],
        &["result", "--all-users"],
        &["result", "--all-users", "--json"],
    ] {
        let out = lgp(args);
        assert_eq!(out.status.code(), Some(2), "lgp {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

#[test]
fn ac1_a_failed_command_is_1_and_says_why_on_stderr() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path().to_str().unwrap();
    for args in [&["--root", r, "result"][..], &["--root", r, "result", "--json"], &["--root", r, "result", "--user", "jdoe", "--json"]] {
        let out = lgp(args);
        assert_eq!(out.status.code(), Some(1), "lgp {args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).starts_with("lgp: "), "lgp {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stdout.is_empty(), "lgp {args:?} printed a result");
    }
}

#[test]
fn ac1_result_json_exits_0_and_prints_the_schema_version() {
    let root = tempfile::tempdir().unwrap();
    save_machine_result(root.path());
    let out = lgp(&["--root", root.path().to_str().unwrap(), "result", "--json"]);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("{\n  \"schema_version\": 1,\n"), "{stdout}");
    assert!(stdout.contains("\"principal\": \"LINUX01$\""), "{stdout}");
}

/// The write end of a pipe whose reader has already gone, as when
/// `lgp result --json | head -1` has read its line.
fn closed_pipe() -> OwnedFd {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors pipe(2) writes.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: pipe(2) returned two open descriptors that nothing else owns.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    drop(read);
    write
}

/// A reader that closes the pipe is not an error: lgp stops printing and exits
/// with the command's own code, where `println!` panicked and exited 101.
#[test]
fn ac1_a_closed_stdout_is_a_quiet_exit_with_the_commands_code() {
    let root = tempfile::tempdir().unwrap();
    save_machine_result(root.path());
    let r = root.path().to_str().unwrap();
    for (args, want) in [
        (&["--root", r, "result", "--json"][..], 0),
        (&["--root", r, "result"], 0),
        (&["policies"], 0),
        (&["--help"], 0),
        (&["--root", r, "result", "--user", "jdoe", "--json"], 1),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_lgp"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(closed_pipe()))
            .env_remove("RUST_LOG")
            .output()
            .expect("run lgp");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(want), "lgp {args:?}: {stderr}");
        assert!(!stderr.contains("panicked") && !stderr.contains("Broken pipe"), "lgp {args:?}: {stderr}");
    }
}

/// The same for standard error: a command whose message cannot be written
/// still exits with its own code, where `eprintln!` panicked and exited 101.
#[test]
fn ac1_a_closed_stderr_is_a_quiet_exit_with_the_commands_code() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path().to_str().unwrap();
    for args in [&["--root", r, "result"][..], &["--root", r, "result", "--user", "jdoe", "--json"]] {
        let status = Command::new(env!("CARGO_BIN_EXE_lgp"))
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(closed_pipe()))
            .env_remove("RUST_LOG")
            .status()
            .expect("run lgp");
        assert_eq!(status.code(), Some(1), "lgp {args:?}");
    }
}
