//! join-leave-sighup: `lgp join` and `lgp leave` run to the end when the
//! interactive session they run in drops (SIGHUP), and Ctrl-C (SIGINT) or
//! SIGTERM stops them only between two steps ([`Steps`]).
//!
//! A signal acts on the whole process, so each test runs its join or leave in
//! a test process of its own (`*_alone`, ignored in a normal run), where the
//! fake runner raises the signal while a step's command runs, and checks how
//! that process ended.
use super::*;
use crate::exit::Exit;
use crate::sys::testing::{self, install};
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output, Stdio};

const REVERT: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: false };
const CLOUD_HOSTS: &str = "127.0.0.1 localhost\n127.0.1.1 lgp-ubu24 lgp-ubu24\n\n::1 ip6-localhost ip6-loopback\n";
const OWN_KRB5: &str = "# the computer's own\n";
/// What the child prints when its checks passed, before it ends.
const CHECKED: &str = "lgp-signal-test: checked";
/// Set in the environment of a test process started by [`alone`].
const ALONE: &str = "LGP_SIGNAL_TEST_ALONE";

/// Runs the ignored test `name` in a test process of its own.
fn alone(name: &str) -> Output {
    Command::new(std::env::current_exe().unwrap())
        .args([&format!("join::signal_tests::{name}"), "--exact", "--ignored", "--test-threads=1", "--nocapture"])
        .env(ALONE, "1")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

/// True in the process [`alone`] started: an ignored test run by hand
/// (`--ignored`) does nothing, as its signals would hit the whole test run.
fn in_alone() -> bool {
    std::env::var_os(ALONE).is_some()
}

fn text(out: &Output) -> String {
    format!("status {:?}\nstdout:\n{}\nstderr:\n{}", out.status, String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

fn raise(sig: libc::c_int) {
    // SAFETY: signals this test process only.
    unsafe { libc::raise(sig) };
}

/// A cloud VM named lgp-ubu24 with its own krb5.conf and the tools join needs.
fn joinable() -> (tempfile::TempDir, Sys, testing::FakeRunner) {
    let (d, sys, fake) = testing::sys();
    sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
    sys.write_file("/etc/krb5.conf", OWN_KRB5.as_bytes(), 0o644).unwrap();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd", "pam-auth-update"] {
        install(&sys, program);
    }
    fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
    // Only a successful join enables it (the fake's default answer is "enabled").
    fake.respond("systemctl is-enabled --quiet lgp.service", 1, "");
    READ_PASSWORD.with(|r| *r.borrow_mut() = Some(Box::new(|| Ok("pw".into()))));
    (d, sys, fake)
}

fn args() -> JoinArgs {
    JoinArgs { domain: "corp.example.com".into(), ..super::example_test_join_args(None) }
}

fn read(sys: &Sys, path: &str) -> Vec<u8> {
    std::fs::read(sys.path(path)).unwrap()
}

/// AC1: a SIGHUP during join's steps, the first refresh's included, does not
/// stop join: every step runs and join succeeds.
#[test]
fn sighup_ac1_join_runs_every_step() {
    let out = alone("sighup_ac1_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sighup_ac1_join_runs_every_step"]
fn sighup_ac1_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    for during in ["adcli join", "systemctl restart sssd", "systemctl start lgp.service"] {
        fake.on_run(during, || raise(libc::SIGHUP));
    }
    let mut out = Vec::new();
    join(&sys, &args(), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("\nJoined corp.example.com as LGP-UBU24$.\n"), "{out}");
    assert!(fake.ran("systemctl start lgp.service") && Config::load(&sys).unwrap().is_some(), "{:?}", fake.commands());
    println!("{CHECKED}");
}

/// AC2: the same for leave, of a join and of a failed join.
#[test]
fn sighup_ac2_leave_runs_every_step() {
    let out = alone("sighup_ac2_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sighup_ac2_leave_runs_every_step"]
fn sighup_ac2_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    for during in ["systemctl stop lgp.service", "systemctl disable --now lgp.service", "systemctl stop sssd", "systemctl daemon-reload"] {
        fake.on_run(during, || raise(libc::SIGHUP));
    }
    let mut out = Vec::new();
    leave(&sys, &REVERT, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.ends_with("Left corp.example.com. /usr/sbin/lgp was kept so the computer can join again.\n"), "{out}");
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));

    // A failed join (SSSD does not restart), then its leave.
    fake.respond("systemctl restart sssd", 1, "");
    join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    let mut out = Vec::new();
    leave(&sys, &REVERT, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.ends_with("Put back what the failed join changed, but its computer account may still be in the domain.\n"), "{out}");
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));
    println!("{CHECKED}");
}

/// AC3: Ctrl-C (twice) while `adcli join` runs lets that step finish (adcli
/// writes the whole keytab); join stops before the next step, says the
/// computer is part way joined and `lgp leave` puts it back, and lgp ends as
/// on a Ctrl-C (the shell's 130). No file of the next step is touched.
#[test]
fn sigint_ac3_join_stops_between_steps() {
    let out = alone("sigint_ac3_alone");
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(CHECKED), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches("\nlgp: stopping when this step ends (once is enough)\n").count(), 2, "{}", text(&out));
}

#[test]
#[ignore = "run alone by sigint_ac3_join_stops_between_steps"]
fn sigint_ac3_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    let keytab = sys.path("/etc/krb5.keytab");
    fake.on_run("adcli join", move || {
        raise(libc::SIGINT);
        raise(libc::SIGINT);
        std::fs::write(&keytab, b"the computer account's whole key").unwrap();
    });
    let mut out = Vec::new();
    let err = join(&sys, &args(), &mut out).unwrap_err();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(format!("{err:#}"), "lgp join stopped by Ctrl-C (SIGINT) between two of its steps: this computer is part way joined: `lgp leave` puts it back");
    assert_eq!((Exit::of_error(&err), Exit::of_error(&err).code()), (Exit::Interrupted, 130));
    assert!(out.ends_with("==> Creating computer account LGP-UBU24$\n"), "the next step started: {out}");
    assert_eq!(read(&sys, "/etc/krb5.keytab"), b"the computer account's whole key", "adcli's step was cut");
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));
    assert!(!sys.exists("/etc/sssd/sssd.conf") && Config::load(&sys).unwrap().is_none());
    assert_eq!(fake.commands().last().map(String::as_str).unwrap_or_default().split(' ').take(2).collect::<Vec<_>>(), ["adcli", "join"]);
    println!("{CHECKED}");
    // As main ends on it: by SIGINT.
    Exit::of_error(&err).exit();
}

/// AC3: Ctrl-C at the password prompt (no change made yet) ends lgp there, as
/// before: the prompt does not wait for a line typed after it.
#[test]
fn sigint_ac3_at_the_password_prompt_ends_lgp_there() {
    let out = alone("sigint_ac3_prompt_alone");
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", text(&out));
    assert!(!String::from_utf8_lossy(&out.stdout).contains("after the prompt"), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sigint_ac3_at_the_password_prompt_ends_lgp_there"]
fn sigint_ac3_prompt_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, _fake) = joinable();
    READ_PASSWORD.with(|r| {
        *r.borrow_mut() = Some(Box::new(|| {
            raise(libc::SIGINT);
            println!("after the prompt");
            Ok("pw".into())
        }))
    });
    let _ = join(&sys, &args(), &mut std::io::sink());
    println!("after the prompt");
}

/// AC3: a Ctrl-C during leave's Group Policy revert stops leave before it
/// takes SSSD and lgp out of PAM; leave run again finishes.
#[test]
fn sigint_ac3_leave_stops_before_it_puts_files_back() {
    let out = alone("sigint_ac3_leave_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sigint_ac3_leave_stops_before_it_puts_files_back"]
fn sigint_ac3_leave_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    let (hosts, krb5) = (read(&sys, HOSTS), read(&sys, "/etc/krb5.conf"));
    fake.on_run("systemctl stop lgp.service", || raise(libc::SIGINT));
    let mut out = Vec::new();
    let err = leave(&sys, &REVERT, &mut out).unwrap_err();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        format!("{err:#}"),
        "lgp leave stopped by Ctrl-C (SIGINT) between two of its steps: this computer is still joined, with lgp.service stopped and its \
         Group Policy reverted (unless --keep-policy): run `lgp leave` again to finish"
    );
    assert_eq!(Exit::of_error(&err), Exit::Interrupted);
    assert_eq!(out, "==> Reverting Group Policy settings\n");
    assert!(Config::load(&sys).unwrap().is_some(), "lgp.toml went");
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (hosts, krb5), "leave put files back");
    // Leave run again, without a Ctrl-C, finishes.
    fake.hooks.lock().unwrap().clear();
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert!(Config::load(&sys).unwrap().is_none());
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));
    println!("{CHECKED}");
}

/// AC4: after join stopped part way (Ctrl-C, or SIGTERM: 143) once it had
/// written its files and /etc/hosts, `lgp leave` puts the computer back:
/// /etc/hosts and krb5.conf byte for byte as before the join.
#[test]
fn sigint_ac4_leave_puts_back_what_a_stopped_join_changed() {
    let out = alone("sigint_ac4_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sigint_ac4_leave_puts_back_what_a_stopped_join_changed"]
fn sigint_ac4_alone() {
    if !in_alone() {
        return;
    }
    for (sig, exit, code) in [(libc::SIGINT, Exit::Interrupted, 130), (libc::SIGTERM, Exit::Terminated, 143)] {
        let (_d, sys, fake) = joinable();
        fake.on_run("systemctl enable sssd", move || raise(sig));
        let err = join(&sys, &args(), &mut std::io::sink()).unwrap_err();
        assert!(format!("{err:#}").ends_with("this computer is part way joined: `lgp leave` puts it back"), "{err:#}");
        assert_eq!((Exit::of_error(&err), Exit::of_error(&err).code()), (exit, code));
        assert!(fake.ran("systemctl restart sssd") && Config::load(&sys).unwrap().is_none(), "{:?}", fake.commands());
        assert_ne!(read(&sys, HOSTS), CLOUD_HOSTS.as_bytes(), "join had not edited /etc/hosts yet");
        assert_ne!(read(&sys, "/etc/krb5.conf"), OWN_KRB5.as_bytes(), "join had not written krb5.conf yet");
        let mut out = Vec::new();
        leave(&sys, &REVERT, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("This computer is not joined to a domain: putting back what a failed `lgp join` changed\n"), "{out}");
        assert_eq!(read(&sys, HOSTS), CLOUD_HOSTS.as_bytes());
        assert_eq!(read(&sys, "/etc/krb5.conf"), OWN_KRB5.as_bytes());
        assert!(!sys.exists("/etc/sssd/sssd.conf") && !sys.exists(PENDING_BEFORE) && !sys.exists(STATE_FILE));
    }
    println!("{CHECKED}");
}

/// AC5: docs/COMPATIBILITY.md section 3 and the CHANGELOG say what a dropped
/// terminal and Ctrl-C do to join and leave, and the old SIGHUP caveat (the #80
/// entry's "run a long join in tmux", join.rs's "SIGHUP still does") is gone.
#[test]
fn docs_ac5_say_what_a_dropped_terminal_and_ctrl_c_do() {
    // On one line: the wrapping is the editor's.
    let flat = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let compat = include_str!("../../../../docs/COMPATIBILITY.md");
    let section3 = flat(&compat[compat.find("## 3. Command line").unwrap()..compat.find("## 4. Machine-readable output").unwrap()]);
    for said in [
        "A dropped terminal (an interactive ssh session that closed, which sends SIGHUP) does not stop `lgp join` or `lgp leave`",
        "Ctrl-C (SIGINT) and SIGTERM never stop them in the middle of a step",
        "part way joined, and `lgp leave` puts it back",
        "| 130 | `Interrupted` |",
        "| 143 | `Terminated` |",
    ] {
        assert!(section3.contains(said), "section 3 does not say {said:?}");
    }
    let changelog = include_str!("../../../../CHANGELOG.md");
    let unreleased = flat(&changelog[..changelog.find("\n## [0.1.0-alpha.8]").unwrap()]);
    assert!(
        unreleased.contains("no longer stop part way when an interactive ssh session drops, and Ctrl-C no longer cuts a step in half"),
        "no CHANGELOG entry"
    );
    let changelog = flat(changelog);
    for caveat in ["run a long join in `tmux`", "still sends SIGHUP"] {
        assert!(!changelog.contains(caveat), "the CHANGELOG still says {caveat:?}");
    }
    assert!(!flat(include_str!("../join.rs")).contains("SIGHUP still does"), "join.rs's say! comment still has the caveat");
}
