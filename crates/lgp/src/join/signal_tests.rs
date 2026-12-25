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

const UBUNTU: &str = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n";

/// Runs the ignored test `name` in a test process of its own, for 60 s at most
/// (a Ctrl-C noted rather than acted on would leave it waiting).
fn alone(name: &str) -> Output {
    alone_in_tmp(name).0
}

/// [`alone`], and the TMPDIR the test process made its computer roots in. A
/// test process ended by a signal does not remove them (each holds a copy of
/// lgp, and left behind they filled /tmp); the returned directory removes
/// them when it drops.
fn alone_in_tmp(name: &str) -> (Output, tempfile::TempDir) {
    let tmp = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([&format!("join::signal_tests::{name}"), "--exact", "--ignored", "--test-threads=1", "--nocapture"])
        .env(ALONE, "1")
        .env("TMPDIR", tmp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let t0 = std::time::Instant::now();
    while child.try_wait().unwrap().is_none() {
        if t0.elapsed() > std::time::Duration::from_secs(60) {
            let _ = child.kill();
            panic!("{name} had not ended after 60 s: {}", text(&child.wait_with_output().unwrap()));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    (child.wait_with_output().unwrap(), tmp)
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

/// AC1: join's first change is its package install: a SIGHUP while apt runs
/// does not end join either, and a Ctrl-C there stops join once the install
/// is done, before it looks for a domain controller. #185 AC1: the session
/// that sent the SIGHUP has no terminal left, so a password prompt after the
/// install would fail ("cannot read the password"); join asked before it.
#[test]
fn sighup_ac1_package_install_does_not_end_join() {
    let out = alone("sighup_ac1_install_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sighup_ac1_package_install_does_not_end_join"]
fn sighup_ac1_install_alone() {
    if !in_alone() {
        return;
    }
    let installing = JoinArgs { no_install: false, ..args() };
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
    // The terminal closes during the install: a prompt read after it fails, as
    // rpassword does with no /dev/tty.
    let hung_up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hang_up = hung_up.clone();
    fake.on_run("apt-get install", move || {
        hang_up.store(true, std::sync::atomic::Ordering::SeqCst);
        raise(libc::SIGHUP);
    });
    READ_PASSWORD.with(|r| {
        *r.borrow_mut() = Some(Box::new(move || {
            if hung_up.load(std::sync::atomic::Ordering::SeqCst) {
                bail!("cannot read the password: No such device or address (os error 6)");
            }
            Ok("pw".into())
        }))
    });
    let mut out = Vec::new();
    join(&sys, &installing, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("\n==> Installing ") && out.contains("\nJoined corp.example.com as LGP-UBU24$.\n"), "{out}");
    assert!(fake.ran("adcli join") && Config::load(&sys).unwrap().is_some(), "{:?}", fake.commands());

    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
    fake.on_run("apt-get install", || raise(libc::SIGINT));
    let mut out = Vec::new();
    let err = join(&sys, &installing, &mut out).unwrap_err();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(
        format!("{err:#}"),
        "stopped by Ctrl-C (SIGINT) between two steps: join changed nothing but the packages it installed and join-before.json \
         (how the computer was before them, which the next join reuses); run `lgp join` again to join"
    );
    assert_eq!(Exit::of_error(&err), Exit::Interrupted);
    assert!(out.contains("\n==> Installing ") && !out.contains("Finding a domain controller"), "{out}");
    assert!(!fake.ran("adcli"), "{:?}", fake.commands());
    println!("{CHECKED}");
}

/// #185 AC2: join reads the password before its first change: the prompt,
/// then join's record of the computer (join-before.json), then the package
/// install. `--password-stdin` is read at the same point.
#[test]
fn the_password_is_read_before_join_before_json_and_the_install() {
    for password_stdin in [false, true] {
        let (_d, sys, fake) = joinable();
        sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let record = sys.path(PENDING_BEFORE);
        let (seen, at) = (events.clone(), record.clone());
        READ_PASSWORD.with(|r| {
            *r.borrow_mut() = Some(Box::new(move || {
                seen.lock().unwrap().push(format!("prompt, record {}", at.exists()));
                Ok("pw".into())
            }))
        });
        let seen = events.clone();
        fake.on_run("apt-get install", move || seen.lock().unwrap().push(format!("install, record {}", record.exists())));
        join(&sys, &JoinArgs { no_install: false, password_stdin, ..args() }, &mut std::io::sink()).unwrap();
        assert_eq!(*events.lock().unwrap(), ["prompt, record false", "install, record true"], "--password-stdin {password_stdin}");
    }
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
/// on a Ctrl-C (the shell's 130). No file of the next step is touched. #184
/// AC3: the line names the computer account adcli made, and how to delete it.
#[test]
fn sigint_ac3_join_stops_between_steps() {
    let out = alone("sigint_ac3_alone");
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(CHECKED), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches(crate::exit::STOPPING).count(), 2, "{}", text(&out));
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
    assert_eq!(format!("{err:#}"), format!("stopped by Ctrl-C (SIGINT) between two steps: {AFTER_ADCLI}"));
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

/// AC3: Ctrl-C at the password prompt ends lgp there, as before: the prompt
/// does not wait for a line typed after it. #185 AC3: the prompt comes before
/// join's first change, so nothing is changed: no join-before.json, no package
/// installed, and no line saying packages were.
#[test]
fn sigint_ac3_at_the_password_prompt_ends_lgp_there() {
    let (out, tmp) = alone_in_tmp("sigint_ac3_prompt_alone");
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("at the prompt") && !stdout.contains("after the prompt"), "{}", text(&out));
    assert!(!stdout.contains("apt-get ran"), "{}", text(&out));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(crate::exit::ENDED_WAITING), "{}", text(&out));
    // The computer root the test process made (and, ended by the signal, left).
    let roots: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().map(|e| e.unwrap().path()).collect();
    assert!(roots.iter().any(|r| r.join("etc/os-release").exists()), "no computer root in {roots:?}");
    let record = PENDING_BEFORE.trim_start_matches('/');
    assert!(roots.iter().all(|r| !r.join(record).exists()), "join wrote {record}: {roots:?}");
}

#[test]
#[ignore = "run alone by sigint_ac3_at_the_password_prompt_ends_lgp_there"]
fn sigint_ac3_prompt_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
    fake.on_run("apt-get", || println!("apt-get ran"));
    let installing = JoinArgs { no_install: false, ..args() };
    READ_PASSWORD.with(|r| {
        *r.borrow_mut() = Some(Box::new(|| {
            println!("at the prompt");
            raise(libc::SIGINT);
            println!("after the prompt");
            Ok("pw".into())
        }))
    });
    let _ = join(&sys, &installing, &mut std::io::sink());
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
        "stopped by Ctrl-C (SIGINT) between two steps: this computer is still joined, with lgp.service stopped and its \
         Group Policy reverted: run `lgp leave` again to finish"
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
        assert!(format!("{err:#}").ends_with(AFTER_ADCLI), "{err:#}");
        assert_eq!((Exit::of_error(&err), Exit::of_error(&err).code()), (exit, code));
        assert!(fake.ran("systemctl restart sssd") && Config::load(&sys).unwrap().is_none(), "{:?}", fake.commands());
        assert_ne!(read(&sys, HOSTS), CLOUD_HOSTS.as_bytes(), "join had not edited /etc/hosts yet");
        assert_ne!(read(&sys, "/etc/krb5.conf"), OWN_KRB5.as_bytes(), "join had not written krb5.conf yet");
        let mut out = Vec::new();
        leave(&sys, &REVERT, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.starts_with("This computer is not joined to a domain: putting back what a failed `lgp join` changed\n"), "{out}");
        // #184 AC3: as the stop line said, the account is left, and leave says so
        // (#198: naming it from join's record; the fake adcli writes no keytab).
        assert!(out.contains("account LGP-UBU24 may still be in corp.example.com, and without lgp.toml leave cannot delete it"), "{out}");
        assert_eq!(read(&sys, HOSTS), CLOUD_HOSTS.as_bytes());
        assert_eq!(read(&sys, "/etc/krb5.conf"), OWN_KRB5.as_bytes());
        assert!(!sys.exists("/etc/sssd/sssd.conf") && !sys.exists(PENDING_BEFORE) && !sys.exists(STATE_FILE));
    }
    println!("{CHECKED}");
}

/// AC3, the last stop: Ctrl-C while join enables lgp.service stops join before
/// its first refresh, with the computer joined: lgp.service is started without
/// waiting for it, and the line says so.
#[test]
fn sigint_ac3_join_stops_before_the_first_refresh_with_the_computer_joined() {
    let out = alone("sigint_ac3_before_refresh_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
    assert_eq!(String::from_utf8_lossy(&out.stderr).matches(crate::exit::STOPPING).count(), 1, "{}", text(&out));
}

#[test]
#[ignore = "run alone by sigint_ac3_join_stops_before_the_first_refresh_with_the_computer_joined"]
fn sigint_ac3_before_refresh_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    fake.on_run("systemctl enable lgp.service", || raise(libc::SIGINT));
    let err = join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    assert_eq!(format!("{err:#}"), JOINED_LINE);
    assert_eq!(Exit::of_error(&err), Exit::Interrupted);
    assert!(Config::load(&sys).unwrap().is_some(), "not joined");
    assert!(fake.ran("systemctl start --no-block lgp.service") && !fake.ran("systemctl start lgp.service"), "{:?}", fake.commands());
    println!("{CHECKED}");
}

/// #184 AC3: join's stop line once `adcli join` made the computer account,
/// before lgp.toml is written: `lgp leave` cannot delete the account then.
const AFTER_ADCLI: &str = "this computer is part way joined, and its computer account LGP-UBU24$ is in corp.example.com: `lgp leave` puts \
                           this computer back but cannot delete the account; delete it by hand: \
                           `adcli delete-computer --domain=corp.example.com LGP-UBU24`, or `Remove-ADComputer LGP-UBU24` on Windows";

/// Join's stop line once stopped just before its first refresh.
const JOINED_LINE: &str = "stopped by Ctrl-C (SIGINT) between two steps: this computer is joined; lgp.service runs the first refresh in the \
                           background (`systemctl status lgp.service` shows it, `lgp result` once done)";

/// Review 2: when systemctl cannot start lgp.service at that stop, join still stops
/// by the signal with its joined line, after a warning that names the error.
#[test]
fn sigint_ac3_a_failed_start_at_the_last_stop_keeps_the_stop_and_its_line() {
    let out = alone("sigint_ac3_failed_start_alone");
    assert_eq!(out.status.signal(), Some(libc::SIGINT), "{}", text(&out));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains(&format!("lgp: {JOINED_LINE}\n")), "{}", text(&out));
    assert!(
        stdout.contains("    warning: lgp.service did not start (`systemctl start --no-block lgp.service` failed")
            && stdout.contains("start it with `systemctl start lgp.service`\n"),
        "{}",
        text(&out)
    );
}

#[test]
#[ignore = "run alone by sigint_ac3_a_failed_start_at_the_last_stop_keeps_the_stop_and_its_line"]
fn sigint_ac3_failed_start_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    fake.on_run("systemctl enable lgp.service", || raise(libc::SIGINT));
    fake.respond("systemctl start --no-block lgp.service", 1, "");
    let mut out = Vec::new();
    let err = join(&sys, &args(), &mut out).unwrap_err();
    print!("{}", String::from_utf8(out).unwrap());
    // As main prints it and ends on it.
    println!("lgp: {err:#}");
    Exit::of_error(&err).exit();
}

/// Once no stop point is left (join's first refresh, leave putting things
/// back, a failed join's leave), Ctrl-C does not stop the command: it says
/// so, and the command finishes with its own result.
#[test]
fn sigint_without_a_stop_ahead_says_it_cannot_stop_and_finishes() {
    let out = alone("sigint_no_stop_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(stderr.matches(crate::exit::NOT_STOPPING).count(), 3, "{}", text(&out));
    assert!(!stderr.contains(crate::exit::STOPPING), "{}", text(&out));
}

#[test]
#[ignore = "run alone by sigint_without_a_stop_ahead_says_it_cannot_stop_and_finishes"]
fn sigint_no_stop_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    // Join's first refresh.
    fake.on_run("systemctl start lgp.service", || raise(libc::SIGINT));
    let mut out = Vec::new();
    join(&sys, &args(), &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("\nJoined corp.example.com as LGP-UBU24$.\n"));
    // Leave, putting back the computer's configuration (SSSD is stopped after its one stop).
    fake.hooks.lock().unwrap().clear();
    fake.on_run("systemctl stop sssd", || raise(libc::SIGINT));
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));
    // A failed join's leave (join stops no SSSD: the hook raises in leave only).
    fake.respond("systemctl restart sssd", 1, "");
    join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    let mut out = Vec::new();
    leave(&sys, &REVERT, &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().starts_with("This computer is not joined to a domain: putting back what a failed `lgp join` changed\n"));
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));
    println!("{CHECKED}");
}

/// Review 1: a Ctrl-C while leave or join waits for the refresh lock (a long
/// refresh holds it) ends lgp at once with nothing changed, rather than being
/// noted and acted on only after Group Policy was reverted (leave) or join's
/// record was saved (join).
#[test]
fn sigint_while_waiting_for_the_refresh_lock_ends_lgp_at_once() {
    for (name, ran) in [("sigint_lock_wait_leave_alone", "leave returned"), ("sigint_lock_wait_join_alone", "join returned")] {
        let out = alone(name);
        assert_eq!(out.status.signal(), Some(libc::SIGINT), "{name}: {}", text(&out));
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("waiting") && !stdout.contains(ran), "{name}: {}", text(&out));
        // Join has installed packages by then, and says so; leave has changed nothing.
        let ended = String::from_utf8_lossy(&out.stderr).contains(crate::exit::ENDED_WAITING);
        assert_eq!(ended, ran == "join returned", "{name}: {}", text(&out));
    }
}

/// Holds the refresh lock as a refresh would, and sends this process a Ctrl-C
/// while `f` waits for it. The lock is released after 3 s, so that a Ctrl-C
/// noted rather than acted on lets `f` go on and return.
fn ctrl_c_while_the_lock_is_held<T: std::fmt::Debug>(sys: &Sys, what: &str, f: impl FnOnce() -> T) {
    let held = crate::engine::lock(sys).unwrap();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(500));
        raise(libc::SIGINT);
        std::thread::sleep(std::time::Duration::from_secs(3));
        drop(held);
    });
    println!("waiting");
    let r = f();
    println!("{what} returned: {r:?}");
}

#[test]
#[ignore = "run alone by sigint_while_waiting_for_the_refresh_lock_ends_lgp_at_once"]
fn sigint_lock_wait_leave_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, _fake) = joinable();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    ctrl_c_while_the_lock_is_held(&sys, "leave", || leave(&sys, &REVERT, &mut std::io::sink()));
}

#[test]
#[ignore = "run alone by sigint_while_waiting_for_the_refresh_lock_ends_lgp_at_once"]
fn sigint_lock_wait_join_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, _fake) = joinable();
    ctrl_c_while_the_lock_is_held(&sys, "join", || join(&sys, &args(), &mut std::io::sink()));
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
        "Signals during `lgp join` and `lgp leave`, from their first change to the computer to their end",
        "Join's first change is noting how PAM, NSS, SSSD and the keytab were (`join-before.json`) and installing packages",
        // #185 AC4: the password first, and no stop by a dropped terminal after it.
        "Join asks for the password (at the terminal, or from standard input with `--password-stdin`) before its first change, so that no step after it needs the terminal",
        "end lgp at once during join's and leave's password prompts, with nothing changed",
        "Join's password was asked before, so a session that drops during the package install does not leave join waiting at a prompt",
        "during join's wait for the lock; there, on Ctrl-C or SIGTERM, lgp first says that join changed nothing but the packages it installed",
        "Over the rest: - A dropped terminal does not stop them",
        "Ctrl-C (SIGINT) and SIGTERM never stop them in the middle of a step",
        "Join's stop points are between its steps, from after the package install up to just before its first refresh",
        "part way joined, and `lgp leave` puts it back",
        "Leave has one stop point",
        // #184.
        "join changed nothing but the packages it installed and `join-before.json` (how the computer was before them, which the next join reuses)",
        "What needs no network is refused before the prompt: an empty domain name, a computer name that is not 1 to 15 characters (`--computer-name`, or the host name), a `join-before.json` that does not read, and with `--no-install` a missing program",
        "Once `adcli join` has created the computer account, the line names it and what deletes it",
        "the line names the command that finishes it: `lgp leave` with the `-U`, `--keep-policy` and `--password-stdin` it was given",
        "can be as long as that step's time limit",
        // systemctl-time-limits AC3.
        // #198 AC4: each limit for the step it belongs to.
        "every `systemctl` call lgp runs: 300 s (enabling and restarting SSSD, reloading systemd, enabling and starting `lgp.service`, \
         leave's first `systemctl stop lgp.service`, and those of the Group Policy revert)",
        "except: leave's later `systemctl disable --now lgp.service lgp-scripts.service`, whose stop runs the shutdown scripts for up to \
         the unit's 15 minutes: 35 minutes (2100 s)",
        "the first refresh's start of `lgp.service`: 30 minutes",
        "A `systemctl` call that takes longer is stopped and counts as failed, as any failed call of that step would",
        "keeps `/var/lib/lgp/scripts` and says so",
        "never get the terminal's Ctrl-C or hang-up: each runs in a process group of its own",
        crate::exit::STOPPING.trim(),
        crate::exit::NOT_STOPPING.trim(),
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
    // As section 3 says them (review 2): join's first change, and the install's two limits.
    for said in [
        "for join, noting how PAM, NSS, SSSD and the keytab were in `join-before.json`, then the package install",
        "up to 10 minutes for `apt-get update`, then 30 for the install",
        "if systemctl cannot start it, a warning names the error; otherwise `systemctl status lgp.service` shows how it went",
        // #185 AC4.
        "asks for the password first, so a session that drops during the package install no longer ends the join at the prompt** (#185)",
        "It now asks before its first change, at the terminal or with `--password-stdin`; a dropped terminal after that does not stop join",
        // #184.
        "The stop line now names the command that finishes the leave, with the `-U`, `--keep-policy` and `--password-stdin` given",
        // #198 AC4: the earlier entry agrees with #184's.
        "and the command its line names (`lgp leave` with the `-U`, `--keep-policy` and `--password-stdin` given, #184 below) finishes it",
    ] {
        assert!(unreleased.contains(said), "the CHANGELOG entry does not say {said:?}");
    }
    assert!(section3.contains("up to 10 minutes for `apt-get update`, then 30 for the install"));
    assert!(section3.contains(
        "If systemctl cannot start it, a `warning:` line names the error; otherwise `systemctl status lgp.service` shows how it went. Either way join stops with 130 or 143"
    ));
    // systemctl-time-limits AC3: the limits, and no "no time limit" left.
    for said in [
        "`adcli join`: 180 s; each `systemctl` call: 300 s, the stop of `lgp-scripts.service` 35 minutes",
        "every `systemctl` call lgp runs now has a time limit",
    ] {
        assert!(unreleased.contains(said), "the CHANGELOG does not say {said:?}");
    }
    for gone in [
        "no time limit",
        "`systemctl` has none of lgp's",
        "each `systemctl` call: 120 s",
        // #198 AC4: the 35 minutes are not the first stop's, and a plain rerun does not finish a leave asked to delete the account.
        "stopping `lgp.service` and `lgp-scripts.service`, whose stop",
        "`lgp leave` run again finishes it",
    ] {
        assert!(!section3.contains(gone) && !unreleased.contains(gone), "{gone:?}");
    }
    assert_eq!((crate::sys::SYSTEMCTL_SECS, SCRIPTS_STOP_SECS, FIRST_REFRESH_SECS), (300, 35 * 60, 1800), "the docs say 300 s, 35 and 30 minutes");
    // Review 3: no promise of a warning for a refresh that fails after systemctl queued the start.
    for loose in ["if the service does not start", "if the service did not start"] {
        assert!(!section3.contains(loose) && !unreleased.contains(loose), "{loose:?}");
    }
    let changelog = flat(changelog);
    for caveat in ["run a long join in `tmux`", "still sends SIGHUP"] {
        assert!(!changelog.contains(caveat), "the CHANGELOG still says {caveat:?}");
    }
    assert!(!flat(include_str!("../join.rs")).contains("SIGHUP still does"), "join.rs's say! comment still has the caveat");
}

/// #184 AC1: Ctrl-C during `lgp leave -U admin --keep-policy` stops leave with
/// a line that repeats that command, and running the command the line names
/// finishes the leave: the computer account is deleted (adcli delete-computer
/// runs) and Group Policy is not reverted. The stop comes before leave deletes
/// the account or removes lgp.toml, so the rerun still can.
#[test]
fn rev184_ac1_leave_stop_line_repeats_the_command_that_finishes_it() {
    let out = alone("rev184_ac1_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

/// The options of `line`, a command line `lgp leave ...` of plain words, as
/// lgp's command line parser reads them.
fn leave_args_of(line: &str) -> LeaveArgs {
    #[derive(clap::Parser)]
    struct Leave {
        #[command(flatten)]
        args: LeaveArgs,
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(words[..2], ["lgp", "leave"], "{line}");
    // The first word is the program's name.
    <Leave as clap::Parser>::try_parse_from(&words[1..]).unwrap_or_else(|e| panic!("{line}: {e}")).args
}

#[test]
#[ignore = "run alone by rev184_ac1_leave_stop_line_repeats_the_command_that_finishes_it"]
fn rev184_ac1_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    fake.on_run("systemctl stop lgp.service", || raise(libc::SIGINT));
    let asked = LeaveArgs { user: Some("admin".into()), password_stdin: false, keep_policy: true };
    let mut first = Vec::new();
    let err = leave(&sys, &asked, &mut first).unwrap_err();
    let line = format!("{err:#}");
    assert_eq!(Exit::of_error(&err), Exit::Interrupted);
    assert_eq!(
        line,
        "stopped by Ctrl-C (SIGINT) between two steps: this computer is still joined, with lgp.service stopped and its \
         Group Policy kept: run `lgp leave -U admin --keep-policy` again to finish"
    );
    assert!(!fake.ran("adcli delete-computer") && Config::load(&sys).unwrap().is_some(), "{:?}", fake.commands());
    // The command the line names, run as the admin would run it.
    let again = leave_args_of(line.split('`').nth(1).unwrap());
    fake.hooks.lock().unwrap().clear();
    let mut second = Vec::new();
    leave(&sys, &again, &mut second).unwrap();
    let deletes = fake.cmds_of("adcli delete-computer");
    assert_eq!(deletes.len(), 1, "{:?}", fake.commands());
    assert!(deletes[0].display().contains("--login-user=admin") && deletes[0].display().ends_with("-- LGP-UBU24"), "{}", deletes[0].display());
    // Not reverted: no revert step either time, and the state is kept for a later revert.
    for out in [first, second] {
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("Reverting Group Policy settings"), "{out}");
    }
    assert!(Config::load(&sys).unwrap().is_none() && sys.exists(STATE_FILE));
    println!("{CHECKED}");
}

/// #184 AC2: without options the stop line says plain `lgp leave`; with them,
/// each option given and only those, a user name quoted where a shell would
/// change it.
#[test]
fn rev184_ac2_the_leave_command_has_the_options_given() {
    assert_eq!(
        leave_part_way(&REVERT),
        "this computer is still joined, with lgp.service stopped and its Group Policy reverted: run `lgp leave` again to finish"
    );
    let command = |user: Option<&str>, password_stdin, keep_policy| leave_command(&LeaveArgs { user: user.map(Into::into), password_stdin, keep_policy });
    assert_eq!(command(None, false, false), "lgp leave");
    assert_eq!(command(None, false, true), "lgp leave --keep-policy");
    assert_eq!(command(Some("admin"), true, false), "lgp leave -U admin --password-stdin");
    assert_eq!(command(Some("admin@corp.example.com"), true, true), "lgp leave -U admin@corp.example.com --keep-policy --password-stdin");
    assert_eq!(command(Some(r"CORP\admin"), false, false), r"lgp leave -U 'CORP\admin'");
    assert_eq!(command(Some("Jane Doe"), false, false), "lgp leave -U 'Jane Doe'");
    assert_eq!(command(Some("o'neil"), false, false), r"lgp leave -U 'o'\''neil'");
    // Review 1: a name that starts with `-` is joined to `--user=`, where `-U -x` would be refused.
    assert_eq!(command(Some("-x"), false, true), "lgp leave --user=-x --keep-policy");
    assert_eq!(command(Some("-a b"), false, false), "lgp leave --user='-a b'");
    // A plain line reads back as the options it came from.
    for (user, password_stdin, keep_policy) in [
        (None, false, false),
        (Some("admin"), true, true),
        (Some("admin@corp.example.com"), false, true),
        (Some("-x"), false, true),
        (Some("--keep-policy"), true, false),
    ] {
        let read = leave_args_of(&command(user, password_stdin, keep_policy));
        assert_eq!((read.user.as_deref(), read.password_stdin, read.keep_policy), (user, password_stdin, keep_policy));
    }
}

/// #184 AC3: a join stopped once `adcli join` made the computer account names
/// it and what removes it: before lgp.toml, deleting it by hand (a failed
/// join's leave cannot); after, `lgp leave -U`. Before adcli, no account.
#[test]
fn rev184_ac3_join_stopped_after_adcli_names_the_account_and_what_removes_it() {
    assert_eq!(join_part_way_with_account("corp.example.com", "LGP-UBU24", false), AFTER_ADCLI);
    assert_eq!(
        join_part_way_with_account("corp.example.com", "LGP-UBU24", true),
        "this computer is part way joined, and its computer account LGP-UBU24$ is in corp.example.com: \
         `lgp leave -U <user>` puts this computer back and deletes the account (`lgp leave` keeps it)"
    );
    assert!(!JOIN_PART_WAY.contains("account"), "{JOIN_PART_WAY}");
}

/// #184 AC3, review 1: a join stopped once lgp.toml is written says
/// `lgp leave -U <user>` removes its computer account, and it does: that leave
/// deletes it (a failed join's leave, before lgp.toml, cannot).
#[test]
fn rev184_ac3_join_stopped_after_lgp_toml_says_leave_u_deletes_the_account() {
    let out = alone("rev184_ac3_after_lgp_toml_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by rev184_ac3_join_stopped_after_lgp_toml_says_leave_u_deletes_the_account"]
fn rev184_ac3_after_lgp_toml_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    LGP_TOML_WRITTEN.with(|h| *h.borrow_mut() = Some(Box::new(|| raise(libc::SIGINT))));
    let err = join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    LGP_TOML_WRITTEN.with(|h| *h.borrow_mut() = None);
    assert_eq!(
        format!("{err:#}"),
        "stopped by Ctrl-C (SIGINT) between two steps: this computer is part way joined, and its computer account LGP-UBU24$ \
         is in corp.example.com: `lgp leave -U <user>` puts this computer back and deletes the account (`lgp leave` keeps it)"
    );
    assert_eq!(Exit::of_error(&err), Exit::Interrupted);
    assert!(Config::load(&sys).unwrap().is_some() && !fake.ran("systemctl daemon-reload"), "{:?}", fake.commands());
    // What the line says removes the account.
    let mut out = Vec::new();
    leave(&sys, &LeaveArgs { user: Some("admin".into()), password_stdin: false, keep_policy: false }, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(fake.cmds_of("adcli delete-computer").len(), 1, "{:?}", fake.commands());
    assert!(out.ends_with("Left corp.example.com. /usr/sbin/lgp was kept so the computer can join again.\n"), "{out}");
    println!("{CHECKED}");
}

/// #184 AC4: the RealRunner comment no longer says signals are passed on to
/// the running command during join and leave.
#[test]
fn rev184_ac4_the_real_runner_comment_excepts_join_and_leave() {
    let sys_rs = include_str!("../sys.rs");
    let end = sys_rs.find("pub struct RealRunner;").unwrap();
    let start = sys_rs[..end].rfind("\n\n").unwrap();
    let doc = sys_rs[start..end].lines().map(|l| l.trim_start_matches("///").trim()).collect::<Vec<_>>().join(" ");
    assert!(
        doc.contains("are passed on to the command's group")
            && doc.contains("except while `lgp join` or `lgp leave` holds its step guard ([`crate::exit::Steps`]): then none is passed on"),
        "{doc}"
    );
}

/// #184 AC5: the refusals that need no network and read nothing the install
/// changes come before the password prompt, and so before join-before.json
/// and the install: a bad computer name (given, or from the host name), a
/// join-before.json that does not read, and with --no-install a missing program.
#[test]
fn rev184_ac5_cheap_refusals_come_before_the_password_and_the_install() {
    type Setup = fn(&Sys, &mut JoinArgs);
    let cases: [(&str, Setup, &str); 5] = [
        ("long --computer-name", |_, a| a.computer_name = Some("SIXTEEN-CHARS-XY".into()), "must be 1-15 characters"),
        ("empty --computer-name", |_, a| a.computer_name = Some(String::new()), "must be 1-15 characters"),
        ("empty host name", |s, _| s.write_file("/proc/sys/kernel/hostname", b"\n", 0o644).unwrap(), "must be 1-15 characters"),
        ("corrupt join-before.json", |s, _| s.write_file(PENDING_BEFORE, b"{", 0o600).unwrap(), "corrupt"),
        (
            "--no-install without adcli",
            |s, a| {
                a.no_install = true;
                std::fs::remove_file(s.path("/usr/bin/adcli")).unwrap();
            },
            "required programs are missing: adcli",
        ),
    ];
    for (what, setup, says) in cases {
        let (_d, sys, fake) = joinable();
        sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
        let mut installing = JoinArgs { no_install: false, ..args() };
        setup(&sys, &mut installing);
        let before = sys.read_opt(PENDING_BEFORE).unwrap();
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ask = asked.clone();
        READ_PASSWORD.with(|r| {
            *r.borrow_mut() = Some(Box::new(move || {
                ask.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok("pw".into())
            }))
        });
        let err = format!("{:#}", join(&sys, &installing, &mut std::io::sink()).unwrap_err());
        assert!(err.contains(says), "{what}: {err}");
        assert!(!asked.load(std::sync::atomic::Ordering::SeqCst), "{what}: the password was asked first");
        assert_eq!(sys.read_opt(PENDING_BEFORE).unwrap(), before, "{what}: join-before.json changed");
        assert!(fake.commands().iter().all(|c| !c.starts_with("apt-get") && !c.starts_with("adcli")), "{what}: {:?}", fake.commands());
    }
}

/// systemctl-time-limits AC1: every systemctl lgp runs has a time limit, so
/// a Ctrl-C held for join's or leave's step (and a refresh) waits at most that
/// long. In the source, the crate builds systemctl only in
/// [`crate::sys::systemctl`], which sets [`crate::sys::SYSTEMCTL_SECS`]. At run
/// time, every systemctl a join, its leave, a failed join and its leave run has
/// it, except the first refresh's start (1800 s) and the stop of lgp.service
/// and lgp-scripts.service ([`SCRIPTS_STOP_SECS`]).
#[test]
fn systemctl_ac1_every_systemctl_lgp_runs_has_a_time_limit() {
    fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            if path.is_dir() {
                sources(&path, out);
            } else if path.extension().is_some_and(|x| x == "rs") {
                out.push((path.display().to_string(), std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    sources(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut files);
    assert!(files.len() > 50, "{} files", files.len());
    let building: Vec<&str> = files.iter().filter(|(_, text)| text.contains("Cmd::new(\"systemctl\")")).map(|(f, _)| f.as_str()).collect();
    assert_eq!(building.len(), 1, "systemctl built other than by sys::systemctl: {building:?}");
    let sys_rs = &files.iter().find(|(f, _)| f.ends_with("/src/sys.rs")).unwrap().1;
    assert_eq!(sys_rs.matches("Cmd::new(\"systemctl\")").count(), 1);
    assert!(sys_rs.contains("    Cmd::new(\"systemctl\").args(args).timeout_secs(SYSTEMCTL_SECS)\n"));

    let (_d, sys, fake) = joinable();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    fake.respond("systemctl restart sssd", 1, "");
    join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    let ran = fake.cmds_of("systemctl ");
    for c in &ran {
        let limit = match c.display().as_str() {
            "systemctl start lgp.service" => FIRST_REFRESH_SECS,
            "systemctl disable --now lgp.service lgp-scripts.service" => SCRIPTS_STOP_SECS,
            _ => crate::sys::SYSTEMCTL_SECS,
        };
        assert_eq!(c.timeout, Some(std::time::Duration::from_secs(limit)), "{}", c.display());
    }
    let shown: Vec<String> = ran.iter().map(Cmd::display).collect();
    for each in [
        "systemctl enable sssd",
        "systemctl restart sssd",
        "systemctl daemon-reload",
        "systemctl enable lgp.service lgp-scripts.service",
        "systemctl start lgp.service",
        "systemctl stop lgp.service",
        "systemctl disable --now lgp.service lgp-scripts.service",
        "systemctl stop sssd",
    ] {
        assert!(shown.iter().any(|s| s == each), "{each} did not run: {shown:?}");
    }
    assert_eq!((crate::sys::SYSTEMCTL_SECS, FIRST_REFRESH_SECS), (300, 1800), "the docs say 300 s and 30 minutes");
}

/// What the runner gives back for a systemctl that outlived its time limit.
fn timed_out(fake: &testing::FakeRunner, prefix: &str) {
    let out = CmdOut { code: crate::sys::TIMED_OUT, stdout: String::new(), stderr: "\nsystemctl timed out after 300s".into() };
    fake.rules.lock().unwrap().push((prefix.into(), out));
}

/// systemctl-time-limits AC2: a systemctl that hangs past its limit fails
/// the step where join checks the result (restarting SSSD: join stops with the
/// error, as for any failed restart, and its leave puts the computer back),
/// and is passed over where leave ignores it (stopping and disabling
/// lgp.service, reloading systemd, stopping SSSD): leave finishes.
#[test]
fn systemctl_ac2_a_systemctl_past_its_limit_fails_as_any_failed_call() {
    let (_d, sys, fake) = joinable();
    timed_out(&fake, "systemctl restart sssd");
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    assert_eq!(err, "`systemctl restart sssd` failed: systemctl timed out after 300s");
    assert!(Config::load(&sys).unwrap().is_none() && !fake.ran("systemctl daemon-reload"), "{:?}", fake.commands());
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));

    let (_d, sys, fake) = joinable();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    for hangs in ["systemctl stop lgp.service", "systemctl daemon-reload", "systemctl stop sssd", "systemctl disable --now sssd"] {
        timed_out(&fake, hangs);
    }
    let mut out = Vec::new();
    leave(&sys, &REVERT, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.ends_with("Left corp.example.com. /usr/sbin/lgp was kept so the computer can join again.\n"), "{out}");
    assert!(Config::load(&sys).unwrap().is_none());
    assert_eq!((read(&sys, HOSTS), read(&sys, "/etc/krb5.conf")), (CLOUD_HOSTS.into(), OWN_KRB5.into()));
}

/// A runner that answers as `fake` does, except that `systemctl disable --now
/// lgp.service ...` (whose stop runs the shutdown scripts) takes `secs`: past
/// the call's limit the runner stops it there, as [`crate::sys::RealRunner`]
/// does. It notes whether the scripts were still on disk while it ran.
struct SlowScriptsStop {
    fake: testing::FakeRunner,
    secs: u64,
    scripts: std::path::PathBuf,
    seen: std::sync::Arc<std::sync::Mutex<Vec<bool>>>,
}

impl crate::sys::Runner for SlowScriptsStop {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
        if cmd.display().starts_with("systemctl disable --now lgp.service") {
            self.seen.lock().unwrap().push(self.scripts.exists());
            let limit = cmd.timeout.map_or(u64::MAX, |t| t.as_secs());
            if self.secs > limit {
                return Ok(CmdOut { code: crate::sys::TIMED_OUT, stdout: String::new(), stderr: format!("\nsystemctl timed out after {limit}s") });
            }
        }
        crate::sys::Runner::run(&self.fake, cmd)
    }
}

/// systemctl-time-limits AC4: `lgp leave --keep-policy` waits for the stop of
/// lgp-scripts.service (the shutdown scripts) up to [`SCRIPTS_STOP_SECS`], not
/// the 300 s of other calls, and removes the scripts folder only once that
/// stop has returned: a stop of 10 minutes finishes and the folder goes; one
/// past the limit leaves the folder, with a warning that says so.
#[test]
fn systemctl_ac4_leave_waits_for_the_scripts_stop_and_keeps_the_scripts_while_it_runs() {
    const { assert!(crate::sys::SYSTEMCTL_SECS < 600 && 600 < SCRIPTS_STOP_SECS) };
    for (secs, kept) in [(600, false), (SCRIPTS_STOP_SECS + 1, true)] {
        let (d, sys, fake) = joinable();
        join(&sys, &args(), &mut std::io::sink()).unwrap();
        let script = sys.path(state_paths::machine_scripts().script_file("Shutdown", 1, "bye.sh").unwrap());
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, b"#!/bin/sh\n").unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let slow = SlowScriptsStop { fake: fake.clone(), secs, scripts: script.clone(), seen: seen.clone() };
        let slow = Sys::new(d.path().to_path_buf(), false, Box::new(slow));
        let mut out = Vec::new();
        leave(&slow, &LeaveArgs { user: None, password_stdin: false, keep_policy: true }, &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert_eq!(*seen.lock().unwrap(), [true], "{secs} s: the stop ran once, with the scripts there");
        assert_eq!(script.exists(), kept, "{secs} s: {out}");
        let warned = out
            .contains("    warning: lgp-scripts.service was still stopping (running the shutdown scripts) after 35 minutes, so /var/lib/lgp/scripts was kept");
        assert_eq!(warned, kept, "{secs} s: {out}");
        assert!(Config::load(&sys).unwrap().is_none(), "{secs} s: leave did not finish");
    }
}

/// systemctl-time-limits: leave's limit for the lgp-scripts.service stop is
/// above what the unit lets its stop take: `TimeoutStopSec` for the shutdown
/// scripts, then as long again after systemd's SIGTERM.
#[test]
fn systemctl_scripts_stop_limit_is_above_the_units_stop_timeout() {
    let value = units::SCRIPTS_SERVICE.lines().find_map(|l| l.strip_prefix("TimeoutStopSec=")).expect("lgp-scripts.service has TimeoutStopSec").trim();
    let unit_secs: u64 = match value.strip_suffix("min") {
        Some(m) => m.parse::<u64>().unwrap() * 60,
        None => value.trim_end_matches('s').parse().unwrap(),
    };
    assert!(SCRIPTS_STOP_SECS > 2 * unit_secs, "{SCRIPTS_STOP_SECS} s is not above twice TimeoutStopSec={value}");
}

/// #198: the warning of a failed join's leave, naming the account join made.
const ACCOUNT_WARNING: &str = "    warning: the failed join's computer account LGP-UBU24 may still be in corp.example.com, and without lgp.toml leave cannot \
                               delete it; delete it by hand: `adcli delete-computer --domain=corp.example.com LGP-UBU24`, or `Remove-ADComputer LGP-UBU24` on Windows\n";
/// #198: what `-U` says after a failed join that made no account.
const MADE_NONE: &str = "    warning: -U: no computer account was deleted: without lgp.toml leave deletes none, and the failed join stopped at \
                         `adcli join` or before, so it most likely made none\n";
/// A keytab the computer had before join.
const OWN_KEYTAB: &[u8] = b"the computer's own key";

fn delete_as_admin() -> LeaveArgs {
    LeaveArgs { user: Some("admin".into()), password_stdin: false, keep_policy: false }
}

/// #198 AC1, the review's probe: a computer with a keytab of its own before the
/// join; Ctrl-C while `adcli join` runs (which adds the account's key to it), so
/// join stops at its next check, before it writes any of its files. Join's stop
/// line says the account is in the domain, and the leave that follows (plain and
/// `-U admin`) agrees: it warns that the account may still be there, naming it
/// and its domain, and never says the join most likely made none. `-U` then
/// fails (exit 1), as for a join that wrote the keytab.
#[test]
fn rev198_ac1_leave_after_a_join_stopped_past_adcli_warns_of_the_account() {
    let out = alone("rev198_ac1_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by rev198_ac1_leave_after_a_join_stopped_past_adcli_warns_of_the_account"]
fn rev198_ac1_alone() {
    if !in_alone() {
        return;
    }
    for leave_args in [REVERT, delete_as_admin()] {
        let (_d, sys, fake) = joinable();
        sys.write_file("/etc/krb5.keytab", OWN_KEYTAB, 0o600).unwrap();
        let keytab = sys.path("/etc/krb5.keytab");
        fake.on_run("adcli join", move || {
            std::fs::write(&keytab, b"the computer's own key and the account's").unwrap();
            raise(libc::SIGINT);
        });
        let err = join(&sys, &args(), &mut std::io::sink()).unwrap_err();
        assert_eq!(format!("{err:#}"), format!("stopped by Ctrl-C (SIGINT) between two steps: {AFTER_ADCLI}"));
        assert!(!sys.exists("/etc/sssd/sssd.conf") && read(&sys, "/etc/krb5.conf") == OWN_KRB5.as_bytes(), "join wrote its files");
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        assert_eq!(js.account, Some(JoinedAccount { computer: "LGP-UBU24".into(), realm: "CORP.EXAMPLE.COM".into() }));
        assert!(js.keytab_existed, "{js:?}");

        let joined = fake.commands().len();
        let mut out = Vec::new();
        let left = leave(&sys, &leave_args, &mut out);
        let out = String::from_utf8(out).unwrap();
        let user = leave_args.user.as_deref().unwrap_or("none");
        assert!(out.contains(ACCOUNT_WARNING), "-U {user}: {out}");
        for wrong in ["most likely made none", "<computer name>", "<domain>"] {
            assert!(!out.contains(wrong), "-U {user}: {wrong:?} in {out}");
        }
        assert!(out.ends_with("Put back what the failed join changed, but its computer account may still be in the domain.\n"), "{out}");
        match leave_args.user {
            None => left.unwrap(),
            Some(_) => assert_eq!(
                format!("{:#}", left.unwrap_err()),
                "the computer account LGP-UBU24 was not deleted from corp.example.com: lgp leave cannot delete it after a failed join; \
                 delete it by hand (see the warning above)"
            ),
        }
        assert!(!fake.commands()[joined..].iter().any(|c| c.starts_with("adcli")), "{:?}", fake.commands());
        // The keytab was there before join: leave keeps it.
        assert_eq!(read(&sys, "/etc/krb5.keytab"), b"the computer's own key and the account's");
        assert!(!sys.exists(STATE_FILE) && !sys.exists(PENDING_BEFORE));
    }
    println!("{CHECKED}");
}

/// #198 AC1, review: a retry keeps the account an earlier attempt made. The
/// first attempt (a keytab from before it) stops right after `adcli join` with
/// the account recorded; a retry with the same name fails at `adcli join`,
/// writing no file. Leave still warns of the account and names it.
#[test]
fn rev198_ac1_a_retry_keeps_the_account_an_earlier_attempt_made() {
    let out = alone("rev198_ac1_retry_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by rev198_ac1_a_retry_keeps_the_account_an_earlier_attempt_made"]
fn rev198_ac1_retry_alone() {
    if !in_alone() {
        return;
    }
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/krb5.keytab", OWN_KEYTAB, 0o600).unwrap();
    fake.on_run("adcli join", || raise(libc::SIGINT));
    let err = join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    assert_eq!(format!("{err:#}"), format!("stopped by Ctrl-C (SIGINT) between two steps: {AFTER_ADCLI}"));
    fake.hooks.lock().unwrap().clear();
    fake.respond("adcli join", 1, "! Couldn't authenticate as: Administrator@CORP.EXAMPLE.COM");
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("adcli could not join the domain"), "{err}");
    let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
    assert_eq!(js.account, Some(JoinedAccount { computer: "LGP-UBU24".into(), realm: "CORP.EXAMPLE.COM".into() }));
    let mut out = Vec::new();
    leave(&sys, &REVERT, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains(ACCOUNT_WARNING), "{out}");
    assert!(out.ends_with("Put back what the failed join changed, but its computer account may still be in the domain.\n"), "{out}");
    println!("{CHECKED}");
}

/// #198 AC2: a join stopped before `adcli join` made the account says nothing
/// of one. Ctrl-C at the package install stops join before its record: leave,
/// `-U` or not, says the computer is not joined, as before, and warns of no
/// account.
#[test]
fn rev198_ac2_a_join_stopped_at_the_install_leaves_no_account_warning() {
    let out = alone("rev198_ac2_alone");
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains(CHECKED), "{}", text(&out));
}

#[test]
#[ignore = "run alone by rev198_ac2_a_join_stopped_at_the_install_leaves_no_account_warning"]
fn rev198_ac2_alone() {
    if !in_alone() {
        return;
    }
    for leave_args in [REVERT, delete_as_admin()] {
        let (_d, sys, fake) = joinable();
        sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
        sys.write_file("/etc/krb5.keytab", OWN_KEYTAB, 0o600).unwrap();
        fake.on_run("apt-get install", || raise(libc::SIGINT));
        let err = join(&sys, &JoinArgs { no_install: false, ..args() }, &mut std::io::sink()).unwrap_err();
        assert!(format!("{err:#}").ends_with(JOIN_NOT_YET), "{err:#}");
        let mut out = Vec::new();
        let err = format!("{:#}", leave(&sys, &leave_args, &mut out).unwrap_err());
        let out = String::from_utf8(out).unwrap();
        assert_eq!(err, "this computer is not joined to a domain (run `lgp join <domain>` first)");
        assert!(!out.contains("account"), "{out}");
        assert!(!fake.ran("adcli join") && !fake.ran("adcli delete-computer"), "{:?}", fake.commands());
    }
    println!("{CHECKED}");
}

/// #198 AC2: with join's record saved (a keytab from before it) and `adcli join`
/// failing, no account was made: join records none, and its leave gives the
/// `-U` message as before, with no account warning, exit 0.
#[test]
fn rev198_ac2_a_join_that_failed_at_adcli_records_no_account_and_leave_says_so() {
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/krb5.keytab", OWN_KEYTAB, 0o600).unwrap();
    fake.respond("adcli join", 1, "! Couldn't authenticate as: Administrator@CORP.EXAMPLE.COM");
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("adcli could not join the domain"), "{err}");
    assert_eq!(State::load(&sys).unwrap().cse_get::<JoinState>(OWNER).unwrap().account, None);
    let mut out = Vec::new();
    leave(&sys, &delete_as_admin(), &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains(MADE_NONE), "{out}");
    assert!(!out.contains("may still be in"), "{out}");
    assert!(out.ends_with("Put back what the failed join changed.\n"), "{out}");
    assert_eq!(read(&sys, "/etc/krb5.keytab"), OWN_KEYTAB);
}

/// #198 AC3: join's record as main wrote it before #198 (no `account`) still
/// reads, and its leave says what it said then. A record with no account is
/// written as main wrote it, field for field. Main's record of a join that
/// failed past `adcli join` (join's files recorded) gets the warning, with the
/// name from the keytab, here a placeholder (the computer's own keytab has no
/// account of the domain); one of a join that failed at `adcli join`, the `-U`
/// message.
#[test]
fn rev198_ac3_a_record_written_before_the_account_field_reads_and_leaves_as_before() {
    // Failed at adcli: the record has main's fields, the package marks (#98) and no other.
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/krb5.keytab", OWN_KEYTAB, 0o600).unwrap();
    fake.respond("adcli join", 1, "! Couldn't authenticate as: Administrator@CORP.EXAMPLE.COM");
    join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    let st = State::load(&sys).unwrap();
    let mut fields: Vec<&String> = st.cse[OWNER].as_object().unwrap().keys().collect();
    fields.sort();
    assert_eq!(fields, ["before", "hosts", "keytab_existed", "marked", "pam", "pam_files", "sssd_was_enabled"]);
    let mut out = Vec::new();
    leave(&sys, &delete_as_admin(), &mut out).unwrap();
    assert!(String::from_utf8(out).unwrap().contains(MADE_NONE));

    // Failed at SSSD, past adcli: main's record has no account.
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/krb5.keytab", OWN_KEYTAB, 0o600).unwrap();
    fake.respond("systemctl restart sssd", 1, "");
    join(&sys, &args(), &mut std::io::sink()).unwrap_err();
    let mut st = State::load(&sys).unwrap();
    let record = st.cse.get_mut(OWNER).unwrap().as_object_mut().unwrap();
    assert!(record.remove("account").is_some(), "join recorded no account");
    st.save(&sys).unwrap();
    assert_eq!(State::load(&sys).unwrap().cse_get::<JoinState>(OWNER).unwrap().account, None);
    let mut out = Vec::new();
    leave(&sys, &REVERT, &mut out).unwrap();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains(&ACCOUNT_WARNING.replace("LGP-UBU24", "<computer name>")), "{out}");
    assert!(out.ends_with("Put back what the failed join changed, but its computer account may still be in the domain.\n"), "{out}");
}
