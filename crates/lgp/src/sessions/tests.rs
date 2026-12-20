use super::*;
use crate::cse::gpp::drives::{load_runtime, session_users, Mounted, Runtime, RUNTIME_DIR};
use crate::sys::testing::{self, FakeRunner};
use std::os::unix::fs::PermissionsExt;

const MOUNT: &str = "/media/jdoe/H";
const DEVICE: &str = "//fs01/home/jdoe";

fn jdoe() -> UserInfo {
    UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() }
}

fn put(sys: &Sys, path: &str, text: &str) {
    let p = sys.path(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

/// logind's record of a session of jdoe (uid 1500).
fn logind_session(sys: &Sys, id: &str, state: &str, class: &str) {
    put(
        sys,
        &format!("{LOGIND_DIR}/{id}"),
        &format!("# This is private data. Do not parse.\nUID=1500\nUSER=jdoe\nACTIVE=1\nSTATE={state}\nREMOTE=1\nCLASS={class}\nTYPE=tty\n"),
    );
}

/// jdoe logged on in session 3: lgp recorded it and mapped H: in it; one logoff
/// script; umount takes the share off the fake mount table.
fn logged_on() -> (tempfile::TempDir, Sys, FakeRunner) {
    let (d, sys, fake) = testing::sys();
    logind_session(&sys, "3", "active", "user");
    assert_eq!(open(&sys, &jdoe(), Some("3")).as_deref(), Some("3"));
    let rt = Runtime {
        user: "jdoe".into(),
        uid: 1500,
        mounts: [(MOUNT.to_owned(), Mounted { device: DEVICE.into(), letter: "H".into(), session: Some("3".into()) })].into(),
    };
    put(&sys, &format!("{RUNTIME_DIR}/jdoe.json"), &serde_json::to_string(&rt).unwrap());
    let info = format!("22 1 8:1 / / rw - ext4 /dev/sda1 rw\n40 22 0:50 / {MOUNT} rw,nosuid,nodev - cifs {DEVICE} rw\n");
    put(&sys, "/proc/self/mountinfo", &info);
    let path = sys.path("/proc/self/mountinfo");
    fake.on_run("umount", move || {
        let t = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, t.lines().filter(|l| !l.contains(" - cifs ")).map(|l| format!("{l}\n")).collect::<String>()).unwrap();
    });
    let manifest = r#"{"phases":{"Logoff":[{"path":"/var/lib/lgp/scripts/user/jdoe/001-bye.sh","parameters":"","gpo":"Users","shebang":true}]}}"#;
    put(&sys, &format!("{}/manifest.json", crate::state_paths::user_scripts("jdoe")), manifest);
    (d, sys, fake)
}

fn logoff_scripts(fake: &FakeRunner) -> usize {
    fake.commands().iter().filter(|c| c.starts_with("runuser -u jdoe -- ") && c.ends_with("001-bye.sh")).count()
}

fn mounted(sys: &Sys) -> bool {
    !load_runtime(sys, "jdoe").is_empty()
}

#[test]
fn only_a_logind_session_of_the_user_is_recorded() {
    let (_d, sys, _fake) = testing::sys();
    assert_eq!(open(&sys, &jdoe(), Some("3")), None, "no logind");
    logind_session(&sys, "3", "active", "user");
    put(&sys, &format!("{LOGIND_DIR}/9"), "UID=1600\nSTATE=active\nCLASS=user\n");
    assert_eq!(open(&sys, &jdoe(), Some("4")), None, "logind has no session 4");
    assert_eq!(open(&sys, &jdoe(), Some("9")), None, "session 9 is another user's");
    assert_eq!(open(&sys, &jdoe(), Some("../3")), None);
    assert_eq!(open(&sys, &jdoe(), None), None);
    assert_eq!(open(&sys, &jdoe(), Some("3")).as_deref(), Some("3"));
    let rec: Session = serde_json::from_slice(&std::fs::read(sys.path(format!("{SESSIONS_DIR}/3"))).unwrap()).unwrap();
    assert_eq!((rec.user.as_str(), rec.uid), ("jdoe", 1500));
    // Another user's close hook with jdoe's session id claims nothing.
    assert_eq!(claim(&sys, "3", Some("mallory")).unwrap(), Claim::NotRecorded);
}

#[test]
fn the_close_hook_does_the_logoff_work_once() {
    let (_d, sys, fake) = logged_on();
    // Another session of jdoe is open: the scripts run, the drive stays.
    logind_session(&sys, "7", "active", "user");
    close(&sys, &jdoe(), Some("3")).unwrap();
    assert_eq!(logoff_scripts(&fake), 1);
    assert!(mounted(&sys), "session 7 is still open");
    assert!(!sys.exists(format!("{SESSIONS_DIR}/3")) && !sys.exists(format!("{SESSIONS_DIR}/3.closing")));

    // The daemon, after the session ended, has nothing left to do for it.
    std::fs::remove_file(sys.path(format!("{LOGIND_DIR}/3"))).unwrap();
    tick(&sys, &mut BTreeMap::new(), Duration::ZERO);
    assert_eq!(logoff_scripts(&fake), 1, "never twice");
    assert!(mounted(&sys));

    // Session 7 was not recorded by lgp (logind knows it): once it ends, the drive goes.
    logind_session(&sys, "7", "closing", "user");
    tick(&sys, &mut BTreeMap::new(), Duration::ZERO);
    assert!(!mounted(&sys));
    assert_eq!(logoff_scripts(&fake), 1);
    assert!(session_users(&sys).is_empty());
}

#[test]
fn the_last_close_disconnects_the_drives() {
    let (_d, sys, fake) = logged_on();
    // The user manager's session and a background one do not count; the closing one is excluded.
    logind_session(&sys, "c1", "active", "manager");
    logind_session(&sys, "8", "active", "background");
    close(&sys, &jdoe(), Some("3")).unwrap();
    assert_eq!(logoff_scripts(&fake), 1);
    assert!(!mounted(&sys));
    assert!(fake.ran("umount "));
}

#[test]
fn where_the_close_hook_cannot_read_lgps_files_the_daemon_does_the_work_after_the_session() {
    // SELinux on RHEL: sshd runs the close hook in sshd_t, which may not read /run/lgp.
    // Simulated with permissions, which root ignores.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let (_d, sys, fake) = logged_on();
    let dir = sys.path(SESSIONS_DIR);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = close(&sys, &jdoe(), Some("3"));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(r.is_ok(), "the hook exits quietly");
    assert_eq!(logoff_scripts(&fake), 0);
    assert!(sys.exists(format!("{SESSIONS_DIR}/3")), "left to the daemon");

    let mut ended = BTreeMap::new();
    // The session is still open: nothing.
    tick(&sys, &mut ended, Duration::ZERO);
    assert_eq!(logoff_scripts(&fake), 0);
    assert!(mounted(&sys));
    // logind ends it; the close hook gets a grace period to claim it first.
    logind_session(&sys, "3", "closing", "user");
    tick(&sys, &mut ended, Duration::from_secs(3600));
    assert_eq!(logoff_scripts(&fake), 0);
    tick(&sys, &mut ended, Duration::ZERO);
    assert_eq!(logoff_scripts(&fake), 1);
    assert!(!mounted(&sys));
    // Once only.
    std::fs::remove_file(sys.path(format!("{LOGIND_DIR}/3"))).unwrap();
    tick(&sys, &mut ended, Duration::ZERO);
    assert_eq!(logoff_scripts(&fake), 1);
    assert!(std::fs::read_dir(sys.path(SESSIONS_DIR)).unwrap().next().is_none());
    assert!(ended.is_empty());
}

#[test]
fn when_sessions_cannot_be_known_drives_stay() {
    let (_d, sys, _fake) = logged_on();
    std::fs::remove_dir_all(sys.path(LOGIND_DIR)).unwrap();
    assert!(no_session_left(&sys, "jdoe", 1500, Some("3")).is_err());
    close(&sys, &jdoe(), Some("3")).unwrap();
    assert!(mounted(&sys), "logind cannot be read: keep mounted");
    tick(&sys, &mut BTreeMap::new(), Duration::ZERO);
    assert!(mounted(&sys));

    // The refresh lock is busy (a logon is mapping drives): not now, the daemon retries.
    let (_d, sys, _fake) = logged_on();
    std::fs::remove_file(sys.path(format!("{SESSIONS_DIR}/3"))).unwrap();
    std::fs::remove_file(sys.path(format!("{LOGIND_DIR}/3"))).unwrap();
    let lock = crate::engine::lock(&sys).unwrap();
    assert_eq!(sweep(&sys, "jdoe", 1500, None, Duration::ZERO).unwrap(), 0);
    assert!(mounted(&sys));
    drop(lock);
    // A process another test forks holds a copy of the lock's descriptor until it
    // execs, so one try may find the lock busy: retry, as the daemon does.
    for _ in 0..100 {
        tick(&sys, &mut BTreeMap::new(), Duration::ZERO);
        if !mounted(&sys) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!mounted(&sys));
}

#[test]
fn abandoned_claims_do_not_hold_drives_forever() {
    let (_d, sys, _fake) = logged_on();
    assert!(matches!(claim(&sys, "3", None).unwrap(), Claim::Claimed(_)));
    assert_eq!(claim(&sys, "3", Some("jdoe")).unwrap(), Claim::Taken);
    std::fs::remove_file(sys.path(format!("{LOGIND_DIR}/3"))).unwrap();
    // A claimer still at work holds the drives.
    tick(&sys, &mut BTreeMap::new(), Duration::ZERO);
    assert!(mounted(&sys));
    // One that died an hour ago does not.
    let f = std::fs::File::options().write(true).open(sys.path(format!("{SESSIONS_DIR}/3.closing"))).unwrap();
    f.set_modified(SystemTime::now() - Duration::from_secs(7200)).unwrap();
    tick(&sys, &mut BTreeMap::new(), Duration::ZERO);
    assert!(!sys.exists(format!("{SESSIONS_DIR}/3.closing")));
    assert!(!mounted(&sys));
}
