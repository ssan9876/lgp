//! Issue #83 (REV-join-retry-2): on Rocky with authselect profile
//! `sssd with-fingerprint`, a join that got past `authselect select custom/lgp`
//! and then failed (here at `systemctl restart sssd`), then retried, recorded
//! custom/lgp as the profile from before join, and leave selected `minimal`
//! instead of giving the computer back `sssd with-fingerprint` (run #653).
//! Join now records the profile before authselect changes anything, an earlier
//! failed attempt's record wins, and lgp's own profile is never recorded as the
//! computer's: when that is all join can see, leave selects a local profile and
//! warns.
use super::*;
use crate::sys::testing::{self, install};

const REVERT: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: false };
const ROCKY: &str = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n";
const UBUNTU: &str = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n";
const LIST: &str = "- minimal\t Local users only for minimal installations\n- sssd\t Enable SSSD\n- custom/lgp\t Enable SSSD\n";

/// A joinable computer with `os_release`; with authselect, whose current profile
/// is `current` until `authselect select custom/lgp` runs, then lgp's.
fn joinable(os_release: &str, current: Option<&str>) -> (tempfile::TempDir, Sys, testing::FakeRunner) {
    let (d, sys, fake) = testing::sys();
    sys.write_file(HOSTS, b"127.0.0.1 localhost\n127.0.1.1 lgp-host lgp-host\n", 0o644).unwrap();
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-host\n", 0o644).unwrap();
    sys.write_file("/etc/os-release", os_release.as_bytes(), 0o644).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd", "pam-auth-update"] {
        install(&sys, program);
    }
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
    if let Some(current) = current {
        install(&sys, "authselect");
        fake.respond("authselect list", 0, LIST);
        fake.respond("authselect current", 0, &format!("{current}\n"));
        let f = fake.clone();
        fake.on_run("authselect select custom/lgp", move || f.respond("authselect current", 0, "custom/lgp with-mkhomedir\n"));
    }
    (d, sys, fake)
}

fn args() -> JoinArgs {
    JoinArgs {
        domain: "corp.example.com".into(),
        user: "Administrator".into(),
        ou: None,
        computer_name: None,
        dc: None,
        password_stdin: true,
        no_install: true,
        fully_qualified_names: false,
    }
}

fn selects(fake: &testing::FakeRunner) -> Vec<String> {
    fake.commands().into_iter().filter(|c| c.starts_with("authselect select")).collect()
}

/// The first attempt fails at `systemctl restart sssd`, after PAM is set up.
fn fail_then_retry(sys: &Sys, fake: &testing::FakeRunner) {
    fake.respond("systemctl restart sssd", 1, "");
    let err = format!("{:#}", join(sys, &args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("systemctl restart sssd"), "{err}");
    fake.respond("systemctl restart sssd", 0, "");
    join(sys, &args(), &mut std::io::sink()).unwrap();
}

/// Join's record, then leave's output.
fn record_and_leave(sys: &Sys) -> (JoinState, String) {
    let js: JoinState = State::load(sys).unwrap().cse_get(OWNER).unwrap();
    let mut out = Vec::new();
    leave(sys, &REVERT, &mut out).unwrap();
    (js, String::from_utf8(out).unwrap())
}

/// Control: no failed attempt; leave selects the computer's own profile.
#[test]
fn authselect_profile_without_a_failed_attempt() {
    let (_d, sys, fake) = joinable(ROCKY, Some("sssd with-fingerprint"));
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    let (js, out) = record_and_leave(&sys);
    assert_eq!(js.pam, "authselect:sssd with-fingerprint");
    assert_eq!(selects(&fake).last().map(String::as_str), Some("authselect select sssd with-fingerprint --force"), "{:?}", selects(&fake));
    assert!(!out.contains("warning"), "{out}");
}

/// The reproduction (run #653): the first attempt selected custom/lgp and failed;
/// the retry and leave give the computer back `sssd with-fingerprint`.
#[test]
fn authselect_profile_after_a_failed_attempt_and_a_retry() {
    let (_d, sys, fake) = joinable(ROCKY, Some("sssd with-fingerprint"));
    fake.respond("systemctl restart sssd", 1, "");
    assert!(join(&sys, &args(), &mut std::io::sink()).is_err());
    assert!(fake.ran("authselect select custom/lgp with-mkhomedir --force"), "the first attempt got past authselect select");
    let failed: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
    assert_eq!(failed.pam, "authselect:sssd with-fingerprint", "the failed attempt's record holds the computer's profile");
    fake.respond("systemctl restart sssd", 0, "");
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    let (js, out) = record_and_leave(&sys);
    assert_eq!(js.pam, "authselect:sssd with-fingerprint", "the retry recorded the failed attempt's profile as the computer's own");
    assert_eq!(selects(&fake).last().map(String::as_str), Some("authselect select sssd with-fingerprint --force"), "{:?}", selects(&fake));
    assert!(!fake.ran("authselect select minimal"), "{:?}", selects(&fake));
    assert!(!out.contains("warning"), "{out}");
}

/// The guard: lgp's own profile already selected and no earlier record (state.json
/// lost after a failed attempt): join records the profile as not known, and leave
/// selects the local profile and says which, and how to pick another.
#[test]
fn lgps_own_profile_is_never_recorded_as_the_computers() {
    let (_d, sys, fake) = joinable(ROCKY, Some("custom/lgp with-mkhomedir"));
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    let (js, out) = record_and_leave(&sys);
    assert_eq!(js.pam, "authselect:");
    assert_eq!(selects(&fake).last().map(String::as_str), Some("authselect select minimal --force"), "{:?}", selects(&fake));
    assert!(
        out.contains("warning: the authselect profile in use before join is not known")
            && out.contains("so leave selected `minimal` (local users only)")
            && out.contains("authselect select <profile> --force"),
        "{out}"
    );
}

/// Ubuntu (pam-auth-update): a failed attempt and a retry record and undo PAM as before.
#[test]
fn pam_auth_update_after_a_failed_attempt_and_a_retry() {
    let (_d, sys, fake) = joinable(UBUNTU, None);
    fail_then_retry(&sys, &fake);
    let joined = fake.commands().len();
    let (js, _) = record_and_leave(&sys);
    assert_eq!(js.pam, "debian");
    let enables = fake.commands().iter().filter(|c| c.starts_with("pam-auth-update --enable sss mkhomedir lgp")).count();
    assert_eq!(enables, 2, "{:?}", fake.commands());
    assert!(fake.commands()[joined..].iter().any(|c| c.starts_with("pam-auth-update --remove lgp")), "{:?}", fake.commands());
    assert!(selects(&fake).is_empty());
}
