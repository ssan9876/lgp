//! What a retry, or a join run again after lgp.toml was lost, takes for the
//! computer's own, and what join refuses first: issues #147, #148, #149, #201 and #204.
use super::tests::{join_args, joinable, own_sssd_conf, ROCKY, UBUNTU};
use super::*;
use crate::sys::testing::{install, FakeRunner};

const REVERT: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: false };

fn put(sys: &Sys, path: &str, text: &str) {
    sys.write_file(path, text.as_bytes(), 0o644).unwrap();
}

/// A computer of `os_release` without SSSD, where `tool` turns pam_sss and
/// pam_mkhomedir on in the common-* files as the real one does.
fn without_sssd(os_release: &str, tool: &'static str) -> (tempfile::TempDir, Sys, FakeRunner) {
    let (d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    put(&sys, "/etc/os-release", os_release);
    install(&sys, tool.split(' ').next().unwrap());
    put(&sys, "/etc/pam.d/common-auth", "auth required pam_unix.so\n");
    put(&sys, "/etc/pam.d/common-session", "session required pam_unix.so\n");
    put(&sys, "/etc/nsswitch.conf", "passwd: files\ngroup: files\nshadow: files\n");
    let (auth, session) = (sys.path("/etc/pam.d/common-auth"), sys.path("/etc/pam.d/common-session"));
    fake.on_run(tool, move || {
        std::fs::write(&auth, "auth required pam_unix.so\nauth sufficient pam_sss.so\n").unwrap();
        std::fs::write(&session, "session required pam_unix.so\nsession optional pam_mkhomedir.so\n").unwrap();
    });
    (d, sys, fake)
}

/// #149: lgp.toml of a joined computer is gone, and leave's refusal says to run
/// `lgp join <domain>` again, then `lgp leave`. The second join, also when it
/// fails once first, keeps the first one's record of the computer: leave takes
/// SSSD and mkhomedir out of PAM, `sss` out of NSS, and disables SSSD.
#[test]
fn joining_again_without_lgp_toml_keeps_the_record_of_the_computer() {
    let suse = "ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n";
    for (os_release, tool, undo) in [
        (UBUNTU, "pam-auth-update --enable", "pam-auth-update --remove lgp --disable sss mkhomedir"),
        (suse, "pam-config -a", "pam-config -d --sss --mkhomedir"),
    ] {
        for fails_first in [false, true] {
            let (_d, sys, fake) = without_sssd(os_release, tool);
            join(&sys, &join_args(), &mut std::io::sink()).unwrap();
            sys.remove_file(crate::config::CONFIG_PATH).unwrap();
            let refused = format!("{:#}", leave(&sys, &REVERT, &mut std::io::sink()).unwrap_err());
            assert!(refused.contains("or run `lgp join <domain>` again, then `lgp leave`"), "{refused}");
            if fails_first {
                fake.respond("adcli info", 1, "");
                join(&sys, &join_args(), &mut std::io::sink()).unwrap_err();
                fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
            }
            join(&sys, &join_args(), &mut std::io::sink()).unwrap();
            leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
            assert!(fake.ran(undo), "{tool}, fails first: {fails_first}: {:?}", fake.commands());
            assert!(fake.ran("systemctl disable --now sssd"), "{:?}", fake.commands());
            assert_eq!(sys.read_string_opt("/etc/nsswitch.conf").unwrap().unwrap(), "passwd: files\ngroup: files\nshadow: files\n");
        }
    }
}

/// #147: a join-before.json that is JSON but no object stops join before it
/// changes anything, with the file kept: an array made join panic (exit 101), and
/// `null` read as a record.
#[test]
fn a_join_before_that_is_no_json_object_is_refused() {
    for text in ["null", "[]", "\"x\"", "3", "true"] {
        let (_d, sys, fake) = joinable();
        put(&sys, PENDING_BEFORE, text);
        let err = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
        assert_eq!(err, "corrupt /var/lib/lgp/join-before.json: it does not hold a JSON object", "{text}");
        assert_eq!(sys.read_string_opt(PENDING_BEFORE).unwrap().as_deref(), Some(text));
        assert!(!fake.ran("adcli join"), "{text}");
    }
}

/// #148: after a failed attempt the admin selected another authselect profile: the
/// retry records that one, and leave selects it again.
#[test]
fn a_profile_the_admin_selected_before_the_retry_is_the_computers() {
    let (_d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    put(&sys, "/etc/os-release", ROCKY);
    install(&sys, "authselect");
    fake.respond("authselect list", 0, "- minimal\t Local users only\n- sssd\t Enable SSSD\n- winbind\t Enable winbind\n- custom/lgp\t Enable SSSD\n");
    fake.respond("authselect current", 0, "sssd with-fingerprint\n");
    let f = fake.clone();
    fake.on_run("authselect select custom/lgp", move || f.respond("authselect current", 0, "custom/lgp with-mkhomedir\n"));
    fake.respond("systemctl restart sssd", 1, "");
    join(&sys, &join_args(), &mut std::io::sink()).unwrap_err();
    fake.respond("systemctl restart sssd", 0, "");
    fake.respond("authselect current", 0, "winbind with-mkhomedir\n");
    join(&sys, &join_args(), &mut std::io::sink()).unwrap();
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    let last = fake.commands().into_iter().rfind(|c| c.starts_with("authselect select"));
    assert_eq!(last.as_deref(), Some("authselect select winbind with-mkhomedir --force"));
}

/// What 0.1.0-alpha.8 left on Ubuntu when its join failed restarting SSSD: its
/// join-before.json (no format, the packages' `sss` as the computer's), join's
/// sssd.conf, and in state.json that file and a record that took the SSSD its
/// package install enabled for the computer's own.
fn failed_alpha8_join(sys: &Sys, own_conf: bool, state_saved: bool) {
    put(sys, "/etc/os-release", UBUNTU);
    put(sys, "/etc/nsswitch.conf", "passwd: files sss\ngroup: files sss\nshadow: files sss\n");
    put(sys, "/etc/pam.d/common-auth", "auth sufficient pam_sss.so\n");
    put(sys, PENDING_BEFORE, r#"{"nsswitch_sss":["passwd","group","shadow"],"pam_profiles":["sss"]}"#);
    if own_conf {
        own_sssd_conf(sys);
    }
    let conf = DesiredFile::new("/etc/sssd/sssd.conf", sssd_conf("corp.example.com", "CORP.EXAMPLE.COM", "lgp-ubu24.corp.example.com", false), 0o600);
    let mut st = State::default();
    state::sync_files(sys, &mut st, OWNER, &[conf], &mut Vec::new(), None).unwrap();
    if state_saved {
        save_record(sys, &mut st, &JoinState { sssd_was_enabled: true, ..Default::default() }).unwrap();
    }
}

/// #201: the sssd.conf that failed join wrote is not the computer's SSSD
/// configuration: leave after the retry disables SSSD and takes it out of PAM and
/// NSS. One the computer had before (join's record has its backup) still is.
#[test]
fn an_sssd_conf_an_alpha8_join_wrote_is_not_the_computers() {
    for (own_conf, state_saved) in [(false, true), (false, false), (true, true)] {
        let (_d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        failed_alpha8_join(&sys, own_conf, state_saved);
        join(&sys, &join_args(), &mut std::io::sink()).unwrap();
        let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
        let before = js.before.clone().unwrap();
        let what = format!("own sssd.conf: {own_conf}, state saved: {state_saved}: {js:?}");
        assert_eq!(js.sssd_was_enabled, own_conf, "{what}");
        assert_eq!((before.nsswitch_sss.is_empty(), before.pam_profiles.is_empty()), (!own_conf, !own_conf), "{what}");
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(fake.ran("systemctl disable --now sssd"), !own_conf, "{what}");
        assert_eq!(fake.ran("pam-auth-update --remove lgp --disable sss mkhomedir"), !own_conf, "{what}");
    }
}

/// #204: an empty domain name is refused before anything is asked or changed.
#[test]
fn an_empty_domain_is_refused_first() {
    for domain in ["", "  ", "."] {
        let (_d, sys, fake) = joinable();
        READ_PASSWORD.with(|read| *read.borrow_mut() = Some(Box::new(|| panic!("asked for the password"))));
        let err = format!("{:#}", join(&sys, &JoinArgs { domain: domain.into(), ..join_args() }, &mut std::io::sink()).unwrap_err());
        READ_PASSWORD.with(|read| *read.borrow_mut() = None);
        assert_eq!(err, "the domain name is empty: run `lgp join <domain>` with its DNS name, such as corp.example.com");
        assert!(fake.commands().is_empty() && !sys.exists(PENDING_BEFORE));
    }
}
