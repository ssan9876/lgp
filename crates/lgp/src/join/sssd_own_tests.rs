//! REV-join-sssd-1 (issue #146): lgp's .deb and .rpm Depend on SSSD, and
//! installing them enables sssd.service (sssd-common's postinst on Debian and
//! Ubuntu, the preset on the RHEL family) and adds `sss` to NSS (and on Debian
//! and Ubuntu to PAM) before `lgp join` measures the computer (runs #742, #743).
//! SSSD counts as the computer's own only with a configuration from before the
//! first attempt: /etc/sssd/sssd.conf, or a `*.conf` drop-in in /etc/sssd/conf.d/.
use super::tests::{install_failed_join_retry_leave, join_args, joinable, own_sssd_conf, Ran, OTHER_DOMAIN_CACHE, ROCKY, UBUNTU};
use super::*;
use crate::sys::testing;

/// The databases libnss-sss put `sss` on in run #742 (Ubuntu 26.04).
const PACKAGE_SSS: [&str; 6] = ["passwd", "group", "shadow", "services", "netgroup", "automount"];
/// nsswitch.conf after the package install: `sss` on [`PACKAGE_SSS`].
const PACKAGE_NSSWITCH: &str = "passwd:         files systemd sss\ngroup:          files systemd sss\nshadow:         files systemd sss\n\
                                hosts:          files dns\nservices:       db files sss\nnetgroup:       nis sss\nautomount:      sss files\n";
/// common-auth after libpam-sss's install: pam-auth-update turned its profile on.
const PACKAGE_COMMON_AUTH: &str = "auth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 default=ignore]\tpam_sss.so use_first_pass\n\
                                   auth\trequisite\tpam_deny.so\nauth\trequired\tpam_permit.so\n";

/// What installing lgp's package left before `lgp join`: `sss` in NSS (and on
/// Debian and Ubuntu in PAM); SSSD enabled is the helper's `sssd_before`.
fn after_the_package(sys: &Sys) {
    sys.write_file("/etc/nsswitch.conf", PACKAGE_NSSWITCH.as_bytes(), 0o644).unwrap();
    sys.write_file("/etc/pam.d/common-auth", PACKAGE_COMMON_AUTH.as_bytes(), 0o644).unwrap();
}

/// Rocky 9.9's /etc/nsswitch.conf as glibc ships it, byte for byte (rockylinux:9,
/// glibc-2.34-290.el9_9; installing the SSSD packages changes nothing in it).
const ROCKY_9_NSSWITCH: &str = include_str!("fixtures/rocky-9.9-nsswitch.conf");
/// The databases [`ROCKY_9_NSSWITCH`] lists `sss` on.
const ROCKY_9_SSS: [&str; 5] = ["passwd", "group", "services", "netgroup", "automount"];

fn rocky_stock_nsswitch(sys: &Sys) {
    sys.write_file("/etc/nsswitch.conf", ROCKY_9_NSSWITCH.as_bytes(), 0o644).unwrap();
}

/// An admin's drop-in: SSSD configured through conf.d alone.
fn own_drop_in(sys: &Sys) {
    sys.write_file("/etc/sssd/conf.d/10-site.conf", b"[sssd]\ndomains = other.test\n", 0o600).unwrap();
}

/// The nsswitch.conf databases that list `sss`.
fn sss_databases(sys: &Sys) -> Vec<String> {
    let text = sys.read_string_opt("/etc/nsswitch.conf").unwrap().unwrap_or_default();
    text.lines().filter(|l| l.split_whitespace().skip(1).any(|w| w == "sss")).map(|l| l.split(':').next().unwrap().to_owned()).collect()
}

fn ran(ran: &Ran, c: &str) -> bool {
    ran.leave.iter().any(|x| x == c)
}

/// The issue's case on Ubuntu: SSSD enabled and `sss` in NSS and PAM by the
/// .deb's install, no sssd.conf. Join's record (through a failed attempt and
/// the retry) says none of it is the computer's own, and leave disables SSSD,
/// clears every domain's cache, takes `sss` out of every database and turns the
/// `sss` PAM profile off.
#[test]
fn ubuntu_sssd_without_a_configuration_is_the_packages_and_leave_removes_it() {
    let (_d, sys, ran_, js) = install_failed_join_retry_leave(UBUNTU, "apt-get install", true, after_the_package, true, |_| ());
    assert!(!js.sssd_was_enabled, "{js:?}");
    assert_eq!(js.before, Some(Before::default()), "the package's sss entries and profile recorded as the computer's own");
    assert!(ran(&ran_, "systemctl disable --now sssd"), "{:?}", ran_.leave);
    assert!(!ran(&ran_, "systemctl restart sssd"), "{:?}", ran_.leave);
    assert!(ran(&ran_, "pam-auth-update --remove lgp --disable sss mkhomedir"), "{:?}", ran_.leave);
    assert_eq!(sss_databases(&sys), Vec::<String>::new());
    assert!(!sys.exists(OTHER_DOMAIN_CACHE), "leave kept another domain's cache of an SSSD the computer did not use");
}

/// Controls: the same with the computer's own sssd.conf, or only a conf.d
/// drop-in, from before join: measured as before this fix, and leave keeps
/// SSSD, its `sss` entries and PAM profile, and the other domain's cache.
#[test]
fn ubuntu_sssd_with_sssd_conf_or_a_drop_in_is_the_computers_own_and_leave_keeps_it() {
    for (what, conf) in [("sssd.conf", own_sssd_conf as fn(&Sys)), ("conf.d drop-in", own_drop_in)] {
        let setup = move |sys: &Sys| {
            after_the_package(sys);
            conf(sys);
        };
        let (_d, sys, ran_, js) = install_failed_join_retry_leave(UBUNTU, "apt-get install", true, setup, true, |_| ());
        assert!(js.sssd_was_enabled, "{what}: {js:?}");
        let before = js.before.unwrap();
        assert_eq!(before.nsswitch_sss, PACKAGE_SSS, "{what}");
        assert_eq!(before.pam_profiles, ["sss"], "{what}");
        assert!(!ran(&ran_, "systemctl disable --now sssd"), "{what}: {:?}", ran_.leave);
        assert_eq!(ran_.leave.last().map(String::as_str), Some("systemctl restart sssd"), "{what}");
        assert!(ran(&ran_, "pam-auth-update --remove lgp --disable mkhomedir"), "{what}: {:?}", ran_.leave);
        assert_eq!(sss_databases(&sys), PACKAGE_SSS, "{what}");
        assert!(sys.exists(OTHER_DOMAIN_CACHE), "{what}: leave removed another domain's cache");
    }
}

/// The RHEL family (run #743, Rocky 9): the .rpm's install enables SSSD through
/// the preset; without sssd.conf that SSSD is not the computer's own, and leave
/// disables it. The install adds no `sss` to nsswitch.conf: glibc's own file
/// already has it (issue #168), it is the computer's own, and leave leaves the
/// file byte for byte (AC1).
#[test]
fn rocky_sssd_enabled_by_the_preset_without_a_configuration_is_the_packages() {
    let (_d, sys, ran_, js) = install_failed_join_retry_leave(ROCKY, "dnf install", true, rocky_stock_nsswitch, true, |_| ());
    assert!(!js.sssd_was_enabled, "{js:?}");
    assert_eq!(js.before, Some(Before { nsswitch_sss: ROCKY_9_SSS.map(String::from).to_vec(), pam_profiles: vec![] }));
    assert!(ran(&ran_, "systemctl disable --now sssd"), "{:?}", ran_.leave);
    assert!(!ran(&ran_, "systemctl restart sssd"), "{:?}", ran_.leave);
    assert!(!sys.exists(OTHER_DOMAIN_CACHE));
    assert_eq!(sys.read_string_opt("/etc/nsswitch.conf").unwrap().as_deref(), Some(ROCKY_9_NSSWITCH));

    // Control: with sssd.conf, the preset's SSSD is the computer's own and stays.
    let own = |sys: &Sys| {
        rocky_stock_nsswitch(sys);
        own_sssd_conf(sys);
    };
    let (_d, sys, ran_, js) = install_failed_join_retry_leave(ROCKY, "dnf install", true, own, true, |_| ());
    assert!(js.sssd_was_enabled, "{js:?}");
    assert_eq!(js.before.unwrap().nsswitch_sss, ROCKY_9_SSS);
    assert_eq!(ran_.leave.last().map(String::as_str), Some("systemctl restart sssd"), "{:?}", ran_.leave);
    assert!(sys.exists(OTHER_DOMAIN_CACHE));
}

/// join-before.json as the first attempt writes it: without a configuration
/// SSSD is not asked about and the `sss` the family's packages add is left out
/// (on Debian; the RHEL family's packages add none, issue #168); files in conf.d
/// SSSD does not read (not `*.conf`, hidden, or a folder), and lgp's own
/// drop-ins, are no configuration. A retry reads the file back, not the system.
#[test]
fn join_before_records_sssd_only_with_a_configuration() {
    for (family, profiles) in [(Family::Debian, vec!["mkhomedir".to_owned()]), (Family::RedHat, vec![])] {
        let (_d, sys, fake) = testing::sys();
        after_the_package(&sys);
        sys.write_file("/etc/pam.d/common-session", b"session\toptional\tpam_mkhomedir.so\n", 0o644).unwrap();
        sys.write_file("/etc/sssd/conf.d/README", b"drop-ins go here\n", 0o644).unwrap();
        sys.write_file("/etc/sssd/conf.d/.10-site.conf", b"[sssd]\n", 0o600).unwrap();
        std::fs::create_dir_all(sys.path("/etc/sssd/conf.d/20-folder.conf")).unwrap();
        // lgp's own drop-ins, which Local Group Policy can write before join.
        for own in [crate::cse::certs::NTAUTH_CONF, crate::cse::logon::FILE] {
            sys.write_file(own, b"[pam]\n", 0o600).unwrap();
        }
        // The fake's `systemctl is-enabled` succeeds: the install enabled SSSD.
        let before = before_first_attempt(&sys, family).unwrap();
        let own_sss: Vec<String> = if family == Family::Debian { vec![] } else { PACKAGE_SSS.map(String::from).to_vec() };
        let pam_nss = Before { nsswitch_sss: own_sss.clone(), pam_profiles: profiles.clone() };
        assert_eq!(before, BeforeJoin { pam_nss: pam_nss.clone(), sssd_was_enabled: false, keytab_existed: false, ..Default::default() }, "{family:?}");
        assert!(!fake.ran("systemctl is-enabled --quiet sssd"), "{family:?}: {:?}", fake.commands());
        let written: serde_json::Value = serde_json::from_slice(&sys.read_opt(PENDING_BEFORE).unwrap().unwrap()).unwrap();
        let expected = serde_json::json!({"format": 2, "nsswitch_sss": own_sss, "pam_profiles": profiles, "sssd_was_enabled": false, "keytab_existed": false});
        assert_eq!(written, expected, "{family:?}");

        // The failed attempt wrote join's sssd.conf: the retry keeps the record.
        own_sssd_conf(&sys);
        assert_eq!(before_first_attempt(&sys, family).unwrap(), before, "{family:?}");

        // A fresh first attempt with the configuration measures SSSD and the package's entries.
        sys.remove_file(PENDING_BEFORE).unwrap();
        let mut own = profiles.clone();
        if family == Family::Debian {
            own.insert(0, "sss".into());
        }
        let pam_nss = Before { nsswitch_sss: PACKAGE_SSS.map(String::from).to_vec(), pam_profiles: own };
        assert_eq!(
            before_first_attempt(&sys, family).unwrap(),
            BeforeJoin { pam_nss, sssd_was_enabled: true, keytab_existed: false, ..Default::default() },
            "{family:?}"
        );
    }
}

/// AC4 (issue #168): SSSD is set up when a file SSSD reads
/// ([`sssd_config::config_files`]) other than lgp's own is there, each alone.
#[test]
fn ac4_sssd_set_up_by_the_files_sssd_reads() {
    for (file, set_up) in [
        ("/etc/sssd/sssd.conf", true),
        ("/etc/sssd/conf.d/50-site.conf", true),
        ("/etc/sssd/conf.d/.50-site.conf", false),
        ("/etc/sssd/conf.d/90-lgp-logon.conf", false),
        ("/etc/sssd/conf.d/50-site.conf.rpmnew", false),
    ] {
        let (_d, sys, _fake) = testing::sys();
        sys.write_file(file, b"[sssd]\n", 0o600).unwrap();
        assert_eq!(sssd_set_up(&sys, &State::default()).unwrap(), set_up, "{file}");
    }
    let (_d, sys, fake) = testing::sys();
    std::fs::create_dir_all(sys.path("/etc/sssd/conf.d/50-folder.conf")).unwrap();
    assert!(!sssd_set_up(&sys, &State::default()).unwrap(), "a folder named *.conf");
    // A drop-in SSSD 2.9 skips for its mode is no configuration there; SSSD 2.12 reads it.
    sys.write_file("/etc/sssd/conf.d/50-site.conf", b"[sssd]\n", 0o644).unwrap();
    fake.respond("sssd --version", 0, "2.9.9\n");
    assert!(!sssd_set_up(&sys, &State::default()).unwrap(), "a drop-in SSSD 2.9 skips");
    fake.respond("sssd --version", 0, "2.12.0\n");
    assert!(sssd_set_up(&sys, &State::default()).unwrap(), "a drop-in SSSD 2.12 reads");
}

/// Every drop-in lgp writes to /etc/sssd/conf.d/ carries [`crate::sssd_config::LGP_DROP_IN_PREFIX`],
/// which [`sssd_set_up`] does not take for the computer's SSSD setup.
#[test]
fn lgps_sssd_drop_ins_carry_its_prefix() {
    for own in [crate::cse::certs::NTAUTH_CONF, crate::cse::logon::FILE] {
        let name = own.strip_prefix("/etc/sssd/conf.d/").unwrap_or_else(|| panic!("{own} is not in /etc/sssd/conf.d"));
        assert!(name.starts_with(crate::sssd_config::LGP_DROP_IN_PREFIX) && name.ends_with(".conf"), "{own}");
    }
}

/// The review's probe (REV-join-sssd-1): a join on `os_release` after lgp's
/// package install (and `setup`) fails at `adcli join` (a wrong password), so
/// it records no PAM setup of its own; `before_leave` runs, then `lgp leave`
/// undoes the failed join.
/// Returns the commands leave ran.
fn package_install_failed_join_leave(os_release: &str, setup: fn(&Sys), before_leave: impl Fn(&Sys)) -> (tempfile::TempDir, Sys, Vec<String>) {
    let (d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    sys.write_file("/etc/os-release", os_release.as_bytes(), 0o644).unwrap();
    after_the_package(&sys);
    setup(&sys);
    // Only a successful join enables it (the fake's default answer is "enabled").
    fake.respond("systemctl is-enabled --quiet lgp.service", 1, "");
    fake.respond("adcli join", 1, "! Couldn't authenticate as: Administrator@CORP.EXAMPLE.COM");
    let err = format!("{:#}", join(&sys, &join_args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("adcli could not join the domain"), "{err}");
    let js: JoinState = State::load(&sys).unwrap().cse_get(OWNER).unwrap();
    assert!(js.pam.is_empty(), "{js:?}");
    before_leave(&sys);
    let joined = fake.commands().len();
    let revert = LeaveArgs { user: None, password_stdin: false, keep_policy: false };
    leave(&sys, &revert, &mut std::io::sink()).unwrap();
    let left = fake.commands().split_off(joined);
    (d, sys, left)
}

/// On Ubuntu, leave after that failed join turns off the `sss` PAM profile the
/// package install turned on, as it takes `sss` out of NSS and disables SSSD.
#[test]
fn leave_after_a_failed_join_turns_off_the_packages_sss_pam_profile_on_ubuntu() {
    let (_d, sys, left) = package_install_failed_join_leave(UBUNTU, |_| (), |_| ());
    assert!(left.iter().any(|c| c == "pam-auth-update --disable sss"), "{left:?}");
    assert!(left.iter().any(|c| c == "systemctl disable --now sssd"), "{left:?}");
    assert_eq!(sss_databases(&sys), Vec::<String>::new());

    // An admin turned mkhomedir on after the failed attempt: leave keeps it.
    let admins_mkhomedir = |sys: &Sys| sys.write_file("/etc/pam.d/common-session", b"session\toptional\tpam_mkhomedir.so\n", 0o644).unwrap();
    let (_d, _sys, left) = package_install_failed_join_leave(UBUNTU, |_| (), admins_mkhomedir);
    assert!(left.iter().any(|c| c == "pam-auth-update --disable sss"), "{left:?}");
    assert!(!left.iter().any(|c| c.contains("mkhomedir")), "{left:?}");

    // Control: with the computer's own sssd.conf, its `sss` profile stays.
    let (_d, sys, left) = package_install_failed_join_leave(UBUNTU, own_sssd_conf, |_| ());
    assert!(!left.iter().any(|c| c.starts_with("pam-auth-update --disable")), "{left:?}");
    assert_eq!(sss_databases(&sys), PACKAGE_SSS);
}

/// On Rocky the same leave runs no pam-auth-update (PAM is authselect's, and
/// the failed join selected nothing), and still disables SSSD.
/// AC1 (issue #168, the reproducer's scenario): glibc's stock nsswitch.conf,
/// with `sss` on five databases, is left byte for byte.
#[test]
fn leave_after_a_failed_join_on_rocky_runs_no_pam_auth_update() {
    let (_d, sys, left) = package_install_failed_join_leave(ROCKY, rocky_stock_nsswitch, |_| ());
    assert!(!left.iter().any(|c| c.starts_with("pam-auth-update")), "{left:?}");
    assert!(left.iter().any(|c| c == "systemctl disable --now sssd"), "{left:?}");
    assert_eq!(sys.read_string_opt("/etc/nsswitch.conf").unwrap().as_deref(), Some(ROCKY_9_NSSWITCH));
}

/// AC2 (issue #168): on Ubuntu without a configuration, leave after a failed
/// join still removes the `sss` libnss-sss added and turns off the `sss` PAM
/// profile, but keeps `sss` on a database libnss-sss does not add (sudoers).
#[test]
fn ac2_ubuntu_leave_keeps_sss_on_a_database_the_package_does_not_add() {
    let sudoers = |sys: &Sys| {
        let text = format!("{PACKAGE_NSSWITCH}sudoers:        files sss\n");
        sys.write_file("/etc/nsswitch.conf", text.as_bytes(), 0o644).unwrap();
    };
    let (_d, sys, left) = package_install_failed_join_leave(UBUNTU, sudoers, |_| ());
    assert!(left.iter().any(|c| c == "pam-auth-update --disable sss"), "{left:?}");
    assert!(left.iter().any(|c| c == "systemctl disable --now sssd"), "{left:?}");
    assert_eq!(sss_databases(&sys), ["sudoers"]);
}

/// A join-before.json an older lgp's failed attempt wrote at format 1.
fn format_1_record(sys: &Sys) {
    sys.write_file(PENDING_BEFORE, include_bytes!("../../tests/fixtures/state/join-before-format1.json"), 0o600).unwrap();
}

/// AC3 (issue #168): a format-1 join-before.json, SSSD enabled (the fake's
/// default) and no configuration, migrates to `sssd_was_enabled: false`, and
/// leave after the failed join disables SSSD. With sssd.conf it migrates to
/// `true`, and leave keeps SSSD.
#[test]
fn ac3_a_format_1_record_migrates_sssd_by_its_configuration() {
    for (configured, setup) in [
        (false, format_1_record as fn(&Sys)),
        (true, |sys: &Sys| {
            format_1_record(sys);
            own_sssd_conf(sys);
        }),
    ] {
        let (_d, sys, _fake) = testing::sys();
        setup(&sys);
        assert_eq!(before_first_attempt(&sys, Family::Debian).unwrap().sssd_was_enabled, configured);
        let written: serde_json::Value = serde_json::from_slice(&sys.read_opt(PENDING_BEFORE).unwrap().unwrap()).unwrap();
        assert_eq!((written["format"].as_u64(), written["sssd_was_enabled"].as_bool()), (Some(2), Some(configured)), "{written}");

        let (_d, _sys, left) = package_install_failed_join_leave(UBUNTU, setup, |_| ());
        assert_eq!(left.iter().any(|c| c == "systemctl disable --now sssd"), !configured, "configured: {configured}: {left:?}");
    }
}

/// What 0.1.0-alpha.8 left in join-before.json on Ubuntu when its join failed
/// before saving join's record (issue #183, from the blind review of #178): the
/// .deb's install had put `sss` on six databases and turned on the `sss` PAM
/// profile, with no sssd.conf, and alpha.8 wrote no `format` (format 0).
const ALPHA8_UBUNTU_RECORD: &str = r#"{"nsswitch_sss":["passwd","group","shadow","services","netgroup","automount"],"pam_profiles":["sss"]}"#;

fn alpha8_ubuntu_record(sys: &Sys) {
    sys.write_file(PENDING_BEFORE, ALPHA8_UBUNTU_RECORD.as_bytes(), 0o600).unwrap();
}

fn alpha8_ubuntu_record_with_sssd_conf(sys: &Sys) {
    alpha8_ubuntu_record(sys);
    own_sssd_conf(sys);
}

/// AC1, AC2 (issue #183): an alpha.8 record migrates as a new record is
/// measured. Without an SSSD configuration the packages' `sss` entries and PAM
/// profile are dropped along with SSSD, and leave after the failed retry
/// removes all three; with sssd.conf the record keeps what it measured, and
/// leave keeps all three. Reading the record ([`earlier_attempt`]) changes
/// nothing; join's first change ([`record_first_attempt`]) writes it at format 2.
#[test]
fn an_alpha8_record_migrates_the_packages_sss_by_the_configuration() {
    for configured in [false, true] {
        let (_d, sys, _fake) = testing::sys();
        if configured {
            alpha8_ubuntu_record_with_sssd_conf(&sys);
        } else {
            alpha8_ubuntu_record(&sys);
        }
        let earlier = earlier_attempt(&sys, Family::Debian).unwrap();
        assert_eq!(sys.read_string_opt(PENDING_BEFORE).unwrap().as_deref(), Some(ALPHA8_UBUNTU_RECORD), "configured: {configured}");
        let before = record_first_attempt(&sys, Family::Debian, earlier).unwrap();
        let (sss, profiles): (Vec<String>, Vec<String>) =
            if configured { (PACKAGE_SSS.map(String::from).to_vec(), vec!["sss".into()]) } else { (vec![], vec![]) };
        let pam_nss = Before { nsswitch_sss: sss.clone(), pam_profiles: profiles.clone() };
        assert_eq!(before, BeforeJoin { pam_nss, sssd_was_enabled: configured, keytab_existed: false, ..Default::default() }, "configured: {configured}");
        let written: serde_json::Value = serde_json::from_slice(&sys.read_opt(PENDING_BEFORE).unwrap().unwrap()).unwrap();
        let expected = serde_json::json!({"format": 2, "nsswitch_sss": sss, "pam_profiles": profiles, "sssd_was_enabled": configured, "keytab_existed": false});
        assert_eq!(written, expected, "configured: {configured}");
    }

    let (_d, sys, left) = package_install_failed_join_leave(UBUNTU, alpha8_ubuntu_record, |_| ());
    assert!(left.iter().any(|c| c == "systemctl disable --now sssd"), "{left:?}");
    assert!(left.iter().any(|c| c == "pam-auth-update --disable sss"), "{left:?}");
    assert_eq!(sss_databases(&sys), Vec::<String>::new());

    let (_d, sys, left) = package_install_failed_join_leave(UBUNTU, alpha8_ubuntu_record_with_sssd_conf, |_| ());
    assert!(!left.iter().any(|c| c.starts_with("systemctl disable --now sssd")), "{left:?}");
    assert!(!left.iter().any(|c| c.starts_with("pam-auth-update --disable")), "{left:?}");
    assert_eq!(sss_databases(&sys), PACKAGE_SSS);
}

/// AC3 (issue #183): on Rocky the SSSD packages add nothing to NSS, so an
/// alpha.8 record of glibc's own `sss` lines migrates with them, and leave
/// after the failed retry disables SSSD and keeps nsswitch.conf byte for byte.
#[test]
fn an_alpha8_record_on_rocky_keeps_glibcs_sss() {
    fn rocky_record(sys: &Sys) {
        rocky_stock_nsswitch(sys);
        sys.write_file(PENDING_BEFORE, br#"{"nsswitch_sss":["passwd","group","services","netgroup","automount"],"pam_profiles":[]}"#, 0o600).unwrap();
    }
    let (_d, sys, _fake) = testing::sys();
    rocky_record(&sys);
    let before = before_first_attempt(&sys, Family::RedHat).unwrap();
    assert_eq!(before.pam_nss.nsswitch_sss, ROCKY_9_SSS);
    assert!(!before.sssd_was_enabled);

    let (_d, sys, left) = package_install_failed_join_leave(ROCKY, rocky_record, |_| ());
    assert!(left.iter().any(|c| c == "systemctl disable --now sssd"), "{left:?}");
    assert_eq!(sys.read_string_opt("/etc/nsswitch.conf").unwrap().as_deref(), Some(ROCKY_9_NSSWITCH));
}
