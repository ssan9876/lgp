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
/// the preset and puts `sss` in nsswitch.conf; without sssd.conf neither is the
/// computer's own, and leave disables SSSD.
#[test]
fn rocky_sssd_enabled_by_the_preset_without_a_configuration_is_the_packages() {
    let nsswitch = |sys: &Sys| sys.write_file("/etc/nsswitch.conf", PACKAGE_NSSWITCH.as_bytes(), 0o644).unwrap();
    let (_d, sys, ran_, js) = install_failed_join_retry_leave(ROCKY, "dnf install", true, nsswitch, true, |_| ());
    assert!(!js.sssd_was_enabled, "{js:?}");
    assert_eq!(js.before, Some(Before::default()));
    assert!(ran(&ran_, "systemctl disable --now sssd"), "{:?}", ran_.leave);
    assert!(!ran(&ran_, "systemctl restart sssd"), "{:?}", ran_.leave);
    assert!(!sys.exists(OTHER_DOMAIN_CACHE));

    // Control: with sssd.conf, the preset's SSSD is the computer's own and stays.
    let own = move |sys: &Sys| {
        nsswitch(sys);
        own_sssd_conf(sys);
    };
    let (_d, sys, ran_, js) = install_failed_join_retry_leave(ROCKY, "dnf install", true, own, true, |_| ());
    assert!(js.sssd_was_enabled, "{js:?}");
    assert_eq!(js.before.unwrap().nsswitch_sss, PACKAGE_SSS);
    assert_eq!(ran_.leave.last().map(String::as_str), Some("systemctl restart sssd"), "{:?}", ran_.leave);
    assert!(sys.exists(OTHER_DOMAIN_CACHE));
}

/// join-before.json as the first attempt writes it: without a configuration
/// SSSD is not asked about and the package's `sss` is left out; files in conf.d
/// SSSD does not read (not `*.conf`, or hidden), and lgp's own drop-ins, are no
/// configuration. A retry
/// reads the file back, not the system.
#[test]
fn join_before_records_sssd_only_with_a_configuration() {
    for (family, profiles) in [(Family::Debian, vec!["mkhomedir".to_owned()]), (Family::RedHat, vec![])] {
        let (_d, sys, fake) = testing::sys();
        after_the_package(&sys);
        sys.write_file("/etc/pam.d/common-session", b"session\toptional\tpam_mkhomedir.so\n", 0o644).unwrap();
        sys.write_file("/etc/sssd/conf.d/README", b"drop-ins go here\n", 0o644).unwrap();
        sys.write_file("/etc/sssd/conf.d/.10-site.conf", b"[sssd]\n", 0o600).unwrap();
        // lgp's own drop-ins, which Local Group Policy can write before join.
        for own in [crate::cse::certs::NTAUTH_CONF, crate::cse::logon::FILE] {
            sys.write_file(own, b"[pam]\n", 0o600).unwrap();
        }
        // The fake's `systemctl is-enabled` succeeds: the install enabled SSSD.
        let before = before_first_attempt(&sys, family).unwrap();
        let pam_nss = Before { nsswitch_sss: vec![], pam_profiles: profiles.clone() };
        assert_eq!(before, BeforeJoin { pam_nss: pam_nss.clone(), sssd_was_enabled: false, keytab_existed: false }, "{family:?}");
        assert!(!fake.ran("systemctl is-enabled --quiet sssd"), "{family:?}: {:?}", fake.commands());
        let written: serde_json::Value = serde_json::from_slice(&sys.read_opt(PENDING_BEFORE).unwrap().unwrap()).unwrap();
        let expected = serde_json::json!({"format": 2, "nsswitch_sss": [], "pam_profiles": profiles, "sssd_was_enabled": false, "keytab_existed": false});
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
        assert_eq!(before_first_attempt(&sys, family).unwrap(), BeforeJoin { pam_nss, sssd_was_enabled: true, keytab_existed: false }, "{family:?}");
    }
}

/// Every drop-in lgp writes to /etc/sssd/conf.d/ carries [`LGP_DROP_IN_PREFIX`],
/// which [`sssd_set_up`] does not take for the computer's SSSD setup.
#[test]
fn lgps_sssd_drop_ins_carry_its_prefix() {
    for own in [crate::cse::certs::NTAUTH_CONF, crate::cse::logon::FILE] {
        let name = own.strip_prefix("/etc/sssd/conf.d/").unwrap_or_else(|| panic!("{own} is not in /etc/sssd/conf.d"));
        assert!(name.starts_with(LGP_DROP_IN_PREFIX) && name.ends_with(".conf"), "{own}");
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
#[test]
fn leave_after_a_failed_join_on_rocky_runs_no_pam_auth_update() {
    let (_d, _sys, left) = package_install_failed_join_leave(ROCKY, |_| (), |_| ());
    assert!(!left.iter().any(|c| c.starts_with("pam-auth-update")), "{left:?}");
    assert!(left.iter().any(|c| c == "systemctl disable --now sssd"), "{left:?}");
}
