//! AppArmor and SELinux mode, against a fake root with a fake selinuxfs
//! (`/sys/fs/selinux/enforce`) and AppArmor sysfs (`/sys/module/apparmor/parameters/enabled`).
//! Each test names the acceptance criterion (AC1..AC7) of parity-mac-mode it covers.

use super::*;
use crate::cse::testing::{Harness, Val};
use crate::cse::CseStatus;
use crate::distro::Distro;
use crate::sys::testing::install;

/// Rocky 9's /etc/selinux/config, shortened.
const ROCKY_CONFIG: &str = "# This file controls the state of SELinux on the system.\n\
# SELINUX= can take one of these three values:\n\
#     enforcing - SELinux security policy is enforced.\n\
#     permissive - SELinux prints warnings instead of enforcing.\n\
#     disabled - No SELinux policy is loaded.\n\
SELINUX=enforcing\n\
# SELINUXTYPE= can take one of these three values:\n\
#     targeted - Targeted processes are protected,\n\
SELINUXTYPE=targeted\n";

const CUPSD: &str = "usr.sbin.cupsd";
const RSYSLOGD: &str = "usr.sbin.rsyslogd";

/// A Rocky 9 machine running SELinux in `enforcing` mode with `config`; `setenforce`
/// changes the fake selinuxfs as the real one would.
fn rocky(enforcing: bool, config: &str) -> Harness {
    let mut h = Harness::new();
    h.distro = Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"");
    h.put(SELINUX_ENFORCE, if enforcing { "1" } else { "0" });
    h.put(SELINUX_CONFIG, config);
    for (cmd, v) in [("setenforce 1", "1"), ("setenforce 0", "0")] {
        let p = h.sys.path(SELINUX_ENFORCE);
        h.fake.on_run(cmd, move || std::fs::write(&p, v).unwrap());
    }
    h
}

/// An Ubuntu 24.04 machine running AppArmor, with the cupsd and rsyslogd profiles.
fn ubuntu() -> Harness {
    let h = Harness::new();
    h.put(APPARMOR_ENABLED, "Y\n");
    install(&h.sys, "apparmor_parser");
    for p in [CUPSD, RSYSLOGD] {
        h.put(&format!("{APPARMOR_DIR}/{p}"), "profile x {}\n");
    }
    std::fs::create_dir_all(h.sys.path(FORCE_COMPLAIN_DIR)).unwrap();
    h
}

fn permissive(h: &mut Harness) {
    h.enable("SelinuxMode", &[("Mode", Val::Str("permissive"))]);
}

fn link(h: &Harness, name: &str) -> Option<std::path::PathBuf> {
    std::fs::read_link(h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{name}"))).ok()
}

fn state(h: &Harness) -> MacState {
    h.state.cse_get(ID)
}

fn count(h: &Harness, cmd: &str) -> usize {
    h.fake.commands().iter().filter(|c| *c == cmd).count()
}

// ------------------------------------------------------------------- SELinux

/// AC1: Permissive on an enforcing system runs `setenforce 0` and sets
/// SELINUX=permissive; unset restores the file byte for byte and runs `setenforce 1`.
#[test]
fn ac1_selinux_permissive_applies_and_unset_restores_the_file_byte_for_byte() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0"]);
    let conf = h.file(SELINUX_CONFIG).unwrap();
    assert_eq!(conf, ROCKY_CONFIG.replace("SELINUX=enforcing\n", &format!("{SELINUX_MARK}\nSELINUX=permissive\n")));
    assert!(r.changes.iter().any(|c| c.contains("SELinux mode: enforcing -> permissive")), "{:?}", r.changes);
    assert!(r.changes.iter().any(|c| c.contains("SELINUX=permissive (was SELINUX=enforcing)")), "{:?}", r.changes);
    assert_eq!(state(&h).selinux.unwrap().line.as_deref(), Some("SELINUX=enforcing"));

    // The next refresh finds it as it should be.
    let r = h.run(&MacMode);
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    assert_eq!(count(&h, "setenforce 0"), 1);

    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert!(h.fake.ran("setenforce 1"));
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert!(r.changes.iter().any(|c| c.contains("SELinux mode: permissive -> enforcing")), "{:?}", r.changes);
    assert_eq!(state(&h), MacState::default());
}

/// AC1: files that are not shaped like the stock one come back byte for byte too:
/// CRLF line ends, no final newline, a line libselinux skips, blanks after `=`, no
/// SELINUX= line at all.
#[test]
fn ac1_unusual_config_files_come_back_byte_for_byte() {
    for config in [
        "SELINUX=enforcing\r\nSELINUXTYPE=targeted\r\n",
        "SELINUXTYPE=targeted\nSELINUX=Enforcing",
        "SELINUX=\"enforcing\"\nSELINUX= enforcing # set by hand\nSELINUXTYPE=targeted\n",
        "SELINUXTYPE=targeted\n",
        "",
    ] {
        let mut h = rocky(true, config);
        permissive(&mut h);
        let r = h.run(&MacMode);
        assert_eq!(r.status, CseStatus::Ok, "{config:?}: {r:?}");
        let conf = h.file(SELINUX_CONFIG).unwrap();
        let line = selinux_line(&conf).map(|r| conf[r].to_owned());
        assert_eq!(line.as_deref(), Some("SELINUX=permissive"), "{config:?} became {conf:?}");
        h.clear();
        h.run(&MacMode);
        assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
        assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1", "{config:?}");
    }
}

/// AC1: a revert goes to the mode the original line names, also when SELinux ran
/// otherwise; Enforcing on a permissive system goes back to permissive.
#[test]
fn ac1_selinux_enforcing_on_a_permissive_system_and_back() {
    let config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive");
    let mut h = rocky(false, &config);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert!(h.file(SELINUX_CONFIG).unwrap().contains(&format!("{SELINUX_MARK}\nSELINUX=enforcing\n")));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
}

/// AC1: the policy asks for the mode the file already names: nothing to record, and
/// only the running mode changes.
#[test]
fn ac1_selinux_mode_the_file_already_names_is_not_recorded() {
    let mut h = rocky(false, ROCKY_CONFIG);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert_eq!(state(&h), MacState::default());
}

/// AC1: a SELINUX= line someone changed after lgp set it is theirs: the revert takes
/// out only lgp's mark, and SELinux goes to the mode that line names.
#[test]
fn ac1_a_line_changed_since_stays() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    let edited = h.file(SELINUX_CONFIG).unwrap().replace("SELINUX=permissive", "SELINUX=permissive # until the app is fixed");
    h.put(SELINUX_CONFIG, &edited);
    h.clear();
    let r = h.run(&MacMode);
    assert!(r.warnings.iter().any(|w| w.contains("changed since lgp set it")), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive # until the app is fixed"));
    assert!(!h.fake.ran("setenforce 1"));
    assert_eq!(state(&h), MacState::default());
}

/// AC1: a failed setenforce changes nothing: the file and the record stay as they were.
#[test]
fn ac1_failed_setenforce_changes_nothing() {
    let mut h = rocky(true, ROCKY_CONFIG);
    h.fake.respond("setenforce", 1, "");
    permissive(&mut h);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error);
    assert!(r.detail.unwrap().contains("`setenforce 0` failed"));
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(state(&h), MacState::default());
}

/// AC2: SELinux disabled (no selinuxfs, SELINUX=disabled) or absent (Ubuntu): a
/// warning, and nothing changes.
#[test]
fn ac2_selinux_disabled_or_absent_warns_and_changes_nothing() {
    let disabled = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=disabled");
    let mut rocky_disabled = rocky(true, &disabled);
    std::fs::remove_file(rocky_disabled.sys.path(SELINUX_ENFORCE)).unwrap();
    // Running, but set to be disabled at the next boot: lgp does not touch it either.
    let mut pending = rocky(true, &disabled);
    let mut ubuntu = Harness::new();
    for h in [&mut rocky_disabled, &mut pending, &mut ubuntu] {
        let before = h.file(SELINUX_CONFIG);
        permissive(h);
        let r = h.run(&MacMode);
        assert_eq!(r.status, CseStatus::Ok, "{r:?}");
        assert_eq!(r.warnings, ["SELinux is disabled; enabling it needs a relabel and reboot, which lgp does not do"], "{r:?}");
        assert!(r.changes.is_empty() && h.fake.commands().is_empty(), "{r:?}");
        assert_eq!(h.file(SELINUX_CONFIG), before);
        assert_eq!(state(h), MacState::default());
    }
}

/// AC2: lgp never writes SELINUX=disabled, even from a record that says to.
#[test]
fn ac2_never_writes_selinux_disabled() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    let applied = h.file(SELINUX_CONFIG).unwrap();
    let mut st = state(&h);
    st.selinux.as_mut().unwrap().line = Some("SELINUX=disabled".into());
    h.state.cse_set(ID, &st);
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error);
    assert!(r.detail.unwrap().contains("refusing to write SELINUX=disabled"));
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), applied);
    assert_eq!(state(&h), st, "the record stays for the next try");
}

#[test]
fn ac2_unknown_mode_changes_nothing() {
    let mut h = rocky(true, ROCKY_CONFIG);
    h.enable("SelinuxMode", &[("Mode", Val::Str("disabled"))]);
    let r = h.run(&MacMode);
    assert!(r.warnings[0].contains("unknown mode \"disabled\""), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert!(h.fake.commands().is_empty());
}

// ------------------------------------------------------------------ AppArmor

/// AC3: [usr.sbin.cupsd] creates the force-complain symlink and reloads that profile
/// with -C; taking it off the list deletes the symlink and reloads it without -C.
#[test]
fn ac3_complain_profile_applies_and_leaves_the_list() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(link(&h, CUPSD).unwrap(), std::path::Path::new("/etc/apparmor.d/usr.sbin.cupsd"));
    assert_eq!(h.fake.commands(), ["apparmor_parser -r -C /etc/apparmor.d/usr.sbin.cupsd"]);
    assert!(r.changes[0].contains("usr.sbin.cupsd: complain mode"), "{:?}", r.changes);
    assert_eq!(state(&h).complain, [CUPSD]);

    // The next refresh finds it as it should be.
    assert!(h.run(&MacMode).changes.is_empty());
    assert_eq!(h.fake.commands().len(), 1);

    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[RSYSLOGD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(link(&h, CUPSD).is_none());
    assert!(link(&h, RSYSLOGD).is_some());
    let cmds = h.fake.commands();
    assert_eq!(cmds[1..], ["apparmor_parser -r /etc/apparmor.d/usr.sbin.cupsd", "apparmor_parser -r -C /etc/apparmor.d/usr.sbin.rsyslogd"]);
    assert_eq!(state(&h).complain, [RSYSLOGD]);
}

/// AC3: the symlink goes before the reload without -C (apparmor_parser loads a
/// profile with a force-complain entry in complain mode, -C or not).
#[test]
fn ac3_symlink_is_gone_before_the_reload() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    let l = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{CUPSD}"));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let s = seen.clone();
    h.fake.on_run("apparmor_parser -r /etc", move || *s.lock().unwrap() = Some(std::fs::symlink_metadata(&l).is_ok()));
    h.clear();
    h.run(&MacMode);
    assert_eq!(*seen.lock().unwrap(), Some(false));
}

/// AC3: a failed reload undoes that profile's change and keeps the record as it was.
#[test]
fn ac3_failed_reload_undoes_the_change() {
    let mut h = ubuntu();
    h.fake.respond("apparmor_parser -r -C", 1, "");
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error);
    assert!(link(&h, CUPSD).is_none());
    assert_eq!(state(&h), MacState::default());

    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    h.fake.respond("apparmor_parser -r /etc", 1, "");
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error);
    assert!(r.detail.unwrap().contains("stays in complain mode"));
    assert!(link(&h, CUPSD).is_some(), "the symlink is back");
    assert_eq!(state(&h).complain, [CUPSD]);
}

/// AC4: a force-complain symlink lgp did not create is never removed, on a change or on
/// a revert: one that was there first, and one put in place of lgp's.
#[test]
fn ac4_symlinks_lgp_did_not_create_stay() {
    let mut h = ubuntu();
    let theirs = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{CUPSD}"));
    std::os::unix::fs::symlink("../usr.sbin.cupsd", &theirs).unwrap();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD, RSYSLOGD]))]);
    let r = h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["apparmor_parser -r -C /etc/apparmor.d/usr.sbin.rsyslogd"], "{r:?}");
    assert_eq!(state(&h).complain, [RSYSLOGD]);
    // A change: cupsd leaves the list.
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[RSYSLOGD]))]);
    h.run(&MacMode);
    assert!(link(&h, CUPSD).is_some());
    // Someone replaces lgp's rsyslogd link with their own.
    let ours = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{RSYSLOGD}"));
    std::fs::remove_file(&ours).unwrap();
    std::os::unix::fs::symlink("../usr.sbin.rsyslogd", &ours).unwrap();
    // The revert.
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(link(&h, CUPSD).unwrap(), std::path::Path::new("../usr.sbin.cupsd"));
    assert_eq!(link(&h, RSYSLOGD).unwrap(), std::path::Path::new("../usr.sbin.rsyslogd"));
    assert_eq!(h.fake.commands().len(), 1, "{:?}", h.fake.commands());
    assert_eq!(state(&h), MacState::default());
}

/// AC5: names with / or .. (and empty or control characters) are refused with a
/// warning; an unknown profile warns. Nothing is created or loaded for them.
#[test]
fn ac5_invalid_and_unknown_profile_names_warn() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&["../x", "a/b", "..", "a\0b", "usr.sbin.nothere"]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(r.warnings.iter().filter(|w| w.starts_with("refused the AppArmor profile name")).count(), 4, "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| w.contains("no AppArmor profile usr.sbin.nothere")), "{:?}", r.warnings);
    assert!(h.fake.commands().is_empty());
    assert_eq!(std::fs::read_dir(h.sys.path(FORCE_COMPLAIN_DIR)).unwrap().count(), 0);
    assert!(!h.sys.path("/etc/x").exists());
    assert_eq!(state(&h), MacState::default());
    for bad in ["../x", "a/b", "..", ".", "", "a\0b", "a\nb"] {
        assert!(!valid_profile_name(bad), "{bad:?}");
    }
    assert!(valid_profile_name("usr.sbin.cupsd") && valid_profile_name("firefox"));
}

/// AC2/AC5 on the other family: AppArmor not enabled (Rocky) warns and changes nothing.
#[test]
fn apparmor_not_enabled_warns_and_changes_nothing() {
    let mut h = rocky(true, ROCKY_CONFIG);
    install(&h.sys, "apparmor_parser");
    h.put(&format!("{APPARMOR_DIR}/{CUPSD}"), "profile x {}\n");
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.warnings, [format!("AppArmor is not enabled ({APPARMOR_ENABLED} is not Y); nothing changed")]);
    assert!(h.fake.commands().is_empty() && link(&h, CUPSD).is_none());
}

// ---------------------------------------------------------------------- both

/// AC6: `lgp leave` reverts both policies: the engine's revert_all (what leave runs)
/// puts the SELinux line and mode back and takes the profile out of complain mode.
#[test]
fn ac6_leave_reverts_both_policies() {
    assert!(crate::cse::all().iter().any(|c| c.id() == ID), "MacMode is not among the CSEs leave runs");
    let mut h = rocky(true, ROCKY_CONFIG);
    h.put(APPARMOR_ENABLED, "Y\n");
    install(&h.sys, "apparmor_parser");
    h.put(&format!("{APPARMOR_DIR}/{CUPSD}"), "profile x {}\n");
    std::fs::create_dir_all(h.sys.path(FORCE_COMPLAIN_DIR)).unwrap();
    permissive(&mut h);
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
    assert!(link(&h, CUPSD).is_some());
    h.state.save(&h.sys).unwrap();

    let results = crate::engine::Engine::new(&h.sys, Some(&h.cfg)).revert_all(Scope::Machine, None).unwrap();
    let ours = results.iter().find(|r| r.id == ID).unwrap();
    assert_eq!(ours.status, CseStatus::Ok, "{ours:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert!(link(&h, CUPSD).is_none());
    assert!(h.fake.ran("apparmor_parser -r /etc/apparmor.d/usr.sbin.cupsd"));
    let st = crate::state::State::load(&h.sys).unwrap();
    assert!(!st.cse.get(ID).is_some_and(crate::state::holds_records), "{:?}", st.cse.get(ID));
}

/// AC7: the explain texts in the ADMX say plainly that Permissive and complain mode log
/// denials without enforcing them, which weakens security.
#[test]
fn ac7_explain_texts_state_the_security_impact() {
    let adml = lgp_core::admx::render_adml(lgp_core::defs::Definitions::builtin());
    for id in ["SelinuxMode", "AppArmorComplainProfiles"] {
        let start = format!(r#"<string id="{id}_Help">"#);
        let help = adml.split(&start).nth(1).and_then(|s| s.split("</string>").next()).unwrap_or_else(|| panic!("no help for {id}"));
        for words in ["Security impact:", "logs what it would deny but does not enforce it", "This weakens the computer"] {
            assert!(help.contains(words), "{id}: {words:?} missing from {help}");
        }
    }
}
