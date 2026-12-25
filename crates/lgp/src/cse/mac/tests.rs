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
/// changes the fake selinuxfs as the real one would. It has a boot id, as lgp records
/// the running mode with it; [`reboot`] gives it another.
fn rocky(enforcing: bool, config: &str) -> Harness {
    let mut h = Harness::new();
    h.distro = Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"");
    h.put(BOOT_ID, "11111111-1111-4111-8111-111111111111\n");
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
    h.state.cse_get(ID).unwrap()
}

/// The profiles lgp records as put in complain mode.
fn complained(h: &Harness) -> Vec<String> {
    state(h).complain.into_iter().map(|r| r.name).collect()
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
    assert_eq!(conf, ROCKY_CONFIG.replace("SELINUX=enforcing\n", &format!("{SELINUX_MARK}SELINUX=enforcing\nSELINUX=permissive\n")));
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
/// SELINUX= line at all. The edit is checked byte for byte (`@` stands for
/// [`SELINUX_MARK`]): libselinux skips `SELINUX="enforcing"` (an unknown value), so
/// the mark and the new value replace the line after it.
#[test]
fn ac1_unusual_config_files_come_back_byte_for_byte() {
    for (config, edited) in [
        ("SELINUX=enforcing\r\nSELINUXTYPE=targeted\r\n", "@SELINUX=enforcing\r\nSELINUX=permissive\nSELINUXTYPE=targeted\r\n"),
        ("SELINUXTYPE=targeted\nSELINUX=Enforcing", "SELINUXTYPE=targeted\n@SELINUX=Enforcing\nSELINUX=permissive"),
        (
            "SELINUX=\"enforcing\"\nSELINUX= enforcing # set by hand\nSELINUXTYPE=targeted\n",
            "SELINUX=\"enforcing\"\n@SELINUX= enforcing # set by hand\nSELINUX=permissive\nSELINUXTYPE=targeted\n",
        ),
        ("SELINUXTYPE=targeted\n", "@none\nSELINUX=permissive\nSELINUXTYPE=targeted\n"),
        ("", "@none\nSELINUX=permissive\n"),
    ] {
        let mut h = rocky(true, config);
        permissive(&mut h);
        let r = h.run(&MacMode);
        assert_eq!(r.status, CseStatus::Ok, "{config:?}: {r:?}");
        assert_eq!(h.file(SELINUX_CONFIG).unwrap(), edited.replace('@', SELINUX_MARK), "{config:?}");
        h.clear();
        h.run(&MacMode);
        assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
        assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1", "{config:?}");
    }
}

/// AC1: Enforcing on a permissive system goes back to permissive.
#[test]
fn ac1_selinux_enforcing_on_a_permissive_system_and_back() {
    let config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive");
    let mut h = rocky(false, &config);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert!(h.file(SELINUX_CONFIG).unwrap().contains(&format!("{SELINUX_MARK}SELINUX=permissive\nSELINUX=enforcing\n")));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
}

fn permissive_then_edited(config: &str, theirs: &str) -> Harness {
    let mut h = rocky(true, config);
    permissive(&mut h);
    h.run(&MacMode);
    let edited = h.file(SELINUX_CONFIG).unwrap().replace("\nSELINUX=permissive\n", &format!("\n{theirs}\n"));
    h.put(SELINUX_CONFIG, &edited);
    h
}

/// AC1: a SELINUX= line someone changed after lgp set it is theirs: the revert takes
/// out only lgp's mark, and SELinux goes back to the mode it ran in before lgp.
#[test]
fn ac1_a_line_changed_since_stays() {
    let mut h = permissive_then_edited(ROCKY_CONFIG, "SELINUX=permissive # until the app is fixed");
    h.clear();
    let r = h.run(&MacMode);
    assert!(r.warnings.iter().any(|w| w.contains("changed since lgp set it")), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive # until the app is fixed"));
    assert!(h.fake.ran("setenforce 1"));
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-mode-2: a line someone changed while the policy still applies is replaced by
/// lgp's again, without a warning that it stays, and recorded as the line to put back:
/// the unlink brings their line back.
#[test]
fn ac1_a_line_changed_while_the_policy_applies_is_replaced_and_put_back() {
    let theirs = "SELINUX=enforcing # on again until the audit";
    let mut h = permissive_then_edited(ROCKY_CONFIG, theirs);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(r.changes.len(), 1, "{:?}", r.changes);
    assert!(r.changes[0].contains(&format!("SELINUX=permissive (was {theirs}, changed by hand")), "{:?}", r.changes);
    assert!(r.changes[0].contains("puts that line back when the policy goes"), "{:?}", r.changes);
    let marked = ROCKY_CONFIG.replace("SELINUX=enforcing\n", &format!("{SELINUX_MARK}{theirs}\nSELINUX=permissive\n"));
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), marked);
    assert_eq!(state(&h).selinux.unwrap().line.as_deref(), Some(theirs));
    let r = h.run(&MacMode);
    assert!(r.changes.is_empty() && r.warnings.is_empty(), "{r:?}");

    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", theirs));
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-mode-2: lgp's line edited by hand to the other mode's plain line (one lgp
/// could have written) is theirs, not lgp's: while the policy applies it is recorded
/// as the line to put back, and at the revert it stays, with the warning.
#[test]
fn ac1_a_hand_edit_to_the_other_plain_line_is_theirs() {
    let config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=enforcing # stock");
    let mut h = permissive_then_edited(&config, "SELINUX=enforcing");
    let r = h.run(&MacMode);
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(state(&h).selinux.unwrap().line.as_deref(), Some("SELINUX=enforcing"));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);

    let mut h = permissive_then_edited(&config, "SELINUX=enforcing");
    h.clear();
    let r = h.run(&MacMode);
    assert!(r.warnings.iter().any(|w| w.contains("that line stays")), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-mode-2: a line changed by hand that already gives the policy's mode stays:
/// lgp has nothing to set over it, so it takes out only its mark and keeps no record.
#[test]
fn ac1_a_changed_line_that_gives_the_policys_mode_stays() {
    let theirs = "SELINUX=permissive # until the app is fixed";
    let mut h = permissive_then_edited(ROCKY_CONFIG, theirs);
    let r = h.run(&MacMode);
    assert!(r.warnings.iter().any(|w| w.contains("that line stays")), "{r:?}");
    assert_eq!(r.changes, [format!("{SELINUX_CONFIG}: removed lgp's mark above {theirs}, a line changed by hand since lgp set it")]);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", theirs));
    assert_eq!(state(&h).selinux, None);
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

/// REV-result-value-names-1 AC1 (issue #172): a mode the policy does not define
/// is ignored with a warning, and the result shows it as stored, not as the
/// default "enforcing" that was never applied.
#[test]
fn enum_stored_ac1_an_unknown_mode_is_reported_as_stored() {
    let mut h = rocky(false, ROCKY_CONFIG);
    h.enable("SelinuxMode", &[("Mode", Val::Str("disabled"))]);
    let r = h.run(&MacMode);
    assert!(r.warnings[0].contains("unknown mode \"disabled\""), "{r:?}");
    assert!(h.fake.commands().is_empty(), "{:?}", h.fake.commands());
    let s = lgp_core::defs::Settings::new(lgp_core::defs::Definitions::builtin(), &h.reg);
    let sum = s.policy("SelinuxMode").summary();
    assert_eq!(sum.values_by_name["SelinuxMode_Mode"], lgp_core::defs::SettingValue::Text("disabled".into()));
    assert_eq!(sum.values.iter().map(|(_, v)| v.as_str()).collect::<Vec<_>>(), ["disabled"]);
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
    assert_eq!(complained(&h), [CUPSD]);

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
    assert_eq!(complained(&h), [RSYSLOGD]);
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
    assert_eq!(complained(&h), [CUPSD]);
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
    assert_eq!(complained(&h), [RSYSLOGD]);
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
    assert_eq!(r.warnings, [format!("AppArmor is not enabled ({APPARMOR_ENABLED} is not Y), so lgp puts no profile in complain mode")]);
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

// ------------------------------------------- records first, and partial failures

/// What state.json held on disk when a command starting with `prefix` ran.
fn saved_when(h: &Harness, prefix: &str) -> std::sync::Arc<std::sync::Mutex<Option<String>>> {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (s, path) = (seen.clone(), h.sys.path(crate::state_paths::STATE_FILE));
    h.fake.on_run(prefix, move || *s.lock().unwrap() = Some(std::fs::read_to_string(&path).unwrap_or_default()));
    seen
}

/// AC1/AC6: the SELinux record is on disk before setenforce runs (and so before the
/// config is written): a crash or kill right after the change still leaves lgp the
/// original line and mode to put back.
#[test]
fn ac1_selinux_record_is_saved_before_the_change() {
    let mut h = rocky(true, ROCKY_CONFIG);
    let seen = saved_when(&h, "setenforce 0");
    permissive(&mut h);
    h.run(&MacMode);
    let on_disk = seen.lock().unwrap().clone().unwrap();
    assert!(on_disk.contains("\"SELINUX=enforcing\""), "no record of the original line on disk at setenforce: {on_disk}");
}

/// AC1/AC6: lgp's marked line with no record (the record was lost, or never saved) is
/// still lgp's: never taken for the original, and put back from what the mark says.
#[test]
fn ac1_an_orphan_mark_is_never_taken_for_the_original() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    h.state = crate::state::State::default();
    // A refresh with the policy still set changes nothing and adds no second mark.
    let marked = h.file(SELINUX_CONFIG).unwrap();
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), marked);
    h.state = crate::state::State::default();
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
}

/// Disables a profile as aa-disable does: a symlink in /etc/apparmor.d/disable to its
/// file (`target`), which a dangling one would not be.
fn disable(h: &Harness, name: &str, target: &str) {
    std::fs::create_dir_all(h.sys.path(DISABLE_DIR)).unwrap();
    std::os::unix::fs::symlink(target, h.sys.path(format!("{DISABLE_DIR}/{name}"))).unwrap();
}

/// REV-mac-mode-3: a disabled profile (apparmor_parser skips it with exit 0) is left
/// alone with a warning: no force-complain symlink, no parser call, no record, no
/// "complain mode" change. A dangling entry in disable/ does not disable a profile.
#[test]
fn ac3_a_disabled_profile_is_left_alone() {
    let mut h = ubuntu();
    disable(&h, CUPSD, &h.sys.path(format!("{APPARMOR_DIR}/{CUPSD}")).to_string_lossy());
    disable(&h, RSYSLOGD, "/nonexistent/usr.sbin.rsyslogd");
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD, RSYSLOGD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(r.warnings, [format!("AppArmor profile {CUPSD} is disabled ({DISABLE_DIR}/{CUPSD}): not put in complain mode")]);
    assert!(link(&h, CUPSD).is_none(), "a force-complain symlink for a disabled profile");
    assert_eq!(h.fake.commands(), [format!("apparmor_parser -r -C {APPARMOR_DIR}/{RSYSLOGD}")]);
    assert_eq!(complained(&h), [RSYSLOGD]);
    assert!(!r.changes.iter().any(|c| c.contains(CUPSD)), "{:?}", r.changes);
    assert!(r.changes.iter().any(|c| c.contains(RSYSLOGD) && c.contains("complain mode")), "{:?}", r.changes);
}

/// REV-mac-mode-3: a profile lgp put in complain mode and someone disabled since:
/// lgp's symlink goes, without the reload apparmor_parser would skip, and the change
/// says so instead of "the mode its file sets"; both when the policy goes and when it
/// still lists the profile.
#[test]
fn ac3_a_profile_disabled_since_loses_lgps_symlink_without_a_reload() {
    for unlink in [true, false] {
        let mut h = ubuntu();
        h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
        h.run(&MacMode);
        assert!(link(&h, CUPSD).is_some());
        disable(&h, CUPSD, &h.sys.path(format!("{APPARMOR_DIR}/{CUPSD}")).to_string_lossy());
        if unlink {
            h.clear();
        }
        let r = h.run(&MacMode);
        assert_eq!(r.status, CseStatus::Ok, "unlink {unlink}: {r:?}");
        assert!(link(&h, CUPSD).is_none(), "unlink {unlink}: lgp's symlink stayed");
        assert_eq!(h.fake.commands().len(), 1, "unlink {unlink}: {:?}", h.fake.commands());
        assert!(complained(&h).is_empty(), "unlink {unlink}");
        assert!(!r.changes.iter().any(|c| c.contains("the mode its file sets")), "unlink {unlink}: {:?}", r.changes);
        assert!(r.changes.iter().any(|c| c.contains("is disabled") && c.contains("ran no reload")), "unlink {unlink}: {:?}", r.changes);
        assert_eq!(r.warnings.iter().any(|w| w.contains("not put in complain mode")), !unlink, "unlink {unlink}: {r:?}");
    }
}

/// AC3/AC4: the force-complain record is on disk before the symlink is used: a crash
/// right after `apparmor_parser -r -C` does not make lgp's symlink look like someone else's.
#[test]
fn ac3_complain_record_is_saved_before_the_change() {
    let mut h = ubuntu();
    let seen = saved_when(&h, "apparmor_parser -r -C");
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    let on_disk = seen.lock().unwrap().clone().unwrap();
    assert!(on_disk.contains(CUPSD), "no record on disk when the profile went to complain mode: {on_disk}");
}

/// A runner that cannot start any program.
struct NoPrograms;
impl crate::sys::Runner for NoPrograms {
    fn run(&self, _: &crate::sys::Cmd) -> std::io::Result<crate::sys::CmdOut> {
        Err(std::io::Error::new(std::io::ErrorKind::NotFound, "cannot start the program"))
    }
}

/// AC3: apparmor_parser that cannot be started is a failed reload: the symlink goes
/// and nothing is recorded.
#[test]
fn ac3_parser_that_cannot_start_leaves_no_symlink() {
    let mut h = ubuntu();
    h.sys = crate::sys::Sys::new(h.dir.path().to_path_buf(), false, Box::new(NoPrograms));
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert!(link(&h, CUPSD).is_none(), "the symlink stayed");
    assert!(!h.state.cse.get(ID).is_some_and(crate::state::holds_records), "{:?}", h.state.cse.get(ID));
}

/// AC1: whenever lgp runs setenforce it records the mode from before, and the revert
/// returns to it: here the config already names Enforcing, SELinux ran permissive.
#[test]
fn ac1_setenforce_alone_is_recorded_and_reverted() {
    let mut h = rocky(false, ROCKY_CONFIG);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1", "setenforce 0"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
    assert!(!h.state.cse.get(ID).is_some_and(crate::state::holds_records));
}

/// AC1/AC6: /etc/selinux/config gone at the revert: SELinux still goes back to the
/// mode it ran in, with a warning.
#[test]
fn ac1_missing_config_at_revert_still_restores_the_mode() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    std::fs::remove_file(h.sys.path(SELINUX_CONFIG)).unwrap();
    h.clear();
    let r = h.run(&MacMode);
    assert!(h.fake.ran("setenforce 1"), "{:?}", h.fake.commands());
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert!(r.warnings.iter().any(|w| w.contains("/etc/selinux/config is gone")), "{r:?}");
}

/// AC1: a config write that fails during the revert never sets SELinux back to
/// permissive: the record stays, and the next refresh finishes the job.
#[test]
fn ac1_failed_write_at_revert_keeps_enforcing_and_retries() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    // write_atomic's temporary file cannot be created where a directory is.
    let blocker = h.sys.path("/etc/selinux/.config.lgp-tmp");
    std::fs::create_dir_all(&blocker).unwrap();
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1", "{:?}", h.fake.commands());
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert!(r.warnings.iter().any(|w| w.contains("tries again")), "{r:?}");
    assert!(h.state.cse.get(ID).is_some_and(crate::state::holds_records), "the record was dropped");
    std::fs::remove_dir(&blocker).unwrap();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(h.fake.commands().len(), 2, "no second setenforce");
    assert!(!h.state.cse.get(ID).is_some_and(crate::state::holds_records));
}

/// AC1: a config write that fails while applying undoes setenforce only towards
/// enforcing: Permissive goes back to enforcing, Enforcing stays (with its record).
#[test]
fn ac1_failed_write_at_apply_rolls_back_only_to_enforcing() {
    let mut h = rocky(true, ROCKY_CONFIG);
    std::fs::create_dir_all(h.sys.path("/etc/selinux/.config.lgp-tmp")).unwrap();
    permissive(&mut h);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(state(&h), MacState::default());

    let config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive");
    let mut h = rocky(false, &config);
    std::fs::create_dir_all(h.sys.path("/etc/selinux/.config.lgp-tmp")).unwrap();
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert_eq!(
        state(&h),
        MacState { selinux_mode: Some("permissive".into()), selinux_boot: Some("11111111-1111-4111-8111-111111111111".into()), ..Default::default() }
    );
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
}

/// A restart: a new boot id and boot time, and SELinux starts in the mode the config file
/// names. The boot time is now, and it waits for the file system's clock (which lags by
/// up to a tick) to pass it, so a file changed after the restart is newer than the boot.
fn reboot(h: &Harness, boot: &str) {
    h.put(BOOT_ID, &format!("{boot}\n"));
    let btime = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    h.put(PROC_STAT, &format!("cpu  1 2 3 4\nbtime {btime:.6}\nprocesses 1\n"));
    std::thread::sleep(std::time::Duration::from_millis(30));
    let config = h.file(SELINUX_CONFIG).unwrap();
    let enforcing = selinux_line(&config).and_then(|r| line_mode(&config[r])) == Some(true);
    h.put(SELINUX_ENFORCE, if enforcing { "1" } else { "0" });
}

/// REV-mac-mode-1: Enforcing over a `setenforce 0` by hand (the config says enforcing),
/// then a restart: the running mode recorded before it is dropped at the next refresh,
/// and the revert runs no `setenforce 0` against the config.
#[test]
fn ac1_a_restart_drops_the_running_mode_recorded_before_it() {
    let mut h = rocky(false, ROCKY_CONFIG);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("permissive"));
    reboot(&h, "22222222-2222-4222-8222-222222222222");
    let r = h.run(&MacMode);
    assert!(r.changes.is_empty() && r.warnings.is_empty(), "{r:?}");
    assert_eq!(state(&h), MacState::default(), "the record from before the restart stays");
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 1"], "the revert ran setenforce");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-mode-1: the same with the revert as the first run after the restart (the
/// policy unlinked while the computer was off), and mirrored: Permissive over a
/// `setenforce 1` by hand on a config that says permissive.
#[test]
fn ac1_a_revert_after_a_restart_runs_no_setenforce_from_before_it() {
    let permissive_config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive");
    for (running, config, mode) in [(false, ROCKY_CONFIG, "enforcing"), (true, permissive_config.as_str(), "permissive")] {
        let mut h = rocky(running, config);
        h.enable("SelinuxMode", &[("Mode", Val::Str(mode))]);
        h.run(&MacMode);
        assert_eq!(h.fake.commands().len(), 1, "{mode}: {:?}", h.fake.commands());
        reboot(&h, "22222222-2222-4222-8222-222222222222");
        h.clear();
        let r = h.run(&MacMode);
        assert_eq!(r.status, CseStatus::Ok, "{mode}: {r:?}");
        assert_eq!(h.fake.commands().len(), 1, "{mode}: the revert ran {:?}", h.fake.commands());
        assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), if running { "0" } else { "1" }, "{mode}");
        assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config, "{mode}");
        assert_eq!(state(&h), MacState::default(), "{mode}");
    }
}

/// REV-mac-mode-1: after a restart the revert runs setenforce to the mode the restored
/// line names, not to the one recorded before the restart: Permissive on an enforcing
/// system that ran permissive by hand, a restart (permissive, from lgp's line), unlink.
#[test]
fn ac1_after_a_restart_the_revert_follows_the_restored_line() {
    let mut h = rocky(false, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    assert!(h.fake.commands().is_empty(), "{:?}", h.fake.commands());
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("permissive"));
    reboot(&h, "22222222-2222-4222-8222-222222222222");
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
}

/// REV-mac-mode-1: a record without a boot id cannot be dated, so it is dropped only
/// when SELinux runs the restored line's mode; otherwise the revert returns to it.
#[test]
fn ac1_a_record_without_a_boot_id() {
    let legacy = |h: &mut Harness| {
        let mut st = state(h);
        assert!(st.selinux_boot.take().is_some());
        h.state.cse_set(ID, &st);
    };
    // Enforcing over a `setenforce 0` by hand, then (perhaps) a restart: it runs the
    // config's mode, so no `setenforce 0`.
    let mut h = rocky(false, ROCKY_CONFIG);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    legacy(&mut h);
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1"]);
    assert_eq!(state(&h), MacState::default());
    // Permissive on an enforcing system: SELinux runs lgp's mode, not the restored
    // line's, so the record is kept and the revert runs `setenforce 1`.
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    legacy(&mut h);
    h.run(&MacMode);
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("enforcing"));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
}

/// REV-mac-mode-fixes-1: Permissive on an enforcing system, a restart (permissive, from
/// lgp's line), then Enforcing: the mode to put back is the restored line's, not the
/// permissive one lgp's line booted into, so the unlink in the same boot runs no
/// `setenforce 0` against a config that says enforcing.
#[test]
fn probe_enforcing_after_restart_then_unlink_runs_no_setenforce_0() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    reboot(&h, "22222222-2222-4222-8222-222222222222");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("enforcing"));
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"], "the unlink ran setenforce");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-mode-fixes-1: mirrored, Enforcing on a permissive system, a restart
/// (enforcing, from lgp's line), then Permissive and the unlink: no `setenforce 1`
/// against a config that says permissive.
#[test]
fn ac1_permissive_after_a_restart_then_unlink_runs_no_setenforce_1() {
    let config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive");
    let mut h = rocky(false, &config);
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    reboot(&h, "22222222-2222-4222-8222-222222222222");
    permissive(&mut h);
    h.run(&MacMode);
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("permissive"));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 1", "setenforce 0"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
}

/// REV-mac-mode-fixes-1: with the admin's line in force (it says permissive, and the
/// admin ran `setenforce 1` again after the restart) lgp did not set the running mode,
/// so it is still the one recorded and put back.
#[test]
fn ac1_after_a_restart_with_the_admins_line_the_running_mode_is_put_back() {
    let config = ROCKY_CONFIG.replace("SELINUX=enforcing", "SELINUX=permissive");
    let mut h = rocky(true, &config);
    permissive(&mut h);
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config, "the admin's line already says permissive");
    reboot(&h, "22222222-2222-4222-8222-222222222222");
    h.put(SELINUX_ENFORCE, "1");
    h.run(&MacMode);
    let st = state(&h);
    assert_eq!((st.selinux_mode.as_deref(), st.selinux_boot.as_deref()), (Some("enforcing"), Some("22222222-2222-4222-8222-222222222222")));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 0", "setenforce 1"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
    assert_eq!(state(&h), MacState::default());
}

const ON_AGAIN: &str = "SELINUX=enforcing # on again";

const SECOND_BOOT: &str = "22222222-2222-4222-8222-222222222222";

/// Permissive on an enforcing system, a restart (permissive, from lgp's line), the refresh
/// at boot (nothing to change; lgp notes the boot started from its line), then lgp's line
/// edited by hand to [`ON_AGAIN`], its mark kept.
fn restart_then_edited() -> Harness {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    reboot(&h, SECOND_BOOT);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
    let r = h.run(&MacMode);
    assert!(r.changes.is_empty() && r.warnings.is_empty(), "{r:?}");
    assert_eq!(state(&h).selinux_line_boot.as_deref(), Some(SECOND_BOOT));
    let edited = h.file(SELINUX_CONFIG).unwrap().replace("\nSELINUX=permissive\n", &format!("\n{ON_AGAIN}\n"));
    assert!(edited.contains(&format!("{SELINUX_MARK}SELINUX=enforcing\n{ON_AGAIN}\n")), "{edited:?}");
    h.put(SELINUX_CONFIG, &edited);
    h
}

/// REV-mac-regress-1 (issue #44): lgp's line edited by hand after the restart it booted
/// permissive, the policy still Permissive: lgp puts its line back over the admin's, and
/// the mode it records as before lgp is the admin's line's (enforcing), not the one lgp's
/// line booted into. The unlink then runs `setenforce 1` with the admin's line.
#[test]
fn ac1_a_hand_edit_after_a_restart_then_unlink_runs_setenforce_1() {
    let mut h = restart_then_edited();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("enforcing"));
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", ON_AGAIN));
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-regress-1 (issue #44): the same edit, then the policy switched to Enforcing:
/// lgp drops its mark and runs `setenforce 1`, and the unlink in the same boot runs no
/// `setenforce 0` against the admin's line, which says enforcing (issue #24).
#[test]
fn ac1_a_hand_edit_after_a_restart_then_enforcing_and_unlink_runs_no_setenforce_0() {
    let mut h = restart_then_edited();
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("enforcing"));
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"], "the unlink ran setenforce");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", ON_AGAIN));
    assert_eq!(state(&h), MacState::default());
}

/// REV-mac-regress-1: lgp notes a boot as started from its line only while its line is in
/// force in a config not changed since the boot began; one changed since (even rewritten
/// as it was) cannot tell what the boot started from, so lgp goes by the file as it is,
/// and a boot noted before is forgotten.
#[test]
fn ac1_a_boot_from_lgps_line_is_noted_only_in_a_config_unchanged_since() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    assert_eq!(state(&h).selinux_line_boot, None, "no boot time: nothing noted");
    reboot(&h, SECOND_BOOT);
    h.run(&MacMode);
    assert_eq!(state(&h).selinux_line_boot.as_deref(), Some(SECOND_BOOT));
    reboot(&h, "33333333-3333-4333-8333-333333333333");
    h.put(SELINUX_CONFIG, &h.file(SELINUX_CONFIG).unwrap());
    h.run(&MacMode);
    assert_eq!(state(&h).selinux_line_boot, None);
}

/// REV-mac-regress-1 review: lgp's line edited by hand before the restart (the boot starts
/// from the admin's line, permissive), the admin runs `setenforce 1`, then a refresh and
/// the unlink: the admin's enforcing is the mode before lgp, and is put back.
#[test]
fn ac1_a_hand_edit_before_a_restart_is_the_admins_line() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    let theirs = "SELINUX=permissive # until the app is fixed";
    let edited = h.file(SELINUX_CONFIG).unwrap().replace("\nSELINUX=permissive\n", &format!("\n{theirs}\n"));
    h.put(SELINUX_CONFIG, &edited);
    reboot(&h, SECOND_BOOT);
    h.put(SELINUX_ENFORCE, "1");
    h.run(&MacMode);
    assert_eq!(state(&h).selinux_mode.as_deref(), Some("enforcing"));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 0", "setenforce 1"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", theirs));
}

/// REV-mac-regress-1 review: the admin's file put back by hand (lgp's line and mark gone)
/// before the restart, which starts enforcing, a `setenforce 0` by hand, then Enforcing and
/// the unlink: the admin's permissive is the mode before lgp, and is put back.
#[test]
fn ac1_a_file_put_back_before_a_restart_is_the_admins() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    h.put(SELINUX_CONFIG, ROCKY_CONFIG);
    reboot(&h, SECOND_BOOT);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    h.put(SELINUX_ENFORCE, "0");
    h.enable("SelinuxMode", &[("Mode", Val::Str("enforcing"))]);
    h.run(&MacMode);
    let st = state(&h);
    assert_eq!((st.selinux_mode.as_deref(), st.selinux_line_boot), (Some("permissive"), None));
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1", "setenforce 0"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "0");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
}

/// REV-mac-selinux-edit-1 (issue #134): a boot that started from the admin's line, the
/// admin's own `setenforce` in it, and the unlink as lgp's first run in that boot: lgp did
/// not set the running mode, so the unlink leaves it. The policy had only run `setenforce`
/// before the restart (the admin's line already named its mode), or the admin had edited
/// lgp's line or put their file back.
#[test]
fn ac1_an_unlink_leaves_the_mode_the_admin_set_in_a_boot_from_their_line() {
    let theirs = "SELINUX=permissive # until the app is fixed";
    let edited = format!("{SELINUX_MARK}SELINUX=enforcing\n{theirs}");
    // (policy, the lines the admin leaves in place of the policy's, the mode they set, the file after the unlink)
    for (mode, lines, set, after) in [
        ("enforcing", "SELINUX=enforcing", "0", "SELINUX=enforcing"),
        ("permissive", edited.as_str(), "1", theirs),
        ("permissive", "SELINUX=enforcing", "0", "SELINUX=enforcing"),
    ] {
        let mut h = rocky(mode == "permissive", ROCKY_CONFIG);
        h.enable("SelinuxMode", &[("Mode", Val::Str(mode))]);
        h.run(&MacMode);
        assert_eq!(h.fake.commands().len(), 1, "{lines}");
        h.put(SELINUX_CONFIG, &ROCKY_CONFIG.replace("SELINUX=enforcing", lines));
        reboot(&h, SECOND_BOOT);
        h.put(SELINUX_ENFORCE, set);
        h.clear();
        let r = h.run(&MacMode);
        assert_eq!(r.status, CseStatus::Ok, "{lines}: {r:?}");
        assert_eq!(h.fake.commands().len(), 1, "{lines}: the unlink ran {:?}", h.fake.commands());
        assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), set, "{lines}");
        assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", after), "{lines}");
        assert_eq!(state(&h), MacState::default(), "{lines}");
    }
}

/// REV-mac-selinux-edit-1: lgp's line edited by hand after the restart, with no refresh in
/// the boot before the unlink: the config changed since the boot began, so lgp cannot tell
/// that the boot did not start permissive from its line, and goes to the admin's line's mode.
#[test]
fn ac1_an_unlink_after_an_edit_in_the_boot_follows_the_line() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    reboot(&h, SECOND_BOOT);
    let edited = h.file(SELINUX_CONFIG).unwrap().replace("\nSELINUX=permissive\n", &format!("\n{ON_AGAIN}\n"));
    h.put(SELINUX_CONFIG, &edited);
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.fake.commands(), ["setenforce 0", "setenforce 1"]);
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace("SELINUX=enforcing", ON_AGAIN));
}

/// REV-mac-regress-1: state compatibility (docs/COMPATIBILITY.md): an older lgp reads
/// state with the noted boot, skipping it, and state from an older lgp reads without it.
#[test]
fn ac1_state_with_and_without_the_noted_boot_reads() {
    let st = MacState {
        selinux_mode: Some("enforcing".into()),
        selinux_boot: Some(SECOND_BOOT.into()),
        selinux_line_boot: Some(SECOND_BOOT.into()),
        ..Default::default()
    };
    #[derive(Deserialize)]
    struct Older {
        selinux_mode: Option<String>,
        selinux_boot: Option<String>,
    }
    let older: Older = serde_json::from_value(serde_json::to_value(&st).unwrap()).unwrap();
    assert_eq!((older.selinux_mode.as_deref(), older.selinux_boot.as_deref()), (Some("enforcing"), Some(SECOND_BOOT)));
    let old: MacState = serde_json::from_str(r#"{"selinux":null,"selinux_mode":"enforcing","complain":[]}"#).unwrap();
    assert_eq!(old.selinux_line_boot, None);
    assert!(!serde_json::to_string(&old).unwrap().contains("selinux_line_boot"));
}

/// AC3/AC6: apparmor_parser missing when a profile leaves the list: lgp's symlink and
/// record stay, with a warning, until a refresh can reload the profile.
#[test]
fn ac3_revert_without_apparmor_parser_keeps_the_record() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    std::fs::remove_file(h.sys.path("/usr/bin/apparmor_parser")).unwrap();
    h.clear();
    let r = h.run(&MacMode);
    assert!(r.warnings.iter().any(|w| w.contains("apparmor_parser is not installed") && w.contains(CUPSD)), "{r:?}");
    assert!(link(&h, CUPSD).is_some());
    assert!(h.state.cse.get(ID).is_some_and(crate::state::holds_records));
    install(&h.sys, "apparmor_parser");
    h.run(&MacMode);
    assert!(link(&h, CUPSD).is_none());
    assert!(h.fake.ran("apparmor_parser -r /etc/apparmor.d/usr.sbin.cupsd"));
}

/// AC3: AppArmor not enabled at the revert: nothing is loaded in a kernel to reload,
/// so removing lgp's symlink is the whole revert.
#[test]
fn ac3_revert_with_apparmor_off_removes_the_symlink() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    h.put(APPARMOR_ENABLED, "N\n");
    h.clear();
    let r = h.run(&MacMode);
    assert!(link(&h, CUPSD).is_none());
    assert_eq!(h.fake.commands().len(), 1);
    assert!(r.changes.iter().any(|c| c.contains("AppArmor is not enabled")), "{r:?}");
    assert!(!h.state.cse.get(ID).is_some_and(crate::state::holds_records));
}

/// AC3: the profile's file gone at the revert: lgp says the kernel keeps complain
/// mode until a reload or restart, not that the profile is back as its file says.
#[test]
fn ac3_revert_without_the_profile_file_warns() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    std::fs::remove_file(h.sys.path(format!("{APPARMOR_DIR}/{CUPSD}"))).unwrap();
    h.clear();
    let r = h.run(&MacMode);
    assert!(link(&h, CUPSD).is_none());
    assert!(r.warnings.iter().any(|w| w.contains("complain mode until")), "{r:?}");
    assert!(!r.changes.iter().any(|c| c.contains("the mode its file sets")), "{r:?}");
}

/// AC3: the reload fails and the symlink cannot be put back: the record stays, and the
/// next refresh reloads the profile.
#[test]
fn ac3_failed_reload_and_relink_keeps_the_record() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    h.fake.respond("apparmor_parser -r /etc", 1, "");
    let l = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{CUPSD}"));
    let blocker = l.clone();
    h.fake.on_run("apparmor_parser -r /etc", move || {
        let _ = std::fs::write(&blocker, b"");
    });
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert!(h.state.cse.get(ID).is_some_and(crate::state::holds_records), "the record was dropped");
    // The cause is fixed.
    std::fs::remove_file(&l).unwrap();
    h.fake.respond("apparmor_parser -r /etc", 0, "");
    h.fake.hooks.lock().unwrap().clear();
    let r = h.run(&MacMode);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.fake.commands().iter().filter(|c| *c == "apparmor_parser -r /etc/apparmor.d/usr.sbin.cupsd").count(), 2);
    assert!(!h.state.cse.get(ID).is_some_and(crate::state::holds_records));
}

/// AC4: an admin replaced lgp's symlink with their own, to the same absolute target:
/// it is a different file, so it is theirs and stays.
#[test]
fn ac4_an_admins_link_with_lgps_target_is_theirs() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    let l = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{CUPSD}"));
    // A new inode: the old one is kept alive so the number cannot be reused.
    let tmp = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/.old"));
    std::fs::rename(&l, &tmp).unwrap();
    std::os::unix::fs::symlink("/etc/apparmor.d/usr.sbin.cupsd", &l).unwrap();
    std::fs::remove_file(&tmp).unwrap();
    h.clear();
    h.run(&MacMode);
    assert_eq!(link(&h, CUPSD).unwrap(), std::path::Path::new("/etc/apparmor.d/usr.sbin.cupsd"));
    assert_eq!(h.fake.commands().len(), 1, "{:?}", h.fake.commands());
}

/// AC2: SELinux that `getenforce` reports Disabled (selinuxfs still there) is disabled.
#[test]
fn ac2_getenforce_disabled_counts_as_disabled() {
    let mut h = rocky(true, ROCKY_CONFIG);
    install(&h.sys, "getenforce");
    h.fake.respond("getenforce", 0, "Disabled\n");
    permissive(&mut h);
    let r = h.run(&MacMode);
    assert_eq!(r.warnings, ["SELinux is disabled; enabling it needs a relabel and reboot, which lgp does not do"], "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
    h.fake.respond("getenforce", 0, "Enforcing\n");
    let r = h.run(&MacMode);
    assert!(r.warnings.is_empty(), "{r:?}");
    assert!(h.fake.ran("setenforce 0"));
}

/// AC1: libselinux skips only ASCII blanks after `=` (isspace): a line whose value
/// starts with another space character is one it skips, so lgp edits the next one.
#[test]
fn ac1_only_ascii_blanks_count_before_the_value() {
    let config = "SELINUX=\u{a0}permissive\nSELINUX=enforcing\n";
    let mut h = rocky(true, config);
    permissive(&mut h);
    h.run(&MacMode);
    let conf = h.file(SELINUX_CONFIG).unwrap();
    assert!(conf.starts_with("SELINUX=\u{a0}permissive\n# Set by Linux Group Policy (lgp)"), "{conf:?}");
    assert!(conf.ends_with("\nSELINUX=permissive\n"), "{conf:?}");
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), config);
}

/// /etc/selinux/config without lgp's mark line, as a tool that strips comments leaves it.
fn strip_mark(h: &Harness) {
    let conf = h.file(SELINUX_CONFIG).unwrap();
    let stripped: String = conf.split_inclusive('\n').filter(|l| !l.starts_with("# Set by Linux Group Policy")).collect();
    assert_ne!(stripped, conf, "no mark to strip");
    h.put(SELINUX_CONFIG, &stripped);
}

/// AC1: the mark stripped (comments removed by a tool), lgp's line still there: the
/// revert still puts the recorded original line back.
#[test]
fn ac1_mark_stripped_at_revert_still_restores_the_line() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    strip_mark(&h);
    h.clear();
    h.run(&MacMode);
    let conf = h.file(SELINUX_CONFIG).unwrap();
    assert!(conf.contains("\nSELINUX=enforcing\n") && !conf.contains("SELINUX=permissive"), "{conf:?}");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
}

/// AC1: the mark stripped while the policy still applies: lgp keeps its record of the
/// original line (and puts its mark back), so a later revert still restores it.
#[test]
fn ac1_mark_stripped_at_apply_keeps_the_record() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    let applied = h.file(SELINUX_CONFIG).unwrap();
    strip_mark(&h);
    h.run(&MacMode);
    assert_eq!(state(&h).selinux.map(|r| r.line), Some(Some("SELINUX=enforcing".to_owned())));
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), applied);
    h.clear();
    h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
}

/// AC1: a config converted to CRLF after lgp wrote it (`SELINUX=permissive\r`) is still
/// lgp's line: the revert puts the original back, in the file's new line ends.
#[test]
fn ac1_config_converted_to_crlf_is_still_restored() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    let crlf = h.file(SELINUX_CONFIG).unwrap().replace('\n', "\r\n");
    h.put(SELINUX_CONFIG, &crlf);
    h.clear();
    let r = h.run(&MacMode);
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG.replace('\n', "\r\n"), "{r:?}");
    assert_eq!(h.file(SELINUX_ENFORCE).unwrap(), "1");
}

/// The record of lgp's force-complain link made to name the device and inode of the
/// link there now, as when the file system hands lgp's freed inode to the next symlink.
fn pretend_inode_reused(h: &mut Harness) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{CUPSD}"))).unwrap();
    let id = &mut h.state.cse.get_mut(ID).unwrap()["complain"][0]["id"];
    id["dev"] = m.dev().into();
    id["ino"] = m.ino().into();
    // lgp's link was made earlier: an older change time, also where the clock is coarse.
    id["ctime"] = (m.ctime() - 1).into();
}

/// The record of lgp's link made to name another change time, as lchown, setxattr,
/// `touch -h` or a backup restore of the link leaves it.
fn pretend_link_changed(h: &mut Harness) {
    let id = &mut h.state.cse.get_mut(ID).unwrap()["complain"][0]["id"];
    let t = id["ctime"].as_i64().unwrap();
    id["ctime"] = (t - 1).into();
}

/// AC4/AC6: a link lgp cannot prove is its own may be an admin's, so it stays; the admin
/// must still learn by name that it holds the profile in complain mode, from leave too.
#[test]
fn ac4_a_changed_link_is_named_at_unlink_and_leave() {
    for leave in [false, true] {
        let mut h = ubuntu();
        h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
        h.run(&MacMode);
        pretend_link_changed(&mut h);
        let said = if leave {
            h.state.save(&h.sys).unwrap();
            crate::join::revert_report(crate::engine::Engine::new(&h.sys, Some(&h.cfg)).revert_all(Scope::Machine, None).unwrap())
        } else {
            h.clear();
            h.run(&MacMode).warnings
        };
        let want = "force-complain/usr.sbin.cupsd is no longer recognisably lgp's";
        assert!(said.iter().any(|w| w.contains(want) && w.contains("keeps usr.sbin.cupsd in complain mode")), "leave {leave}: {said:?}");
        assert!(link(&h, CUPSD).is_some());
        assert!(!h.fake.ran("apparmor_parser -r /etc"), "{:?}", h.fake.commands());
    }
}

/// AC4/AC6: config management may change lgp's link while the GPO still lists the
/// profile; the unlink or leave that comes later must still name it, or the admin never
/// learns which link holds the profile in complain mode. The refreshes in between say so
/// once, not every time, and leave is not held up by it.
#[test]
fn ac4_a_link_changed_while_listed_is_named_at_unlink_and_leave() {
    let want = "force-complain/usr.sbin.cupsd is no longer recognisably lgp's";
    for leave in [false, true] {
        let mut h = ubuntu();
        h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
        h.run(&MacMode);
        pretend_link_changed(&mut h);
        let r = h.run(&MacMode);
        assert_eq!(r.warnings.iter().filter(|w| w.contains(want)).count(), 1, "{r:?}");
        let r = h.run(&MacMode);
        assert!(r.warnings.is_empty(), "{r:?}");
        assert_eq!(complained(&h), [CUPSD]);
        let said = if leave {
            h.state.save(&h.sys).unwrap();
            let said = crate::join::revert_report(crate::engine::Engine::new(&h.sys, Some(&h.cfg)).revert_all(Scope::Machine, None).unwrap());
            let st = crate::state::State::load(&h.sys).unwrap();
            assert!(!st.cse.get(ID).is_some_and(crate::state::holds_records), "{:?}", st.cse.get(ID));
            said
        } else {
            h.clear();
            let r = h.run(&MacMode);
            assert!(complained(&h).is_empty());
            r.warnings
        };
        assert!(said.iter().any(|w| w.contains(want) && w.contains("keeps usr.sbin.cupsd in complain mode")), "leave {leave}: {said:?}");
        assert!(link(&h, CUPSD).is_some());
        assert!(!h.fake.ran("apparmor_parser -r /etc"), "{:?}", h.fake.commands());
    }
}

/// AC1: a mark a tool moved away from lgp's line is still lgp's; left behind, it would
/// stay in the file for good and a second one would join it at the next apply.
#[test]
fn ac1_a_separated_mark_goes_with_lgps_line() {
    let mut h = rocky(true, ROCKY_CONFIG);
    permissive(&mut h);
    h.run(&MacMode);
    let applied = h.file(SELINUX_CONFIG).unwrap();
    let mark = applied.split_inclusive('\n').find(|l| l.starts_with("# Set by Linux Group Policy")).unwrap().to_owned();
    let moved = format!("{mark}{}", applied.replacen(&mark, "", 1));
    h.put(SELINUX_CONFIG, &moved);
    let r = h.run(&MacMode);
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), applied);
    h.put(SELINUX_CONFIG, &moved);
    h.clear();
    let r = h.run(&MacMode);
    assert!(r.warnings.is_empty(), "{r:?}");
    assert_eq!(h.file(SELINUX_CONFIG).unwrap(), ROCKY_CONFIG);
}

/// AC4: the admin removes lgp's link and makes their own to the same target, and the
/// file system gives it lgp's freed inode: still theirs, and it stays.
#[test]
fn ac4_an_admins_link_on_a_reused_inode_is_theirs() {
    let mut h = ubuntu();
    h.enable("AppArmorComplainProfiles", &[("Profiles", Val::List(&[CUPSD]))]);
    h.run(&MacMode);
    let l = h.sys.path(format!("{FORCE_COMPLAIN_DIR}/{CUPSD}"));
    std::fs::remove_file(&l).unwrap();
    std::os::unix::fs::symlink("/etc/apparmor.d/usr.sbin.cupsd", &l).unwrap();
    pretend_inode_reused(&mut h);
    h.clear();
    h.run(&MacMode);
    assert_eq!(link(&h, CUPSD).unwrap(), std::path::Path::new("/etc/apparmor.d/usr.sbin.cupsd"));
    assert_eq!(h.fake.commands().len(), 1, "{:?}", h.fake.commands());
}
