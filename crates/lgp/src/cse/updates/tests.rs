use super::*;
use crate::cse::testing::{Harness, Val};
use crate::cse::CseStatus;

const DPKG: &str = "dpkg-query -W -f=${Status} unattended-upgrades";
const IS_ENABLED: &str = "systemctl is-enabled dnf-automatic.timer";

/// Rocky 9's /etc/dnf/automatic.conf (trimmed).
const ROCKY_AUTOMATIC: &str = "[commands]\n\
#  What kind of upgrade to perform:\n\
# default                            = all available upgrades\n\
# security                           = only the security upgrades\n\
upgrade_type = default\n\
random_sleep = 0\n\
network_online_timeout = 60\n\
download_updates = yes\n\
apply_updates = no\n\
reboot = never\n\
reboot_command = \"shutdown -r +5 'Rebooting after applying package updates'\"\n\
\n\
[emitters]\n\
emit_via = stdio\n\
\n\
[email]\n\
email_from = root@example.com\n";

fn ubuntu() -> Harness {
    let h = Harness::new();
    h.fake.respond(DPKG, 0, "install ok installed");
    h
}

fn rocky(timer: &str) -> Harness {
    let mut h = Harness::new();
    h.distro = Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"");
    h.put(DNF_AUTOMATIC_CONF, ROCKY_AUTOMATIC);
    h.fake.respond(IS_ENABLED, if timer == "enabled" { 0 } else { 1 }, &format!("{timer}\n"));
    h
}

fn enable(h: &mut Harness, mode: &'static str) {
    h.enable(
        "AutomaticUpdates",
        &[("Mode", Val::Str(mode)), ("Time", Val::Str("02:30")), ("Reboot", Val::Str("when-needed")), ("RebootTime", Val::Str("4:15"))],
    );
}

fn count(h: &Harness, cmd: &str) -> usize {
    h.fake.commands().iter().filter(|c| *c == cmd).count()
}

/// AC4: each mode's apt.conf.d keys; "Off" sets Unattended-Upgrade "0"; revert removes the files.
#[test]
fn apt_keys_per_mode_and_revert() {
    for (mode, flags) in [("off", ["0", "0", "0"]), ("download", ["1", "1", "0"]), ("security", ["1", "1", "1"]), ("all", ["1", "1", "1"])] {
        let mut h = ubuntu();
        enable(&mut h, mode);
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::Ok, "{mode}: {:?}", r.detail);
        assert!(r.warnings.is_empty(), "{mode}: {:?}", r.warnings);
        let f = h.file(APT_CONF).unwrap();
        assert!(f.starts_with("// Managed by Linux Group Policy (lgp)"), "{f}");
        let [lists, download, install] = flags;
        assert!(f.contains(&format!("APT::Periodic::Update-Package-Lists \"{lists}\";\n")), "{mode}: {f}");
        assert!(f.contains(&format!("APT::Periodic::Download-Upgradeable-Packages \"{download}\";\n")), "{mode}: {f}");
        assert!(f.contains(&format!("APT::Periodic::Unattended-Upgrade \"{install}\";\n")), "{mode}: {f}");
        let installs = install == "1";
        assert_eq!(
            f.contains("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"04:15\";\n"),
            installs,
            "{mode}: {f}"
        );
        assert_eq!(f.contains("#clear Unattended-Upgrade::Allowed-Origins;\n"), installs, "{mode}");
        assert_eq!(f.contains("\t\"${distro_id}:${distro_codename}-security\";\n"), installs, "{mode}");
        assert_eq!(f.contains("\t\"${distro_id}:${distro_codename}-updates\";\n"), mode == "all", "{mode}");

        let (download_timer, upgrade_timer) = (h.file(APT_DOWNLOAD_TIMER_DROPIN), h.file(APT_UPGRADE_TIMER_DROPIN));
        let timer = match mode {
            "off" => {
                assert!(download_timer.is_none() && upgrade_timer.is_none());
                assert!(!h.fake.ran("systemctl"), "{:?}", h.fake.commands());
                None
            }
            "download" => {
                assert!(upgrade_timer.is_none());
                download_timer.map(|t| (t, "apt-daily.timer"))
            }
            _ => {
                assert!(download_timer.is_none());
                upgrade_timer.map(|t| (t, "apt-daily-upgrade.timer"))
            }
        };
        if let Some((t, unit)) = timer {
            assert!(t.ends_with("[Timer]\nOnCalendar=\nOnCalendar=*-*-* 02:30:00\nRandomizedDelaySec=0\n"), "{t}");
            assert!(h.fake.ran("systemctl daemon-reload"));
            assert!(h.fake.ran(&format!("systemctl try-restart {unit}")));
        }

        h.clear();
        h.run(&AutomaticUpdates);
        assert!(h.file(APT_CONF).is_none() && h.file(APT_DOWNLOAD_TIMER_DROPIN).is_none() && h.file(APT_UPGRADE_TIMER_DROPIN).is_none(), "{mode}");
        assert!(!h.sys.exists("/etc/systemd/system/apt-daily-upgrade.timer.d"), "{mode}");
        assert!(h.state.files.is_empty(), "{mode}");
    }
}

/// Disabled is Off; Debian uses its own origin patterns; a bad time is ignored with a warning.
#[test]
fn apt_disabled_debian_origins_and_bad_times() {
    let mut h = ubuntu();
    h.disable("AutomaticUpdates");
    h.run(&AutomaticUpdates);
    assert!(h.file(APT_CONF).unwrap().contains("APT::Periodic::Unattended-Upgrade \"0\";\n"));

    let mut h = ubuntu();
    h.distro = Distro::from_os_release("ID=debian\nVERSION_ID=\"13\"");
    h.enable("AutomaticUpdates", &[("Mode", Val::Str("security")), ("Time", Val::Str("25:00"))]);
    let r = h.run(&AutomaticUpdates);
    let f = h.file(APT_CONF).unwrap();
    assert!(f.contains("Unattended-Upgrade::Origins-Pattern {\n\t\"origin=Debian,codename=${distro_codename},label=Debian-Security\";\n"), "{f}");
    assert!(f.contains("Unattended-Upgrade::Automatic-Reboot \"false\";\n") && !f.contains("Automatic-Reboot-Time"), "{f}");
    assert!(!f.contains("label=Debian\";"), "security only");
    assert_eq!(r.warnings, ["ignored the run time \"25:00\": give it as HH:MM"]);
    assert!(h.file(APT_UPGRADE_TIMER_DROPIN).is_none(), "the distribution's schedule stays");
}

/// REV-enum-stored-1 (issue #193). AC3: a reboot setting that is none of the
/// items (here the wrong case) never restarts and warns naming it. AC5: a
/// known setting and none stored are applied as before, with no warning. A
/// mode that installs nothing never restarts, so its reboot setting is not read.
#[test]
fn enum_reads_ac3_ac5_an_unknown_reboot_setting_never_restarts_with_a_warning() {
    for (mode, stored, restarts) in [
        ("security", Some("When-Needed"), false),
        ("security", Some("when-needed"), true),
        ("all", Some("never"), false),
        ("all", None, false),
        ("download", Some("When-Needed"), false),
    ] {
        let mut h = ubuntu();
        let mut elements = vec![("Mode", Val::Str(mode)), ("Time", Val::Str("02:30")), ("RebootTime", Val::Str("4:15"))];
        elements.extend(stored.map(|v| ("Reboot", Val::Str(v))));
        h.enable("AutomaticUpdates", &elements);
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::Ok, "{mode} {stored:?}: {:?}", r.detail);
        let f = h.file(APT_CONF).unwrap();
        let reboot = match (mode, restarts) {
            ("download", _) => None,
            (_, true) => Some("Unattended-Upgrade::Automatic-Reboot \"true\";\nUnattended-Upgrade::Automatic-Reboot-Time \"04:15\";\n"),
            (_, false) => Some("Unattended-Upgrade::Automatic-Reboot \"false\";\n"),
        };
        match reboot {
            Some(line) => assert!(f.contains(line), "{mode} {stored:?}: {f}"),
            None => assert!(!f.contains("Automatic-Reboot"), "{mode} {stored:?}: {f}"),
        }
        assert_eq!(f.contains("Automatic-Reboot-Time"), restarts, "{mode} {stored:?}: {f}");
        if (mode, stored) == ("security", Some("When-Needed")) {
            assert_eq!(r.warnings, ["unknown reboot setting \"When-Needed\": using \"never\""], "AC3");
        } else {
            assert!(r.warnings.is_empty(), "AC5 {mode} {stored:?}: {:?}", r.warnings);
        }
    }
}

/// AC5: automatic.conf keys and the timer; revert restores the original file
/// byte for byte and disables the timer lgp enabled.
#[test]
fn dnf_automatic_security_and_revert() {
    let mut h = rocky("disabled");
    enable(&mut h, "security");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    let f = h.file(DNF_AUTOMATIC_CONF).unwrap();
    assert!(f.starts_with("# Managed by Linux Group Policy (lgp)"), "{f}");
    for line in [
        "upgrade_type = security\n",
        "random_sleep = 0\n",
        "download_updates = yes\n",
        "apply_updates = yes\n",
        "reboot = when-needed\n",
        "reboot_command = \"shutdown -r 04:15 'Rebooting after applying package updates'\"\n",
        "\n[emitters]\nemit_via = stdio\n",
    ] {
        assert!(f.contains(line), "{line}: {f}");
    }
    assert!(!f.contains("+5"), "{f}");
    assert!(h.file(DNF_TIMER_DROPIN).unwrap().contains("OnCalendar=*-*-* 02:30:00\n"));
    assert!(h.fake.ran("systemctl daemon-reload"));
    assert!(h.fake.ran("systemctl enable --now dnf-automatic.timer"));

    // The next refresh changes nothing.
    h.fake.respond(IS_ENABLED, 0, "enabled\n");
    let n = h.fake.commands().len();
    let r = h.run(&AutomaticUpdates);
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    assert_eq!(h.fake.commands()[n..], ["rpm -q --quiet dnf-automatic".to_string(), IS_ENABLED.to_string()]);

    // A lost backup: the copy is rebuilt from itself, with one header.
    let backup = h.state.files[DNF_AUTOMATIC_CONF].backup.clone().unwrap();
    std::fs::remove_file(h.sys.path(backup)).unwrap();
    assert!(h.run(&AutomaticUpdates).changes.is_empty());
    assert_eq!(h.file(DNF_AUTOMATIC_CONF).unwrap().matches("Managed by Linux Group Policy").count(), 1);
    std::fs::write(h.sys.path(h.state.files[DNF_AUTOMATIC_CONF].backup.clone().unwrap()), ROCKY_AUTOMATIC).unwrap();

    // "All updates": the default upgrade type; the timer stays as it is.
    enable(&mut h, "all");
    h.run(&AutomaticUpdates);
    assert!(h.file(DNF_AUTOMATIC_CONF).unwrap().contains("upgrade_type = default\n"));

    h.clear();
    h.run(&AutomaticUpdates);
    assert_eq!(h.file(DNF_AUTOMATIC_CONF).unwrap(), ROCKY_AUTOMATIC, "byte for byte");
    assert!(h.file(DNF_TIMER_DROPIN).is_none());
    assert_eq!(count(&h, "systemctl disable --now dnf-automatic.timer"), 1);
    assert!(h.state.files.is_empty());
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

/// dnf5 (Fedora 41 and later): no dnf-automatic package and no
/// /etc/dnf/automatic.conf, but dnf5-plugin-automatic with its conf.d and
/// dnf5-automatic.timer (dnf-automatic.timer is an alias `systemctl enable` refuses).
#[test]
fn dnf5_automatic_dropin_timer_and_revert() {
    let mut h = fedora("disabled");
    enable(&mut h, "security");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(
        h.file(DNF5_AUTOMATIC_DROPIN).unwrap(),
        "# Managed by Linux Group Policy (lgp): automatic updates.\n\
         # Changes made here are overwritten at the next policy refresh; change the GPO instead.\n\
         [commands]\nupgrade_type = security\ndownload_updates = yes\napply_updates = yes\nreboot = when-needed\n\
         reboot_command = \"shutdown -r 04:15 'Rebooting after applying package updates'\"\n"
    );
    assert!(h.file(DNF5_TIMER_DROPIN).unwrap().contains("OnCalendar=*-*-* 02:30:00\n"));
    assert!(h.file(DNF_AUTOMATIC_CONF).is_none() && h.file(DNF_TIMER_DROPIN).is_none());
    assert!(h.fake.ran("systemctl enable --now dnf5-automatic.timer"));
    assert!(!h.fake.commands().iter().any(|c| c.contains("dnf-automatic.timer")), "{:?}", h.fake.commands());

    // The next refresh changes nothing.
    h.fake.respond(IS_ENABLED5, 0, "enabled\n");
    let r = h.run(&AutomaticUpdates);
    assert!(r.changes.is_empty(), "{:?}", r.changes);

    h.clear();
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(h.file(DNF5_AUTOMATIC_DROPIN).is_none() && h.file(DNF5_TIMER_DROPIN).is_none());
    assert_eq!(count(&h, "systemctl disable --now dnf5-automatic.timer"), 1);
    assert!(h.state.files.is_empty());
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

/// AC5: a timer that was enabled before lgp stays enabled on revert.
#[test]
fn dnf_timer_enabled_before_lgp_stays() {
    let mut h = rocky("enabled");
    enable(&mut h, "download");
    h.run(&AutomaticUpdates);
    let f = h.file(DNF_AUTOMATIC_CONF).unwrap();
    assert!(f.contains("download_updates = yes\napply_updates = no\nreboot = never\n"), "{f}");
    assert!(!h.fake.ran("systemctl enable") && !h.fake.ran("systemctl disable"));
    assert!(h.fake.ran("systemctl try-restart dnf-automatic.timer"), "the new time");
    h.clear();
    h.run(&AutomaticUpdates);
    assert!(!h.fake.ran("systemctl enable") && !h.fake.ran("systemctl disable"), "{:?}", h.fake.commands());
    assert_eq!(h.file(DNF_AUTOMATIC_CONF).unwrap(), ROCKY_AUTOMATIC);
}

/// Removing the run time re-arms a timer that stays enabled, as writing it does:
/// the drop-in goes, and the running timer must drop lgp's time (apt does the same).
#[test]
fn dnf_revert_restarts_the_timer_it_keeps() {
    let mut h = rocky("enabled");
    enable(&mut h, "security");
    h.run(&AutomaticUpdates);
    assert!(h.file(DNF_TIMER_DROPIN).is_some());
    assert_eq!(count(&h, "systemctl try-restart dnf-automatic.timer"), 1);

    h.clear();
    let n = h.fake.commands().len();
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(h.file(DNF_TIMER_DROPIN).is_none());
    let revert = &h.fake.commands()[n..];
    let at = |c: &str| revert.iter().position(|x| x == c).unwrap_or_else(|| panic!("{c} not run: {revert:?}"));
    assert!(at("systemctl daemon-reload") < at("systemctl try-restart dnf-automatic.timer"), "{revert:?}");
    assert!(!revert.iter().any(|c| c.starts_with("systemctl enable") || c.starts_with("systemctl disable")), "{revert:?}");

    // Nothing left to change: no reload, no restart.
    let n = h.fake.commands().len();
    h.run(&AutomaticUpdates);
    assert!(!h.fake.commands()[n..].iter().any(|c| c.starts_with("systemctl")), "{:?}", &h.fake.commands()[n..]);
}

/// A drop-in removed while the timer is disabled or gone: reloaded, not restarted.
#[test]
fn dnf_revert_does_not_restart_a_timer_that_is_not_enabled() {
    for state in ["disabled", "masked", "not-found"] {
        let mut h = rocky("enabled");
        enable(&mut h, "security");
        h.run(&AutomaticUpdates);
        h.fake.respond(IS_ENABLED, 1, &format!("{state}\n"));
        h.clear();
        let n = h.fake.commands().len();
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::Ok, "{state}: {:?}", r.detail);
        let revert = &h.fake.commands()[n..];
        assert!(revert.iter().any(|c| c == "systemctl daemon-reload"), "{state}: {revert:?}");
        assert!(!revert.iter().any(|c| c.starts_with("systemctl try-restart")), "{state}: {revert:?}");
    }
}

fn systemctl_since(h: &Harness, n: usize) -> Vec<String> {
    h.fake.commands()[n..].iter().filter(|c| c.starts_with("systemctl")).cloned().collect()
}

/// Issue #32: after a failed re-arm the drop-in is already gone, so only the
/// recorded failure makes the next refreshes run systemctl again, until it
/// works; the timer would otherwise keep lgp's time while reported OK.
fn a_failed_restart_is_retried(mut h: Harness, restart: &str, retried: &[&str]) {
    enable(&mut h, "security");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    h.fake.respond(restart, 1, "");
    h.clear();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error, "{restart}");
    assert!(h.state.files.is_empty(), "the drop-in is gone");
    // A failed try-restart asks whether the unit is there (issue #43): it is.
    let load_state = restart.replace("try-restart", "show -p LoadState --value");
    for (code, status) in [(1, CseStatus::Error), (0, CseStatus::Ok)] {
        h.fake.respond(restart, code, "");
        let n = h.fake.commands().len();
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, status, "{restart}: {:?}", r.detail);
        let mut expected = retried.to_vec();
        if code != 0 {
            expected.push(&load_state);
        }
        assert_eq!(systemctl_since(&h, n), expected, "{restart}");
    }
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert!(systemctl_since(&h, n).is_empty(), "{:?}", &h.fake.commands()[n..]);
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

#[test]
fn dnf_a_failed_timer_restart_is_retried() {
    a_failed_restart_is_retried(
        rocky("enabled"),
        "systemctl try-restart dnf-automatic.timer",
        &[IS_ENABLED, "systemctl daemon-reload", "systemctl try-restart dnf-automatic.timer"],
    );
}

/// Both apt timers on the retry: the state does not say whose drop-in changed.
#[test]
fn apt_a_failed_timer_restart_is_retried() {
    a_failed_restart_is_retried(
        ubuntu(),
        "systemctl try-restart apt-daily-upgrade.timer",
        &["systemctl daemon-reload", "systemctl try-restart apt-daily.timer", "systemctl try-restart apt-daily-upgrade.timer"],
    );
}

/// A failed daemon-reload is retried the same way, before any restart.
#[test]
fn a_failed_daemon_reload_is_retried() {
    let mut h = rocky("enabled");
    enable(&mut h, "security");
    h.fake.respond("systemctl daemon-reload", 1, "");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error);
    assert_eq!(count(&h, "systemctl try-restart dnf-automatic.timer"), 0);
    h.fake.respond("systemctl daemon-reload", 0, "");
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert_eq!(systemctl_since(&h, n), [IS_ENABLED, "systemctl daemon-reload", "systemctl try-restart dnf-automatic.timer"]);
}

fn pending(h: &Harness) -> bool {
    h.state.cse_get::<UpdatesState>(ID).unwrap().reload_pending.is_some()
}

/// Issue #42: a failing re-arm never blocks "Off": `disable --now` runs on the
/// first refresh. A timer being disabled is not restarted (nothing to re-arm),
/// so a failing try-restart is not even run; a failing daemon-reload is kept
/// and reported Error at each refresh until it succeeds.
#[test]
fn dnf_off_disables_the_timer_though_the_reload_fails() {
    for failing in ["systemctl try-restart dnf-automatic.timer", "systemctl daemon-reload"] {
        let mut h = rocky("enabled");
        enable(&mut h, "security");
        assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
        h.fake.respond(failing, 1, "");
        enable(&mut h, "off");
        let n = h.fake.commands().len();
        let r = h.run(&AutomaticUpdates);
        let ran = systemctl_since(&h, n);
        assert!(ran.iter().any(|c| c == "systemctl disable --now dnf-automatic.timer"), "{failing}: {ran:?}");
        assert!(!ran.iter().any(|c| c.starts_with("systemctl try-restart")), "{failing}: nothing to re-arm: {ran:?}");
        assert_eq!(h.state.cse_get::<UpdatesState>(ID).unwrap().timer_was, "enabled", "{failing}");
        h.fake.respond(IS_ENABLED, 1, "disabled\n");
        if failing.ends_with("try-restart dnf-automatic.timer") {
            assert_eq!(r.status, CseStatus::Ok, "{failing}: {:?}", r.detail);
            assert!(!pending(&h), "{failing}");
            continue;
        }
        assert_eq!(r.status, CseStatus::Error, "{failing}");
        assert!(r.detail.as_deref().unwrap_or_default().contains("daemon-reload"), "{:?}", r.detail);
        assert!(pending(&h));
        let n = h.fake.commands().len();
        assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error, "still failing");
        assert_eq!(systemctl_since(&h, n), [IS_ENABLED, "systemctl daemon-reload"]);
        h.fake.respond(failing, 0, "");
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(!pending(&h));
        assert_eq!(count(&h, "systemctl disable --now dnf-automatic.timer"), 1);
    }
}

/// Issue #42: a first apply whose daemon-reload fails still enables the timer;
/// the reload, then the re-arm of the now enabled timer, are retried.
#[test]
fn dnf_first_apply_enables_the_timer_though_daemon_reload_fails() {
    let mut h = rocky("disabled");
    h.fake.respond("systemctl daemon-reload", 1, "");
    enable(&mut h, "security");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Error);
    assert!(h.fake.ran("systemctl enable --now dnf-automatic.timer"), "{:?}", h.fake.commands());
    assert!(r.changes.iter().any(|c| c == "enabled dnf-automatic.timer"), "{:?}", r.changes);
    let st: UpdatesState = h.state.cse_get(ID).unwrap();
    assert_eq!((st.timer_was.as_str(), st.reload_pending.is_some()), ("disabled", true));

    h.fake.respond(IS_ENABLED, 0, "enabled\n");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error, "still failing");
    h.fake.respond("systemctl daemon-reload", 0, "");
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert_eq!(systemctl_since(&h, n), [IS_ENABLED, "systemctl daemon-reload", "systemctl try-restart dnf-automatic.timer"]);
    assert_eq!(count(&h, "systemctl enable --now dnf-automatic.timer"), 1);
    assert!(!pending(&h));

    // Both failing: both reported.
    let mut h = rocky("disabled");
    h.fake.respond("systemctl daemon-reload", 1, "");
    h.fake.respond("systemctl enable --now dnf-automatic.timer", 1, "");
    enable(&mut h, "security");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Error);
    let detail = r.detail.unwrap_or_default();
    assert!(detail.contains("enable --now") && detail.contains("daemon-reload"), "{detail}");
    assert!(pending(&h));
}

/// Issue #42: the revert's disable of the timer lgp enabled runs though the
/// reload that drops lgp's run time fails, and the reload is retried.
#[test]
fn dnf_revert_disables_the_timer_though_daemon_reload_fails() {
    let mut h = rocky("disabled");
    enable(&mut h, "security");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    h.fake.respond(IS_ENABLED, 0, "enabled\n");
    h.fake.respond("systemctl daemon-reload", 1, "");
    h.clear();
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error);
    let ran = systemctl_since(&h, n);
    assert!(ran.iter().any(|c| c == "systemctl disable --now dnf-automatic.timer"), "{ran:?}");
    assert!(!ran.iter().any(|c| c.starts_with("systemctl try-restart")), "{ran:?}");
    assert!(h.state.files.is_empty());
    let st: UpdatesState = h.state.cse_get(ID).unwrap();
    assert_eq!((st.timer_was.as_str(), st.reload_pending.is_some()), ("", true), "put back; the reload still owed");
    // Issue #43: a record, so that `lgp leave` keeps the state and retries it.
    assert!(crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);

    h.fake.respond(IS_ENABLED, 1, "disabled\n");
    h.fake.respond("systemctl daemon-reload", 0, "");
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert_eq!(systemctl_since(&h, n), [IS_ENABLED, "systemctl daemon-reload"]);
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

const IS_ENABLED5: &str = "systemctl is-enabled dnf5-automatic.timer";

/// Fedora 41+ with dnf5-plugin-automatic and dnf5-automatic.timer `timer`.
fn fedora(timer: &str) -> Harness {
    let mut h = Harness::new();
    h.distro = Distro::from_os_release("ID=fedora\nVERSION_ID=45");
    h.fake.respond("rpm -q --quiet dnf-automatic", 1, "");
    h.fake.respond(IS_ENABLED5, if timer == "enabled" { 0 } else { 1 }, &format!("{timer}\n"));
    h
}

/// dnf5 follows the dnf rules (issues #42, #43): a failing daemon-reload never
/// blocks enabling or disabling dnf5-automatic.timer, it is kept as pending,
/// reported Error and retried until it works; a timer being disabled is not
/// re-armed; a failed re-arm of a timer that is masked or gone counts as done.
#[test]
fn dnf5_timer_follows_the_reload_failure_rules() {
    // First apply: the reload fails, the timer is enabled anyway.
    let mut h = fedora("disabled");
    h.fake.respond("systemctl daemon-reload", 1, "");
    enable(&mut h, "security");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Error);
    assert!(h.fake.ran("systemctl enable --now dnf5-automatic.timer"), "{:?}", h.fake.commands());
    let st: UpdatesState = h.state.cse_get(ID).unwrap();
    assert_eq!((st.timer_was.as_str(), st.reload_pending.is_some(), st.dnf5), ("disabled", true, true));
    h.fake.respond(IS_ENABLED5, 0, "enabled\n");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error, "still failing");
    h.fake.respond("systemctl daemon-reload", 0, "");
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert_eq!(systemctl_since(&h, n), [IS_ENABLED5, "systemctl daemon-reload", "systemctl try-restart dnf5-automatic.timer"]);
    assert!(!pending(&h));

    // Off while the reload fails: disabled at once, not re-armed, the reload retried.
    h.fake.respond("systemctl daemon-reload", 1, "");
    enable(&mut h, "off");
    let n = h.fake.commands().len();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error);
    let ran = systemctl_since(&h, n);
    assert!(ran.iter().any(|c| c == "systemctl disable --now dnf5-automatic.timer"), "{ran:?}");
    assert!(!ran.iter().any(|c| c.starts_with("systemctl try-restart")), "{ran:?}");
    assert!(pending(&h));
    h.fake.respond(IS_ENABLED5, 1, "disabled\n");
    h.fake.respond("systemctl daemon-reload", 0, "");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert!(!pending(&h));
    assert!(!h.fake.commands().iter().any(|c| c.contains(" dnf-automatic.timer")), "never the alias: {:?}", h.fake.commands());

    // A timer enabled before lgp, masked meanwhile: the failed re-arm at revert counts as done.
    let mut h = fedora("enabled");
    enable(&mut h, "security");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    h.fake.respond("systemctl try-restart dnf5-automatic.timer", 1, "");
    h.fake.respond("systemctl show -p LoadState --value dnf5-automatic.timer", 0, "masked\n");
    h.clear();
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(h.file(DNF5_TIMER_DROPIN).is_none());
    assert!(!pending(&h));
    assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
}

/// Issue #42, apt: "Off" is written on the first refresh though the reload
/// fails (nothing follows the reload there), and Error is reported until it works.
#[test]
fn apt_off_is_written_though_the_reload_fails() {
    let mut h = ubuntu();
    enable(&mut h, "security");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    h.fake.respond("systemctl daemon-reload", 1, "");
    enable(&mut h, "off");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error);
    assert!(h.file(APT_CONF).unwrap().contains("APT::Periodic::Unattended-Upgrade \"0\";\n"));
    assert!(h.file(APT_UPGRADE_TIMER_DROPIN).is_none());
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error, "still failing");
    h.fake.respond("systemctl daemon-reload", 0, "");
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Ok);
    assert!(!pending(&h));
}

/// "Off" stops a timer the admin enabled; revert enables it again.
#[test]
fn dnf_off_disables_the_timer_and_revert_enables_it() {
    let mut h = rocky("enabled");
    enable(&mut h, "off");
    h.run(&AutomaticUpdates);
    let f = h.file(DNF_AUTOMATIC_CONF).unwrap();
    assert!(f.contains("download_updates = no\napply_updates = no\n"), "{f}");
    assert!(h.file(DNF_TIMER_DROPIN).is_none());
    assert!(h.fake.ran("systemctl disable --now dnf-automatic.timer"));
    h.fake.respond(IS_ENABLED, 1, "disabled\n");
    h.clear();
    h.run(&AutomaticUpdates);
    assert!(h.fake.ran("systemctl enable --now dnf-automatic.timer"));
    assert_eq!(h.file(DNF_AUTOMATIC_CONF).unwrap(), ROCKY_AUTOMATIC);
}

/// A revert whose `systemctl enable` failed keeps the record and tries again.
#[test]
fn a_failed_timer_revert_is_tried_again() {
    let mut h = rocky("enabled");
    enable(&mut h, "off");
    h.run(&AutomaticUpdates);
    h.fake.respond(IS_ENABLED, 1, "disabled\n");
    h.fake.respond("systemctl enable --now dnf-automatic.timer", 1, "");
    h.clear();
    assert_eq!(h.run(&AutomaticUpdates).status, CseStatus::Error);
    let st: UpdatesState = h.state.cse_get(ID).unwrap();
    assert_eq!(st.timer_was, "enabled", "kept until put back");
    h.fake.respond("systemctl enable --now dnf-automatic.timer", 0, "");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert_eq!(count(&h, "systemctl enable --now dnf-automatic.timer"), 2);
    assert!(!crate::state::holds_records(&h.state.cse[ID]));
}

/// Linux Mint 22 and Pop!_OS 22.04's os-release (trimmed).
const MINT_22: &str = "NAME=\"Linux Mint\"\nID=linuxmint\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22\"\nVERSION_CODENAME=wilma\nUBUNTU_CODENAME=noble\n";
const POP_22_04: &str = "NAME=\"Pop!_OS\"\nID=pop\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"22.04\"\nVERSION_CODENAME=jammy\nUBUNTU_CODENAME=jammy\n";

/// Ubuntu's derivatives (ID_LIKE=ubuntu) take Ubuntu's origins literally, with
/// UBUNTU_CODENAME: unattended-upgrade would read `${distro_id}` and
/// `${distro_codename}` as the derivative's (Linuxmint, wilma) and install nothing.
#[test]
fn ubuntu_derivatives_name_ubuntu_and_its_codename() {
    for (os_release, c) in [(MINT_22, "noble"), (POP_22_04, "jammy")] {
        for mode in ["security", "all"] {
            let mut h = ubuntu();
            h.distro = Distro::from_os_release(os_release);
            enable(&mut h, mode);
            let r = h.run(&AutomaticUpdates);
            assert_eq!(r.status, CseStatus::Ok, "{c} {mode}: {:?}", r.detail);
            assert!(r.warnings.is_empty(), "{:?}", r.warnings);
            let f = h.file(APT_CONF).unwrap();
            let mut want = format!("Unattended-Upgrade::Allowed-Origins {{\n\t\"Ubuntu:{c}-security\";\n\t\"UbuntuESMApps:{c}-apps-security\";\n\t\"UbuntuESM:{c}-infra-security\";\n");
            if mode == "all" {
                want.push_str(&format!("\t\"Ubuntu:{c}\";\n\t\"Ubuntu:{c}-updates\";\n"));
            }
            want.push_str("};\n");
            assert!(f.ends_with(&format!("#clear Unattended-Upgrade::Origins-Pattern;\n{want}")), "{c} {mode}: {f}");
            assert!(!f.contains('$') && !f.contains("wilma"), "{f}");
            assert!(h.file(APT_UPGRADE_TIMER_DROPIN).is_some());
        }
    }
}

/// A derivative without UBUNTU_CODENAME: a warning, the extension not reported
/// OK, and nothing written (a file from an earlier refresh is removed).
#[test]
fn a_derivative_without_ubuntu_codename_is_not_applied() {
    let mut h = ubuntu();
    enable(&mut h, "all");
    h.run(&AutomaticUpdates);
    assert!(h.file(APT_CONF).is_some());

    h.distro = Distro::from_os_release("ID=somederivative\nID_LIKE=\"ubuntu debian\"\nVERSION_ID=\"1\"\nVERSION_CODENAME=one\n");
    for mode in ["security", "all"] {
        enable(&mut h, mode);
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::NotApplicable, "{mode}");
        assert_eq!(r.detail.as_deref(), Some("cannot set the update origins: no UBUNTU_CODENAME in os-release"));
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].starts_with("\"somederivative\" is like Ubuntu but its os-release has no UBUNTU_CODENAME"), "{:?}", r.warnings);
        assert!(h.file(APT_CONF).is_none() && h.file(APT_UPGRADE_TIMER_DROPIN).is_none(), "{mode}");
        assert!(h.state.files.is_empty(), "{mode}");
    }

    // Download only names no origin: applied as everywhere.
    enable(&mut h, "download");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(r.warnings.is_empty() && h.file(APT_CONF).unwrap().contains("APT::Periodic::Unattended-Upgrade \"0\";\n"));
}

/// LMDE 6's os-release (trimmed).
const LMDE_6: &str =
    "PRETTY_NAME=\"LMDE 6 (faye)\"\nNAME=\"LMDE\"\nVERSION_ID=\"6\"\nVERSION_CODENAME=faye\nID=linuxmint\nID_LIKE=debian\nDEBIAN_CODENAME=bookworm\n";

/// Debian's derivatives (ID_LIKE=debian, not like Ubuntu) take Debian's origins
/// literally, with DEBIAN_CODENAME: unattended-upgrade would read
/// `${distro_codename}` as the derivative's (faye) and install nothing.
#[test]
fn debian_derivatives_name_their_debian_codename() {
    for mode in ["security", "all"] {
        let mut h = ubuntu();
        h.distro = Distro::from_os_release(LMDE_6);
        enable(&mut h, mode);
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::Ok, "{mode}: {:?}", r.detail);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let f = h.file(APT_CONF).unwrap();
        let mut want = "Unattended-Upgrade::Origins-Pattern {\n\
\t\"origin=Debian,codename=bookworm,label=Debian-Security\";\n\
\t\"origin=Debian,codename=bookworm-security,label=Debian-Security\";\n"
            .to_owned();
        if mode == "all" {
            want.push_str("\t\"origin=Debian,codename=bookworm,label=Debian\";\n\t\"origin=Debian,codename=bookworm-updates\";\n");
        }
        want.push_str("};\n");
        assert!(f.ends_with(&format!("#clear Unattended-Upgrade::Origins-Pattern;\n{want}")), "{mode}: {f}");
        assert!(!f.contains('$') && !f.contains("faye"), "{f}");
    }
}

/// A Debian derivative without DEBIAN_CODENAME (Kali, Raspbian): a warning, the
/// extension not reported OK, and nothing written, as for Ubuntu's derivatives.
#[test]
fn a_debian_derivative_without_debian_codename_is_not_applied() {
    let mut h = ubuntu();
    h.distro = Distro::from_os_release(LMDE_6);
    enable(&mut h, "all");
    h.run(&AutomaticUpdates);
    assert!(h.file(APT_CONF).is_some());

    h.distro = Distro::from_os_release("ID=kali\nID_LIKE=debian\nVERSION_ID=\"2024.4\"\nVERSION_CODENAME=kali-rolling\n");
    for mode in ["security", "all"] {
        enable(&mut h, mode);
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::NotApplicable, "{mode}");
        assert_eq!(r.detail.as_deref(), Some("cannot set the update origins: no DEBIAN_CODENAME in os-release"));
        assert_eq!(
            r.warnings,
            ["\"kali\" is like Debian but its os-release has no DEBIAN_CODENAME: lgp cannot name Debian's update origins, so automatic updates are left to the distribution"]
        );
        assert!(h.file(APT_CONF).is_none() && h.file(APT_UPGRADE_TIMER_DROPIN).is_none(), "{mode}");
        assert!(h.state.files.is_empty(), "{mode}");
    }

    // Download only names no origin: applied as everywhere.
    enable(&mut h, "download");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
    assert!(r.warnings.is_empty() && h.file(APT_CONF).unwrap().contains("APT::Periodic::Unattended-Upgrade \"0\";\n"));
}

/// AC6: the package missing is a warning naming it, and nothing is written.
#[test]
fn a_missing_package_is_a_warning_and_writes_nothing() {
    let mut h = Harness::new();
    h.fake.respond(DPKG, 1, "");
    enable(&mut h, "security");
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Ok);
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].starts_with("unattended-upgrades is not installed") && r.warnings[0].contains("Software > Install packages"), "{:?}", r.warnings);
    assert!(h.state.files.is_empty() && h.file(APT_CONF).is_none());

    let mut h = rocky("disabled");
    h.fake.respond("rpm -q --quiet dnf-automatic", 1, "");
    h.fake.respond("rpm -q --quiet dnf5-plugin-automatic", 1, "");
    enable(&mut h, "all");
    let r = h.run(&AutomaticUpdates);
    assert!(r.warnings[0].starts_with("dnf-automatic is not installed"), "{:?}", r.warnings);
    assert_eq!(h.file(DNF_AUTOMATIC_CONF).unwrap(), ROCKY_AUTOMATIC);
    assert!(h.state.files.is_empty());
    assert!(!h.fake.ran("systemctl"), "{:?}", h.fake.commands());

    // Off with no package: nothing to stop, and nothing to say.
    enable(&mut h, "off");
    assert!(h.run(&AutomaticUpdates).warnings.is_empty());
}

/// Ubuntu's and Debian's file, whole, for Security and All: the origins of an
/// Ubuntu derivative leave both byte for byte as they were.
#[test]
fn ubuntu_and_debian_files_are_pinned() {
    let head = "// Managed by Linux Group Policy (lgp): automatic updates.\n\
// Changes made here are overwritten at the next policy refresh; change the GPO instead.\n\
APT::Periodic::Update-Package-Lists \"1\";\n\
APT::Periodic::Download-Upgradeable-Packages \"1\";\n\
APT::Periodic::Unattended-Upgrade \"1\";\n\
Unattended-Upgrade::Automatic-Reboot \"true\";\n\
Unattended-Upgrade::Automatic-Reboot-Time \"04:15\";\n\
#clear Unattended-Upgrade::Allowed-Origins;\n\
#clear Unattended-Upgrade::Origins-Pattern;\n";
    let ubuntu_security = "Unattended-Upgrade::Allowed-Origins {\n\
\t\"${distro_id}:${distro_codename}-security\";\n\
\t\"${distro_id}ESMApps:${distro_codename}-apps-security\";\n\
\t\"${distro_id}ESM:${distro_codename}-infra-security\";\n";
    let ubuntu_all = "\t\"${distro_id}:${distro_codename}\";\n\t\"${distro_id}:${distro_codename}-updates\";\n";
    let debian_security = "Unattended-Upgrade::Origins-Pattern {\n\
\t\"origin=Debian,codename=${distro_codename},label=Debian-Security\";\n\
\t\"origin=Debian,codename=${distro_codename}-security,label=Debian-Security\";\n";
    let debian_all = "\t\"origin=Debian,codename=${distro_codename},label=Debian\";\n\t\"origin=Debian,codename=${distro_codename}-updates\";\n";
    let ubuntu_os = "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\nVERSION_CODENAME=noble\nUBUNTU_CODENAME=noble";
    let debian_os = "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie";
    let cases = [
        (ubuntu_os, "security", format!("{head}{ubuntu_security}}};\n")),
        (ubuntu_os, "all", format!("{head}{ubuntu_security}{ubuntu_all}}};\n")),
        (debian_os, "security", format!("{head}{debian_security}}};\n")),
        (debian_os, "all", format!("{head}{debian_security}{debian_all}}};\n")),
    ];
    for (os_release, mode, want) in cases {
        let mut h = ubuntu();
        h.distro = Distro::from_os_release(os_release);
        enable(&mut h, mode);
        let r = h.run(&AutomaticUpdates);
        assert_eq!(r.status, CseStatus::Ok, "{os_release} {mode}: {:?}", r.detail);
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(h.file(APT_CONF).unwrap(), want, "{os_release} {mode}");
    }
}

#[test]
fn ini_keys_and_times() {
    let keys = [("a", "1".to_string()), ("b", "2".to_string())];
    assert_eq!(set_ini_keys("[x]\nb=0\n[commands]\n# a = 9\nb = 0\nb = 5\n\n[y]\n", "commands", &keys), "[x]\nb=0\n[commands]\n# a = 9\nb = 2\n\na = 1\n[y]\n");
    assert_eq!(set_ini_keys("[x]\nk = v", "commands", &keys), "[x]\nk = v\n\n[commands]\na = 1\nb = 2\n");
    assert_eq!(set_ini_keys("[commands]\na = 0", "commands", &keys), "[commands]\na = 1\nb = 2\n");
    assert_eq!(hhmm("3:05").as_deref(), Some("03:05"));
    assert_eq!(hhmm(" 23:59 ").as_deref(), Some("23:59"));
    for bad in ["24:00", "12:60", "12:5", "+1:00", "noon", "12", ""] {
        assert_eq!(hhmm(bad), None, "{bad}");
    }
}

/// iface-state-version: a record that does not read stops the extension before
/// any change, on the apt and the dnf path: no file written, the record kept.
#[test]
fn state_version_an_unreadable_record_changes_nothing() {
    let newer = serde_json::json!({"timer_was": ["a", "newer", "shape"]});
    let mut h = ubuntu();
    enable(&mut h, "all");
    h.state.cse.insert(ID.into(), newer.clone());
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert!(h.file(APT_CONF).is_none());
    assert_eq!(h.state.cse[ID], newer);

    let mut h = rocky("disabled");
    enable(&mut h, "all");
    h.state.cse.insert(ID.into(), newer.clone());
    let r = h.run(&AutomaticUpdates);
    assert_eq!(r.status, CseStatus::Error, "{r:?}");
    assert_eq!(h.file(DNF_AUTOMATIC_CONF).as_deref(), Some(ROCKY_AUTOMATIC));
    assert!(h.file(DNF_TIMER_DROPIN).is_none());
    assert!(!h.fake.commands().iter().any(|c| c.starts_with("systemctl enable") || c.starts_with("systemctl daemon-reload")), "{:?}", h.fake.commands());
    assert_eq!(h.state.cse[ID], newer);
}
