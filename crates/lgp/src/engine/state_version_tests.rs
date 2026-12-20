//! iface-state-version in a whole refresh (`lgp update`, and the daemon's
//! refreshes, which run the same code): a state of a newer format stops it
//! before anything changes; a record one extension cannot read fails that
//! extension alone and is kept; the result files are a cache a refresh rebuilds.

use super::tests::motd;
use super::*;
use crate::cse::CseStatus;
use crate::state_paths::STATE_FILE;
use crate::sys::testing;

const ALPHA8: &[u8] = include_bytes!("../../tests/fixtures/state/alpha8-state.json");

/// Local Group Policy with a message of the day: a policy the Messages extension applies.
fn local_motd(sys: &Sys, text: &str) {
    let local = format!("{LOCAL_POLICY_DIR}/Machine/Registry.pol");
    std::fs::create_dir_all(sys.path(&local).parent().unwrap()).unwrap();
    std::fs::write(sys.path(&local), regpol::write(&motd(text))).unwrap();
}

fn read_motd(sys: &Sys) -> Option<String> {
    std::fs::read_to_string(sys.path("/etc/motd")).ok()
}

/// AC2: a refresh on a state of a newer format fails naming both formats,
/// applies nothing, saves no result and leaves the file byte for byte.
#[test]
fn state_version_ac2_a_refresh_refuses_a_newer_state_and_changes_nothing() {
    let (_d, sys, _fake) = testing::sys();
    local_motd(&sys, "local");
    let newer = br#"{"format": 2, "files": {}, "cse": {"packages": {"a newer shape": true}}}"#;
    sys.write_file(STATE_FILE, newer, 0o600).unwrap();
    let e = format!("{:#}", crate::update_machine(&sys, false).unwrap_err());
    assert!(e.contains("format 2") && e.contains("up to 1") && e.contains(STATE_FILE), "{e}");
    assert_eq!(sys.read_opt(STATE_FILE).unwrap().unwrap(), newer);
    assert_eq!(read_motd(&sys), None, "a policy was applied");
    assert!(rsop::load(&sys, "machine").unwrap().is_none(), "a result was saved");
}

/// AC3: a record the Software extension cannot read is that extension's error;
/// every other extension still applies, and the record is saved as it was.
#[test]
fn state_version_ac3_an_unreadable_record_fails_its_extension_alone() {
    let (_d, sys, _fake) = testing::sys();
    local_motd(&sys, "local");
    let newer = serde_json::json!({"installed_by_lgp": {"htop": {"version": "3"}}, "uninstall_when_removed": true});
    let mut st = State::default();
    st.cse.insert("packages".into(), newer.clone());
    st.save(&sys).unwrap();

    let r = crate::update_machine(&sys, false).unwrap();
    let pkgs = r.extensions.iter().find(|x| x.id == "packages").unwrap();
    assert_eq!(pkgs.status, CseStatus::Error);
    let detail = pkgs.detail.as_deref().unwrap_or_default();
    assert!(detail.contains("\"packages\"") && detail.contains("kept unchanged"), "{detail}");
    let failed: Vec<_> = r.extensions.iter().filter(|x| x.id != "packages" && x.status == CseStatus::Error).collect();
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(read_motd(&sys).as_deref(), Some("local\n"), "the Messages extension did not apply");
    assert_eq!(State::load(&sys).unwrap().cse["packages"], newer);
    // `lgp result` reports it.
    assert!(rsop::render(&rsop::load(&sys, "machine").unwrap().unwrap(), false).contains("cannot read the record \"packages\""));
}

/// A computer the Automatic Updates extension takes the apt path on (without an
/// os-release neither its apt nor its dnf path runs, and it reads no record).
fn ubuntu(sys: &Sys, fake: &crate::sys::testing::FakeRunner) {
    sys.write_file("/etc/os-release", b"ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n", 0o644).unwrap();
    fake.respond("dpkg-query -W -f=${Status} unattended-upgrades", 0, "install ok installed");
}

/// The records of the fixture a computer refresh reads ("join" is join's and
/// leave's: join::tests::state_version_ac1_join_reads_its_alpha8_record).
const READ_BY_A_REFRESH: [&str; 9] = ["firewall", "gnome", "gpp-tasks", "journald", "packages", "services", "sysctl", "time", "updates"];

/// AC1: every computer extension reads its record in the alpha's state.json (none
/// fails on reading it, the alphas' `reload_pending` and `restart_pending` bools
/// included), and the refresh saves it as format 1. That each record is read at
/// all is shown by making it unreadable in turn: its extension then fails on it.
#[test]
fn state_version_ac1_every_extension_reads_the_alpha8_records() {
    let alpha: serde_json::Value = serde_json::from_slice(ALPHA8).unwrap();
    let keys: Vec<&String> = alpha["cse"].as_object().unwrap().keys().filter(|k| *k != "join").collect();
    assert_eq!(keys, READ_BY_A_REFRESH, "a record of the fixture is not checked here");
    let base = crate::cse::gpp::scheduled_tasks::unit_base("backup");
    assert_eq!(alpha["cse"]["gpp-tasks"]["items"].as_object().unwrap().values().next().unwrap()["record"]["base"], base.as_str());

    let unread = |r: &Rsop| -> Vec<String> {
        r.extensions.iter().filter_map(|x| x.detail.as_deref()).filter(|d| d.contains("cannot read the record")).map(str::to_owned).collect()
    };
    let (_d, sys, fake) = testing::sys();
    ubuntu(&sys, &fake);
    sys.write_file(STATE_FILE, ALPHA8, 0o600).unwrap();
    let r = crate::update_machine(&sys, false).unwrap();
    assert!(unread(&r).is_empty(), "{:?}", unread(&r));
    let saved: serde_json::Value = serde_json::from_slice(&sys.read_opt(STATE_FILE).unwrap().unwrap()).unwrap();
    assert_eq!(saved["format"], 1);

    for key in READ_BY_A_REFRESH {
        let (_d, sys, fake) = testing::sys();
        ubuntu(&sys, &fake);
        let mut st = alpha.clone();
        st["cse"][key] = serde_json::json!("a newer shape");
        sys.write_file(STATE_FILE, st.to_string().as_bytes(), 0o600).unwrap();
        let r = crate::update_machine(&sys, false).unwrap();
        let failed = unread(&r);
        assert!(failed.len() == 1 && failed[0].contains(&format!("\"{key}\"")), "{key}: {failed:?}");
        assert_eq!(State::load(&sys).unwrap().cse[key], "a newer shape", "{key}");
    }
}

/// AC4: the result files under /var/lib/lgp/rsop are a cache: a damaged one does
/// not stop a refresh, which writes it again.
#[test]
fn state_version_ac4_a_damaged_result_file_is_rebuilt() {
    let (_d, sys, _fake) = testing::sys();
    local_motd(&sys, "local");
    sys.write_file("/var/lib/lgp/rsop/machine.json", b"{", 0o644).unwrap();
    let r = crate::update_machine(&sys, false).unwrap();
    assert_eq!(rsop::load(&sys, "machine").unwrap().unwrap().time, r.time);
    assert_eq!(read_motd(&sys).as_deref(), Some("local\n"));
}
