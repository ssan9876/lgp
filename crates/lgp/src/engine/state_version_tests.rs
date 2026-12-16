//! iface-state-version in a whole refresh (`lgp update`, and the daemon's
//! refreshes, which run the same code): a state of a newer format stops it
//! before anything changes; a record one extension cannot read fails that
//! extension alone and is kept; the result files are a cache a refresh rebuilds.

use super::tests::motd;
use super::*;
use crate::cse::CseStatus;
use crate::state::STATE_FILE;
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

/// AC1: every computer extension reads its record in the alpha's state.json (none
/// fails on reading it, the alphas' `reload_pending` and `restart_pending` bools
/// included), and the refresh saves it as format 1.
#[test]
fn state_version_ac1_every_extension_reads_the_alpha8_records() {
    let (_d, sys, _fake) = testing::sys();
    sys.write_file(STATE_FILE, ALPHA8, 0o600).unwrap();
    let r = crate::update_machine(&sys, false).unwrap();
    let unread: Vec<_> = r.extensions.iter().filter(|x| x.detail.as_deref().is_some_and(|d| d.contains("cannot read the record"))).collect();
    assert!(unread.is_empty(), "{unread:?}");
    let saved: serde_json::Value = serde_json::from_slice(&sys.read_opt(STATE_FILE).unwrap().unwrap()).unwrap();
    assert_eq!(saved["format"], 1);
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
