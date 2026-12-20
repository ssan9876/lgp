//! rsop-newer-refresh: a result this lgp cannot read (a newer lgp saved it, after
//! a downgrade, or it is damaged) is not taken for none where that would change
//! the system. Offline, the GPOs a refresh applies again are the ones the last
//! result lists: read as none, the extensions would undo them. A user refresh
//! builds on the computer's result. Online, the result is a cache the refresh
//! replaces (docs/COMPATIBILITY.md, "Caches").

use super::tests::{add_gpo, motd};
use super::*;
use crate::source::testing::Fixture;
use crate::source::Snapshot;
use crate::state_paths::STATE_FILE;
use crate::sys::testing;
use lgp_core::resolve::{Som, SomKind};
use lgp_core::sid::{Sid, AUTHENTICATED_USERS};

const MACHINE: &str = "/var/lib/lgp/rsop/machine.json";
const JDOE: &str = "/var/lib/lgp/rsop/user-jdoe.json";

fn joined() -> Config {
    Config {
        domain: "corp.example.com".into(),
        realm: "CORP.EXAMPLE.COM".into(),
        computer_account: "LINUX01$".into(),
        keytab: "/etc/krb5.keytab".into(),
        domain_controller: None,
        site: None,
        sssd_domain: None,
        network_timeout_secs: 5,
    }
}

/// A domain whose one GPO sets a message of the day.
fn domain(sys: &Sys) -> Fixture<'_> {
    let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
    let link = add_gpo(sys, &mut snap, "Linux Baseline", None, &motd("hello"));
    snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![link], block_inheritance: false }];
    Fixture::new(sys, snap)
}

/// Rewrites the result at `path` as a newer lgp would: a higher schema_version
/// and a field this lgp does not know.
fn make_newer(sys: &Sys, path: &str) -> Vec<u8> {
    let mut doc: serde_json::Value = serde_json::from_slice(&sys.read_opt(path).unwrap().unwrap()).unwrap();
    doc["schema_version"] = (rsop::SCHEMA_VERSION + 1).into();
    doc["a_newer_field"] = true.into();
    let bytes = serde_json::to_vec_pretty(&doc).unwrap();
    sys.write_file(path, &bytes, 0o644).unwrap();
    bytes
}

fn bytes(sys: &Sys, path: &str) -> Option<Vec<u8>> {
    sys.read_opt(path).unwrap()
}

fn is_newer(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.downcast_ref::<rsop::NewerResult>().is_some())
}

/// The worst case: offline (no source, or the domain read failed), a refresh on a
/// newer result fails before any extension runs, and changes nothing: the message
/// of the day the newer lgp's refresh applied stays, and so do the state and the
/// result, byte for byte.
#[test]
fn a_newer_result_stops_an_offline_refresh_before_anything_changes() {
    let (_d, sys, _fake) = testing::sys();
    let mut src = domain(&sys);
    Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    let applied = bytes(&sys, "/etc/motd").expect("the GPO's message of the day");
    let newer = make_newer(&sys, MACHINE);
    let state = bytes(&sys, STATE_FILE);

    let cfg = joined();
    let engine = Engine::new(&sys, Some(&cfg));
    src.fail = true;
    for (what, source) in [("no source", None), ("the domain read failed", Some(&src as &dyn PolicySource))] {
        let e = engine.refresh(source, &Principal::Machine, None, vec!["cannot reach corp.example.com".into()]).expect_err(what);
        assert!(is_newer(&e), "{what}: {e:#}");
        let text = format!("{e:#}");
        assert!(text.contains("nothing was changed") && text.contains(MACHINE) && text.contains("upgrade lgp"), "{what}: {text}");
        // Why the domain could not be read is in the error, not only in the
        // result it does not save (review of 50f89d1).
        assert!(text.contains("the domain cannot be read (cannot reach corp.example.com"), "{what}: {text}");
        assert!(source.is_none() || text.contains("domain controller unreachable"), "{what}: {text}");
        assert_eq!(bytes(&sys, "/etc/motd").as_ref(), Some(&applied), "{what}: an extension ran");
        assert_eq!(bytes(&sys, STATE_FILE), state, "{what}: the state was saved");
        assert_eq!(bytes(&sys, MACHINE).as_ref(), Some(&newer), "{what}: the newer result was replaced");
    }
}

/// Online, the result is a cache the refresh rebuilds: COMPATIBILITY.md lets a
/// refresh replace it, so the older lgp refreshes and writes its own.
#[test]
fn an_online_refresh_replaces_a_newer_result() {
    let (_d, sys, _fake) = testing::sys();
    let src = domain(&sys);
    Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    make_newer(&sys, MACHINE);
    std::fs::remove_file(sys.path("/etc/motd")).unwrap();

    let cfg = joined();
    let r = Engine::new(&sys, Some(&cfg)).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert!(r.online && r.applied.len() == 1, "{:?}", r.applied);
    assert!(bytes(&sys, "/etc/motd").is_some(), "the GPO was not applied");
    assert_eq!(rsop::load(&sys, "machine").unwrap().unwrap().time, r.time);
}

/// A user refresh builds on the computer's result (loopback, slow link settings,
/// the computer for targeting): with a newer one it stops, online too, before
/// anything changes; a computer refresh online replaces it and users go on.
/// The user's own newer result stops an offline user refresh like the computer's.
#[test]
fn a_user_refresh_stops_on_a_newer_result() {
    let (_d, sys, _fake) = testing::sys();
    let mut src = domain(&sys);
    let user = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
    let jdoe = Principal::User { name: "jdoe".into(), ccache: None };
    Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    make_newer(&sys, MACHINE);
    let state = bytes(&sys, STATE_FILE);

    let cfg = joined();
    let engine = Engine::new(&sys, Some(&cfg));
    let e = engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).expect_err("the computer's result is newer");
    // It names the computer refresh: `lgp update --user` would stop the same way.
    assert!(is_newer(&e) && format!("{e:#}").contains("the computer's last result") && format!("{e:#}").contains("`sudo lgp update`"), "{e:#}");
    assert_eq!(bytes(&sys, JDOE), None, "a user result was saved");
    assert_eq!(bytes(&sys, STATE_FILE), state, "the state was saved");
    // A damaged one too: read as none, the user would lose loopback processing.
    sys.write_file(MACHINE, b"{", 0o644).unwrap();
    let e = engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).expect_err("the computer's result is damaged");
    assert!(format!("{e:#}").contains(&format!("`sudo lgp update`) replaces it: corrupt {MACHINE}")), "{e:#}");
    assert_eq!(bytes(&sys, JDOE), None, "a user result was saved");
    assert_eq!(bytes(&sys, STATE_FILE), state, "the state was saved");

    engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).unwrap();

    let newer = make_newer(&sys, JDOE);
    let state = bytes(&sys, STATE_FILE);
    src.fail = true;
    let e = engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).expect_err("the user's result is newer");
    assert!(is_newer(&e) && format!("{e:#}").contains(JDOE), "{e:#}");
    assert_eq!(bytes(&sys, JDOE), Some(newer));
    assert_eq!(bytes(&sys, STATE_FILE), state, "the state was saved");
    src.fail = false;
    assert!(engine.refresh(Some(&src), &jdoe, Some(&user), vec![]).unwrap().online);
    assert!(rsop::load(&sys, "user-jdoe").unwrap().is_some());
}

/// A computer not joined has no domain to have cached GPOs from (`lgp leave`
/// removed the results): a newer result is replaced, so Local Group Policy still
/// applies after a downgrade.
#[test]
fn a_computer_not_joined_replaces_a_newer_result() {
    let (_d, sys, _fake) = testing::sys();
    let local = format!("{LOCAL_POLICY_DIR}/Machine/Registry.pol");
    sys.write_file(&local, &regpol::write(&motd("local")), 0o644).unwrap();
    let engine = Engine::new(&sys, None);
    engine.refresh(None, &Principal::Machine, None, vec![]).unwrap();
    make_newer(&sys, MACHINE);
    std::fs::remove_file(sys.path("/etc/motd")).unwrap();
    let r = engine.refresh(None, &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(r.applied.len(), 1, "{:?}", r.applied);
    assert!(bytes(&sys, "/etc/motd").is_some());
    assert!(rsop::load(&sys, "machine").unwrap().is_some());
}

/// A damaged result reverted every domain GPO offline, as a newer one did (review
/// of 50f89d1: an online refresh applied a message of the day, machine.json was
/// overwritten with `{`, and a joined offline refresh returned Ok with no GPO and
/// removed /etc/motd). Offline it now stops, naming the file, and changes
/// nothing; online it is still a cache the refresh replaces.
#[test]
fn a_damaged_result_stops_an_offline_refresh_and_an_online_one_replaces_it() {
    let (_d, sys, _fake) = testing::sys();
    let mut src = domain(&sys);
    Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    let applied = bytes(&sys, "/etc/motd").expect("the GPO's message of the day");
    sys.write_file(MACHINE, b"{", 0o644).unwrap();
    let state = bytes(&sys, STATE_FILE);

    let cfg = joined();
    let engine = Engine::new(&sys, Some(&cfg));
    src.fail = true;
    for (what, source) in [("no source", None), ("the domain read failed", Some(&src as &dyn PolicySource))] {
        let e = engine.refresh(source, &Principal::Machine, None, vec![]).expect_err(what);
        let text = format!("{e:#}");
        assert!(text.contains(&format!("with the domain reachable replaces it: corrupt {MACHINE}")), "{what}: {text}");
        assert_eq!(bytes(&sys, "/etc/motd").as_ref(), Some(&applied), "{what}: an extension ran");
        assert_eq!(bytes(&sys, STATE_FILE), state, "{what}: the state was saved");
        assert_eq!(bytes(&sys, MACHINE).as_deref(), Some(&b"{"[..]), "{what}: the result was replaced");
    }

    src.fail = false;
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(r.applied.len(), 1, "{:?}", r.applied);
    assert_eq!(bytes(&sys, "/etc/motd"), Some(applied));
    assert_eq!(rsop::load(&sys, "machine").unwrap().unwrap().time, r.time);
}
