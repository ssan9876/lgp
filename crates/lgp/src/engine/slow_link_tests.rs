//! Slow link detection in a whole refresh: which extensions run, and that a
//! skipped one keeps what it did before.

use super::tests::{add_gpo, motd};
use super::*;
use crate::cse::packages::SOFTWARE_INSTALLATION_CSE;
use crate::cse::scripts::SCRIPTS_CSE;
use crate::link::testing::link;
use crate::source::testing::Fixture;
use crate::source::Snapshot;
use crate::state_paths::{machine_scripts, user_scripts};
use crate::sys::testing::{self as systest, FakeRunner};
use lgp_core::regpol::{PolEntry, RegValue};
use lgp_core::resolve::{Som, SomKind};
use lgp_core::sid::{Sid, AUTHENTICATED_USERS};

const STARTUP_SCRIPT: &str = "/var/lib/lgp/scripts/machine/Startup/001-setup.sh";

/// "Linux Baseline": a message, htop (uninstalled again when the GPO goes), a
/// startup script and a logon script, plus `extra` computer values.
fn domain<'a>(sys: &'a Sys, extra: &[PolEntry]) -> Fixture<'a> {
    std::fs::create_dir_all(sys.path("/etc")).unwrap();
    std::fs::write(sys.path("/etc/os-release"), "ID=ubuntu\nID_LIKE=debian\nVERSION_ID=24.04\n").unwrap();
    let mut snap = Snapshot { dc: "dc1.corp.example.com".into(), sids: vec![Sid::well_known(AUTHENTICATED_USERS)], ..Default::default() };
    let gpo = add_gpo(sys, &mut snap, "Linux Baseline", None, &machine_entries(extra));
    let version = 1 | (1 << 16); // both halves edited
    snap.gpos.get_mut(&gpo.guid).unwrap().version = version;
    let dir = sys.path(gpo_cache_dir(&gpo.guid));
    std::fs::write(dir.join(".lgp-version"), version.to_string()).unwrap();
    for (folder, phase, script) in [("Machine", "Startup", "setup.sh"), ("User", "Logon", "map.sh")] {
        let scripts = dir.join(folder).join("Scripts");
        std::fs::create_dir_all(scripts.join(phase)).unwrap();
        std::fs::write(scripts.join("scripts.ini"), format!("[{phase}]\r\n0CmdLine={script}\r\n0Parameters=\r\n")).unwrap();
        std::fs::write(scripts.join(phase).join(script), "#!/bin/sh\ntrue\n").unwrap();
    }
    snap.soms = vec![Som { dn: "DC=corp,DC=example,DC=com".into(), kind: SomKind::Domain, links: vec![gpo], block_inheritance: false }];
    Fixture::new(sys, snap)
}

fn machine_entries(extra: &[PolEntry]) -> Vec<PolEntry> {
    let d = Definitions::builtin();
    let p = d.policy("SoftwareInstall").unwrap();
    let k = d.policy_key(p);
    let el = |id: &str| p.elements.iter().find(|e| e.id() == id).unwrap();
    let mut e = motd("baseline");
    e.push(PolEntry::new(&k, "SoftwareInstall", &RegValue::Dword(1)));
    e.push(PolEntry::new(d.list_key(p, el("Packages")), "Item1", &RegValue::String("htop".into())));
    e.push(PolEntry::new(&k, Definitions::element_value_name(p, el("UninstallWhenRemoved")), &RegValue::Dword(1)));
    e.extend_from_slice(extra);
    e
}

/// Rewrites the GPO's computer (or user) Registry.pol.
fn set_policy(src: &Fixture, folder: &str, entries: &[PolEntry]) {
    let guid = &src.snap.soms[0].links[0].guid;
    let dir = src.sys.path(gpo_cache_dir(guid)).join(folder);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Registry.pol"), lgp_core::regpol::write(entries)).unwrap();
}

fn dword(key: &str, name: &str, v: u32) -> PolEntry {
    PolEntry::new(key, name, &RegValue::Dword(v))
}

fn no_slow_link(guid: &str, v: u32) -> PolEntry {
    dword(&format!(r"{EXTENSION_POLICIES}\{guid}"), "NoSlowLink", v)
}

fn fast_ethernet(sys: &Sys, fake: &FakeRunner) {
    link(sys, fake, "eth0", &[("speed", "100\n")]);
}

/// Wi-Fi at 400 kbps: below the default 500.
fn slow_wifi(sys: &Sys, fake: &FakeRunner) {
    systest::install(sys, "iw");
    link(sys, fake, "wlan0", &[("wireless", "")]);
    fake.respond("iw dev wlan0 link", 0, "Connected to 00:11:22:33:44:55 (on wlan0)\n\ttx bitrate: 0.4 MBit/s\n");
}

fn status(r: &Rsop, id: &str) -> (CseStatus, Option<String>) {
    let x = r.extensions.iter().find(|x| x.id == id).unwrap_or_else(|| panic!("{id} did not report"));
    (x.status, x.detail.clone())
}

fn skipped(r: &Rsop) -> Vec<&str> {
    r.extensions.iter().filter(|x| x.detail.as_deref().is_some_and(|d| d.starts_with("skipped: slow link"))).map(|x| x.id.as_str()).collect()
}

fn jdoe() -> (UserInfo, Principal) {
    (UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() }, Principal::User { name: "jdoe".into(), ccache: None })
}

/// AC1: a 100 Mbit/s interface to the DC with no policy is fast; everything runs.
#[test]
fn a_fast_link_runs_every_extension() {
    let (_d, sys, fake) = systest::sys();
    fast_ethernet(&sys, &fake);
    let src = domain(&sys, &[]);
    let r = Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(r.link, Some(LinkInfo { kbps: Some(100_000), slow: false, threshold_kbps: 500, device: Some("eth0".into()) }));
    assert!(skipped(&r).is_empty(), "{:?}", r.extensions);
    assert_eq!(status(&r, "packages").0, CseStatus::Ok);
    assert!(fake.ran("apt-get install -y -q -o Dpkg::Options::=--force-confold htop"));
    assert!(sys.exists(STARTUP_SCRIPT));
    assert!(fake.ran("ip route get 10.0.0.10"), "measured once per refresh: {:?}", fake.commands());
    assert_eq!(fake.commands().iter().filter(|c| c.starts_with("ip route get")).count(), 1);
}

/// AC2: at 400 kbps Software and Scripts are not run: the GPO that goes away
/// takes its message with it, but htop stays installed and the startup script
/// queued, until the link is fast again.
#[test]
fn a_slow_link_skips_software_and_scripts_and_keeps_what_they_did() {
    let (_d, sys, fake) = systest::sys();
    fast_ethernet(&sys, &fake);
    let mut src = domain(&sys, &[]);
    let engine = Engine::new(&sys, None);
    engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    fake.respond("dpkg-query -W -f=${Status} htop", 0, "install ok installed");
    let state_before = State::load(&sys).unwrap();
    assert!(sys.exists("/etc/motd") && sys.exists(STARTUP_SCRIPT));

    slow_wifi(&sys, &fake);
    src.snap.soms.clear();
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    let link = r.link.clone().unwrap();
    assert_eq!((link.kbps, link.slow, link.device.as_deref()), (Some(400), true, Some("wlan0")));
    assert_eq!(skipped(&r), ["packages", "scripts"]);
    let why = Some("skipped: slow link (400 kbps < 500 kbps)".to_owned());
    assert_eq!(status(&r, "packages"), (CseStatus::NotApplicable, why.clone()));
    assert_eq!(status(&r, "scripts"), (CseStatus::NotApplicable, why));
    assert!(!sys.exists("/etc/motd"), "the other extensions run");
    assert!(!fake.ran("apt-get remove"), "no revert on a slow link");
    assert!(sys.exists(STARTUP_SCRIPT) && sys.exists(machine_scripts().manifest_file()));
    let state_after = State::load(&sys).unwrap();
    assert!(state_before.cse.contains_key("packages"));
    assert_eq!(state_before.cse.get("packages"), state_after.cse.get("packages"));
    let scripts = |s: &State| s.files.iter().filter(|(_, f)| f.owner == "scripts").map(|(p, f)| (p.clone(), f.clone())).collect::<Vec<_>>();
    assert!(!scripts(&state_before).is_empty());
    assert_eq!(scripts(&state_before), scripts(&state_after));

    fast_ethernet(&sys, &fake);
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert!(skipped(&r).is_empty());
    assert!(fake.ran("apt-get remove -y -q htop"));
    assert!(!sys.exists(STARTUP_SCRIPT));
}

/// AC3: "Configure Group Policy slow link detection" sets the threshold in
/// kbps for the computer, and for users from the user's own GPOs; 0 turns
/// detection off.
#[test]
fn the_threshold_comes_from_the_windows_policy() {
    let (_d, sys, fake) = systest::sys();
    fast_ethernet(&sys, &fake);
    let src = domain(&sys, &[dword(SYSTEM_POLICIES, "GroupPolicyMinTransferRate", 200_000)]);
    let engine = Engine::new(&sys, None);
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(status(&r, "packages").1.as_deref(), Some("skipped: slow link (100000 kbps < 200000 kbps)"));
    assert!(rsop::render(&r, false).contains("  Link to DC:          100000 kbps via eth0 (SLOW: 100000 kbps < 200000 kbps)\n"));

    slow_wifi(&sys, &fake);
    set_policy(&src, "Machine", &machine_entries(&[dword(SYSTEM_POLICIES, "GroupPolicyMinTransferRate", 0)]));
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(r.link.as_ref().map(|l| (l.slow, l.threshold_kbps)), Some((false, 0)));
    assert!(skipped(&r).is_empty());
    assert!(rsop::render(&r, false).contains("  Link to DC:          400 kbps via wlan0 (fast; slow link detection is off)\n"));

    // The computer's 0 is not the user's: their own GPOs (GPTransferRate_1) say 300.
    set_policy(&src, "User", &[dword(SYSTEM_POLICIES, "GroupPolicyMinTransferRate", 300)]);
    let (user, principal) = jdoe();
    let r = engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap();
    assert_eq!(r.link.as_ref().map(|l| (l.slow, l.threshold_kbps)), Some((false, 300)));
    set_policy(&src, "User", &[]);
    let r = engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap();
    assert_eq!(r.link.as_ref().map(|l| (l.slow, l.threshold_kbps)), Some((true, 500)));
    assert_eq!(skipped(&r), ["user-scripts"]);
}

/// AC4: "Allow processing across a slow network connection" (NoSlowLink = 0)
/// for the Scripts extension runs both script extensions, the user's too;
/// for Software Installation, Software. Unchecked (1) is the default: skipped.
#[test]
fn allow_processing_across_a_slow_link_per_extension() {
    let (_d, sys, fake) = systest::sys();
    slow_wifi(&sys, &fake);
    let src = domain(&sys, &[no_slow_link(SOFTWARE_INSTALLATION_CSE, 1)]);
    let engine = Engine::new(&sys, None);
    let (user, principal) = jdoe();
    let logon_script = user_scripts("jdoe").unwrap().script_file("Logon", 1, "map.sh").unwrap();

    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(skipped(&r), ["packages", "scripts"]);
    let u = engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap();
    assert_eq!(skipped(&u), ["user-scripts"]);
    assert!(!sys.exists(&logon_script));

    // GPMC writes the GUID as GroupPolicy.admx spells it; any case matches.
    set_policy(&src, "Machine", &machine_entries(&[no_slow_link(&SCRIPTS_CSE.to_ascii_lowercase(), 0)]));
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(skipped(&r), ["packages"]);
    assert_eq!(status(&r, "scripts").0, CseStatus::Ok);
    assert!(sys.exists(STARTUP_SCRIPT));
    let u = engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap();
    assert!(skipped(&u).is_empty(), "the computer's setting governs the user's scripts too");
    assert!(sys.exists(&logon_script));

    set_policy(&src, "Machine", &machine_entries(&[no_slow_link(SCRIPTS_CSE, 0), no_slow_link(SOFTWARE_INSTALLATION_CSE, 0)]));
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert!(skipped(&r).is_empty());
    assert!(fake.ran("apt-get install -y -q -o Dpkg::Options::=--force-confold htop"));
}

/// AC5: a WWAN device is slow when the computer's policy says so, whatever it
/// reports; a VPN device with no speed counts as fast.
#[test]
fn mobile_broadband_is_slow_when_the_policy_says_so() {
    let (_d, sys, fake) = systest::sys();
    link(&sys, &fake, "wwan0", &[]);
    let wwan = dword(SYSTEM_POLICIES, "SlowLinkDefaultFor3G", 1);
    let src = domain(&sys, &[]);
    let engine = Engine::new(&sys, None);
    assert!(skipped(&engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap()).is_empty());

    set_policy(&src, "Machine", &machine_entries(std::slice::from_ref(&wwan)));
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(status(&r, "packages").1.as_deref(), Some("skipped: slow link (wwan0 is mobile broadband)"));
    assert!(rsop::render(&r, false).contains("  Link to DC:          unknown speed via wwan0 (SLOW: wwan0 is mobile broadband)\n"));
    // A user refresh takes the WWAN setting from the computer.
    let (user, principal) = jdoe();
    assert_eq!(skipped(&engine.refresh(Some(&src), &principal, Some(&user), vec![]).unwrap()), ["user-scripts"]);

    link(&sys, &fake, "wg0", &[]);
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert_eq!(r.link.as_ref().map(|l| (l.kbps, l.slow)), Some((None, false)));
    assert!(skipped(&r).is_empty());
    assert!(rsop::render(&r, false).contains("  Link to DC:          unknown speed via wg0 (fast; threshold 500 kbps)\n"));
}

/// AC6: `lgp result --json` has the link.
#[test]
fn the_result_shows_the_link() {
    let (_d, sys, fake) = systest::sys();
    fast_ethernet(&sys, &fake);
    let src = domain(&sys, &[]);
    Engine::new(&sys, None).refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    let saved = rsop::load(&sys, "machine").unwrap().unwrap();
    assert!(rsop::render(&saved, true).contains("  Link to DC:          100000 kbps via eth0 (fast; threshold 500 kbps)\n"));
    let json = serde_json::to_value(&saved).unwrap();
    assert_eq!(json["link"], serde_json::json!({ "kbps": 100000, "slow": false, "threshold_kbps": 500, "device": "eth0" }));
}

/// AC7: `lgp leave` reverts Software and Scripts too on a slow link.
#[test]
fn leaving_runs_every_extension_whatever_the_link() {
    let (_d, sys, fake) = systest::sys();
    fast_ethernet(&sys, &fake);
    let src = domain(&sys, &[]);
    let engine = Engine::new(&sys, None);
    engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    fake.respond("dpkg-query -W -f=${Status} htop", 0, "install ok installed");
    slow_wifi(&sys, &fake);
    let results = engine.revert_all(Scope::Machine, None).unwrap();
    assert!(results.iter().all(|x| x.detail.as_deref().is_none_or(|d| !d.starts_with("skipped"))), "{results:?}");
    assert!(fake.ran("apt-get remove -y -q htop"));
    assert!(!sys.exists(STARTUP_SCRIPT));
}

/// AC8: offline there is no link to measure: nothing is skipped.
#[test]
fn an_offline_refresh_skips_nothing() {
    let (_d, sys, fake) = systest::sys();
    fast_ethernet(&sys, &fake);
    let mut src = domain(&sys, &[]);
    let engine = Engine::new(&sys, None);
    engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    slow_wifi(&sys, &fake);
    let measured = fake.commands().len();
    src.fail = true;
    let r = engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    assert!(!r.online);
    assert_eq!(r.link, None);
    assert!(skipped(&r).is_empty());
    assert!(!fake.commands()[measured..].iter().any(|c| c.starts_with("ip ") || c.starts_with("iw ")));
    assert!(rsop::render(&r, false).contains("  Link to DC:          unknown (offline)\n"));
    assert_eq!(serde_json::to_value(&r).unwrap()["link"], serde_json::Value::Null);
}

#[test]
fn only_extensions_that_wait_for_a_fast_link_are_skipped() {
    let slow = LinkInfo { kbps: Some(56), slow: true, threshold_kbps: 500, device: Some("ppp0".into()) };
    let none = NativeSettings::default();
    let waits: Vec<&str> = cse::all().iter().filter(|c| slow_link_skips(c.as_ref(), &slow, &none).is_some()).map(|c| c.id()).collect();
    assert_eq!(waits, ["packages", "scripts", "user-scripts"]);
    let fast = LinkInfo { slow: false, ..slow };
    assert!(cse::all().iter().all(|c| slow_link_skips(c.as_ref(), &fast, &none).is_none()));
}
