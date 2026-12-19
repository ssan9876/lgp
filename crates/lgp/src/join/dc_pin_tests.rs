//! Issue #69 (Orchid bug 39, docs/LAB.md "Several domain controllers", row
//! M5c): `lgp join --dc` is for the join only, and `domain_controller` in
//! lgp.toml (an older join's, or an admin's) is a preferred domain controller:
//! a refresh and `lgp leave` try it first and fall back to discovery when it
//! does not answer, with one warning. The change watch's test is in daemon.rs.
use super::*;
use crate::ad::{discover::preferred_info_secs, AdSource};
use crate::sys::testing::{self, install, FakeRunner};

const DCA: &str = "dca.example.test";
const DCB: &str = "dcb.example.test";
/// lgp.toml's `network_timeout_secs`, as join writes it.
const T: u64 = NETWORK_TIMEOUT_SECS;
const NO_SERVER: &str = "ldap_sasl_interactive_bind: Can't contact LDAP server (-1)";

fn ldap(dc: &str) -> String {
    format!("ldapsearch -LLL -o ldif-wrap=no -o nettimeout={T} -l {T} -Q -N -Y GSSAPI -H ldap://{dc}")
}

fn preferred_info(dc: &str) -> String {
    format!("adcli info --domain-controller={dc} -- example.test")
}

/// A computer lgp-ubu24 that can join example.test: discovery finds dca,
/// dcb answers when named, and both serve the rootDSE and the computer (any
/// other search: SOMs without links).
fn domain() -> (tempfile::TempDir, Sys, FakeRunner) {
    let (d, sys, fake) = testing::sys();
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"] {
        install(&sys, program);
    }
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    fake.respond(
        "adcli info",
        0,
        "[domain]\ndomain-name = example.test\ndomain-controller = dca.example.test\ndomain-controllers = dca.example.test dcb.example.test\n",
    );
    fake.respond(&preferred_info(DCB), 0, "[domain]\ndomain-name = example.test\ndomain-controller = dcb.example.test\n");
    for dc in [DCA, DCB] {
        fake.respond(&ldap(dc), 0, "dn: \ndefaultNamingContext: DC=example,DC=test\nconfigurationNamingContext: CN=Configuration,DC=example,DC=test\n");
        let computer = format!("{} -b DC=example,DC=test -s sub (&(objectCategory=computer)(sAMAccountName=LGP-UBU24$))", ldap(dc));
        fake.respond(&computer, 0, "dn: CN=LGP-UBU24,OU=Linux,DC=example,DC=test\nobjectSid:: AQUAAAAAAAUVAAAAAQAAAAIAAAADAAAAUQQAAA==\nprimaryGroupID: 515\n");
    }
    (d, sys, fake)
}

/// dcb stops answering: `adcli info` naming it fails, and so does LDAP.
fn dcb_down(fake: &FakeRunner) {
    fake.respond(&preferred_info(DCB), 1, "");
    fake.respond(&ldap(DCB), 255, NO_SERVER);
}

fn join_args(dc: Option<&str>) -> JoinArgs {
    JoinArgs {
        domain: "example.test".into(),
        user: "Administrator".into(),
        ou: None,
        computer_name: None,
        dc: dc.map(str::to_owned),
        password_stdin: true,
        no_install: true,
        fully_qualified_names: false,
    }
}

/// Joined without `--dc`, then lgp.toml given `domain_controller = "dcb..."`,
/// as a join by an lgp before the fix wrote it for `--dc`, or as an admin edits it.
fn joined_preferring_dcb(sys: &Sys) -> Config {
    join(sys, &join_args(None), &mut std::io::sink()).unwrap();
    let mut cfg = Config::require(sys).unwrap();
    cfg.domain_controller = Some(DCB.into());
    cfg.save(sys).unwrap();
    cfg
}

fn adcli_infos(fake: &FakeRunner) -> Vec<String> {
    fake.commands().into_iter().filter(|c| c.starts_with("adcli info")).collect()
}

/// The warnings `lines` has that name `dc`.
fn warnings_naming(lines: &[(log::Level, String)], dc: &str) -> Vec<String> {
    lines.iter().filter(|(l, m)| *l == log::Level::Warn && m.contains(dc)).map(|(_, m)| m.clone()).collect()
}

/// What the network commands run since `fake`'s log was cleared may take at
/// most, together: the worst case of a refresh's discovery.
fn worst_case_secs(fake: &FakeRunner) -> u64 {
    let cmds = fake.cmds.lock().unwrap();
    cmds.iter().filter(|c| c.program == "adcli" || c.program == "ldapsearch").map(|c| c.timeout.expect("a network command without a limit").as_secs()).sum()
}

fn clear(fake: &FakeRunner) {
    fake.log.lock().unwrap().clear();
    fake.cmds.lock().unwrap().clear();
}

/// `lgp join --dc dcb` finds and joins through dcb, and writes no
/// `domain_controller` to lgp.toml: a refresh then discovers one (dca), as
/// on Windows after `Add-Computer -Server`.
#[test]
fn join_dc_joins_through_it_and_writes_no_preferred_domain_controller() {
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(Some(DCB)), &mut std::io::sink()).unwrap();
    assert!(fake.ran(&preferred_info(DCB)), "{:?}", fake.commands());
    let joins = fake.cmds_of("adcli join");
    assert!(joins.len() == 1 && joins[0].args.contains(&format!("--domain-controller={DCB}")), "{joins:?}");
    let toml = std::fs::read_to_string(sys.path(crate::config::CONFIG_PATH)).unwrap();
    assert!(!toml.contains("domain_controller"), "lgp.toml after join --dc:\n{toml}");
    let cfg = Config::require(&sys).unwrap();
    assert_eq!(cfg.domain_controller, None);

    clear(&fake);
    let conn = AdSource::discover(&sys, &cfg, "FILE:/nonexistent").unwrap();
    assert_eq!(conn.dc, DCA);
    assert_eq!(adcli_infos(&fake), ["adcli info -- example.test"]);
}

/// The reproduction of #69, on a computer an older lgp joined with `--dc
/// dcb`: while dcb answers, a refresh reads from it; when it stops, the
/// refresh reads from dca, which discovery finds, online, and logs one warning
/// naming both.
#[test]
fn a_refresh_falls_back_from_a_preferred_domain_controller_that_does_not_answer() {
    let (_d, sys, fake) = domain();
    let cfg = joined_preferring_dcb(&sys);

    clear(&fake);
    let mut found = None;
    let lines = crate::daemon::tests::logged(|| found = Some(AdSource::discover(&sys, &cfg, "FILE:/nonexistent")));
    assert_eq!(found.take().unwrap().unwrap().dc, DCB, "the preferred domain controller answers");
    assert_eq!(adcli_infos(&fake), [preferred_info(DCB)], "no discovery");
    assert!(lines.iter().all(|(l, _)| *l != log::Level::Warn), "{lines:?}");

    dcb_down(&fake);
    clear(&fake);
    let lines = crate::daemon::tests::logged(|| found = Some(AdSource::discover(&sys, &cfg, "FILE:/nonexistent")));
    let found = found.unwrap().map(|c| c.dc).map_err(|e| format!("{e:#}"));
    assert_eq!(found.as_deref(), Ok(DCA), "adcli info runs: {:?}", adcli_infos(&fake));
    assert_eq!(adcli_infos(&fake), [preferred_info(DCB), "adcli info -- example.test".to_owned()]);
    assert!(!fake.ran(&ldap(DCB)), "dcb not asked again after adcli: {:?}", fake.commands());
    let warned = warnings_naming(&lines, DCB);
    assert!(warned.len() == 1 && warned[0].contains("preferred domain controller") && warned[0].contains(&format!("reading from {DCA}")), "{lines:?}");

    // The whole computer refresh, as `lgp update` runs it: online, from dca.
    let mut rsop = None;
    let lines = crate::daemon::tests::logged(|| rsop = Some(crate::update_machine(&sys, false).unwrap()));
    let rsop = rsop.unwrap();
    assert!(rsop.online && rsop.dc.as_deref() == Some(DCA), "refresh online={} dc={:?} errors={:?}", rsop.online, rsop.dc, rsop.errors);
    assert_eq!(warnings_naming(&lines, DCB).len(), 1, "{lines:?}");
}

/// The preferred domain controller's `adcli info` answers, but its LDAP does
/// not: the refresh falls back too.
#[test]
fn a_preferred_domain_controller_whose_ldap_fails_falls_back_too() {
    let (_d, sys, fake) = domain();
    let cfg = joined_preferring_dcb(&sys);
    fake.respond(&ldap(DCB), 255, NO_SERVER);
    clear(&fake);
    let mut found = None;
    let lines = crate::daemon::tests::logged(|| found = Some(AdSource::discover(&sys, &cfg, "FILE:/nonexistent")));
    assert_eq!(found.unwrap().unwrap().dc, DCA);
    let warned = warnings_naming(&lines, DCB);
    assert!(warned.len() == 1 && warned[0].contains("Can't contact LDAP server"), "{lines:?}");

    // Neither answers: the refresh fails with discovery's error, after one warning.
    fake.respond(&ldap(DCA), 255, NO_SERVER);
    let mut found = None;
    let lines = crate::daemon::tests::logged(|| found = Some(AdSource::discover(&sys, &cfg, "FILE:/nonexistent")));
    let err = format!("{:#}", found.unwrap().unwrap_err());
    assert!(err.contains(&format!("the rootDSE on {DCA} failed")), "{err}");
    let warned = warnings_naming(&lines, DCB);
    assert!(warned.len() == 1 && warned[0].contains("discovery found none either"), "{lines:?}");
}

/// The fallback's cost is bounded: a refresh whose preferred domain
/// controller answers nothing (row M5c) takes at most the preferred
/// `adcli info`'s limit (the network timeout) longer than one without a
/// preferred domain controller, and one whose LDAP fails too at most one rootDSE
/// read more; neither doubles it at the default timeout. Measured as the sum
/// of the limits of the network commands each runs (the fake answers at once).
#[test]
fn the_fallback_adds_at_most_one_attempt_on_the_preferred_domain_controller() {
    let (_d, sys, fake) = domain();
    let mut cfg = joined_preferring_dcb(&sys);
    let discover = |cfg: &Config| {
        clear(&fake);
        AdSource::discover(&sys, cfg, "FILE:/nonexistent").unwrap();
        worst_case_secs(&fake)
    };
    let answering = discover(&cfg);
    cfg.domain_controller = None;
    let without = discover(&cfg);
    assert_eq!(without, 30 + (T + 10), "adcli info, and the rootDSE");
    assert!(answering <= without, "the preferred domain controller answering: {answering} s, without one: {without} s");

    cfg.domain_controller = Some(DCB.into());
    fake.respond(&preferred_info(DCB), 1, "");
    let silent = discover(&cfg);
    assert_eq!(silent, without + preferred_info_secs(T));
    assert_eq!(preferred_info_secs(T), T, "the preferred one has the network timeout to answer");

    fake.respond(&preferred_info(DCB), 0, "[domain]\ndomain-name = example.test\ndomain-controller = dcb.example.test\n");
    fake.respond(&ldap(DCB), 255, NO_SERVER);
    let ldap_fails = discover(&cfg);
    assert_eq!(ldap_fails, without + preferred_info_secs(T) + (T + 10));
    assert!(silent < 2 * without && ldap_fails < 2 * without, "{silent} s, {ldap_fails} s, without: {without} s");
}

/// `lgp leave -U` deletes the computer account through the preferred domain
/// controller while it answers; when it does not, through the one adcli
/// finds, with one warning naming it. The step's limit stays what it was
/// without a preferred domain controller (bug #40, issue #70, is not fixed here).
#[test]
fn leave_falls_back_from_a_preferred_domain_controller_that_does_not_answer() {
    for down in [false, true] {
        let (_d, sys, fake) = domain();
        joined_preferring_dcb(&sys);
        if down {
            dcb_down(&fake);
        }
        clear(&fake);
        let mut out = Vec::new();
        let args = LeaveArgs { user: Some("Administrator".into()), password_stdin: true, keep_policy: false };
        leave(&sys, &args, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let deletes = fake.cmds_of("adcli delete-computer");
        assert_eq!(deletes.len(), 1, "{:?}", fake.commands());
        let named = deletes[0].args.contains(&format!("--domain-controller={DCB}"));
        assert_eq!(named, !down, "{:?}", deletes[0].args);
        assert_eq!(deletes[0].args.last().map(String::as_str), Some("LGP-UBU24"));
        assert_eq!(adcli_infos(&fake), [preferred_info(DCB)], "no discovery of lgp's own: adcli finds one");
        assert_eq!(worst_case_secs(&fake), DELETE_SECS, "the preferred domain controller's time comes out of adcli's");
        let warned: Vec<&str> = text.lines().filter(|l| l.contains("warning:") && l.contains(DCB)).collect();
        assert_eq!(warned.len(), usize::from(down), "{text}");
    }
    // Without a preferred domain controller, as before.
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(None), &mut std::io::sink()).unwrap();
    clear(&fake);
    leave(&sys, &LeaveArgs { user: Some("Administrator".into()), password_stdin: true, keep_policy: false }, &mut std::io::sink()).unwrap();
    assert!(adcli_infos(&fake).is_empty(), "{:?}", fake.commands());
    assert_eq!(worst_case_secs(&fake), DELETE_SECS);
}
