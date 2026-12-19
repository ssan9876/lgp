//! Issue #69 (Orchid bug 39, docs/LAB.md "Several domain controllers", row
//! M5c): `lgp join --dc` is for the join and its first refresh only, and `domain_controller` in
//! lgp.toml (an older join's, or an admin's) is a preferred domain controller:
//! a refresh and `lgp leave` try it first and fall back to discovery when it
//! does not answer, and a refresh warns once for each change ([`preferred`]).
//! The change watch's tests are in daemon.rs.
use super::*;
use crate::ad::preferred::{self, Asker};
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
    let found = AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Refresh).unwrap();
    assert_eq!((found.conn.dc.as_str(), found.note), (DCA, None));
    assert_eq!(adcli_infos(&fake), ["adcli info -- example.test"]);
}

/// Owner answer to question #130: `--dc` covers the join and its first
/// refresh. Join hands the domain controller to that refresh (lgp.service's
/// `lgp update`, another process) in a one-shot file, 0600, which the
/// computer refresh takes: it reads from dcb and removes the file; the
/// second refresh discovers. A user's refresh never reads it; `lgp leave`
/// removes one left; a plain join writes none.
#[test]
fn join_dc_covers_the_first_refresh_only() {
    use crate::ad::join_dc::JOIN_DC;
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(Some(DCB)), &mut std::io::sink()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(sys.path(JOIN_DC)).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!std::fs::read_to_string(sys.path(crate::config::CONFIG_PATH)).unwrap().contains(DCB), "never in lgp.toml");

    // A user's refresh (here at logon) leaves it to the computer's.
    clear(&fake);
    let jdoe = crate::cse::UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
    let _ = crate::update_user(&sys, &jdoe, Some(crate::cse::Logon { ccache: None, session: None }), 15);
    assert!(sys.exists(JOIN_DC) && !fake.ran(&preferred_info(DCB)), "{:?}", fake.commands());

    let (dcs, warned, asked) = refreshes(&sys, &fake, 2);
    assert_eq!(dcs, [Some(DCB.to_owned()), Some(DCA.to_owned())], "the first from the join's domain controller, the second discovered");
    assert_eq!((warned.len(), asked), (0, 1));
    assert!(!sys.exists(JOIN_DC), "taken by the first refresh");

    // Left by a join whose service never started: leave removes it.
    crate::ad::join_dc::write(&sys, "example.test", DCB, preferred::now()).unwrap();
    leave(&sys, &LeaveArgs { user: None, password_stdin: false, keep_policy: false }, &mut std::io::sink()).unwrap();
    assert!(!sys.exists(JOIN_DC));

    // A plain join writes none (and removes one an earlier attempt left).
    let (_d, sys, _fake) = domain();
    crate::ad::join_dc::write(&sys, "example.test", DCB, preferred::now()).unwrap();
    join(&sys, &join_args(None), &mut std::io::sink()).unwrap();
    assert!(!sys.exists(JOIN_DC));
}

/// A stale hand-off (older than 10 minutes) or one about another domain is
/// ignored and removed: the refresh discovers.
#[test]
fn a_stale_or_foreign_join_dc_is_ignored_and_removed() {
    use crate::ad::join_dc::{write, FRESH_SECS, JOIN_DC};
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(None), &mut std::io::sink()).unwrap();
    for (domain, at) in [("example.test", preferred::now() - FRESH_SECS - 60), ("other.test", preferred::now())] {
        write(&sys, domain, DCB, at).unwrap();
        let (dcs, warned, asked) = refreshes(&sys, &fake, 1);
        assert_eq!((dcs, warned.len(), asked), (vec![Some(DCA.to_owned())], 0, 0), "{domain}");
        assert!(!sys.exists(JOIN_DC), "{domain}");
    }
}

/// The join's domain controller stops answering before the first refresh:
/// it reads from dca, which discovery finds, with one warning naming both;
/// the next refresh neither asks dcb nor warns.
#[test]
fn a_failing_join_dc_falls_back_with_one_warning() {
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(Some(DCB)), &mut std::io::sink()).unwrap();
    dcb_down(&fake);
    let (dcs, warned, asked) = refreshes(&sys, &fake, 2);
    assert_eq!((dcs, asked), (vec![Some(DCA.to_owned()); 2], 1));
    assert!(
        warned.len() == 1
            && warned[0].contains(&format!("the domain controller lgp join used, {DCB}, did not answer"))
            && warned[0].contains(&format!("reading from {DCA}")),
        "{warned:?}"
    );
    assert!(!sys.exists(crate::ad::join_dc::JOIN_DC));
}

/// The record of the preferred domain controller's failure, made as old as
/// [`preferred::RECHECK_SECS`]: due to be asked again.
fn an_hour_later(sys: &Sys) {
    let mut record: serde_json::Value = serde_json::from_slice(&sys.read_opt(preferred::RECORD).unwrap().unwrap()).unwrap();
    record["at"] = (record["at"].as_u64().unwrap() - preferred::RECHECK_SECS).into();
    sys.write_file(preferred::RECORD, record.to_string().as_bytes(), 0o644).unwrap();
}

/// Computer refreshes, as `lgp update` runs them: (domain controller, the
/// warnings naming dcb, the `adcli info` naming dcb run).
fn refreshes(sys: &Sys, fake: &FakeRunner, n: usize) -> (Vec<Option<String>>, Vec<String>, usize) {
    clear(fake);
    let mut dcs = Vec::new();
    let lines = crate::daemon::tests::logged(|| {
        for _ in 0..n {
            let rsop = crate::update_machine(sys, false).unwrap();
            assert!(rsop.online, "{:?}", rsop.errors);
            dcs.push(rsop.dc);
        }
    });
    (dcs, warnings_naming(&lines, DCB), fake.cmds_of(&preferred_info(DCB)).len())
}

/// The reproduction of #69, on a computer an older lgp joined with `--dc
/// dcb`: while dcb answers, a refresh reads from it; when it stops, the
/// refresh reads from dca, which discovery finds, online. The first refresh
/// asks dcb and warns once, naming both; the next ones neither ask it nor
/// warn, until an hour has passed; then one asks it again, and says nothing
/// while it still fails. When it answers again, one warning says so.
#[test]
fn a_refresh_falls_back_from_a_preferred_domain_controller_that_does_not_answer() {
    let (_d, sys, fake) = domain();
    joined_preferring_dcb(&sys);
    let (dcs, warned, asked) = refreshes(&sys, &fake, 2);
    assert_eq!((dcs, warned.len(), asked), (vec![Some(DCB.to_owned()); 2], 0, 2), "the preferred domain controller answers");
    assert!(!fake.ran("adcli info -- "), "no discovery: {:?}", fake.commands());

    dcb_down(&fake);
    let (dcs, warned, asked) = refreshes(&sys, &fake, 3);
    assert_eq!(dcs, vec![Some(DCA.to_owned()); 3]);
    assert_eq!(asked, 1, "dcb asked by the first refresh only");
    assert!(
        warned.len() == 1 && warned[0].contains("did not answer") && warned[0].contains(&format!("reading from {DCA}, which discovery found")),
        "{warned:?}"
    );
    assert!(!fake.ran(&ldap(DCB)), "dcb not asked again after adcli: {:?}", fake.commands());

    an_hour_later(&sys);
    let (dcs, warned, asked) = refreshes(&sys, &fake, 2);
    assert_eq!((dcs, warned.len(), asked), (vec![Some(DCA.to_owned()); 2], 0, 1), "asked again, the same failure: not said again");

    // dcb answers again: found at the next hour, said once.
    fake.respond(&preferred_info(DCB), 0, "[domain]\ndomain-name = example.test\ndomain-controller = dcb.example.test\n");
    fake.respond(&ldap(DCB), 0, "dn: \ndefaultNamingContext: DC=example,DC=test\nconfigurationNamingContext: CN=Configuration,DC=example,DC=test\n");
    let computer = format!("{} -b DC=example,DC=test -s sub (&(objectCategory=computer)(sAMAccountName=LGP-UBU24$))", ldap(DCB));
    fake.respond(&computer, 0, "dn: CN=LGP-UBU24,OU=Linux,DC=example,DC=test\nobjectSid:: AQUAAAAAAAUVAAAAAQAAAAIAAAADAAAAUQQAAA==\nprimaryGroupID: 515\n");
    an_hour_later(&sys);
    let (dcs, warned, asked) = refreshes(&sys, &fake, 2);
    assert_eq!((dcs, asked), (vec![Some(DCB.to_owned()); 2], 2));
    assert!(warned.len() == 1 && warned[0].contains("answers again"), "{warned:?}");
    assert!(!sys.exists(preferred::RECORD), "forgotten once said");
}

/// The preferred domain controller's `adcli info` answers, but its LDAP does
/// not: the refresh falls back too. Neither it nor discovery answering: the
/// error names both, and the failure is still said once by the refresh that
/// finds another domain controller.
#[test]
fn a_preferred_domain_controller_whose_ldap_fails_falls_back_too() {
    let (_d, sys, fake) = domain();
    let cfg = joined_preferring_dcb(&sys);
    fake.respond(&ldap(DCB), 255, NO_SERVER);
    let found = AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Refresh).unwrap();
    assert_eq!(found.conn.dc, DCA);
    let note = found.note.expect("a failure to say").to_string();
    assert!(note.contains("Can't contact LDAP server") && note.contains(DCB), "{note}");

    sys.remove_file(preferred::RECORD).unwrap();
    fake.respond(&ldap(DCA), 255, NO_SERVER);
    let err = format!("{:#}", AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Refresh).unwrap_err());
    assert!(err.contains(&format!("the preferred domain controller {DCB} did not answer, and discovery found no other")), "{err}");
    assert!(err.contains(&format!("the rootDSE on {DCA} failed")), "{err}");
    fake.respond(&ldap(DCA), 0, "dn: \ndefaultNamingContext: DC=example,DC=test\nconfigurationNamingContext: CN=Configuration,DC=example,DC=test\n");
    let found = AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Refresh).unwrap();
    assert!(found.note.is_some_and(|n| matches!(n, preferred::Note::Down { .. })), "said by the next refresh");
}

/// The fallback's cost is bounded: a refresh whose preferred domain
/// controller answers nothing (row M5c) takes at most the preferred
/// `adcli info`'s limit (the network timeout) longer than one without a
/// preferred domain controller, and one whose LDAP fails too at most one rootDSE
/// read more; neither doubles it at the default timeout. While the failure
/// is recorded, a refresh costs what one without a preferred domain controller
/// does. Measured as the sum of the limits of the network commands each runs
/// (the fake answers at once).
#[test]
fn the_fallback_adds_at_most_one_attempt_on_the_preferred_domain_controller() {
    let (_d, sys, fake) = domain();
    let mut cfg = joined_preferring_dcb(&sys);
    // Each from no record: the worst case is the first refresh's.
    let discover = |cfg: &Config| {
        sys.remove_file(preferred::RECORD).unwrap();
        clear(&fake);
        AdSource::discover(&sys, cfg, "FILE:/nonexistent", Asker::Refresh).unwrap();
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

    // The failure recorded: the next refreshes in the hour cost no more than without.
    clear(&fake);
    AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Refresh).unwrap();
    assert_eq!(worst_case_secs(&fake), without);
}

/// Once a failure of the preferred domain controller is recorded, a logon
/// (the PAM hook's user refresh) does not ask it again, also once the failure
/// is an hour old: its discovery costs what it does without a preferred
/// domain controller.
#[test]
fn a_logon_does_not_ask_a_preferred_domain_controller_whose_failure_is_recorded() {
    let (_d, sys, fake) = domain();
    let mut cfg = joined_preferring_dcb(&sys);
    cfg.domain_controller = None;
    clear(&fake);
    AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Logon).unwrap();
    let without = worst_case_secs(&fake);
    cfg.domain_controller = Some(DCB.into());

    dcb_down(&fake);
    AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Refresh).unwrap();
    let jdoe = crate::cse::UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
    for stale in [false, true] {
        if stale {
            an_hour_later(&sys);
        }
        clear(&fake);
        let found = AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Logon).unwrap();
        assert_eq!(found.conn.dc, DCA);
        assert_eq!(worst_case_secs(&fake), without, "stale: {stale}");
        assert!(!fake.ran(&preferred_info(DCB)), "stale: {stale}: {:?}", fake.commands());

        // The PAM hook's refresh.
        clear(&fake);
        let _ = crate::update_user(&sys, &jdoe, Some(crate::cse::Logon { ccache: None, session: None }), 15);
        assert_eq!(adcli_infos(&fake), ["adcli info -- example.test"], "stale: {stale}");
    }
}

/// The first logon after the preferred domain controller stops answering,
/// before any refresh or the watch has recorded it, asks it and waits for it
/// (its `adcli info`'s limit, the network timeout); it records the failure,
/// so the next logon does not ask it.
#[test]
fn the_first_logon_after_a_failure_asks_the_preferred_domain_controller_once() {
    let (_d, sys, fake) = domain();
    let mut cfg = joined_preferring_dcb(&sys);
    cfg.domain_controller = None;
    clear(&fake);
    AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Logon).unwrap();
    let without = worst_case_secs(&fake);
    cfg.domain_controller = Some(DCB.into());

    dcb_down(&fake);
    assert!(!sys.exists(preferred::RECORD), "nothing recorded yet");
    let mut costs = Vec::new();
    for _ in 0..2 {
        clear(&fake);
        let found = AdSource::discover(&sys, &cfg, "FILE:/nonexistent", Asker::Logon).unwrap();
        assert_eq!(found.conn.dc, DCA);
        costs.push((fake.cmds_of(&preferred_info(DCB)).len(), worst_case_secs(&fake)));
    }
    assert_eq!(costs, [(1, without + preferred_info_secs(T)), (0, without)], "the first logon pays the probe; the second does not");

    // The PAM hook's refresh, the same: asked once.
    sys.remove_file(preferred::RECORD).unwrap();
    let jdoe = crate::cse::UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
    clear(&fake);
    for _ in 0..2 {
        let _ = crate::update_user(&sys, &jdoe, Some(crate::cse::Logon { ccache: None, session: None }), 15);
    }
    assert_eq!(fake.cmds_of(&preferred_info(DCB)).len(), 1, "{:?}", fake.commands());
}

/// /run/lgp cannot be written (here a file is in its place, as the reviewer
/// made it): the failure cannot be recorded, so every refresh asks the
/// preferred domain controller again, and every one that falls back says so,
/// with why it cannot record it; never silently. The missing hand-off of
/// `lgp join --dc` is said by nobody.
#[test]
fn a_refresh_that_cannot_record_the_failure_says_it_every_time() {
    let (_d, sys, fake) = domain();
    joined_preferring_dcb(&sys);
    std::fs::create_dir_all(sys.path("/run")).unwrap();
    std::fs::write(sys.path("/run/lgp"), b"").unwrap();
    dcb_down(&fake);
    clear(&fake);
    let mut dcs = Vec::new();
    let lines = crate::daemon::tests::logged(|| {
        for _ in 0..3 {
            let rsop = crate::update_machine(&sys, false).unwrap();
            assert!(rsop.online, "{:?}", rsop.errors);
            dcs.push(rsop.dc);
        }
    });
    assert_eq!(dcs, vec![Some(DCA.to_owned()); 3]);
    assert_eq!(fake.cmds_of(&preferred_info(DCB)).len(), 3, "asked by each refresh");
    let warned = warnings_naming(&lines, DCB);
    assert_eq!(warned.len(), 3, "{lines:?}");
    for w in &warned {
        assert!(
            w.contains(&format!(
                "reading from {DCA}, which discovery found, instead, and asking {DCB} again at the next refresh, as lgp cannot record the failure ("
            )),
            "{w}"
        );
    }
    let join_dc: Vec<_> = lines.iter().filter(|(l, m)| *l <= log::Level::Warn && m.contains(crate::ad::join_dc::JOIN_DC)).collect();
    assert!(join_dc.is_empty(), "no hand-off there, nothing to say: {join_dc:?}");
}

/// A hand-off of `lgp join --dc` that cannot be removed (a directory in its
/// place) is not used, and is said at most once however many refreshes run
/// (once for the process: another test may have said it already).
#[test]
fn a_join_dc_that_cannot_be_removed_is_said_at_most_once() {
    use crate::ad::join_dc::JOIN_DC;
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(None), &mut std::io::sink()).unwrap();
    std::fs::create_dir_all(sys.path(JOIN_DC).join("x")).unwrap();
    let lines = crate::daemon::tests::logged(|| {
        for _ in 0..3 {
            assert_eq!(crate::update_machine(&sys, false).unwrap().dc.as_deref(), Some(DCA));
        }
    });
    let warned: Vec<_> = lines.iter().filter(|(l, m)| *l == log::Level::Warn && m.contains(JOIN_DC)).collect();
    assert!(warned.len() <= 1, "{warned:?}");
    assert!(!fake.ran(&preferred_info(DCB)));
}

/// `lgp leave -U` deletes the computer account through the preferred domain
/// controller while it answers; when it does not, or refers the delete elsewhere (the
/// reviewer's probe: a read-only domain controller's "Referral"), through the
/// one adcli finds, with one warning naming the preferred one among leave's
/// warnings. Every attempt's limit comes out of the step's 120 seconds, as
/// without a preferred domain controller (bug #40, issue #70, is not fixed here).
#[test]
fn leave_falls_back_from_a_preferred_domain_controller_that_does_not_answer() {
    const DOWN: u8 = 1;
    const REFERRAL: u8 = 2;
    for case in [0, DOWN, REFERRAL] {
        let (_d, sys, fake) = domain();
        joined_preferring_dcb(&sys);
        if case == DOWN {
            dcb_down(&fake);
        }
        if case == REFERRAL {
            fake.respond(
                &format!("adcli delete-computer --domain=example.test --login-user=Administrator --stdin-password --domain-controller={DCB}"),
                1,
                "adcli: couldn't delete computer account: Referral",
            );
        }
        clear(&fake);
        let mut out = Vec::new();
        let args = LeaveArgs { user: Some("Administrator".into()), password_stdin: true, keep_policy: false };
        leave(&sys, &args, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let named: Vec<bool> = fake.cmds_of("adcli delete-computer").iter().map(|d| d.args.contains(&format!("--domain-controller={DCB}"))).collect();
        let expected = match case {
            DOWN => vec![false],
            REFERRAL => vec![true, false],
            _ => vec![true],
        };
        assert_eq!(named, expected, "case {case}: {:?}", fake.commands());
        assert!(fake.cmds_of("adcli delete-computer").iter().all(|d| d.args.last().map(String::as_str) == Some("LGP-UBU24")));
        assert_eq!(adcli_infos(&fake), [preferred_info(DCB)], "no discovery of lgp's own: adcli finds one");
        assert!(worst_case_secs(&fake) <= DELETE_SECS, "case {case}: {} s", worst_case_secs(&fake));
        if case != 0 {
            assert_eq!(worst_case_secs(&fake), DELETE_SECS, "case {case}: what the attempts may take together");
        }
        let warned: Vec<&str> = text.lines().filter(|l| l.starts_with("    warning: ") && l.contains(DCB)).collect();
        assert_eq!(warned.len(), usize::from(case != 0), "case {case}: {text}");
        if case == REFERRAL {
            assert!(warned[0].contains("did not delete the computer account (adcli: couldn't delete computer account: Referral)"), "{text}");
            assert!(!text.contains("could not delete the computer account"), "the retry deleted it: {text}");
        }
    }
    // Without a preferred domain controller, as before.
    let (_d, sys, fake) = domain();
    join(&sys, &join_args(None), &mut std::io::sink()).unwrap();
    clear(&fake);
    leave(&sys, &LeaveArgs { user: Some("Administrator".into()), password_stdin: true, keep_policy: false }, &mut std::io::sink()).unwrap();
    assert!(adcli_infos(&fake).is_empty(), "{:?}", fake.commands());
    assert_eq!(worst_case_secs(&fake), DELETE_SECS);
}

/// A wrong password at the preferred domain controller is not tried again
/// elsewhere: a second attempt would count toward the account's lockout,
/// and fail the same. `adcli delete-computer` runs once, and leave says it
/// could not delete the account.
#[test]
fn leave_does_not_retry_a_delete_refused_for_its_credentials() {
    let (_d, sys, fake) = domain();
    joined_preferring_dcb(&sys);
    fake.respond(
        &format!("adcli delete-computer --domain=example.test --login-user=Administrator --stdin-password --domain-controller={DCB}"),
        1,
        "adcli: couldn't connect to example.test domain: Couldn't authenticate as: Administrator@EXAMPLE.TEST: Preauthentication failed",
    );
    clear(&fake);
    let mut out = Vec::new();
    leave(&sys, &LeaveArgs { user: Some("Administrator".into()), password_stdin: true, keep_policy: false }, &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(fake.cmds_of("adcli delete-computer").len(), 1, "{:?}", fake.commands());
    assert!(text.contains("could not delete the computer account: adcli: couldn't connect to example.test domain: Couldn't authenticate"), "{text}");
    assert!(!text.contains("deleting it through the domain controller adcli finds instead"), "{text}");
}

/// Which failures of the preferred domain controller's delete are tried
/// through the one adcli finds: the domain controller's (a referral, a busy
/// or unavailable server, no answer, a timeout, an unreachable KDC, clock
/// skew), read from the cause only (never adcli's "couldn't connect" prefix,
/// nor an OU in the DN); never the credentials' or the permissions', nor a
/// message lgp does not know. The real adcli strings of the round-3 review.
#[test]
fn a_delete_is_retried_elsewhere_only_for_the_domain_controllers_failure() {
    const CONNECT: &str = "adcli: couldn't connect to example.test domain: Couldn't authenticate as: Administrator@EXAMPLE.TEST: ";
    let delete = |dn_ou: &str, cause: &str| format!("adcli: couldn't delete computer account: CN=LGP-UBU24,OU={dn_ou},DC=example,DC=test: {cause}");
    let retried = [
        delete("Linux", "Referral"),
        delete("Locked Down Workstations", "Referral"),
        delete("Password Exempt", "Referral"),
        delete("Expired Leases", "Referral"),
        delete("Linux", "Server is busy"),
        delete("Linux", "Server is unavailable"),
        delete("Linux", "Timed out"),
        format!("{CONNECT}Clock skew too great"),
        format!("{CONNECT}Cannot resolve network address for KDC in requested realm"),
        format!("{CONNECT}Cannot contact any KDC for realm 'EXAMPLE.TEST'"),
        "adcli: couldn't connect to example.test domain: Couldn't connect to host: Can't contact LDAP server".into(),
        "adcli: couldn't connect to example.test domain: Couldn't connect to host: Connection refused".into(),
        "adcli: couldn't connect to example.test domain: Couldn't connect to host: No route to host".into(),
        // The runner's note on its own last line, after whatever adcli printed.
        " * Using domain name: example.test\nadcli timed out after 50s".into(),
        // No password sent yet: adcli found the named domain controller unusable.
        "adcli: couldn't connect to example.test domain: Couldn't find usable domain controller".into(),
    ];
    for error in &retried {
        assert!(delete_elsewhere(error), "{error}");
    }
    let refused = [
        "adcli: couldn't connect to example.test domain: Couldn't authenticate to active directory: SASL(-1): generic failure: Invalid credentials".into(),
        format!("{CONNECT}Client 'Administrator@EXAMPLE.TEST' not found in Kerberos database"),
        format!("{CONNECT}Preauthentication failed"),
        format!("{CONNECT}Password incorrect"),
        format!("{CONNECT}Password has expired"),
        format!("{CONNECT}Client's credentials have been revoked"),
        format!("{CONNECT}Client's entry in database has expired"),
        format!("{CONNECT}Key has expired"),
        delete("Linux", "Insufficient access"),
        delete("Timeouts", "Insufficient access"),
        delete("Linux", "Server is unwilling to perform"),
        "adcli: impossible de supprimer le compte".into(),
        "something else entirely".into(),
        String::new(),
    ];
    for error in &refused {
        assert!(!delete_elsewhere(error), "{error}");
    }
}
