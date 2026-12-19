//! Issue #70 (Orchid bug 40, docs/LAB.md "Several domain controllers", row
//! M5b): with the site's domain controller dropping packets, `lgp leave -U`
//! took 124 s and kept the computer account, and said so in a plain line
//! before it exited 0. Every adcli command that talks to a domain controller
//! now has a bounded connect time ([`discover::adcli`]), and leave fails
//! (exit 1) with a warning that says how to delete the account by hand when
//! it could not.
//!
//! [`SilentDcs`] models the lab: a client in site Branch, whose domain
//! controller DCB adcli asks first, and DCA in site Hub. A domain controller
//! that drops packets costs adcli the connect timeout it was given, else the
//! kernel's SYN retries; the model adds up those seconds, as the lab's clock
//! did.
use super::*;
use crate::ad::discover::connect_timeout_secs;
use crate::sys::testing::{self, install, FakeRunner};
use crate::sys::{CmdOut, Runner};
use std::sync::{Arc, Mutex};

const DCA: &str = "dca.example.test";
const DCB: &str = "dcb.example.test";
/// lgp.toml's `network_timeout_secs`, as join writes it.
const T: u64 = NETWORK_TIMEOUT_SECS;
/// How long Linux tries to connect to an address that drops every packet
/// (`tcp_syn_retries` 6: 1 + 2 + 4 + 8 + 16 + 32 + 64 seconds).
const SYN_RETRIES_SECS: u64 = 127;

/// The domain example.test as adcli sees it from site Branch. Other commands
/// go to the [`FakeRunner`], which logs every command, adcli's too.
#[derive(Clone, Default)]
struct SilentDcs {
    fake: FakeRunner,
    /// (domain controller, adcli verb or `*`) that drop packets.
    silent: Arc<Mutex<Vec<(&'static str, &'static str)>>>,
    /// The seconds adcli has taken.
    clock: Arc<Mutex<u64>>,
    deleted: Arc<Mutex<bool>>,
}

impl SilentDcs {
    fn drop_packets(&self, dc: &'static str, verb: &'static str) {
        self.silent.lock().unwrap().push((dc, verb));
    }

    fn secs(&self) -> u64 {
        *self.clock.lock().unwrap()
    }

    fn reset_clock(&self) {
        *self.clock.lock().unwrap() = 0;
    }

    fn adcli(&self, cmd: &Cmd) -> CmdOut {
        let verb = cmd.args[0].as_str();
        let connect = cmd.env.iter().find(|(k, _)| k == "LDAPNETWORK_TIMEOUT").map_or(SYN_RETRIES_SECS, |(_, v)| v.parse().unwrap());
        let limit = cmd.timeout.expect("adcli without a limit").as_secs();
        let named = cmd.args.iter().find_map(|a| a.strip_prefix("--domain-controller="));
        // Discovery asks the site's domain controller first.
        let order = named.map_or_else(|| vec![DCB, DCA], |dc| vec![dc]);
        let silent = self.silent.lock().unwrap().clone();
        let (mut spent, mut answered) = (0, None);
        for dc in order {
            if silent.iter().any(|&(s, v)| s == dc && (v == "*" || v == verb)) {
                spent += connect;
            } else {
                spent += 1;
                answered = Some(dc);
                break;
            }
        }
        let mut clock = self.clock.lock().unwrap();
        if spent > limit {
            *clock += limit;
            return CmdOut { code: 124, stdout: String::new(), stderr: format!("\nadcli timed out after {limit}s") };
        }
        *clock += spent;
        let failed = |code, stderr: &str| CmdOut { code, stdout: String::new(), stderr: stderr.into() };
        match (answered, verb) {
            (None, _) if named.is_some() => failed(4, "adcli: couldn't connect to example.test domain: Couldn't connect to the domain controller"),
            (None, _) => failed(5, "adcli: couldn't connect to example.test domain: Couldn't find usable domain controller"),
            (Some(dc), "info") => CmdOut {
                code: 0,
                stdout: format!(
                    "[domain]\ndomain-name = example.test\ndomain-controller = {dc}\ndomain-controllers = {DCA} {DCB}\n[computer]\ncomputer-site = Branch\n"
                ),
                stderr: String::new(),
            },
            (Some(_), "delete-computer") => {
                *self.deleted.lock().unwrap() = true;
                CmdOut::success()
            }
            (Some(_), _) => CmdOut::success(),
        }
    }
}

impl Runner for SilentDcs {
    fn run(&self, cmd: &Cmd) -> std::io::Result<CmdOut> {
        let logged = self.fake.run(cmd)?;
        Ok(if cmd.program == "adcli" { self.adcli(cmd) } else { logged })
    }
}

/// lgp-ubu24, with the tools join needs, in example.test.
fn domain() -> (tempfile::TempDir, Sys, SilentDcs) {
    let dir = tempfile::tempdir().unwrap();
    let dcs = SilentDcs::default();
    let sys = Sys::new(dir.path().to_path_buf(), false, Box::new(dcs.clone()));
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"] {
        install(&sys, program);
    }
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    (dir, sys, dcs)
}

/// [`domain`], joined (through DCB, while it answered).
fn joined() -> (tempfile::TempDir, Sys, SilentDcs) {
    let (dir, sys, dcs) = domain();
    join(&sys, &join_args(None), &mut std::io::sink()).unwrap();
    dcs.reset_clock();
    (dir, sys, dcs)
}

fn verbs(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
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

fn prefer(sys: &Sys, dc: &str) {
    let mut cfg = Config::require(sys).unwrap();
    cfg.domain_controller = Some(dc.into());
    cfg.save(sys).unwrap();
}

fn leave_u(sys: &Sys) -> (Result<()>, String) {
    let mut out = Vec::new();
    let result = leave(sys, &LeaveArgs { user: Some("Administrator".into()), password_stdin: true, keep_policy: false }, &mut out);
    (result, String::from_utf8(out).unwrap())
}

/// Every adcli command `fake` ran has the connect timeout of lgp's network
/// timeout, and a limit; returns their verbs.
fn assert_bounded(fake: &FakeRunner) -> BTreeSet<String> {
    let connect = connect_timeout_secs(T).to_string();
    let mut verbs = BTreeSet::new();
    for c in fake.cmds.lock().unwrap().iter().filter(|c| c.program == "adcli") {
        assert!(c.env.iter().any(|(k, v)| k == "LDAPNETWORK_TIMEOUT" && *v == connect), "no bounded connect: {} {:?}", c.display(), c.env);
        assert!(c.timeout.is_some(), "no limit: {}", c.display());
        verbs.insert(c.args[0].clone());
    }
    verbs
}

/// The model gives what the lab measured: a delete whose connect is not
/// bounded waits out the SYN retries on DCB and is killed at its limit.
#[test]
fn the_model_reproduces_row_m5b_without_the_bound() {
    let dcs = SilentDcs::default();
    dcs.drop_packets(DCB, "*");
    let unbounded = Cmd::new("adcli").args(["delete-computer", "--domain=example.test", "--", "LGP-UBU24"]).timeout_secs(120);
    let out = dcs.adcli(&unbounded);
    assert_eq!((out.code, dcs.secs(), *dcs.deleted.lock().unwrap()), (124, 120, false));
    dcs.reset_clock();
    let bounded = discover::adcli("delete-computer", T).args(["--domain=example.test", "--", "LGP-UBU24"]).timeout_secs(120);
    assert_eq!((dcs.adcli(&bounded).code, dcs.secs(), *dcs.deleted.lock().unwrap()), (0, connect_timeout_secs(T) + 1, true));
}

/// Row M5b: the site's DC drops packets, no preferred domain controller (as
/// in the lab). Leave deletes the account through DCA within seconds.
#[test]
fn leave_deletes_through_another_dc_when_the_site_dc_drops_packets() {
    let (_d, sys, dcs) = joined();
    dcs.drop_packets(DCB, "*");
    let (result, text) = leave_u(&sys);
    assert!(result.is_ok(), "{result:?}: {text}");
    assert!(*dcs.deleted.lock().unwrap(), "{text}");
    assert_eq!(dcs.secs(), connect_timeout_secs(T) + 1, "DCB's connect timeout, then DCA");
    assert!(!text.contains("could not delete") && !text.contains(DCB), "{text}");
    assert!(text.ends_with(&format!("Left example.test. {INSTALLED_BINARY} was kept so the computer can join again.\n")), "{text}");
    assert_eq!(fake_deletes(&dcs).len(), 1);
}

fn fake_deletes(dcs: &SilentDcs) -> Vec<Cmd> {
    dcs.fake.cmds_of("adcli delete-computer")
}

/// The preferred domain controller drops packets: when it does not answer
/// `adcli info`, and when it answers that but drops the delete (it stopped
/// in between), the second attempt deletes the account through DCA quickly,
/// with one warning naming DCB.
#[test]
fn leave_with_a_silent_preferred_dc_deletes_through_another_quickly() {
    let connect = connect_timeout_secs(T);
    for (verb, deletes, secs) in [("*", 1, connect + (connect + 1)), ("delete-computer", 2, 1 + connect + (connect + 1))] {
        let (_d, sys, dcs) = joined();
        prefer(&sys, DCB);
        dcs.drop_packets(DCB, verb);
        let (result, text) = leave_u(&sys);
        assert!(result.is_ok(), "{verb}: {result:?}: {text}");
        assert!(*dcs.deleted.lock().unwrap(), "{verb}: {text}");
        let ran = fake_deletes(&dcs);
        assert_eq!(ran.len(), deletes, "{verb}: {:?}", dcs.fake.commands());
        assert!(!ran.last().unwrap().args.iter().any(|a| a.starts_with("--domain-controller")), "the second through the one adcli finds");
        assert_eq!(dcs.secs(), secs, "{verb}");
        let warned: Vec<&str> = text.lines().filter(|l| l.starts_with("    warning: ")).collect();
        assert!(warned.len() == 1 && warned[0].contains(DCB), "{verb}: {text}");
        assert!(!text.contains("could not delete"), "{verb}: {text}");
        assert_eq!(assert_bounded(&dcs.fake), verbs(&["delete-computer", "info", "join"]));
    }
}

/// No domain controller answers: the local leave still finishes (lgp.toml
/// and the state are gone, not kept for a retry), a warning says how to
/// delete the account by hand, and leave fails, which `main` exits 1 with
/// (docs/COMPATIBILITY.md, "Exit codes"). Within the step's 120 seconds.
#[test]
fn leave_where_no_dc_answers_warns_and_fails() {
    for preferred in [None, Some(DCB)] {
        let (_d, sys, dcs) = joined();
        if let Some(dc) = preferred {
            prefer(&sys, dc);
        }
        dcs.drop_packets(DCA, "*");
        dcs.drop_packets(DCB, "*");
        let (result, text) = leave_u(&sys);
        let err = format!("{:#}", result.expect_err(&text));
        assert_eq!(err, "the computer account LGP-UBU24 was not deleted from example.test: delete it by hand (see the warning above)");
        let warned: Vec<&str> = text.lines().filter(|l| l.starts_with("    warning: could not delete the computer account LGP-UBU24 (")).collect();
        assert_eq!(warned.len(), 1, "{preferred:?}: {text}");
        assert!(
            warned[0].ends_with("; delete it by hand: `adcli delete-computer --domain=example.test LGP-UBU24`, or `Remove-ADComputer LGP-UBU24` on Windows"),
            "{}",
            warned[0]
        );
        assert!(warned[0].contains("Couldn't find usable domain controller"), "adcli's reason: {}", warned[0]);
        assert!(
            text.ends_with(&format!(
                "Left example.test on this computer, but its computer account is still in the domain. {INSTALLED_BINARY} was kept so the computer can join again.\n"
            )),
            "{text}"
        );
        assert!(!sys.exists(crate::config::CONFIG_PATH), "lgp.toml is not kept for a retry");
        assert!(State::load(&sys).unwrap().cse.is_empty(), "the join record is gone");
        assert!(dcs.secs() <= DELETE_SECS, "{preferred:?}: {} s", dcs.secs());
        assert!(!*dcs.deleted.lock().unwrap());
        assert_bounded(&dcs.fake);
    }
}

/// Every adcli command of join (with and without `--dc`) and of leave (with
/// and without a preferred domain controller, and its retry) has the bounded
/// connect time; join's goes through the domain controller `adcli info`
/// found answering.
#[test]
fn every_adcli_command_of_join_and_leave_bounds_its_connect_time() {
    for dc in [None, Some(DCA)] {
        let (_d, sys, dcs) = domain();
        dcs.drop_packets(DCB, "*");
        join(&sys, &join_args(dc), &mut std::io::sink()).unwrap();
        let joins = dcs.fake.cmds_of("adcli join");
        assert!(joins.len() == 1 && joins[0].args.contains(&format!("--domain-controller={DCA}")), "{dc:?}: {joins:?}");
        assert_eq!(assert_bounded(&dcs.fake), verbs(&["info", "join"]), "{dc:?}");
        assert!(dcs.secs() <= connect_timeout_secs(T) + 2, "{dc:?}: {} s", dcs.secs());
    }
    let (_d, sys, dcs) = joined();
    prefer(&sys, DCB);
    dcs.drop_packets(DCB, "delete-computer");
    assert!(leave_u(&sys).0.is_ok());
    assert_eq!(fake_deletes(&dcs).len(), 2, "the retry too");
    assert_eq!(assert_bounded(&dcs.fake), verbs(&["delete-computer", "info", "join"]));
}

/// The one place adcli commands are built: [`discover::adcli`]. A
/// `Cmd::new("adcli")` anywhere else in lgp's code (tests aside) would have
/// no bounded connect time.
#[test]
fn only_the_helper_builds_an_adcli_command() {
    use crate::compat_doc_tests::{non_test_code, rust_files};
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut found = Vec::new();
    for file in files.iter().filter(|f| !f.to_string_lossy().ends_with("tests.rs")) {
        let code = non_test_code(&std::fs::read_to_string(file).unwrap());
        for (n, line) in code.lines().enumerate() {
            if !line.trim_start().starts_with("//") && line.contains("Cmd::new(\"adcli\")") {
                found.push(format!("{}:{}", file.strip_prefix(&src).unwrap().display(), n + 1));
            }
        }
    }
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].starts_with("ad/discover.rs:"), "{found:?}");
}

/// The verifier's reproduction of #70 (orchid run #574), kept: a computer
/// whose lgp.toml prefers dc2, whose deletes adcli's timeout ends. Each
/// delete has the bounded connect time, the first goes through dc2, and
/// leave fails with the warning instead of a plain line and exit 0;
/// `adcli join` has the bounded connect time too.
#[test]
fn the_reproduction_of_issue_70() {
    let (_d, sys, fake) = testing::sys();
    Config {
        domain: "corp.example.com".into(),
        realm: "CORP.EXAMPLE.COM".into(),
        computer_account: "UBU01$".into(),
        keytab: "/etc/krb5.keytab".into(),
        domain_controller: Some("dc2.corp.example.com".into()),
        site: Some("Branch".into()),
        sssd_domain: None,
        network_timeout_secs: 20,
    }
    .save(&sys)
    .unwrap();
    let mut st = State::default();
    st.cse_set(OWNER, &JoinState { pam: "manual".into(), ..Default::default() });
    st.save(&sys).unwrap();
    fake.respond("adcli info", 0, "domain-name = corp.example.com\ndomain-controller = dc2.corp.example.com\n");
    fake.rules
        .lock()
        .unwrap()
        .push(("adcli delete-computer".into(), CmdOut { code: 124, stdout: String::new(), stderr: "\nadcli timed out after 120s".into() }));
    let (result, text) = leave_u(&sys);
    let deletes = fake.cmds_of("adcli delete-computer");
    assert_eq!(deletes.len(), 2, "the preferred one, then the one adcli finds: {:?}", fake.commands());
    assert!(deletes[0].args.contains(&"--domain-controller=dc2.corp.example.com".to_owned()), "{:?}", deletes[0].args);
    assert!(deletes.iter().all(|d| d.env.iter().any(|(k, v)| k == "LDAPNETWORK_TIMEOUT" && v == "5")), "{deletes:?}");
    assert!(result.is_err(), "the account was not deleted: {text}");
    assert!(
        text.contains("    warning: could not delete the computer account UBU01 (adcli timed out after 120s); delete it by hand: `adcli delete-computer --domain=corp.example.com UBU01`"),
        "{text}"
    );
    assert_eq!(Config::load(&sys).unwrap().map(|c| c.domain), None, "lgp.toml is gone");

    let (_d, sys, fake) = testing::sys();
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"] {
        install(&sys, program);
    }
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
    let args = JoinArgs { domain: "corp.example.com".into(), ..join_args(None) };
    join(&sys, &args, &mut std::io::sink()).unwrap();
    let joins = fake.cmds_of("adcli join");
    assert!(joins[0].env.iter().any(|(k, v)| k == "LDAPNETWORK_TIMEOUT" && v == "5"), "{:?}", joins[0].env);
    assert!(joins[0].args.contains(&"--domain-controller=dc1.corp.example.com".to_owned()), "{:?}", joins[0].args);
}
