//! Issue #70 (Orchid bug 40, docs/LAB.md "Several domain controllers", row
//! M5b): with the site's domain controller dropping packets, `lgp leave -U`
//! took 124 s and kept the computer account, and said so in a plain line
//! before it exited 0. adcli's discovery now has a bounded connect time
//! ([`discover::adcli`]); before lgp names a domain controller to adcli it
//! checks its LDAP port ([`discover::ldap_port_accepts`]); the preferred
//! domain controller's delete gets a third of the time; and leave fails
//! (exit 1) with a warning that says how to delete the account by hand when
//! it could not.
//!
//! [`SilentDcs`] models the lab with adcli as the strict review measured it
//! on Ubuntu 26.04 (adcli 0.9.2): a client in site Branch, whose domain
//! controller DCB adcli's discovery asks first, and DCA in site Hub. adcli's
//! ping is LDAP over TCP 389 there (that libldap has no CLDAP). In
//! discovery, a domain controller that drops packets costs the connect
//! timeout adcli was given (`LDAPNETWORK_TIMEOUT`, 5 s measured), else the
//! kernel's SYN retries; one that accepts and then stalls does not hold the
//! others up (adcli pings 0.4 s apart without waiting on any one), but costs
//! its 15 s wait when adcli asks it again; before it uses a domain controller
//! outside the computer's site, adcli pings the site's again (row M3b's
//! "about 10 s" is 5 + 5); when none answers, adcli runs to lgp's time
//! limit. lgp's own port check is on the clock too. A domain controller named with `--domain-controller`
//! that drops packets or stalls holds adcli until lgp's limit kills it (the
//! SYN retries for one that drops, 140 s measured with the variable set;
//! both ran to a 31 s limit).
//! The model adds up the seconds, as the lab's clock did.
use super::*;
use crate::ad::discover::{connect_timeout_secs, port_check};
use crate::sys::testing::{self, install, FakeRunner};
use crate::sys::Runner;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const DCA: &str = "dca.example.test";
const DCB: &str = "dcb.example.test";
/// lgp.toml's `network_timeout_secs`, as join writes it.
const T: u64 = NETWORK_TIMEOUT_SECS;
/// How long Linux tries to connect to an address that drops every packet
/// (`tcp_syn_retries` 6: 1 + 2 + 4 + 8 + 16 + 32 + 64 seconds).
const SYN_RETRIES_SECS: u64 = 127;
/// How long `adcli info` waits for a domain controller that accepts and
/// then stalls (adcli's 15 s discovery wait; 14.5 s measured).
const STALL_WAIT_SECS: u64 = 15;

/// What a domain controller does with the client's packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Dc {
    #[default]
    Up,
    /// Drops every packet (`iptables -j DROP`, off behind a router).
    Silent,
    /// Accepts TCP connections, then answers nothing on them (a hung LDAP
    /// service).
    Stalls,
}

/// The domain example.test as adcli sees it from site Branch. Other commands
/// go to the [`FakeRunner`], which logs every command, adcli's too.
#[derive(Clone, Default)]
struct SilentDcs {
    fake: FakeRunner,
    dcs: Arc<Mutex<BTreeMap<&'static str, Dc>>>,
    /// What a domain controller becomes once it has answered an `adcli
    /// info` (it stopped right after).
    after_info: Arc<Mutex<BTreeMap<&'static str, Dc>>>,
    /// The seconds adcli has taken.
    clock: Arc<Mutex<u64>>,
    deleted: Arc<Mutex<bool>>,
    /// `adcli delete-computer` cannot be started.
    delete_missing: Arc<Mutex<bool>>,
}

impl SilentDcs {
    fn set(&self, dc: &'static str, state: Dc) {
        self.dcs.lock().unwrap().insert(dc, state);
    }

    /// `dc` answers `adcli info`, then becomes `then`.
    fn after_info(&self, dc: &'static str, then: Dc) {
        self.after_info.lock().unwrap().insert(dc, then);
    }

    fn state(&self, dc: &str) -> Dc {
        self.dcs.lock().unwrap().get(dc).copied().unwrap_or_default()
    }

    /// `dc` answered an `adcli info`.
    fn answered_info(&self, dc: &str) {
        let then = self.after_info.lock().unwrap().remove_entry(dc);
        if let Some((dc, then)) = then {
            self.set(dc, then);
        }
    }

    /// lgp's own check of a domain controller's LDAP port, in this thread,
    /// on the clock too: one that drops packets fails it after the connect
    /// timeout (5 s measured); one that stalls accepts the connection, so it
    /// passes at once (0 s measured).
    fn check_ports(&self) -> port_check::Guard {
        let dcs = self.clone();
        port_check::set(move |dc| {
            let silent = dcs.state(dc) == Dc::Silent;
            *dcs.clock.lock().unwrap() += if silent { connect_timeout_secs(T) } else { 0 };
            silent
        })
    }

    fn secs(&self) -> u64 {
        *self.clock.lock().unwrap()
    }

    fn reset_clock(&self) {
        *self.clock.lock().unwrap() = 0;
    }

    fn adcli(&self, cmd: &Cmd) -> CmdOut {
        const NEVER: u64 = u64::MAX;
        let verb = cmd.args[0].as_str();
        let connect = cmd.env.iter().find(|(k, _)| k == "LDAPNETWORK_TIMEOUT").map_or(SYN_RETRIES_SECS, |(_, v)| v.parse().unwrap());
        let limit = cmd.timeout.expect("adcli without a limit").as_secs();
        let named = cmd.args.iter().find_map(|a| a.strip_prefix("--domain-controller="));
        let (mut spent, mut answered) = (0, None);
        if verb == "info" || named.is_none() {
            // adcli's ping (LDAP over TCP 389), the site's domain controller
            // first: one that drops it costs the connect timeout; one that
            // stalls holds up no other.
            let mut stalled = false;
            for dc in named.map_or_else(|| vec![DCB, DCA], |dc| vec![dc]) {
                match self.state(dc) {
                    Dc::Silent => spent += connect,
                    Dc::Stalls => stalled = true,
                    Dc::Up => {
                        spent += 1;
                        answered = Some(dc);
                        break;
                    }
                }
            }
            // The site round: a domain controller outside the computer's
            // site (DCA, in Hub) is only "maybe" usable (adcli_disco_usable),
            // so adcli pings the site's (DCB) again before it uses DCA.
            if named.is_none() && answered == Some(DCA) {
                spent += match self.state(DCB) {
                    Dc::Silent => connect,
                    Dc::Stalls => STALL_WAIT_SECS,
                    Dc::Up => 0,
                };
            }
            if answered.is_none() {
                spent = match verb {
                    "info" if stalled => spent.max(STALL_WAIT_SECS),
                    "info" => spent,
                    _ => NEVER,
                };
            }
            if verb == "info" {
                if let Some(dc) = answered {
                    self.answered_info(dc);
                }
            }
        } else if let Some(dc) = named {
            // adcli's blocking connect() to the domain controller named.
            (spent, answered) = match self.state(dc) {
                Dc::Up => (1, Some(dc)),
                Dc::Silent => (SYN_RETRIES_SECS, None),
                Dc::Stalls => (NEVER, None),
            };
        }
        let mut clock = self.clock.lock().unwrap();
        if spent > limit {
            *clock += limit;
            return CmdOut { code: 124, stdout: String::new(), stderr: format!("\nadcli timed out after {limit}s") };
        }
        *clock += spent;
        let failed = |code, stderr: &str| CmdOut { code, stdout: String::new(), stderr: stderr.into() };
        match (answered, verb) {
            (None, "info") => failed(5, "adcli: couldn't connect to example.test domain: Couldn't find usable domain controller"),
            (None, _) => failed(4, "adcli: couldn't connect to example.test domain: Couldn't connect to the domain controller: Connection timed out"),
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
        if cmd.program == "adcli" && cmd.args[0] == "delete-computer" && *self.delete_missing.lock().unwrap() {
            return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory"));
        }
        // A rule of the fake's own for this command (a test's) wins over the model.
        let ruled = self.fake.rules.lock().unwrap().iter().any(|(p, _)| cmd.display().starts_with(p.as_str()));
        Ok(if cmd.program == "adcli" && !ruled { self.adcli(cmd) } else { logged })
    }
}

/// lgp-ubu24, with the tools join needs, in example.test; lgp's check of a
/// domain controller's LDAP port follows the model.
fn domain() -> (Keep, Sys, SilentDcs) {
    let dir = tempfile::tempdir().unwrap();
    let dcs = SilentDcs::default();
    let ports = dcs.check_ports();
    let sys = Sys::new(dir.path().to_path_buf(), false, Box::new(dcs.clone()));
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd"] {
        install(&sys, program);
    }
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    ((dir, ports), sys, dcs)
}

/// What a test keeps until it ends: the fake root, and the model's port check.
type Keep = (tempfile::TempDir, port_check::Guard);

/// [`domain`], joined (through DCB, while it answered).
fn joined() -> (Keep, Sys, SilentDcs) {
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

/// lgp's budget for the delete, with a preferred domain controller that
/// answered `adcli info` and passed the port check: the rest of
/// `DELETE_SECS`, a third of it for the preferred one.
const LEFT: u64 = DELETE_SECS - T - 5;
const FIRST: u64 = LEFT / 3;

/// The model gives what was measured: adcli's discovery waits out the SYN
/// retries on DCB without the bound (row M5b: killed at lgp's limit) and
/// moves on after the connect timeout with it; a connection to a named
/// domain controller that drops packets is not bounded by it (the strict
/// review: 140 s with `LDAPNETWORK_TIMEOUT=5`).
#[test]
fn the_model_reproduces_what_adcli_does() {
    assert_eq!((LEFT, FIRST), (95, 31));
    let dcs = SilentDcs::default();
    dcs.set(DCB, Dc::Silent);
    let delete = |named: Option<&str>| {
        let mut cmd = Cmd::new("adcli").args(["delete-computer", "--domain=example.test"]);
        if let Some(dc) = named {
            cmd = cmd.arg(format!("--domain-controller={dc}"));
        }
        cmd.args(["--", "LGP-UBU24"]).timeout_secs(120)
    };
    let bounded = |mut cmd: Cmd| {
        cmd.env.push(("LDAPNETWORK_TIMEOUT".into(), connect_timeout_secs(T).to_string()));
        cmd
    };
    let ran = |cmd: Cmd| {
        dcs.reset_clock();
        (dcs.adcli(&cmd).code, dcs.secs())
    };
    assert_eq!(ran(delete(None)), (124, 120), "row M5b as measured");
    let c = connect_timeout_secs(T);
    assert_eq!(ran(bounded(delete(None))), (0, c + 1 + c), "discovery moves on: DCB, DCA, DCB again (the site round)");
    assert_eq!(ran(bounded(delete(Some(DCB)))), (124, 120), "a named one: the blocking connect");
    assert!(*dcs.deleted.lock().unwrap());
}

/// Row M5b: the site's DC drops packets, no preferred domain controller (as
/// in the lab). Leave deletes the account through DCA within seconds.
#[test]
fn leave_deletes_through_another_dc_when_the_site_dc_drops_packets() {
    let (_d, sys, dcs) = joined();
    dcs.set(DCB, Dc::Silent);
    port_check::take();
    let (result, text) = leave_u(&sys);
    assert!(result.is_ok(), "{result:?}: {text}");
    assert!(*dcs.deleted.lock().unwrap(), "{text}");
    let c = connect_timeout_secs(T);
    assert_eq!(dcs.secs(), c + 1 + c, "DCB's connect timeout, DCA, DCB's again (the site round): 11 s");
    assert!(!text.contains("could not delete") && !text.contains(DCB), "{text}");
    assert!(text.ends_with(&format!("Left example.test. {INSTALLED_BINARY} was kept so the computer can join again.\n")), "{text}");
    assert_eq!(fake_deletes(&dcs).len(), 1);
    assert!(port_check::take().is_empty(), "no domain controller named: nothing to check");
}

fn fake_deletes(dcs: &SilentDcs) -> Vec<Cmd> {
    dcs.fake.cmds_of("adcli delete-computer")
}

/// The preferred domain controller drops every packet (no `adcli info`
/// answer), or answers `adcli info` and then stops (lgp's port check fails):
/// either way leave deletes through DCA in seconds, by discovery, with one
/// warning naming DCB, and never names DCB to adcli. Without the port check
/// the second case would wait for the delete through DCB at adcli's blocking
/// connect until lgp's limit: an estimate of 62 s with the earlier halves of
/// the time (1 + 50 + 11 s), 31 s of it now.
#[test]
fn leave_with_a_silent_preferred_dc_deletes_through_another_quickly() {
    let c = connect_timeout_secs(T);
    // (DCB answers adcli info, then stops; lgp's port checks; seconds: DCB's
    // adcli info, lgp's check, then discovery with its site round: 16 and 17 s)
    let discovery = c + 1 + c;
    for (stops_after_info, checked, secs) in [(false, vec![], c + discovery), (true, vec![DCB.to_owned()], 1 + c + discovery)] {
        let (_d, sys, dcs) = joined();
        prefer(&sys, DCB);
        if stops_after_info {
            dcs.after_info(DCB, Dc::Silent);
        } else {
            dcs.set(DCB, Dc::Silent);
        }
        port_check::take();
        let (result, text) = leave_u(&sys);
        let case = if stops_after_info { "stops after adcli info" } else { "silent" };
        assert!(result.is_ok(), "{case}: {result:?}: {text}");
        assert!(*dcs.deleted.lock().unwrap(), "{case}: {text}");
        assert_eq!(port_check::take(), checked, "{case}");
        let ran = fake_deletes(&dcs);
        assert_eq!(ran.len(), 1, "{case}: {:?}", dcs.fake.commands());
        assert!(!ran[0].args.iter().any(|a| a.starts_with("--domain-controller")), "{case}: by discovery");
        assert_eq!(dcs.secs(), secs, "{case}");
        let warned: Vec<&str> = text.lines().filter(|l| l.starts_with("    warning: ")).collect();
        assert!(warned.len() == 1 && warned[0].contains(DCB), "{case}: {text}");
        if stops_after_info {
            assert!(warned[0].contains(&format!("{DCB} does not accept a connection on port 389 now")), "{}", warned[0]);
        }
        assert!(!text.contains("could not delete"), "{case}: {text}");
        assert_eq!(assert_bounded(&dcs.fake), verbs(&["delete-computer", "info", "join"]));
    }
}

/// A preferred domain controller that answers `adcli info`, passes the port
/// check (it accepts the connection), then answers nothing on it: its delete
/// gets a third of the time left ([`FIRST`]) before adcli's discovery, which
/// a stalling DCB does not hold up, deletes the account through DCA.
#[test]
fn a_preferred_dc_that_stalls_gets_a_third_of_the_time() {
    let (_d, sys, dcs) = joined();
    prefer(&sys, DCB);
    dcs.after_info(DCB, Dc::Stalls);
    port_check::take();
    let (result, text) = leave_u(&sys);
    assert!(result.is_ok(), "{result:?}: {text}");
    assert!(*dcs.deleted.lock().unwrap(), "{text}");
    assert_eq!(port_check::take(), [DCB], "it passed the check");
    let deletes = fake_deletes(&dcs);
    let limits: Vec<u64> = deletes.iter().map(|d| d.timeout.unwrap().as_secs()).collect();
    assert_eq!(limits, [FIRST, LEFT - FIRST]);
    assert!(!deletes[1].args.iter().any(|a| a.starts_with("--domain-controller")), "the second by discovery");
    assert_eq!(dcs.secs(), 1 + FIRST + 1 + STALL_WAIT_SECS, "adcli info, the first attempt to its limit, then DCA after DCB's wait in the site round: 48 s");
    assert!(text.contains(&format!("the preferred domain controller {DCB} did not delete the computer account (adcli timed out after {FIRST}s)")), "{text}");
    assert!(!text.contains("could not delete"), "{text}");
}

/// No domain controller answers: adcli's discovery runs to lgp's limit
/// (124). The local leave still finishes (lgp.toml and the state are gone,
/// not kept for a retry), a warning says how to delete the account by hand,
/// and leave fails, which `main` exits 1 with (docs/COMPATIBILITY.md, "Exit
/// codes"). Within the step's 120 seconds.
#[test]
fn leave_where_no_dc_answers_warns_and_fails() {
    let c = connect_timeout_secs(T);
    // (preferred domain controller, the discovery's limit, seconds in all)
    for (preferred, limit, secs) in [(None, DELETE_SECS, DELETE_SECS), (Some(DCB), DELETE_SECS - T, c + DELETE_SECS - T)] {
        let (_d, sys, dcs) = joined();
        if let Some(dc) = preferred {
            prefer(&sys, dc);
        }
        dcs.set(DCA, Dc::Silent);
        dcs.set(DCB, Dc::Silent);
        let (result, text) = leave_u(&sys);
        let err = format!("{:#}", result.expect_err(&text));
        assert_eq!(err, "the computer account LGP-UBU24 was not deleted from example.test: delete it by hand (see the warning above)");
        let warned: Vec<&str> = text.lines().filter(|l| l.starts_with("    warning: could not delete the computer account LGP-UBU24 (")).collect();
        assert_eq!(warned.len(), 1, "{preferred:?}: {text}");
        assert!(
            warned[0].ends_with(&format!(
                "(adcli timed out after {limit}s); delete it by hand: `adcli delete-computer --domain=example.test LGP-UBU24`, or `Remove-ADComputer LGP-UBU24` on Windows"
            )),
            "{}",
            warned[0]
        );
        assert!(
            text.ends_with(&format!(
                "Left example.test on this computer, but its computer account is still in the domain. {INSTALLED_BINARY} was kept so the computer can join again.\n"
            )),
            "{text}"
        );
        assert!(!sys.exists(crate::config::CONFIG_PATH), "lgp.toml is not kept for a retry");
        assert!(State::load(&sys).unwrap().cse.is_empty(), "the join record is gone");
        assert_eq!(dcs.secs(), secs, "{preferred:?}");
        assert!(dcs.secs() <= DELETE_SECS);
        assert!(!*dcs.deleted.lock().unwrap());
        assert_bounded(&dcs.fake);
    }
}

/// adcli cannot be started for the delete: a failed delete like any other,
/// not tried again; the local leave finishes, with the warning, and leave
/// fails. Before, `?` ended leave there, with SSSD, Kerberos and lgp.toml as
/// they were.
#[test]
fn leave_finishes_when_adcli_cannot_be_started() {
    for preferred in [None, Some(DCB)] {
        let (_d, sys, dcs) = joined();
        if let Some(dc) = preferred {
            prefer(&sys, dc);
        }
        *dcs.delete_missing.lock().unwrap() = true;
        let (result, text) = leave_u(&sys);
        assert!(result.is_err(), "{text}");
        assert_eq!(fake_deletes(&dcs).len(), 1, "{preferred:?}: not tried again");
        assert!(
            text.contains("    warning: could not delete the computer account LGP-UBU24 (cannot run adcli: No such file or directory); delete it by hand"),
            "{text}"
        );
        assert!(text.contains("Restoring Kerberos, SSSD and NSS configuration"), "{text}");
        assert!(!sys.exists(crate::config::CONFIG_PATH));
    }
}

/// `lgp join` checks the LDAP port of the domain controller it names to
/// adcli, before it asks for the password: one that answered `adcli info`
/// and then stopped answering fails the join in seconds, without `adcli
/// join` (which would wait at its blocking connect), saying to name another
/// with `--dc`.
#[test]
fn join_refuses_a_dc_that_stops_answering_after_info() {
    let (_d, sys, dcs) = domain();
    dcs.after_info(DCB, Dc::Silent);
    let err = format!("{:#}", join(&sys, &join_args(None), &mut std::io::sink()).unwrap_err());
    assert!(err.contains(&format!("cannot join through {DCB}: {DCB} does not accept a connection on port 389 now")), "{err}");
    assert!(err.contains("--dc"), "{err}");
    assert!(!dcs.fake.ran("adcli join"), "{:?}", dcs.fake.commands());
    assert_eq!(dcs.secs(), 1 + connect_timeout_secs(T), "adcli info, then lgp's check");
    assert_eq!(port_check::take(), [DCB]);
    join(&sys, &join_args(Some(DCA)), &mut std::io::sink()).unwrap();
    assert_eq!(port_check::take(), [DCA]);
}

/// Every adcli command of join (with and without `--dc`) and of leave (with
/// and without a preferred domain controller, and its retry) has the bounded
/// connect time and a limit; join's goes through the domain controller
/// `adcli info` found answering, whose LDAP port lgp checked.
#[test]
fn every_adcli_command_of_join_and_leave_bounds_its_connect_time() {
    for dc in [None, Some(DCA)] {
        let (_d, sys, dcs) = domain();
        dcs.set(DCB, Dc::Silent);
        join(&sys, &join_args(dc), &mut std::io::sink()).unwrap();
        let joins = dcs.fake.cmds_of("adcli join");
        assert!(joins.len() == 1 && joins[0].args.contains(&format!("--domain-controller={DCA}")), "{dc:?}: {joins:?}");
        assert_eq!(port_check::take(), [DCA], "{dc:?}");
        assert_eq!(assert_bounded(&dcs.fake), verbs(&["info", "join"]), "{dc:?}");
        assert!(dcs.secs() <= 2 * connect_timeout_secs(T) + 2, "{dc:?}: {} s", dcs.secs());
    }
    let (_d, sys, dcs) = joined();
    prefer(&sys, DCB);
    dcs.fake.respond(&format!("adcli delete-computer --domain=example.test --login-user=Administrator --stdin-password --domain-controller={DCB}"), 4, "");
    assert!(leave_u(&sys).0.is_ok());
    assert_eq!(fake_deletes(&dcs).len(), 2, "the retry too");
    assert_eq!(assert_bounded(&dcs.fake), verbs(&["delete-computer", "info", "join"]));
}

/// The string literal at the start of `text` (after white space), if any.
fn leading_literal(text: &str) -> Option<String> {
    let rest = text.trim_start().strip_prefix('"')?;
    let mut lit = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(lit),
            '\\' => lit.extend(chars.next()),
            c => lit.push(c),
        }
    }
    None
}

/// Whether the program `lit` names is adcli: `adcli`, or a path to it.
fn names_adcli(lit: &str) -> bool {
    !lit.contains("://") && (lit == "adcli" || lit.ends_with("/adcli"))
}

/// The lines of `code` (comment lines aside) that build an adcli command:
/// `Cmd::new` of a literal naming adcli (a path included, its argument on
/// the next line included), a `Cmd { program: ... }` literal naming it, or a
/// `const` or `static` naming it (which `Cmd::new(NAME)` could use). It does
/// not catch a wrapper that takes the program as an argument, a raw string
/// (`r"adcli"`) or a name built at run time.
fn adcli_builders(code: &str) -> Vec<usize> {
    let code: String = code.lines().map(|l| if l.trim_start().starts_with("//") { "" } else { l }).collect::<Vec<_>>().join("\n");
    let line_of = |at: usize| code[..at].matches('\n').count() + 1;
    let mut found = BTreeSet::new();
    for marker in ["Cmd::new(", "program:", "program ="] {
        for (at, _) in code.match_indices(marker) {
            if leading_literal(&code[at + marker.len()..]).is_some_and(|l| names_adcli(&l)) {
                found.insert(line_of(at));
            }
        }
    }
    for (n, line) in code.lines().enumerate() {
        let item = line.trim_start().trim_start_matches("pub(crate) ").trim_start_matches("pub ");
        if (item.starts_with("const ") || item.starts_with("static "))
            && line.split_once('=').and_then(|(_, v)| leading_literal(v)).is_some_and(|l| names_adcli(&l))
        {
            found.insert(n + 1);
        }
    }
    found.into_iter().collect()
}

#[test]
fn the_scan_finds_adcli_commands_built_by_hand() {
    for bad in [
        "Cmd::new(\"adcli\")",
        "Cmd::new( \"/usr/sbin/adcli\" ).arg(\"join\")",
        "let c = Cmd::new(\n    \"adcli\",\n);",
        "Cmd { program: \"adcli\".into(), args: vec![] }",
        "Cmd {\n    program: \"/usr/bin/adcli\".to_owned(),\n}",
        "c.program = \"adcli\".into();",
        "const ADCLI: &str = \"/usr/sbin/adcli\";",
        "pub(crate) static ADCLI: &str = \"adcli\";",
    ] {
        assert_eq!(adcli_builders(bad).len(), 1, "{bad}");
    }
    for fine in [
        "sys.have(\"adcli\")",
        "vec![\"adcli\", \"sssd\"]",
        "Cmd::new(\"pacman\").args([\"-Q\", \"adcli\"])",
        "pub const ARCH_ADCLI: &str = \"https://aur.archlinux.org/packages/adcli\";",
        "/// Cmd::new(\"adcli\") is built in one place",
        "    // Cmd::new(\"adcli\")",
        "Cmd::new(\"adcli-helper\")",
    ] {
        assert!(adcli_builders(fine).is_empty(), "{fine}");
    }
}

/// The one place adcli commands are built: [`discover::adcli`]. An adcli
/// command built anywhere else in lgp's code (tests aside) would bypass it.
#[test]
fn only_the_helper_builds_an_adcli_command() {
    use crate::compat_doc_tests::{non_test_code, rust_files};
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    let mut found = Vec::new();
    for file in files.iter().filter(|f| !f.to_string_lossy().ends_with("tests.rs")) {
        let code = non_test_code(&std::fs::read_to_string(file).unwrap());
        for n in adcli_builders(&code) {
            found.push(format!("{}:{n}", file.strip_prefix(&src).unwrap().display()));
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
