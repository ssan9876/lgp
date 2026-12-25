//! Issue #84 (REV-join-hosts-2): a join that failed after it edited /etc/hosts
//! and wrote /etc/krb5.conf left no lgp.toml, so `lgp leave` said "not joined"
//! and the computer kept join's changes until a later join succeeded (run #659).
//! leave now undoes a failed join from join's record: PAM and NSS, SSSD, join's
//! files, the /etc/hosts line and the keytab, then removes the record and
//! join-before.json.
use super::*;
use crate::sys::testing::{self, install};

const REVERT: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: false };
const DELETE: LeaveArgs = LeaveArgs { user: Some(String::new()), password_stdin: true, keep_policy: false };
const CLOUD_HOSTS: &str = "127.0.0.1 localhost\n127.0.1.1 lgp-ubu24 lgp-ubu24\n\n::1 ip6-localhost ip6-loopback\n";
const OWN_KRB5: &str = "# the computer's own\n";
const ROCKY: &str = "NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\n";
const UBUNTU: &str = "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n";
const NOT_JOINED: &str = "this computer is not joined to a domain (run `lgp join <domain>` first)";
const LGP_SERVICE_ENABLED: &str = "systemctl is-enabled --quiet lgp.service";

/// leave's refusal of a successful join's record, for `why`.
fn joined(why: &str) -> String {
    format!(
        "/etc/lgp/lgp.toml is missing, but join's record is from a successful join ({why}), not a failed one, so leave would strand its \
         Group Policy: put /etc/lgp/lgp.toml back (it needs domain, realm and computer_account) and run `lgp leave`, or run `lgp join <domain>` \
         again, then `lgp leave`"
    )
}
const ACCOUNT_WARNING: &str = "    warning: the failed join's computer account LGP-UBU24 may still be in corp.example.com, and without lgp.toml leave cannot \
                               delete it; delete it by hand: `adcli delete-computer --domain=corp.example.com LGP-UBU24`, or `Remove-ADComputer LGP-UBU24` on Windows\n";

/// A cloud VM named lgp-ubu24 with its own krb5.conf and the tools join needs.
fn joinable() -> (tempfile::TempDir, Sys, testing::FakeRunner) {
    let (d, sys, fake) = testing::sys();
    sys.write_file(HOSTS, CLOUD_HOSTS.as_bytes(), 0o644).unwrap();
    sys.write_file("/proc/sys/kernel/hostname", b"lgp-ubu24\n", 0o644).unwrap();
    sys.write_file("/etc/krb5.conf", OWN_KRB5.as_bytes(), 0o644).unwrap();
    for program in ["adcli", "kinit", "ldapsearch", "smbclient", "sssd", "pam-auth-update"] {
        install(&sys, program);
    }
    fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
    // Only a successful join enables it (the fake's default answer is "enabled").
    fake.respond(LGP_SERVICE_ENABLED, 1, "");
    (d, sys, fake)
}

/// SSSD set up by the computer's admin (REV-join-sssd-1: only then is an
/// enabled SSSD the computer's own), through conf.d: join writes no file there.
fn own_sssd_drop_in(sys: &Sys) {
    sys.write_file("/etc/sssd/conf.d/10-site.conf", b"[sssd]\ndomains = other.test\n", 0o600).unwrap();
}

fn args() -> JoinArgs {
    JoinArgs { domain: "corp.example.com".into(), ..super::example_test_join_args(None) }
}

/// An MIT keytab (format 0x0502) with one entry per principal, as adcli writes
/// them (`NAME$@REALM`, `host/name@REALM`), with a hole between the first two.
fn keytab(principals: &[(&[&str], &str)]) -> Vec<u8> {
    let counted = |s: &str| [&(s.len() as u16).to_be_bytes()[..], s.as_bytes()].concat();
    let mut out = vec![5, 2];
    for (i, (components, realm)) in principals.iter().enumerate() {
        let mut entry = (components.len() as u16).to_be_bytes().to_vec();
        entry.extend(counted(realm));
        for c in *components {
            entry.extend(counted(c));
        }
        // name type, timestamp, vno8, key (type, counted key), vno32.
        entry.extend([0, 0, 0, 1, 0, 0, 0, 0, 2, 0, 18, 0, 4, 1, 2, 3, 4, 0, 0, 0, 2]);
        out.extend((entry.len() as i32).to_be_bytes());
        out.extend(entry);
        if i == 0 {
            out.extend((-6i32).to_be_bytes());
            out.extend([0; 6]);
        }
    }
    out
}

fn computer_keytab() -> Vec<u8> {
    keytab(&[(&["LGP-UBU24$"], "CORP.EXAMPLE.COM"), (&["host", "lgp-ubu24.corp.example.com"], "CORP.EXAMPLE.COM")])
}

/// Join fails as `how` sets up; returns its error.
fn failed_join(sys: &Sys, how: impl Fn(&Sys, &testing::FakeRunner), fake: &testing::FakeRunner) -> String {
    how(sys, fake);
    format!("{:#}", join(sys, &args(), &mut std::io::sink()).unwrap_err())
}

/// /usr/sbin/lgp is a directory: join fails installing the binary, after the
/// hosts edit and the krb5.conf write.
fn at_the_binary(sys: &Sys, _: &testing::FakeRunner) {
    std::fs::create_dir_all(sys.path(INSTALLED_BINARY)).unwrap();
}

/// Join fails at `systemctl restart sssd`, its last step before lgp.toml.
fn at_sssd(sys: &Sys, fake: &testing::FakeRunner) {
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    fake.respond("systemctl restart sssd", 1, "");
}

/// adcli writes the computer account's keytab; SSSD was not enabled before.
fn adcli_writes_the_keytab(sys: &Sys, fake: &testing::FakeRunner) {
    let path = sys.path("/etc/krb5.keytab");
    fake.on_run("adcli join", move || std::fs::write(&path, computer_keytab()).unwrap());
    fake.respond("systemctl is-enabled", 1, "");
}

fn leave_text(sys: &Sys, args: &LeaveArgs) -> (Result<()>, String) {
    let mut out = Vec::new();
    let left = leave(sys, args, &mut out);
    (left, String::from_utf8(out).unwrap())
}

/// Leave after the failed join puts /etc/hosts and krb5.conf back exactly, removes
/// sssd.conf, join's record and join-before.json; a second leave says "not joined".
fn assert_undone(sys: &Sys, out: &str) {
    assert!(out.starts_with("This computer is not joined to a domain: putting back what a failed `lgp join` changed\n"), "{out}");
    assert!(out.contains("\n==> Restoring Kerberos, SSSD and NSS configuration\n"), "{out}");
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
    assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), OWN_KRB5);
    assert!(!sys.exists("/etc/sssd/sssd.conf"), "join created sssd.conf");
    assert!(!sys.exists(PENDING_BEFORE), "join-before.json was kept");
    assert!(!sys.exists(STATE_FILE), "join's record was kept");
    let again = format!("{:#}", leave(sys, &REVERT, &mut std::io::sink()).unwrap_err());
    assert_eq!(again, NOT_JOINED);
}

/// The reproduction (run #659), failing at the binary install: leave undoes it.
#[test]
fn leave_after_a_join_failed_installing_the_binary_puts_hosts_and_krb5_back() {
    let (_d, sys, fake) = joinable();
    let err = failed_join(&sys, at_the_binary, &fake);
    assert!(err.contains("cannot install /usr/sbin/lgp"), "{err}");
    assert_ne!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS, "the failed join edited /etc/hosts");
    assert_ne!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), OWN_KRB5, "the failed join wrote krb5.conf");
    assert!(sys.exists(PENDING_BEFORE) && Config::load(&sys).unwrap().is_none());
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert!(out.contains("    /etc/hosts: put back `127.0.1.1 lgp-ubu24 lgp-ubu24`\n"), "{out}");
    // Join recorded the account once `adcli join` succeeded: leave names it,
    // though the fake adcli wrote no keytab (#198).
    assert!(out.contains(ACCOUNT_WARNING), "{out}");
    assert_eq!(out.matches("warning").count(), 1, "{out}");
    assert!(out.ends_with("Put back what the failed join changed, but its computer account may still be in the domain.\n"), "{out}");
    assert_undone(&sys, &out);
}

/// The reproduction (run #659), failing at `systemctl restart sssd`: leave undoes
/// it, and SSSD, set up (a conf.d drop-in) and enabled before join, is restarted
/// with the computer's own config.
#[test]
fn leave_after_a_join_failed_restarting_sssd_puts_hosts_and_krb5_back() {
    let (_d, sys, fake) = joinable();
    own_sssd_drop_in(&sys);
    let err = failed_join(&sys, at_sssd, &fake);
    assert!(err.contains("systemctl restart sssd"), "{err}");
    let joined = fake.commands().len();
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert_undone(&sys, &out);
    let ran = &fake.commands()[joined..];
    assert!(!ran.iter().any(|c| c.starts_with("systemctl disable --now sssd")), "{ran:?}");
    assert!(ran.iter().any(|c| c == "systemctl restart sssd"), "{ran:?}");
    assert!(!sys.exists(PAM_ENV_FILE), "join's pam_env placeholder was kept");
}

/// The failed attempt wrote the keytab and SSSD was not enabled before: leave
/// removes the keytab, disables SSSD, and warns that the computer account may
/// still be in the domain, with the commands that delete it (exit 0).
#[test]
fn leave_after_a_join_that_wrote_the_keytab_warns_the_account_may_be_in_the_domain() {
    let (_d, sys, fake) = joinable();
    adcli_writes_the_keytab(&sys, &fake);
    failed_join(&sys, at_sssd, &fake);
    assert!(sys.exists("/etc/krb5.keytab"));
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert!(!sys.exists("/etc/krb5.keytab"), "leave kept the keytab the failed join wrote");
    assert!(fake.ran("systemctl disable --now sssd"), "{:?}", fake.commands());
    assert!(out.contains(ACCOUNT_WARNING), "{out}");
    assert!(out.ends_with("Put back what the failed join changed, but its computer account may still be in the domain.\n"), "{out}");
    assert_undone(&sys, &out);
}

/// `-U` after such a join: leave cannot delete the account (no lgp.toml), so it
/// gives the same warning and fails (exit 1), after it has undone the join
/// locally (#70's rule). No password is asked for, and no adcli runs.
#[test]
fn leave_u_after_a_join_that_wrote_the_keytab_undoes_it_and_fails() {
    let (_d, sys, fake) = joinable();
    adcli_writes_the_keytab(&sys, &fake);
    failed_join(&sys, at_sssd, &fake);
    let joined = fake.commands().len();
    let (left, out) = leave_text(&sys, &DELETE);
    let err = format!("{:#}", left.unwrap_err());
    assert_eq!(
        err,
        "the computer account LGP-UBU24 was not deleted from corp.example.com: lgp leave cannot delete it after a failed join; delete it by hand (see the warning above)"
    );
    assert!(out.contains("`adcli delete-computer --domain=corp.example.com LGP-UBU24`"), "{out}");
    assert!(!fake.commands()[joined..].iter().any(|c| c.starts_with("adcli")), "{:?}", fake.commands());
    assert!(!sys.exists("/etc/krb5.keytab"));
    assert_undone(&sys, &out);
}

/// A keytab the computer had before join (another domain's account) is its own:
/// leave keeps it. `adcli join` succeeded and added this domain's account to it
/// before join failed at `systemctl restart sssd`: the account is in the domain,
/// so leave warns, naming this domain's account, not the other one; with `-U` it
/// fails (exit 1).
#[test]
fn leave_after_a_failed_join_keeps_a_keytab_from_before_it_and_warns_of_the_account() {
    for args in [&REVERT, &DELETE] {
        let (_d, sys, fake) = joinable();
        let theirs = keytab(&[(&["OLD$"], "OTHER.EXAMPLE")]);
        sys.write_file("/etc/krb5.keytab", &theirs, 0o600).unwrap();
        let path = sys.path("/etc/krb5.keytab");
        let added = keytab(&[(&["OLD$"], "OTHER.EXAMPLE"), (&["LGP-UBU24$"], "CORP.EXAMPLE.COM")]);
        fake.on_run("adcli join", move || std::fs::write(&path, &added).unwrap());
        failed_join(&sys, at_sssd, &fake);
        let (left, out) = leave_text(&sys, args);
        assert!(sys.exists("/etc/krb5.keytab"), "leave removed a keytab the computer had before join");
        assert!(out.contains(ACCOUNT_WARNING), "{out}");
        assert_eq!(left.is_err(), args.user.is_some(), "{out}");
        assert_undone(&sys, &out);
    }
}

/// A join that failed at adcli (a wrong password) wrote no keytab and no file of
/// its own: leave removes its record, and `-U` says it deleted no account, exit 0.
/// SSSD was in use before: with the domain not known, no cache database goes.
#[test]
fn leave_u_after_a_join_failed_at_adcli_deletes_nothing_and_succeeds() {
    let (_d, sys, fake) = joinable();
    own_sssd_drop_in(&sys);
    fake.respond("adcli join", 1, "! Couldn't authenticate as: Administrator@CORP.EXAMPLE.COM");
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("adcli could not join the domain"), "{err}");
    sys.write_file("/var/lib/sss/db/cache_other.test.ldb", b"", 0o600).unwrap();
    let (left, out) = leave_text(&sys, &DELETE);
    left.unwrap();
    assert!(
        out.contains(
            "    warning: -U: no computer account was deleted: without lgp.toml leave deletes none, and the failed join stopped at `adcli join` or before, \
             so it most likely made none\n"
        ),
        "{out}"
    );
    assert!(sys.exists("/var/lib/sss/db/cache_other.test.ldb"), "leave removed a cache of the SSSD in use before join");
    assert!(!sys.exists(STATE_FILE) && !sys.exists(PENDING_BEFORE));
    assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), OWN_KRB5);
}

/// Rocky (authselect): leave selects the profile from before the failed join again.
#[test]
fn leave_after_a_failed_join_selects_the_authselect_profile_from_before_it() {
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", ROCKY.as_bytes(), 0o644).unwrap();
    install(&sys, "authselect");
    fake.respond("authselect list", 0, "- minimal\t Local users only for minimal installations\n- sssd\t Enable SSSD\n- custom/lgp\t Enable SSSD\n");
    fake.respond("authselect current", 0, "sssd with-fingerprint\n");
    let f = fake.clone();
    fake.on_run("authselect select custom/lgp", move || f.respond("authselect current", 0, "custom/lgp with-mkhomedir\n"));
    failed_join(&sys, at_sssd, &fake);
    assert!(fake.ran("authselect select custom/lgp"), "the failed join got past authselect");
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    let selects: Vec<String> = fake.commands().into_iter().filter(|c| c.starts_with("authselect select")).collect();
    assert_eq!(selects.last().map(String::as_str), Some("authselect select sssd with-fingerprint --force"), "{selects:?}");
    assert_eq!(out.matches("warning").count(), 1, "only the account's: {out}");
    assert_undone(&sys, &out);
}

/// Ubuntu (pam-auth-update): leave takes lgp's profile out of PAM and removes it.
#[test]
fn leave_after_a_failed_join_takes_lgp_out_of_pam_auth_update() {
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
    failed_join(&sys, at_sssd, &fake);
    assert!(fake.ran("pam-auth-update --enable sss mkhomedir lgp") && sys.exists(units::DEBIAN_PAM_PROFILE_PATH));
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert!(fake.ran("pam-auth-update --remove lgp"), "{:?}", fake.commands());
    assert!(!sys.exists(units::DEBIAN_PAM_PROFILE_PATH), "join's pam-auth-update profile was kept");
    assert_undone(&sys, &out);
}

/// No lgp.toml and no join record: "not joined", as before, and nothing runs.
#[test]
fn leave_without_lgp_toml_or_a_join_record_is_not_joined() {
    let (_d, sys, fake) = joinable();
    let err = format!("{:#}", leave(&sys, &REVERT, &mut std::io::sink()).unwrap_err());
    assert_eq!(err, NOT_JOINED);
    assert!(fake.commands().is_empty(), "{:?}", fake.commands());
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
}

/// A record of policy: Local Group Policy's when it has any, else a domain's.
fn with_policy_record(sys: &Sys) {
    let mut st = State::load(sys).unwrap();
    st.cse.insert("scripts".into(), serde_json::json!({"machine": ["/etc/lgp/startup.sh"]}));
    st.save(sys).unwrap();
}

/// Local Group Policy's state stays: only join's record leaves state.json.
#[test]
fn leave_after_a_failed_join_keeps_local_group_policy_state() {
    let (_d, sys, fake) = joinable();
    failed_join(&sys, at_the_binary, &fake);
    sys.write_file("/etc/lgp/local/Machine/Registry.pol", b"PReg", 0o644).unwrap();
    with_policy_record(&sys);
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    let st = State::load(&sys).unwrap();
    assert!(!st.cse.contains_key(OWNER) && st.cse.contains_key("scripts"), "{:?}", st.cse);
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
    assert!(sys.exists("/etc/lgp/local/Machine/Registry.pol"));
}

/// What a joined computer has when leave refuses, for `why` (its start): lgp.toml
/// gone, everything else as join left it, and nothing run but the check of lgp.service.
fn assert_refused(sys: &Sys, fake: &testing::FakeRunner, why: &str) {
    let before = fake.commands().len();
    let hosts = std::fs::read_to_string(sys.path(HOSTS)).unwrap();
    let err = format!("{:#}", leave(sys, &REVERT, &mut std::io::sink()).unwrap_err());
    let (start, end) = joined(why).split_once(why).map(|(s, e)| (s.to_owned(), e.to_owned())).unwrap();
    assert!(err.starts_with(&format!("{start}{why}")) && err.ends_with(&end), "{err}");
    let ran = &fake.commands()[before..];
    assert!(ran.iter().all(|c| c == LGP_SERVICE_ENABLED), "{ran:?}");
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), hosts);
    assert!(State::load(sys).unwrap().cse.contains_key(OWNER));
}

/// The computer result of a refresh that applied the Default Domain Policy.
fn domain_result() -> String {
    let gpo = serde_json::json!({"guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "name": "Default Domain Policy", "som": "DC=corp,DC=example,DC=com", "enforced": false, "version": 1});
    serde_json::json!({"scope": "machine", "principal": "LGP-UBU24$", "principal_dn": null, "time": "", "online": true, "dc": null, "site": null,
        "applied": [gpo], "denied": [], "extensions": [], "settings": []})
    .to_string()
}

const MACHINE_RESULT: &str = "/var/lib/lgp/rsop/machine.json";

/// A successful join whose lgp.toml was removed by hand is not a failed join
/// (join-before.json is gone): leave refuses and says to put lgp.toml back, and
/// changes nothing (lgp.service, SSSD, the keytab, policy all stay for a leave).
#[test]
fn leave_after_a_successful_join_without_lgp_toml_refuses() {
    let (_d, sys, fake) = joinable();
    adcli_writes_the_keytab(&sys, &fake);
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    assert!(!sys.exists(PENDING_BEFORE));
    sys.remove_file(crate::config::CONFIG_PATH).unwrap();
    assert_refused(&sys, &fake, "/var/lib/lgp/join-before.json is gone");
    assert!(sys.exists("/etc/krb5.keytab"));
}

/// The review's probe: a successful join applied a GPO and a domain record, beside
/// Local Group Policy; lgp.toml was removed by hand, then join run again failed,
/// writing join-before.json again. Each kind of evidence of the successful join
/// makes leave refuse, also when the computer result does not tell: damaged, a
/// newer lgp's (#135). Records alone are none (see the --keep-policy test).
#[test]
fn leave_with_domain_policy_and_no_lgp_toml_refuses() {
    type Evidence = fn(&Sys, &testing::FakeRunner);
    let cases: [(&str, Evidence, &str); 5] = [
        ("a result with a GPO", |sys, _| sys.write_file(MACHINE_RESULT, domain_result().as_bytes(), 0o644).unwrap(), "the last computer result applied a GPO"),
        ("a damaged result", |sys, _| sys.write_file(MACHINE_RESULT, b"{\"scope\": ", 0o644).unwrap(), "the last computer result does not read"),
        ("a newer result", |sys, _| sys.write_file(MACHINE_RESULT, b"{\"schema_version\": 99}", 0o644).unwrap(), "the last computer result does not read"),
        (
            "cached GPOs",
            |sys, _| std::fs::create_dir_all(sys.path("/var/cache/lgp/gpo/{31B2F340-016D-11D2-945F-00C04FB984F9}")).unwrap(),
            "GPOs are cached in /var/cache/lgp/gpo",
        ),
        ("lgp.service enabled", |_, fake| fake.respond(LGP_SERVICE_ENABLED, 0, ""), "lgp.service is enabled"),
    ];
    for (what, evidence, why) in cases {
        let (_d, sys, fake) = joinable();
        failed_join(&sys, at_sssd, &fake);
        sys.write_file("/etc/lgp/local/Machine/Registry.pol", b"PReg", 0o644).unwrap();
        with_policy_record(&sys);
        evidence(&sys, &fake);
        eprintln!("{what}");
        assert_refused(&sys, &fake, why);
    }
    // Control: a record, with no Local Group Policy, and no computer result.
    let (_d, sys, fake) = joinable();
    failed_join(&sys, at_sssd, &fake);
    with_policy_record(&sys);
    assert!(!sys.exists(MACHINE_RESULT));
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert!(!State::load(&sys).unwrap().cse.contains_key(OWNER));
}

/// The review's case: a join, a domain record, `lgp leave --keep-policy` (which
/// keeps the record on purpose), then a join that fails at `systemctl restart
/// sssd`. leave undoes the failed join and keeps the kept record.
#[test]
fn leave_after_keep_policy_then_a_failed_join_undoes_it_and_keeps_the_record() {
    let (_d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    join(&sys, &args(), &mut std::io::sink()).unwrap();
    with_policy_record(&sys);
    leave(&sys, &LeaveArgs { keep_policy: true, ..REVERT }, &mut std::io::sink()).unwrap();
    assert!(Config::load(&sys).unwrap().is_none() && State::load(&sys).unwrap().cse.contains_key("scripts"));
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
    let err = failed_join(&sys, at_sssd, &fake);
    assert!(err.contains("systemctl restart sssd"), "{err}");
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    let st = State::load(&sys).unwrap();
    assert!(!st.cse.contains_key(OWNER) && st.cse.contains_key("scripts"), "{:?}", st.cse);
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
    assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), OWN_KRB5);
    assert!(!sys.exists(PENDING_BEFORE), "{out}");
}

/// leave holds the refresh lock while it puts back what the failed join changed.
#[test]
fn leave_after_a_failed_join_waits_for_the_refresh_lock() {
    let (_d, sys, fake) = joinable();
    failed_join(&sys, at_the_binary, &fake);
    let lock = crate::engine::lock(&sys).unwrap();
    std::thread::scope(|s| {
        let left = s.spawn(|| leave(&sys, &REVERT, &mut std::io::sink()));
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(!left.is_finished(), "leave ran without the refresh lock");
        assert!(std::fs::read_to_string(sys.path(HOSTS)).unwrap().contains("corp.example.com"), "leave changed /etc/hosts without the lock");
        drop(lock);
        left.join().unwrap().unwrap();
    });
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
}

/// A failed join's record written by an older lgp, which recorded how PAM was set
/// up only with lgp.toml: leave says PAM may be partly set up and how to check it,
/// and does not say it put everything back.
#[test]
fn leave_after_an_older_lgps_failed_join_says_to_check_pam() {
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
    failed_join(&sys, at_sssd, &fake);
    let mut st = State::load(&sys).unwrap();
    let mut js: JoinState = st.cse_get(OWNER).unwrap();
    js.pam.clear();
    st.cse_set(OWNER, &js);
    st.save(&sys).unwrap();
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert!(out.contains("    warning: PAM may be partly set up by join: check it with `pam-auth-update`\n"), "{out}");
    assert!(
        out.ends_with(
            "Put back what the failed join changed, except perhaps PAM (see the warning above), but its computer account may still be in the domain.\n"
        ),
        "{out}"
    );
    assert!(!fake.ran("pam-auth-update --remove"), "{:?}", fake.commands());
    assert_undone(&sys, &out);
}

/// SUSE: `pam-config -a` fails inside PAM setup, before join records how PAM was
/// set up (this lgp): leave says to check PAM with `pam-config -q`, never to
/// remove pam_sss (the admin's own may be there), and runs no pam-config.
#[test]
fn leave_after_pam_config_failed_says_to_check_pam() {
    let (_d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    install(&sys, "pam-config");
    sys.write_file("/etc/os-release", b"NAME=\"openSUSE Tumbleweed\"\nID=\"opensuse-tumbleweed\"\nID_LIKE=\"opensuse suse\"\n", 0o644).unwrap();
    fake.respond("pam-config", 1, "common-session is no symlink to common-session-pc");
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("pam-config could not add SSSD to PAM"), "{err}");
    let joined = fake.commands().len();
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert!(out.contains("    warning: PAM may be partly set up by join: check it with `pam-config -q`\n"), "{out}");
    assert!(!out.contains("pam_sss"), "{out}");
    assert!(!fake.commands()[joined..].iter().any(|c| c.starts_with("pam-config")), "{:?}", fake.commands());
    assert_undone(&sys, &out);
}

/// A file that cannot be put back fails leave and keeps join's record, so that
/// another leave can finish.
#[test]
fn a_leave_that_cannot_put_a_file_back_keeps_the_record() {
    let (_d, sys, fake) = joinable();
    failed_join(&sys, at_the_binary, &fake);
    std::fs::remove_file(sys.path("/etc/krb5.conf")).unwrap();
    std::fs::create_dir(sys.path("/etc/krb5.conf")).unwrap();
    assert!(leave(&sys, &REVERT, &mut std::io::sink()).is_err());
    assert!(State::load(&sys).unwrap().cse.contains_key(OWNER), "the record is gone, so leave cannot run again");
    std::fs::remove_dir(sys.path("/etc/krb5.conf")).unwrap();
    let (left, out) = leave_text(&sys, &REVERT);
    left.unwrap();
    assert_undone(&sys, &out);
}

#[test]
fn keytab_principals_reads_adclis_entries_and_skips_holes() {
    let principals = keytab_principals(&computer_keytab());
    assert_eq!(
        principals,
        [
            (vec!["LGP-UBU24$".to_owned()], "CORP.EXAMPLE.COM".to_owned()),
            (vec!["host".to_owned(), "lgp-ubu24.corp.example.com".to_owned()], "CORP.EXAMPLE.COM".to_owned())
        ]
    );
    assert!(keytab_principals(b"").is_empty());
    assert!(keytab_principals(b"the admin's keytab").is_empty());
    // Format 0x0501 (native byte order) is not read; a cut entry ends the list.
    assert!(keytab_principals(&[5, 1, 0, 0, 0, 1]).is_empty());
    let mut cut = computer_keytab();
    cut.truncate(cut.len() - 3);
    assert_eq!(keytab_principals(&cut).len(), 1);
}

/// What leave prints first when a join or leave holds the join lock.
const WAITING: &str = "Waiting for another `lgp join` or `lgp leave` to finish (/run/lgp-join.lock)\n";

/// Waits up to `secs` for `thread` to end; panics, naming `what`, when it does not.
fn joined_within<T>(thread: std::thread::JoinHandle<T>, secs: u64, what: &str) -> T {
    let start = std::time::Instant::now();
    while !thread.is_finished() {
        assert!(start.elapsed() < std::time::Duration::from_secs(secs), "{what} did not end within {secs} seconds");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    thread.join().unwrap()
}

/// Whether another lgp could take the join lock and the refresh lock now. Each
/// is tried for a moment, not once (bug #6): a child another test forks holds
/// a copy of a probe's descriptor, and so the lock, until it execs.
fn locks_free(sys: &Sys) -> (bool, bool) {
    use std::os::fd::AsRawFd;
    let moment = std::time::Duration::from_millis(100);
    let join = !sys.exists(crate::engine::JOIN_LOCK)
        || std::fs::OpenOptions::new().write(true).open(sys.path(crate::engine::JOIN_LOCK)).is_ok_and(|file| {
            let start = std::time::Instant::now();
            loop {
                // SAFETY: flock on a file descriptor owned here; closing it releases the lock.
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    return true;
                }
                if start.elapsed() >= moment {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
    (join, crate::engine::lock_within(sys, Some(moment)).is_ok())
}

/// Join's output, readable by a hook while join writes it.
#[derive(Clone, Default)]
struct SharedOut(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl SharedOut {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl Write for SharedOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A leave (or join) running on a thread, and what it has printed so far.
type Left = (std::thread::JoinHandle<Result<()>>, SharedOut);
/// A leave started during join: whether join's record was there then, and the leave.
type Started = std::sync::Mutex<Option<(bool, Left)>>;

/// Runs `run` (`lgp leave` or `lgp join`, `what`) as another process would, on a
/// thread, and checks that it waits (join holds the join lock) and says so,
/// without doing anything else.
fn start_waiting(
    root: &std::path::Path,
    fake: &testing::FakeRunner,
    what: &str,
    run: impl FnOnce(&Sys, &mut dyn Write) -> Result<()> + Send + 'static,
) -> Left {
    let other = Sys::new(root.to_path_buf(), false, Box::new(fake.clone()));
    let out = SharedOut::default();
    let mut o = out.clone();
    let thread = std::thread::spawn(move || run(&other, &mut o));
    let start = std::time::Instant::now();
    while !out.text().starts_with(WAITING) {
        assert!(!thread.is_finished(), "{what} ran while join was in progress: {}", out.text());
        assert!(start.elapsed() < std::time::Duration::from_secs(10), "{what} did not say it waits: {}", out.text());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(!thread.is_finished() && out.text() == WAITING, "{what} ran while join was in progress: {}", out.text());
    (thread, out)
}

fn start_waiting_leave(root: &std::path::Path, fake: &testing::FakeRunner) -> Left {
    start_waiting(root, fake, "leave", |sys, out| leave(sys, &REVERT, out))
}

/// Waits for a leave started by [`start_waiting_leave`]; returns its result and output.
fn left_within((thread, out): Left) -> (Result<()>, String) {
    let left = joined_within(thread, 60, "the leave waiting for join");
    (left, out.text())
}

/// Starts a second `lgp leave` (as another process, on a thread) at join's
/// command `at`, once. The returned slot holds it.
fn leave_at(at: &'static str, root: &std::path::Path, fake: &testing::FakeRunner) -> std::sync::Arc<Started> {
    let started = std::sync::Arc::<Started>::default();
    let (r, f, s, once) = (root.to_path_buf(), fake.clone(), started.clone(), std::sync::Once::new());
    fake.on_run(at, move || {
        once.call_once(|| {
            let recorded = State::load(&Sys::new(r.clone(), false, Box::new(f.clone()))).unwrap().cse.contains_key(OWNER);
            *s.lock().unwrap() = Some((recorded, start_waiting_leave(&r, &f)));
        });
    });
    started
}

/// Runs join, writing to `out`, on a thread with a Sys of the same root, so that
/// a deadlock (a lock taken out of order) fails the test instead of hanging it.
fn join_on_a_thread(root: &std::path::Path, fake: &testing::FakeRunner, mut out: impl Write + Send + 'static) -> Result<()> {
    let joiner = Sys::new(root.to_path_buf(), false, Box::new(fake.clone()));
    joined_within(std::thread::spawn(move || join(&joiner, &args(), &mut out)), 60, "join")
}

/// Issue #142 (run #719, and the review of its first fix): a second `lgp leave`
/// run during `lgp join` undid it as a failed join, or ran in the gap after join
/// released the refresh lock and before it started lgp.service. Runs join with a
/// leave started at join's command `at`, and checks that the leave waits for all
/// of join (it acts only once join has printed its last line), then leaves the
/// joined computer as any leave does: nothing of join's is kept and lgp.service
/// ends disabled. Returns whether join's record was there when the leave started.
fn leave_during_join(at: &'static str) -> bool {
    let (d, sys, fake) = joinable();
    adcli_writes_the_keytab(&sys, &fake);
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    let started = leave_at(at, d.path(), &fake);
    let joining = SharedOut::default();
    // Join's output when the leave ran its first command, holding both locks.
    let acted = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (j, a) = (joining.clone(), acted.clone());
    fake.on_run("systemctl stop lgp.service", move || {
        a.lock().unwrap().get_or_insert_with(|| j.text());
    });

    join_on_a_thread(d.path(), &fake, joining.clone()).unwrap();
    let (recorded, leaving) = started.lock().unwrap().take().unwrap_or_else(|| panic!("join ran no `{at}`"));
    let (left, out) = left_within(leaving);
    let joined = joining.text();
    assert!(joined.contains("\nJoined corp.example.com as LGP-UBU24$.\n"), "{joined}");
    assert_eq!(acted.lock().unwrap().as_deref(), Some(joined.as_str()), "the leave started at `{at}` acted before join had finished");
    left.unwrap();
    assert!(out.starts_with(WAITING), "{out}");
    assert!(!out.contains("failed `lgp join`") && out.contains("\n==> Reverting Group Policy settings\n"), "{out}");
    assert!(Config::load(&sys).unwrap().is_none());
    assert!(!sys.exists("/etc/krb5.keytab") && !sys.exists("/etc/sssd/sssd.conf"), "{out}");
    assert_eq!(std::fs::read_to_string(sys.path(HOSTS)).unwrap(), CLOUD_HOSTS);
    assert_eq!(std::fs::read_to_string(sys.path("/etc/krb5.conf")).unwrap(), OWN_KRB5);
    assert!(!sys.exists(PENDING_BEFORE) && !State::load(&sys).unwrap().cse.contains_key(OWNER));
    let service = fake.commands().into_iter().rev().find(|c| c.contains("lgp.service"));
    assert_eq!(service.as_deref(), Some("systemctl disable --now lgp.service lgp-scripts.service"), "at `{at}`");
    assert_eq!(format!("{:#}", leave(&sys, &REVERT, &mut std::io::sink()).unwrap_err()), NOT_JOINED);
    recorded
}

/// A leave started while join is between `adcli join` and lgp.toml (the
/// reproduction: `systemctl enable sssd`), after it (`systemctl daemon-reload`, the
/// gap the review found), or while lgp.service starts waits for all of join.
#[test]
fn a_leave_run_during_join_waits_for_all_of_it_then_leaves_normally() {
    for at in ["adcli join", "systemctl enable sssd", "systemctl daemon-reload", "systemctl start lgp.service"] {
        assert!(leave_during_join(at), "join's record was not there at `{at}`");
    }
}

/// A leave started before join recorded anything (`adcli info`, before the
/// password) waits for join too, and does not say "not joined".
#[test]
fn a_leave_run_before_join_has_recorded_anything_waits_for_it() {
    assert!(!leave_during_join("adcli info"), "join's record was there at `adcli info`");
}

/// A leave started during a join that then fails (at `systemctl restart sssd`)
/// waits for it, then undoes the failed join.
#[test]
fn a_leave_run_during_a_join_that_fails_waits_then_undoes_it() {
    let (d, sys, fake) = joinable();
    let started = leave_at("systemctl enable sssd", d.path(), &fake);
    at_sssd(&sys, &fake);
    let err = format!("{:#}", join_on_a_thread(d.path(), &fake, std::io::sink()).unwrap_err());
    assert!(err.contains("systemctl restart sssd"), "{err}");
    let (_, leaving) = started.lock().unwrap().take().expect("the leave was started");
    let (left, out) = left_within(leaving);
    left.unwrap();
    let out = out.strip_prefix(WAITING).unwrap_or_else(|| panic!("{out}"));
    assert_undone(&sys, out);
}

/// Where [`READ_PASSWORD`] was, in the lock tests' list of commands.
const THE_PASSWORD: &str = "(the password is read)";

/// Join holds the join lock from its first command to its last. It holds the
/// refresh lock only from when it loads the state to change it, just before
/// `adcli join` (not while it measures the computer, installs packages, finds a
/// domain controller or reads the password: a logon is not held up by them),
/// until lgp.toml is written: it releases it before `systemctl daemon-reload` and
/// `systemctl start lgp.service`, whose ExecStartPre (`lgp update`) takes it (held
/// there, the start would wait for join and join for the start). Join is run on
/// a thread, so a deadlock fails the test.
#[test]
fn join_holds_the_join_lock_throughout_and_the_refresh_lock_while_it_changes_the_computer() {
    type Seen = std::sync::Mutex<Vec<(String, bool, bool)>>;
    let (d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    let seen = std::sync::Arc::<Seen>::default();
    let (r, f, s) = (d.path().to_path_buf(), fake.clone(), seen.clone());
    fake.on_run("", move || {
        let cmd = f.commands().last().cloned().unwrap_or_default();
        let (join, refresh) = locks_free(&Sys::new(r.clone(), false, Box::new(f.clone())));
        s.lock().unwrap().push((cmd, join, refresh));
    });
    let (r, f, s, out) = (d.path().to_path_buf(), fake.clone(), seen.clone(), SharedOut::default());
    let mut o = out.clone();
    let thread = std::thread::spawn(move || {
        let joiner = Sys::new(r.clone(), false, Box::new(f.clone()));
        READ_PASSWORD.with(|read| {
            *read.borrow_mut() = Some(Box::new(move || {
                let (join, refresh) = locks_free(&Sys::new(r.clone(), false, Box::new(f.clone())));
                s.lock().unwrap().push((THE_PASSWORD.into(), join, refresh));
                Ok(String::new())
            }))
        });
        join(&joiner, &args(), &mut o)
    });
    joined_within(thread, 60, "join").unwrap();
    let out = out.text();
    assert!(out.contains("Joined corp.example.com as LGP-UBU24$."), "{out}");
    let seen = seen.lock().unwrap().clone();
    let at = |cmd: &str| seen.iter().position(|(c, ..)| c.starts_with(cmd)).unwrap_or_else(|| panic!("join ran no `{cmd}`: {seen:?}"));
    let (info, password, adcli_join, reload) = (at("adcli info"), at(THE_PASSWORD), at("adcli join"), at("systemctl daemon-reload"));
    // The password before the domain controller is found (#185: before join's first change).
    assert!(password < info && info < adcli_join && adcli_join < reload && at("systemctl start lgp.service") > reload, "{seen:?}");
    for (i, (cmd, join_free, refresh_free)) in seen.iter().enumerate() {
        assert!(!join_free, "the join lock was free at `{cmd}`");
        assert_eq!(*refresh_free, i < adcli_join || i >= reload, "the refresh lock at `{cmd}` (free: {refresh_free})");
    }
    assert_eq!(locks_free(&sys), (true, true), "join kept a lock");
}

/// Join loads the state under the refresh lock: a refresh that holds it while
/// join asks for the password, and saves the state after that, keeps what it
/// saved (join waits for it, then loads the state with it). Loaded before the
/// lock, join would save its record over the refresh's write.
#[test]
fn join_loads_the_state_after_a_refresh_in_progress_has_saved_it() {
    type Refresh = std::sync::Mutex<Option<std::thread::JoinHandle<()>>>;
    let (d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    let (r, f) = (d.path().to_path_buf(), fake.clone());
    let refresh = std::sync::Arc::<Refresh>::default();
    let started = refresh.clone();
    let thread = std::thread::spawn(move || {
        let joiner = Sys::new(r.clone(), false, Box::new(f.clone()));
        READ_PASSWORD.with(|read| {
            *read.borrow_mut() = Some(Box::new(move || {
                // A refresh that has the lock now and saves the state a moment later.
                let other = Sys::new(r.clone(), false, Box::new(f.clone()));
                let held = crate::engine::lock(&other).unwrap();
                *started.lock().unwrap() = Some(std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    let mut st = State::load(&other).unwrap();
                    st.cse_set("probe", &serde_json::json!({ "saved": "by a refresh" }));
                    st.save(&other).unwrap();
                    drop(held);
                }));
                Ok(String::new())
            }))
        });
        join(&joiner, &args(), &mut std::io::sink())
    });
    joined_within(thread, 60, "join").unwrap();
    joined_within(refresh.lock().unwrap().take().expect("join read the password"), 10, "the refresh");
    let st = State::load(&sys).unwrap();
    assert!(st.cse.contains_key("probe"), "join saved its record over the refresh's state: {:?}", st.cse.keys().collect::<Vec<_>>());
    assert!(st.cse.contains_key(OWNER));
}

/// `lgp leave -U` reads the password under the join lock only: a logon's refresh
/// is not held up while the admin types it, and no join can start meanwhile.
#[test]
fn leave_reads_the_password_without_the_refresh_lock() {
    let (d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    join_on_a_thread(d.path(), &fake, std::io::sink()).unwrap();
    let ran = fake.commands().len();
    let (reading, read) = std::sync::mpsc::channel();
    let (typed, typing) = std::sync::mpsc::channel::<()>();
    let (r, f) = (d.path().to_path_buf(), fake.clone());
    let thread = std::thread::spawn(move || {
        READ_PASSWORD.with(|p| {
            *p.borrow_mut() = Some(Box::new(move || {
                reading.send(()).unwrap();
                typing.recv().unwrap();
                anyhow::bail!("no password typed (test)")
            }))
        });
        leave(&Sys::new(r, false, Box::new(f)), &DELETE, &mut std::io::sink())
    });
    read.recv_timeout(std::time::Duration::from_secs(30)).expect("leave asked for the password");
    assert_eq!(locks_free(&sys), (false, true), "while the password is read: (join lock free, refresh lock free)");
    assert_eq!(fake.commands().len(), ran, "leave ran commands before the password: {:?}", &fake.commands()[ran..]);
    typed.send(()).unwrap();
    let err = format!("{:#}", joined_within(thread, 60, "leave").unwrap_err());
    assert_eq!(err, "no password typed (test)");
    assert!(Config::load(&sys).unwrap().is_some(), "leave changed the computer before it had the password");
    assert_eq!(locks_free(&sys), (true, true), "leave kept a lock");
}

/// A second `lgp join` started while one runs (here at `adcli join`) waits for
/// it, then finds the computer joined, says so and changes nothing.
#[test]
fn a_join_run_during_join_waits_for_it_then_says_already_joined() {
    let (d, sys, fake) = joinable();
    adcli_writes_the_keytab(&sys, &fake);
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    let started = std::sync::Arc::<std::sync::Mutex<Option<Left>>>::default();
    let (r, f, s, once) = (d.path().to_path_buf(), fake.clone(), started.clone(), std::sync::Once::new());
    fake.on_run("adcli join", move || {
        once.call_once(|| *s.lock().unwrap() = Some(start_waiting(&r, &f, "the second join", |sys, out| join(sys, &args(), out))));
    });
    join_on_a_thread(d.path(), &fake, std::io::sink()).unwrap();
    // What the first join left, before the second one has the lock.
    let files = ["/etc/lgp/lgp.toml", STATE_FILE, "/etc/krb5.conf", "/etc/sssd/sssd.conf", "/etc/krb5.keytab", HOSTS];
    let read = |sys: &Sys| files.map(|p| sys.read_opt(p).unwrap());
    let joined = read(&sys);
    let ran = fake.commands().len();
    let (second, out) = left_within(started.lock().unwrap().take().expect("the second join was started"));
    assert_eq!(format!("{:#}", second.unwrap_err()), "this computer is already joined to corp.example.com as LGP-UBU24$; run `lgp leave` first");
    assert_eq!(out, WAITING);
    assert_eq!(read(&sys), joined, "the second join changed the computer");
    assert_eq!(fake.commands().len(), ran, "the second join ran {:?}", &fake.commands()[ran..]);
}

/// Leave of a failed join holds the refresh lock for all it puts back: while a
/// refresh holds the lock, it runs no command (`pam-auth-update`, `systemctl`)
/// and changes no file, and every command it then runs (its check of lgp.service,
/// taking lgp out of PAM, stopping SSSD) runs with the lock held.
#[test]
fn leave_after_a_failed_join_puts_nothing_back_without_the_refresh_lock() {
    type Seen = std::sync::Mutex<Vec<(String, bool)>>;
    let (d, sys, fake) = joinable();
    sys.write_file("/etc/os-release", UBUNTU.as_bytes(), 0o644).unwrap();
    failed_join(&sys, at_sssd, &fake);
    let files = [units::DEBIAN_PAM_PROFILE_PATH, HOSTS, "/etc/krb5.conf", "/etc/sssd/sssd.conf", STATE_FILE, PENDING_BEFORE];
    let read = |sys: &Sys| files.map(|p| sys.read_opt(p).unwrap());
    let failed = read(&sys);
    let ran = fake.commands().len();
    let seen = std::sync::Arc::<Seen>::default();
    let (r, f, s) = (d.path().to_path_buf(), fake.clone(), seen.clone());
    fake.on_run("", move || {
        let cmd = f.commands().last().cloned().unwrap_or_default();
        let (_, refresh) = locks_free(&Sys::new(r.clone(), false, Box::new(f.clone())));
        s.lock().unwrap().push((cmd, refresh));
    });

    let refresh = crate::engine::lock(&sys).unwrap();
    let other = Sys::new(d.path().to_path_buf(), false, Box::new(fake.clone()));
    let leaving = std::thread::spawn(move || leave(&other, &REVERT, &mut std::io::sink()));
    std::thread::sleep(std::time::Duration::from_millis(500));
    assert!(!leaving.is_finished(), "leave ran without the refresh lock");
    assert_eq!(fake.commands().len(), ran, "leave ran commands without the refresh lock: {:?}", &fake.commands()[ran..]);
    assert_eq!(read(&sys), failed, "leave changed files without the refresh lock");
    drop(refresh);
    joined_within(leaving, 60, "leave").unwrap();

    let seen = seen.lock().unwrap().clone();
    assert!(seen.iter().any(|(c, _)| c.starts_with("pam-auth-update --remove lgp")), "{seen:?}");
    for (cmd, refresh_free) in &seen {
        assert!(!refresh_free, "leave ran `{cmd}` without the refresh lock");
    }
    assert_ne!(read(&sys), failed, "leave put nothing back");
}

/// #207 (and #150): the keytab existed before, `adcli join` made the account, and
/// join could not save its record after it (a full disk). Join asked for the
/// account in its record before adcli ran, so its own error and leave name the
/// account, and `-U` fails; the record of an attempt adcli refused asks for none.
#[test]
fn leave_u_after_a_join_that_could_not_record_the_account_warns_of_it() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, sys, fake) = joinable();
    sys.write_file("/etc/krb5.keytab", &keytab(&[(&["OLD$"], "OTHER.EXAMPLE")]), 0o600).unwrap();
    let dir = sys.path(crate::state_paths::STATE_DIR);
    let mode = |mode| std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
    let d = dir.clone();
    fake.on_run("adcli join", move || std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o555)).unwrap());
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    mode(0o755);
    assert!(
        err.contains("state.json") && err.contains("\nthis computer is part way joined, and its computer account LGP-UBU24$ is in corp.example.com: "),
        "{err}"
    );
    let (left, out) = leave_text(&sys, &DELETE);
    assert!(out.contains(ACCOUNT_WARNING) && !out.contains("most likely made none"), "{out}");
    assert!(format!("{:#}", left.unwrap_err()).starts_with("the computer account LGP-UBU24 was not deleted from corp.example.com"));
    assert_undone(&sys, &out);
}

/// `adcli join` that lgp stopped at its time limit gave no answer: it may have made
/// the account, so leave says so, and `-U` fails.
#[test]
fn leave_u_after_adcli_join_timed_out_warns_of_the_account() {
    let (_d, sys, fake) = joinable();
    fake.respond("adcli join", 124, "");
    let err = format!("{:#}", join(&sys, &args(), &mut std::io::sink()).unwrap_err());
    assert!(err.contains("adcli could not join the domain"), "{err}");
    let (left, out) = leave_text(&sys, &DELETE);
    assert!(left.is_err() && out.contains(ACCOUNT_WARNING), "{out}");
    assert_undone(&sys, &out);
}

/// #151: the computer account `lgp leave -U` should delete is gone already (adcli
/// 0.9.2's answer, exit code 5): leave says so and succeeds. The same exit code
/// for another reason is still a delete that failed.
#[test]
fn leave_u_succeeds_when_the_account_is_already_gone() {
    let gone = "adcli: deleting LGP-UBU24 in corp.example.com domain failed: No computer account for LGP-UBU24$ exists";
    let no_dc = "adcli: couldn't connect to corp.example.com domain: Couldn't find usable domain controller to connect to";
    for (answer, already) in [(gone, true), (no_dc, false)] {
        let (_d, sys, fake) = joinable();
        std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
        join(&sys, &args(), &mut std::io::sink()).unwrap();
        fake.respond("adcli delete-computer", 5, answer);
        let (left, out) = leave_text(&sys, &DELETE);
        assert_eq!(left.is_ok(), already, "{out}");
        let said =
            "    the computer account LGP-UBU24 is not in corp.example.com: it was deleted before, or the domain controller asked does not have it yet\n";
        assert_eq!(out.contains(said), already, "{out}");
        assert_eq!(out.contains("but its computer account is still in the domain"), !already, "{out}");
        assert_eq!(out.contains("could not delete the computer account"), !already, "{out}");
        assert!(Config::load(&sys).unwrap().is_none());
    }
}
