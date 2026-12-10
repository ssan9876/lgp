use super::account::{expires_now, local_accounts, set_defs_line, FAILLOCK_CONF, LOGIN_DEFS, NEVER, PWHISTORY_CONF};
use super::*;
use crate::cse::pwquality::{PasswordQuality, FILE as PWQUALITY};
use crate::cse::testing::{Harness, Val};
use crate::cse::{CseStatus, GpoDir};
use crate::distro::Distro;
use crate::sys::testing::install;
use crate::units;
use lgp_core::resolve::AppliedGpo;

/// Adds a GPO whose security template is `inf` (written as GPMC does: UTF-16LE with a byte order mark, CRLF).
fn gpo(h: &mut Harness, name: &str, inf: &str) {
    let dir = h.dir.path().join(format!("gpo-{name}"));
    let sec = dir.join("Machine/Microsoft/Windows NT/SecEdit");
    std::fs::create_dir_all(&sec).unwrap();
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(inf.replace('\n', "\r\n").encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(sec.join("GptTmpl.inf"), bytes).unwrap();
    let guid = format!("{{{}}}", name.to_ascii_uppercase().replace(' ', "-"));
    h.gpo_dirs.push(GpoDir { applied: AppliedGpo { guid, name: name.into(), som: "dom".into(), enforced: false, version: 1 }, dir });
}

fn template(system_access: &str) -> String {
    format!("[Unicode]\nUnicode=yes\n[System Access]\n{system_access}[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n")
}

fn item<'a>(r: &'a crate::cse::CseResult, name: &str) -> &'a ItemResult {
    r.items.iter().find(|i| i.name == name).unwrap_or_else(|| panic!("no item {name}: {:#?}", r.items))
}

const LOGIN_DEFS_TEXT: &str = "# /etc/login.defs\nMAIL_DIR\t/var/mail\n#PASS_MAX_DAYS\t30\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\n";

#[test]
fn templates_merge_per_setting_and_every_setting_is_reported() {
    let mut h = Harness::new();
    gpo(
        &mut h,
        "Default Domain Policy",
        &template("MinimumPasswordLength = 7\nPasswordComplexity = 1\nLockoutBadCount = 0\nNewAdministratorName = \"LocalAdmin\"\nSomethingNew = 1\n"),
    );
    gpo(
        &mut h,
        "Linux Servers",
        &format!(
            "{}[Group Membership]\n*S-1-5-32-544__Members = jdoe\n[Privilege Rights]\nSeInteractiveLogonRight = *S-1-5-32-544\n",
            template("MinimumPasswordLength = 14\n")
        ),
    );
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    let len = item(&r, "Minimum password length");
    assert_eq!((len.gpo.as_str(), len.outcome, len.detail.as_deref()), ("Linux Servers", ItemOutcome::Applied, Some("14: pwquality minlen = 14")));
    let c = item(&r, "Password must meet complexity requirements");
    assert_eq!((c.gpo.as_str(), c.detail.as_deref()), ("Default Domain Policy", Some("enabled: pwquality minclass = 3")));
    assert_eq!(item(&r, "Account lockout threshold").detail.as_deref(), Some("0: accounts are never locked out"));
    let rename = item(&r, "Accounts: Rename administrator account");
    assert_eq!((rename.outcome, rename.detail.as_deref()), (ItemOutcome::Skipped, Some("LocalAdmin: not applicable on Linux")));
    assert_eq!(item(&r, "SomethingNew").detail.as_deref(), Some("1: not supported by lgp"));
    assert_eq!(item(&r, "[Group Membership]").outcome, ItemOutcome::Skipped);
    assert!(item(&r, "[Privilege Rights]").detail.as_deref().unwrap().contains("SSSD"));
    assert!(r.warnings.is_empty(), "not-applicable settings are no warnings: {:?}", r.warnings);
    assert!(!r.items.iter().any(|i| i.name.contains("Unicode") || i.name.contains("Version")));

    // pwquality is written by its own extension, from the merged template.
    h.run(&PasswordQuality);
    let f = h.file(PWQUALITY).unwrap();
    assert!(f.ends_with("minlen = 14\nminclass = 3\n"), "{f}");
    assert!(f.contains("Security Settings"));

    // No GPO sets anything: nothing to do, and the pwquality file goes.
    h.gpo_dirs.clear();
    assert_eq!(h.run(&SecuritySettings).status, CseStatus::NotApplicable);
    h.run(&PasswordQuality);
    assert_eq!(h.file(PWQUALITY), None);
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn the_linux_password_quality_policy_wins_over_the_template() {
    let mut h = Harness::new();
    gpo(&mut h, "Domain", &template("MinimumPasswordLength = 8\nPasswordComplexity = 1\n"));
    h.enable("PasswordQuality", &[("MinLength", Val::Num(16))]);
    h.run(&PasswordQuality);
    let f = h.file(PWQUALITY).unwrap();
    assert!(f.contains("minlen = 16\nminclass = 3\n") && !f.contains("minlen = 8"), "{f}");
    let r = h.run(&SecuritySettings);
    let len = item(&r, "Minimum password length");
    assert_eq!(len.outcome, ItemOutcome::Skipped);
    assert_eq!(len.detail.as_deref(), Some("8: overridden by the Linux policy \"Password quality for local accounts\" (minlen = 16), which wins"));
    assert!(item(&r, "Password must meet complexity requirements").detail.as_deref().unwrap().contains("(minclass = 3)"));

    // The Linux policy goes: the template's values are written.
    h.clear();
    h.run(&PasswordQuality);
    assert!(h.file(PWQUALITY).unwrap().ends_with("minlen = 8\nminclass = 3\n"));
}

#[test]
fn login_defs_is_edited_in_place_and_put_back() {
    let mut h = Harness::new();
    h.put(LOGIN_DEFS, LOGIN_DEFS_TEXT);
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 60\nMinimumPasswordAge = 1\n"));
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    let f = h.file(LOGIN_DEFS).unwrap();
    assert_eq!(f, LOGIN_DEFS_TEXT.replace("PASS_MAX_DAYS\t99999", "PASS_MAX_DAYS\t60").replace("PASS_MIN_DAYS\t0", "PASS_MIN_DAYS\t1"));
    assert!(f.contains("#PASS_MAX_DAYS\t30\n"), "comments are left alone");

    // Never expires (0 on Windows): PASS_MAX_DAYS 99999; the original stays recorded.
    h.gpo_dirs.clear();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 0\n"));
    let r = h.run(&SecuritySettings);
    assert_eq!(item(&r, "Maximum password age").detail.as_deref().unwrap().split(':').next(), Some("never"));
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);

    // Unlinked: every key as it was, byte for byte.
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);
    assert!(!h.state.cse.contains_key(ID));

    // A key that was not there is added, then removed.
    h.put(LOGIN_DEFS, "UID_MIN 1000\n");
    gpo(&mut h, "Domain", &template("MinimumPasswordAge = 2\n"));
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "UID_MIN 1000\nPASS_MIN_DAYS\t2\n");
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "UID_MIN 1000\n");

    assert_eq!(set_defs_line("A 1\nB 2\n", "B", Some("B\t3")), "A 1\nB\t3\n");
}

fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 / 86400
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n\
                      bob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\ndave:x:1003:1003::/home/dave:/bin/bash\n\
                      ubuntu:x:1004:1004::/home/ubuntu:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";

/// (name, password hash, last change, min, max).
fn shadow(h: &Harness, rows: &[(&str, &str, i64, &str, &str)]) {
    let text: String = rows.iter().map(|(n, p, d, min, max)| format!("{n}:{p}:{d}:{min}:{max}:7:::\n")).collect();
    h.put("/etc/shadow", &text);
}

#[test]
fn password_ages_change_only_local_accounts_with_a_password_and_never_expire_one() {
    let mut h = Harness::new();
    install(&h.sys, "chage");
    h.put(LOGIN_DEFS, LOGIN_DEFS_TEXT);
    h.put("/etc/passwd", PASSWD);
    let t = today();
    let base = |alice: (&'static str, &'static str), carol_min: &'static str, dave: (&'static str, &'static str)| {
        vec![
            ("root", "$6$r", t - 900, "0", "99999"),
            ("daemon", "*", t - 900, "0", "99999"),
            ("alice", "$y$a", t - 10, alice.0, alice.1),
            // Locked password (passwd -l): left alone.
            ("bob", "!$y$b", t - 900, "0", "99999"),
            // Last changed 400 days ago.
            ("carol", "$y$c", t - 400, carol_min, "99999"),
            ("dave", "$y$d", t - 200, dave.0, dave.1),
            // A cloud image's key-only account.
            ("ubuntu", "!", t - 900, "0", "99999"),
            ("nobody", "*", t - 900, "0", "99999"),
        ]
    };
    shadow(&h, &base(("0", "99999"), "", ("0", "90")));
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 60\nMinimumPasswordAge = 1\n"));
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    let chage: Vec<String> = h.fake.commands().into_iter().filter(|c| c.starts_with("chage")).collect();
    // carol and dave would expire at once: only their minimum changes.
    assert_eq!(chage, ["chage -m 1 -M 60 -- alice", "chage -m 1 -- carol", "chage -m 1 -- dave"]);
    assert!(r.warnings.iter().any(|w| w.contains("carol, dave kept the maximum password age")), "{:?}", r.warnings);
    assert!(item(&r, "Maximum password age").detail.as_deref().unwrap().contains("carol, dave"));

    // chage did its job: nothing runs again.
    shadow(&h, &base(("1", "60"), "1", ("1", "90")));
    h.run(&SecuritySettings);
    assert_eq!(h.fake.commands().iter().filter(|c| c.starts_with("chage")).count(), 3);

    // A longer maximum: dave's password is young enough for it now.
    h.gpo_dirs.clear();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 365\nMinimumPasswordAge = 1\n"));
    h.run(&SecuritySettings);
    let chage: Vec<String> = h.fake.commands().into_iter().filter(|c| c.starts_with("chage")).skip(3).collect();
    assert_eq!(chage, ["chage -M 365 -- alice", "chage -M 365 -- dave"]);
    let st: SecState = h.state.cse_get(ID);
    assert_eq!(st.aging["alice"], account::Aging { min: Some("0".into()), max: Some("99999".into()) }, "the first values are kept");
    assert_eq!(st.aging["carol"], account::Aging { min: Some(String::new()), max: None });
    assert_eq!(st.aging.len(), 3, "{:?}", st.aging);

    // Unlinked: each account as it was, except dave's old maximum of 90 days, which
    // would expire his 200-day-old password now.
    shadow(&h, &base(("1", "365"), "1", ("1", "365")));
    h.gpo_dirs.clear();
    let r = h.run(&SecuritySettings);
    let chage: Vec<String> = h.fake.commands().into_iter().filter(|c| c.starts_with("chage")).skip(5).collect();
    assert_eq!(chage, ["chage -m 0 -M 99999 -- alice", "chage -m -1 -- carol", "chage -m 0 -- dave"]);
    assert!(r.warnings.iter().any(|w| w.contains("dave (maximum 90 days)")), "{:?}", r.warnings);
    assert!(!h.state.cse.contains_key(ID), "{:?}", h.state.cse.get(ID));
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);
}

#[test]
fn a_failed_chage_keeps_the_record_and_a_deleted_account_drops_it() {
    let mut h = Harness::new();
    install(&h.sys, "chage");
    h.put("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n");
    shadow(&h, &[("alice", "$y$a", today() - 5, "0", "99999")]);
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 30\n"));
    h.run(&SecuritySettings);
    shadow(&h, &[("alice", "$y$a", today() - 5, "0", "30")]);
    h.gpo_dirs.clear();
    h.fake.respond("chage", 1, "chage: cannot lock /etc/shadow");
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Error);
    let st: SecState = h.state.cse_get(ID);
    assert_eq!(st.aging["alice"].max.as_deref(), Some("99999"));
    // alice is deleted meanwhile: nothing left to put back.
    h.put("/etc/passwd", "");
    assert_eq!(h.run(&SecuritySettings).status, CseStatus::NotApplicable);
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn expiry_rule() {
    assert!(!expires_now(Some(100), 60, 159));
    assert!(expires_now(Some(100), 60, 160));
    assert!(!expires_now(Some(100), NEVER, 100_000));
    assert!(!expires_now(Some(0), 1, 100), "already set to change at next logon");
    assert!(!expires_now(None, 1, 100), "aging off");
    let a = local_accounts("x:x:1000:1000::/:/bin/sh\ny:x:1001:1001::/:/bin/sh\n", "x::19000:::::\n");
    assert_eq!(a.len(), 1);
    assert!(!a[0].has_password, "an empty password field is no password");
}

/// Plays pam-auth-update on the fake root: `--enable` puts the lines of every
/// lgp-* profile into /etc/pam.d/common-*, `--remove` empties them.
fn fake_pam_auth_update(h: &Harness) {
    let root = h.sys.root.clone();
    h.fake.on_run("pam-auth-update --enable", move || {
        let mut files: std::collections::BTreeMap<&str, String> =
            [("Auth", String::new()), ("Account", String::new()), ("Password", String::new()), ("Session", String::new())].into_iter().collect();
        let dir = root.join("usr/share/pam-configs");
        let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for name in names.iter().filter(|n| n.starts_with("lgp-")) {
            let text = std::fs::read_to_string(dir.join(name)).unwrap();
            let mut section = String::new();
            for l in text.lines() {
                if let Some(line) = l.strip_prefix('\t') {
                    if let Some(f) = files.get_mut(section.as_str()) {
                        f.push_str(&format!("{}\t{line}\n", section.to_ascii_lowercase()));
                    }
                } else {
                    section = l.split(':').next().unwrap().to_owned();
                }
            }
        }
        for (kind, text) in files {
            let p = root.join(format!("etc/pam.d/common-{}", kind.to_ascii_lowercase()));
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
    });
    let root = h.sys.root.clone();
    h.fake.on_run("pam-auth-update --remove", move || {
        // The profiles are still there when they leave PAM.
        assert!(root.join("usr/share/pam-configs").read_dir().unwrap().next().is_some());
        for f in ["auth", "account", "password", "session"] {
            let _ = std::fs::write(root.join(format!("etc/pam.d/common-{f}")), "");
        }
    });
}

const LOCKOUT: &str = "LockoutBadCount = 3\nResetLockoutCount = 15\nLockoutDuration = -1\nPasswordHistorySize = 24\n";

#[test]
fn debian_lockout_and_history_go_through_lgps_own_profiles_and_come_out_again() {
    let mut h = Harness::new();
    install(&h.sys, "pam-auth-update");
    fake_pam_auth_update(&h);
    let original = "# deny = 3\n# even_deny_root\n";
    h.put(FAILLOCK_CONF, original);
    gpo(&mut h, "Domain", &template(LOCKOUT));
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(h.fake.commands(), ["pam-auth-update --enable lgp-faillock lgp-faillock-authfail lgp-pwhistory"]);
    assert_eq!(h.fake.cmds_of("pam-auth-update")[0].env, [("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string())]);

    let conf = h.file(FAILLOCK_CONF).unwrap();
    assert!(conf.contains("deny = 3\nfail_interval = 900\nunlock_time = 0\n"), "{conf}");
    assert!(conf.lines().any(|l| l == "local_users_only"));
    assert!(!conf.lines().any(|l| l.trim_start().starts_with("even_deny_root") || l.contains("root_unlock_time")), "{conf}");
    assert_eq!(h.file("/usr/share/pam-configs/lgp-faillock").unwrap(), units::DEBIAN_FAILLOCK_PROFILE.1);
    assert_eq!(h.file("/usr/share/pam-configs/lgp-faillock-authfail").unwrap(), units::DEBIAN_FAILLOCK_AUTHFAIL_PROFILE.1);
    assert!(h.file("/usr/share/pam-configs/lgp-pwhistory").unwrap().contains("pam_pwhistory.so remember=24 use_authtok\n"));
    let auth = h.file("/etc/pam.d/common-auth").unwrap();
    assert!(auth.contains("pam_faillock.so preauth local_users_only") && auth.contains("pam_faillock.so authfail local_users_only"), "{auth}");
    assert_eq!(
        item(&r, "Account lockout duration").detail.as_deref(),
        Some("until an administrator unlocks it: unlock_time = 0 (`faillock --user <name> --reset`)")
    );
    assert_eq!(item(&r, "Enforce password history").detail.as_deref(), Some("24: pam_pwhistory remember = 24"));

    // Current: nothing runs.
    h.run(&SecuritySettings);
    assert_eq!(h.fake.commands().len(), 1);

    // Another history size rewrites that profile and enables again.
    h.gpo_dirs.clear();
    gpo(&mut h, "Domain", &template("LockoutBadCount = 3\nResetLockoutCount = 15\nLockoutDuration = -1\nPasswordHistorySize = 5\n"));
    h.run(&SecuritySettings);
    assert_eq!(h.fake.commands()[1], "pam-auth-update --enable lgp-faillock lgp-faillock-authfail lgp-pwhistory");
    assert!(h.file("/etc/pam.d/common-password").unwrap().contains("remember=5 use_authtok"));

    // Unlinked: out of PAM first (the hook checks the profiles are still there), then the files.
    h.gpo_dirs.clear();
    let r = h.run(&SecuritySettings);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(h.fake.commands()[2], "pam-auth-update --remove lgp-faillock lgp-faillock-authfail lgp-pwhistory");
    assert_eq!(h.fake.commands().len(), 3);
    assert_eq!(h.file(FAILLOCK_CONF).as_deref(), Some(original));
    for p in ["lgp-faillock", "lgp-faillock-authfail", "lgp-pwhistory"] {
        assert_eq!(h.file(&format!("/usr/share/pam-configs/{p}")), None);
    }
    assert!(h.state.files.is_empty() && !h.state.cse.contains_key(ID));
}

#[test]
fn debian_profiles_that_do_not_reach_pam_are_reported_and_kept_until_they_leave() {
    let mut h = Harness::new();
    install(&h.sys, "pam-auth-update");
    gpo(&mut h, "Domain", &template("LockoutBadCount = 3\n"));
    // pam-auth-update refuses (local changes in common-auth): nothing reaches /etc/pam.d.
    let r = h.run(&SecuritySettings);
    assert!(r.warnings.iter().any(|w| w.contains("did not add lgp-faillock, lgp-faillock-authfail")), "{:?}", r.warnings);
    let t = item(&r, "Account lockout threshold");
    assert_eq!(t.outcome, ItemOutcome::Skipped);
    assert!(t.detail.as_deref().unwrap().starts_with("not applied: "));
    // Tried again at every refresh.
    h.run(&SecuritySettings);
    assert_eq!(h.fake.commands().iter().filter(|c| c.starts_with("pam-auth-update --enable")).count(), 2);

    // Lines in PAM that pam-auth-update will not take out: the profile and faillock.conf stay.
    fake_pam_auth_update(&h);
    h.run(&SecuritySettings);
    assert!(h.file("/etc/pam.d/common-auth").unwrap().contains("preauth"));
    h.fake.respond("pam-auth-update --remove", 1, "boom");
    h.fake.hooks.lock().unwrap().retain(|(p, _)| p != "pam-auth-update --remove");
    h.gpo_dirs.clear();
    let r = h.run(&SecuritySettings);
    assert!(r.warnings.iter().any(|w| w.contains("pam-auth-update --remove lgp-faillock lgp-faillock-authfail") && w.contains("boom")), "{:?}", r.warnings);
    assert!(h.file("/usr/share/pam-configs/lgp-faillock").is_some());
    assert!(h.file(FAILLOCK_CONF).unwrap().contains("local_users_only"));
    // Once it works, everything goes.
    h.fake.respond("pam-auth-update --remove", 0, "");
    fake_pam_auth_update(&h);
    h.run(&SecuritySettings);
    assert!(h.state.files.is_empty());
}

fn rocky(h: &mut Harness) {
    h.distro = Distro::from_os_release("ID=rocky\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=9.4");
    install(&h.sys, "authselect");
}

/// `authselect create-profile lgp -b sssd` on RHEL 9 (abridged).
const SYSTEM_AUTH: &str = "\
auth        required                                     pam_env.so
auth        required                                     pam_faillock.so preauth silent                         {include if \"with-faillock\"}
auth        sufficient                                   pam_unix.so {if not \"without-nullok\":nullok}
auth        sufficient                                   pam_sss.so forward_pass
auth        required                                     pam_faillock.so authfail                               {include if \"with-faillock\"}
auth        required                                     pam_deny.so

account     required                                     pam_faillock.so                                        {include if \"with-faillock\"}
account     required                                     pam_unix.so

password    requisite                                    pam_pwhistory.so use_authtok                           {include if \"with-pwhistory\"}
password    sufficient                                   pam_unix.so yescrypt shadow use_authtok
";

#[test]
fn authselect_features_on_lgps_profile_with_guarded_lines_and_the_previous_set_restored() {
    let mut h = Harness::new();
    rocky(&mut h);
    h.put("/etc/authselect/custom/lgp/system-auth", SYSTEM_AUTH);
    h.put("/etc/authselect/custom/lgp/password-auth", SYSTEM_AUTH);
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
    h.fake.respond("authselect list-features", 0, "with-faillock\nwith-mkhomedir\nwith-pwhistory\nwith-sudo\n");
    gpo(&mut h, "Domain", &template(LOCKOUT));
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    let changes: Vec<String> = h.fake.commands().into_iter().filter(|c| !c.starts_with("authselect current") && !c.starts_with("authselect list")).collect();
    assert_eq!(changes, ["authselect apply-changes", "authselect enable-feature with-faillock", "authselect enable-feature with-pwhistory"]);
    assert!(h.file(FAILLOCK_CONF).unwrap().contains("deny = 3\n"));
    assert!(h.file(PWHISTORY_CONF).unwrap().ends_with("remember = 24\n"));
    for f in ["system-auth", "password-auth"] {
        let text = h.file(&format!("/etc/authselect/custom/lgp/{f}")).unwrap();
        let faillock: Vec<Vec<&str>> = text.lines().filter(|l| l.contains("pam_faillock.so")).map(|l| l.split_whitespace().collect()).collect();
        assert_eq!(faillock.len(), 3);
        assert_eq!(faillock[0][..8], ["auth", "[success=ok", "auth_err=die", "default=ignore]", "pam_faillock.so", "preauth", "silent", "local_users_only"]);
        assert_eq!(faillock[1][..5], ["auth", "optional", "pam_faillock.so", "authfail", "local_users_only"]);
        assert_eq!(faillock[2][..4], ["account", "optional", "pam_faillock.so", "local_users_only"]);
        assert!(text.lines().filter(|l| l.contains("pam_faillock.so")).all(|l| l.ends_with("{include if \"with-faillock\"}")));
        assert!(text.contains("password    requisite                                    pam_pwhistory.so use_authtok"), "other lines are left alone");
    }
    let st: SecState = h.state.cse_get(ID);
    assert_eq!(st.authselect_features, ["with-faillock", "with-pwhistory"]);

    // Enabled: nothing runs again.
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir with-faillock with-pwhistory\n");
    let n = h.fake.commands().len();
    h.run(&SecuritySettings);
    assert!(h.fake.commands()[n..].iter().all(|c| c.starts_with("authselect current") || c.starts_with("authselect list")), "{:?}", &h.fake.commands()[n..]);

    // Unlinked: both features off again, the files as they were.
    h.gpo_dirs.clear();
    let n = h.fake.commands().len();
    h.run(&SecuritySettings);
    let changes: Vec<String> =
        h.fake.commands().into_iter().skip(n).filter(|c| !c.starts_with("authselect current") && !c.starts_with("authselect list")).collect();
    assert_eq!(changes, ["authselect disable-feature with-faillock", "authselect disable-feature with-pwhistory"]);
    assert_eq!(h.file(FAILLOCK_CONF), None);
    assert_eq!(h.file(PWHISTORY_CONF), None);
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn authselect_features_the_admin_enabled_stay_and_other_profiles_are_left_alone() {
    let mut h = Harness::new();
    rocky(&mut h);
    h.put("/etc/authselect/custom/lgp/system-auth", SYSTEM_AUTH);
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir with-faillock\n");
    h.fake.respond("authselect list-features", 0, "with-faillock\nwith-mkhomedir\n");
    gpo(&mut h, "Domain", &template(LOCKOUT));
    let r = h.run(&SecuritySettings);
    assert!(!h.fake.ran("authselect enable-feature"), "{:?}", h.fake.commands());
    assert!(h.fake.ran("authselect apply-changes"), "the admin's lines get guarded too");
    let hist = item(&r, "Enforce password history");
    assert_eq!(hist.outcome, ItemOutcome::Skipped);
    assert!(hist.detail.as_deref().unwrap().contains("no with-pwhistory feature"));
    assert!(h.state.cse_get::<SecState>(ID).authselect_features.is_empty());
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert!(!h.fake.ran("authselect disable-feature"), "with-faillock was the admin's");

    // A profile that is not lgp's: nothing is enabled, nothing written.
    let mut h = Harness::new();
    rocky(&mut h);
    h.fake.respond("authselect current", 0, "sssd with-mkhomedir\n");
    gpo(&mut h, "Domain", &template(LOCKOUT));
    let r = h.run(&SecuritySettings);
    assert_eq!(h.fake.commands(), ["authselect current --raw"]);
    assert!(item(&r, "Account lockout threshold").detail.as_deref().unwrap().contains("custom/lgp"));
    assert_eq!(h.file(FAILLOCK_CONF), None);

    // A pam_faillock line lgp cannot guard: with-faillock stays off.
    let mut h = Harness::new();
    rocky(&mut h);
    h.put("/etc/authselect/custom/lgp/system-auth", "auth [default=die pam_faillock.so authfail {include if \"with-faillock\"}\n");
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
    h.fake.respond("authselect list-features", 0, "with-faillock\n");
    gpo(&mut h, "Domain", &template("LockoutBadCount = 3\n"));
    let r = h.run(&SecuritySettings);
    assert!(!h.fake.ran("authselect enable-feature"), "{:?}", h.fake.commands());
    assert!(r.warnings.iter().any(|w| w.contains("cannot guard")), "{:?}", r.warnings);
    assert_eq!(item(&r, "Account lockout threshold").outcome, ItemOutcome::Skipped);
    assert_eq!(h.file(FAILLOCK_CONF), None);
}

#[test]
fn nothing_changes_when_what_applies_is_not_known() {
    let mut h = Harness::new();
    h.put(LOGIN_DEFS, LOGIN_DEFS_TEXT);
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 60\n"));
    h.run(&SecuritySettings);
    let applied = h.file(LOGIN_DEFS).unwrap();
    assert!(applied.contains("PASS_MAX_DAYS\t60"));

    // Offline, and the GPO is not in the cache.
    h.gpo_dirs.clear();
    h.target.offline = true;
    let r = h.run(&SecuritySettings);
    assert!(r.warnings[0].contains("not in the cache"), "{:?}", r.warnings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), applied);

    // A template that cannot be read.
    h.target.offline = false;
    let dir = h.dir.path().join("gpo-Broken/Machine/Microsoft/Windows NT/SecEdit/GptTmpl.inf");
    std::fs::create_dir_all(&dir).unwrap();
    h.gpo_dirs.push(GpoDir {
        applied: AppliedGpo { guid: "{BROKEN}".into(), name: "Broken".into(), som: "dom".into(), enforced: false, version: 1 },
        dir: h.dir.path().join("gpo-Broken"),
    });
    let r = h.run(&SecuritySettings);
    assert!(r.warnings[0].starts_with("GPO Broken: cannot read"), "{:?}", r.warnings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), applied);
    h.run(&PasswordQuality);

    // lgp leave: everything goes.
    h.gpo_dirs.clear();
    h.target.leaving = true;
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);
}
