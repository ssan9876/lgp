use super::account::{expires_within, local_accounts, never_expires, set_defs_line, FAILLOCK_CONF, LOGIN_DEFS, NEVER, PWHISTORY_CONF};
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
    h.put("/etc/pam.d/common-password", PAM_PWQUALITY);
    gpo(
        &mut h,
        "Default Domain Policy",
        &template("MinimumPasswordLength = 7\nPasswordComplexity = 1\nLockoutBadCount = 0\nNewAdministratorName = \"LocalAdmin\"\nSomethingNew = 1\n"),
    );
    gpo(&mut h, "Linux Servers", &format!("{}[Privilege Rights]\nSeInteractiveLogonRight = *S-1-5-32-544\n", template("MinimumPasswordLength = 14\n")));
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
    assert!(!r.items.iter().any(|i| i.kind == restricted_groups::KIND), "no Restricted Groups lines: {:?}", r.items);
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

const PAM_PWQUALITY: &str = "password\trequisite\t\t\tpam_pwquality.so retry=3\npassword\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok\n";

#[test]
fn password_quality_without_pam_pwquality_is_written_but_not_enforced() {
    let mut h = Harness::new();
    // An Ubuntu server without libpam-pwquality.
    h.put("/etc/pam.d/common-password", "password\t[success=1 default=ignore]\tpam_unix.so obscure yescrypt\n#password requisite pam_pwquality.so\n");
    gpo(&mut h, "Domain", &template("MinimumPasswordLength = 12\nPasswordComplexity = 1\n"));
    let r = h.run(&SecuritySettings);
    for name in ["Minimum password length", "Password must meet complexity requirements"] {
        assert!(item(&r, name).detail.as_deref().unwrap().contains("written, but not enforced: pam_pwquality is not in the PAM password stack"), "{name}");
    }
    assert!(r.warnings.iter().any(|w| w.contains("libpam-pwquality")), "{:?}", r.warnings);
    // In the stack (RHEL's system-auth too): enforced.
    h.put("/etc/pam.d/common-password", "");
    h.put("/etc/pam.d/system-auth", "password    requisite     pam_pwquality.so local_users_only\n");
    let r = h.run(&SecuritySettings);
    assert_eq!(item(&r, "Minimum password length").detail.as_deref(), Some("12: pwquality minlen = 12"));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn arch_is_told_how_to_add_pam_pwquality() {
    // Arch's system-auth has no pam_pwquality, and libpwquality is not installed:
    // Debian's package name would send the administrator the wrong way.
    let mut h = Harness::new();
    h.distro = Distro::from_os_release("ID=arch\nNAME=\"Arch Linux\"");
    h.put("/etc/pam.d/system-auth", "password [success=1 default=ignore] pam_localuser.so\npassword required pam_unix.so try_first_pass nullok shadow\n");
    h.put("/etc/pam.d/passwd", "password\tinclude\t\tsystem-auth\n");
    gpo(&mut h, "Domain", &template("MinimumPasswordLength = 14\n"));
    let r = h.run(&SecuritySettings);
    let d = item(&r, "Minimum password length").detail.clone().unwrap();
    assert!(d.contains("written, but not enforced") && d.contains("install libpwquality and add `password requisite pam_pwquality.so"), "{d}");
    assert!(!r.warnings.iter().any(|w| w.contains("libpam-pwquality")), "{:?}", r.warnings);
    // Added as the hint says: enforced.
    h.put("/etc/pam.d/system-auth", "password   requisite pam_pwquality.so retry=3\npassword   required  pam_unix.so try_first_pass nullok shadow\n");
    let r = h.run(&SecuritySettings);
    assert_eq!(item(&r, "Minimum password length").detail.as_deref(), Some("14: pwquality minlen = 14"));
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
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

    // A key set twice: getdef takes the last line, so that is the one lgp edits and puts back.
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    let twice = "PASS_MAX_DAYS\t99999\nUID_MIN 1000\nPASS_MAX_DAYS\t180\n";
    h.put(LOGIN_DEFS, twice);
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 60\n"));
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t99999\nUID_MIN 1000\nPASS_MAX_DAYS\t60\n");
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t99999\nUID_MIN 1000\nPASS_MAX_DAYS\t60\n", "the last line is the one in effect");
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), twice);
}

/// The lab on openSUSE Tumbleweed and Leap 16: no /etc/login.defs (shadow-utils reads
/// /usr/etc/login.defs, then /etc/login.defs.d). lgp reported "PASS_MAX_DAYS 42 for
/// new accounts" and wrote nothing. It now writes a drop-in there and deletes it when
/// the GPO goes; with neither file nor directory the ages are reported skipped.
#[test]
fn opensuse_gets_a_login_defs_drop_in() {
    use super::account::{LOGIN_DEFS_DIR, LOGIN_DEFS_DROPIN};
    let mut h = Harness::new();
    h.put("/usr/etc/login.defs", "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n");
    std::fs::create_dir_all(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\nMinimumPasswordAge = 1\n"));
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    let dropin = h.file(LOGIN_DEFS_DROPIN).unwrap();
    assert!(dropin.starts_with("# Written by lgp"), "{dropin}");
    assert!(dropin.ends_with("\nPASS_MAX_DAYS\t42\nPASS_MIN_DAYS\t1\n"), "{dropin}");
    assert_eq!(item(&r, "Maximum password age").outcome, ItemOutcome::Applied);
    assert!(h.file(LOGIN_DEFS).is_none(), "no /etc/login.defs is made");
    assert_eq!(h.file("/usr/etc/login.defs").unwrap(), "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n");
    // A second refresh changes nothing.
    let r = h.run(&SecuritySettings);
    assert!(!r.changes.iter().any(|c| c.contains("login.defs")), "{:?}", r.changes);

    // One setting goes: its line goes; the last one: the drop-in goes.
    h.gpo_dirs.clear();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    h.run(&SecuritySettings);
    assert!(h.file(LOGIN_DEFS_DROPIN).unwrap().ends_with("\nPASS_MAX_DAYS\t42\n"));
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert!(h.file(LOGIN_DEFS_DROPIN).is_none());
    assert!(!h.state.cse.contains_key(ID));

    // Neither /etc/login.defs nor the directory: skipped, and said so.
    std::fs::remove_dir(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    let r = h.run(&SecuritySettings);
    let max = item(&r, "Maximum password age");
    assert_eq!(max.outcome, ItemOutcome::Skipped, "{max:?}");
    assert_eq!(max.detail.as_deref(), Some("neither /etc/login.defs nor /etc/login.defs.d exists"));
}

/// REV-lab-suse-arch-1 (issue #131): shadow-utils on openSUSE takes the last value it
/// reads, so an /etc/login.defs.d file after lgp's (by name) that sets another age is the
/// one new accounts get: lgp says so instead of "applied". One before lgp's, one that sets
/// the same age and a vendor one (read before all of /etc's) override nothing.
#[test]
fn an_age_a_later_login_defs_drop_in_overrides_is_not_reported_applied() {
    use super::account::{LOGIN_DEFS_DIR, LOGIN_DEFS_DROPIN};
    let mut h = Harness::new();
    h.put("/usr/etc/login.defs", "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n");
    h.put(&format!("{LOGIN_DEFS_DIR}/50-early.defs"), "PASS_MAX_DAYS 10\n");
    h.put(&format!("{LOGIN_DEFS_DIR}/70-same.defs"), "PASS_MAX_DAYS 42\n");
    h.put(&format!("{LOGIN_DEFS_DIR}/80-other.conf"), "PASS_MAX_DAYS 11\n");
    h.put("/usr/etc/login.defs.d/90-vendor.defs", "PASS_MAX_DAYS 12\n");
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\nMinimumPasswordAge = 1\n"));
    let r = h.run(&SecuritySettings);
    assert_eq!(item(&r, "Maximum password age").outcome, ItemOutcome::Applied, "{r:?}");
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    let late = format!("{LOGIN_DEFS_DIR}/90-site.defs");
    h.put(&late, "#PASS_MIN_DAYS 5\nPASS_MAX_DAYS 99999\n");
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    let max = item(&r, "Maximum password age");
    assert_eq!(max.outcome, ItemOutcome::Skipped, "{max:?}");
    assert!(max.detail.as_deref().is_some_and(|d| d.contains(&late) && d.contains("PASS_MAX_DAYS 99999")), "{max:?}");
    assert_eq!(item(&r, "Minimum password age").outcome, ItemOutcome::Applied);
    assert!(r.warnings.len() == 1 && r.warnings[0].contains(&late), "{:?}", r.warnings);
    assert!(h.file(LOGIN_DEFS_DROPIN).unwrap().contains("PASS_MAX_DAYS\t42\n"), "lgp's own value is still written");
    assert_eq!(h.file(&late).unwrap(), "#PASS_MIN_DAYS 5\nPASS_MAX_DAYS 99999\n", "the administrator's file is left alone");

    // With /etc/login.defs in use, every drop-in is read after it, the vendor's too.
    std::fs::remove_file(h.sys.path(&late)).unwrap();
    std::fs::remove_file(h.sys.path(format!("{LOGIN_DEFS_DIR}/50-early.defs"))).unwrap();
    std::fs::remove_file(h.sys.path(format!("{LOGIN_DEFS_DIR}/70-same.defs"))).unwrap();
    h.put(LOGIN_DEFS, "PASS_MAX_DAYS\t99999\n");
    h.distro = crate::distro::Distro::from_os_release("ID=opensuse-tumbleweed\nID_LIKE=\"opensuse suse\"\n");
    let r = h.run(&SecuritySettings);
    let max = item(&r, "Maximum password age");
    assert!(max.outcome == ItemOutcome::Skipped && max.detail.as_deref().unwrap().contains("90-vendor.defs"), "{max:?}");
    // A file of that name in /etc is read instead of the vendor's.
    h.put(&format!("{LOGIN_DEFS_DIR}/90-vendor.defs"), "# nothing\n");
    let r = h.run(&SecuritySettings);
    assert_eq!(item(&r, "Maximum password age").outcome, ItemOutcome::Applied, "{r:?}");
    // Other families' shadow-utils does not read the directory.
    h.put(&format!("{LOGIN_DEFS_DIR}/90-vendor.defs"), "PASS_MAX_DAYS 12\n");
    h.distro = crate::distro::Distro::from_os_release("ID=ubuntu\nID_LIKE=debian\n");
    let r = h.run(&SecuritySettings);
    assert_eq!(item(&r, "Maximum password age").outcome, ItemOutcome::Applied, "{r:?}");
}

/// openSUSE where the administrator copies /usr/etc/login.defs to /etc (or deletes
/// that copy) while a GPO sets the ages: lgp's drop-in must not stay behind, read
/// after /etc/login.defs, and a revert must give each file its own lines back.
#[test]
fn a_login_defs_layout_change_moves_the_ages_and_reverts_each_file() {
    use super::account::{LOGIN_DEFS_DIR, LOGIN_DEFS_DROPIN};
    let admin_copy = "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n";
    let mut h = Harness::new();
    h.put("/usr/etc/login.defs", admin_copy);
    std::fs::create_dir_all(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    h.run(&SecuritySettings);
    assert!(h.file(LOGIN_DEFS_DROPIN).unwrap().ends_with("\nPASS_MAX_DAYS\t42\n"));

    // Drop-in to /etc/login.defs: the drop-in goes, /etc/login.defs gets 42, and its 99999 is kept.
    h.put(LOGIN_DEFS, admin_copy);
    let r = h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN), None, "{:?}", r.changes);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t42\nUID_MIN\t1000\n");
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN), None, "a second refresh does not bring it back");
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), admin_copy, "the administrator's line is back");
    assert_eq!(h.file(LOGIN_DEFS_DROPIN), None);
    assert!(!h.state.cse.contains_key(ID));

    // And back: /etc/login.defs deleted while a GPO sets 42. It is not made again.
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t42\nUID_MIN\t1000\n");
    std::fs::remove_file(h.sys.path(LOGIN_DEFS)).unwrap();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS), None);
    assert!(h.file(LOGIN_DEFS_DROPIN).unwrap().ends_with("\nPASS_MAX_DAYS\t42\n"));
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN), None);
    assert_eq!(h.file(LOGIN_DEFS), None);
    assert!(!h.state.cse.contains_key(ID));
    assert_eq!(h.file("/usr/etc/login.defs").unwrap(), admin_copy);
}

/// A line the administrator added to lgp's drop-in stays, whether the ages leave it by
/// an unlink or because /etc/login.defs appeared; each refresh reports one action for it.
#[test]
fn an_administrators_line_in_the_drop_in_survives_a_layout_change() {
    use super::account::{LOGIN_DEFS_DIR, LOGIN_DEFS_DROPIN};
    const HEADER: &str = "# Written by lgp: the password ages of the GPOs' Password Policy, for new accounts.\n";
    let admin_copy = "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n";
    let dropin_changes = |r: &crate::cse::CseResult| r.changes.iter().filter(|c| c.contains("60-lgp.defs")).cloned().collect::<Vec<_>>();

    // Unlink, layout unchanged: the administrator's line is kept.
    let mut h = Harness::new();
    std::fs::create_dir_all(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    h.run(&SecuritySettings);
    h.put(LOGIN_DEFS_DROPIN, format!("{}ENCRYPT_METHOD YESCRYPT\n", h.file(LOGIN_DEFS_DROPIN).unwrap()).as_str());
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN).unwrap(), format!("{HEADER}ENCRYPT_METHOD YESCRYPT\n"));

    // The reviewer's sequence: the administrator's line, then /etc/login.defs, then unlink.
    let mut h = Harness::new();
    std::fs::create_dir_all(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    h.run(&SecuritySettings);
    h.put(LOGIN_DEFS_DROPIN, format!("{}ENCRYPT_METHOD YESCRYPT\n", h.file(LOGIN_DEFS_DROPIN).unwrap()).as_str());
    h.put(LOGIN_DEFS, admin_copy);
    let r = h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN).unwrap(), format!("{HEADER}ENCRYPT_METHOD YESCRYPT\n"));
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t42\nUID_MIN\t1000\n");
    assert_eq!(dropin_changes(&r), vec![format!("edited {LOGIN_DEFS_DROPIN} (PASS_MAX_DAYS, PASS_MIN_DAYS)")]);
    let r = h.run(&SecuritySettings);
    assert!(dropin_changes(&r).is_empty(), "{:?}", r.changes);
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), admin_copy);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN).unwrap(), format!("{HEADER}ENCRYPT_METHOD YESCRYPT\n"));
    assert!(!h.state.cse.contains_key(ID));
}

/// lgp's drop-in with no saved lines while /etc/login.defs is in use: its ages come
/// out; it is deleted only when nothing else is in it, otherwise kept with a warning.
#[test]
fn an_unrecorded_drop_in_loses_only_the_ages() {
    use super::account::{LOGIN_DEFS_DIR, LOGIN_DEFS_DROPIN};
    const HEADER: &str = "# Written by lgp: the password ages of the GPOs' Password Policy, for new accounts.\n";
    let mut h = Harness::new();
    std::fs::create_dir_all(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    h.put(LOGIN_DEFS, "UID_MIN\t1000\n");
    h.put(LOGIN_DEFS_DROPIN, format!("{HEADER}PASS_MAX_DAYS\t42\nENCRYPT_METHOD YESCRYPT\nPASS_MIN_DAYS\t1\nPASS_MAX_DAYS\t30\n").as_str());
    let r = h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN).unwrap(), format!("{HEADER}ENCRYPT_METHOD YESCRYPT\n"));
    assert!(r.warnings.iter().any(|w| w.contains("has settings lgp did not write")), "{:?}", r.warnings);
    assert_eq!(r.changes.iter().filter(|c| c.contains("60-lgp.defs")).count(), 1, "{:?}", r.changes);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "UID_MIN\t1000\n");
    // Nothing left to take out: no change, no warning.
    let r = h.run(&SecuritySettings);
    assert!(r.warnings.is_empty() && r.changes.is_empty(), "{r:?}");

    // Only the ages: the drop-in goes, without a warning.
    h.put(LOGIN_DEFS_DROPIN, format!("{HEADER}PASS_MAX_DAYS\t42\n").as_str());
    let r = h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN), None);
    assert_eq!(r.changes, vec![format!("removed {LOGIN_DEFS_DROPIN}")]);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);

    // Not lgp's (no header): left alone.
    let theirs = "PASS_MAX_DAYS\t42\n";
    h.put(LOGIN_DEFS_DROPIN, theirs);
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN).unwrap(), theirs);
}

/// State saved before lgp recorded the file of each key (`login_defs` alone) still
/// reverts: to lgp's drop-in when it is there, else to /etc/login.defs.
#[test]
fn login_defs_state_without_its_file_still_reverts() {
    use super::account::{LOGIN_DEFS_DIR, LOGIN_DEFS_DROPIN};
    let admin_copy = "PASS_MAX_DAYS\t99999\nUID_MIN\t1000\n";
    let old = |keys: serde_json::Value| serde_json::json!({ "gpos": [], "login_defs": keys, "aging": {}, "authselect_features": [] });

    // The drop-in written by a build that saved no file, then the administrator's /etc/login.defs.
    let mut h = Harness::new();
    std::fs::create_dir_all(h.sys.path(LOGIN_DEFS_DIR)).unwrap();
    h.put(LOGIN_DEFS_DROPIN, "# Written by lgp: the password ages of the GPOs' Password Policy, for new accounts.\nPASS_MAX_DAYS\t42\n");
    h.state.cse_set(ID, &old(serde_json::json!({ "PASS_MAX_DAYS": null })));
    h.put(LOGIN_DEFS, admin_copy);
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 42\n"));
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS_DROPIN), None);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), "PASS_MAX_DAYS\t42\nUID_MIN\t1000\n");
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), admin_copy);
    assert!(!h.state.cse.contains_key(ID));

    // A release's state: /etc/login.defs only.
    let mut h = Harness::new();
    h.put(LOGIN_DEFS, LOGIN_DEFS_TEXT.replace("PASS_MAX_DAYS\t99999", "PASS_MAX_DAYS\t60").as_str());
    h.state.cse_set(ID, &old(serde_json::json!({ "PASS_MAX_DAYS": "PASS_MAX_DAYS\t99999" })));
    h.run(&SecuritySettings);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);
    assert!(!h.state.cse.contains_key(ID));
}

fn today() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64 / 86400
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\n\
                      bob:x:1001:1001::/home/bob:/bin/bash\ncarol:x:1002:1002::/home/carol:/bin/bash\ndave:x:1003:1003::/home/dave:/bin/bash\n\
                      erin:x:1005:1005::/home/erin:/bin/bash\nubuntu:x:1004:1004::/home/ubuntu:/bin/bash\nnobody:x:65534:65534::/nonexistent:/usr/sbin/nologin\n";

/// (name, password hash, last change, min, max).
fn shadow(h: &Harness, rows: &[(&str, &str, i64, &str, &str)]) {
    let text: String = rows.iter().map(|(n, p, d, min, max)| format!("{n}:{p}:{d}:{min}:{max}:7:::\n")).collect();
    h.put("/etc/shadow", &text);
}

fn chage_runs(h: &Harness) -> Vec<String> {
    h.fake.commands().into_iter().filter(|c| c.starts_with("chage") && c != "chage --help").collect()
}

/// shadow-utils 4.20's `chage --help` (Fedora 45): no `-m, --mindays`.
const CHAGE_HELP_NO_MIN: &str = "Usage: chage [options] LOGIN\n\nOptions:\n  -d, --lastday LAST_DAY        set date of last password change to LAST_DAY\n  \
     -E, --expiredate EXPIRE_DATE  set account expiration date to EXPIRE_DATE\n  -l, --list                    show account aging information\n  \
     -M, --maxdays MAX_DAYS        set maximum number of days before password\n                                change to MAX_DAYS\n  \
     -W, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS\n";

#[test]
fn no_minimum_password_age_where_chage_has_no_m() {
    let mut h = Harness::new();
    install(&h.sys, "chage");
    h.put(LOGIN_DEFS, LOGIN_DEFS_TEXT);
    h.put("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n");
    let t = today();
    shadow(&h, &[("alice", "$y$a", t - 10, "", "90")]);
    h.enable(account::EXISTING_ACCOUNTS_POLICY, &[]);
    gpo(&mut h, "Default Domain Policy", &template("MaximumPasswordAge = 60\nMinimumPasswordAge = 1\n"));

    // Before the upgrade: chage has -m (the fake's empty help names no options).
    h.run(&SecuritySettings);
    assert_eq!(chage_runs(&h), ["chage -m 1 -M 60 -- alice"]);
    assert!(h.file(LOGIN_DEFS).unwrap().contains("PASS_MIN_DAYS\t1\n"));

    // shadow-utils 4.20: the maximum still applies; the minimum is skipped, not an
    // error at every refresh, and what lgp recorded for it is forgotten.
    shadow(&h, &[("alice", "$y$a", t - 10, "", "60")]);
    h.fake.respond("chage --help", 0, CHAGE_HELP_NO_MIN);
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(chage_runs(&h).len(), 1, "no chage -m: {:?}", h.fake.commands());
    let min = item(&r, "Minimum password age");
    assert_eq!(min.outcome, ItemOutcome::Skipped);
    assert!(min.detail.as_deref().unwrap().contains("keeps no minimum password age"), "{min:?}");
    assert_eq!(item(&r, "Maximum password age").outcome, ItemOutcome::Applied);
    let defs = h.file(LOGIN_DEFS).unwrap();
    assert!(defs.contains("PASS_MAX_DAYS\t60\n") && defs.contains("PASS_MIN_DAYS\t0\n"), "PASS_MIN_DAYS put back: {defs}");
    assert_eq!(h.state.cse_get::<SecState>(ID).unwrap().aging["alice"], account::Aging { min: None, max: Some("90".into()) });

    // Unlinked: the maximum goes back, with no chage -m.
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert_eq!(chage_runs(&h)[1..], ["chage -M 90 -- alice"]);
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);
    assert!(!h.state.cse.contains_key(ID), "{:?}", h.state.cse.get(ID));
}

#[test]
fn password_ages_reach_existing_accounts_only_on_request_and_never_expire_one() {
    let mut h = Harness::new();
    install(&h.sys, "chage");
    h.put(LOGIN_DEFS, LOGIN_DEFS_TEXT);
    h.put("/etc/passwd", PASSWD);
    let t = today();
    // (min, max) of alice, carol, dave and erin.
    let accounts = |[a, c, d, e]: [(&'static str, &'static str); 4]| {
        vec![
            ("root", "$6$r", t - 900, "0", "90"),
            ("daemon", "*", t - 900, "0", "90"),
            ("alice", "$y$a", t - 10, a.0, a.1),
            // Locked password (passwd -l): left alone.
            ("bob", "!$y$b", t - 900, "0", "90"),
            // "Password never expires" (99999, Debian's default): its maximum is left alone.
            ("carol", "$y$c", t - 400, c.0, c.1),
            // Last changed 200 days ago: 60 days would expire it at once.
            ("dave", "$y$d", t - 200, d.0, d.1),
            // 55 days ago: 60 days would expire it within PASS_WARN_AGE (7).
            ("erin", "$y$e", t - 55, e.0, e.1),
            // A cloud image's key-only account.
            ("ubuntu", "!", t - 900, "0", "90"),
            ("nobody", "*", t - 900, "0", "90"),
        ]
    };
    shadow(&h, &accounts([("0", "90"), ("", "99999"), ("0", "90"), ("0", "90")]));
    // The Default Domain Policy: new accounts only.
    gpo(&mut h, "Default Domain Policy", &template("MaximumPasswordAge = 60\nMinimumPasswordAge = 1\n"));
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert!(chage_runs(&h).is_empty(), "{:?}", h.fake.commands());
    assert!(h.file(LOGIN_DEFS).unwrap().contains("PASS_MAX_DAYS\t60\n"));
    for name in ["Maximum password age", "Minimum password age"] {
        assert!(item(&r, name).detail.as_deref().unwrap().contains("for new accounts; existing local accounts are unchanged"), "{name}");
    }

    // On request: the minimum for every account with a password, the maximum where it expires nothing.
    h.enable(account::EXISTING_ACCOUNTS_POLICY, &[]);
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(chage_runs(&h), ["chage -m 1 -M 60 -- alice", "chage -m 1 -- carol", "chage -m 1 -- dave", "chage -m 1 -- erin"]);
    assert!(r.warnings.iter().any(|w| w.contains("dave, erin left alone: the new maximum would expire their password within 7 days")), "{:?}", r.warnings);
    let max = item(&r, "Maximum password age").detail.clone().unwrap();
    assert!(max.contains("1 left alone: their password never expires") && max.contains("dave, erin left alone"), "{max}");

    // chage did its job: nothing runs again.
    shadow(&h, &accounts([("1", "60"), ("1", "99999"), ("1", "90"), ("1", "90")]));
    h.run(&SecuritySettings);
    assert_eq!(chage_runs(&h).len(), 4);

    // A longer maximum: dave's and erin's passwords are young enough for it.
    h.gpo_dirs.clear();
    gpo(&mut h, "Default Domain Policy", &template("MaximumPasswordAge = 365\nMinimumPasswordAge = 1\n"));
    h.run(&SecuritySettings);
    assert_eq!(chage_runs(&h)[4..], ["chage -M 365 -- alice", "chage -M 365 -- dave", "chage -M 365 -- erin"]);
    let st: SecState = h.state.cse_get(ID).unwrap();
    assert_eq!(st.aging["alice"], account::Aging { min: Some("0".into()), max: Some("90".into()) }, "the first values are kept");
    assert_eq!(st.aging["carol"], account::Aging { min: Some(String::new()), max: None });
    assert_eq!(st.aging.len(), 4, "{:?}", st.aging);

    // The Linux policy goes: each account as it was, except dave's old maximum of 90
    // days, which would expire his 200-day-old password now. New accounts keep the GPO's.
    shadow(&h, &accounts([("1", "365"), ("1", "99999"), ("1", "365"), ("1", "365")]));
    h.clear();
    let r = h.run(&SecuritySettings);
    assert_eq!(chage_runs(&h)[7..], ["chage -m 0 -M 90 -- alice", "chage -m -1 -- carol", "chage -m 0 -- dave", "chage -m 0 -M 90 -- erin"]);
    assert!(r.warnings.iter().any(|w| w.contains("dave (maximum 90 days)")), "{:?}", r.warnings);
    assert!(h.state.cse_get::<SecState>(ID).unwrap().aging.is_empty());
    assert!(h.file(LOGIN_DEFS).unwrap().contains("PASS_MAX_DAYS\t365\n"));

    // Unlinked: login.defs as it was.
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert!(!h.state.cse.contains_key(ID), "{:?}", h.state.cse.get(ID));
    assert_eq!(h.file(LOGIN_DEFS).unwrap(), LOGIN_DEFS_TEXT);
}

#[test]
fn a_failed_chage_keeps_the_record_and_a_deleted_account_drops_it() {
    let mut h = Harness::new();
    install(&h.sys, "chage");
    h.enable(account::EXISTING_ACCOUNTS_POLICY, &[]);
    h.put("/etc/passwd", "alice:x:1000:1000::/home/alice:/bin/bash\n");
    shadow(&h, &[("alice", "$y$a", today() - 5, "0", "180")]);
    gpo(&mut h, "Domain", &template("MaximumPasswordAge = 30\n"));
    h.run(&SecuritySettings);
    assert_eq!(chage_runs(&h), ["chage -M 30 -- alice"]);
    shadow(&h, &[("alice", "$y$a", today() - 5, "0", "30")]);
    h.gpo_dirs.clear();
    h.fake.respond("chage", 1, "chage: cannot lock /etc/shadow");
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Error);
    let st: SecState = h.state.cse_get(ID).unwrap();
    assert_eq!(st.aging["alice"].max.as_deref(), Some("180"));
    // alice is deleted meanwhile: nothing left to put back.
    h.put("/etc/passwd", "");
    assert_eq!(h.run(&SecuritySettings).status, CseStatus::NotApplicable);
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn expiry_rule() {
    // PASS_WARN_AGE 7: a maximum of 60 days is too short from day 53 on.
    assert!(!expires_within(Some(100), 60, 7, 152));
    assert!(expires_within(Some(100), 60, 7, 153));
    assert!(expires_within(Some(100), 60, 0, 160), "already past");
    assert!(!expires_within(Some(100), NEVER, 7, 100_000));
    assert!(!expires_within(Some(0), 1, 7, 100), "already set to change at next logon");
    assert!(!expires_within(None, 1, 7, 100), "aging off");
    for never in ["", "-1", "99999", "100000", " "] {
        assert!(never_expires(never), "{never:?}");
    }
    for max in ["0", "1", "90", "99998"] {
        assert!(!never_expires(max), "{max}");
    }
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
    assert_eq!(h.fake.commands(), ["pam-auth-update --enable lgp-faillock lgp-faillock-authfail lgp-faillock-authsucc lgp-pwhistory"]);
    assert_eq!(h.fake.cmds_of("pam-auth-update")[0].env, [("DEBIAN_FRONTEND".to_string(), "noninteractive".to_string())]);

    let conf = h.file(FAILLOCK_CONF).unwrap();
    assert!(conf.contains("deny = 3\nfail_interval = 900\nunlock_time = 0\n"), "{conf}");
    assert!(conf.lines().any(|l| l == "local_users_only"));
    assert!(!conf.lines().any(|l| l.trim_start().starts_with("even_deny_root") || l.contains("root_unlock_time")), "{conf}");
    // The local administrators are never locked out unless the GPO allows it.
    assert!(conf.lines().any(|l| l == "admin_group = sudo"), "{conf}");
    assert_eq!(h.file("/usr/share/pam-configs/lgp-faillock").unwrap(), units::DEBIAN_FAILLOCK_PROFILE.1);
    assert_eq!(h.file("/usr/share/pam-configs/lgp-faillock-authfail").unwrap(), units::DEBIAN_FAILLOCK_AUTHFAIL_PROFILE.1);
    assert_eq!(h.file("/usr/share/pam-configs/lgp-faillock-authsucc").unwrap(), units::DEBIAN_FAILLOCK_AUTHSUCC_PROFILE.1);
    assert!(h.file("/usr/share/pam-configs/lgp-pwhistory").unwrap().contains("pam_pwhistory.so remember=24 use_authtok\n"));
    let auth = h.file("/etc/pam.d/common-auth").unwrap();
    for l in ["pam_faillock.so preauth local_users_only", "pam_faillock.so authfail local_users_only", "pam_faillock.so authsucc local_users_only"] {
        assert!(auth.contains(l), "{l}: {auth}");
    }
    // Failures are cleared by a right password only, not by an account check (cron).
    assert!(!h.file("/etc/pam.d/common-account").unwrap_or_default().contains("pam_faillock"));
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
    assert_eq!(h.fake.commands()[1], "pam-auth-update --enable lgp-faillock lgp-faillock-authfail lgp-faillock-authsucc lgp-pwhistory");
    assert!(h.file("/etc/pam.d/common-password").unwrap().contains("remember=5 use_authtok"));

    // Unlinked: out of PAM first (the hook checks the profiles are still there), then the files.
    h.gpo_dirs.clear();
    let r = h.run(&SecuritySettings);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(h.fake.commands()[2], "pam-auth-update --remove lgp-faillock lgp-faillock-authfail lgp-faillock-authsucc lgp-pwhistory");
    assert_eq!(h.fake.commands().len(), 3);
    assert_eq!(h.file(FAILLOCK_CONF).as_deref(), Some(original));
    for p in ["lgp-faillock", "lgp-faillock-authfail", "lgp-faillock-authsucc", "lgp-pwhistory"] {
        assert_eq!(h.file(&format!("/usr/share/pam-configs/{p}")), None);
    }
    assert!(h.state.files.is_empty() && !h.state.cse.contains_key(ID));
}

#[test]
fn administrators_are_locked_out_only_when_the_gpo_allows_it() {
    let mut h = Harness::new();
    install(&h.sys, "pam-auth-update");
    fake_pam_auth_update(&h);
    // GPMC writes -1 for "until an administrator unlocks it"; 0 means the same.
    gpo(&mut h, "Domain", &template("LockoutBadCount = 5\nLockoutDuration = 0\nAllowAdministratorLockout = 0\n"));
    let r = h.run(&SecuritySettings);
    let conf = h.file(FAILLOCK_CONF).unwrap();
    assert!(conf.contains("deny = 5\nunlock_time = 0\n") && conf.lines().any(|l| l == "admin_group = sudo"), "{conf}");
    let admin = item(&r, "Allow Administrator account lockout");
    assert_eq!((admin.outcome, admin.detail.as_deref()), (ItemOutcome::Applied, Some("0: members of sudo are never locked out: admin_group = sudo")));
    assert!(item(&r, "Account lockout threshold").detail.as_deref().unwrap().contains("never root or members of sudo"));

    h.gpo_dirs.clear();
    gpo(&mut h, "Domain", &template("LockoutBadCount = 5\nLockoutDuration = -1\nAllowAdministratorLockout = 1\n"));
    let r = h.run(&SecuritySettings);
    let conf = h.file(FAILLOCK_CONF).unwrap();
    assert!(conf.contains("unlock_time = 0\n") && !conf.contains("admin_group"), "{conf}");
    assert!(!conf.lines().any(|l| l.starts_with("even_deny_root")), "root is never locked: {conf}");
    assert_eq!(item(&r, "Allow Administrator account lockout").detail.as_deref(), Some("1: members of sudo can be locked out (root never is)"));

    // RedHat family: wheel.
    let mut h = Harness::new();
    rocky(&mut h);
    h.put("/etc/authselect/custom/lgp/system-auth", SYSTEM_AUTH);
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
    h.fake.respond("authselect list-features", 0, "with-faillock\n");
    gpo(&mut h, "Domain", &template("LockoutBadCount = 5\n"));
    h.run(&SecuritySettings);
    assert!(h.file(FAILLOCK_CONF).unwrap().lines().any(|l| l == "admin_group = wheel"));
}

#[test]
fn debian_without_pam_auth_update_keeps_lgps_files_until_it_can_take_them_out() {
    let mut h = Harness::new();
    install(&h.sys, "pam-auth-update");
    fake_pam_auth_update(&h);
    gpo(&mut h, "Domain", &template(LOCKOUT));
    h.run(&SecuritySettings);
    let conf = h.file(FAILLOCK_CONF).unwrap();
    // pam-auth-update is gone (the package was removed): the lines in /etc/pam.d stay,
    // so the profiles and faillock.conf do too, with a warning.
    std::fs::remove_file(h.sys.path("/usr/bin/pam-auth-update")).unwrap();
    h.gpo_dirs.clear();
    let r = h.run(&SecuritySettings);
    assert!(r.warnings.iter().any(|w| w.contains("cannot take its account policy lines out of PAM")), "{:?}", r.warnings);
    assert_eq!(h.file(FAILLOCK_CONF).unwrap(), conf);
    assert!(h.file("/usr/share/pam-configs/lgp-faillock").is_some());
    assert!(!h.fake.ran("pam-auth-update --remove"));
    // Back: out they go.
    install(&h.sys, "pam-auth-update");
    h.run(&SecuritySettings);
    assert!(h.fake.ran("pam-auth-update --remove"));
    assert_eq!(h.file(FAILLOCK_CONF), None);
    assert!(h.state.files.is_empty());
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
    let st: SecState = h.state.cse_get(ID).unwrap();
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
    assert_eq!(changes, ["authselect disable-feature with-faillock", "authselect disable-feature with-pwhistory", "authselect apply-changes"]);
    for f in ["system-auth", "password-auth"] {
        assert_eq!(h.file(&format!("/etc/authselect/custom/lgp/{f}")).unwrap(), SYSTEM_AUTH, "authselect's own lines are back");
    }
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
    assert!(h.fake.ran("authselect apply-changes"), "authselect's lines are guarded while lgp applies the lockout policy");
    let hist = item(&r, "Enforce password history");
    assert_eq!(hist.outcome, ItemOutcome::Skipped);
    assert!(hist.detail.as_deref().unwrap().contains("no with-pwhistory feature"));
    assert!(h.state.cse_get::<SecState>(ID).unwrap().authselect_features.is_empty());
    h.gpo_dirs.clear();
    h.run(&SecuritySettings);
    assert!(!h.fake.ran("authselect disable-feature"), "with-faillock was the admin's");
    assert_eq!(h.file("/etc/authselect/custom/lgp/system-auth").unwrap(), SYSTEM_AUTH, "and gets authselect's lines back");

    // A profile that is not lgp's: nothing is enabled, nothing written.
    let mut h = Harness::new();
    rocky(&mut h);
    h.fake.respond("authselect current", 0, "sssd with-mkhomedir\n");
    gpo(&mut h, "Domain", &template(LOCKOUT));
    let r = h.run(&SecuritySettings);
    assert_eq!(h.fake.commands(), ["authselect current --raw"]);
    assert!(item(&r, "Account lockout threshold").detail.as_deref().unwrap().contains("custom/lgp"));
    assert_eq!(h.file(FAILLOCK_CONF), None);

    // The administrator's own pam_faillock lines (pam_faillock(8)'s example) in lgp's
    // profile: left exactly as they are, reported, and with-faillock stays off.
    let mut h = Harness::new();
    rocky(&mut h);
    let admins = "\
auth        [success=1 default=bad]                      pam_unix.so
auth        [default=die]                                pam_faillock.so authfail even_deny_root                {include if \"with-faillock\"}
auth        sufficient                                   pam_faillock.so authsucc                               {include if \"with-faillock\"}
auth        required                                     pam_deny.so
";
    h.put("/etc/authselect/custom/lgp/system-auth", admins);
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
    h.fake.respond("authselect list-features", 0, "with-faillock\n");
    gpo(&mut h, "Domain", &template("LockoutBadCount = 3\n"));
    let r = h.run(&SecuritySettings);
    assert!(!h.fake.ran("authselect enable-feature") && !h.fake.ran("authselect apply-changes"), "{:?}", h.fake.commands());
    assert!(r.warnings.iter().any(|w| w.contains("not managed by lgp") && w.contains("pam_faillock.so authsucc")), "{:?}", r.warnings);
    assert_eq!(item(&r, "Account lockout threshold").outcome, ItemOutcome::Skipped);
    assert_eq!(h.file("/etc/authselect/custom/lgp/system-auth").unwrap(), admins);
    assert_eq!(h.file(FAILLOCK_CONF), None);

    // A pam_pwhistory that does not read pwhistory.conf (before RHEL 9.2): with-pwhistory stays off.
    let mut h = Harness::new();
    rocky(&mut h);
    h.put("/etc/authselect/custom/lgp/system-auth", SYSTEM_AUTH);
    h.put("/usr/lib64/security/pam_pwhistory.so", "\x7fELF remember debug enforce_for_root");
    h.fake.respond("authselect current", 0, "custom/lgp with-mkhomedir\n");
    h.fake.respond("authselect list-features", 0, "with-faillock\nwith-pwhistory\n");
    gpo(&mut h, "Domain", &template("PasswordHistorySize = 24\n"));
    let r = h.run(&SecuritySettings);
    assert!(!h.fake.ran("authselect enable-feature"), "{:?}", h.fake.commands());
    assert!(item(&r, "Enforce password history").detail.as_deref().unwrap().contains("does not read /etc/security/pwhistory.conf"));
    // One that does.
    h.put("/usr/lib64/security/pam_pwhistory.so", "\x7fELF /etc/security/pwhistory.conf remember");
    h.run(&SecuritySettings);
    assert!(h.fake.ran("authselect enable-feature with-pwhistory"));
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

/// openSUSE: an administrator's drop-in decides which accounts are system accounts, as it
/// does for shadow-utils; where nothing is in /usr/etc, /etc/login.defs is all there is.
#[test]
fn login_defs_is_read_with_its_drop_ins() {
    use super::account::login_defs_text;
    let (_d, sys, _) = crate::sys::testing::sys();
    let put = |path: &str, text: &str| sys.write_file(path, text.as_bytes(), 0o644).unwrap();
    let uid_min = || login_defs_text(&sys).lines().filter_map(|l| l.strip_prefix("UID_MIN ")).next_back().map(str::to_owned);
    put("/etc/login.defs.d/70-site.defs", "UID_MIN 5000");
    put("/etc/login.defs", "UID_MIN 1000\n");
    assert_eq!(uid_min().as_deref(), Some("1000"), "Debian, RHEL: no drop-in is read");
    put("/usr/etc/login.defs", "UID_MIN 500\n");
    assert_eq!(uid_min().as_deref(), Some("5000"), "openSUSE with an /etc/login.defs");
    std::fs::remove_file(sys.path("/etc/login.defs")).unwrap();
    put("/usr/etc/login.defs.d/80-vendor.defs", "UID_MIN 600\n");
    assert_eq!(uid_min().as_deref(), Some("5000"), "/etc's drop-ins come after the vendor's");
}
