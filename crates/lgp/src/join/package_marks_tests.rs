//! Issue #98 (docs/LAB.md bug #36): on AlmaLinux 10.3 and Fedora 45, `dnf remove
//! lgp` on a joined computer removed sssd, adcli and every other package the .rpm
//! had pulled in as a dependency, so domain logins stopped. Join now marks the
//! packages it relies on as installed by the user, records the marks it changed,
//! and leave puts back just those.
use super::tests::{join_args, joinable, ROCKY, UBUNTU};
use super::*;
use crate::sys::testing::FakeRunner;

const REVERT: LeaveArgs = LeaveArgs { user: None, password_stdin: false, keep_policy: false };
const REPOQUERY: &str = "dnf -q repoquery --installed --qf";
/// dnf4's answer (Rocky 9.9, dnf 4.14): a blank line after each package. adcli was
/// installed by the admin before lgp.
const DNF4_REASONS: &str = "adcli user\n\nsssd dependency\n\nsssd-ad dependency\n\nnftables weak-dependency\n\n";
/// The same from dnf5 (Fedora 43).
const DNF5_REASONS: &str = "adcli User\nsssd Dependency\nsssd-ad Dependency\nnftables Weak Dependency\n";

/// A computer lgp's package was installed on, not joined yet.
fn packaged_on(os_release: &str) -> (tempfile::TempDir, Sys, FakeRunner) {
    let (d, sys, fake) = joinable();
    std::fs::create_dir_all(sys.path("/usr/sbin")).unwrap();
    sys.write_file("/etc/os-release", os_release.as_bytes(), 0o644).unwrap();
    fake.respond("dpkg-query", 0, "install ok installed");
    (d, sys, fake)
}

/// The commands that change marks, in order.
fn marks(fake: &FakeRunner) -> Vec<String> {
    let is = |c: &String| c.contains(" mark ") || c.starts_with("apt-mark manual") || c.starts_with("apt-mark auto");
    fake.commands().into_iter().filter(is).collect()
}

fn recorded(sys: &Sys) -> Option<Vec<String>> {
    State::load(sys).unwrap().cse_get::<JoinState>(OWNER).unwrap().marked
}

fn join_text(sys: &Sys) -> String {
    let mut out = Vec::new();
    join(sys, &join_args(), &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// dnf4 and dnf5: what was a dependency is marked, the package the admin installed
/// is not, and leave marks as dependencies again just what join marked.
#[test]
fn join_marks_what_dnf_installed_as_dependencies_and_leave_puts_it_back() {
    for (version, reasons, by_user, dependency) in
        [("4.14.0\n", DNF4_REASONS, "install", "remove"), ("dnf5 version 5.2.18.0\n", DNF5_REASONS, "user", "dependency")]
    {
        let (_d, sys, fake) = packaged_on(ROCKY);
        fake.respond("dnf --version", 0, version);
        fake.respond(REPOQUERY, 0, reasons);
        let out = join_text(&sys);
        assert!(!out.contains("warning"), "{out}");
        let kept = format!("dnf -y -q mark {by_user} sssd sssd-ad nftables");
        assert_eq!(marks(&fake), std::slice::from_ref(&kept));
        assert_eq!(recorded(&sys), Some(["sssd", "sssd-ad", "nftables"].map(String::from).to_vec()));
        leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
        assert_eq!(marks(&fake), [kept, format!("dnf -y -q mark {dependency} sssd sssd-ad nftables")]);
    }
}

/// apt: the marks are read before `apt-get install`, which changes them itself, and
/// kept in join-before.json for a retry. A package no longer installed is left out
/// of leave's command, which would fail for all of them.
#[test]
fn join_marks_what_apt_installed_as_dependencies_and_leave_puts_it_back() {
    let (_d, sys, fake) = packaged_on(UBUNTU);
    fake.respond("apt-mark showauto", 0, "adcli\nsssd\ncifs-utils\n");
    let f = fake.clone();
    fake.on_run("apt-get install", move || f.respond("apt-mark showauto", 0, ""));
    fake.respond("adcli info", 1, "");
    let args = JoinArgs { no_install: false, ..join_args() };
    join(&sys, &args, &mut std::io::sink()).unwrap_err();
    assert_eq!(marks(&fake), ["apt-mark manual adcli sssd cifs-utils"]);
    fake.respond("adcli info", 0, "[domain]\ndomain-name = corp.example.com\ndomain-controller = dc1.corp.example.com\n");
    join(&sys, &args, &mut std::io::sink()).unwrap();
    assert_eq!(recorded(&sys), Some(["adcli", "sssd", "cifs-utils"].map(String::from).to_vec()));
    fake.respond("dpkg-query -W -f=${Status} cifs-utils", 1, "");
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert_eq!(marks(&fake).last().unwrap(), "apt-mark auto adcli sssd");
}

/// A mark that fails is a warning that says what to run, not a failed join; only
/// what did change is recorded.
#[test]
fn a_mark_that_fails_is_a_warning() {
    let (_d, sys, fake) = packaged_on(ROCKY);
    fake.respond("dnf --version", 0, "4.14.0\n");
    fake.respond(REPOQUERY, 0, DNF4_REASONS);
    fake.respond("dnf -y -q mark", 1, "Error: Waiting for process with pid 1");
    let out = join_text(&sys);
    assert!(out.contains("    warning: sssd, sssd-ad, nftables stay marked as dependencies of other packages ("), "{out}");
    assert!(out.contains("to keep them, run `dnf -y -q mark install sssd sssd-ad nftables`\n"), "{out}");
    assert!(out.contains("Joined corp.example.com as LGP-UBU24$."), "{out}");
    assert_eq!(recorded(&sys), Some(vec![]));
    let n = marks(&fake).len();
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert_eq!(marks(&fake).len(), n, "leave marked what join did not");

    // dnf that cannot tell: nothing is marked, and the join goes on.
    let (_d, sys, fake) = packaged_on(ROCKY);
    fake.respond(REPOQUERY, 1, "");
    join_text(&sys);
    assert!(marks(&fake).is_empty());
}

/// The leave of a failed join puts the marks back too.
#[test]
fn leave_after_a_failed_join_puts_the_marks_back() {
    let (_d, sys, fake) = packaged_on(ROCKY);
    fake.respond("systemctl is-enabled --quiet lgp.service", 1, "");
    fake.respond("dnf --version", 0, "4.14.0\n");
    fake.respond(REPOQUERY, 0, DNF4_REASONS);
    fake.respond("adcli join", 1, "! Couldn't authenticate");
    join(&sys, &join_args(), &mut std::io::sink()).unwrap_err();
    leave(&sys, &REVERT, &mut std::io::sink()).unwrap();
    assert_eq!(marks(&fake).last().unwrap(), "dnf -y -q mark remove sssd sssd-ad nftables");
}

/// SUSE and Arch: removing a package leaves its dependencies, so nothing is asked.
#[test]
fn suse_and_arch_need_no_marks() {
    for id in ["ID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\n", "ID=arch\n"] {
        let (_d, sys, fake) = packaged_on(id);
        join_text(&sys);
        assert_eq!(recorded(&sys), Some(vec![]));
        assert!(!fake.commands().iter().any(|c| c.starts_with("dnf") || c.starts_with("apt")), "{:?}", fake.commands());
    }
}

/// A computer an earlier lgp joined: the daemon's start after the upgrade marks the
/// packages, once; after a failure the next start tries again.
#[test]
fn an_older_join_is_marked_once_at_the_daemons_start() {
    let (_d, sys, fake) = packaged_on(ROCKY);
    join_text(&sys);
    let mut st = State::load(&sys).unwrap();
    let js = JoinState { marked: None, ..st.cse_get(OWNER).unwrap() };
    save_record(&sys, &mut st, &js).unwrap();
    fake.respond("dnf --version", 0, "4.14.0\n");
    fake.respond(REPOQUERY, 0, DNF4_REASONS);
    fake.respond("dnf -y -q mark", 1, "");
    refresh_join_files(&sys).unwrap();
    assert_eq!(recorded(&sys), None);

    fake.respond("dnf -y -q mark", 0, "");
    let changed = refresh_join_files(&sys).unwrap();
    assert_eq!(changed, ["marked sssd, sssd-ad, nftables as installed by you, so that removing lgp's package keeps them"]);
    assert_eq!(recorded(&sys), Some(["sssd", "sssd-ad", "nftables"].map(String::from).to_vec()));
    let n = marks(&fake).len();
    assert!(refresh_join_files(&sys).unwrap().is_empty());
    assert_eq!(marks(&fake).len(), n, "marked again at the second start");
}
