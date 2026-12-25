//! lgp's lines in the stock PAM files of SUSE and Arch, copied from the
//! distributions' container images (tests/fixtures/pam: openSUSE Leap 15.6's
//! /etc/pam.d, Tumbleweed's /usr/lib/pam.d, which Leap 16.0 ships the same, and
//! archlinux:latest's /etc/pam.d).

use super::*;
use crate::sys::testing;

macro_rules! fixture {
    ($path:literal) => {
        include_str!(concat!("../../../tests/fixtures/pam/", $path))
    };
}

const ARCH_SYSTEM_LOGIN: &str = fixture!("arch/system-login");
const ARCH_SYSTEM_AUTH: &str = fixture!("arch/system-auth");
const ARCH_FILES: [(&str, &str); 7] = [
    ("system-login", ARCH_SYSTEM_LOGIN),
    ("system-auth", ARCH_SYSTEM_AUTH),
    ("system-local-login", fixture!("arch/system-local-login")),
    ("system-remote-login", fixture!("arch/system-remote-login")),
    ("login", fixture!("arch/login")),
    ("sshd", fixture!("arch/sshd")),
    ("su", fixture!("arch/su")),
];

const LEAP15_FILES: [(&str, &str); 9] = [
    ("login", fixture!("suse/leap-15.6/login")),
    ("remote", fixture!("suse/leap-15.6/remote")),
    ("sshd", fixture!("suse/leap-15.6/sshd")),
    ("su", fixture!("suse/leap-15.6/su")),
    ("su-l", fixture!("suse/leap-15.6/su-l")),
    ("common-session-pc", fixture!("suse/leap-15.6/common-session")),
    // Account tools: include common-session, but are no logon.
    ("chfn", fixture!("suse/leap-15.6/chfn")),
    ("passwd", fixture!("suse/leap-15.6/passwd")),
    ("chpasswd", fixture!("suse/leap-15.6/chpasswd")),
];

const TUMBLEWEED_FILES: [(&str, &str); 12] = [
    ("login", fixture!("suse/tumbleweed/login")),
    ("remote", fixture!("suse/tumbleweed/remote")),
    ("sshd", fixture!("suse/tumbleweed/sshd")),
    ("su", fixture!("suse/tumbleweed/su")),
    ("su-l", fixture!("suse/tumbleweed/su-l")),
    ("runuser-l", fixture!("suse/tumbleweed/runuser-l")),
    ("common-session", fixture!("suse/tumbleweed/common-session")),
    ("common-session-nonlogin", fixture!("suse/tumbleweed/common-session-nonlogin")),
    ("postlogin-session", fixture!("suse/tumbleweed/postlogin-session")),
    ("chfn", fixture!("suse/tumbleweed/chfn")),
    ("passwd", fixture!("suse/tumbleweed/passwd")),
    ("chpasswd", fixture!("suse/tumbleweed/chpasswd")),
];

fn put(sys: &Sys, path: &str, text: &str) {
    let p = sys.path(path);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

fn read(sys: &Sys, path: &str) -> Option<String> {
    std::fs::read_to_string(sys.path(path)).ok()
}

fn tree(sys: &Sys, dir: &str, files: &[(&str, &str)]) {
    for (name, text) in files {
        put(sys, &format!("{dir}/{name}"), text);
    }
}

/// Every file under /etc/pam.d and the vendor directories, with its text (or link target).
fn snapshot(sys: &Sys) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for d in std::iter::once(ETC).chain(VENDOR_DIRS) {
        let Ok(entries) = std::fs::read_dir(sys.path(d)) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            let what = match std::fs::read_link(&p) {
                Ok(target) => format!("-> {}", target.display()),
                Err(_) => std::fs::read_to_string(&p).unwrap(),
            };
            out.push((format!("{d}/{}", e.file_name().to_string_lossy()), what));
        }
    }
    out.sort();
    out
}

/// [`apply`] with a record that keeps what it was given, and how often.
fn run(sys: &Sys, family: Family, recorded: &[Edited]) -> (Outcome, Vec<Vec<Edited>>) {
    let mut saved = Vec::new();
    let out = apply(sys, family, recorded, &mut |e| {
        saved.push(e.to_vec());
        Ok(())
    })
    .unwrap();
    (out, saved)
}

fn hook_block() -> String {
    format!("{HOOK_MARKER}\n{}\n{}\n", units::PAM_ENV_LINE, units::PAM_LINE)
}

/// AC1 (Arch): join adds lgp's session lines to system-login and SSSD's to
/// system-auth, once, and leave puts both files back byte for byte.
#[test]
fn arch_stock_stack_gets_lgps_lines_once_and_leave_restores_it() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    let stock = snapshot(&sys);
    let (out, saved) = run(&sys, Family::Arch, &[]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    let paths: Vec<&str> = out.edited.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/etc/pam.d/system-login", "/etc/pam.d/system-auth"]);
    assert_eq!(saved, std::slice::from_ref(&out.edited), "recorded once, before the writes");

    // system-login: exactly lgp's two lines, last in the session stack (after pam_systemd).
    assert_eq!(read(&sys, "/etc/pam.d/system-login").unwrap(), format!("{ARCH_SYSTEM_LOGIN}{}", hook_block()));
    // system-auth: pam_localuser then pam_sss before the first auth, account and
    // password lines (no `success=N` jump of Arch's changes target; a local user
    // skips pam_sss), pam_mkhomedir and pam_sss after the last session line.
    let auth = read(&sys, "/etc/pam.d/system-auth").unwrap();
    let expected = ARCH_SYSTEM_AUTH
        .replacen(
            "auth       required                    pam_faillock.so      preauth\n",
            &format!("{SSSD_MARKER}\n{ARCH_LOCAL_AUTH}\n{ARCH_SSSD_AUTH}\nauth       required                    pam_faillock.so      preauth\n"),
            1,
        )
        .replacen("-account   [success=1", &format!("{SSSD_MARKER}\n{ARCH_HOME_ACCOUNT}\n{ARCH_LOCAL_ACCOUNT}\n{ARCH_SSSD_ACCOUNT}\n-account   [success=1"), 1)
        .replacen("-password  [success=1", &format!("{SSSD_MARKER}\n{ARCH_LOCAL_PASSWORD}\n{ARCH_SSSD_PASSWORD}\n-password  [success=1"), 1);
    assert_eq!(auth, format!("{expected}{SSSD_MARKER}\n{ARCH_MKHOMEDIR}\n{ARCH_SSSD_SESSION}\n"));
    assert_eq!(find(&auth, Kind::Sssd), Found::Present);
    assert_eq!(find(&read(&sys, "/etc/pam.d/system-login").unwrap(), Kind::Hook), Found::Present);

    // Again (the daemon's start): nothing changes, nothing is recorded.
    let edited = out.edited.clone();
    let (again, saved) = run(&sys, Family::Arch, &edited);
    assert!(again.changes.is_empty() && again.warnings.is_empty() && saved.is_empty(), "{again:?}");
    assert_eq!(again.edited, edited);

    let mut w = Vec::new();
    restore(&sys, &edited, &mut w);
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(snapshot(&sys), stock, "byte for byte");
}

/// AC1 (openSUSE Leap 15.6, files in /etc/pam.d): lgp's lines go at the end of the
/// session stack of each logon service that includes common-session (login, remote,
/// sshd; not su and su-l, which `lgp pam` skips, nor chfn, passwd and chpasswd, account
/// tools that include it too), once; leave restores every file.
#[test]
fn leap_service_files_get_lgps_lines_once_and_leave_restores_them() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &LEAP15_FILES);
    std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
    let stock = snapshot(&sys);
    let (out, saved) = run(&sys, Family::Suse, &[]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    let paths: Vec<&str> = out.edited.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/etc/pam.d/login", "/etc/pam.d/remote", "/etc/pam.d/sshd"]);
    assert!(out.edited.iter().all(|e| e.copied.is_none()));
    assert_eq!(saved.len(), 1);
    for (name, text) in &LEAP15_FILES[..3] {
        // Each file's last line is its last session line.
        assert_eq!(read(&sys, &format!("/etc/pam.d/{name}")).unwrap(), format!("{text}{}", hook_block()), "{name}");
    }
    for name in ["su", "su-l", "common-session-pc", "chfn", "passwd", "chpasswd"] {
        assert!(
            stock.iter().any(|(p, t)| p == &format!("/etc/pam.d/{name}") && Some(t) == read(&sys, &format!("/etc/pam.d/{name}")).as_ref()),
            "{name} changed"
        );
    }
    let edited = out.edited.clone();
    let (again, saved) = run(&sys, Family::Suse, &edited);
    assert!(again.changes.is_empty() && saved.is_empty(), "{again:?}");

    let mut w = Vec::new();
    restore(&sys, &edited, &mut w);
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(snapshot(&sys), stock, "byte for byte");
}

/// AC1 (Tumbleweed, Leap 16: PAM in /usr/lib/pam.d, /etc/pam.d has only pam-config's
/// files): lgp writes an /etc/pam.d copy of each service with its lines, never the
/// vendor files; leave deletes the copies, so /etc/pam.d is as it was.
#[test]
fn tumbleweed_vendor_services_get_etc_copies_that_leave_deletes() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, "/usr/lib/pam.d", &TUMBLEWEED_FILES);
    put(&sys, "/etc/pam.d/common-session-pc", fixture!("suse/tumbleweed/common-session"));
    std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
    let stock = snapshot(&sys);
    let (out, _) = run(&sys, Family::Suse, &[]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    let paths: Vec<&str> = out.edited.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/etc/pam.d/login", "/etc/pam.d/remote", "/etc/pam.d/sshd"]);
    for (name, text) in &TUMBLEWEED_FILES[..3] {
        let copy = read(&sys, &format!("/etc/pam.d/{name}")).unwrap();
        // After the last session line (pam_motd or pam_mail), so after postlogin-session too.
        assert_eq!(copy, format!("{text}{}", hook_block()), "{name}");
        assert_eq!(read(&sys, &format!("/usr/lib/pam.d/{name}")).as_deref(), Some(*text), "the vendor file is not written");
        assert_eq!(out.edited.iter().find(|e| e.path.ends_with(name)).unwrap().copied.as_deref(), Some(*text));
    }
    assert!(out.changes[0].ends_with("(a copy of /usr/lib/pam.d/login)"), "{:?}", out.changes);
    let edited = out.edited.clone();
    let (again, saved) = run(&sys, Family::Suse, &edited);
    assert!(again.changes.is_empty() && saved.is_empty(), "{again:?}");
    let (lost, _) = run(&sys, Family::Suse, &[]);
    assert_eq!(lost.edited, edited, "a lost record is found again, the copies too");

    let mut w = Vec::new();
    restore(&sys, &edited, &mut w);
    assert!(w.is_empty(), "{w:?}");
    assert_eq!(snapshot(&sys), stock, "byte for byte: the copies are gone");
}

/// The lab on Leap 16 and Tumbleweed (cloud images): join also edited ksu, run_init,
/// vlock and systemd-run0, whose session stacks include common-session but which
/// are no logon (`ksu lgp-jdoe` would have run jdoe's user policy and logon scripts,
/// as `su` does not). Their vendor files, as Tumbleweed 20261216 ships them.
#[test]
fn suse_user_switching_and_lock_services_get_no_hook() {
    let common = "auth     include        common-auth\naccount  include        common-account\npassword include        common-password\n";
    let ksu = format!("#%PAM-1.0\nauth     sufficient     pam_rootok.so\n{common}session  optional       pam_keyinit.so force revoke\nsession  include        common-session\nsession  optional       pam_xauth.so\n");
    let run_init = format!("#%PAM-1.0\n{common}session    include      common-session\nsession    optional\tpam_xauth.so\n");
    let vlock = format!("#%PAM-1.0\n{common}session  include        common-session\n");
    let run0 = "account  include     common-account\nauth required pam_rootok.so\nsession  required    pam_loginuid.so\nsession  include     common-session\n";
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, "/usr/lib/pam.d", &TUMBLEWEED_FILES);
    tree(&sys, "/usr/lib/pam.d", &[("ksu", &ksu), ("run_init", &run_init), ("vlock", &vlock), ("systemd-run0", run0)]);
    let (out, _) = run(&sys, Family::Suse, &[]);
    let paths: Vec<&str> = out.edited.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["/etc/pam.d/login", "/etc/pam.d/remote", "/etc/pam.d/sshd"]);
    for name in ["ksu", "run_init", "vlock", "systemd-run0"] {
        assert!(crate::pam::SKIP_SERVICES.contains(&name), "`lgp pam` ignores {name} too");
    }
}

/// A vendor update to a service lgp copied reaches the copy at the daemon's start
/// (else /etc's copy would hide it), and leave still deletes the copy.
#[test]
fn a_changed_vendor_file_is_copied_again() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, "/usr/lib/pam.d", &TUMBLEWEED_FILES);
    let (out, _) = run(&sys, Family::Suse, &[]);
    let updated = format!("{}session   optional   pam_lastlog2.so\n", TUMBLEWEED_FILES[0].1);
    put(&sys, "/usr/lib/pam.d/login", &updated);
    let (again, saved) = run(&sys, Family::Suse, &out.edited);
    assert_eq!(again.changes, ["updated /etc/pam.d/login from /usr/lib/pam.d/login, which changed since lgp copied it"]);
    assert_eq!(read(&sys, "/etc/pam.d/login").unwrap(), format!("{updated}{}", hook_block()));
    assert_eq!(saved.len(), 1);
    assert_eq!(again.edited[0].copied.as_deref(), Some(updated.as_str()));

    // A copy the admin edited is theirs: not copied again, and kept (without lgp's lines) at leave.
    let mine = format!("{}auth required pam_admin.so\n", read(&sys, "/etc/pam.d/remote").unwrap());
    put(&sys, "/etc/pam.d/remote", &mine);
    put(&sys, "/usr/lib/pam.d/remote", "#%PAM-1.0\nsession include common-session\n");
    let (third, _) = run(&sys, Family::Suse, &again.edited);
    assert!(third.changes.is_empty(), "{:?}", third.changes);
    let mut w = Vec::new();
    restore(&sys, &third.edited, &mut w);
    assert_eq!(read(&sys, "/etc/pam.d/login"), None);
    assert_eq!(read(&sys, "/etc/pam.d/remote").unwrap(), format!("{}auth required pam_admin.so\n", TUMBLEWEED_FILES[1].1));
    assert_eq!(w.len(), 1, "{w:?}");
    assert!(w[0].starts_with("kept /etc/pam.d/remote"), "{w:?}");
}

/// AC2: lgp's hook already in the stack by hand (in system-login, or in a file every
/// logon includes) is left alone with a warning, never a second copy; SSSD's lines,
/// another kind, still go in.
#[test]
fn a_hook_added_by_hand_is_left_alone() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    // By hand, the other way round and laid out differently.
    let by_hand = format!(
        "{ARCH_SYSTEM_LOGIN}session optional pam_exec.so quiet /usr/sbin/lgp pam\nsession optional pam_env.so readenv=1 envfile=/etc/lgp/environment\n"
    );
    put(&sys, "/etc/pam.d/system-login", &by_hand);
    let (out, _) = run(&sys, Family::Arch, &[]);
    assert_eq!(read(&sys, "/etc/pam.d/system-login").unwrap(), by_hand);
    assert_eq!(out.warnings, ["/etc/pam.d/system-login already has `session optional pam_exec.so quiet /usr/sbin/lgp pam` (not lgp's): left as it is"]);
    assert_eq!(out.edited.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/etc/pam.d/system-auth"]);
    assert_eq!(find(&by_hand, Kind::Hook), Found::ByHand("session optional pam_exec.so quiet /usr/sbin/lgp pam".into()));
    // Leave takes out only lgp's marked lines: the admin's stay.
    let mut w = Vec::new();
    restore(&sys, &[Edited { path: "/etc/pam.d/system-login".into(), copied: None }], &mut w);
    assert_eq!(read(&sys, "/etc/pam.d/system-login").unwrap(), by_hand);
    assert!(w[0].contains("which lgp did not add"), "{w:?}");

    // SUSE: the hook by hand in pam-config's common-session-pc reaches every service
    // that includes common-session, so no service file gets lgp's lines.
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &LEAP15_FILES);
    std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
    let pc = format!("{}session\toptional\tpam_exec.so\tquiet /usr/sbin/lgp pam\n", LEAP15_FILES[5].1);
    put(&sys, "/etc/pam.d/common-session-pc", &pc);
    let stock = snapshot(&sys);
    let (out, saved) = run(&sys, Family::Suse, &[]);
    assert!(out.edited.is_empty() && saved.is_empty(), "{out:?}");
    assert_eq!(out.warnings.len(), 3, "{:?}", out.warnings);
    for (w, service) in out.warnings.iter().zip(["login", "remote", "sshd"]) {
        assert_eq!(
            *w,
            format!(
                "/etc/pam.d/common-session already has `session\toptional\tpam_exec.so\tquiet /usr/sbin/lgp pam` (not lgp's), which runs in the same \
                 logons as /etc/pam.d/{service}: left without lgp's lines"
            )
        );
    }
    assert_eq!(snapshot(&sys), stock);
}

/// AC2 (Arch): lgp's hook by hand in a service that includes system-login (sshd), or
/// pam_sss by hand in a file of system-auth's stacks (system-login), would run twice
/// with lgp's lines: the file is left without them, with a warning. On SUSE a hook by
/// hand in one service (sshd) is that service's: the others still get lgp's lines.
#[test]
fn lines_by_hand_elsewhere_in_the_stack_are_left_alone() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    let sshd = format!("{}session   optional  pam_exec.so quiet /usr/sbin/lgp pam\n", fixture!("arch/sshd"));
    put(&sys, "/etc/pam.d/sshd", &sshd);
    let login = ARCH_SYSTEM_LOGIN.replacen("auth       include    system-auth\n", "auth       sufficient pam_sss.so\nauth       include    system-auth\n", 1);
    put(&sys, "/etc/pam.d/system-login", &login);
    let stock = snapshot(&sys);
    let (out, saved) = run(&sys, Family::Arch, &[]);
    assert_eq!(
        out.warnings,
        [
            "/etc/pam.d/sshd already has `session   optional  pam_exec.so quiet /usr/sbin/lgp pam` (not lgp's), which runs in the same logons as \
             /etc/pam.d/system-login: left without lgp's lines",
            "/etc/pam.d/system-login already has `auth       sufficient pam_sss.so` (not lgp's), which runs in the same logons as \
             /etc/pam.d/system-auth: left without lgp's lines",
        ]
    );
    assert!(out.edited.is_empty() && saved.is_empty(), "{out:?}");
    assert_eq!(snapshot(&sys), stock);
    // A file outside those stacks does not count: su includes system-auth for
    // passwords only, so pam_sss in su's own auth lines is no second copy.
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    put(&sys, "/etc/pam.d/su", &format!("auth sufficient pam_sss.so\n{}", fixture!("arch/su")));
    let (out, _) = run(&sys, Family::Arch, &[]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.edited.len(), 2);

    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &LEAP15_FILES);
    std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
    let sshd = format!("{}session optional pam_exec.so quiet /usr/sbin/lgp pam\n", LEAP15_FILES[2].1);
    put(&sys, "/etc/pam.d/sshd", &sshd);
    let (out, _) = run(&sys, Family::Suse, &[]);
    assert_eq!(out.warnings, ["/etc/pam.d/sshd already has `session optional pam_exec.so quiet /usr/sbin/lgp pam` (not lgp's): left as it is"]);
    assert_eq!(out.edited.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/etc/pam.d/login", "/etc/pam.d/remote"]);
}

/// Backups and temporary files in /etc/pam.d are no PAM files: lgp's hook by hand in
/// `sshd.bak`, or pam_sss in `system-login.orig`, keeps no lgp line out of the real
/// files, and no warning names them; on SUSE a backup gets no lines of lgp's.
#[test]
fn backups_in_pam_d_are_not_part_of_any_stack() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    put(&sys, "/etc/pam.d/sshd.bak", &format!("{}session optional pam_exec.so quiet /usr/sbin/lgp pam\n", fixture!("arch/sshd")));
    put(&sys, "/etc/pam.d/system-login.orig", &format!("auth sufficient pam_sss.so\n{ARCH_SYSTEM_LOGIN}"));
    put(&sys, "/etc/pam.d/system-auth~", &format!("session optional pam_exec.so quiet /usr/sbin/lgp pam\n{ARCH_SYSTEM_AUTH}"));
    put(&sys, "/etc/pam.d/.system-auth.lgp-tmp", "auth sufficient pam_sss.so\n");
    // A line that includes a backup is not followed into it either.
    put(&sys, "/etc/pam.d/login", &format!("{}session include sshd.bak\n", fixture!("arch/login")));
    let (out, _) = run(&sys, Family::Arch, &[]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.edited.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/etc/pam.d/system-login", "/etc/pam.d/system-auth"]);
    assert_eq!(find(&read(&sys, "/etc/pam.d/system-login").unwrap(), Kind::Hook), Found::Present);
    assert_eq!(find(&read(&sys, "/etc/pam.d/system-auth").unwrap(), Kind::Sssd), Found::Present);

    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &LEAP15_FILES);
    std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
    put(&sys, "/etc/pam.d/sshd.bak", &format!("{}session optional pam_exec.so quiet /usr/sbin/lgp pam\n", LEAP15_FILES[2].1));
    put(&sys, "/etc/pam.d/login.rpmsave", LEAP15_FILES[0].1);
    put(&sys, "/etc/pam.d/remote~", LEAP15_FILES[1].1);
    let (out, _) = run(&sys, Family::Suse, &[]);
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.edited.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/etc/pam.d/login", "/etc/pam.d/remote", "/etc/pam.d/sshd"]);
    assert_eq!(read(&sys, "/etc/pam.d/login.rpmsave").as_deref(), Some(LEAP15_FILES[0].1));
    assert_eq!(read(&sys, "/etc/pam.d/remote~").as_deref(), Some(LEAP15_FILES[1].1));
}

/// A service file that is a link is not written through: a warning names it, and
/// the other files still get lgp's lines.
#[test]
fn a_linked_pam_file_is_a_warning() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    put(&sys, "/etc/admin/system-login", ARCH_SYSTEM_LOGIN);
    std::fs::remove_file(sys.path("/etc/pam.d/system-login")).unwrap();
    std::os::unix::fs::symlink("/etc/admin/system-login", sys.path("/etc/pam.d/system-login")).unwrap();
    let (out, _) = run(&sys, Family::Arch, &[]);
    assert_eq!(out.warnings.len(), 1, "{:?}", out.warnings);
    assert!(
        out.warnings[0].starts_with("/etc/pam.d/system-login is a link to /etc/admin/system-login, which lgp does not write through"),
        "{:?}",
        out.warnings
    );
    assert_eq!(out.edited.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/etc/pam.d/system-auth"]);
    assert_eq!(read(&sys, "/etc/admin/system-login").unwrap(), ARCH_SYSTEM_LOGIN);

    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &LEAP15_FILES);
    std::os::unix::fs::symlink("common-session-pc", sys.path("/etc/pam.d/common-session")).unwrap();
    std::fs::remove_file(sys.path("/etc/pam.d/remote")).unwrap();
    std::os::unix::fs::symlink("login", sys.path("/etc/pam.d/remote")).unwrap();
    let (out, _) = run(&sys, Family::Suse, &[]);
    // remote links to login, which gets lgp's lines: the link has them, no warning.
    assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    assert_eq!(out.edited.iter().map(|e| e.path.as_str()).collect::<Vec<_>>(), ["/etc/pam.d/login", "/etc/pam.d/sshd"]);
}

/// AC2: lgp's marked lines the admin reordered, or a second copy, count as changed:
/// left alone with a warning, never duplicated; pam_sss by hand stops SSSD's lines.
#[test]
fn changed_lgp_lines_are_left_alone() {
    let reordered = format!("{ARCH_SYSTEM_LOGIN}{HOOK_MARKER}\n{}\n{}\n", units::PAM_LINE, units::PAM_ENV_LINE);
    assert_eq!(find(&reordered, Kind::Hook), Found::Changed);
    let twice = format!("{ARCH_SYSTEM_LOGIN}{}{}", hook_block(), hook_block());
    assert_eq!(find(&twice, Kind::Hook), Found::Changed);
    let half = format!("{ARCH_SYSTEM_LOGIN}{HOOK_MARKER}\n{}\n", units::PAM_LINE);
    assert_eq!(find(&half, Kind::Hook), Found::Changed);

    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    put(&sys, "/etc/pam.d/system-login", &reordered);
    let sss = ARCH_SYSTEM_AUTH.replacen(
        "auth       required                    pam_faillock.so      preauth",
        "auth sufficient pam_sss.so\nauth       required                    pam_faillock.so      preauth",
        1,
    );
    put(&sys, "/etc/pam.d/system-auth", &sss);
    let (out, saved) = run(&sys, Family::Arch, &[]);
    assert_eq!(
        out.warnings,
        [
            "lgp's lines in /etc/pam.d/system-login were changed since lgp join: left as they are",
            "/etc/pam.d/system-auth already has `auth sufficient pam_sss.so` (not lgp's): left as it is",
        ]
    );
    assert!(saved.is_empty());
    assert_eq!(read(&sys, "/etc/pam.d/system-login").unwrap(), reordered);
    // Leave still takes the marked lines out, whatever their order.
    let mut w = Vec::new();
    restore(&sys, &[Edited { path: "/etc/pam.d/system-login".into(), copied: None }], &mut w);
    assert_eq!(read(&sys, "/etc/pam.d/system-login").unwrap(), ARCH_SYSTEM_LOGIN);
    assert!(w.is_empty(), "{w:?}");
}

/// AC3 (SUSE): lgp writes none of the files pam-config rewrites (common-*-pc and
/// their links, postlogin-*), so `pam-config -a ...` cannot drop or merge lgp's
/// lines; pam-config's `--service` edits keep a service file's other lines (Leap
/// 15.6: `pam-config --service login -a --lastlog` rewrote the keyinit line and
/// added pam_lastlog, lgp's lines stayed), and lgp still finds its lines there.
#[test]
fn suse_pam_config_files_are_never_written_and_service_edits_keep_lgps_lines() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, "/usr/lib/pam.d", &TUMBLEWEED_FILES);
    for f in ["common-session", "common-session-nonlogin", "postlogin-session"] {
        put(&sys, &format!("/etc/pam.d/{f}-pc"), "session optional pam_umask.so\n");
        std::os::unix::fs::symlink(format!("{f}-pc"), sys.path(format!("/etc/pam.d/{f}"))).unwrap();
    }
    let (out, _) = run(&sys, Family::Suse, &[]);
    assert!(out.edited.iter().all(|e| ["/etc/pam.d/login", "/etc/pam.d/remote", "/etc/pam.d/sshd"].contains(&e.path.as_str())), "{out:?}");
    for f in ["common-session", "common-session-nonlogin", "postlogin-session"] {
        assert!(std::fs::symlink_metadata(sys.path(format!("/etc/pam.d/{f}"))).unwrap().file_type().is_symlink());
        assert_eq!(read(&sys, &format!("/etc/pam.d/{f}-pc")).unwrap(), "session optional pam_umask.so\n");
    }

    // /etc/pam.d/login on Leap 15.6 after lgp, then `pam-config --service login -a --lastlog`
    // (the container's output, word for word).
    let after_pam_config = format!(
        "#%PAM-1.0\nauth      requisite  pam_nologin.so\nauth      include    common-auth\naccount   include    common-account\npassword  include    common-password\n\
         session  required\tpam_loginuid.so\t\nsession  optional\tpam_keyinit.so revoke force \nsession   include    common-session\nsession  optional\tpam_lastlog.so\t\n\
         session   optional   pam_mail.so standard\n{}",
        hook_block()
    );
    assert_eq!(find(&after_pam_config, Kind::Hook), Found::Present);
    assert!(!without_lines(&after_pam_config).unwrap().contains("lgp"));
}

/// AC3: lgp's lines removed from a file join edited come back at the daemon's start,
/// with a warning (also an /etc/pam.d copy deleted by the admin).
#[test]
fn missing_lines_are_put_back_with_a_warning() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &ARCH_FILES);
    let (out, _) = run(&sys, Family::Arch, &[]);
    put(&sys, "/etc/pam.d/system-login", ARCH_SYSTEM_LOGIN);
    let (again, saved) = run(&sys, Family::Arch, &out.edited);
    assert_eq!(again.warnings, ["lgp's lines were missing from /etc/pam.d/system-login: put back"]);
    assert_eq!(again.changes, ["put lgp's lines back in /etc/pam.d/system-login"]);
    assert_eq!(saved, std::slice::from_ref(&out.edited));
    assert_eq!(find(&read(&sys, "/etc/pam.d/system-login").unwrap(), Kind::Hook), Found::Present);

    let (_d, sys, _fake) = testing::sys();
    tree(&sys, "/usr/lib/pam.d", &TUMBLEWEED_FILES);
    let (out, _) = run(&sys, Family::Suse, &[]);
    std::fs::remove_file(sys.path("/etc/pam.d/sshd")).unwrap();
    let (again, _) = run(&sys, Family::Suse, &out.edited);
    assert_eq!(again.warnings, ["lgp's lines were missing from /etc/pam.d/sshd: put back"]);
    assert_eq!(read(&sys, "/etc/pam.d/sshd").unwrap(), format!("{}{}", TUMBLEWEED_FILES[2].1, hook_block()));
}

/// A service installed after join (a display manager) gets lgp's lines at the
/// daemon's start; a join whose record was lost still finds lgp's marked lines.
#[test]
fn a_service_installed_after_join_gets_the_lines() {
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, ETC, &LEAP15_FILES);
    let (out, _) = run(&sys, Family::Suse, &[]);
    put(&sys, "/etc/pam.d/gdm-password", "#%PAM-1.0\nauth include common-auth\nsession include common-session\n");
    let (again, _) = run(&sys, Family::Suse, &out.edited);
    assert_eq!(again.changes, ["added lgp's lines to /etc/pam.d/gdm-password"]);
    assert_eq!(again.edited.len(), 4);
    // Found again without a write, and saved (the daemon's start keeps the record).
    let (lost, saved) = run(&sys, Family::Suse, &[]);
    assert_eq!(lost.edited.len(), 4);
    assert!(lost.changes.is_empty());
    assert_eq!(saved, std::slice::from_ref(&lost.edited));
}

/// AC5: the Supported distributions table (README's until task docs-split, now
/// docs/install.md's) says "automatic" for SUSE and Arch, with the files lgp edits.
#[test]
fn readme_says_suse_and_arch_are_automatic() {
    let readme = include_str!("../../../../../docs/install.md");
    // The Join and PAM hook columns; "Tested as" names the lab runs (docs/LAB.md).
    let cols = |start: &str| -> (String, String) {
        let row = readme.lines().find(|l| l.starts_with(start)).unwrap_or_else(|| panic!("no row {start}"));
        let c: Vec<&str> = row.trim_matches('|').split(" | ").map(str::trim).collect();
        assert_eq!(c.len(), 4, "{row}");
        (c[2].to_owned(), c[3].to_owned())
    };
    let (join, pam) = cols("| SUSE, openSUSE |");
    assert_eq!(join, "automatic");
    assert_eq!(pam, "automatic (`pam-config`, and lgp's lines in each logon service's file)");
    let (join, pam) = cols("| Arch and derivatives |");
    assert!(join.starts_with("automatic, after [adcli from the AUR]") && join.contains(crate::join::ARCH_ADCLI), "{join}");
    assert_eq!(pam, "automatic (`/etc/pam.d/system-login`, `/etc/pam.d/system-auth`)");
    // "each block after a comment line starting `# lgp:`"
    assert!(readme.contains("a comment\nline starting `# lgp:`"));
    assert!(HOOK_MARKER.starts_with("# lgp: ") && SSSD_MARKER.starts_with("# lgp: "));
}

/// Lines go in and come out byte for byte also in a file without a final newline;
/// a file without a session stack is left alone.
#[test]
fn edge_cases_of_the_text() {
    let t = "auth required pam_unix.so\nsession required pam_unix.so";
    let with = with_lines(t, Kind::Hook).unwrap();
    assert_eq!(with, format!("{t}\n{}", hook_block().trim_end()));
    assert_eq!(without_lines(&with).unwrap(), t);
    let t = "session required pam_unix.so\n# trailing comment\n";
    assert_eq!(without_lines(&with_lines(t, Kind::Hook).unwrap()).unwrap(), t);
    assert_eq!(with_lines("auth required pam_unix.so\n", Kind::Hook), None);
    assert_eq!(without_lines(ARCH_SYSTEM_LOGIN), None);

    let (_d, sys, _fake) = testing::sys();
    put(&sys, "/etc/pam.d/system-login", "#%PAM-1.0\nauth include system-auth\n");
    let (out, saved) = run(&sys, Family::Arch, &[]);
    assert_eq!(out.warnings, ["/etc/pam.d/system-login has no lines lgp's can follow: left as it is"]);
    assert!(saved.is_empty());
}

/// #100: an admin's change inside lgp's account block (a line of theirs between
/// lgp's two, the marker or the pam_localuser guard deleted) made leave take out the
/// guard and keep `pam_sss` without a word: with SSSD stopped, that line refuses
/// every local user but root. Leave takes lgp's pam_sss line out wherever it is, and
/// keeps the admin's.
#[test]
fn leave_takes_out_lgps_pam_sss_lines_from_a_block_the_admin_changed() {
    let theirs = "account    optional   pam_echo.so hello\n";
    let block = format!("{SSSD_MARKER}\n{ARCH_HOME_ACCOUNT}\n{ARCH_LOCAL_ACCOUNT}\n{ARCH_SSSD_ACCOUNT}\n");
    for (changed, left) in [
        // Their line between the guard and pam_sss.
        (format!("{SSSD_MARKER}\n{ARCH_HOME_ACCOUNT}\n{ARCH_LOCAL_ACCOUNT}\n{theirs}{ARCH_SSSD_ACCOUNT}\n"), theirs),
        // The marker deleted, the guard deleted, and both.
        (format!("{ARCH_HOME_ACCOUNT}\n{ARCH_LOCAL_ACCOUNT}\n{ARCH_SSSD_ACCOUNT}\n"), ""),
        (format!("{SSSD_MARKER}\n{ARCH_SSSD_ACCOUNT}\n"), ""),
        (format!("{ARCH_SSSD_ACCOUNT}\n"), ""),
        // The guard commented out.
        (format!("{SSSD_MARKER}\n#{ARCH_LOCAL_ACCOUNT}\n{ARCH_SSSD_ACCOUNT}\n"), &*format!("#{ARCH_LOCAL_ACCOUNT}\n")),
    ] {
        let (_d, sys, _fake) = testing::sys();
        tree(&sys, ETC, &ARCH_FILES);
        let (out, _) = run(&sys, Family::Arch, &[]);
        let joined = read(&sys, "/etc/pam.d/system-auth").unwrap();
        assert_eq!(joined.matches(&block).count(), 1, "{joined}");
        put(&sys, "/etc/pam.d/system-auth", &joined.replacen(&block, &changed, 1));
        let mut w = Vec::new();
        restore(&sys, &out.edited, &mut w);
        let expected = ARCH_SYSTEM_AUTH.replacen("-account   [success=1", &format!("{left}-account   [success=1"), 1);
        assert_eq!(read(&sys, "/etc/pam.d/system-auth").unwrap(), expected, "{changed}");
        assert!(w.is_empty(), "{w:?}");
    }
}

/// #100: a pam_sss line that is not lgp's word for word, or that a jump of the
/// admin's own counts, is theirs: it stays, and a warning names it and what it does.
#[test]
fn leave_warns_of_a_pam_sss_line_it_keeps() {
    let edited = "account required pam_sss.so".to_owned();
    let guard = "account [success=1 default=ignore] pam_succeed_if.so uid < 60000 quiet".to_owned();
    for (from, to, kept) in [(ARCH_SSSD_ACCOUNT.to_owned(), edited.clone(), edited.as_str()), (ARCH_LOCAL_ACCOUNT.to_owned(), guard, ARCH_SSSD_ACCOUNT)] {
        let (_d, sys, _fake) = testing::sys();
        tree(&sys, ETC, &ARCH_FILES);
        let (out, _) = run(&sys, Family::Arch, &[]);
        let joined = read(&sys, "/etc/pam.d/system-auth").unwrap();
        put(&sys, "/etc/pam.d/system-auth", &joined.replacen(&from, &to, 1));
        let mut w = Vec::new();
        restore(&sys, &out.edited, &mut w);
        let left = read(&sys, "/etc/pam.d/system-auth").unwrap();
        assert!(left.contains(&format!("{to}\n")));
        if to == edited {
            assert!(left.contains(&format!("{ARCH_HOME_ACCOUNT}\n{ARCH_LOCAL_ACCOUNT}\n{to}\n")), "kept without its guards: {left}");
        }
        assert_eq!(
            w,
            [format!(
                "/etc/pam.d/system-auth still has `{kept}`, changed since lgp join: when SSSD does not run it can refuse every user but root. Remove it, \
                 and any line that jumps over it, unless this computer uses SSSD without lgp"
            )]
        );
    }
}

/// #101: a systemd-homed user is not in /etc/passwd, so pam_localuser does not skip
/// pam_sss for them: pam_systemd_home does, before it, over both lines. (Arch's own
/// pam_systemd_home line comes after lgp's block.)
#[test]
fn a_systemd_homed_user_skips_pam_sss() {
    let with = with_lines(ARCH_SYSTEM_AUTH, Kind::Sssd).unwrap();
    let account: Vec<Vec<&str>> = with.lines().filter(|l| active(l) && pam_type(l) == Some("account")).map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(account[0], ["-account", "[success=2", "default=ignore]", "pam_systemd_home.so"]);
    assert!(account[1].contains(&"pam_localuser.so") && account[1].contains(&"[success=1") && account[2].contains(&"pam_sss.so"), "{account:?}");
    assert!(!account[3..].iter().any(|l| l.contains(&"pam_sss.so")), "{account:?}");
}

/// #102: a PAM file join edited that is a link at leave (the admin manages it
/// elsewhere now) is not written through or replaced, as join does not: a warning
/// says what to take out. One without lgp's lines is fine.
#[test]
fn leave_does_not_write_through_a_link() {
    for (has_lines, relative) in [(true, true), (true, false), (false, false)] {
        let (_d, sys, _fake) = testing::sys();
        tree(&sys, ETC, &ARCH_FILES);
        let (out, _) = run(&sys, Family::Arch, &[]);
        let login = sys.path("/etc/pam.d/system-login");
        let text = if has_lines { read(&sys, "/etc/pam.d/system-login").unwrap() } else { ARCH_SYSTEM_LOGIN.to_owned() };
        put(&sys, "/etc/admin/system-login", &text);
        std::fs::remove_file(&login).unwrap();
        // The test's root is not /, so an absolute link must name it.
        let to = if relative { "../admin/system-login".into() } else { sys.path("/etc/admin/system-login") };
        std::os::unix::fs::symlink(&to, &login).unwrap();
        let mut w = Vec::new();
        restore(&sys, &out.edited, &mut w);
        assert_eq!(std::fs::read_link(&login).unwrap(), to, "leave replaced the link");
        assert_eq!(read(&sys, "/etc/admin/system-login").unwrap(), text, "leave wrote through the link");
        assert_eq!(read(&sys, "/etc/pam.d/system-auth").unwrap(), ARCH_SYSTEM_AUTH);
        let warning = format!(
            "/etc/pam.d/system-login is now a link to {}, which lgp does not write through: take lgp's lines out of that file yourself \
             (each block follows a `# lgp:` comment)",
            to.display()
        );
        assert_eq!(w, if has_lines { vec![warning] } else { vec![] });
    }

    // A copy of a vendor file that is a link now: not deleted either.
    let (_d, sys, _fake) = testing::sys();
    tree(&sys, "/usr/lib/pam.d", &TUMBLEWEED_FILES);
    let (out, _) = run(&sys, Family::Suse, &[]);
    std::fs::remove_file(sys.path("/etc/pam.d/login")).unwrap();
    std::os::unix::fs::symlink("../../usr/lib/pam.d/login", sys.path("/etc/pam.d/login")).unwrap();
    restore(&sys, &out.edited, &mut Vec::new());
    assert!(std::fs::read_link(sys.path("/etc/pam.d/login")).is_ok(), "leave deleted the link");
}
