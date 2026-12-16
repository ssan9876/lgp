use super::*;
use crate::cse::gpp::{ItemOutcome, Records};
use crate::cse::testing::Harness;
use crate::cse::{CseResult, GpoDir, Identity, Logon};
use crate::sys::testing::install;
use lgp_core::resolve::AppliedGpo;
use std::os::unix::fs::PermissionsExt;

/// Hand-written in the format GPMC writes (User Configuration > Preferences >
/// Windows Settings > Drive Maps > New > Mapped Drive): one line after the
/// declaration, CRLF.
const DRIVES_XML: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Drives clsid=\"{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}\"><Drive clsid=\"{935D1B74-9CB8-4e3c-9914-7DD559B7A417}\" name=\"H:\" status=\"H:\" image=\"2\" changed=\"2026-12-01 09:15:22\" uid=\"{0B7A1D9E-3C4F-4E2A-9B8D-6F1E2A3B4C5D}\" bypassErrors=\"1\" removePolicy=\"1\"><Properties action=\"U\" thisDrive=\"NOCHANGE\" allDrives=\"NOCHANGE\" userName=\"\" path=\"\\\\fs01.corp.example.com\\home\\%LogonUser%\" label=\"\" persistent=\"1\" useLetter=\"1\" letter=\"H\"/></Drive><Drive clsid=\"{935D1B74-9CB8-4e3c-9914-7DD559B7A417}\" name=\"S:\" status=\"S:\" image=\"2\" changed=\"2026-12-01 09:16:40\" uid=\"{6C2D8E4F-1A3B-4C5D-8E9F-0A1B2C3D4E5F}\"><Properties action=\"U\" thisDrive=\"NOCHANGE\" allDrives=\"NOCHANGE\" userName=\"\" path=\"\\\\fs01.corp.example.com\\Shared\\Sales Team\" label=\"Sales Share\" persistent=\"0\" useLetter=\"1\" letter=\"S\"/></Drive></Drives>\r\n";

const HOME_DEVICE: &str = "//fs01.corp.example.com/home/jdoe";
const HOME_MOUNT: &str = "/media/jdoe/H";
const SALES_MOUNT: &str = "/media/jdoe/Sales Share";

fn user() -> UserInfo {
    UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() }
}

fn gpo(h: &mut Harness, xml: &str) {
    let dir = h.dir.path().join("gpo-drives");
    std::fs::create_dir_all(dir.join("User/Preferences/Drives")).unwrap();
    std::fs::write(dir.join("User/Preferences/Drives/Drives.xml"), xml).unwrap();
    h.gpo_dirs = vec![GpoDir { applied: AppliedGpo { guid: "{D1}".into(), name: "Drives".into(), som: "dom".into(), enforced: false, version: 1 }, dir }];
}

/// A harness at jdoe's logon (logind session 3) with a ticket, where mount.cifs
/// and umount update a fake mountinfo: umount takes the topmost mount off its
/// mount point, unless `/busy` exists (then only `umount -l` does).
fn logon() -> Harness {
    let mut h = Harness::new();
    h.target.user = Some(Identity { name: "jdoe".into(), ..Default::default() });
    h.target.logon = Some(Logon { ccache: Some("FILE:/tmp/krb5cc_1500_XyZ".into()), session: Some("3".into()) });
    std::fs::create_dir_all(h.sys.path("/home/jdoe")).unwrap();
    for p in ["mount.cifs", "klist", "setpriv"] {
        install(&h.sys, p);
    }
    h.put("/proc/self/mountinfo", "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n");
    let info = h.sys.path("/proc/self/mountinfo");
    let busy = h.sys.path("/busy");
    let root = h.sys.path("/").display().to_string();
    let root = root.trim_end_matches('/').to_owned();
    for (device, point) in [(HOME_DEVICE, "/media/jdoe/H"), ("//fs01.corp.example.com/Shared/Sales\\040Team", "/media/jdoe/Sales\\040Share")] {
        let i = info.clone();
        h.fake.on_run(&format!("mount.cifs {}", device.replace("\\040", " ")), move || {
            let mut t = std::fs::read_to_string(&i).unwrap();
            t.push_str(&format!("40 22 0:50 / {point} rw,nosuid,nodev,relatime shared:9 - cifs {device} rw,vers=3.1.1,sec=krb5\n"));
            std::fs::write(&i, t).unwrap();
        });
        for lazy in [false, true] {
            let (i, busy) = (info.clone(), busy.clone());
            let cmd = format!("umount {}{root}{}", if lazy { "-l " } else { "" }, point.replace("\\040", " "));
            h.fake.on_run(&cmd, move || {
                if busy.exists() && !lazy {
                    return;
                }
                let t = std::fs::read_to_string(&i).unwrap();
                let mut lines: Vec<&str> = t.lines().collect();
                if let Some(top) = lines.iter().rposition(|l| l.split(' ').nth(4) == Some(point)) {
                    lines.remove(top);
                }
                std::fs::write(&i, lines.iter().map(|l| format!("{l}\n")).collect::<String>()).unwrap();
            });
        }
    }
    h
}

fn run(h: &mut Harness) -> CseResult {
    h.run_with(&DriveMaps, None, Some(&user()))
}

fn mounts_of(h: &Harness) -> Vec<String> {
    h.fake.commands().into_iter().filter(|c| c.starts_with("mount.cifs")).collect()
}

fn link_target(h: &Harness, link: &str) -> Option<String> {
    std::fs::read_link(h.sys.path(link)).ok().map(|p| p.display().to_string())
}

#[test]
fn connects_at_logon_with_the_users_ticket() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    let r = run(&mut h);
    assert_eq!(r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect::<Vec<_>>(), vec![("H:", ItemOutcome::Applied), ("S:", ItemOutcome::Applied)]);
    let root = h.sys.path("/").display().to_string();
    let root = root.trim_end_matches('/');
    let opts = "-o sec=krb5,cruid=1500,uid=1500,gid=1500,file_mode=0600,dir_mode=0700,vers=3,nosuid,nodev";
    assert_eq!(
        mounts_of(&h),
        vec![
            format!("mount.cifs //fs01.corp.example.com/home/jdoe {root}/media/jdoe/H {opts}"),
            format!("mount.cifs //fs01.corp.example.com/Shared/Sales Team {root}/media/jdoe/Sales Share {opts}"),
        ]
    );
    // Mount points belong to the user (0700) under root's folders.
    let mode = |p: &str| std::fs::symlink_metadata(h.sys.path(p)).unwrap().permissions().mode() & 0o7777;
    assert_eq!((mode("/media"), mode("/media/jdoe"), mode(HOME_MOUNT)), (0o755, 0o755, 0o700));
    assert_eq!(link_target(&h, "/home/jdoe/H").as_deref(), Some(HOME_MOUNT));
    assert_eq!(link_target(&h, "/home/jdoe/Sales Share").as_deref(), Some(SALES_MOUNT));
    let runtime = load_runtime(&h.sys, "jdoe");
    assert_eq!(runtime.get(HOME_MOUNT), Some(&Mounted { device: HOME_DEVICE.into(), letter: "H".into(), session: Some("3".into()) }));
    assert_eq!(session_users(&h.sys), vec![("jdoe".to_string(), 1500)]);
    assert!(r.changes.iter().any(|c| c == r"connected \\fs01.corp.example.com\home\jdoe at /media/jdoe/H"), "{:?}", r.changes);

    // The next refresh in the session: both are mounted (mountinfo), nothing is mounted again.
    let r = run(&mut h);
    assert_eq!(mounts_of(&h).len(), 2);
    assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Applied) && r.changes.is_empty(), "{:?} {:?}", r.items, r.changes);
}

#[test]
fn the_mount_gets_the_logon_ccache_and_fixed_options() {
    let h = Harness::new();
    let unc = Unc::parse(r"\\fs01\home\jdoe").unwrap();
    let cmd = mount_cmd(&h.sys, &user(), &unc, HOME_MOUNT, Some("KCM:1500"));
    assert_eq!(cmd.env, vec![("KRB5CCNAME".to_string(), "KCM:1500".to_string())]);
    assert!(cmd.clean_env, "mount.cifs as root reads USER, PASSWD and PASSWD_FILE from its environment");
    assert_eq!(cmd.args[0], "//fs01/home/jdoe");
    assert_eq!(cmd.args[2], "-o");
    assert!(mount_cmd(&h.sys, &user(), &unc, HOME_MOUNT, None).env.is_empty());
    assert!(mount_cmd(&h.sys, &user(), &unc, HOME_MOUNT, Some("FILE:/tmp/x\nPASSWD=y")).env.is_empty());
}

#[test]
fn mount_umount_and_klist_run_with_a_clean_environment() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    h.gpo_dirs.clear();
    run(&mut h);
    for prefix in ["mount.cifs", "setpriv", "umount"] {
        let cmds = h.fake.cmds_of(prefix);
        assert!(!cmds.is_empty() && cmds.iter().all(|c| c.clean_env), "{prefix}");
    }
    for c in h.fake.cmds_of("mount.cifs").iter().chain(&h.fake.cmds_of("setpriv")) {
        assert_eq!(c.env, vec![("KRB5CCNAME".to_string(), "FILE:/tmp/krb5cc_1500_XyZ".to_string())]);
    }
}

#[test]
fn no_ticket_or_no_logon_is_not_connected() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    h.fake.respond("setpriv --reuid=1500 --regid=1500 --clear-groups klist -s", 1, "");
    let r = run(&mut h);
    assert!(mounts_of(&h).is_empty());
    assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped && i.detail.as_deref().unwrap().contains("no Kerberos ticket")), "{:?}", r.items);

    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    h.target.logon = None;
    let r = run(&mut h);
    assert!(mounts_of(&h).is_empty());
    assert!(r.items[0].detail.as_deref().unwrap().contains("when the user logs on"), "{:?}", r.items);
}

#[test]
fn never_mounts_over_files_or_through_foreign_links() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    h.put("/media/jdoe/H/secret.txt", "x");
    std::os::unix::fs::symlink("/etc/shadow", h.sys.path("/home/jdoe/Sales Share")).unwrap();
    let r = run(&mut h);
    assert_eq!(r.items[0].outcome, ItemOutcome::Skipped);
    assert!(r.items[0].detail.as_deref().unwrap().contains("not empty"));
    assert_eq!(mounts_of(&h).len(), 1, "only S: is mounted");
    // The foreign link is left alone.
    assert_eq!(link_target(&h, "/home/jdoe/Sales Share").as_deref(), Some("/etc/shadow"));
    assert!(r.warnings.iter().any(|w| w.contains("already exists (a link to /etc/shadow)")), "{:?}", r.warnings);

    // A /media/<user> others can write to is refused.
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    std::fs::create_dir_all(h.sys.path("/media/jdoe")).unwrap();
    std::fs::set_permissions(h.sys.path("/media/jdoe"), std::fs::Permissions::from_mode(0o777)).unwrap();
    let r = run(&mut h);
    assert!(mounts_of(&h).is_empty());
    assert!(r.items[0].detail.as_deref().unwrap().contains("owned by root"), "{:?}", r.items);

    // A mount lgp did not make is left alone.
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    h.put("/proc/self/mountinfo", "40 22 0:50 / /media/jdoe/H rw - nfs4 nas:/home rw\n");
    let r = run(&mut h);
    assert!(r.items[0].detail.as_deref().unwrap().contains("did not make"), "{:?}", r.items);
}

#[test]
fn unc_paths_are_validated() {
    let ok = Unc::parse(r"\\fs01.corp.example.com\home$\jdoe\docs\").unwrap();
    assert_eq!(ok.device(), "//fs01.corp.example.com/home$/jdoe/docs");
    assert_eq!(Unc::parse(r"\\10.0.0.5\Public").unwrap().device(), "//10.0.0.5/Public");
    for bad in [
        r"\\fs01\home,sec=none",
        "\\\\fs01\\home\nuid=0",
        r"\\fs01\home\..\etc",
        r"\\fs01\..",
        r"\\fs01",
        r"\\fs01\",
        r"\\-o\share",
        r"\\fs01/home\x",
        r"\\fs01\sh:are",
        r"\\fs01\home\a|b",
        r"C:\data",
        r"//fs01/home",
        r"\\fs 01\home",
    ] {
        assert!(Unc::parse(bad).is_err(), "{bad:?}");
    }
    assert!(same_share("//FS01/Home/JDOE/", "//fs01/home/jdoe"));
    assert_eq!(unescape_mount(r"/media/jdoe/Sales\040Share"), SALES_MOUNT);
}

#[test]
fn bad_paths_and_credentials_in_the_gpo() {
    let item = |path: &str, extra: &str| {
        format!(
            "<Drives clsid=\"{{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}}\"><Drive clsid=\"{{935D1B74-9CB8-4e3c-9914-7DD559B7A417}}\" name=\"X:\" uid=\"{{1}}\"><Properties action=\"U\" path=\"{path}\" useLetter=\"1\" letter=\"X\" {extra}/></Drive></Drives>"
        )
    };
    let mut h = logon();
    gpo(&mut h, &item(r"\\fs01\home,uid=0", ""));
    let r = run(&mut h);
    assert!(mounts_of(&h).is_empty());
    assert!(r.items[0].detail.as_deref().unwrap().contains("comma"), "{:?}", r.items);

    gpo(&mut h, &item(r"\\fs01\%HomeShare%", ""));
    let r = run(&mut h);
    assert!(r.items[0].detail.as_deref().unwrap().contains("%HomeShare%"), "{:?}", r.items);

    gpo(&mut h, &item(r"\\fs01.corp.example.com\home\jdoe", r#"userName="CORP\svc" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw""#));
    let r = run(&mut h);
    assert!(r.warnings.iter().any(|w| w.contains("MS14-025")), "{:?}", r.warnings);
    gpo(&mut h, &item(r"\\fs01.corp.example.com\home\jdoe", r#"userName="CORP\svc""#));
    let r = run(&mut h);
    assert!(r.warnings.iter().any(|w| w.contains("has no password")), "{:?}", r.warnings);
    assert!(mounts_of(&h).iter().all(|m| m.contains("sec=krb5,cruid=1500")));
}

#[test]
fn hidden_drives_get_no_link() {
    let mut h = logon();
    gpo(&mut h, &DRIVES_XML.replacen("thisDrive=\"NOCHANGE\"", "thisDrive=\"HIDE\"", 1));
    run(&mut h);
    assert!(h.sys.path(HOME_MOUNT).is_dir());
    assert_eq!(link_target(&h, "/home/jdoe/H"), None);
}

#[test]
fn remove_policy_and_delete_disconnect_and_remove_the_link() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    let st: Records<Record> = h.state.cse_get("gpp-drives").unwrap();
    assert_eq!(st.items.len(), 2);

    // GPO unlinked: H (removePolicy) is disconnected, S (no removePolicy) stays.
    h.gpo_dirs.clear();
    let r = run(&mut h);
    let root = h.sys.path("/").display().to_string();
    assert!(h.fake.ran(&format!("umount {}/media/jdoe/H", root.trim_end_matches('/'))), "{:?}", h.fake.commands());
    assert_eq!(link_target(&h, "/home/jdoe/H"), None);
    assert!(!h.sys.path(HOME_MOUNT).exists(), "the empty mount point is removed");
    assert!(!load_runtime(&h.sys, "jdoe").contains_key(HOME_MOUNT));
    assert_eq!(link_target(&h, "/home/jdoe/Sales Share").as_deref(), Some(SALES_MOUNT), "tattooed");
    assert_eq!(r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect::<Vec<_>>(), vec![("H:", ItemOutcome::Removed)]);

    // A Delete item for S: (by letter: the drive is named after its label) disconnects
    // it and removes its link.
    let delete = "<Drives clsid=\"{8FDDCC1A-0C3C-43cd-A6B4-71A6DF20DA8C}\"><Drive clsid=\"{935D1B74-9CB8-4e3c-9914-7DD559B7A417}\" name=\"S:\" status=\"S:\" image=\"3\" uid=\"{9}\"><Properties action=\"D\" thisDrive=\"NOCHANGE\" allDrives=\"NOCHANGE\" userName=\"\" path=\"\" label=\"\" persistent=\"0\" useLetter=\"1\" letter=\"S\"/></Drive></Drives>";
    gpo(&mut h, delete);
    let r = run(&mut h);
    assert_eq!(r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect::<Vec<_>>(), vec![("S:", ItemOutcome::Applied)]);
    assert_eq!(link_target(&h, "/home/jdoe/Sales Share"), None);
    assert!(mounted(&h.sys, SALES_MOUNT).is_none());
    assert!(load_runtime(&h.sys, "jdoe").is_empty());
}

#[test]
fn session_drives_are_disconnected_busy_ones_detached() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    h.put("/busy", "");
    h.fake.respond("umount /", 32, "");
    assert_eq!(disconnect_session_drives(&h.sys, "jdoe"), 2);
    assert!(h.fake.ran("umount -l "));
    assert!(load_runtime(&h.sys, "jdoe").is_empty());
    assert!(session_users(&h.sys).is_empty());
    assert_eq!(link_target(&h, "/home/jdoe/H").as_deref(), Some(HOME_MOUNT), "the link stays, like a disconnected drive letter");

    // A drive mapped outside a logind session stays (until reboot).
    let mut h = logon();
    h.target.logon = Some(Logon { ccache: None, session: None });
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    assert!(session_users(&h.sys).is_empty());
    assert_eq!(disconnect_session_drives(&h.sys, "jdoe"), 0);
    assert_eq!(load_runtime(&h.sys, "jdoe").len(), 2);
}

#[test]
fn a_mount_stacked_on_the_share_is_unmounted_first() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    // The user mounts something (FUSE) on top of the share.
    let mut t = h.file("/proc/self/mountinfo").unwrap();
    t.push_str("60 40 0:60 / /media/jdoe/H rw,nosuid,nodev - fuse.sshfs me@host:/ rw\n");
    h.put("/proc/self/mountinfo", &t);
    assert_eq!(mounted(&h.sys, HOME_MOUNT).unwrap().fstype, "fuse.sshfs");
    // The next refresh still sees lgp's share under it: nothing is mounted again, nothing refused.
    let r = run(&mut h);
    assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Applied), "{:?}", r.items);
    assert_eq!(mounts_of(&h).len(), 2);

    // Logoff: the FUSE mount, then the share.
    assert_eq!(disconnect_session_drives(&h.sys, "jdoe"), 2);
    let root = h.sys.path("/").display().to_string();
    let home = format!("umount {}/media/jdoe/H", root.trim_end_matches('/'));
    assert_eq!(h.fake.commands().iter().filter(|c| **c == home).count(), 2);
    assert!(mounts_at(&h.sys, HOME_MOUNT).is_empty());

    // An umount that does not take lgp's mount off keeps the record.
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    h.put("/busy", "");
    h.fake.respond("umount /", 32, "");
    h.gpo_dirs.clear();
    let r = run(&mut h);
    assert_eq!(r.items[0].outcome, ItemOutcome::Failed, "{:?}", r.items);
    assert!(load_runtime(&h.sys, "jdoe").contains_key(HOME_MOUNT), "lgp's mount is still there: so is its record");
}

#[test]
fn leave_disconnects_everything_and_removes_the_links() {
    let mut h = logon();
    gpo(&mut h, DRIVES_XML);
    run(&mut h);
    let st: Records<Record> = h.state.cse_get("gpp-drives").unwrap();
    let records: Vec<Record> = st.items.into_values().map(|r| r.record).collect();
    let (done, failed) = leave(&h.sys, &user(), &records);
    assert!(failed.is_empty(), "{failed:?}");
    assert_eq!(done.len(), 4, "{done:?}");
    assert!(load_runtime(&h.sys, "jdoe").is_empty());
    assert_eq!(link_target(&h, "/home/jdoe/H"), None);
    assert_eq!(link_target(&h, "/home/jdoe/Sales Share"), None, "tattooed too");
    assert_eq!(runtime_users(&h.sys), Vec::<String>::new());
}

#[test]
fn folder_names() {
    let item = |label: &str, letter: &str, use_letter: &str| {
        let xml = format!(
            "<Drives><Drive name=\"x\" uid=\"{{1}}\"><Properties action=\"U\" path=\"\\\\fs01\\data\" label=\"{label}\" useLetter=\"{use_letter}\" letter=\"{letter}\"/></Drive></Drives>"
        );
        lgp_core::gpp::parse_str(&xml).unwrap().items.remove(0)
    };
    let name = |label: &str, letter: &str, use_letter: &str| drive_name(&item(label, letter, use_letter), Some(r"\\fs01\data"));
    assert_eq!(name("Home Drive", "H", "1").as_deref(), Some("Home Drive"));
    assert_eq!(name("", "h", "1").as_deref(), Some("H"));
    assert_eq!(name("", "E", "0").as_deref(), Some("data"), "first available letter: the share names it");
    assert_eq!(name("../../etc", "H", "1").as_deref(), Some("_.._etc"));
    assert_eq!(name("..", "", "1").as_deref(), Some("data"));
    assert!(check_user_name("../root").is_err() && check_user_name("jdoe@corp.example.com").is_ok());
}
