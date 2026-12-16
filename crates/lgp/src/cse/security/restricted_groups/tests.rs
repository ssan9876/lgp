//! Restricted Groups through the FakeRunner. `gpasswd` edits the fake `/etc/group`
//! as the real one would, so refreshes follow each other as on a computer.

use super::*;
use crate::cse::gpp::local_users_groups::{sudo_file, LocalUsersGroups, GROUP_CLSID};
use crate::cse::security::SecuritySettings;
use crate::cse::testing::Harness;
use crate::cse::{CseResult, CseStatus, GpoDir, Target as CseTarget};
use crate::distro::Distro;
use crate::source::Directory;
use crate::sys::testing::install;
use lgp_core::resolve::AppliedGpo;

const DOM: &str = "S-1-5-21-2715873290-3398765432-1234567890";
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      admin:x:1000:1000:Admin,,,:/home/admin:/bin/bash\n\
                      alice:x:1001:1001:Alice:/home/alice:/bin/bash\n\
                      bob:x:1002:1002:Bob:/home/bob:/bin/bash\n\
                      nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
const GROUP: &str = "root:x:0:\nsudo:x:27:admin,alice\nusers:x:100:alice,bob\nadmin:x:1000:\nalice:x:1001:\nbob:x:1002:\ndevs:x:1005:bob\n";
const FIXTURE: &[u8] = include_bytes!("../../../../../lgp-core/tests/fixtures/inf/GptTmpl-restricted-groups.inf");

/// The domain: Linux Admins (-1104), jdoe (-1105), asmith (-1106), mlee (-1107), LGP Ops (-1110).
struct Dir;
impl Directory for Dir {
    fn group_dn(&self, _: &str) -> anyhow::Result<Option<String>> {
        Ok(None)
    }
    fn sid_name(&self, sid: &str) -> anyhow::Result<Option<String>> {
        let name = match sid.rsplit('-').next().unwrap() {
            "1104" => "Linux Admins",
            "1105" => "jdoe",
            "1106" => "asmith",
            "1107" => "mlee",
            "1110" => "LGP Ops",
            _ => return Ok(None),
        };
        Ok(Some(name.into()))
    }
}

/// A joined computer: local admin and alice in the administrators group, sudo installed.
fn lab(family: &str) -> Harness {
    let mut h = Harness::new();
    let admins = if family == "rocky" {
        h.distro = Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"");
        GROUP.replace("sudo:x:27:", "wheel:x:10:")
    } else {
        GROUP.to_owned()
    };
    h.put("/etc/passwd", PASSWD);
    h.put("/etc/group", &admins);
    h.put("/etc/shadow", "root:*:20000:0:99999:7:::\nadmin:$y$x:20000:0:99999:7:::\nalice:$y$x:20000:0:99999:7:::\n");
    h.put("/etc/login.defs", "UID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\n");
    h.put("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    h.put("/etc/shells", "# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n");
    install(&h.sys, "sudo");
    install(&h.sys, "visudo");
    let user = |n: &str, uid: u32| format!("{n}:*:{uid}:1668600513::/home/{n}:/bin/bash\n");
    for (q, a) in [
        ("getent passwd jdoe", user("jdoe", 1668601105)),
        ("getent passwd CORP\\jdoe", user("jdoe", 1668601105)),
        ("getent passwd asmith", user("asmith", 1668601106)),
        ("getent passwd CORP\\asmith", user("asmith", 1668601106)),
        ("getent passwd mlee", user("mlee", 1668601107)),
        ("getent group Linux Admins", "linux admins:*:1668601104:jdoe\n".into()),
        ("getent group CORP\\Linux Admins", "linux admins:*:1668601104:jdoe\n".into()),
        ("getent group LGP Ops", "lgp ops:*:1668601110:\n".into()),
        ("getent group devs", "devs:x:1005:bob\n".into()),
        ("getent passwd admin", "admin:x:1000:1000::/home/admin:/bin/bash\n".into()),
        ("getent passwd alice", "alice:x:1001:1001::/home/alice:/bin/bash\n".into()),
        ("getent passwd bob", "bob:x:1002:1002::/home/bob:/bin/bash\n".into()),
        ("getent passwd daemon", "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n".into()),
        ("getent passwd root", "root:x:0:0::/root:/bin/bash\n".into()),
    ] {
        h.fake.respond(q, 0, &a);
    }
    live_gpasswd(&h);
    h
}

/// `gpasswd -a/-d user group` edits the fake `/etc/group`.
fn live_gpasswd(h: &Harness) {
    let (fake, path) = (h.fake.clone(), h.sys.path("/etc/group"));
    h.fake.on_run("gpasswd ", move || {
        let cmd = fake.log.lock().unwrap().last().cloned().unwrap();
        let parts: Vec<&str> = cmd.split(' ').collect();
        let (op, user, group) = (parts[1], parts[2], parts[3]);
        let text = std::fs::read_to_string(&path).unwrap();
        let out: String = text
            .lines()
            .map(|l| {
                let mut f: Vec<String> = l.split(':').map(str::to_owned).collect();
                if f[0] == group {
                    let mut m: Vec<String> = f[3].split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect();
                    if op == "-a" && !m.iter().any(|x| x == user) {
                        m.push(user.to_owned());
                    }
                    if op == "-d" {
                        m.retain(|x| x != user);
                    }
                    f[3] = m.join(",");
                }
                f.join(":") + "\n"
            })
            .collect();
        std::fs::write(&path, out).unwrap();
    });
}

fn gpo_dir(h: &mut Harness, name: &str) -> std::path::PathBuf {
    let dir = h.dir.path().join(format!("gpo-{name}"));
    let guid = format!("{{{}}}", name.to_ascii_uppercase().replace(' ', "-"));
    if !h.gpo_dirs.iter().any(|g| g.applied.guid == guid) {
        h.gpo_dirs.push(GpoDir { applied: AppliedGpo { guid, name: name.into(), som: "OU=Linux".into(), enforced: false, version: 1 }, dir: dir.clone() });
    }
    dir
}

/// A GPO whose security template is `bytes`.
fn gpo_bytes(h: &mut Harness, name: &str, bytes: &[u8]) {
    let sec = gpo_dir(h, name).join("Machine/Microsoft/Windows NT/SecEdit");
    std::fs::create_dir_all(&sec).unwrap();
    std::fs::write(sec.join("GptTmpl.inf"), bytes).unwrap();
}

/// A GPO with these `[Group Membership]` lines, written as GPMC does (UTF-16LE with a BOM, CRLF).
fn gpo(h: &mut Harness, name: &str, lines: &str) {
    let text = format!("[Unicode]\nUnicode=yes\n[Group Membership]\n{lines}[Version]\nsignature=\"$CHICAGO$\"\nRevision=1\n").replace('\n', "\r\n");
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    gpo_bytes(h, name, &bytes);
}

/// A GPO with Local Users and Groups preference items.
fn prefs(h: &mut Harness, name: &str, items: &str) {
    let dir = gpo_dir(h, name).join("Machine/Preferences/Groups");
    std::fs::create_dir_all(&dir).unwrap();
    let xml = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Groups clsid=\"{{3125E937-EB16-4b4c-9934-544FC6D24D26}}\">{items}</Groups>");
    std::fs::write(dir.join("Groups.xml"), xml).unwrap();
}

fn pref_group(uid: &str, action: &str, props: &str, members: &str) -> String {
    format!(
        r#"<Group clsid="{GROUP_CLSID}" name="g{uid}" image="2" changed="2026-12-01 10:00:00" uid="{{{uid}}}" removePolicy="1"><Properties action="{action}" {props}><Members>{members}</Members></Properties></Group>"#
    )
}

const ADMINS: &str = r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)""#;

fn unlink(h: &mut Harness, name: &str) {
    let guid = format!("{{{}}}", name.to_ascii_uppercase().replace(' ', "-"));
    h.gpo_dirs.retain(|g| g.applied.guid != guid);
}

fn run(h: &mut Harness) -> CseResult {
    h.fake.log.lock().unwrap().clear();
    let r = h.run_with(&SecuritySettings, Some(&Dir), None);
    assert_ne!(r.status, CseStatus::Error, "{:?} {:?}", r.detail, r.items);
    r
}

fn run_prefs(h: &mut Harness) -> CseResult {
    h.fake.log.lock().unwrap().clear();
    let r = h.run(&LocalUsersGroups);
    assert_ne!(r.status, CseStatus::Error, "{:?} {:?}", r.detail, r.items);
    r
}

/// The membership commands, in order.
fn changes(h: &Harness) -> Vec<String> {
    h.fake.commands().into_iter().filter(|c| c.starts_with("gpasswd") || c.starts_with("visudo")).map(|c| c.split(" -f ").next().unwrap().to_owned()).collect()
}

fn members(h: &Harness, group: &str) -> Vec<String> {
    local_group(&h.sys, group).unwrap().members
}

fn item<'a>(r: &'a CseResult, name: &str) -> &'a ItemResult {
    r.items.iter().find(|i| i.kind == KIND && i.name == name).unwrap_or_else(|| panic!("no item {name}: {:#?}", r.items))
}

fn state(h: &Harness) -> RgState {
    let st: SecState = h.state.cse_get(ID).unwrap();
    st.restricted
}

fn entry(name: &str, uid: u32, local: bool, line: &str) -> Entry {
    Entry { name: name.into(), uid: Some(uid), local, line: line.into() }
}

fn names(v: &[Entry]) -> Vec<&str> {
    v.iter().map(|e| e.name.as_str()).collect()
}

fn sudo(prefs: &[&str], restricted: &[&str], exclusive: bool) -> AdminSudo {
    let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect();
    AdminSudo { prefs: v(prefs), restricted: v(restricted), exclusive }
}

/// The groups that have the administrators' sudo rights.
fn sudo_groups(h: &Harness) -> Vec<String> {
    AdminSudo::read(&h.sys).effective().into_iter().cloned().collect()
}

#[test]
fn gpmc_fixture_sets_members_exactly_and_unlinking_puts_everything_back() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        let mut h = lab(family);
        let before = h.file("/etc/group").unwrap();
        gpo_bytes(&mut h, "Linux Admins", FIXTURE);
        let r = run(&mut h);
        // Groups in name order; Administrators: additions, the sudo rights, then removals.
        let admins = vec![format!("gpasswd -a jdoe {admin}"), "visudo -c -q".into(), format!("gpasswd -d alice {admin}")];
        let users = vec!["gpasswd -d alice users".to_owned(), "gpasswd -d bob users".into()];
        let mut want = vec!["gpasswd -a asmith devs".to_owned(), "gpasswd -a mlee devs".into(), "gpasswd -d bob devs".into()];
        if admin == "sudo" {
            want.extend(admins.into_iter().chain(users));
        } else {
            want.extend(users.into_iter().chain(admins));
        }
        assert_eq!(changes(&h), want, "{family}");
        assert_eq!(members(&h, admin), ["admin", "jdoe"]);
        let sudoers = h.file(ADMIN_SUDOERS).unwrap();
        assert!(
            sudoers.ends_with(
                "# Security Settings > Restricted Groups, which sets the members of the administrators group:\n%lgp\\ ops ALL=(ALL:ALL) ALL\n%linux\\ admins ALL=(ALL:ALL) ALL\n"
            ),
            "{sudoers}"
        );
        assert_eq!(AdminSudo::read(&h.sys), AdminSudo { prefs: vec![], restricted: vec!["lgp ops".into(), "linux admins".into()], exclusive: true });

        let a = item(&r, &format!("Administrators ({admin})"));
        assert_eq!((a.gpo.as_str(), a.outcome), ("Linux Admins", ItemOutcome::Applied));
        let d = a.detail.as_deref().unwrap();
        assert!(d.starts_with("members set by GPO Linux Admins: admin, jdoe, group linux admins (sudo rights)"), "{d}");
        assert!(d.contains("added by \"This group is a member of\": group lgp ops (sudo rights)") && d.contains("added jdoe; removed alice"), "{d}");
        assert_eq!(item(&r, "Users (users)").detail.as_deref(), Some("members set by GPO Linux Admins: none; removed alice, bob"));
        // The domain group's empty "Members" line, written next to its "Member of": no warning.
        let dg = item(&r, "LGP Ops__Members");
        assert_eq!((dg.outcome, dg.detail.as_deref()), (ItemOutcome::Skipped, Some("a domain group: its members are managed in Active Directory")));
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        let st = state(&h);
        let devs = &st.groups["devs"];
        assert_eq!(devs.added, [entry("asmith", 1668601106, false, "CORP\\asmith"), entry("mlee", 1668601107, false, &format!("*{DOM}-1107"))]);
        assert_eq!(devs.removed, [entry("bob", 1002, true, "")]);
        assert_eq!(st.groups[admin].exact.as_deref(), Some("Linux Admins"));

        // Refreshed again: nothing to do.
        let r = run(&mut h);
        assert!(changes(&h).is_empty(), "{family}: {:?}", changes(&h));
        assert!(r.changes.is_empty(), "{:?}", r.changes);

        // Unlinked: the members lgp removed come back, the ones it added go, its sudo part goes.
        unlink(&mut h, "Linux Admins");
        let r = run(&mut h);
        let admins = vec![format!("gpasswd -a alice {admin}"), format!("gpasswd -d jdoe {admin}")];
        let users = vec!["gpasswd -a alice users".to_owned(), "gpasswd -a bob users".into()];
        let mut want = vec!["gpasswd -a bob devs".to_owned(), "gpasswd -d asmith devs".into(), "gpasswd -d mlee devs".into()];
        if admin == "sudo" {
            want.extend(admins.into_iter().chain(users));
        } else {
            want.extend(users.into_iter().chain(admins));
        }
        assert_eq!(changes(&h), want, "{family}");
        assert_eq!(h.file("/etc/group").unwrap(), before);
        assert!(h.file(ADMIN_SUDOERS).is_none());
        assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Removed), "{:?}", r.items);
        assert_eq!(item(&r, admin).gpo, "Linux Admins");
        assert!(!h.state.cse.contains_key(ID), "{:?}", h.state.cse.get(ID));
    }
}

#[test]
fn the_gpo_with_precedence_sets_the_whole_list_and_member_of_adds_up() {
    let mut h = lab("ubuntu");
    // Later in the list = higher precedence. A SID in one, the name in the other: one group.
    gpo(&mut h, "Low", &format!("*S-1-5-32-544__Members = bob, alice\n*{DOM}-1105__Memberof = devs\n"));
    gpo(&mut h, "High", &format!("BUILTIN\\Administrators__Members = admin\n*{DOM}-1106__Memberof = devs, Administrators\n"));
    let r = run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a asmith devs", "gpasswd -a jdoe devs", "gpasswd -a asmith sudo", "gpasswd -d alice sudo"]);
    assert_eq!(members(&h, "devs"), ["bob", "asmith", "jdoe"], "Member of removes nothing");
    let low = item(&r, "*S-1-5-32-544__Members");
    assert_eq!((low.gpo.as_str(), low.outcome), ("Low", ItemOutcome::Skipped));
    assert_eq!(low.detail.as_deref(), Some("overridden by GPO High, which has precedence: its list wins as a whole"));
    let a = item(&r, "Administrators (sudo)");
    assert_eq!(a.gpo, "High");
    let devs = item(&r, "devs");
    assert_eq!((devs.gpo.as_str(), devs.outcome), ("Low, High", ItemOutcome::Applied));
    assert_eq!(state(&h).groups["devs"].memberof, ["asmith", "jdoe"]);
}

#[test]
fn rail_the_last_local_administrator_who_can_log_in_is_kept() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        for lines in [format!("*S-1-5-32-544__Members = *{DOM}-1104\n"), "*S-1-5-32-544__Members =\n".to_owned()] {
            let mut h = lab(family);
            h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,alice", ":admin,alice,jdoe"));
            gpo(&mut h, "Admins", &lines);
            let r = run(&mut h);
            let cmds = changes(&h);
            assert!(cmds.contains(&format!("gpasswd -d alice {admin}")) && cmds.contains(&format!("gpasswd -d jdoe {admin}")), "{family}: {cmds:?}");
            assert!(!cmds.contains(&format!("gpasswd -d admin {admin}")), "{family}: {cmds:?}");
            assert_eq!(members(&h, admin), ["admin"]);
            assert!(r.warnings.iter().any(|w| w == &format!("group {admin}: kept admin: last local administrator")), "{:?}", r.warnings);
            assert!(item(&r, &format!("Administrators ({admin})")).detail.as_deref().unwrap().contains("kept admin (last local administrator)"));
            // The next refresh keeps it again: no flapping.
            run(&mut h);
            assert!(changes(&h).is_empty(), "{:?}", changes(&h));
        }
    }

    // admin cannot log in (no shell; then expired): alice, who can, is the one kept.
    for (passwd, shadow) in [
        (PASSWD.replace("/home/admin:/bin/bash", "/home/admin:/usr/sbin/nologin"), None),
        (PASSWD.to_owned(), Some("admin:$y$x:20000:0:99999:7::1:\nalice:$y$x:20000:0:99999:7:::\n")),
    ] {
        let mut h = lab("ubuntu");
        h.put("/etc/passwd", &passwd);
        if let Some(s) = shadow {
            h.put("/etc/shadow", s);
        }
        gpo(&mut h, "Admins", "*S-1-5-32-544__Members =\n");
        let r = run(&mut h);
        assert_eq!(changes(&h), ["gpasswd -d admin sudo"]);
        assert!(r.warnings.iter().any(|w| w == "group sudo: kept alice: last local administrator"), "{:?}", r.warnings);
    }

    // A local administrator in the list is enough: the others go.
    let mut h = lab("ubuntu");
    gpo(&mut h, "Admins", &format!("*S-1-5-32-544__Members = *{DOM}-1104, alice\n"));
    let r = run(&mut h);
    assert_eq!(changes(&h), ["visudo -c -q", "gpasswd -d admin sudo"]);
    assert!(!r.warnings.iter().any(|w| w.contains("last local administrator")), "{:?}", r.warnings);
}

#[test]
fn rail_root_system_accounts_and_primary_groups() {
    let mut h = lab("ubuntu");
    h.put("/etc/group", &GROUP.replace("sudo:x:27:admin,alice", "sudo:x:27:root,daemon,admin,alice").replace("alice:x:1001:", "alice:x:1001:alice,bob"));
    gpo(&mut h, "G", "*S-1-5-32-544__Members = admin\nalice__Members = bob\ndevs__Members = daemon, root, bob\n");
    let r = run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -d alice sudo"]);
    assert_eq!(members(&h, "sudo"), ["root", "daemon", "admin"]);
    assert_eq!(members(&h, "alice"), ["alice", "bob"]);
    assert_eq!(members(&h, "devs"), ["bob"]);
    let d = item(&r, "Administrators (sudo)").detail.clone().unwrap();
    assert!(d.contains("kept root (root is never removed), daemon (a system account (never changed))"), "{d}");
    assert!(item(&r, "alice").detail.as_deref().unwrap().contains("kept alice (alice is the primary group of alice)"), "{:?}", r.items);
    let d = item(&r, "devs").detail.clone().unwrap();
    assert!(d.contains("daemon not added: a system account") && d.contains("root not added: a system account"), "{d}");
    // Stable.
    run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
}

#[test]
fn rail_the_administrators_group_is_never_emptied() {
    // Only a domain user is an administrator: an empty list would leave nobody.
    let mut h = lab("ubuntu");
    h.put("/etc/group", &GROUP.replace("sudo:x:27:admin,alice", "sudo:x:27:jdoe"));
    gpo(&mut h, "G", "*S-1-5-32-544__Members =\n");
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(r.warnings.iter().any(|w| w.contains("refused to remove every member of the administrators group")), "{:?}", r.warnings);

    // The preference's sudo group would count, but the empty list takes it out
    // too: both stay.
    h.put(ADMIN_SUDOERS, &sudo_file(&["linux admins".into()], &[]));
    run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert_eq!(AdminSudo::read(&h.sys).prefs, ["linux admins"]);
}

#[test]
fn a_member_that_cannot_be_resolved_holds_back_removals_only() {
    // A SID the domain does not know: skipped with a warning (not a hold), the rest applies.
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", &format!("devs__Members = *{DOM}-1199, CORP\\asmith\n"));
    let r = run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a asmith devs", "gpasswd -d bob devs"]);
    let devs = item(&r, "devs");
    assert_eq!(devs.outcome, ItemOutcome::Applied);
    assert!(devs.detail.as_deref().unwrap().contains("no account with this SID; skipped"), "{devs:?}");
    assert!(r.warnings.iter().any(|w| w.contains("no account with this SID")), "{:?}", r.warnings);

    // A name NSS does not find now (SSSD down): what is resolved is added, nothing is
    // removed, and what lgp added for a line that is gone still goes.
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", &format!("devs__Members = bob, *{DOM}-1107\n"));
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a mlee devs"]);
    h.put("/etc/group", &h.file("/etc/group").unwrap().replace("devs:x:1005:bob,mlee", "devs:x:1005:bob,mlee,alice"));
    gpo(&mut h, "G", "devs__Members = bob, CORP\\asmith, CORP\\ghost\n");
    let r = run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a asmith devs", "gpasswd -d mlee devs"], "alice is not removed while ghost is unresolved");
    let devs = item(&r, "devs");
    assert_eq!(devs.outcome, ItemOutcome::Skipped);
    assert!(devs.detail.as_deref().unwrap().contains("not fully applied: CORP\\ghost: not found by NSS"), "{devs:?}");
    assert!(r.warnings.iter().any(|w| w.contains("group devs: not fully applied")), "{:?}", r.warnings);
    // Resolved: alice goes.
    h.fake.respond("getent passwd CORP\\ghost", 0, "ghost:*:1668601120:1668600513::/home/ghost:/bin/bash\n");
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a ghost devs", "gpasswd -d alice devs"]);

    // Offline, where no SID can be named: an administrator added, none removed.
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", &format!("*S-1-5-32-544__Members = *{DOM}-1105\n"));
    h.fake.log.lock().unwrap().clear();
    let r = h.run(&SecuritySettings);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(item(&r, "Administrators (sudo)").detail.as_deref().unwrap().contains("offline"), "{:?}", r.items);
    // Applied once it can be resolved.
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a jdoe sudo", "gpasswd -d alice sudo"]);

    // A well-known principal never has a Linux counterpart: skipped, the rest applies.
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", "devs__Members = *S-1-5-11, alice\n");
    let r = run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a alice devs", "gpasswd -d bob devs"]);
    assert!(r.warnings.iter().any(|w| w.contains("S-1-5-11 has no Linux counterpart")), "{:?}", r.warnings);
}

#[test]
fn groups_lgp_cannot_change_are_reported() {
    let mut h = lab("ubuntu");
    gpo(
        &mut h,
        "G",
        &format!(
            "*{DOM}-1104__Members = jdoe\n*S-1-5-32-555__Members = bob\nghosts__Members = bob\n*{DOM}-1106__Memberof = *{DOM}-1104\nLGP Ops__Memberof = devs\n*{DOM}-1199__Members = bob\n"
        ),
    );
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    let detail = |name: &str| item(&r, name).detail.clone().unwrap();
    // A domain group's line is named by the domain; one it cannot name shows the SID.
    assert_eq!(detail("Linux Admins__Members"), "lgp cannot change the members of a domain group");
    assert_eq!(detail(&format!("{DOM}-1199__Members")), "lgp cannot change the members of a domain group");
    assert_eq!(detail("*S-1-5-32-555__Members"), "built-in group S-1-5-32-555 has no Linux counterpart");
    assert_eq!(detail("ghosts__Members"), "there is no group ghosts on this computer");
    assert!(detail("asmith__Memberof").contains("lgp cannot change the members of a domain group"));
    assert!(detail("devs").contains("LGP Ops (lgp ops) is a group, and Linux groups cannot contain groups"), "{:?}", r.items);
    assert_eq!(r.warnings.len(), 6, "{:?}", r.warnings);
}

#[test]
fn a_local_group_in_administrators_gets_sudo_rights() {
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", "devs__Memberof = *S-1-5-32-544\n");
    run(&mut h);
    assert_eq!(AdminSudo::read(&h.sys).restricted, ["devs"]);
    assert_eq!(changes(&h), ["visudo -c -q"]);
    unlink(&mut h, "G");
    run(&mut h);
    assert!(h.file(ADMIN_SUDOERS).is_none());
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn visudo_rejecting_the_sudo_rights_removes_nobody() {
    let mut h = lab("ubuntu");
    h.fake.respond("visudo", 1, "parse error");
    gpo(&mut h, "G", &format!("*S-1-5-32-544__Members = admin, *{DOM}-1104\n"));
    h.fake.log.lock().unwrap().clear();
    let r = h.run_with(&SecuritySettings, Some(&Dir), None);
    assert_eq!(r.status, CseStatus::Error);
    assert_eq!(changes(&h), ["visudo -c -q"]);
    assert_eq!(members(&h, "sudo"), ["admin", "alice"]);
    assert!(h.file(ADMIN_SUDOERS).is_none());
    let a = item(&r, "Administrators (sudo)");
    assert_eq!(a.outcome, ItemOutcome::Failed);
    assert!(a.detail.as_deref().unwrap().contains("visudo rejected"), "{a:?}");
}

#[test]
fn the_preference_is_overridden_for_a_group_set_with_members_and_they_never_fight() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        let mut h = lab(family);
        prefs(&mut h, "Prefs", &pref_group("1", "U", ADMINS, r#"<Member name="CORP\asmith" action="ADD" sid=""/>"#));
        gpo(&mut h, "RG", "*S-1-5-32-544__Members = admin, CORP\\jdoe\n");
        for round in 0..2 {
            let p = run_prefs(&mut h);
            assert!(changes(&h).is_empty(), "{family} {round}: {:?}", changes(&h));
            let i = &p.items[0];
            assert_eq!(i.outcome, ItemOutcome::Skipped);
            assert_eq!(
                i.detail.as_deref(),
                Some(format!("overridden by Restricted Groups (Security Settings, GPO RG), which sets the members of group {admin}").as_str())
            );
            run(&mut h);
            if round == 0 {
                assert_eq!(changes(&h), [format!("gpasswd -a jdoe {admin}"), format!("gpasswd -d alice {admin}")]);
            } else {
                assert!(changes(&h).is_empty(), "{family}: no fight: {:?}", changes(&h));
            }
        }

        // Restricted Groups unlinked: the preference applies again, and Restricted
        // Groups puts back what it changed.
        unlink(&mut h, "RG");
        run_prefs(&mut h);
        assert_eq!(changes(&h), [format!("gpasswd -a asmith {admin}")]);
        run(&mut h);
        assert_eq!(changes(&h), [format!("gpasswd -a alice {admin}"), format!("gpasswd -d jdoe {admin}")]);
        assert_eq!(members(&h, admin), ["admin", "asmith", "alice"]);
    }
}

#[test]
fn a_member_added_by_member_of_is_never_removed_by_the_preference() {
    let mut h = lab("ubuntu");
    // Replace: the members of devs become exactly jdoe.
    prefs(&mut h, "Prefs", &pref_group("1", "R", r#"groupName="devs""#, r#"<Member name="CORP\jdoe" action="ADD" sid=""/>"#));
    gpo(&mut h, "RG", &format!("*{DOM}-1106__Memberof = devs\n"));
    run_prefs(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a jdoe devs", "gpasswd -d bob devs"]);
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a asmith devs"]);
    for _ in 0..2 {
        let p = run_prefs(&mut h);
        assert!(changes(&h).is_empty(), "{:?}", changes(&h));
        assert!(p.warnings.iter().any(|w| w == "asmith stays in group devs: Restricted Groups (Security Settings) adds it"), "{:?}", p.warnings);
        run(&mut h);
        assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    }
}

#[test]
fn the_sudo_file_has_one_part_each_and_each_reverts_alone() {
    let mut h = lab("ubuntu");
    prefs(&mut h, "Prefs", &pref_group("1", "U", ADMINS, r#"<Member name="CORP\Linux Admins" action="ADD" sid=""/>"#));
    gpo(&mut h, "RG", &format!("*{DOM}-1110__Memberof = *S-1-5-32-544\n*{DOM}-1110__Members =\n"));
    run_prefs(&mut h);
    run(&mut h);
    assert_eq!(AdminSudo::read(&h.sys), sudo(&["linux admins"], &["lgp ops"], false));
    let f = h.file(ADMIN_SUDOERS).unwrap();
    assert!(
        f.ends_with(
            "# Group Policy Preferences > Local Users and Groups:\n%linux\\ admins ALL=(ALL:ALL) ALL\n\
             # Security Settings > Restricted Groups:\n%lgp\\ ops ALL=(ALL:ALL) ALL\n"
        ),
        "{f}"
    );
    // Both refreshed again: nothing written.
    run_prefs(&mut h);
    run(&mut h);
    assert!(!h.fake.ran("visudo"));

    // Restricted Groups goes: its part goes, the preference's stays.
    unlink(&mut h, "RG");
    run_prefs(&mut h);
    run(&mut h);
    assert_eq!(AdminSudo::read(&h.sys), sudo(&["linux admins"], &[], false));

    // Back, then the preference goes: the other way round.
    gpo(&mut h, "RG", &format!("*{DOM}-1110__Memberof = *S-1-5-32-544\n"));
    run(&mut h);
    unlink(&mut h, "Prefs");
    run_prefs(&mut h);
    assert_eq!(AdminSudo::read(&h.sys), sudo(&[], &["lgp ops"], false));
    unlink(&mut h, "RG");
    run(&mut h);
    assert!(h.file(ADMIN_SUDOERS).is_none());
}

#[test]
fn members_of_administrators_leave_the_preferences_sudo_groups_out_without_touching_their_part() {
    let mut h = lab("ubuntu");
    h.put(ADMIN_SUDOERS, &sudo_file(&["linux admins".into(), "lgp ops".into()], &[]));
    gpo(&mut h, "RG", &format!("*S-1-5-32-544__Members = admin, alice, *{DOM}-1110\n"));
    let r = run(&mut h);
    // The preferences' part is kept whole; the group the list leaves out is commented out.
    assert_eq!(AdminSudo::read(&h.sys), sudo(&["linux admins", "lgp ops"], &["lgp ops"], true));
    assert_eq!(sudo_groups(&h), ["lgp ops"]);
    let f = h.file(ADMIN_SUDOERS).unwrap();
    assert!(f.contains("\n# overridden by Restricted Groups: %linux\\ admins ALL=(ALL:ALL) ALL\n%lgp\\ ops ALL=(ALL:ALL) ALL\n"), "{f}");
    assert!(item(&r, "Administrators (sudo)").detail.as_deref().unwrap().contains("sudo rights taken from group linux admins"), "{:?}", r.items);
    run(&mut h);
    assert!(!h.fake.ran("visudo"), "stable");
    unlink(&mut h, "RG");
    run(&mut h);
    assert_eq!(AdminSudo::read(&h.sys), sudo(&["linux admins", "lgp ops"], &[], false));
    assert!(!h.state.cse.contains_key(ID));
}

/// A preference item that gives a domain group sudo rights, and a Restricted Groups
/// list for Administrators that leaves it out: the three ways out of it.
fn both_set_the_administrators(family: &str) -> Harness {
    let mut h = lab(family);
    prefs(&mut h, "Prefs", &pref_group("1", "U", ADMINS, r#"<Member name="CORP\Linux Admins" action="ADD" sid=""/>"#));
    run_prefs(&mut h);
    assert_eq!(sudo_groups(&h), ["linux admins"]);
    gpo(&mut h, "RG", "*S-1-5-32-544__Members = admin, alice\n");
    for _ in 0..2 {
        run_prefs(&mut h);
        run(&mut h);
        assert_eq!(AdminSudo::read(&h.sys), sudo(&["linux admins"], &[], true), "{family}");
        assert!(sudo_groups(&h).is_empty(), "{family}");
    }
    h
}

#[test]
fn a_group_never_keeps_sudo_rights_once_both_extensions_are_gone() {
    for family in ["ubuntu", "rocky"] {
        // Both unlinked in the same refresh.
        let mut h = both_set_the_administrators(family);
        unlink(&mut h, "Prefs");
        unlink(&mut h, "RG");
        run_prefs(&mut h);
        run(&mut h);
        assert!(h.file(ADMIN_SUDOERS).is_none(), "{family}: {:?}", h.file(ADMIN_SUDOERS));

        // The preference unlinked first: its part goes at once (the members wait),
        // then Restricted Groups'.
        let mut h = both_set_the_administrators(family);
        unlink(&mut h, "Prefs");
        run_prefs(&mut h);
        run(&mut h);
        assert_eq!(AdminSudo::read(&h.sys), sudo(&[], &[], false), "{family}");
        unlink(&mut h, "RG");
        run_prefs(&mut h);
        run(&mut h);
        assert!(h.file(ADMIN_SUDOERS).is_none(), "{family}");
        assert!(sudo_groups(&h).is_empty());

        // Restricted Groups unlinked first: the preference's group has its rights back.
        let mut h = both_set_the_administrators(family);
        unlink(&mut h, "RG");
        run_prefs(&mut h);
        run(&mut h);
        assert_eq!(AdminSudo::read(&h.sys), sudo(&["linux admins"], &[], false), "{family}");
        unlink(&mut h, "Prefs");
        run_prefs(&mut h);
        run(&mut h);
        assert!(h.file(ADMIN_SUDOERS).is_none(), "{family}");

        // lgp leave.
        let mut h = both_set_the_administrators(family);
        h.gpo_dirs.clear();
        h.target = CseTarget { leaving: true, ..Default::default() };
        h.run(&LocalUsersGroups);
        h.run(&SecuritySettings);
        assert!(h.file(ADMIN_SUDOERS).is_none(), "{family}: {:?}", h.file(ADMIN_SUDOERS));
        assert_eq!(h.file("/etc/group").unwrap(), lab(family).file("/etc/group").unwrap());
    }
}

#[test]
fn a_member_both_add_stays_when_restricted_groups_goes() {
    let mut h = lab("ubuntu");
    prefs(&mut h, "Prefs", &pref_group("1", "U", ADMINS, r#"<Member name="CORP\jdoe" action="ADD" sid=""/>"#));
    gpo(&mut h, "RG", "*S-1-5-32-544__Members = admin, alice, CORP\\jdoe\n");
    run_prefs(&mut h);
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a jdoe sudo"]);
    // Restricted Groups goes: the preference item takes jdoe over, so he is not
    // removed for one refresh and added back at the next.
    unlink(&mut h, "RG");
    run_prefs(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert_eq!(members(&h, "sudo"), ["admin", "alice", "jdoe"]);
    // Then the preference goes: jdoe goes with it.
    unlink(&mut h, "Prefs");
    run_prefs(&mut h);
    assert_eq!(changes(&h), ["gpasswd -d jdoe sudo"]);
}

#[test]
fn rail_a_locked_account_is_not_the_last_local_administrator() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        // admin (uid 1000) is locked; alice (1001) has a password: alice is kept.
        let mut h = lab(family);
        h.put("/etc/shadow", "root:*:20000:0:99999:7:::\nadmin:!$y$x:20000:0:99999:7:::\nalice:$y$x:20000:0:99999:7:::\n");
        gpo(&mut h, "Admins", &format!("*S-1-5-32-544__Members = *{DOM}-1104\n"));
        let r = run(&mut h);
        assert_eq!(members(&h, admin), ["alice"], "{family}");
        assert!(r.warnings.iter().any(|w| w == &format!("group {admin}: kept alice: last local administrator")), "{:?}", r.warnings);

        // A locked account in the list does not count: alice stays too.
        let mut h = lab(family);
        h.put("/etc/shadow", "root:*:20000:0:99999:7:::\nadmin:!$y$x:20000:0:99999:7:::\nalice:$y$x:20000:0:99999:7:::\n");
        gpo(&mut h, "Admins", "*S-1-5-32-544__Members = admin\n");
        run(&mut h);
        assert_eq!(members(&h, admin), ["admin", "alice"], "{family}");

        // A shell /etc/shells does not list, and an inactive password, do not count either.
        for (passwd, shadow) in [
            (PASSWD.replace("/home/alice:/bin/bash", "/home/alice:/bin/zsh"), "alice:$y$x:20000:0:99999:7:::\n"),
            (PASSWD.to_owned(), "alice:$y$x:100:0:10:7:5::\n"),
        ] {
            let mut h = lab(family);
            h.put("/etc/passwd", &passwd);
            h.put("/etc/shadow", &format!("admin:$y$x:20000:0:99999:7:::\n{shadow}"));
            gpo(&mut h, "Admins", "*S-1-5-32-544__Members = alice\n");
            let r = run(&mut h);
            assert_eq!(members(&h, admin), ["admin", "alice"], "{family}: {shadow}");
            assert!(r.warnings.iter().any(|w| w == &format!("group {admin}: kept admin: last local administrator")), "{:?}", r.warnings);
        }
    }
}

#[test]
fn rail_with_no_local_administrator_with_a_password_every_local_one_stays() {
    // A cloud image: the accounts log in with a key only.
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        let mut h = lab(family);
        h.put("/etc/shadow", "root:*:20000:0:99999:7:::\nadmin:!:20000:0:99999:7:::\nalice:*:20000:0:99999:7:::\n");
        h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,alice", ":admin,alice,jdoe"));
        gpo(&mut h, "Admins", &format!("*S-1-5-32-544__Members = *{DOM}-1104\n"));
        let r = run(&mut h);
        assert_eq!(changes(&h), ["visudo -c -q".to_owned(), format!("gpasswd -d jdoe {admin}")], "{family}");
        assert_eq!(members(&h, admin), ["admin", "alice"]);
        assert!(
            r.warnings.iter().any(|w| w.starts_with(&format!("group {admin}: kept admin, alice: no local administrator has a password"))),
            "{:?}",
            r.warnings
        );
        run(&mut h);
        assert!(changes(&h).is_empty(), "stable: {:?}", changes(&h));

        // A local one in the list is enough then.
        let mut h = lab(family);
        h.put("/etc/shadow", "admin:!:20000:0:99999:7:::\nalice:*:20000:0:99999:7:::\n");
        gpo(&mut h, "Admins", "*S-1-5-32-544__Members = admin\n");
        run(&mut h);
        assert_eq!(members(&h, admin), ["admin"]);
    }
}

#[test]
fn rail_debians_admin_group_is_an_administrators_group_when_sudoers_names_it() {
    let mut h = lab("ubuntu");
    h.put("/etc/sudoers", "@includedir /etc/sudoers.d\n%admin ALL=(ALL) ALL\n");
    h.put("/etc/group", &h.file("/etc/group").unwrap().replace("admin:x:1000:", "admin:x:1000:alice"));
    gpo(&mut h, "G", "admin__Members =\n");
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(r.warnings.iter().any(|w| w == "group admin: kept alice: last local administrator"), "{:?}", r.warnings);
    // Not named by sudoers: an ordinary group.
    h.put("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -d alice admin"]);
}

#[test]
fn members_are_put_back_and_taken_out_only_if_they_are_the_same_account() {
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", &format!("devs__Members = *{DOM}-1107\n"));
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a mlee devs", "gpasswd -d bob devs"]);
    // bob deleted and made again with another uid; mlee now another domain account.
    h.put("/etc/passwd", &PASSWD.replace("bob:x:1002:1002", "bob:x:1003:1003"));
    h.fake.respond("getent passwd mlee", 0, "mlee:*:1668609999:1668600513::/home/mlee:/bin/bash\n");
    unlink(&mut h, "G");
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(r.warnings.iter().any(|w| w.starts_with("bob was not added back to group devs: it is not the account lgp removed")), "{:?}", r.warnings);
    assert!(r.warnings.iter().any(|w| w.starts_with("mlee stays in group devs: it is not the account lgp added")), "{:?}", r.warnings);
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn a_member_qualified_with_at_is_a_domain_one() {
    let r = Resolver { computer: "LINUX01".into(), domain: "corp.example.com".into() };
    assert!(!r.is_local_name("jdoe@corp.example.com"));
    assert!(r.is_local_name("jdoe") && r.is_local_name("linux01\\jdoe"));
    assert!(!r.is_local_name("CORP\\jdoe"));
}

#[test]
fn each_change_is_recorded_on_disk_before_the_next() {
    let mut h = lab("ubuntu");
    h.fake.respond("gpasswd -d bob devs", 1, "gpasswd: cannot lock /etc/group");
    gpo(&mut h, "G", &format!("devs__Members = *{DOM}-1107\n"));
    h.fake.log.lock().unwrap().clear();
    let r = h.run_with(&SecuritySettings, Some(&Dir), None);
    assert_eq!(r.status, CseStatus::Error);
    // What a crash at the failed removal would leave: the addition, and the removal's intent.
    let saved: SecState = crate::state::State::load(&h.sys).unwrap().cse_get(ID).unwrap();
    let devs = &saved.restricted.groups["devs"];
    assert_eq!(names(&devs.added), ["mlee"]);
    assert_eq!(names(&devs.removed), ["bob"]);
    // The fake's gpasswd edited the file all the same: as it was.
    h.put("/etc/group", &h.file("/etc/group").unwrap().replace("devs:x:1005:mlee", "devs:x:1005:bob,mlee"));
    // The next refresh retries the removal; unlinked, bob is not added back twice.
    h.fake.respond("gpasswd -d bob devs", 0, "");
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -d bob devs"]);
    unlink(&mut h, "G");
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a bob devs", "gpasswd -d mlee devs"]);
}

#[test]
fn the_sudo_part_goes_when_the_administrators_group_does() {
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", "devs__Memberof = *S-1-5-32-544\n");
    run(&mut h);
    assert_eq!(sudo_groups(&h), ["devs"]);
    let group: String =
        h.file("/etc/group").unwrap().lines().filter(|l| !l.starts_with("sudo:") && !l.starts_with("admin:")).map(|l| format!("{l}\n")).collect();
    h.put("/etc/group", &group);
    let r = run(&mut h);
    assert!(h.file(ADMIN_SUDOERS).is_none(), "{:?}", h.file(ADMIN_SUDOERS));
    assert!(r.changes.iter().any(|c| c == "took administrator rights (sudo) from group devs (Restricted Groups)"), "{:?}", r.changes);
}

#[test]
fn an_original_member_a_preference_removed_is_not_recorded_as_added() {
    let mut h = lab("ubuntu");
    // The preference makes devs exactly jdoe (bob, there before, goes); Restricted
    // Groups adds bob back.
    prefs(&mut h, "Prefs", &pref_group("1", "R", r#"groupName="devs""#, r#"<Member name="CORP\jdoe" action="ADD" sid=""/>"#));
    gpo(&mut h, "RG", "bob__Memberof = devs\n");
    run_prefs(&mut h);
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a bob devs"]);
    assert!(state(&h).groups["devs"].added.is_empty(), "{:?}", state(&h));
    // The preference goes first, then Restricted Groups: bob, an original member, stays.
    unlink(&mut h, "Prefs");
    run_prefs(&mut h);
    unlink(&mut h, "RG");
    run(&mut h);
    assert_eq!(members(&h, "devs"), ["bob"]);
}

#[test]
fn leave_reverts_everything() {
    let mut h = lab("ubuntu");
    gpo_bytes(&mut h, "Linux Admins", FIXTURE);
    run(&mut h);
    assert_ne!(h.file("/etc/group").unwrap(), GROUP);
    h.gpo_dirs.clear();
    h.target = CseTarget { leaving: true, ..Default::default() };
    h.fake.log.lock().unwrap().clear();
    let r = h.run(&SecuritySettings);
    assert_eq!(r.status, CseStatus::Ok, "{r:?}");
    assert_eq!(h.file("/etc/group").unwrap(), GROUP);
    assert!(h.file(ADMIN_SUDOERS).is_none());
    assert!(!h.state.cse.contains_key(ID));
}

#[test]
fn a_reverted_removal_of_a_deleted_account_is_dropped() {
    let mut h = lab("ubuntu");
    gpo(&mut h, "G", "devs__Members = alice\n");
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a alice devs", "gpasswd -d bob devs"]);
    h.fake.respond("getent passwd bob", 2, "");
    h.put("/etc/passwd", &PASSWD.replace("bob:x:1002:1002:Bob:/home/bob:/bin/bash\n", ""));
    unlink(&mut h, "G");
    let r = run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -d alice devs"]);
    assert!(r.warnings.iter().any(|w| w == "bob was not added back to group devs: the account no longer exists"), "{:?}", r.warnings);
    assert!(!h.state.cse.contains_key(ID));
}

/// The members the preference items' records say they added to `group`.
fn pref_added(h: &Harness, group: &str) -> Vec<String> {
    crate::cse::gpp::local_users_groups::preference_members(&h.state, group).unwrap().0.into_iter().collect()
}

#[test]
fn a_member_the_preference_added_and_restricted_groups_removed_is_never_put_back() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        let mut h = lab(family);
        prefs(&mut h, "Prefs", &pref_group("1", "U", ADMINS, r#"<Member name="CORP\jdoe" action="ADD" sid=""/>"#));
        gpo(&mut h, "RG", &format!("*S-1-5-32-544__Members = *{DOM}-1104, CORP\\jdoe, admin\n"));
        run_prefs(&mut h);
        run(&mut h);
        assert!(members(&h, admin).contains(&"jdoe".to_owned()));
        // Restricted Groups goes: the preference takes jdoe over.
        unlink(&mut h, "RG");
        run_prefs(&mut h);
        run(&mut h);
        assert_eq!(pref_added(&h, admin), ["jdoe"]);
        // In one refresh the preference goes (its removal waits: overridden) and
        // Restricted Groups comes back without jdoe: he is removed, as no original.
        unlink(&mut h, "Prefs");
        gpo(&mut h, "RG", &format!("*S-1-5-32-544__Members = *{DOM}-1104, admin\n"));
        run_prefs(&mut h);
        run(&mut h);
        assert!(changes(&h).contains(&format!("gpasswd -d jdoe {admin}")), "{family}: {:?}", changes(&h));
        assert!(!names(&state(&h).groups[admin].removed).contains(&"jdoe"), "{family}: {:?}", state(&h));
        assert!(pref_added(&h, admin).is_empty(), "{family}");
        // Every GPO gone: jdoe is not put back by either.
        unlink(&mut h, "RG");
        run_prefs(&mut h);
        run(&mut h);
        assert_eq!(members(&h, admin), ["admin", "alice"], "{family}");
        let records: crate::cse::gpp::Records<crate::cse::gpp::local_users_groups::Record> = h.state.cse_get("gpp-groups").unwrap();
        assert!(records.items.is_empty(), "{family}: {:?}", records.items.keys());
        assert!(!h.state.cse.contains_key(ID), "{family}");
    }
}

#[test]
fn a_member_restricted_groups_added_and_the_preference_removed_is_never_put_back() {
    let mut h = lab("ubuntu");
    gpo(&mut h, "RG", &format!("*{DOM}-1106__Memberof = devs\n"));
    run(&mut h);
    assert_eq!(changes(&h), ["gpasswd -a asmith devs"]);
    // Restricted Groups goes, but its removal fails: pending.
    unlink(&mut h, "RG");
    h.fake.respond("gpasswd -d asmith devs", 1, "");
    h.fake.log.lock().unwrap().clear();
    h.run_with(&SecuritySettings, Some(&Dir), None);
    h.put("/etc/group", &h.file("/etc/group").unwrap().replace("devs:x:1005:bob", "devs:x:1005:bob,asmith"));
    assert_eq!(names(&state(&h).groups["devs"].added), ["asmith"]);
    // The preference removes asmith: not an original member of devs to put back.
    h.fake.respond("gpasswd -d asmith devs", 0, "");
    prefs(&mut h, "Prefs", &pref_group("1", "U", r#"groupName="devs""#, r#"<Member name="CORP\asmith" action="REMOVE" sid=""/>"#));
    run_prefs(&mut h);
    assert_eq!(changes(&h), ["gpasswd -d asmith devs"]);
    run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    unlink(&mut h, "Prefs");
    run_prefs(&mut h);
    run(&mut h);
    assert_eq!(members(&h, "devs"), ["bob"]);
    assert!(!h.state.cse.contains_key(ID));
}

/// The lab's case: the only administrator from before logs in with a key only
/// (admin), and Restricted Groups adds bob, who has a password.
fn key_only_admin_and_bob_added(family: &str) -> (Harness, &'static str) {
    let admin = if family == "rocky" { "wheel" } else { "sudo" };
    let mut h = lab(family);
    h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,alice", ":admin"));
    h.put("/etc/shadow", "root:*:20000:0:99999:7:::\nadmin:!:20000:0:99999:7:::\nalice:$y$x:20000:0:99999:7:::\nbob:$y$x:20000:0:99999:7:::\n");
    gpo(&mut h, "RG", "bob__Memberof = Administrators\n");
    run(&mut h);
    assert_eq!(members(&h, admin), ["admin", "bob"], "{family}");
    (h, admin)
}

#[test]
fn reverting_removes_a_member_lgp_added_while_someone_who_may_log_in_stays() {
    for family in ["ubuntu", "rocky"] {
        let (mut h, admin) = key_only_admin_and_bob_added(family);
        unlink(&mut h, "RG");
        let r = run(&mut h);
        assert_eq!(changes(&h), [format!("gpasswd -d bob {admin}")], "{family}");
        assert!(r.warnings.is_empty(), "{family}: {:?}", r.warnings);
        assert!(!h.state.cse.contains_key(ID), "{family}");
        let r = run(&mut h);
        assert!(changes(&h).is_empty() && r.warnings.is_empty() && r.items.is_empty(), "{family}: quiet: {:?}", r.items);

        // lgp leave alike.
        let (mut h, admin) = key_only_admin_and_bob_added(family);
        h.gpo_dirs.clear();
        h.target = CseTarget { leaving: true, ..Default::default() };
        let r = h.run(&SecuritySettings);
        assert_eq!(members(&h, admin), ["admin"], "{family}");
        assert!(r.warnings.is_empty(), "{family}: {:?}", r.warnings);
        assert!(!h.state.cse.contains_key(ID), "{family}");
    }
}

#[test]
fn a_member_a_rail_keeps_when_reverting_is_said_once_and_left_alone() {
    for family in ["ubuntu", "rocky"] {
        // The administrator from before was taken out by hand: removing bob would
        // leave nobody.
        let (mut h, admin) = key_only_admin_and_bob_added(family);
        h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,bob", ":bob"));
        unlink(&mut h, "RG");
        let r = run(&mut h);
        assert!(changes(&h).is_empty(), "{family}: {:?}", changes(&h));
        assert!(
            r.warnings.iter().any(|w| w == &format!("group {admin}: bob, which lgp added, stays: a safety rail keeps it; lgp no longer removes it")),
            "{:?}",
            r.warnings
        );
        assert_eq!(names(&state(&h).groups[admin].kept), ["bob"]);
        assert!(state(&h).groups[admin].added.is_empty());
        // Quiet afterwards: no warning, no change, the item says why bob is there.
        for _ in 0..2 {
            let r = run(&mut h);
            assert!(changes(&h).is_empty() && r.warnings.is_empty(), "{family}: {:?} {:?}", changes(&h), r.warnings);
            let i = item(&r, admin);
            assert_eq!(i.outcome, ItemOutcome::Removed);
            assert_eq!(i.detail.as_deref(), Some("kept by a safety rail when reverted, and no longer changed by lgp: bob"));
        }
        assert_eq!(members(&h, admin), ["bob"]);

        // lgp leave: bob stays, nothing left in the state.
        let (mut h, admin) = key_only_admin_and_bob_added(family);
        h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,bob", ":bob"));
        h.gpo_dirs.clear();
        h.target = CseTarget { leaving: true, ..Default::default() };
        let r = h.run(&SecuritySettings);
        assert_eq!(members(&h, admin), ["bob"], "{family}");
        assert_eq!(r.warnings.iter().filter(|w| w.contains("bob, which lgp added, stays")).count(), 1, "{:?}", r.warnings);
        assert!(!h.state.cse.contains_key(ID), "{family}");
    }
}

/// An empty administrators group (cloud-init gives its user sudo rights in a file
/// of its own), whose members Restricted Groups sets to a domain group.
fn empty_admins_set_to_a_domain_group(family: &str) -> (Harness, &'static str) {
    let admin = if family == "rocky" { "wheel" } else { "sudo" };
    let mut h = lab(family);
    h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,alice", ":"));
    gpo(&mut h, "RG", &format!("*S-1-5-32-544__Members = *{DOM}-1104\n"));
    let r = run(&mut h);
    assert!(r.warnings.is_empty(), "{family}: {:?}", r.warnings);
    assert_eq!(sudo_groups(&h), ["linux admins"], "{family}");
    assert!(members(&h, admin).is_empty());
    (h, admin)
}

#[test]
fn reverting_the_sudo_rights_of_an_empty_administrators_group_empties_it_again() {
    for family in ["ubuntu", "rocky"] {
        let (mut h, admin) = empty_admins_set_to_a_domain_group(family);
        unlink(&mut h, "RG");
        let r = run(&mut h);
        assert!(h.file(ADMIN_SUDOERS).is_none(), "{family}: {:?}", h.file(ADMIN_SUDOERS));
        assert!(r.warnings.is_empty(), "{family}: {:?}", r.warnings);
        assert!(!h.state.cse.contains_key(ID), "{family}: {:?}", h.state.cse.get(ID));
        let r = run(&mut h);
        assert!(r.warnings.is_empty() && r.changes.is_empty() && r.items.is_empty(), "{family}: quiet: {:?}", r.items);
        assert!(members(&h, admin).is_empty());

        // lgp leave alike.
        let (mut h, _) = empty_admins_set_to_a_domain_group(family);
        h.gpo_dirs.clear();
        h.target = CseTarget { leaving: true, ..Default::default() };
        let r = h.run(&SecuritySettings);
        assert!(h.file(ADMIN_SUDOERS).is_none(), "{family}");
        assert!(r.warnings.is_empty(), "{family}: {:?}", r.warnings);
        assert!(!h.state.cse.contains_key(ID), "{family}");
    }
}

#[test]
fn reverting_sudo_rights_that_would_leave_nobody_keeps_them_once_and_quietly() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        // Before: admin was the administrator; Restricted Groups gave Linux Admins
        // sudo rights; then admin was taken out by hand.
        let mut h = lab(family);
        h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,alice", ":admin"));
        gpo(&mut h, "RG", &format!("*{DOM}-1104__Memberof = *S-1-5-32-544\n"));
        run(&mut h);
        h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin\n", ":\n"));
        unlink(&mut h, "RG");
        let r = run(&mut h);
        assert_eq!(sudo_groups(&h), ["linux admins"], "{family}");
        assert_eq!(r.warnings.iter().filter(|w| w.contains("what Restricted Groups added stays")).count(), 1, "{family}: {:?}", r.warnings);
        for _ in 0..2 {
            let r = run(&mut h);
            assert!(r.warnings.is_empty() && r.changes.is_empty(), "{family}: {:?} {:?}", r.warnings, r.changes);
            let i = item(&r, admin);
            assert_eq!(i.detail.as_deref(), Some("kept by a safety rail when reverted, and no longer changed by lgp: group linux admins's sudo rights"));
        }
    }
}

#[test]
fn applying_a_list_that_empties_the_administrators_group_is_still_refused() {
    for family in ["ubuntu", "rocky"] {
        let admin = if family == "rocky" { "wheel" } else { "sudo" };
        // Only a domain user, and a preference's sudo group the list leaves out.
        let mut h = lab(family);
        h.put("/etc/group", &h.file("/etc/group").unwrap().replace(":admin,alice", ":jdoe"));
        h.put(ADMIN_SUDOERS, &sudo_file(&["lgp ops".into()], &[]));
        gpo(&mut h, "RG", "*S-1-5-32-544__Members =\n");
        let r = run(&mut h);
        assert_eq!(members(&h, admin), ["jdoe"], "{family}");
        assert_eq!(sudo_groups(&h), ["lgp ops"], "{family}");
        assert!(r.warnings.iter().any(|w| w.contains("refused to remove every member")), "{family}: {:?}", r.warnings);
    }
}
