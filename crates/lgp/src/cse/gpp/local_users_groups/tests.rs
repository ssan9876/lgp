//! Local Users and Groups through the FakeRunner: commands are recorded, not run,
//! so tests edit the fake `/etc/passwd` and `/etc/group` to stand for their effect.

use super::*;
use crate::cse::gpp::{ItemOutcome, Records};
use crate::cse::testing::Harness;
use crate::cse::{CseResult, CseStatus, GpoDir};
use crate::sys::testing::install;
use lgp_core::resolve::AppliedGpo;
use lgp_core::sid::Sid;

const DOMAIN_SID: &str = "S-1-5-21-2715873290-3398765432-1234567890";
const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nadmin:x:1000:1000:Admin,,,:/home/admin:/bin/bash\nalice:x:1001:1001:Alice:/home/alice:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n";
const GROUP: &str = "root:x:0:\nsudo:x:27:admin,asmith\nusers:x:100:\nadmin:x:1000:\nalice:x:1001:\n";

/// A joined Ubuntu computer: local admin in `sudo`, domain users jdoe and asmith,
/// domain group "Linux Admins", sudo installed.
fn lab() -> Harness {
    let mut h = Harness::new();
    h.put("/etc/passwd", PASSWD);
    h.put("/etc/group", GROUP);
    h.put("/etc/shadow", "root:*:20000:0:99999:7:::\nadmin:$y$x:20000:0:99999:7:::\nalice:!:20000:0:90:7:::\n");
    h.put("/etc/login.defs", "MAIL_DIR /var/mail\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\nGID_MIN 1000\nGID_MAX 60000\n");
    h.put("/etc/sudoers", "@includedir /etc/sudoers.d\n");
    install(&h.sys, "sudo");
    install(&h.sys, "visudo");
    for (q, a) in [
        ("getent passwd CORP\\jdoe", "jdoe:*:1668601105:1668600513:John Doe:/home/jdoe:/bin/bash\n"),
        ("getent passwd CORP\\asmith", "asmith:*:1668601106:1668600513:Ann Smith:/home/asmith:/bin/bash\n"),
        ("getent group CORP\\Linux Admins", "linux admins:*:1668601104:jdoe\n"),
        ("getent passwd jdoe", "jdoe:*:1668601105:1668600513:John Doe:/home/jdoe:/bin/bash\n"),
        ("getent passwd asmith", "asmith:*:1668601106:1668600513:Ann Smith:/home/asmith:/bin/bash\n"),
        ("getent passwd alice", "alice:x:1001:1001:Alice:/home/alice:/bin/bash\n"),
        ("getent passwd admin", "admin:x:1000:1000:Admin,,,:/home/admin:/bin/bash\n"),
    ] {
        h.fake.respond(q, 0, a);
    }
    let linux_servers = Sid::well_known(&format!("{DOMAIN_SID}-1110"));
    h.target.computer.sids.as_mut().unwrap().push(linux_servers);
    h
}

fn gpo(h: &mut Harness, name: &str, xml: &[u8]) {
    let dir = h.dir.path().join(format!("gpo-{name}"));
    std::fs::create_dir_all(dir.join("Machine/Preferences/Groups")).unwrap();
    std::fs::write(dir.join("Machine/Preferences/Groups/Groups.xml"), xml).unwrap();
    let guid = format!("{{{}}}", name.to_ascii_uppercase().replace(' ', "-"));
    h.gpo_dirs.retain(|g| g.applied.guid != guid);
    h.gpo_dirs.push(GpoDir { applied: AppliedGpo { guid, name: name.into(), som: "OU=Linux".into(), enforced: false, version: 1 }, dir });
}

fn groups_xml(items: &str) -> Vec<u8> {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Groups clsid=\"{{3125E937-EB16-4b4c-9934-544FC6D24D26}}\">{items}</Groups>").into_bytes()
}

fn group_item(uid: &str, common: &str, props: &str, members: &str) -> String {
    format!(
        r#"<Group clsid="{GROUP_CLSID}" name="g" image="2" changed="2026-12-01 10:00:00" uid="{{{uid}}}" {common}><Properties action="U" {props}><Members>{members}</Members></Properties></Group>"#
    )
}

fn user_item(uid: &str, common: &str, props: &str) -> String {
    format!(r#"<User clsid="{USER_CLSID}" name="u" image="2" changed="2026-12-01 10:00:00" uid="{{{uid}}}" {common}><Properties {props}/></User>"#)
}

fn member(name: &str, action: &str, rid: u32) -> String {
    format!(r#"<Member name="{name}" action="{action}" sid="{DOMAIN_SID}-{rid}"/>"#)
}

fn run(h: &mut Harness) -> CseResult {
    h.fake.log.lock().unwrap().clear();
    let r = h.run(&LocalUsersGroups);
    assert_ne!(r.status, CseStatus::Error, "{:?} {:?}", r.detail, r.items);
    r
}

/// Commands that change accounts (not the getent/visudo queries).
fn changes(h: &Harness) -> Vec<String> {
    let prefixes = ["useradd", "userdel", "usermod", "chage", "groupadd", "groupdel", "groupmod", "gpasswd"];
    h.fake.commands().into_iter().filter(|c| prefixes.iter().any(|p| c.starts_with(p))).collect()
}

fn outcome(r: &CseResult, name: &str) -> (ItemOutcome, Option<String>) {
    let i = r.items.iter().find(|i| i.name == name).unwrap_or_else(|| panic!("no item {name}: {:?}", r.items));
    (i.outcome, i.detail.clone())
}

#[test]
fn gpmc_fixture_applies_and_removal_reverts_only_remove_policy_items() {
    let mut h = lab();
    gpo(&mut h, "Linux Base", include_bytes!("../../../../../lgp-core/tests/fixtures/gpp/Groups.xml"));
    let r = run(&mut h);
    assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Applied), "{:?}", r.items);
    assert_eq!(
        changes(&h),
        vec![
            "useradd -c Backup Service,,,,Runs the nightly backup -- svc-backup",
            "chage -M -1 svc-backup",
            "groupadd -- devs",
            "gpasswd -a jdoe devs",
            // Administrators: additions, the sudo file, then removals.
            "gpasswd -a jdoe sudo",
            "gpasswd -d admin sudo",
            "gpasswd -d asmith sudo",
        ]
    );
    assert_eq!(h.file(ADMIN_SUDOERS).unwrap().lines().last(), Some("%linux\\ admins ALL=(ALL:ALL) ALL"));
    assert!(h.fake.ran("visudo -c -q -f"));
    // Only the removePolicy item (devs) is recorded; the user create is applied once.
    let st: Records<Record> = h.state.cse_get("gpp-groups");
    assert_eq!(st.items.len(), 1);
    let devs = st.items.values().next().unwrap();
    assert_eq!(devs.record.group.as_ref().map(|g| (g.name.as_str(), g.created)), Some(("devs", true)));
    assert!(h.state.cse.contains_key(crate::cse::gpp::RUNONCE_KEY));

    // What the commands did.
    h.put("/etc/passwd", &format!("{PASSWD}svc-backup:x:1002:1002:Backup Service,,,,Runs the nightly backup:/home/svc-backup:/bin/sh\n"));
    h.put("/etc/group", "root:x:0:\nsudo:x:27:jdoe\nusers:x:100:\nadmin:x:1000:\nalice:x:1001:\nsvc-backup:x:1002:\ndevs:x:1003:jdoe\n");
    h.fake.respond("getent passwd svc-backup", 0, "svc-backup:x:1002:1002::/home/svc-backup:/bin/sh\n");

    // Refreshed again: converged, nothing to do; the run-once user is not re-applied.
    let r = run(&mut h);
    assert_eq!(changes(&h), Vec::<String>::new());
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    assert_eq!(outcome(&r, "svc-backup").0, ItemOutcome::Skipped);

    // GPO unlinked: devs (removePolicy, created by lgp) is deleted; the rest is tattooed.
    h.gpo_dirs.clear();
    let r = run(&mut h);
    assert_eq!(changes(&h), vec!["groupdel -- devs"]);
    assert_eq!(r.items.len(), 1);
    assert_eq!((r.items[0].name.as_str(), r.items[0].outcome), ("devs", ItemOutcome::Removed));
    assert!(h.file(ADMIN_SUDOERS).is_some());
    assert!(!h.state.cse.contains_key("gpp-groups"));
}

#[test]
fn utf16_fixture_gives_the_same_result() {
    let mut a = lab();
    gpo(&mut a, "Linux Base", include_bytes!("../../../../../lgp-core/tests/fixtures/gpp/Groups.xml"));
    run(&mut a);
    let mut b = lab();
    gpo(&mut b, "Linux Base", include_bytes!("../../../../../lgp-core/tests/fixtures/gpp/Groups-utf16.xml"));
    run(&mut b);
    assert_eq!(changes(&a), changes(&b));
}

#[test]
fn created_group_is_deleted_on_unlink_only_with_remove_policy() {
    for remove_policy in [true, false] {
        let mut h = lab();
        let common = if remove_policy { r#"removePolicy="1""# } else { "" };
        gpo(&mut h, "G", &groups_xml(&group_item("1", common, r#"groupName="ops""#, "").replace("action=\"U\"", "action=\"C\"")));
        run(&mut h);
        assert_eq!(changes(&h), vec!["groupadd -- ops"]);
        h.put("/etc/group", &format!("{GROUP}ops:x:1005:\n"));
        h.gpo_dirs.clear();
        let r = run(&mut h);
        if remove_policy {
            assert_eq!(changes(&h), vec!["groupdel -- ops"]);
            assert_eq!(r.items[0].outcome, ItemOutcome::Removed);
        } else {
            assert!(changes(&h).is_empty(), "tattooed: {:?}", changes(&h));
            assert!(r.items.is_empty());
        }
    }
}

#[test]
fn unsupported_filter_skips_the_item_with_a_warning_in_lgp_result() {
    let mut h = lab();
    gpo(&mut h, "G", include_bytes!("../../../../../lgp-core/tests/fixtures/gpp/Groups-unsupported-filter.xml"));
    let r = run(&mut h);
    assert_eq!(r.status, CseStatus::Ok);
    assert!(changes(&h).is_empty());
    assert_eq!(outcome(&r, "auditors"), (ItemOutcome::Skipped, Some("unsupported targeting: FilterWmi".into())));
    assert!(r.warnings.iter().any(|w| w.contains("FilterWmi")), "{:?}", r.warnings);
    let rsop = crate::rsop::Rsop {
        scope: Scope::Machine,
        principal: "LINUX01$".into(),
        principal_dn: None,
        principal_sid: None,
        sids: vec![],
        time: String::new(),
        online: true,
        dc: None,
        site: None,
        applied: vec![],
        denied: vec![],
        extensions: vec![r],
        settings: vec![],
        native: Default::default(),
        errors: vec![],
        dry_run: false,
    };
    let text = crate::rsop::render(&rsop, false);
    assert!(text.contains("* skipped  Local group \"auditors\" [GPO G]: unsupported targeting: FilterWmi"), "{text}");
    assert!(text.contains("! Local group \"auditors\" (GPO G): item-level targeting uses FilterWmi"), "{text}");
}

#[test]
fn rail_system_accounts_and_root_are_never_changed_locked_or_deleted() {
    let mut h = lab();
    let items = [
        user_item("1", "", r#"action="U" userName="root" acctDisabled="1""#),
        user_item("2", "", r#"action="D" userName="root""#),
        user_item("3", "", r#"action="U" userName="daemon" fullName="x""#),
        user_item("4", "", r#"action="D" userName="daemon""#),
        user_item("5", "", r#"action="D" userName="nobody""#),
        user_item("6", "", r#"action="U" userName="Administrator (built-in)" subAuthority="RID_ADMIN" acctDisabled="1""#),
        user_item("7", "", r#"action="D" userName="jdoe""#),
    ]
    .concat();
    gpo(&mut h, "G", &groups_xml(&items));
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped), "{:?}", r.items);
    let details: Vec<String> = r.items.iter().map(|i| i.detail.clone().unwrap()).collect();
    assert!(details[0].contains("superuser") && details[1].contains("superuser"), "{details:?}");
    assert!(details[2].contains("system account (uid 1 ") && details[3].contains("system account"), "{details:?}");
    assert!(details[4].contains("uid 65534"), "{details:?}");
    assert!(details[5].contains("built-in Windows account"), "{details:?}");
    assert!(details[6].contains("not a local account"), "{details:?}");
    assert_eq!(r.warnings.len(), 7);
}

#[test]
fn rail_root_is_never_removed_from_a_group() {
    let mut h = lab();
    h.put("/etc/group", &format!("{GROUP}devs:x:1005:root,alice\n"));
    gpo(&mut h, "G", &groups_xml(&group_item("1", "", r#"groupName="devs" deleteAllUsers="1""#, &member("CORP\\asmith", "ADD", 1106))));
    let r = run(&mut h);
    assert_eq!(changes(&h), vec!["gpasswd -a asmith devs", "gpasswd -d alice devs"]);
    assert!(r.warnings.iter().any(|w| w == "root is never removed from group devs"), "{:?}", r.warnings);
}

#[test]
fn rail_primary_and_system_groups_are_never_deleted() {
    let mut h = lab();
    let del = |uid: &str, name: &str| group_item(uid, "", &format!(r#"groupName="{name}""#), "").replace("action=\"U\"", "action=\"D\"");
    let admins = group_item("4", "", r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)""#, "").replace("action=\"U\"", "action=\"D\"");
    gpo(&mut h, "G", &groups_xml(&[del("1", "alice"), del("2", "users"), del("3", "daemon"), admins].concat()));
    h.put("/etc/group", &format!("{GROUP}daemon:x:1:\n"));
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    let details: Vec<String> = r.items.iter().map(|i| i.detail.clone().unwrap_or_default()).collect();
    assert!(details[0].contains("primary group of user alice"), "{details:?}");
    assert!(details[1].contains("never deleted"), "{details:?}");
    assert!(details[2].contains("system group"), "{details:?}");
    assert!(details[3].contains("built-in group"), "{details:?}");

    // A group lgp created that became a user's primary group is kept on removal, with a warning.
    let mut h = lab();
    gpo(&mut h, "G", &groups_xml(&group_item("1", r#"removePolicy="1""#, r#"groupName="ops""#, "")));
    run(&mut h);
    h.put("/etc/group", &format!("{GROUP}ops:x:1005:\n"));
    h.put("/etc/passwd", &format!("{PASSWD}opsuser:x:1006:1005::/home/opsuser:/bin/bash\n"));
    h.gpo_dirs.clear();
    let r = run(&mut h);
    assert!(changes(&h).is_empty());
    assert!(r.warnings.iter().any(|w| w.contains("group ops was not deleted") && w.contains("primary group of user opsuser")), "{:?}", r.warnings);
    assert!(!h.state.cse.contains_key("gpp-groups"), "the record is dropped, not retried forever");
}

#[test]
fn rail_admin_group_delete_all_users_has_no_window_and_is_never_emptied() {
    // admin is both removed by deleteAllUsers and added back: never touched.
    let mut h = lab();
    let admins =
        |members: &str| group_item("1", "", r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)" deleteAllUsers="1" deleteAllGroups="1""#, members);
    gpo(&mut h, "G", &groups_xml(&admins(&[r#"<Member name="LINUX01\admin" action="ADD" sid=""/>"#.to_string(), member("CORP\\jdoe", "ADD", 1105)].concat())));
    let r = run(&mut h);
    assert_eq!(changes(&h), vec!["gpasswd -a jdoe sudo", "gpasswd -d asmith sudo"], "{:?}", r.items);

    // Removing every member, with nothing added: refused, members kept.
    let mut h = lab();
    h.put(ADMIN_SUDOERS, &sudo_file(&["linux admins".into()]));
    gpo(&mut h, "G", &groups_xml(&admins("")));
    let r = run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(h.file(ADMIN_SUDOERS).unwrap().contains("%linux\\ admins"));
    assert!(r.warnings.iter().any(|w| w.contains("refused to remove every member of the administrators group sudo")), "{:?}", r.warnings);

    // Removing a removePolicy item takes sudo from its domain group; the local members
    // that remain count, so this is not "emptying" the group.
    let mut h = lab();
    let item =
        group_item("2", r#"removePolicy="1""#, r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)""#, &member("CORP\\Linux Admins", "ADD", 1104));
    gpo(&mut h, "G", &groups_xml(&item));
    run(&mut h);
    assert!(h.file(ADMIN_SUDOERS).is_some());
    h.gpo_dirs.clear();
    let r = run(&mut h);
    assert!(h.file(ADMIN_SUDOERS).is_none(), "{:?}", r.warnings);
    assert!(changes(&h).is_empty());
    assert_eq!(r.items[0].outcome, ItemOutcome::Removed);

    // Moving administrators from users to a domain group in one refresh: the group's
    // sudo rights are written before the users are removed.
    let mut h = lab();
    gpo(&mut h, "G", &groups_xml(&admins(&member("CORP\\Linux Admins", "ADD", 1104))));
    run(&mut h);
    assert_eq!(changes(&h), vec!["gpasswd -d admin sudo", "gpasswd -d asmith sudo"]);
    assert!(h.file(ADMIN_SUDOERS).unwrap().contains("%linux\\ admins ALL=(ALL:ALL) ALL"));
    let cmds = h.fake.commands();
    let at = |p: &str| cmds.iter().position(|c| c.starts_with(p)).unwrap();
    assert!(at("visudo") < at("gpasswd -d admin sudo"), "{cmds:?}");
}

#[test]
fn sudo_file_rejected_by_visudo_is_rolled_back_and_the_item_fails() {
    let mut h = lab();
    h.fake.respond("visudo", 1, "parse error");
    gpo(
        &mut h,
        "G",
        &groups_xml(&group_item("1", "", r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)""#, &member("CORP\\Linux Admins", "ADD", 1104))),
    );
    let r = h.run(&LocalUsersGroups);
    assert_eq!(r.status, CseStatus::Error);
    assert_eq!(r.items[0].outcome, ItemOutcome::Failed);
    assert!(r.items[0].detail.as_deref().unwrap().contains("visudo rejected"), "{:?}", r.items);
    assert!(h.file(ADMIN_SUDOERS).is_none());
}

#[test]
fn users_create_update_rename_and_exact_revert() {
    let mut h = lab();
    let item = user_item(
        "1",
        r#"removePolicy="1""#,
        r#"action="U" newName="aliddell" fullName="Alice Liddell" description="Ops" acctDisabled="1" neverExpires="1" userName="alice" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw""#,
    );
    gpo(&mut h, "G", &groups_xml(&item));
    let r = run(&mut h);
    assert_eq!(changes(&h), vec!["usermod -c Alice Liddell,,,,Ops -- alice", "chage -E 1 alice", "chage -M -1 alice", "usermod -l aliddell -- alice"]);
    assert!(r.warnings.iter().any(|w| w.contains("MS14-025")), "{:?}", r.warnings);
    let st: Records<Record> = h.state.cse_get("gpp-groups");
    let rec = st.items.values().next().unwrap().record.user.clone().unwrap();
    assert_eq!(
        rec,
        UserRecord {
            name: "aliddell".into(),
            created: false,
            uid: None,
            renamed_from: Some("alice".into()),
            gecos: Some("Alice".into()),
            expire: Some(String::new()),
            max_days: Some("90".into()),
        }
    );

    // Renamed, disabled: the next refresh finds aliddell and changes nothing.
    h.put("/etc/passwd", &PASSWD.replace("alice:x:1001:1001:Alice:", "aliddell:x:1001:1001:Alice Liddell,,,,Ops:"));
    h.put("/etc/shadow", "aliddell:!:20000:0::7::1:\n");
    run(&mut h);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));

    // Unlinked: every field back, then the old name.
    h.gpo_dirs.clear();
    let r = run(&mut h);
    assert_eq!(changes(&h), vec!["usermod -c Alice -- aliddell", "chage -E -1 aliddell", "chage -M 90 aliddell", "usermod -l alice -- aliddell"]);
    assert_eq!(r.items[0].outcome, ItemOutcome::Removed);
}

#[test]
fn created_user_is_deleted_on_removal_and_expiry_dates() {
    let mut h = lab();
    gpo(&mut h, "G", &groups_xml(&user_item("1", r#"removePolicy="1""#, r#"action="C" userName="temp1" fullName="Temp" expires="2026-12-31""#)));
    run(&mut h);
    // 2026-12-31 is day 20818 since 1970; GPMC's date is the last day the account works.
    assert_eq!(changes(&h), vec!["useradd -c Temp -e 20819 -- temp1"]);
    h.put("/etc/passwd", &format!("{PASSWD}temp1:x:1007:1007:Temp:/home/temp1:/bin/sh\n"));
    // lgp could not read the new uid here (the fake useradd changes nothing), so any uid matches.
    h.gpo_dirs.clear();
    run(&mut h);
    assert_eq!(changes(&h), vec!["userdel -- temp1"]);
}

#[test]
fn members_domain_groups_unknown_names_and_built_ins() {
    let mut h = lab();
    h.put("/etc/group", &format!("{GROUP}devs:x:1005:asmith\n"));
    let items = [
        group_item(
            "1",
            "",
            r#"groupName="devs""#,
            &[
                member("CORP\\Linux Admins", "ADD", 1104),
                member("CORP\\ghost", "ADD", 1199),
                member("CORP\\asmith", "REMOVE", 1106),
                r#"<Member name="BUILTIN\Remote Desktop Users" action="ADD" sid="S-1-5-32-555"/>"#.to_string(),
            ]
            .concat(),
        ),
        group_item("2", "", r#"groupSid="S-1-5-32-555" groupName="Remote Desktop Users (built-in)""#, ""),
        group_item("3", "", r#"groupName="Linux Ops""#, ""),
    ]
    .concat();
    gpo(&mut h, "G", &groups_xml(&items));
    let r = h.run(&LocalUsersGroups);
    assert_eq!(changes(&h), vec!["gpasswd -d asmith devs"]);
    assert!(r.warnings.iter().any(|w| w.contains("Linux groups cannot contain groups")), "{:?}", r.warnings);
    let (o, d) = (r.items[0].outcome, r.items[0].detail.clone().unwrap());
    assert_eq!(o, ItemOutcome::Failed);
    assert!(d.contains("CORP\\ghost not added: not found by NSS") && d.contains("has no Linux counterpart"), "{d}");
    assert_eq!(r.items[1].outcome, ItemOutcome::Skipped);
    assert!(r.items[1].detail.as_deref().unwrap().contains("Remote Desktop Users"));
    assert_eq!(r.items[2].outcome, ItemOutcome::Failed);
    assert!(r.items[2].detail.as_deref().unwrap().contains("not a valid Linux group name"));
}

#[test]
fn domain_member_never_resolves_to_a_local_account_of_the_same_name() {
    let mut h = lab();
    // NSS knows no CORP\alice, but there is a local alice.
    gpo(
        &mut h,
        "G",
        &groups_xml(&group_item("1", "", r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)""#, &member("CORP\\alice", "ADD", 1150))),
    );
    let r = h.run(&LocalUsersGroups);
    assert!(changes(&h).is_empty(), "{:?}", changes(&h));
    assert!(r.items[0].detail.as_deref().unwrap().contains("local account"), "{:?}", r.items);
}

#[test]
fn removal_restores_membership_exactly() {
    let mut h = lab();
    h.put("/etc/group", &format!("{GROUP}devs:x:1005:alice\n"));
    gpo(&mut h, "G", &groups_xml(&group_item("1", r#"removePolicy="1""#, r#"groupName="devs" deleteAllUsers="1""#, &member("CORP\\jdoe", "ADD", 1105))));
    run(&mut h);
    assert_eq!(changes(&h), vec!["gpasswd -a jdoe devs", "gpasswd -d alice devs"]);
    h.put("/etc/group", &format!("{GROUP}devs:x:1005:jdoe\n"));
    h.gpo_dirs.clear();
    run(&mut h);
    assert_eq!(changes(&h), vec!["gpasswd -a alice devs", "gpasswd -d jdoe devs"]);
}

#[test]
fn rocky_maps_administrators_to_wheel_and_user_scope_is_reported() {
    let mut h = lab();
    h.distro = crate::distro::Distro::from_os_release("ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"");
    h.put("/etc/group", "root:x:0:\nwheel:x:10:admin\nusers:x:100:\n");
    gpo(&mut h, "G", &groups_xml(&group_item("1", "", r#"groupSid="S-1-5-32-544" groupName="Administrators (built-in)""#, &member("CORP\\jdoe", "ADD", 1105))));
    run(&mut h);
    assert_eq!(changes(&h), vec!["gpasswd -a jdoe wheel"]);

    // User Configuration > Preferences > Local Users and Groups: reported, not applied.
    let dir = h.gpo_dirs[0].dir.clone();
    std::fs::create_dir_all(dir.join("User/Preferences/Groups")).unwrap();
    std::fs::copy(dir.join("Machine/Preferences/Groups/Groups.xml"), dir.join("User/Preferences/Groups/Groups.xml")).unwrap();
    let r = h.run(&LocalUsersGroupsUser);
    assert_eq!(r.status, CseStatus::NotApplicable);
    assert!(r.warnings[0].contains("not supported yet"));
    assert_eq!(r.items[0].outcome, ItemOutcome::Skipped);
}

#[test]
fn sudo_file_round_trips_escaped_names() {
    let h = lab();
    let groups = vec!["linux admins".to_string(), "ops@corp.example.com".to_string()];
    h.put(ADMIN_SUDOERS, &sudo_file(&groups));
    assert_eq!(read_sudo_groups(&h.sys), groups);
    assert_eq!(expire_days(&lgp_core::gpp::parse_str(r#"<G><U><Properties expires="1970-01-01"/></U></G>"#).unwrap().items[0]).unwrap(), "1");
}
