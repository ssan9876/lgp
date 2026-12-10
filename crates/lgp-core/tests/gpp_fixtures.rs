//! Group Policy Preferences fixtures.
//!
//! The files under `fixtures/gpp/` are hand-written to GPMC's format (Windows
//! Server 2025: one line after the XML declaration, CRLF, GPMC's element and
//! attribute names, casing and attribute order). `gpmc/` holds files the real
//! editor saved (see [`gpmc`]). `Groups.xml` is UTF-8 with a byte order mark, as SYSVOL files often
//! are; `Groups-utf16.xml` is the same document in UTF-16LE with a byte order mark.
//! `EnvironmentVariables.xml`, `Files.xml`, `Folders.xml` and `Shortcuts.xml`
//! are hand-written the same way, with GPMC's class ids, property names and
//! `image` numbers (0 Create, 1 Replace, 2 Update, 3 Delete).

use lgp_core::gpp::{self, Action, Facts, Targeting};
use std::net::IpAddr;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/gpp/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

const DOMAIN_SID: &str = "S-1-5-21-2715873290-3398765432-1234567890";

#[test]
fn groups_xml_parses_in_utf8_with_bom_and_utf16() {
    let utf8 = gpp::parse(&fixture("Groups.xml")).unwrap();
    let utf16 = gpp::parse(&fixture("Groups-utf16.xml")).unwrap();
    assert_eq!(utf8, utf16);
    assert_eq!(utf8.root, "Groups");
    assert_eq!(utf8.clsid, "{3125E937-EB16-4b4c-9934-544FC6D24D26}");
    let [user, admins, devs] = &utf8.items[..] else { panic!("{:?}", utf8.items) };

    // A user create, applied once.
    assert_eq!((user.tag.as_str(), user.clsid.as_str()), ("User", "{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}"));
    assert_eq!(user.action, Action::Create);
    assert_eq!(user.uid, "{5C2E0E0B-7B5D-4A36-9E0F-0D3C6F6A1B21}");
    assert_eq!(user.changed, "2026-12-01 10:15:42");
    assert_eq!(user.attrs.get("image").map(String::as_str), Some("0"));
    assert_eq!(user.prop("userName"), "svc-backup");
    assert_eq!(user.prop("fullName"), "Backup Service");
    assert!(user.prop_bool("neverExpires") && !user.prop_bool("acctDisabled"));
    assert!(!user.remove_policy && !user.disabled);
    assert_eq!(gpp::run_once_ids(&user.filters), vec!["{0F7A3E61-2C4B-4D8E-9A15-6B3C2D1E0F49}".to_string()]);

    // An update of the built-in Administrators: delete all member users, add and remove domain members.
    assert_eq!((admins.tag.as_str(), admins.clsid.as_str()), ("Group", "{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}"));
    assert_eq!(admins.action, Action::Update);
    assert_eq!(admins.prop("groupSid"), "S-1-5-32-544");
    assert!(admins.prop_bool("deleteAllUsers") && !admins.prop_bool("deleteAllGroups"));
    let members: Vec<(String, String, String)> = admins
        .properties
        .child("Members")
        .unwrap()
        .children_named("Member")
        .map(|m| (m.attr("name").unwrap().to_owned(), m.attr("action").unwrap().to_owned(), m.attr("sid").unwrap().to_owned()))
        .collect();
    let want = |n: &str, a: &str, rid: u32| (n.to_owned(), a.to_owned(), format!("{DOMAIN_SID}-{rid}"));
    assert_eq!(members, vec![want("CORP\\Linux Admins", "ADD", 1104), want("CORP\\jdoe", "ADD", 1105), want("CORP\\asmith", "REMOVE", 1106)]);
    assert!(admins.filters.is_empty());

    // A removePolicy group create with item-level targeting: group AND (computer OR computer) AND NOT site.
    assert!(devs.remove_policy && !devs.user_context);
    assert_eq!(devs.desc, "Developers on the Linux build servers");
    let kinds: Vec<_> = devs.filters.iter().map(|f| (f.kind.as_str(), f.or, f.not)).collect();
    assert_eq!(kinds, vec![("FilterGroup", false, false), ("FilterCollection", false, false), ("FilterSite", false, true)]);
    let inner: Vec<_> = devs.filters[1].children.iter().map(|f| (f.attr("type"), f.or)).collect();
    assert_eq!(inner, vec![("NETBIOS", false), ("DNS", true)]);
}

/// LINUX01, maybe in Linux Servers, at some site.
struct Lab {
    dns: &'static str,
    site: &'static str,
    in_linux_servers: bool,
}

impl Facts for Lab {
    fn computer_name(&self, netbios: bool) -> Option<String> {
        Some(if netbios { "LINUX01".into() } else { self.dns.into() })
    }
    fn member_of(&self, user_context: bool, sid: &str, _name: &str, _local: bool) -> Option<bool> {
        Some(!user_context && self.in_linux_servers && sid == format!("{DOMAIN_SID}-1110"))
    }
    fn user_is(&self, _sid: &str, _name: &str) -> Option<bool> {
        Some(false)
    }
    fn dn(&self, _user_context: bool) -> Option<String> {
        None
    }
    fn site(&self) -> Option<String> {
        Some(self.site.into())
    }
    fn addresses(&self) -> Vec<IpAddr> {
        Vec::new()
    }
    fn path_exists(&self, _path: &str, _folder: bool) -> bool {
        false
    }
    fn variable(&self, _name: &str) -> Option<String> {
        None
    }
    fn ran_once(&self, _id: &str) -> bool {
        false
    }
}

#[test]
fn fixture_targeting() {
    let f = gpp::parse(&fixture("Groups.xml")).unwrap();
    let devs = &f.items[2];
    let lab = |dns, site, in_linux_servers| gpp::evaluate(&devs.filters, &Lab { dns, site, in_linux_servers });
    assert_eq!(lab("linux01.corp.example.com", "Default-First-Site-Name", true), Targeting::Apply);
    assert_eq!(lab("web01.lab.corp.example.com", "Default-First-Site-Name", true), Targeting::Apply);
    assert_eq!(lab("linux01.corp.example.com", "Branch-Office", true), Targeting::NotTargeted);
    assert_eq!(lab("linux01.corp.example.com", "Default-First-Site-Name", false), Targeting::NotTargeted);

    let f = gpp::parse(&fixture("Groups-unsupported-filter.xml")).unwrap();
    assert_eq!(gpp::evaluate(&f.items[0].filters, &Lab { dns: "", site: "", in_linux_servers: true }), Targeting::Unsupported("FilterWmi".into()));
}

#[test]
fn environment_variables_xml() {
    let f = gpp::parse(&fixture("EnvironmentVariables.xml")).unwrap();
    assert_eq!((f.root.as_str(), f.clsid.as_str()), ("EnvironmentVariables", "{BF141A63-327B-438a-B9BF-2C188F13B7AD}"));
    let got: Vec<_> =
        f.items.iter().map(|i| (i.tag.as_str(), i.prop("name"), i.prop("value"), i.action, i.prop("user"), i.prop("partial"), i.remove_policy)).collect();
    assert_eq!(
        got,
        vec![
            ("EnvironmentVariable", "ACME_HOME", "%ProgramData%/Acme", Action::Update, "0", "0", false),
            ("EnvironmentVariable", "PATH", "/opt/acme/bin", Action::Update, "0", "1", true),
            ("EnvironmentVariable", "OLD_PROXY", "", Action::Delete, "0", "0", false),
            ("EnvironmentVariable", "ACME_USER", "%ComputerName%", Action::Create, "1", "0", false),
        ]
    );
    assert!(f.items.iter().all(|i| i.clsid == "{78570023-8373-4a19-BA80-2F150738EA19}"));
    assert_eq!(f.items[0].attrs.get("status").map(String::as_str), Some("ACME_HOME = %ProgramData%/Acme"));
}

#[test]
fn files_xml() {
    let f = gpp::parse(&fixture("Files.xml")).unwrap();
    assert_eq!((f.root.as_str(), f.clsid.as_str()), ("Files", "{215B2E53-57CE-475c-80FE-9EEC14635851}"));
    let got: Vec<_> = f.items.iter().map(|i| (i.prop("fromPath"), i.prop("targetPath"), i.action, i.prop_bool("readOnly"), i.prop_bool("suppress"))).collect();
    assert_eq!(
        got,
        vec![
            (r"\\corp.example.com\NETLOGON\linux\acme.conf", "/etc/acme/acme.conf", Action::Update, true, false),
            (r"\\fs01.corp.example.com\deploy\acme\*.conf", r"%ProgramData%\Acme\conf.d", Action::Replace, false, true),
            ("", "/var/tmp/acme/*.tmp", Action::Delete, false, true),
            (r"\\corp.example.com\NETLOGON\acme.ini", r"C:\ProgramData\Acme\acme.ini", Action::Update, false, false),
        ]
    );
    assert!(f.items[0].remove_policy && f.items[3].prop_bool("hidden") && f.items[0].prop_bool("archive"));
    assert!(f.items.iter().all(|i| i.tag == "File" && i.clsid == "{50BE44C8-567A-4ed1-B1D0-9234FE1F38AF}"));
}

#[test]
fn folders_xml() {
    let f = gpp::parse(&fixture("Folders.xml")).unwrap();
    assert_eq!((f.root.as_str(), f.clsid.as_str()), ("Folders", "{77CC39E7-3D16-4f8f-AF86-EC0BBEE2C861}"));
    let [acme, old] = &f.items[..] else { panic!("{:?}", f.items) };
    assert_eq!((acme.tag.as_str(), acme.prop("path"), acme.action, acme.remove_policy), ("Folder", r"%ProgramData%\Acme", Action::Update, true));
    assert_eq!((old.prop("path"), old.action), ("/var/cache/acme-old", Action::Delete));
    let opts: Vec<bool> =
        ["deleteIgnoreErrors", "deleteFolder", "deleteSubFolders", "deleteFiles", "deleteReadOnly"].iter().map(|o| old.prop_bool(o)).collect();
    assert_eq!(opts, vec![true, true, true, true, false]);
    assert_eq!(acme.clsid, "{07DA02F5-F9CD-4397-A550-4AE21B6B4BD3}");
}

#[test]
fn shortcuts_xml() {
    let f = gpp::parse(&fixture("Shortcuts.xml")).unwrap();
    assert_eq!((f.root.as_str(), f.clsid.as_str()), ("Shortcuts", "{872ECB34-B2EC-401b-A585-D32574AA90EE}"));
    let got: Vec<_> = f.items.iter().map(|i| (i.name.as_str(), i.prop("targetType"), i.prop("targetPath"), i.prop("shortcutPath"))).collect();
    assert_eq!(
        got,
        vec![
            ("Intranet", "URL", "https://intranet.corp.example.com/", r"%StartMenuDir%\Intranet"),
            ("Acme Tool", "FILESYSTEM", "/opt/acme/bin/acme", r"%CommonProgramsDir%\Acme Tool"),
            ("Control Panel", "SHELL", "Control Panel", r"%StartMenuDir%\Control Panel"),
        ]
    );
    let tool = &f.items[1];
    assert_eq!(
        (tool.prop("arguments"), tool.prop("startIn"), tool.prop("iconPath"), tool.prop("window")),
        ("--profile \"Default Profile\"", r"%ProgramData%\Acme", "/opt/acme/share/acme.png", "MAX")
    );
    assert_eq!(f.items[0].prop("comment"), "Company intranet");
    assert!(f.items.iter().all(|i| i.tag == "Shortcut" && i.clsid == "{4F2F7C55-2790-433e-8127-0739D1CFA327}" && i.action == Action::Update));
}

/// Files under `fixtures/gpp/gpmc/` were saved by the Group Policy Management
/// Editor of Windows Server 2025 (one GPO, items made in the editor's dialogs),
/// byte for byte except for names: the domain, host, account and domain SID were
/// replaced with `corp.example.com`, `dc01`, `LINUX01`, `CORP\gpadmin`,
/// `CORP\Linux Admins` and `S-1-5-21-1111111111-2222222222-3333333333`. GPMC writes
/// UTF-8 **without** a byte order mark, CRLF, a tab before each later item, and
/// `<Task version="1.2">` without the Task Scheduler namespace.
fn gpmc(name: &str) -> gpp::PreferenceFile {
    let bytes = fixture(&format!("gpmc/{name}"));
    assert!(!bytes.starts_with(b"\xEF\xBB\xBF") && bytes.windows(2).any(|w| w == b"\r\n"), "{name}: not as GPMC writes it");
    gpp::parse(&bytes).unwrap()
}

#[test]
fn gpmc_saved_computer_preferences() {
    let g = gpmc("Machine-Groups.xml");
    let [admins] = &g.items[..] else { panic!("{:?}", g.items) };
    assert_eq!((admins.name.as_str(), admins.action, admins.prop("groupSid")), ("Administrators (built-in)", Action::Update, "S-1-5-32-544"));
    let m = admins.properties.child("Members").unwrap().children_named("Member").next().unwrap();
    assert_eq!((m.attr("name"), m.attr("action")), (Some("CORP\\Linux Admins"), Some("ADD")));
    assert_eq!(m.attr("sid"), Some("S-1-5-21-1111111111-2222222222-3333333333-1118"));

    let e = gpmc("Machine-EnvironmentVariables.xml");
    let got: Vec<_> = e.items.iter().map(|i| (i.prop("name"), i.prop("value"), i.prop("user"), i.prop("partial"))).collect();
    assert_eq!(got, vec![("GPMC_SYS", "from-gpmc", "0", "0"), ("PATH", "/opt/gpmc/bin", "0", "1")]);
    // The editor's item-level targeting: Computer Name, NetBIOS.
    let lab = Lab { dns: "linux01.corp.example.com", site: "", in_linux_servers: false };
    assert_eq!(gpp::evaluate(&e.items[0].filters, &lab), Targeting::Apply);
    assert!(e.items[1].filters.is_empty());

    // The Files dialog refuses "/" in a destination ("A character in the file name is
    // invalid"): admins type backslashes, which lgp reads as a Linux path.
    let f = gpmc("Machine-Files.xml");
    let got: Vec<_> = f.items.iter().map(|i| (i.prop("fromPath"), i.prop("targetPath"), i.action, i.remove_policy)).collect();
    assert_eq!(
        got,
        vec![
            (r"\\dc01.corp.example.com\deploy\linux\hello.txt", r"\var\lib\gpmc\hello.txt", Action::Replace, true),
            (r"\\dc01.corp.example.com\deploy\linux\*.conf", r"\etc\gpmc", Action::Update, false),
        ]
    );
    let linux: Vec<_> = f.items.iter().map(|i| gpp::vars::linux_path(i.prop("targetPath"))).collect();
    assert_eq!(linux, vec![Some("/var/lib/gpmc/hello.txt".to_string()), Some("/etc/gpmc".to_string())]);

    // The Folders dialog takes "/" as it is.
    let d = gpmc("Machine-Folders.xml");
    assert_eq!((d.items[0].prop("path"), d.items[0].action), ("/var/lib/gpmc/data", Action::Update));

    // A computer shortcut gets userContext="1" from the editor.
    let s = gpmc("Machine-Shortcuts.xml");
    let sc = &s.items[0];
    assert_eq!(
        (sc.prop("targetType"), sc.prop("targetPath"), sc.prop("shortcutPath")),
        ("URL", "https://intranet.corp.example.com/gpmc", r"%StartMenuDir%\GPMC Intranet")
    );
    assert!(sc.user_context);

    let t = gpmc("Machine-ScheduledTasks.xml");
    let task = &t.items[0];
    assert_eq!((task.tag.as_str(), task.prop("runAs"), task.prop("logonType")), ("TaskV2", r"NT AUTHORITY\System", "InteractiveToken"));
    assert!(task.properties.child("Task").is_some());
}

#[test]
fn gpmc_saved_user_preferences() {
    let d = gpmc("User-Drives.xml");
    let drive = &d.items[0];
    assert_eq!((drive.name.as_str(), drive.action), ("G:", Action::Update));
    assert_eq!(
        (drive.prop("path"), drive.prop("label"), drive.prop("letter"), drive.prop("persistent")),
        (r"\\dc01.corp.example.com\deploy\linux", "GPMC Share", "G", "0")
    );

    let e = gpmc("User-EnvironmentVariables.xml");
    assert_eq!((e.items[0].prop("name"), e.items[0].prop("value"), e.items[0].prop("user")), ("GPMC_USER", "from-gpmc", "1"));
}
