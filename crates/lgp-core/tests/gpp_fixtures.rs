//! Group Policy Preferences fixtures.
//!
//! The files under `fixtures/gpp/` are hand-written to GPMC's format (Windows
//! Server 2025: one line after the XML declaration, CRLF, GPMC's element and
//! attribute names, casing and attribute order) pending a real GPMC export from
//! the lab. `Groups.xml` is UTF-8 with a byte order mark, as SYSVOL files often
//! are; `Groups-utf16.xml` is the same document in UTF-16LE with a byte order mark.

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
