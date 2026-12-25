//! `policies/frozen.txt` lists what GPOs store for every Linux policy (task
//! iface-admx-freeze): the registry key, value names and list subkeys, value
//! types and enum values. GPOs in the field hold these names, so a 1.x release
//! must keep them (docs/COMPATIBILITY.md, section 1 and the semver rules).
//!
//! AC1: the file is what [`render`] makes of policies/linux.yaml, and any
//! difference fails with a message naming the policy and the kind of change.
//! AC2: a Registry.pol written with every frozen name applies. The review made
//! no rename (each inconsistency it found was cheaper to keep than to alias:
//! see the admx-freeze stream notes), so the frozen names are the alpha names.
//! AC3: the review's fix: the category `Linux_Security` is named for what it holds.
//! AC4: the regenerated ADML and the CHANGELOG entry.

use crate::defs::{Definitions, Element, Settings};
use crate::registry::{PolicyRegistry, Source};
use crate::regpol::{self, PolEntry, RegValue};
use std::collections::BTreeMap;

const FROZEN: &str = include_str!("../../../policies/frozen.txt");

const HEADER: &str = "\
# The names GPOs store for the Linux policies, frozen for lgp 1.x (docs/COMPATIBILITY.md,
# section 1). Generated from policies/linux.yaml; the admx_freeze tests in
# crates/lgp-core/src/frozen_tests.rs fail when linux.yaml no longer matches this file.
#
# A new policy, element or enum value is a minor change: add the line the test prints.
# Changing or removing a line breaks every GPO that stores the old name: that is a
# major-version change, made only by editing this file by hand.
#
# Columns: <policy>[.<element>]  <class>  <key under @root>  <value name, or list subkey>
# <type>  [<enum values>]. Types: state (DWORD 1 Enabled, 0 Disabled), boolean and decimal
# (DWORD), text and enum (REG_SZ), multitext (REG_MULTI_SZ), list (subkey with Item1,
# Item2, ...), list-named (subkey with one value per name).
# An enum value's spaces, commas and % are written %20, %2C and %25. A line @category.<id>
# has the category's parent (- for none).
";

/// One frozen line: a policy (`SshBanner`), one of its elements (`SshBanner.Text`),
/// or a name of the whole file (`@root`, `@category.Linux_SSH`), which has only a value.
#[derive(Debug, Clone, PartialEq)]
struct Entry {
    class: String,
    key: String,
    value: String,
    kind: String,
    enum_values: Vec<String>,
}

fn global(value: &str) -> Entry {
    Entry { class: String::new(), key: String::new(), value: value.to_owned(), kind: String::new(), enum_values: Vec::new() }
}

/// What `d` stores, in the order of linux.yaml.
fn entries(d: &Definitions) -> Vec<(String, Entry)> {
    let mut out =
        vec![("@namespace".to_owned(), global(&d.namespace)), ("@prefix".to_owned(), global(&d.prefix)), ("@root".to_owned(), global(&d.registry_root))];
    out.extend(d.categories.iter().map(|c| (format!("@category.{}", c.id), global(c.parent.as_deref().unwrap_or("-")))));
    for p in &d.policies {
        let key = d.policy_key(p);
        let rel = key.strip_prefix(&format!("{}\\", d.registry_root)).unwrap_or(&key).to_owned();
        let class = p.class.admx().to_owned();
        let entry =
            |value: String, kind: &str, enum_values: Vec<String>| Entry { class: class.clone(), key: rel.clone(), value, kind: kind.to_owned(), enum_values };
        out.push((p.id.clone(), entry(p.id.clone(), "state", Vec::new())));
        for e in &p.elements {
            let value_name = Definitions::element_value_name(p, e);
            let list_subkey = || d.list_key(p, e).strip_prefix(&format!("{key}\\")).unwrap_or_default().to_owned();
            let item = match e {
                Element::Boolean { .. } => entry(value_name, "boolean", Vec::new()),
                Element::Decimal { .. } => entry(value_name, "decimal", Vec::new()),
                Element::Text { .. } => entry(value_name, "text", Vec::new()),
                Element::MultiText { .. } => entry(value_name, "multitext", Vec::new()),
                Element::Enum { items, .. } => entry(value_name, "enum", items.iter().map(|i| i.value.clone()).collect()),
                Element::List { explicit_value: false, .. } => entry(list_subkey(), "list", Vec::new()),
                Element::List { explicit_value: true, .. } => entry(list_subkey(), "list-named", Vec::new()),
            };
            out.push((format!("{}.{}", p.id, e.id()), item));
        }
    }
    out
}

/// An enum value as one item of a comma-separated column: percent-encoded where it
/// would break the column (issue #104), `%` alone for an empty one.
fn encode(value: &str) -> String {
    if value.is_empty() {
        return "%".to_owned();
    }
    let mut o = String::new();
    for c in value.chars() {
        if c == '%' || c == ',' || c.is_whitespace() {
            o.extend(c.to_string().bytes().map(|b| format!("%{b:02X}")));
        } else {
            o.push(c);
        }
    }
    o
}

fn decode(item: &str) -> Option<String> {
    if item == "%" {
        return Some(String::new());
    }
    let mut parts = item.split('%');
    let mut o = parts.next()?.as_bytes().to_vec();
    for p in parts {
        o.push(u8::from_str_radix(p.get(..2)?, 16).ok()?);
        o.extend_from_slice(&p.as_bytes()[2..]);
    }
    String::from_utf8(o).ok()
}

fn columns(id: &str, e: &Entry) -> Vec<String> {
    if id.starts_with('@') {
        return vec![id.to_owned(), e.value.clone()];
    }
    let mut c = vec![id.to_owned(), e.class.clone(), e.key.clone(), e.value.clone(), e.kind.clone()];
    if !e.enum_values.is_empty() {
        c.push(e.enum_values.iter().map(|v| encode(v)).collect::<Vec<_>>().join(","));
    }
    c
}

/// The file as generated from `d`: [`HEADER`], then one line per entry, in aligned columns.
fn render(d: &Definitions) -> String {
    let rows: Vec<Vec<String>> = entries(d).iter().map(|(id, e)| columns(id, e)).collect();
    for c in rows.iter().flatten() {
        assert!(!c.is_empty() && !c.contains(char::is_whitespace), "a frozen name cannot be empty or hold a space: {c:?}");
    }
    let mut width = [0usize; 6];
    for r in rows.iter().filter(|r| !r[0].starts_with('@')) {
        for (w, c) in width.iter_mut().zip(r) {
            *w = (*w).max(c.len());
        }
    }
    let mut o = HEADER.to_owned();
    for r in rows {
        let last = r.len() - 1;
        let cells: Vec<String> =
            r.iter().enumerate().map(|(i, c)| if i == last || r[0].starts_with('@') { c.clone() } else { format!("{c:w$}", w = width[i]) }).collect();
        o.push_str(&cells.join("  "));
        o.push('\n');
    }
    o
}

fn parse(text: &str) -> Result<BTreeMap<String, Entry>, String> {
    let mut out = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let c: Vec<&str> = line.split_whitespace().collect();
        let entry = match c.as_slice() {
            [id, value] if id.starts_with('@') => global(value),
            [_, class, key, value, kind] | [_, class, key, value, kind, _] => Entry {
                class: (*class).to_owned(),
                key: (*key).to_owned(),
                value: (*value).to_owned(),
                kind: (*kind).to_owned(),
                enum_values: match c.get(5) {
                    Some(v) => v.split(',').map(decode).collect::<Option<_>>().ok_or_else(|| format!("policies/frozen.txt line {}: bad %XX in {v}", n + 1))?,
                    None => Vec::new(),
                },
            },
            _ => return Err(format!("policies/frozen.txt line {}: cannot read {line:?}", n + 1)),
        };
        if out.insert(c[0].to_owned(), entry).is_some() {
            return Err(format!("policies/frozen.txt line {}: {} is listed twice", n + 1, c[0]));
        }
    }
    Ok(out)
}

/// One difference between the frozen names and linux.yaml.
#[derive(Debug)]
struct Change {
    id: String,
    what: String,
    major: bool,
    /// For a minor change, the line(s) to put in the file.
    lines: Vec<String>,
}

fn class_label(class: &str) -> &str {
    match class {
        "Machine" => "Computer Configuration (Machine)",
        "User" => "User Configuration (User)",
        other => other,
    }
}

fn differences(frozen: &BTreeMap<String, Entry>, now: &[(String, Entry)]) -> Vec<Change> {
    let line = |id: &str, e: &Entry| columns(id, e).join("  ");
    // The policy an element belongs to; `@category.Linux_SSH` stands for itself.
    let parent = |id: &str| id.split_once('.').filter(|_| !id.starts_with('@')).map(|(p, _)| p.to_owned());
    let mut out = Vec::new();
    for (id, old) in frozen {
        if now.iter().any(|(n, _)| n == id) {
            continue;
        }
        let what = match (id.starts_with('@'), parent(id)) {
            (true, _) => format!("removed (it was {})", old.value),
            (false, Some(_)) => "element removed or renamed: GPOs that set it lose the setting".to_owned(),
            (false, None) => "policy removed or renamed: GPOs that set it lose the setting".to_owned(),
        };
        out.push(Change { id: id.clone(), what, major: true, lines: Vec::new() });
    }
    for (id, new) in now {
        let Some(old) = frozen.get(id) else {
            match parent(id) {
                // Reported with its policy.
                Some(p) if !frozen.contains_key(&p) => {}
                Some(_) => out.push(Change { id: id.clone(), what: "new element".into(), major: false, lines: vec![line(id, new)] }),
                None => {
                    let mut lines = vec![line(id, new)];
                    lines.extend(now.iter().filter(|(n, _)| parent(n).as_deref() == Some(id.as_str())).map(|(n, e)| line(n, e)));
                    let what = if id.starts_with('@') { "new file-wide name" } else { "new policy" };
                    out.push(Change { id: id.clone(), what: what.into(), major: false, lines });
                }
            }
            continue;
        };
        let mut change =
            |what: String, major: bool| out.push(Change { id: id.clone(), what, major, lines: if major { Vec::new() } else { vec![line(id, new)] } });
        // Registry key and value names are case-insensitive (Windows, and lgp's
        // PolicyRegistry); enum values are compared as stored.
        let names = [("registry key", &old.key, &new.key), (if id.starts_with('@') { "value" } else { "value name" }, &old.value, &new.value)];
        for (name, a, b) in names.into_iter().filter(|(_, a, b)| a != b) {
            if a.eq_ignore_ascii_case(b) {
                change(format!("{name} changed from {a} to {b} in case only (harmless: registry names are case-insensitive)"), false);
            } else {
                change(format!("{name} changed from {a} to {b}"), true);
            }
        }
        if old.class != new.class {
            change(format!("moved from {} to {}", class_label(&old.class), class_label(&new.class)), true);
        }
        if old.kind != new.kind {
            change(format!("type changed from {} to {}", old.kind, new.kind), true);
        }
        let removed: Vec<&str> = old.enum_values.iter().filter(|v| !new.enum_values.contains(v)).map(String::as_str).collect();
        let added: Vec<&str> = new.enum_values.iter().filter(|v| !old.enum_values.contains(v)).map(String::as_str).collect();
        if !removed.is_empty() {
            change(format!("enum value removed or renamed: {} (GPOs that chose it lose the setting)", removed.join(", ")), true);
        }
        if !added.is_empty() {
            change(format!("enum value added: {}", added.join(", ")), false);
        }
    }
    out
}

fn report(changes: &[Change]) -> String {
    let mut o = String::from("policies/linux.yaml no longer matches policies/frozen.txt, the names GPOs store:\n");
    for c in changes {
        let kind = if c.major { "MAJOR change" } else { "minor change" };
        o.push_str(&format!("  {}: {} ({kind})\n", c.id, c.what));
        for l in &c.lines {
            o.push_str(&format!("      {l}\n"));
        }
    }
    if changes.iter().any(|c| c.major) {
        o.push_str(
            "A MAJOR change breaks every GPO that stores the old name (docs/COMPATIBILITY.md, Semver rules): a 1.x release \
             must keep the frozen names, so put them back in policies/linux.yaml. Only a major release may change them, \
             by editing policies/frozen.txt by hand.\n",
        );
    }
    if changes.iter().any(|c| !c.major) {
        o.push_str("A minor change (a new name) is allowed: put the lines shown in policies/frozen.txt, replacing the line of the same name.\n");
    }
    o
}

#[test]
fn admx_freeze_ac1_frozen_file_matches_linux_yaml() {
    let frozen = parse(FROZEN).unwrap_or_else(|e| panic!("{e}"));
    let changes = differences(&frozen, &entries(Definitions::builtin()));
    assert!(changes.is_empty(), "{}", report(&changes));
    // What the generator writes reads back as the same entries.
    let rendered = parse(&render(Definitions::builtin())).unwrap();
    assert!(differences(&rendered, &entries(Definitions::builtin())).is_empty());
    assert_eq!(rendered.len(), frozen.len());
}

fn element_mut<'a>(d: &'a mut Definitions, policy: &str, element: &str) -> &'a mut Element {
    let p = d.policies.iter_mut().find(|p| p.id == policy).unwrap();
    p.elements.iter_mut().find(|e| e.id() == element).unwrap()
}

#[test]
fn admx_freeze_ac1_names_the_policy_and_the_kind_of_change() {
    let frozen = parse(FROZEN).unwrap();
    let mut d = Definitions::builtin().clone();
    d.policies.iter_mut().find(|p| p.id == "SshBanner").unwrap().id = "SshLoginBanner".into();
    d.policies.iter_mut().find(|p| p.id == "Motd").unwrap().key = "MessageOfTheDay".into();
    d.policies.iter_mut().find(|p| p.id == "LogonRestrict").unwrap().key = "LOGON".into();
    d.policies.iter_mut().find(|p| p.id == "UserGnomeWallpaper").unwrap().class = crate::defs::PolicyClass::Machine;
    *element_mut(&mut d, "SshMaxAuthTries", "Tries") = Element::Text { id: "Tries".into(), label: "Attempts:".into(), default: None };
    if let Element::Enum { items, .. } = element_mut(&mut d, "SshPermitRootLogin", "Mode") {
        items.retain(|i| i.value != "yes");
    }
    if let Element::Enum { items, .. } = element_mut(&mut d, "SelinuxMode", "Mode") {
        items.push(crate::defs::EnumItem { name: "Disabled".into(), value: "disabled".into() });
    }
    d.policies.iter_mut().find(|p| p.id == "SudoRules").unwrap().elements.push(Element::Boolean {
        id: "Validate".into(),
        label: "Validate".into(),
        default: true,
    });

    let changes = differences(&frozen, &entries(&d));
    let find =
        |id: &str, what: &str| changes.iter().find(|c| c.id == id && c.what.contains(what)).unwrap_or_else(|| panic!("no change {id}: {what} in {changes:#?}"));
    let major = [
        ("SshBanner", "policy removed or renamed"),
        ("SshBanner.Text", "element removed or renamed"),
        ("Motd", "registry key changed from Messages to MessageOfTheDay"),
        ("Motd.Text", "registry key changed from Messages to MessageOfTheDay"),
        ("UserGnomeWallpaper", "moved from User Configuration (User) to Computer Configuration (Machine)"),
        ("SshMaxAuthTries.Tries", "type changed from decimal to text"),
        ("SshPermitRootLogin.Mode", "enum value removed or renamed: yes"),
    ];
    for (id, what) in major {
        assert!(find(id, what).major, "{id} {what} is major");
    }
    let minor = [
        ("SshLoginBanner", "new policy"),
        ("LogonRestrict", "in case only"),
        ("SelinuxMode.Mode", "enum value added: disabled"),
        ("SudoRules.Validate", "new element"),
    ];
    for (id, what) in minor {
        let c = find(id, what);
        assert!(!c.major && !c.lines.is_empty(), "{id} {what} is minor, with the line to add");
    }
    // A new policy's elements come with it, not as changes of their own.
    assert_eq!(
        find("SshLoginBanner", "new policy").lines,
        vec!["SshLoginBanner  Machine  SSH  SshLoginBanner  state", "SshLoginBanner.Text  Machine  SSH  SshLoginBanner_Text  multitext"]
    );
    assert!(!changes.iter().any(|c| c.id == "SshLoginBanner.Text"));
    // And the elements of the moved policies: LogonRestrict's three lists (case
    // only) and UserGnomeWallpaper's three elements (class).
    assert_eq!(changes.len(), major.len() + minor.len() + 3 + 3, "{changes:#?}");
    assert!(changes.iter().any(|c| c.id == "UserGnomeWallpaper.Style" && c.major && c.what.starts_with("moved from User")));

    let msg = report(&changes);
    assert!(msg.contains("SshBanner: policy removed or renamed: GPOs that set it lose the setting (MAJOR change)"), "{msg}");
    assert!(msg.contains("major release may change them, by editing policies/frozen.txt by hand"), "{msg}");
    assert!(msg.contains("SelinuxMode.Mode: enum value added: disabled (minor change)"), "{msg}");

    // A file that cannot be read says which line.
    assert!(parse("Foo  Machine\n").unwrap_err().contains("line 1"));
    assert!(parse("@root A\n@root B\n").unwrap_err().contains("listed twice"));
}

/// A GPO written by an alpha release, with every frozen name (taken from the file,
/// not from the code that reads it), applies: each policy is Enabled and each
/// element reads back what the GPO stores. Values differ from the defaults, so a
/// name lgp does not read cannot pass by falling back to a default.
#[test]
fn admx_freeze_ac2_a_gpo_written_with_every_frozen_name_applies() {
    let frozen = parse(FROZEN).unwrap();
    let d = Definitions::builtin();
    let root = &frozen["@root"].value;
    let element = |id: &str| {
        let (p, e) = id.split_once('.').unwrap();
        d.policy(p).unwrap_or_else(|| panic!("no policy {p}")).elements.iter().find(|x| x.id() == e).unwrap_or_else(|| panic!("no element {id}"))
    };
    let enum_choice = |id: &str, e: &Entry| match element(id) {
        Element::Enum { items, default, .. } => e.enum_values.iter().find(|v| **v != items[*default].value).unwrap().clone(),
        _ => panic!("{id} is not an enum"),
    };
    let bool_choice = |id: &str| matches!(element(id), Element::Boolean { default: false, .. });
    let items = frozen.iter().filter(|(id, _)| !id.starts_with('@'));

    let mut pol = Vec::new();
    for (id, e) in items.clone() {
        let key = format!("{root}\\{}", e.key);
        let value = match e.kind.as_str() {
            "state" => RegValue::Dword(1),
            "boolean" => RegValue::Dword(bool_choice(id) as u32),
            "decimal" => RegValue::Dword(7),
            "text" => RegValue::String(format!("text of {id}")),
            "multitext" => RegValue::MultiString(vec![format!("line 1 of {id}"), "line 2".into()]),
            "enum" => RegValue::String(enum_choice(id, e)),
            "list" => {
                pol.push(PolEntry::new(format!("{key}\\{}", e.value), "Item1", &RegValue::String(format!("item of {id}"))));
                continue;
            }
            "list-named" => {
                pol.push(PolEntry::new(format!("{key}\\{}", e.value), "name1", &RegValue::String(format!("value of {id}"))));
                continue;
            }
            other => panic!("{id}: unknown type {other}"),
        };
        pol.push(PolEntry::new(&key, &e.value, &value));
    }
    let mut reg = PolicyRegistry::new();
    reg.apply(&regpol::parse(&regpol::write(&pol)).unwrap(), &Source::new("{ALPHA}", "Alpha GPO"));

    let s = Settings::new(d, &reg);
    for (id, e) in items {
        let Some((p, el)) = id.split_once('.') else {
            assert!(s.policy(id).enabled(), "{id} is not Enabled");
            continue;
        };
        let v = s.policy(p);
        match e.kind.as_str() {
            "boolean" => assert_eq!(v.bool(el), bool_choice(id), "{id}"),
            "decimal" => assert_eq!(v.decimal(el), 7, "{id}"),
            "text" => assert_eq!(v.text(el), format!("text of {id}")),
            "multitext" => assert_eq!(v.lines(el), vec![format!("line 1 of {id}"), "line 2".into()]),
            "enum" => assert_eq!(v.choice(el), Ok(enum_choice(id, e)), "{id}"),
            "list" => assert_eq!(v.list(el), vec![format!("item of {id}")]),
            "list-named" => assert_eq!(v.pairs(el), vec![("name1".into(), format!("value of {id}"))]),
            other => panic!("{id}: unknown type {other}"),
        }
    }
}

/// A category renamed or moved in the tree is a major change, a new one minor (issue #105).
#[test]
fn admx_freeze_category_ids_are_frozen() {
    let frozen = parse(FROZEN).unwrap();
    let mut d = Definitions::builtin().clone();
    d.categories.iter_mut().find(|c| c.id == "Linux_SSH").unwrap().id = "Linux_OpenSSH".into();
    d.categories.iter_mut().find(|c| c.id == "Linux_Logon").unwrap().parent = Some("Linux_Security".into());
    let mut changes: Vec<_> = differences(&frozen, &entries(&d)).into_iter().map(|c| (c.id, c.what, c.major, c.lines)).collect();
    changes.sort();
    let s = str::to_owned;
    assert_eq!(
        changes,
        [
            (s("@category.Linux_Logon"), s("value changed from Linux to Linux_Security"), true, vec![]),
            (s("@category.Linux_OpenSSH"), s("new file-wide name"), false, vec![s("@category.Linux_OpenSSH  Linux")]),
            (s("@category.Linux_SSH"), s("removed (it was Linux)"), true, vec![]),
        ]
    );
}

/// An enum value may hold a space, a comma or a %: the line the test says to add
/// reads back as that value (issue #104).
#[test]
fn admx_freeze_enum_values_with_separators_round_trip() {
    let values = ["never", "when needed", "a,b", "50%", "%20", "", "caf\u{e9}\u{a0}x"];
    for v in values {
        let e = encode(v);
        assert!(!e.is_empty() && !e.contains([',', ' ', '\u{a0}']), "{v:?}: {e:?}");
        assert_eq!(decode(&e).as_deref(), Some(v), "{e:?}");
    }
    assert!(parse("P.E  Machine  K  V  enum  a%2\n").unwrap_err().contains("line 1"));

    let mut d = Definitions::builtin().clone();
    let Element::Enum { items, .. } = element_mut(&mut d, "SelinuxMode", "Mode") else { panic!("an enum") };
    items.extend(values.map(|v| crate::defs::EnumItem { name: v.into(), value: v.into() }));
    let changes = differences(&parse(FROZEN).unwrap(), &entries(&d));
    assert!(changes.len() == 1 && !changes[0].major, "{changes:#?}");
    let id = &changes[0].id;
    let text: String = FROZEN.lines().map(|l| if l.starts_with(&format!("{id} ")) { changes[0].lines[0].clone() } else { l.to_owned() } + "\n").collect();
    assert!(differences(&parse(&text).unwrap(), &entries(&d)).is_empty());
}

/// The review's one fix: SELinux, AppArmor and the certificate policies are not
/// about local accounts, so their category is "Security", not "Local Account Security".
#[test]
fn admx_freeze_ac3_the_security_category_names_what_it_holds() {
    let d = Definitions::builtin();
    for id in ["PasswordQuality", "PasswordAgeExistingAccounts", "SelinuxMode", "AppArmorComplainProfiles", "EnterpriseRoots", "SmartcardNtAuth"] {
        assert_eq!(d.category_path(&d.policy(id).unwrap().category), "Linux > Security", "{id}");
    }
    assert!(!d.categories.iter().any(|c| c.name.contains("Local Account")));
}

#[test]
fn admx_freeze_ac4_regenerated_adml_and_changelog() {
    let adml = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../admx/en-US/LinuxGP.adml")).unwrap();
    assert!(adml.contains(r#"<string id="Cat_Linux_Security">Security</string>"#));
    let changelog = include_str!("../../../CHANGELOG.md");
    let unreleased = &changelog[changelog.find("## [Unreleased]").unwrap()..];
    let unreleased = &unreleased[..unreleased[3..].find("\n## [").map_or(unreleased.len(), |i| i + 3)];
    for needle in ["policies/frozen.txt", "Linux > Security"] {
        assert!(unreleased.contains(needle), "CHANGELOG [Unreleased] does not mention {needle}");
    }
}
