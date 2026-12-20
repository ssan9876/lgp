//! Task iface-cli-contract, AC3: every `--json` output has a JSON Schema in
//! docs/schema/, and these tests validate real output against it.
//!
//! `lgp result --json` is lgp's only `--json` output (`--all-users` has no JSON
//! form: it needs `--html`). Its schema is docs/schema/rsop.schema.json. The
//! outputs come from the engine's test harness (an in-memory domain refreshed
//! online, offline and for a user), from every saved result `--all-users`
//! reads, and from a fixture that sets every field and every enum value.
//!
//! The validator is hand-written for the draft 2020-12 keywords the schema
//! uses; a keyword it does not know fails the test rather than being skipped.
//! It is stricter than the published schema in one way: a property the schema
//! does not declare fails, so a field the code adds or renames must be added to
//! the schema. (The published schema leaves additional properties open,
//! because a minor release may add one.) And every property and enum value the
//! schema declares must turn up in some validated output, so a field or value
//! the code drops cannot stay in the schema.

use crate::config::Config;
use crate::cse::gpp::{ItemOutcome, ItemResult};
use crate::cse::{CseResult, CseStatus, UserInfo};
use crate::engine::{Engine, SYSTEM_POLICIES};
use crate::link::LinkInfo;
use crate::rsop::{self, NativeSettings, Rsop, SchemaVersion};
use crate::source::testing::Fixture;
use crate::source::{Principal, Snapshot};
use crate::sys::{self, Sys};
use crate::{Cli, Exit};
use clap::Parser;
use lgp_core::defs::{Definitions, PolicyState, PolicySummary, SettingValue};
use lgp_core::gplink::{GpLink, LINK_DISABLED};
use lgp_core::gpo::{Gpo, Scope};
use lgp_core::regpol::{self, PolEntry, RegValue};
use lgp_core::resolve::{AppliedGpo, DeniedGpo, DenyReason, Som, SomKind};
use lgp_core::sid::{Sid, AUTHENTICATED_USERS};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

const SCHEMA: &str = include_str!("../../../docs/schema/rsop.schema.json");

/// Keywords the validator checks, and annotations it may ignore.
const CHECKED: &[&str] =
    &["type", "properties", "additionalProperties", "required", "items", "prefixItems", "minItems", "maxItems", "enum", "const", "minimum", "oneOf", "$ref"];
const ANNOTATIONS: &[&str] = &["$schema", "$id", "$comment", "$defs", "title", "description"];

fn schema() -> Value {
    serde_json::from_str(SCHEMA).expect("docs/schema/rsop.schema.json is not JSON")
}

/// A validator for the subset of draft 2020-12 in [`CHECKED`].
struct Validator {
    root: Value,
    /// Schema locations a valid instance used: `#/properties/x` for a property,
    /// `<location>/enum=<value>` for an enum value.
    seen: BTreeSet<String>,
}

impl Validator {
    fn new() -> Self {
        Validator { root: schema(), seen: BTreeSet::new() }
    }

    /// Every way `doc` breaks the schema; what a valid one used goes to [`Validator::seen`].
    fn errors(&mut self, doc: &Value) -> Vec<String> {
        let mut errors = Vec::new();
        let mut seen = BTreeSet::new();
        self.validate("#", &self.root, doc, "$", &mut errors, &mut seen);
        if errors.is_empty() {
            self.seen.extend(seen);
        }
        errors
    }

    fn check(&mut self, what: &str, doc: &Value) {
        let errors = self.errors(doc);
        assert!(errors.is_empty(), "{what} does not match docs/schema/rsop.schema.json:\n{}", errors.join("\n"));
    }

    fn validate(&self, loc: &str, schema: &Value, inst: &Value, at: &str, errors: &mut Vec<String>, seen: &mut BTreeSet<String>) {
        let s = schema.as_object().unwrap_or_else(|| panic!("{loc}: a schema must be an object"));
        for k in s.keys() {
            assert!(CHECKED.contains(&k.as_str()) || ANNOTATIONS.contains(&k.as_str()), "{loc}: the test's validator does not support keyword {k:?}");
        }
        if let Some(r) = s.get("$ref").and_then(Value::as_str) {
            let name = r.strip_prefix("#/$defs/").unwrap_or_else(|| panic!("{loc}: only #/$defs/ references are supported: {r}"));
            let target = self.root["$defs"].get(name).unwrap_or_else(|| panic!("{loc}: no $defs/{name}"));
            self.validate(&format!("#/$defs/{name}"), target, inst, at, errors, seen);
        }
        if let Some(t) = s.get("type") {
            let types: Vec<&str> = match t {
                Value::String(one) => vec![one.as_str()],
                Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
                _ => panic!("{loc}: bad type {t}"),
            };
            if !types.iter().any(|t| is_type(inst, t)) {
                errors.push(format!("{at}: {inst} is not of type {types:?}"));
                return;
            }
        }
        if let Some(c) = s.get("const") {
            if inst != c {
                errors.push(format!("{at}: {inst} is not {c}"));
            }
        }
        if let Some(values) = s.get("enum").and_then(Value::as_array) {
            if values.contains(inst) {
                seen.insert(format!("{loc}/enum={inst}"));
            } else {
                errors.push(format!("{at}: {inst} is not one of {values:?}"));
            }
        }
        if let (Some(min), Some(n)) = (s.get("minimum").and_then(Value::as_f64), inst.as_f64()) {
            if n < min {
                errors.push(format!("{at}: {n} < minimum {min}"));
            }
        }
        if let Some(obj) = inst.as_object() {
            for r in s.get("required").and_then(Value::as_array).into_iter().flatten() {
                let r = r.as_str().unwrap();
                if !obj.contains_key(r) {
                    errors.push(format!("{at}: required property {r:?} is missing"));
                }
            }
            // A map (`values_by_name`) gives its values' schema in `additionalProperties`.
            let props = s.get("properties").and_then(Value::as_object);
            let rest = s.get("additionalProperties");
            if props.is_some() || rest.is_some() {
                for (k, v) in obj {
                    match (props.and_then(|p| p.get(k)), rest) {
                        (Some(sub), _) => {
                            let l = format!("{loc}/properties/{k}");
                            seen.insert(l.clone());
                            self.validate(&l, sub, v, &format!("{at}.{k}"), errors, seen);
                        }
                        (None, Some(sub)) => self.validate(&format!("{loc}/additionalProperties"), sub, v, &format!("{at}.{k}"), errors, seen),
                        (None, None) => errors.push(format!("{at}: property {k:?} is not in the schema")),
                    }
                }
            }
        }
        if let Some(arr) = inst.as_array() {
            let prefix = s.get("prefixItems").and_then(Value::as_array).map_or(&[][..], Vec::as_slice);
            for (i, v) in arr.iter().enumerate() {
                let (l, sub) = match prefix.get(i) {
                    Some(p) => (format!("{loc}/prefixItems/{i}"), Some(p)),
                    None => (format!("{loc}/items"), s.get("items")),
                };
                if let Some(sub) = sub {
                    self.validate(&l, sub, v, &format!("{at}[{i}]"), errors, seen);
                }
            }
            let len = arr.len() as u64;
            if s.get("minItems").and_then(Value::as_u64).is_some_and(|m| len < m) || s.get("maxItems").and_then(Value::as_u64).is_some_and(|m| len > m) {
                errors.push(format!("{at}: {len} items is outside minItems/maxItems"));
            }
        }
        if let Some(branches) = s.get("oneOf").and_then(Value::as_array) {
            let mut passed = Vec::new();
            for (i, b) in branches.iter().enumerate() {
                let (mut e, mut sn) = (Vec::new(), BTreeSet::new());
                self.validate(&format!("{loc}/oneOf/{i}"), b, inst, at, &mut e, &mut sn);
                if e.is_empty() {
                    passed.push(sn);
                }
            }
            match passed.len() {
                1 => seen.extend(passed.pop().unwrap()),
                n => errors.push(format!("{at}: {inst} matches {n} of the oneOf branches at {loc}, not exactly one")),
            }
        }
    }

    /// Every property and enum value the schema declares, as [`Validator::seen`] names them.
    fn declared(loc: &str, schema: &Value, out: &mut BTreeSet<String>) {
        let Some(s) = schema.as_object() else { return };
        for (k, v) in s {
            match k.as_str() {
                "properties" | "$defs" => {
                    for (name, sub) in v.as_object().unwrap() {
                        let l = format!("{loc}/{k}/{name}");
                        if k == "properties" {
                            out.insert(l.clone());
                        }
                        Self::declared(&l, sub, out);
                    }
                }
                "items" | "additionalProperties" => Self::declared(&format!("{loc}/{k}"), v, out),
                "prefixItems" | "oneOf" => {
                    for (i, sub) in v.as_array().unwrap().iter().enumerate() {
                        Self::declared(&format!("{loc}/{k}/{i}"), sub, out);
                    }
                }
                "enum" => out.extend(v.as_array().unwrap().iter().map(|e| format!("{loc}/enum={e}"))),
                _ => {}
            }
        }
    }
}

fn is_type(v: &Value, t: &str) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.is_u64() || v.is_i64(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => panic!("unknown type {t}"),
    }
}

fn parse(what: &str, text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("{what} is not JSON: {e}\n{text}"))
}

fn add_gpo(sys: &Sys, snap: &mut Snapshot, name: &str, wmi: Option<&str>, machine: &[PolEntry], user: &[PolEntry]) -> GpLink {
    let guid = format!("{{{}}}", name.to_ascii_uppercase().replace(' ', "-"));
    let dir = sys.path(crate::ad::sysvol::gpo_cache_dir(&guid));
    for (half, entries) in [("Machine", machine), ("User", user)] {
        std::fs::create_dir_all(dir.join(half)).unwrap();
        std::fs::write(dir.join(half).join("Registry.pol"), regpol::write(entries)).unwrap();
    }
    std::fs::write(dir.join(".lgp-version"), "1").unwrap();
    let gpo = Gpo { guid: guid.clone(), display_name: name.into(), version: 1 | (1 << 16), wmi_filter: wmi.map(str::to_owned), ..Default::default() };
    snap.gpos.insert(guid.clone(), gpo);
    GpLink { gpo_dn: format!("cn={guid},cn=policies"), guid, options: 0 }
}

/// The real `lgp result --json` of a computer refreshed online and offline, of
/// a user, and of every saved result `--all-users` reads, from the engine's
/// test harness.
#[test]
fn ac3_result_json_from_the_harness_matches_the_schema_online_offline_user_and_all_users() {
    let (_d, sys, _fake) = sys::testing::sys();
    let d = Definitions::builtin();
    let motd = d.policy("Motd").unwrap();
    let mut machine = vec![
        PolEntry::new(d.policy_key(motd), "Motd", &RegValue::Dword(1)),
        PolEntry::new(d.policy_key(motd), "Motd_Text", &RegValue::MultiString(vec!["Authorized use only".into()])),
    ];
    machine.push(PolEntry::new(SYSTEM_POLICIES, "GroupPolicyRefreshTime", &RegValue::Dword(30)));
    let env = d.policy("UserEnvironmentVariables").unwrap();
    let user = [
        PolEntry::new(d.policy_key(env), "UserEnvironmentVariables", &RegValue::Dword(1)),
        PolEntry::new(d.list_key(env, &env.elements[0]), "EDITOR", &RegValue::String("nano".into())),
    ];
    let mut snap = Snapshot {
        dc: "dc1.corp.example.com".into(),
        site: Some("Default-First-Site-Name".into()),
        principal_dn: "CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com".into(),
        principal_sid: Some("S-1-5-21-1-2-3-1104".parse().unwrap()),
        sids: vec![Sid::well_known(AUTHENTICATED_USERS)],
        ..Default::default()
    };
    let base = add_gpo(&sys, &mut snap, "Linux Baseline", None, &machine, &user);
    let win = add_gpo(&sys, &mut snap, "Windows 11 Only", Some("[corp;{WIN};0]"), &machine, &[]);
    let mut off = add_gpo(&sys, &mut snap, "Switched Off", None, &machine, &[]);
    off.options = LINK_DISABLED;
    snap.soms = vec![Som { dn: "OU=Linux,DC=corp,DC=example,DC=com".into(), kind: SomKind::Ou, links: vec![off, win, base], block_inheritance: false }];
    let mut wmi = HashMap::new();
    let query = r"1;3;10;57;WQL;root\CIMv2;SELECT * FROM Win32_OperatingSystem WHERE ProductType = 1;";
    wmi.insert("[corp;{WIN};0]".to_string(), ("Windows 11".to_string(), query.to_string()));
    let cfg = Config {
        domain: "corp.example.com".into(),
        realm: "CORP.EXAMPLE.COM".into(),
        computer_account: "LINUX01$".into(),
        keytab: "/etc/krb5.keytab".into(),
        domain_controller: None,
        site: None,
        sssd_domain: None,
        network_timeout_secs: 5,
    };
    let engine = Engine::new(&sys, Some(&cfg));
    let src = Fixture { wmi, ..Fixture::new(&sys, snap) };
    let mut v = Validator::new();
    let result_json = |user: Option<&str>| crate::result_json(&sys, user).unwrap();

    // Online.
    engine.refresh(Some(&src), &Principal::Machine, None, vec![]).unwrap();
    let online = result_json(None);
    assert!(online.starts_with("{\n  \"schema_version\": 1,\n"), "{online}");
    let doc = parse("online", &online);
    v.check("lgp result --json (online)", &doc);
    assert_eq!((&doc["online"], &doc["applied"][0]["name"]), (&Value::Bool(true), &Value::from("Linux Baseline")));
    let mut reasons: Vec<&str> = doc["denied"].as_array().unwrap().iter().filter_map(|x| x["reason"]["reason"].as_str()).collect();
    reasons.sort_unstable();
    assert_eq!(reasons, ["link_disabled", "wmi_filter"], "{online}");
    // `values_by_name` is keyed by the frozen value name and typed (REV-compat-3).
    let motd = doc["settings"].as_array().unwrap().iter().find(|s| s["id"] == "Motd").expect("Motd is in effect");
    assert_eq!(motd["values_by_name"], serde_json::json!({ "Motd_Text": ["Authorized use only"] }), "{online}");

    // The user, on the same domain.
    let jdoe = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
    engine.refresh(Some(&src), &Principal::User { name: "jdoe".into(), ccache: None }, Some(&jdoe), vec![]).unwrap();
    let doc = parse("user", &result_json(Some("jdoe")));
    v.check("lgp result --user jdoe --json", &doc);
    assert_eq!((&doc["scope"], &doc["settings"][0]["id"]), (&Value::from("user"), &Value::from("UserEnvironmentVariables")));
    assert_eq!(doc["settings"][0]["values_by_name"], serde_json::json!({ "UserEnvironmentVariables_Variables": { "EDITOR": "nano" } }));

    // Offline, as `lgp update` runs it when the domain cannot be reached: no
    // source, the connect error, and the cached GPOs.
    engine.refresh(None, &Principal::Machine, None, vec!["cannot reach corp.example.com".into()]).unwrap();
    let doc = parse("offline", &result_json(None));
    v.check("lgp result --json (offline)", &doc);
    assert_eq!((&doc["online"], &doc["link"]), (&Value::Bool(false), &Value::Null));
    assert!(!doc["errors"].as_array().unwrap().is_empty());

    // Every saved result, as `--all-users` reads them: the files and `lgp result [--user] --json`.
    let mut keys = rsop::keys(&sys).unwrap();
    keys.sort();
    assert_eq!(keys, ["machine", "user-jdoe"]);
    for key in &keys {
        let file = std::fs::read_to_string(sys.path(format!("{}/rsop/{key}.json", crate::state_paths::STATE_DIR))).unwrap();
        v.check(&format!("/var/lib/lgp/rsop/{key}.json"), &parse(key, &file));
        let printed = result_json(key.strip_prefix("user-"));
        assert_eq!(printed, file, "lgp result --json must print the saved file");
    }
    // `--all-users` itself has no JSON form: it is a usage error.
    let e = Cli::try_parse_from(["lgp", "result", "--all-users", "--json"]).err().expect("--all-users --json must be refused");
    assert_eq!(Exit::of_parse_error(&e), Exit::Usage);
}

/// Every deny reason: the match fails to compile when a reason is added, so
/// that the fixture, and with it the schema, cannot miss it.
fn every_deny_reason() -> Vec<DenyReason> {
    let all = vec![
        DenyReason::LinkDisabled,
        DenyReason::InheritanceBlocked,
        DenyReason::Inaccessible,
        DenyReason::ScopeDisabled,
        DenyReason::Empty,
        DenyReason::SecurityFiltering,
        DenyReason::WmiFilter("Windows 11: not a Windows computer".into()),
    ];
    for r in &all {
        match r {
            DenyReason::LinkDisabled
            | DenyReason::InheritanceBlocked
            | DenyReason::Inaccessible
            | DenyReason::ScopeDisabled
            | DenyReason::Empty
            | DenyReason::SecurityFiltering
            | DenyReason::WmiFilter(_) => {}
        }
    }
    all
}

/// A `values_by_name` with every type of value: the match fails to compile
/// when a type is added, so that the fixture, and with it the schema, cannot miss it.
fn every_setting_value() -> BTreeMap<String, SettingValue> {
    let all = [
        ("Sudo_NoPassword", SettingValue::Bool(true)),
        ("Ssh_Tries", SettingValue::Number(4)),
        ("Ssh_Mode", SettingValue::Text("prohibit-password".into())),
        ("Motd_Text", SettingValue::List(vec!["Authorized use only".into(), "a, b | c".into()])),
        ("Sysctl_Parameters", SettingValue::Named(BTreeMap::from([("vm.swappiness".into(), "10".into())]))),
    ];
    for (_, v) in &all {
        match v {
            SettingValue::Bool(_) | SettingValue::Number(_) | SettingValue::Text(_) | SettingValue::List(_) | SettingValue::Named(_) => {}
        }
    }
    all.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

/// An RSOP with every field set and every enum value used (a match below fails
/// to compile when an enum gains a variant the fixture lacks).
fn every_field(scope: Scope) -> Rsop {
    let statuses = [CseStatus::Ok, CseStatus::NotApplicable, CseStatus::Error];
    let outcomes = [ItemOutcome::Applied, ItemOutcome::Skipped, ItemOutcome::Failed, ItemOutcome::Removed];
    let states = [PolicyState::NotConfigured, PolicyState::Enabled, PolicyState::Disabled];
    for s in statuses {
        match s {
            CseStatus::Ok | CseStatus::NotApplicable | CseStatus::Error => {}
        }
    }
    for o in outcomes {
        match o {
            ItemOutcome::Applied | ItemOutcome::Skipped | ItemOutcome::Failed | ItemOutcome::Removed => {}
        }
    }
    for s in states {
        match s {
            PolicyState::NotConfigured | PolicyState::Enabled | PolicyState::Disabled => {}
        }
    }
    match scope {
        Scope::Machine | Scope::User => {}
    }
    let items: Vec<ItemResult> = outcomes
        .iter()
        .map(|&outcome| ItemResult {
            gpo: "Linux Baseline".into(),
            kind: "Local user".into(),
            name: "svc-backup".into(),
            outcome,
            detail: Some("useradd exited 9".into()),
        })
        .collect();
    let extensions = statuses
        .iter()
        .map(|&status| CseResult {
            id: "packages".into(),
            name: "Packages".into(),
            status,
            changes: vec!["installed acme-agent".into()],
            warnings: vec!["acme-tools is not in any repository".into()],
            detail: Some("apt-get failed".into()),
            items: if status == CseStatus::Ok { items.clone() } else { vec![] },
        })
        .collect();
    let gpo = |name: &str| ("{31B2F340-016D-11D2-945F-00C04FB984F9}".to_owned(), name.to_owned(), "DC=corp,DC=example,DC=com".to_owned());
    Rsop {
        schema_version: SchemaVersion,
        scope,
        principal: "LINUX01$".into(),
        principal_dn: Some("CN=LINUX01,OU=Linux,DC=corp,DC=example,DC=com".into()),
        principal_sid: Some("S-1-5-21-1-2-3-1104".into()),
        sids: vec![AUTHENTICATED_USERS.into()],
        time: "2026-12-15 09:00:00 +01:00".into(),
        online: true,
        dc: Some("dc1.corp.example.com".into()),
        site: Some("Default-First-Site-Name".into()),
        link: Some(LinkInfo { kbps: Some(1_000_000), slow: false, threshold_kbps: 500, device: Some("eth0".into()) }),
        applied: vec![{
            let (guid, name, som) = gpo("Default Domain Policy");
            AppliedGpo { guid, name, som, enforced: true, version: 65537 }
        }],
        denied: every_deny_reason()
            .into_iter()
            .map(|reason| {
                let (guid, name, som) = gpo("Windows 11 Only");
                DeniedGpo { guid, name, som, reason }
            })
            .collect(),
        extensions,
        settings: states
            .iter()
            .map(|&state| PolicySummary {
                id: "Motd".into(),
                category: "Linux > Messages and Banners".into(),
                name: "Message of the day".into(),
                state,
                values: vec![("Text".into(), "Authorized use only".into())],
                values_by_name: every_setting_value(),
                winning_gpo: "Linux Baseline".into(),
            })
            .collect(),
        native: NativeSettings {
            refresh_minutes: Some(30),
            refresh_offset_minutes: Some(10),
            background_refresh_disabled: false,
            loopback_mode: Some(1),
            user_refresh_minutes: Some(45),
            user_refresh_offset_minutes: Some(5),
            user_refresh_disabled: true,
            slow_link_wwan: true,
            slow_link_allowed: vec!["{35378eac-683f-11d2-a89a-00c04fbbcfa2}".into()],
            change_watch_minutes: Some(5),
            change_watch_disabled: true,
        },
        errors: vec!["domain controller unreachable".into()],
        dry_run: false,
        watch_fingerprint: Some("0123456789abcdef".into()),
        watch_user_ticket: true,
        watch_read_at: Some("2026-12-15 09:00:00 +01:00".into()),
    }
}

/// Validated outputs must use every property and enum value the schema
/// declares, so that one the code stops writing cannot linger in the schema.
#[test]
fn ac3_every_field_and_enum_value_matches_the_schema_and_the_schema_declares_no_other() {
    let (_d, sys, _fake) = sys::testing::sys();
    let mut v = Validator::new();
    for (key, scope, user) in [("machine", Scope::Machine, None), ("user-jdoe", Scope::User, Some("jdoe"))] {
        rsop::save(&sys, key, &every_field(scope)).unwrap();
        let printed = parse(key, &crate::result_json(&sys, user).unwrap());
        v.check(&format!("every field ({key})"), &printed);
        // Each type of `values_by_name` reads back from the saved file as itself.
        assert_eq!(printed["settings"], serde_json::to_value(every_field(scope)).unwrap()["settings"], "{key}");
    }
    // The real refresh's shapes too (`link` null, `detail` null).
    let mut bare = every_field(Scope::Machine);
    bare.link = None;
    bare.extensions[0].detail = None;
    v.check("link and detail null", &serde_json::to_value(&bare).unwrap());

    let mut declared = BTreeSet::new();
    Validator::declared("#", &v.root, &mut declared);
    let unused: Vec<&String> = declared.difference(&v.seen).collect();
    assert!(unused.is_empty(), "docs/schema/rsop.schema.json declares what no output has: {unused:#?}");
}

/// The validator itself rejects what the schema forbids, so the tests above
/// cannot pass on a validator that accepts anything.
#[test]
fn ac3_the_validator_rejects_a_renamed_removed_or_mistyped_field() {
    let good = serde_json::to_value(every_field(Scope::Machine)).unwrap();
    let mut v = Validator::new();
    v.check("every field", &good);
    type Break = fn(&mut Value);
    let breaks: [(&str, Break); 10] = [
        ("removed field", |d| {
            d.as_object_mut().unwrap().remove("online");
        }),
        ("renamed field", |d| {
            let x = d.as_object_mut().unwrap().remove("dc").unwrap();
            d["domain_controller"] = x;
        }),
        ("mistyped field", |d| d["online"] = Value::from("yes")),
        ("unknown enum value", |d| d["extensions"][0]["status"] = Value::from("failed")),
        ("wmi_filter without its detail", |d| {
            d["denied"][6]["reason"].as_object_mut().unwrap().remove("detail");
        }),
        ("a pair of three", |d| d["settings"][0]["values"][0].as_array_mut().unwrap().push(Value::from("x"))),
        ("null in values_by_name", |d| d["settings"][0]["values_by_name"]["Ssh_Tries"] = Value::Null),
        ("a number in a values_by_name list", |d| d["settings"][0]["values_by_name"]["Motd_Text"][0] = Value::from(1)),
        ("a bool in a values_by_name map", |d| d["settings"][0]["values_by_name"]["Sysctl_Parameters"]["vm.swappiness"] = Value::Bool(true)),
        ("another schema_version", |d| d["schema_version"] = Value::from(2)),
    ];
    for (what, broken) in breaks {
        let mut doc = good.clone();
        broken(&mut doc);
        assert!(!Validator::new().errors(&doc).is_empty(), "the validator accepted a {what}");
    }
}

/// A result saved before `schema_version` existed (0.1.0-alpha.8), or with
/// this version, prints this binary's version; one saved by a newer lgp is
/// refused rather than printed as version 1, which it might not match.
#[test]
fn ac3_a_saved_result_prints_this_binarys_schema_version_and_a_newer_one_is_refused() {
    let (_d, sys, _fake) = sys::testing::sys();
    let path = format!("{}/rsop/machine.json", crate::state_paths::STATE_DIR);
    let save = |doc: &Value| sys.write_file(&path, serde_json::to_string(doc).unwrap().as_bytes(), 0o644).unwrap();
    let mut alpha8 = serde_json::to_value(every_field(Scope::Machine)).unwrap();
    alpha8.as_object_mut().unwrap().remove("schema_version");
    let mut current = alpha8.clone();
    current["schema_version"] = Value::from(rsop::SCHEMA_VERSION);
    for (what, saved) in [("an alpha.8 result", &alpha8), ("a version 1 result", &current)] {
        save(saved);
        let doc = parse(what, &crate::result_json(&sys, None).unwrap());
        assert_eq!(doc["schema_version"], Value::from(rsop::SCHEMA_VERSION), "{what}");
        Validator::new().check(what, &doc);
    }

    let mut newer = alpha8.clone();
    newer["schema_version"] = Value::from(rsop::SCHEMA_VERSION + 1);
    save(&newer);
    let err = format!("{:#}", crate::result_json(&sys, None).expect_err("a newer result must be refused"));
    assert!(err.starts_with("/var/lib/lgp/rsop/machine.json: it was written by a newer lgp (schema_version 2; this lgp reads up to 1)"), "{err}");
    // Deserialized without `rsop::load`'s check, it is refused too.
    assert!(serde_json::from_value::<Rsop>(newer).is_err());
}

/// REV-compat-3: a result saved before `values_by_name` existed reads back
/// with it empty, and `lgp result --json` prints `"values_by_name": {}`,
/// which the schema accepts.
#[test]
fn a_result_saved_without_values_by_name_prints_it_empty() {
    let (_d, sys, _fake) = sys::testing::sys();
    let mut old = serde_json::to_value(every_field(Scope::Machine)).unwrap();
    for s in old["settings"].as_array_mut().unwrap() {
        s.as_object_mut().unwrap().remove("values_by_name").expect("the fixture sets values_by_name");
    }
    let path = format!("{}/rsop/machine.json", crate::state_paths::STATE_DIR);
    sys.write_file(&path, serde_json::to_string(&old).unwrap().as_bytes(), 0o644).unwrap();
    let text = crate::result_json(&sys, None).unwrap();
    assert!(text.contains("\"values_by_name\": {}"), "{text}");
    let doc = parse("an old result", &text);
    Validator::new().check("a result saved without values_by_name", &doc);
    for s in doc["settings"].as_array().unwrap() {
        assert_eq!((&s["values_by_name"], &s["values"]), (&serde_json::json!({}), &serde_json::json!([["Text", "Authorized use only"]])));
    }
}
