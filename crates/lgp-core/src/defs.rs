//! Linux policy definitions and typed access to settings.
//!
//! `policies/linux.yaml` is the single source of truth. [`crate::admx`] turns
//! it into ADMX/ADML for GPMC, and the agent uses it to read settings back out
//! of the merged policy registry. Registry layout, under `registry_root\key`:
//!
//! * `<PolicyId>` = DWORD 1 (Enabled) or 0 (Disabled), absent = Not Configured
//! * `<PolicyId>_<ElementId>` = element value
//! * `<PolicyId>_<ElementId>` subkey = list element items

use crate::gpo::Scope;
use crate::registry::{PolicyRegistry, Source};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Deserialize)]
pub struct Definitions {
    pub namespace: String,
    pub prefix: String,
    pub registry_root: String,
    pub revision: String,
    pub display_name: String,
    pub description: String,
    pub supported_on: String,
    pub categories: Vec<Category>,
    pub policies: Vec<Policy>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Category {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum PolicyClass {
    Machine,
    User,
    Both,
}

impl PolicyClass {
    pub fn applies_to(self, scope: Scope) -> bool {
        matches!((self, scope), (PolicyClass::Both, _) | (PolicyClass::Machine, Scope::Machine) | (PolicyClass::User, Scope::User))
    }
    pub fn admx(self) -> &'static str {
        match self {
            PolicyClass::Machine => "Machine",
            PolicyClass::User => "User",
            PolicyClass::Both => "Both",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Policy {
    pub id: String,
    pub category: String,
    pub class: PolicyClass,
    pub key: String,
    pub name: String,
    pub explain: String,
    #[serde(default)]
    pub elements: Vec<Element>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Element {
    Boolean {
        id: String,
        label: String,
        #[serde(default)]
        default: bool,
    },
    Decimal {
        id: String,
        label: String,
        #[serde(default)]
        min: u32,
        #[serde(default = "default_max")]
        max: u32,
        #[serde(default)]
        default: u32,
    },
    Text {
        id: String,
        label: String,
        #[serde(default)]
        default: Option<String>,
    },
    MultiText {
        id: String,
        label: String,
    },
    Enum {
        id: String,
        label: String,
        items: Vec<EnumItem>,
        #[serde(default)]
        default: usize,
    },
    List {
        id: String,
        label: String,
        /// Admins enter name/value pairs (e.g. sysctl key and value).
        #[serde(default)]
        explicit_value: bool,
    },
}

fn default_max() -> u32 {
    2_147_483_647
}

impl Element {
    pub fn id(&self) -> &str {
        match self {
            Element::Boolean { id, .. }
            | Element::Decimal { id, .. }
            | Element::Text { id, .. }
            | Element::MultiText { id, .. }
            | Element::Enum { id, .. }
            | Element::List { id, .. } => id,
        }
    }
    pub fn label(&self) -> &str {
        match self {
            Element::Boolean { label, .. }
            | Element::Decimal { label, .. }
            | Element::Text { label, .. }
            | Element::MultiText { label, .. }
            | Element::Enum { label, .. }
            | Element::List { label, .. } => label,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnumItem {
    pub name: String,
    pub value: String,
}

#[derive(Debug, thiserror::Error)]
pub enum DefsError {
    #[error("policy definitions YAML: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("policy definitions: {0}")]
    Invalid(String),
}

impl Definitions {
    pub fn from_yaml(s: &str) -> Result<Self, DefsError> {
        let d: Definitions = serde_yaml::from_str(s)?;
        d.validate()?;
        Ok(d)
    }

    /// The definitions compiled into this binary.
    pub fn builtin() -> &'static Definitions {
        static DEFS: OnceLock<Definitions> = OnceLock::new();
        DEFS.get_or_init(|| Definitions::from_yaml(crate::BUILTIN_DEFINITIONS_YAML).expect("built-in policy definitions are valid"))
    }

    pub fn policy(&self, id: &str) -> Option<&Policy> {
        self.policies.iter().find(|p| p.id == id)
    }

    pub fn policy_key(&self, p: &Policy) -> String {
        format!("{}\\{}", self.registry_root, p.key)
    }

    pub fn element_value_name(p: &Policy, e: &Element) -> String {
        format!("{}_{}", p.id, e.id())
    }

    pub fn list_key(&self, p: &Policy, e: &Element) -> String {
        format!("{}\\{}_{}", self.policy_key(p), p.id, e.id())
    }

    /// "Linux > SSH Server"
    pub fn category_path(&self, id: &str) -> String {
        let mut parts = Vec::new();
        let mut cur = Some(id.to_owned());
        while let Some(c) = cur {
            match self.categories.iter().find(|x| x.id == c) {
                Some(cat) => {
                    parts.push(cat.name.clone());
                    cur = cat.parent.clone();
                }
                None => break,
            }
        }
        parts.reverse();
        parts.join(" > ")
    }

    fn validate(&self) -> Result<(), DefsError> {
        let bad = |m: String| Err(DefsError::Invalid(m));
        let ident = |s: &str| !s.is_empty() && s.starts_with(|c: char| c.is_ascii_alphabetic()) && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        let mut cats = HashSet::new();
        for c in &self.categories {
            if !ident(&c.id) || !cats.insert(c.id.as_str()) {
                return bad(format!("bad or duplicate category id {:?}", c.id));
            }
        }
        for c in &self.categories {
            if let Some(p) = &c.parent {
                if !cats.contains(p.as_str()) {
                    return bad(format!("category {} has unknown parent {p}", c.id));
                }
            }
        }
        let mut ids = HashSet::new();
        for p in &self.policies {
            if !ident(&p.id) || !ids.insert(p.id.as_str()) {
                return bad(format!("bad or duplicate policy id {:?}", p.id));
            }
            if !cats.contains(p.category.as_str()) {
                return bad(format!("policy {} has unknown category {}", p.id, p.category));
            }
            if p.key.is_empty() || p.key.starts_with('\\') {
                return bad(format!("policy {} has a bad key {:?}", p.id, p.key));
            }
            let mut eids = HashSet::new();
            for e in &p.elements {
                if !ident(e.id()) || !eids.insert(e.id()) {
                    return bad(format!("policy {}: bad or duplicate element id {:?}", p.id, e.id()));
                }
                if let Element::Enum { items, default, .. } = e {
                    if items.is_empty() || *default >= items.len() {
                        return bad(format!("policy {}: enum {} needs items and a valid default", p.id, e.id()));
                    }
                }
                if let Element::Decimal { min, max, default, .. } = e {
                    if min > max || default < min || default > max {
                        return bad(format!("policy {}: decimal {} has inconsistent min/max/default", p.id, e.id()));
                    }
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyState {
    NotConfigured,
    Enabled,
    Disabled,
}

/// Typed, read-only view of the merged policy registry.
#[derive(Clone, Copy)]
pub struct Settings<'a> {
    pub defs: &'a Definitions,
    pub reg: &'a PolicyRegistry,
}

impl<'a> Settings<'a> {
    pub fn new(defs: &'a Definitions, reg: &'a PolicyRegistry) -> Self {
        Self { defs, reg }
    }

    /// Panics on an unknown id: that is a programming error in a CSE.
    pub fn policy(&self, id: &str) -> PolicyView<'a> {
        let def = self.defs.policy(id).unwrap_or_else(|| panic!("unknown policy id {id}"));
        PolicyView { defs: self.defs, reg: self.reg, def }
    }

    /// Every configured policy that applies to `scope`, for RSoP reports.
    pub fn summaries(&self, scope: Scope) -> Vec<PolicySummary> {
        self.defs
            .policies
            .iter()
            .filter(|p| p.class.applies_to(scope))
            .map(|p| PolicyView { defs: self.defs, reg: self.reg, def: p })
            .filter(|v| v.state() != PolicyState::NotConfigured)
            .map(|v| v.summary())
            .collect()
    }
}

pub struct PolicyView<'a> {
    defs: &'a Definitions,
    reg: &'a PolicyRegistry,
    def: &'a Policy,
}

impl<'a> PolicyView<'a> {
    fn key(&self) -> String {
        self.defs.policy_key(self.def)
    }

    fn element(&self, id: &str) -> &'a Element {
        self.def.elements.iter().find(|e| e.id() == id).unwrap_or_else(|| panic!("policy {} has no element {id}", self.def.id))
    }

    fn element_value(&self, id: &str) -> Option<&'a crate::regpol::RegValue> {
        let e = self.element(id);
        self.reg.get(&self.key(), &Definitions::element_value_name(self.def, e)).map(|s| &s.value)
    }

    pub fn state(&self) -> PolicyState {
        match self.reg.get(&self.key(), &self.def.id).and_then(|s| s.value.as_u32()) {
            Some(0) => PolicyState::Disabled,
            Some(_) => PolicyState::Enabled,
            None => PolicyState::NotConfigured,
        }
    }

    pub fn enabled(&self) -> bool {
        self.state() == PolicyState::Enabled
    }

    pub fn disabled(&self) -> bool {
        self.state() == PolicyState::Disabled
    }

    pub fn source(&self) -> Option<&'a Source> {
        self.reg.get(&self.key(), &self.def.id).map(|s| &s.source)
    }

    /// Element accessors return the stored value, falling back to the element's
    /// default when the policy is Enabled but the value is missing.
    pub fn bool(&self, id: &str) -> bool {
        match (self.element_value(id).and_then(|v| v.as_u32()), self.element(id)) {
            (Some(v), _) => v != 0,
            (None, Element::Boolean { default, .. }) => *default,
            _ => false,
        }
    }

    pub fn decimal(&self, id: &str) -> u32 {
        match (self.element_value(id).and_then(|v| v.as_u32()), self.element(id)) {
            (Some(v), _) => v,
            (None, Element::Decimal { default, .. }) => *default,
            _ => 0,
        }
    }

    /// Text elements: the stored value, the default, or "". An enum element is
    /// read with [`PolicyView::choice`] only (issue #193): its stored value may
    /// be none of the element's items, and the extension must warn about that.
    pub fn text(&self, id: &str) -> String {
        debug_assert!(!matches!(self.element(id), Element::Enum { .. }), "enum element {id} of {} is read with choice(), not text()", self.def.id);
        self.choice(id).unwrap_or_default()
    }

    /// Enum elements: the stored value when it is one of the element's items,
    /// the default item's when none is stored; `Err` with the stored value
    /// when it is anything else. Text elements: the value or the default.
    pub fn choice(&self, id: &str) -> Result<String, String> {
        match (self.element_value(id).and_then(|v| v.as_string()), self.element(id)) {
            (Some(v), Element::Enum { items, .. }) if !items.iter().any(|i| i.value == v) => Err(v),
            (Some(v), _) => Ok(v),
            (None, Element::Text { default: Some(d), .. }) => Ok(d.clone()),
            (None, Element::Enum { items, default, .. }) => Ok(items[*default].value.clone()),
            _ => Err(String::new()),
        }
    }

    /// Multi-line text elements.
    pub fn lines(&self, id: &str) -> Vec<String> {
        self.element_value(id).map(|v| v.as_lines()).unwrap_or_default()
    }

    /// List elements: item values, in order, blanks dropped.
    pub fn list(&self, id: &str) -> Vec<String> {
        self.pairs(id).into_iter().map(|(_, v)| v).collect()
    }

    /// List elements as (value name, value) pairs: for explicit-value lists
    /// the name is what the admin typed in the "Value name" column.
    pub fn pairs(&self, id: &str) -> Vec<(String, String)> {
        let e = self.element(id);
        self.reg
            .values(&self.defs.list_key(self.def, e))
            .into_iter()
            .filter_map(|s| s.value.as_string().map(|v| (s.name.trim().to_owned(), v.trim().to_owned())))
            .filter(|(_, v)| !v.is_empty())
            .collect()
    }

    /// An element's value, typed as the element is. An enum element shows what
    /// the GPO stores, even a value that is none of its items (issue #172): the
    /// extensions ignore such a value with a warning, so showing the default
    /// item's would report a setting that was never applied.
    fn typed(&self, e: &Element) -> SettingValue {
        let id = e.id();
        match e {
            Element::Boolean { .. } => SettingValue::Bool(self.bool(id)),
            Element::Decimal { .. } => SettingValue::Number(self.decimal(id)),
            Element::Text { .. } | Element::Enum { .. } => SettingValue::Text(self.choice(id).unwrap_or_else(|stored| stored)),
            Element::MultiText { .. } => SettingValue::List(self.lines(id)),
            Element::List { explicit_value: true, .. } => SettingValue::Named(self.pairs(id).into_iter().collect()),
            Element::List { .. } => SettingValue::List(self.list(id)),
        }
    }

    pub fn summary(&self) -> PolicySummary {
        let state = self.state();
        let mut values = Vec::new();
        let mut values_by_name = BTreeMap::new();
        if state == PolicyState::Enabled {
            for e in &self.def.elements {
                let label = e.label().trim_end_matches(':').to_owned();
                let typed = self.typed(e);
                let shown = match (&typed, e) {
                    (SettingValue::Bool(b), _) => b.to_string(),
                    (SettingValue::Number(n), _) => n.to_string(),
                    (SettingValue::Text(t), _) => t.clone(),
                    (SettingValue::List(lines), Element::MultiText { .. }) => lines.join(" | "),
                    (SettingValue::List(items), _) => items.join(", "),
                    // In natural order of the value names (`pairs()`), as `values` has always shown them.
                    (SettingValue::Named(_), _) => self.pairs(e.id()).iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", "),
                };
                values.push((label, shown));
                values_by_name.insert(Definitions::element_value_name(self.def, e), typed);
            }
        }
        PolicySummary {
            id: self.def.id.clone(),
            category: self.defs.category_path(&self.def.category),
            name: self.def.name.clone(),
            state,
            values,
            values_by_name,
            winning_gpo: self.source().map(|s| s.gpo_name.clone()).unwrap_or_default(),
        }
    }
}

/// One element's value in [`PolicySummary::values_by_name`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum SettingValue {
    /// A boolean element.
    Bool(bool),
    /// A decimal element.
    Number(u32),
    /// A text element, or an enum element's stored value.
    Text(String),
    /// A multi-line text element's lines, or a list element's items.
    List(Vec<String>),
    /// An explicit-value list element: value name to value.
    Named(BTreeMap<String, String>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicySummary {
    pub id: String,
    /// Display text, as `name`: its wording is not stable.
    pub category: String,
    pub name: String,
    pub state: PolicyState,
    /// `[label, value]` pairs for people: the labels are display text, and
    /// lists and multi-line text are joined into one string.
    pub values: Vec<(String, String)>,
    /// The same values keyed by the element's frozen value name
    /// (`<policy>_<element>`), typed: the stable form for scripts. Empty in a
    /// result saved before it existed, until the next refresh.
    #[serde(default)]
    pub values_by_name: BTreeMap<String, SettingValue>,
    pub winning_gpo: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regpol::{PolEntry, RegValue};
    use std::collections::BTreeSet;

    #[test]
    fn builtin_definitions_are_valid() {
        let d = Definitions::builtin();
        assert!(d.policies.len() >= 20);
        assert_eq!(d.category_path("Linux_SSH"), "Linux > SSH Server");
    }

    #[test]
    fn reads_typed_settings_back() {
        let d = Definitions::builtin();
        let p = d.policy("SshPermitRootLogin").unwrap();
        let key = d.policy_key(p);
        let mut reg = PolicyRegistry::new();
        let src = Source::new("{G}", "Linux Baseline");
        assert_eq!(Settings::new(d, &reg).policy("SshPermitRootLogin").state(), PolicyState::NotConfigured);
        reg.apply(
            &[
                PolEntry::new(&key, "SshPermitRootLogin", &RegValue::Dword(1)),
                PolEntry::new(&key, "SshPermitRootLogin_Mode", &RegValue::String("prohibit-password".into())),
            ],
            &src,
        );
        let s = Settings::new(d, &reg);
        let v = s.policy("SshPermitRootLogin");
        assert!(v.enabled());
        assert_eq!(v.choice("Mode"), Ok("prohibit-password".into()));
        assert_eq!(v.source().unwrap().gpo_name, "Linux Baseline");

        // An enum value that is none of the items (Registry.pol is not checked by
        // anything, and the value may carry a newline): an error with the value.
        let injected = "no\nPasswordAuthentication yes";
        reg.apply(&[PolEntry::new(&key, "SshPermitRootLogin_Mode", &RegValue::String(injected.into()))], &src);
        let s = Settings::new(d, &reg);
        let v = s.policy("SshPermitRootLogin");
        assert_eq!(v.choice("Mode"), Err(injected.into()));

        let sudo = d.policy("SudoAdmins").unwrap();
        let list_key = d.list_key(sudo, &sudo.elements[0]);
        reg.apply(
            &[
                PolEntry::new(d.policy_key(sudo), "SudoAdmins", &RegValue::Dword(1)),
                PolEntry::delete_all_values(&list_key),
                PolEntry::new(&list_key, "Item2", &RegValue::String("Linux Admins".into())),
                PolEntry::new(&list_key, "Item1", &RegValue::String("Domain Admins".into())),
            ],
            &src,
        );
        let s = Settings::new(d, &reg);
        assert_eq!(s.policy("SudoAdmins").list("Groups"), vec!["Domain Admins", "Linux Admins"]);
        assert!(!s.policy("SudoAdmins").bool("NoPassword"));
        assert_eq!(s.summaries(Scope::Machine).len(), 2);
    }

    /// REV-result-value-names-1 (issue #172): an enum element's summary value.
    /// AC3: nothing stored shows the default item. AC4: a known item shows as
    /// stored. And a value that is none of the items shows as stored too.
    #[test]
    fn enum_stored_ac3_ac4_summary_shows_the_default_or_the_stored_value() {
        let d = Definitions::builtin();
        let p = d.policy("SshPermitRootLogin").unwrap();
        let Element::Enum { items, default, .. } = &p.elements[0] else { panic!("Mode is an enum") };
        let shown = |mode: Option<&str>| {
            let mut entries = vec![PolEntry::new(d.policy_key(p), "SshPermitRootLogin", &RegValue::Dword(1))];
            entries.extend(mode.map(|m| PolEntry::new(d.policy_key(p), "SshPermitRootLogin_Mode", &RegValue::String(m.into()))));
            let mut reg = PolicyRegistry::new();
            reg.apply(&entries, &Source::new("{G}", "Linux Baseline"));
            let sum = Settings::new(d, &reg).policy("SshPermitRootLogin").summary();
            let SettingValue::Text(by_name) = &sum.values_by_name["SshPermitRootLogin_Mode"] else { panic!("{sum:?}") };
            assert_eq!(sum.values, [("Root login".to_owned(), by_name.clone())], "`values` and `values_by_name` agree");
            by_name.clone()
        };
        assert_eq!(shown(None), items[*default].value, "AC3: nothing stored shows the default");
        assert_eq!(shown(Some("yes")), "yes", "AC4: a known item shows as stored");
        assert_ne!(items[*default].value, "yes", "the AC4 case must differ from the default");
        assert_eq!(shown(Some("bogus")), "bogus", "an unknown value shows as stored");
    }

    /// REV-enum-stored-1 (issue #193), AC4: an enum element is read with
    /// `choice()` only, so an enum read through `text()` fails any test that
    /// runs it instead of applying the default without a warning.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "enum element Mode of SshPermitRootLogin is read with choice(), not text()")]
    fn enum_reads_ac4_text_on_an_enum_element_panics_in_debug_builds() {
        let reg = PolicyRegistry::new();
        Settings::new(Definitions::builtin(), &reg).policy("SshPermitRootLogin").text("Mode");
    }

    /// The value names policies/frozen.txt freezes for `policy`'s elements.
    fn frozen_value_names(policy: &str) -> BTreeSet<String> {
        let prefix = format!("{policy}.");
        include_str!("../../../policies/frozen.txt")
            .lines()
            .filter(|l| l.starts_with(&prefix))
            .map(|l| l.split_whitespace().nth(3).expect("a frozen element line has a value name").to_owned())
            .collect()
    }

    /// REV-compat-3: `values_by_name` is keyed by each element's frozen value
    /// name and typed as the element is; `values` keeps its labels and joins.
    #[test]
    fn summary_values_by_name_is_typed_and_keyed_by_the_frozen_value_names() {
        use SettingValue::*;
        let d = Definitions::builtin();
        let on = |id: &str| PolEntry::new(d.policy_key(d.policy(id).unwrap()), id, &RegValue::Dword(1));
        let value = |id: &str, el: &str, v: RegValue| PolEntry::new(d.policy_key(d.policy(id).unwrap()), format!("{id}_{el}"), &v);
        let item = |id: &str, el: &str, name: &str, v: &str| {
            let p = d.policy(id).unwrap();
            let e = p.elements.iter().find(|e| e.id() == el).unwrap();
            PolEntry::new(d.list_key(p, e), name, &RegValue::String(v.into()))
        };
        let mut reg = PolicyRegistry::new();
        reg.apply(
            &[
                on("SshPermitRootLogin"),
                value("SshPermitRootLogin", "Mode", RegValue::String("prohibit-password".into())),
                on("SshMaxAuthTries"),
                value("SshMaxAuthTries", "Tries", RegValue::Dword(6)),
                on("Motd"),
                value("Motd", "Text", RegValue::MultiString(vec!["Authorized use only".into(), "a, b | c".into()])),
                on("SudoAdmins"),
                item("SudoAdmins", "Groups", "Item1", "Domain Admins"),
                item("SudoAdmins", "Groups", "Item2", "Linux, Admins"),
                value("SudoAdmins", "NoPassword", RegValue::Dword(1)),
                on("SysctlSettings"),
                item("SysctlSettings", "Parameters", "vm.swappiness", "10"),
                item("SysctlSettings", "Parameters", "net.ipv4.ip_forward", "0"),
                on("Proxy"),
                value("Proxy", "HttpProxy", RegValue::String("http://proxy:3128".into())),
            ],
            &Source::new("{G}", "Linux Baseline"),
        );
        let s = Settings::new(d, &reg);
        let named = |pairs: &[(&str, &str)]| Named(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect());
        let list = |items: &[&str]| List(items.iter().map(|s| s.to_string()).collect());
        let expected: [(&str, Vec<(&str, SettingValue)>); 6] = [
            ("SshPermitRootLogin", vec![("SshPermitRootLogin_Mode", Text("prohibit-password".into()))]),
            ("SshMaxAuthTries", vec![("SshMaxAuthTries_Tries", Number(6))]),
            ("Motd", vec![("Motd_Text", list(&["Authorized use only", "a, b | c"]))]),
            (
                "SudoAdmins",
                vec![("SudoAdmins_Groups", list(&["Domain Admins", "Linux, Admins"])), ("SudoAdmins_Users", list(&[])), ("SudoAdmins_NoPassword", Bool(true))],
            ),
            ("SysctlSettings", vec![("SysctlSettings_Parameters", named(&[("net.ipv4.ip_forward", "0"), ("vm.swappiness", "10")]))]),
            (
                "Proxy",
                vec![
                    ("Proxy_HttpProxy", Text("http://proxy:3128".into())),
                    ("Proxy_HttpsProxy", Text(String::new())),
                    ("Proxy_NoProxy", Text("localhost,127.0.0.1,::1".into())),
                ],
            ),
        ];
        for (id, want) in expected {
            let summary = s.policy(id).summary();
            let keys: BTreeSet<String> = summary.values_by_name.keys().cloned().collect();
            assert_eq!(keys, frozen_value_names(id), "{id}: values_by_name keys are not the frozen value names");
            let want: BTreeMap<String, SettingValue> = want.into_iter().map(|(k, v)| (k.to_owned(), v)).collect();
            assert_eq!(summary.values_by_name, want, "{id}");
        }
        // `values` is unchanged: labels, and lists and lines joined into one string.
        let pairs = |id: &str| s.policy(id).summary().values;
        assert_eq!(pairs("Motd"), [("Message of the day".to_owned(), "Authorized use only | a, b | c".to_owned())]);
        assert_eq!(pairs("SudoAdmins")[0], ("Groups".to_owned(), "Domain Admins, Linux, Admins".to_owned()));
        assert_eq!(pairs("SysctlSettings"), [("Kernel parameters".to_owned(), "net.ipv4.ip_forward=0, vm.swappiness=10".to_owned())]);

        // Not Enabled: both are empty.
        let p = d.policy("SshMaxAuthTries").unwrap();
        reg.apply(&[PolEntry::new(d.policy_key(p), "SshMaxAuthTries", &RegValue::Dword(0))], &Source::new("{G}", "Linux Baseline"));
        let off = Settings::new(d, &reg).policy("SshMaxAuthTries").summary();
        assert_eq!((off.state, off.values.len(), off.values_by_name.len()), (PolicyState::Disabled, 0, 0));
    }

    /// REV-compat-3: rewording a label (a patch-level change) changes `values`
    /// but not `values_by_name`, which scripts key on.
    #[test]
    fn a_label_reword_changes_values_but_not_values_by_name() {
        let mut d = Definitions::builtin().clone();
        let key = d.policy_key(d.policy("SshPermitRootLogin").unwrap());
        let mut reg = PolicyRegistry::new();
        reg.apply(
            &[
                PolEntry::new(&key, "SshPermitRootLogin", &RegValue::Dword(1)),
                PolEntry::new(&key, "SshPermitRootLogin_Mode", &RegValue::String("prohibit-password".into())),
            ],
            &Source::new("{G}", "Linux Baseline"),
        );
        let before = Settings::new(&d, &reg).policy("SshPermitRootLogin").summary();
        let p = d.policies.iter_mut().find(|p| p.id == "SshPermitRootLogin").unwrap();
        let Element::Enum { label, .. } = &mut p.elements[0] else { panic!("Mode is an enum") };
        *label = "Allow root to log in:".into();
        let after = Settings::new(&d, &reg).policy("SshPermitRootLogin").summary();

        assert_eq!(before.values, [("Root login".to_owned(), "prohibit-password".to_owned())]);
        assert_eq!(after.values, [("Allow root to log in".to_owned(), "prohibit-password".to_owned())]);
        assert_eq!(after.values_by_name, before.values_by_name);
        assert_eq!(after.values_by_name, BTreeMap::from([("SshPermitRootLogin_Mode".to_owned(), SettingValue::Text("prohibit-password".into()))]));
    }

    /// REV-compat-3 review: in an explicit-value list, names and values are
    /// trimmed, and of two entries whose names are equal once trimmed the last
    /// in the natural order of the untrimmed names wins in `values_by_name`,
    /// whatever their order in Registry.pol (COMPATIBILITY.md section 4), while
    /// `values` shows both.
    #[test]
    fn values_by_name_keeps_the_last_in_natural_order_of_two_names_equal_once_trimmed() {
        let d = Definitions::builtin();
        let p = d.policy("SysctlSettings").unwrap();
        let list_key = d.list_key(p, &p.elements[0]);
        // Each case is written in Registry.pol order; the natural order of the
        // untrimmed names is " vm.swappiness" < "vm.swappiness" < "vm.swappiness ".
        let cases = [
            // Registry.pol and natural order agree: the trailing-space name is last.
            ([("vm.swappiness", "10"), ("vm.swappiness ", " 60 ")], "vm.swappiness=10, vm.swappiness=60", "60"),
            // They disagree: " vm.swappiness" is written last but sorts first, so 10 wins.
            ([("vm.swappiness", "10"), (" vm.swappiness", "60")], "vm.swappiness=60, vm.swappiness=10", "10"),
        ];
        for (entries, shown, winner) in cases {
            let mut reg = PolicyRegistry::new();
            let mut pol = vec![PolEntry::new(d.policy_key(p), "SysctlSettings", &RegValue::Dword(1))];
            pol.extend(entries.iter().map(|(n, v)| PolEntry::new(&list_key, *n, &RegValue::String((*v).into()))));
            reg.apply(&pol, &Source::new("{G}", "Linux Baseline"));
            let s = Settings::new(d, &reg).policy("SysctlSettings").summary();
            assert_eq!(s.values, [("Kernel parameters".to_owned(), shown.to_owned())], "{entries:?}");
            let want = SettingValue::Named(BTreeMap::from([("vm.swappiness".to_owned(), winner.to_owned())]));
            assert_eq!(s.values_by_name, BTreeMap::from([("SysctlSettings_Parameters".to_owned(), want)]), "{entries:?}");
        }
    }

    #[test]
    fn rejects_bad_definitions() {
        let y = "namespace: N\nprefix: p\nregistry_root: R\nrevision: '1.0'\ndisplay_name: D\ndescription: D\nsupported_on: S\n\
                 categories: [{id: A, name: A}]\npolicies: [{id: P, category: Missing, class: Machine, key: K, name: N, explain: E}]\n";
        assert!(Definitions::from_yaml(y).is_err());
    }
}
