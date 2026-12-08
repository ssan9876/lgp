//! The merged "policy registry": what the Windows Registry CSE builds under
//! `HKLM\Software\Policies` / `HKCU\Software\Policies`, minus the real registry.
//!
//! GPOs are applied in order (lowest precedence first) and each value records
//! which GPO set it, which gives `lgp result` its "Winning GPO" column. Keys and
//! value names are case-insensitive, as in Windows.

use crate::regpol::{PolEntry, RegValue, REG_NONE};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Where a setting came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub gpo_guid: String,
    pub gpo_name: String,
}

impl Source {
    pub fn new(guid: impl Into<String>, name: impl Into<String>) -> Self {
        Self { gpo_guid: guid.into(), gpo_name: name.into() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Setting {
    pub key: String,
    pub name: String,
    pub value: RegValue,
    pub source: Source,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyRegistry {
    keys: BTreeMap<String, BTreeMap<String, Setting>>,
}

pub fn normalize_key(key: &str) -> String {
    key.trim_matches('\\').to_ascii_lowercase()
}

impl PolicyRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.values().all(BTreeMap::is_empty)
    }

    /// Applies one GPO's `Registry.pol` entries on top of the current state,
    /// honoring the `**del.`, `**delvals.`, `**DeleteValues`, `**DeleteKeys`
    /// and `**soft.` directives (MS-GPREG 2.2.1.1).
    pub fn apply(&mut self, entries: &[PolEntry], source: &Source) {
        for e in entries {
            let key = normalize_key(&e.key);
            let lname = e.value_name.to_ascii_lowercase();
            if lname.starts_with("**del.") {
                let target = e.value_name[6..].to_ascii_lowercase();
                if let Some(values) = self.keys.get_mut(&key) {
                    values.remove(&target);
                }
            } else if lname.starts_with("**delvals") {
                if let Some(values) = self.keys.get_mut(&key) {
                    values.clear();
                }
            } else if lname == "**deletevalues" {
                let names = e.value().as_string().unwrap_or_default();
                if let Some(values) = self.keys.get_mut(&key) {
                    for n in names.split(';').filter(|n| !n.is_empty()) {
                        values.remove(&n.to_ascii_lowercase());
                    }
                }
            } else if lname == "**deletekeys" {
                let names = e.value().as_string().unwrap_or_default();
                for sub in names.split(';').filter(|n| !n.is_empty()) {
                    let base = if key.is_empty() { normalize_key(sub) } else { format!("{key}\\{}", normalize_key(sub)) };
                    let prefix = format!("{base}\\");
                    self.keys.retain(|k, _| k != &base && !k.starts_with(&prefix));
                }
            } else if lname.starts_with("**soft.") {
                let real = &e.value_name[7..];
                let values = self.keys.entry(key).or_default();
                values.entry(real.to_ascii_lowercase()).or_insert_with(|| Setting {
                    key: e.key.clone(),
                    name: real.to_owned(),
                    value: e.value(),
                    source: source.clone(),
                });
            } else if lname.starts_with("**") {
                // **SecureKey and unknown directives: nothing to merge.
            } else if e.value_name.is_empty() && e.value_type == REG_NONE && e.data.is_empty() {
                // "Create key" marker.
                self.keys.entry(key).or_default();
            } else {
                self.keys.entry(key).or_default().insert(
                    lname,
                    Setting { key: e.key.clone(), name: e.value_name.clone(), value: e.value(), source: source.clone() },
                );
            }
        }
    }

    pub fn get(&self, key: &str, name: &str) -> Option<&Setting> {
        self.keys.get(&normalize_key(key))?.get(&name.to_ascii_lowercase())
    }

    /// All values in one key, in natural order of their names (Item2 < Item10).
    pub fn values(&self, key: &str) -> Vec<&Setting> {
        let mut v: Vec<&Setting> = self
            .keys
            .get(&normalize_key(key))
            .map(|m| m.values().collect())
            .unwrap_or_default();
        v.sort_by(|a, b| natural_cmp(&a.name, &b.name));
        v
    }

    pub fn iter(&self) -> impl Iterator<Item = &Setting> {
        self.keys.values().flat_map(BTreeMap::values)
    }
}

/// Compares strings treating runs of digits as numbers ("Item2" < "Item10").
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        match (a.first(), b.first()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let na = a.iter().take_while(|c| c.is_ascii_digit()).count();
                let nb = b.iter().take_while(|c| c.is_ascii_digit()).count();
                let (da, db) = (trim_zeros(&a[..na]), trim_zeros(&b[..nb]));
                let ord = da.len().cmp(&db.len()).then_with(|| da.cmp(db));
                if ord != Ordering::Equal {
                    return ord;
                }
                a = &a[na..];
                b = &b[nb..];
            }
            (Some(x), Some(y)) => {
                let ord = x.to_ascii_lowercase().cmp(&y.to_ascii_lowercase());
                if ord != Ordering::Equal {
                    return ord;
                }
                a = &a[1..];
                b = &b[1..];
            }
        }
    }
}

fn trim_zeros(d: &[u8]) -> &[u8] {
    let n = d.iter().take_while(|&&c| c == b'0').count();
    &d[n.min(d.len().saturating_sub(1))..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regpol::RegValue::*;

    fn src(n: &str) -> Source {
        Source::new(format!("{{{n}}}"), n)
    }

    #[test]
    fn later_gpo_wins_and_provenance_is_kept() {
        let mut r = PolicyRegistry::new();
        r.apply(&[PolEntry::new(r"Software\P", "A", &Dword(1)), PolEntry::new(r"Software\P", "B", &Dword(1))], &src("low"));
        r.apply(&[PolEntry::new(r"SOFTWARE\p", "a", &Dword(2))], &src("high"));
        let a = r.get(r"software\P", "A").unwrap();
        assert_eq!(a.value, Dword(2));
        assert_eq!(a.source.gpo_name, "high");
        assert_eq!(r.get(r"Software\P", "B").unwrap().source.gpo_name, "low");
    }

    #[test]
    fn delete_directives() {
        let mut r = PolicyRegistry::new();
        r.apply(
            &[
                PolEntry::new(r"K", "A", &Dword(1)),
                PolEntry::new(r"K", "B", &Dword(1)),
                PolEntry::new(r"K\Sub", "C", &Dword(1)),
                PolEntry::new(r"K\Sub\Deep", "D", &Dword(1)),
                PolEntry::new(r"K\List", "Item1", &String("x".into())),
            ],
            &src("a"),
        );
        r.apply(
            &[
                PolEntry::delete_value("K", "A"),
                PolEntry::delete_all_values(r"K\List"),
                PolEntry::new(r"K\List", "Item1", &String("y".into())),
                PolEntry::new("K", "**DeleteKeys", &String("Sub".into())),
            ],
            &src("b"),
        );
        assert!(r.get("K", "A").is_none());
        assert!(r.get("K", "B").is_some());
        assert!(r.get(r"K\Sub", "C").is_none());
        assert!(r.get(r"K\Sub\Deep", "D").is_none());
        assert_eq!(r.values(r"K\List").len(), 1);
        assert_eq!(r.get(r"K\List", "Item1").unwrap().value, String("y".into()));

        r.apply(&[PolEntry::new("K", "**DeleteValues", &String("B;Nope".into()))], &src("c"));
        assert!(r.get("K", "B").is_none());
    }

    #[test]
    fn soft_values_do_not_overwrite() {
        let mut r = PolicyRegistry::new();
        r.apply(&[PolEntry::new("K", "A", &Dword(1))], &src("a"));
        r.apply(&[PolEntry::new("K", "**soft.A", &Dword(2)), PolEntry::new("K", "**soft.B", &Dword(3))], &src("b"));
        assert_eq!(r.get("K", "A").unwrap().value, Dword(1));
        assert_eq!(r.get("K", "B").unwrap().value, Dword(3));
    }

    #[test]
    fn values_are_naturally_ordered() {
        let mut r = PolicyRegistry::new();
        let e: Vec<_> = ["Item10", "Item2", "Item1"].iter().map(|n| PolEntry::new("L", *n, &String((*n).into()))).collect();
        r.apply(&e, &src("a"));
        let names: Vec<_> = r.values("L").iter().map(|s| s.name.clone()).collect();
        assert_eq!(names, vec!["Item1", "Item2", "Item10"]);
    }
}
