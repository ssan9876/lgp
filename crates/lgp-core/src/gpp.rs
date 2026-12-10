//! Group Policy Preferences (GPP): the XML files GPMC writes for Computer and
//! User Configuration > Preferences, at
//! `<GPO>/{Machine,User}/Preferences/<Type>/<Type>.xml` ([MS-GPPREF]).
//!
//! Every preference type shares one layout: a root element (`<Groups>`,
//! `<EnvironmentVariables>`, `<Files>`, ...) holding items (`<User>`,
//! `<Group>`, `<EnvironmentVariable>`, ...), optionally grouped in
//! `<Collection>` elements. Each item carries the common options of GPMC's
//! Common tab as attributes (`disabled`, `removePolicy`, `bypassErrors`,
//! `userContext`), a `<Properties>` element with the type's own settings and
//! its `action` (Create, Replace, Update, Delete), and an optional `<Filters>`
//! element: item-level targeting, evaluated by [`targeting`].
//!
//! [`parse`] reads a file (UTF-8 with or without a byte order mark, or UTF-16)
//! into [`Item`]s in file order. Attributes this module does not interpret are
//! kept in [`Item::attrs`] and in [`Item::properties`], so each preference type
//! reads its own.

pub mod targeting;
pub mod vars;
pub mod xml;

pub use targeting::{evaluate, run_once_ids, Facts, Targeting};
pub use xml::Element;

use std::collections::BTreeMap;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GppError {
    #[error("{0}")]
    Encoding(String),
    #[error("XML error at byte {pos}: {msg}")]
    Xml { pos: usize, msg: String },
    #[error("{0}")]
    Format(String),
}

/// The `action` of a preference item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Create the target if it does not exist; leave an existing one alone.
    Create,
    /// Delete and re-create the target (each type says what that means for it).
    Replace,
    /// Create the target if missing, otherwise change only what the item sets.
    Update,
    /// Delete the target.
    Delete,
}

impl Action {
    /// `C`, `R`, `U` or `D` as GPMC writes it. A missing action means Update,
    /// which is GPMC's default for every type.
    pub fn parse(s: &str) -> Option<Action> {
        match s.trim() {
            "C" | "c" => Some(Action::Create),
            "R" | "r" => Some(Action::Replace),
            "U" | "u" | "" => Some(Action::Update),
            "D" | "d" => Some(Action::Delete),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Action::Create => "Create",
            Action::Replace => "Replace",
            Action::Update => "Update",
            Action::Delete => "Delete",
        }
    }
}

/// One preference item with the options common to every type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Element name: `User`, `Group`, `EnvironmentVariable`, ...
    pub tag: String,
    pub clsid: String,
    /// `name`: what GPMC shows in the list.
    pub name: String,
    /// `uid`: the item's `{GUID}`, stable across edits.
    pub uid: String,
    /// `changed`: `YYYY-MM-DD HH:MM:SS` (UTC) of the last edit.
    pub changed: String,
    /// `desc`: the Common tab's description.
    pub desc: String,
    /// `disabled="1"`: the item (or a collection holding it) is disabled in GPMC.
    pub disabled: bool,
    /// `removePolicy="1"`: "Remove this item when it is no longer applied".
    pub remove_policy: bool,
    /// `bypassErrors="1"`: an error on this item does not count as a failure of
    /// the extension.
    pub bypass_errors: bool,
    /// `userContext="1"`: "Run in logged-on user's security context".
    pub user_context: bool,
    /// Every other attribute of the item element (`image`, type-specific ones).
    pub attrs: BTreeMap<String, String>,
    pub action: Action,
    /// The `<Properties>` element (empty if the item has none).
    pub properties: Element,
    /// Item-level targeting: the top-level filters, evaluated left to right.
    /// Filters of enclosing collections come first. Empty: no targeting.
    pub filters: Vec<Filter>,
}

impl Item {
    /// A `Properties` attribute, or `""`.
    pub fn prop(&self, name: &str) -> &str {
        self.properties.attr(name).unwrap_or("")
    }

    /// A `Properties` attribute that is a GPMC boolean (`"1"`).
    pub fn prop_bool(&self, name: &str) -> bool {
        is_true(self.prop(name))
    }
}

/// One item-level targeting filter (`<FilterComputer ...>`), or a
/// `<FilterCollection>` with its own filters in `children`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    /// Element name, e.g. `FilterGroup`.
    pub kind: String,
    /// `bool="OR"`: combined with the filters before it by OR (default AND).
    pub or: bool,
    /// `not="1"`: the filter's result is negated ("is not").
    pub not: bool,
    /// The filter's other attributes.
    pub attrs: BTreeMap<String, String>,
    pub children: Vec<Filter>,
}

impl Filter {
    pub fn attr(&self, name: &str) -> &str {
        self.attrs.get(name).map(String::as_str).unwrap_or("")
    }
}

/// A parsed preference file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreferenceFile {
    /// Root element name, e.g. `Groups`.
    pub root: String,
    pub clsid: String,
    /// Every item in file order, collections flattened.
    pub items: Vec<Item>,
}

/// GPMC's booleans are `"1"`/`"0"`; `"true"` is accepted too.
pub fn is_true(v: &str) -> bool {
    let v = v.trim();
    v == "1" || v.eq_ignore_ascii_case("true")
}

/// Decodes a preference file: UTF-8 (with or without a byte order mark) or
/// UTF-16 (little or big endian, with a byte order mark, or without one when
/// the file starts with `<`).
pub fn decode(bytes: &[u8]) -> Result<String, GppError> {
    fn utf16(b: &[u8], le: bool) -> Result<String, GppError> {
        if b.len() % 2 != 0 {
            return Err(GppError::Encoding("UTF-16 data with an odd number of bytes".into()));
        }
        let units = b.chunks_exact(2).map(|c| if le { u16::from_le_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], c[1]]) });
        char::decode_utf16(units).collect::<Result<String, _>>().map_err(|e| GppError::Encoding(format!("invalid UTF-16: {e}")))
    }
    match bytes {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8(rest.to_vec()).map_err(|e| GppError::Encoding(format!("invalid UTF-8: {e}"))),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, true),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, false),
        [b'<', 0, ..] => utf16(bytes, true),
        [0, b'<', ..] => utf16(bytes, false),
        _ => String::from_utf8(bytes.to_vec()).map_err(|e| GppError::Encoding(format!("invalid UTF-8: {e}"))),
    }
}

/// Parses a preference file's bytes.
pub fn parse(bytes: &[u8]) -> Result<PreferenceFile, GppError> {
    parse_str(&decode(bytes)?)
}

/// Common attributes taken out of [`Item::attrs`].
const COMMON: &[&str] = &["clsid", "name", "uid", "changed", "desc", "disabled", "removePolicy", "bypassErrors", "userContext"];

/// Parses a preference file's text.
pub fn parse_str(text: &str) -> Result<PreferenceFile, GppError> {
    let root = xml::parse(text)?;
    let mut items = Vec::new();
    collect(&root, false, &[], &mut items)?;
    Ok(PreferenceFile { clsid: root.attr("clsid").unwrap_or("").to_owned(), root: root.name, items })
}

/// Items of `parent` (the root or a `Collection`), with the collection's
/// disabled flag and filters carried down.
fn collect(parent: &Element, disabled: bool, outer: &[Filter], out: &mut Vec<Item>) -> Result<(), GppError> {
    for el in &parent.children {
        let own_filters = match el.child("Filters") {
            Some(f) => filters(f)?,
            None => Vec::new(),
        };
        // Enclosing filters must all hold: the item's own list becomes one AND'ed collection after them.
        let combined = if outer.is_empty() {
            own_filters
        } else if own_filters.is_empty() {
            outer.to_vec()
        } else {
            let mut v = outer.to_vec();
            v.push(Filter { kind: "FilterCollection".into(), or: false, not: false, attrs: BTreeMap::new(), children: own_filters });
            v
        };
        let el_disabled = disabled || is_true(el.attr("disabled").unwrap_or(""));
        if el.name == "Collection" {
            let wrapped = if combined.is_empty() {
                Vec::new()
            } else {
                vec![Filter { kind: "FilterCollection".into(), or: false, not: false, attrs: BTreeMap::new(), children: combined }]
            };
            collect(el, el_disabled, &wrapped, out)?;
            continue;
        }
        let Some(properties) = el.child("Properties") else {
            // Not an item (GPMC writes nothing else at this level, but be lenient).
            continue;
        };
        let action_text = properties.attr("action").unwrap_or("");
        let action = Action::parse(action_text)
            .ok_or_else(|| GppError::Format(format!("{} {:?}: unknown action {action_text:?}", el.name, el.attr("name").unwrap_or(""))))?;
        let a = |k: &str| el.attr(k).unwrap_or("").to_owned();
        out.push(Item {
            tag: el.name.clone(),
            clsid: a("clsid"),
            name: a("name"),
            uid: a("uid"),
            changed: a("changed"),
            desc: a("desc"),
            disabled: el_disabled,
            remove_policy: is_true(&a("removePolicy")),
            bypass_errors: is_true(&a("bypassErrors")),
            user_context: is_true(&a("userContext")),
            attrs: el.attrs.iter().filter(|(k, _)| !COMMON.contains(&k.as_str())).cloned().collect(),
            action,
            properties: properties.clone(),
            filters: combined,
        });
    }
    Ok(())
}

fn filters(el: &Element) -> Result<Vec<Filter>, GppError> {
    el.children
        .iter()
        .map(|f| {
            let bool_attr = f.attr("bool").unwrap_or("AND").trim();
            let or = match bool_attr.to_ascii_uppercase().as_str() {
                "AND" | "" => false,
                "OR" => true,
                other => return Err(GppError::Format(format!("{}: bool={other:?} is neither AND nor OR", f.name))),
            };
            Ok(Filter {
                kind: f.name.clone(),
                or,
                not: is_true(f.attr("not").unwrap_or("")),
                attrs: f.attrs.iter().filter(|(k, _)| k != "bool" && k != "not").cloned().collect(),
                children: if f.name == "FilterCollection" { filters(f)? } else { Vec::new() },
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SMALL: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}"><Group clsid="{6D4A79E4-529C-4481-ABD0-F5BD7EA93BA7}" name="devs" image="0" changed="2026-12-01 10:00:00" uid="{A}" removePolicy="1" bypassErrors="1"><Properties action="C" groupName="devs"/></Group></Groups>"#;

    #[test]
    fn decodes_every_encoding_gpmc_and_editors_write() {
        let utf16 = |s: &str, le: bool, bom: bool| {
            let mut b: Vec<u8> = if bom {
                if le {
                    vec![0xFF, 0xFE]
                } else {
                    vec![0xFE, 0xFF]
                }
            } else {
                Vec::new()
            };
            b.extend(s.encode_utf16().flat_map(|u| if le { u.to_le_bytes() } else { u.to_be_bytes() }));
            b
        };
        let mut bom8 = vec![0xEF, 0xBB, 0xBF];
        bom8.extend(SMALL.as_bytes());
        for bytes in [SMALL.as_bytes().to_vec(), bom8, utf16(SMALL, true, true), utf16(SMALL, false, true), utf16(SMALL, true, false)] {
            let f = parse(&bytes).unwrap();
            assert_eq!(f.root, "Groups");
            assert_eq!(f.items.len(), 1);
            assert_eq!(f.items[0].name, "devs");
        }
        assert!(matches!(parse(&[0xFF, 0xFE, b'<']), Err(GppError::Encoding(_))));
        assert!(matches!(parse(&[b'<', 0xC3, 0x28]), Err(GppError::Encoding(_))));
    }

    #[test]
    fn common_attributes_actions_and_collections() {
        let f = parse_str(
            r#"<Root clsid="{R}"><Collection clsid="{C}" name="Coll" disabled="1"><Filters><FilterSite bool="AND" not="0" name="HQ"/></Filters><Item clsid="{I}" name="inner" uid="{1}" image="2" custom="x"><Properties action="D" a="b"/><Filters><FilterOs bool="OR" not="1" class="NT"/></Filters></Item></Collection><Item name="plain" uid="{2}" userContext="1"><Properties/></Item><Junk/></Root>"#,
        )
        .unwrap();
        assert_eq!(f.clsid, "{R}");
        assert_eq!(f.items.len(), 2);
        let inner = &f.items[0];
        assert!(inner.disabled, "a disabled collection disables its items");
        assert_eq!(inner.action, Action::Delete);
        assert_eq!(inner.prop("a"), "b");
        assert_eq!(inner.attrs.get("image").map(String::as_str), Some("2"));
        assert_eq!(inner.attrs.get("custom").map(String::as_str), Some("x"));
        assert!(!inner.attrs.contains_key("name"));
        // The collection's filters come first, then the item's own filters as one AND'ed collection.
        assert_eq!(inner.filters.len(), 2);
        assert_eq!(inner.filters[0].kind, "FilterCollection");
        assert_eq!(inner.filters[0].children[0].kind, "FilterSite");
        assert_eq!(inner.filters[1].children[0].kind, "FilterOs");
        assert!(inner.filters[1].children[0].or && inner.filters[1].children[0].not);
        let plain = &f.items[1];
        assert_eq!(plain.action, Action::Update, "no action means Update");
        assert!(plain.user_context && !plain.disabled && !plain.remove_policy && plain.filters.is_empty());

        assert!(matches!(parse_str(r#"<R><I><Properties action="X"/></I></R>"#), Err(GppError::Format(_))));
        assert!(matches!(parse_str(r#"<R><I><Properties/><Filters><FilterSite bool="XOR"/></Filters></I></R>"#), Err(GppError::Format(_))));
    }
}
