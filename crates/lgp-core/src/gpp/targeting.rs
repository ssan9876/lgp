//! Item-level targeting (the `<Filters>` element of a preference item).
//!
//! Filters are evaluated left to right with equal precedence, as GPMC shows
//! them: each filter's `bool` (AND/OR) joins it to the result so far, `not`
//! negates it, and a `FilterCollection` is a parenthesised group. An empty
//! list (or collection) is true.
//!
//! Supported filters: FilterCollection, FilterComputer, FilterGroup,
//! FilterUser, FilterOrgUnit, FilterSite, FilterIpRange, FilterFile (exists),
//! FilterVariable, FilterRunOnce and FilterOs (always false: no Windows
//! version matches Linux). Any other filter, or a supported one with a setting
//! lgp cannot evaluate, makes the whole item [`Targeting::Unsupported`]: the
//! item is not applied. That is the safe default; `not` cannot turn an unknown
//! into a "yes".
//!
//! The facts come from a [`Facts`] implementation, so this module stays I/O-free.

use super::Filter;
use crate::dn::split_dn;
use std::net::IpAddr;

/// What the system looks like to the filters.
pub trait Facts {
    /// The computer's NetBIOS name (`netbios`) or DNS name.
    fn computer_name(&self, netbios: bool) -> Option<String>;
    /// Whether the computer (`user_context == false`) or the user is a member of
    /// the group with this SID (or, without a SID, this `DOMAIN\name`).
    /// `local`: a group local to the computer (e.g. BUILTIN\Administrators).
    fn member_of(&self, user_context: bool, sid: &str, name: &str, local: bool) -> bool;
    /// Whether the user is this user (SID, or `DOMAIN\name` without one).
    fn user_is(&self, sid: &str, name: &str) -> bool;
    /// The distinguished name of the computer or the user.
    fn dn(&self, user_context: bool) -> Option<String>;
    fn site(&self) -> Option<String>;
    fn addresses(&self) -> Vec<IpAddr>;
    /// Whether `path` exists (as a folder when `folder`).
    fn path_exists(&self, path: &str, folder: bool) -> bool;
    /// An environment variable's value.
    fn variable(&self, name: &str) -> Option<String>;
    /// Whether the "Apply once and do not reapply" id was applied already.
    fn ran_once(&self, id: &str) -> bool;
}

/// The outcome of item-level targeting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Targeting {
    /// No filters, or they evaluate to true.
    Apply,
    /// The filters evaluate to false.
    NotTargeted,
    /// The filters would be true but for "Apply once and do not reapply": the
    /// item was applied once already. It still counts as applied (it is not
    /// removed).
    AppliedOnce,
    /// A filter lgp does not support (named); the item is not applied.
    Unsupported(String),
}

/// Filter elements lgp evaluates.
pub const SUPPORTED: &[&str] = &[
    "FilterCollection",
    "FilterComputer",
    "FilterGroup",
    "FilterUser",
    "FilterOrgUnit",
    "FilterSite",
    "FilterIpRange",
    "FilterFile",
    "FilterVariable",
    "FilterRunOnce",
    "FilterOs",
];

/// Evaluates an item's filters.
pub fn evaluate(filters: &[Filter], facts: &dyn Facts) -> Targeting {
    if let Some(why) = unsupported(filters) {
        return Targeting::Unsupported(why);
    }
    if eval_list(filters, facts, false) {
        Targeting::Apply
    } else if !run_once_ids(filters).is_empty() && eval_list(filters, facts, true) {
        Targeting::AppliedOnce
    } else {
        Targeting::NotTargeted
    }
}

/// The ids of every FilterRunOnce in `filters` (to record after a successful apply).
pub fn run_once_ids(filters: &[Filter]) -> Vec<String> {
    let mut out = Vec::new();
    for f in filters {
        if f.kind == "FilterRunOnce" && !f.attr("id").is_empty() {
            out.push(f.attr("id").to_owned());
        }
        out.extend(run_once_ids(&f.children));
    }
    out
}

/// The first filter lgp cannot evaluate, described for a warning.
pub fn unsupported(filters: &[Filter]) -> Option<String> {
    for f in filters {
        if !SUPPORTED.contains(&f.kind.as_str()) {
            return Some(f.kind.clone());
        }
        let bad = match f.kind.as_str() {
            "FilterComputer" if !matches!(f.attr("type").to_ascii_uppercase().as_str(), "" | "NETBIOS" | "DNS") => {
                Some(format!("FilterComputer type={:?}", f.attr("type")))
            }
            "FilterGroup" if super::is_true(f.attr("primaryGroup")) => Some("FilterGroup \"primary group\"".to_owned()),
            "FilterFile" if !matches!(f.attr("type").to_ascii_uppercase().as_str(), "" | "EXISTS") => Some(format!("FilterFile type={:?}", f.attr("type"))),
            "FilterIpRange" if ip_range(f).is_none() => Some(format!("FilterIpRange {:?}-{:?}", f.attr("min"), f.attr("max"))),
            "FilterRunOnce" if f.attr("id").is_empty() => Some("FilterRunOnce without an id".to_owned()),
            _ => None,
        };
        if bad.is_some() {
            return bad;
        }
        if let Some(inner) = unsupported(&f.children) {
            return Some(inner);
        }
    }
    None
}

fn eval_list(filters: &[Filter], facts: &dyn Facts, ignore_once: bool) -> bool {
    let mut result: Option<bool> = None;
    for f in filters {
        let v = eval_one(f, facts, ignore_once);
        result = Some(match result {
            None => v,
            Some(r) if f.or => r || v,
            Some(r) => r && v,
        });
    }
    result.unwrap_or(true)
}

fn eval_one(f: &Filter, facts: &dyn Facts, ignore_once: bool) -> bool {
    let user_ctx = super::is_true(f.attr("userContext"));
    let v = match f.kind.as_str() {
        "FilterCollection" => eval_list(&f.children, facts, ignore_once),
        "FilterComputer" => {
            let netbios = !f.attr("type").eq_ignore_ascii_case("DNS");
            let pattern = if netbios { strip_domain(f.attr("name")) } else { f.attr("name") };
            facts.computer_name(netbios).is_some_and(|n| wildcard(pattern.trim(), n.trim()))
        }
        "FilterGroup" => facts.member_of(user_ctx, f.attr("sid").trim(), f.attr("name").trim(), super::is_true(f.attr("localGroup"))),
        "FilterUser" => facts.user_is(f.attr("sid").trim(), f.attr("name").trim()),
        "FilterOrgUnit" => facts.dn(user_ctx).is_some_and(|dn| in_ou(&dn, f.attr("name"), super::is_true(f.attr("directMember")))),
        "FilterSite" => facts.site().is_some_and(|s| s.trim().eq_ignore_ascii_case(f.attr("name").trim())),
        "FilterIpRange" => match ip_range(f) {
            Some((lo, hi)) => facts.addresses().iter().any(|a| in_range(a, &lo, &hi)),
            None => false,
        },
        "FilterFile" => facts.path_exists(f.attr("path").trim(), super::is_true(f.attr("folder"))),
        "FilterVariable" => facts.variable(f.attr("variableName").trim()).is_some_and(|v| v.eq_ignore_ascii_case(f.attr("value"))),
        "FilterRunOnce" => ignore_once || !facts.ran_once(f.attr("id")),
        // FilterOs targets Windows versions; Linux is none of them.
        _ => false,
    };
    v != f.not
}

/// `CORP\name` -> `name`.
pub fn strip_domain(name: &str) -> &str {
    name.rsplit_once('\\').map_or(name, |(_, n)| n)
}

/// Case-insensitive match with `*` (any run) and `?` (one character).
pub fn wildcard(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// Whether the object `dn` is in the OU `ou` (directly when `direct`). Compares
/// RDNs case-insensitively, ignoring spaces around separators.
pub fn in_ou(dn: &str, ou: &str, direct: bool) -> bool {
    let norm = |s: &str| {
        split_dn(s).iter().map(|r| r.split_once('=').map(|(t, v)| format!("{}={}", t.trim(), v.trim())).unwrap_or_default().to_lowercase()).collect::<Vec<_>>()
    };
    let obj = norm(dn);
    let ou = norm(ou);
    if ou.is_empty() || obj.len() < 2 {
        return false;
    }
    let parent = &obj[1..];
    if direct {
        parent == ou.as_slice()
    } else {
        parent.len() >= ou.len() && parent[parent.len() - ou.len()..] == ou[..]
    }
}

fn ip_range(f: &Filter) -> Option<(IpAddr, IpAddr)> {
    let lo: IpAddr = f.attr("min").trim().parse().ok()?;
    let hi: IpAddr = f.attr("max").trim().parse().ok()?;
    (lo.is_ipv4() == hi.is_ipv4()).then_some((lo, hi))
}

fn in_range(a: &IpAddr, lo: &IpAddr, hi: &IpAddr) -> bool {
    match (a, lo, hi) {
        (IpAddr::V4(a), IpAddr::V4(l), IpAddr::V4(h)) => (u32::from(*l)..=u32::from(*h)).contains(&u32::from(*a)),
        (IpAddr::V6(a), IpAddr::V6(l), IpAddr::V6(h)) => (u128::from(*l)..=u128::from(*h)).contains(&u128::from(*a)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpp::parse_str;
    use std::collections::BTreeSet;

    /// LINUX01 in corp.example.com, OU=Servers,OU=Linux; member of Linux Servers (-1110).
    #[derive(Default)]
    struct F {
        ran: BTreeSet<String>,
    }

    impl Facts for F {
        fn computer_name(&self, netbios: bool) -> Option<String> {
            Some(if netbios { "LINUX01" } else { "linux01.lab.corp.example.com" }.into())
        }
        fn member_of(&self, user_context: bool, sid: &str, name: &str, _local: bool) -> bool {
            !user_context && (sid == "S-1-5-21-1-2-3-1110" || (sid.is_empty() && name.eq_ignore_ascii_case("CORP\\Linux Servers")))
        }
        fn user_is(&self, sid: &str, _name: &str) -> bool {
            sid == "S-1-5-21-1-2-3-1500"
        }
        fn dn(&self, user_context: bool) -> Option<String> {
            (!user_context).then(|| "CN=LINUX01,OU=Servers,OU=Linux,DC=corp,DC=example,DC=com".into())
        }
        fn site(&self) -> Option<String> {
            Some("Default-First-Site-Name".into())
        }
        fn addresses(&self) -> Vec<IpAddr> {
            vec!["10.0.5.20".parse().unwrap(), "fd00::20".parse().unwrap()]
        }
        fn path_exists(&self, path: &str, folder: bool) -> bool {
            (path == "/etc/os-release" && !folder) || (path == "/etc" && folder)
        }
        fn variable(&self, name: &str) -> Option<String> {
            (name == "LGP_ROLE").then(|| "Web".into())
        }
        fn ran_once(&self, id: &str) -> bool {
            self.ran.contains(id)
        }
    }

    fn t(filters_xml: &str, facts: &F) -> Targeting {
        let f = parse_str(&format!("<R><I><Properties/><Filters>{filters_xml}</Filters></I></R>")).unwrap();
        evaluate(&f.items[0].filters, facts)
    }

    fn yes(x: &str) {
        assert_eq!(t(x, &F::default()), Targeting::Apply, "{x}");
    }
    fn no(x: &str) {
        assert_eq!(t(x, &F::default()), Targeting::NotTargeted, "{x}");
    }

    #[test]
    fn boolean_logic_not_and_nesting() {
        let tr = r#"<FilterSite bool="AND" not="0" name="Default-First-Site-Name"/>"#;
        let fa = r#"<FilterSite bool="AND" not="0" name="Branch"/>"#;
        let or = |x: &str| x.replace("bool=\"AND\"", "bool=\"OR\"");
        let not = |x: &str| x.replace("not=\"0\"", "not=\"1\"");
        yes("");
        yes(tr);
        no(fa);
        yes(&not(fa));
        no(&not(tr));
        yes(&format!("{tr}{tr}"));
        no(&format!("{tr}{fa}"));
        yes(&format!("{fa}{}", or(tr)));
        no(&format!("{fa}{}", or(fa)));
        // Left to right, equal precedence: (F OR T) AND F = F;  F AND F OR T = T.
        no(&format!("{fa}{}{fa}", or(tr)));
        yes(&format!("{fa}{fa}{}", or(tr)));
        // Nesting: T AND (F OR T); T AND NOT (F OR T); empty collection is true.
        let coll = |inner: &str, attrs: &str| format!(r#"<FilterCollection {attrs}>{inner}</FilterCollection>"#);
        yes(&format!("{tr}{}", coll(&format!("{fa}{}", or(tr)), r#"bool="AND" not="0""#)));
        no(&format!("{tr}{}", coll(&format!("{fa}{}", or(tr)), r#"bool="AND" not="1""#)));
        yes(&coll("", r#"bool="AND" not="0""#));
        yes(&coll(&coll(&not(fa), r#"bool="AND" not="0""#), r#"bool="AND" not="0""#));
    }

    #[test]
    fn every_supported_filter() {
        // Computer: NetBIOS (domain prefix ignored) and DNS, wildcards, case-insensitive.
        yes(r#"<FilterComputer bool="AND" not="0" type="NETBIOS" name="linux01"/>"#);
        yes(r#"<FilterComputer bool="AND" not="0" type="NETBIOS" name="CORP\LINUX0?"/>"#);
        yes(r#"<FilterComputer bool="AND" not="0" type="DNS" name="*.LAB.corp.example.com"/>"#);
        no(r#"<FilterComputer bool="AND" not="0" type="DNS" name="linux01.corp.example.com"/>"#);
        no(r#"<FilterComputer bool="AND" not="0" type="NETBIOS" name="WEB*"/>"#);
        // Group by SID (computer) and by name; user context is a different token.
        yes(r#"<FilterGroup bool="AND" not="0" name="CORP\Linux Servers" sid="S-1-5-21-1-2-3-1110" userContext="0" primaryGroup="0" localGroup="0"/>"#);
        yes(r#"<FilterGroup bool="AND" not="0" name="CORP\Linux Servers" sid="" userContext="0" primaryGroup="0" localGroup="0"/>"#);
        no(r#"<FilterGroup bool="AND" not="0" name="CORP\Linux Servers" sid="S-1-5-21-1-2-3-1110" userContext="1" primaryGroup="0" localGroup="0"/>"#);
        no(r#"<FilterGroup bool="AND" not="0" name="CORP\Other" sid="S-1-5-21-1-2-3-9999" userContext="0" primaryGroup="0" localGroup="0"/>"#);
        yes(r#"<FilterUser bool="AND" not="0" name="CORP\jdoe" sid="S-1-5-21-1-2-3-1500"/>"#);
        no(r#"<FilterUser bool="AND" not="0" name="CORP\asmith" sid="S-1-5-21-1-2-3-1501"/>"#);
        // OU: anywhere below, or directly in.
        yes(r#"<FilterOrgUnit bool="AND" not="0" name="OU=Linux, DC=corp,DC=example,DC=com" userContext="0" directMember="0"/>"#);
        no(r#"<FilterOrgUnit bool="AND" not="0" name="OU=Linux,DC=corp,DC=example,DC=com" userContext="0" directMember="1"/>"#);
        yes(r#"<FilterOrgUnit bool="AND" not="0" name="ou=servers,ou=linux,dc=corp,dc=example,dc=com" userContext="0" directMember="1"/>"#);
        no(r#"<FilterOrgUnit bool="AND" not="0" name="OU=Linux,DC=corp,DC=example,DC=com" userContext="1" directMember="0"/>"#);
        yes(r#"<FilterSite bool="AND" not="0" name="default-first-site-name"/>"#);
        yes(r#"<FilterIpRange bool="AND" not="0" useIPv6="0" min="10.0.5.1" max="10.0.5.254"/>"#);
        no(r#"<FilterIpRange bool="AND" not="0" useIPv6="0" min="10.0.6.1" max="10.0.6.254"/>"#);
        yes(r#"<FilterIpRange bool="AND" not="0" useIPv6="1" min="fd00::1" max="fd00::ff"/>"#);
        yes(r#"<FilterFile bool="AND" not="0" path="/etc/os-release" type="EXISTS" folder="0"/>"#);
        yes(r#"<FilterFile bool="AND" not="0" path="/etc" type="EXISTS" folder="1"/>"#);
        no(r#"<FilterFile bool="AND" not="0" path="C:\Windows\explorer.exe" type="EXISTS" folder="0"/>"#);
        yes(r#"<FilterVariable bool="AND" not="0" variableName="LGP_ROLE" value="web"/>"#);
        no(r#"<FilterVariable bool="AND" not="0" variableName="LGP_ROLE" value="db"/>"#);
        no(r#"<FilterVariable bool="AND" not="0" variableName="UNSET" value=""/>"#);
        no(r#"<FilterOs bool="AND" not="0" class="NT" version="WIN10" type="NE" edition="NE" sp="NE"/>"#);
        yes(r#"<FilterOs bool="AND" not="1" class="NT" version="WIN10" type="NE" edition="NE" sp="NE"/>"#);
    }

    #[test]
    fn unsupported_filters_never_apply_even_negated() {
        for x in [
            r#"<FilterWmi bool="AND" not="0" query="SELECT * FROM Win32_Battery" nameSpace="root\CIMv2"/>"#,
            r#"<FilterWmi bool="AND" not="1" query="x" nameSpace="root\CIMv2"/>"#,
            r#"<FilterSite bool="AND" not="0" name="Default-First-Site-Name"/><FilterCollection bool="OR" not="0"><FilterLanguage bool="AND" not="0" language="1033"/></FilterCollection>"#,
            r#"<FilterGroup bool="AND" not="0" name="CORP\Domain Computers" sid="S-1-5-21-1-2-3-515" userContext="0" primaryGroup="1" localGroup="0"/>"#,
            r#"<FilterFile bool="AND" not="0" path="/x" type="VERSION" min="1.0.0.0" max="2.0.0.0"/>"#,
            r#"<FilterIpRange bool="AND" not="0" min="10.0.0.1" max="nonsense"/>"#,
        ] {
            assert!(matches!(t(x, &F::default()), Targeting::Unsupported(_)), "{x}");
        }
        assert_eq!(t(r#"<FilterWmi bool="AND" not="0"/>"#, &F::default()), Targeting::Unsupported("FilterWmi".into()));
    }

    #[test]
    fn run_once() {
        let x = r#"<FilterSite bool="AND" not="0" name="Default-First-Site-Name"/><FilterRunOnce bool="AND" not="0" hidden="1" id="{5A9B0C5E-7B39-4C1B-9E52-2D2B6E8A3C11}"/>"#;
        let mut f = F::default();
        assert_eq!(t(x, &f), Targeting::Apply);
        let parsed = parse_str(&format!("<R><I><Properties/><Filters>{x}</Filters></I></R>")).unwrap();
        assert_eq!(run_once_ids(&parsed.items[0].filters), vec!["{5A9B0C5E-7B39-4C1B-9E52-2D2B6E8A3C11}".to_string()]);
        f.ran.insert("{5A9B0C5E-7B39-4C1B-9E52-2D2B6E8A3C11}".into());
        assert_eq!(t(x, &f), Targeting::AppliedOnce);
        // Once applied, a filter that is now false still means "not targeted".
        assert_eq!(t(&x.replace("Default-First", "Other"), &f), Targeting::NotTargeted);
    }

    #[test]
    fn helpers() {
        assert!(wildcard("*", ""));
        assert!(wildcard("a*b*c", "aXXbYc"));
        assert!(!wildcard("a*b", "ab c"));
        assert!(wildcard("LIN*01", "linux01"));
        assert!(!wildcard("", "x"));
        assert_eq!(strip_domain("CORP\\jdoe"), "jdoe");
        assert!(!in_ou("DC=corp,DC=example,DC=com", "DC=corp,DC=example,DC=com", false));
    }
}
