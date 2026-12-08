//! Which GPOs apply, and in which order (MS-GPOL 3.2.5.1).
//!
//! Windows applies GPOs as **L**ocal, **S**ite, **D**omain, **OU**s (root to
//! leaf), with later GPOs overriding earlier ones. On top of that:
//!
//! * Within one container, link order 1 (the last `gPLink` entry) wins.
//! * A disabled link is ignored.
//! * Block Inheritance on an OU drops non-enforced links from every container
//!   above it.
//! * Enforced links cannot be blocked and are applied after all non-enforced
//!   ones, root-most last, so an Enforced GPO at the domain beats an Enforced
//!   GPO on an OU.
//! * A GPO linked to several containers is applied once, at its
//!   highest-precedence position.
//! * Each GPO is then filtered by: computer/user half disabled, empty half,
//!   security filtering (the Apply Group Policy right) and WMI filter.
//!
//! The Local GPO is not handled here; the engine applies it first.

use crate::gplink::GpLink;
use crate::gpo::{Gpo, Scope};
use crate::secdesc::can_apply_group_policy;
use crate::sid::Sid;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SomKind {
    Site,
    Domain,
    Ou,
}

/// A Scope of Management: a site, domain or OU that GPOs can be linked to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Som {
    pub dn: String,
    pub kind: SomKind,
    pub links: Vec<GpLink>,
    pub block_inheritance: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppliedGpo {
    pub guid: String,
    pub name: String,
    /// DN of the container the winning link lives on.
    pub som: String,
    pub enforced: bool,
    /// Full `versionNumber`, used to cache SYSVOL downloads.
    pub version: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum DenyReason {
    LinkDisabled,
    InheritanceBlocked,
    Inaccessible,
    ScopeDisabled,
    Empty,
    SecurityFiltering,
    WmiFilter(String),
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DenyReason::LinkDisabled => f.write_str("Not Applied (Link Disabled)"),
            DenyReason::InheritanceBlocked => f.write_str("Not Applied (Inheritance Blocked)"),
            DenyReason::Inaccessible => f.write_str("Inaccessible (not found or no Read permission)"),
            DenyReason::ScopeDisabled => f.write_str("Disabled GPO"),
            DenyReason::Empty => f.write_str("Not Applied (Empty)"),
            DenyReason::SecurityFiltering => f.write_str("Denied (Security)"),
            DenyReason::WmiFilter(why) => write!(f, "Denied (WMI Filter): {why}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeniedGpo {
    pub guid: String,
    pub name: String,
    pub som: String,
    pub reason: DenyReason,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Resolution {
    /// In order of application: the last entry has the highest precedence.
    pub applied: Vec<AppliedGpo>,
    pub denied: Vec<DeniedGpo>,
}

/// Resolves the ordered GPO list.
///
/// * `soms`: root-most first: site, domain, then OUs from the top down.
/// * `gpos`: every GPO that could be read, keyed by upper-case `{GUID}`.
/// * `sids`: the principal's token (own SID, groups, well-known SIDs).
/// * `wmi`: evaluates a GPO's WMI filter; `Err(reason)` denies the GPO.
pub fn resolve(
    soms: &[Som],
    gpos: &HashMap<String, Gpo>,
    scope: Scope,
    sids: &[Sid],
    wmi: &dyn Fn(&Gpo) -> Result<(), String>,
) -> Resolution {
    let mut denied = Vec::new();
    let name_of = |guid: &str| gpos.get(guid).map(|g| g.name().to_owned()).unwrap_or_else(|| guid.to_owned());
    let deny = |denied: &mut Vec<DeniedGpo>, l: &GpLink, som: &Som, reason| {
        denied.push(DeniedGpo { guid: l.guid.clone(), name: name_of(&l.guid), som: som.dn.clone(), reason });
    };

    let mut normal: Vec<Vec<(&GpLink, &Som)>> = vec![Vec::new(); soms.len()];
    let mut enforced: Vec<(&GpLink, &Som)> = Vec::new();
    let mut blocked = false;
    for (i, som) in soms.iter().enumerate().rev() {
        for link in &som.links {
            if link.disabled() {
                deny(&mut denied, link, som, DenyReason::LinkDisabled);
            } else if link.enforced() {
                enforced.push((link, som));
            } else if blocked {
                deny(&mut denied, link, som, DenyReason::InheritanceBlocked);
            } else {
                normal[i].push((link, som));
            }
        }
        if som.block_inheritance {
            blocked = true;
        }
    }

    let ordered: Vec<(&GpLink, &Som, bool)> = normal
        .into_iter()
        .flatten()
        .map(|(l, s)| (l, s, false))
        .chain(enforced.into_iter().map(|(l, s)| (l, s, true)))
        .collect();

    // A GPO linked more than once is applied at its highest-precedence position.
    let mut seen = HashSet::new();
    let mut deduped: Vec<(&GpLink, &Som, bool)> = ordered.into_iter().rev().filter(|(l, _, _)| seen.insert(l.guid.clone())).collect();
    deduped.reverse();

    let mut applied = Vec::new();
    for (link, som, is_enforced) in deduped {
        let Some(gpo) = gpos.get(&link.guid) else {
            deny(&mut denied, link, som, DenyReason::Inaccessible);
            continue;
        };
        let reason = if gpo.scope_disabled(scope) {
            Some(DenyReason::ScopeDisabled)
        } else if gpo.scope_version(scope) == 0 {
            Some(DenyReason::Empty)
        } else if let Some(sd) = &gpo.security_descriptor {
            match can_apply_group_policy(sd, sids) {
                Ok(true) => None,
                Ok(false) => Some(DenyReason::SecurityFiltering),
                Err(_) => Some(DenyReason::SecurityFiltering),
            }
        } else {
            None
        };
        let reason = reason.or_else(|| wmi(gpo).err().map(DenyReason::WmiFilter));
        match reason {
            Some(r) => deny(&mut denied, link, som, r),
            None => applied.push(AppliedGpo {
                guid: gpo.guid.clone(),
                name: gpo.name().to_owned(),
                som: som.dn.clone(),
                enforced: is_enforced,
                version: gpo.version,
            }),
        }
    }
    Resolution { applied, denied }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gplink::{LINK_DISABLED, LINK_ENFORCED};
    use crate::secdesc::{build_sd, APPLY_GROUP_POLICY};
    use crate::sid::AUTHENTICATED_USERS;

    fn gpo(name: &str) -> Gpo {
        Gpo { guid: format!("{{{name}}}"), display_name: name.into(), version: 1 | (1 << 16), ..Default::default() }
    }

    fn link(name: &str, options: u32) -> GpLink {
        GpLink { gpo_dn: format!("cn={{{name}}},cn=policies"), guid: format!("{{{name}}}"), options }
    }

    fn som(dn: &str, kind: SomKind, links: Vec<GpLink>, block: bool) -> Som {
        Som { dn: dn.into(), kind, links, block_inheritance: block }
    }

    fn all(names: &[&str]) -> HashMap<String, Gpo> {
        names.iter().map(|n| (format!("{{{n}}}"), gpo(n))).collect()
    }

    fn pass(_: &Gpo) -> Result<(), String> {
        Ok(())
    }

    fn names(r: &Resolution) -> Vec<&str> {
        r.applied.iter().map(|a| a.name.as_str()).collect()
    }

    #[test]
    fn lsdou_order_and_link_order() {
        let soms = vec![
            som("site", SomKind::Site, vec![link("S", 0)], false),
            // gPLink order: D2 is listed last, so it is link order 1 and wins.
            som("dom", SomKind::Domain, vec![link("D1", 0), link("D2", 0)], false),
            som("ou1", SomKind::Ou, vec![link("O1", 0)], false),
            som("ou2", SomKind::Ou, vec![link("O2", 0)], false),
        ];
        let r = resolve(&soms, &all(&["S", "D1", "D2", "O1", "O2"]), Scope::Machine, &[], &pass);
        assert_eq!(names(&r), vec!["S", "D1", "D2", "O1", "O2"]);
        assert!(r.denied.is_empty());
    }

    #[test]
    fn block_inheritance_and_enforced() {
        let soms = vec![
            som("site", SomKind::Site, vec![link("S", 0)], false),
            som("dom", SomKind::Domain, vec![link("D", 0), link("DE", LINK_ENFORCED)], false),
            som("ou1", SomKind::Ou, vec![link("O1", 0), link("O1E", LINK_ENFORCED)], true),
            som("ou2", SomKind::Ou, vec![link("O2", 0), link("Off", LINK_DISABLED)], false),
        ];
        let r = resolve(&soms, &all(&["S", "D", "DE", "O1", "O1E", "O2", "Off"]), Scope::Machine, &[], &pass);
        // ou1 blocks S and D; enforced links come last, root-most (DE) last of all.
        assert_eq!(names(&r), vec!["O1", "O2", "O1E", "DE"]);
        let reasons: Vec<_> = r.denied.iter().map(|d| (d.name.as_str(), d.reason.clone())).collect();
        assert!(reasons.contains(&("S", DenyReason::InheritanceBlocked)));
        assert!(reasons.contains(&("D", DenyReason::InheritanceBlocked)));
        assert!(reasons.contains(&("Off", DenyReason::LinkDisabled)));
        assert!(r.applied.iter().find(|a| a.name == "DE").unwrap().enforced);
    }

    #[test]
    fn duplicate_links_apply_once_at_highest_precedence() {
        let soms = vec![
            som("dom", SomKind::Domain, vec![link("A", 0)], false),
            som("ou", SomKind::Ou, vec![link("B", 0), link("A", 0)], false),
        ];
        let r = resolve(&soms, &all(&["A", "B"]), Scope::Machine, &[], &pass);
        assert_eq!(names(&r), vec!["B", "A"]);
        assert_eq!(r.applied[1].som, "ou");
    }

    #[test]
    fn gpo_level_filters() {
        let au = Sid::well_known(AUTHENTICATED_USERS);
        let mut gpos = all(&["Ok", "UserOff", "Empty", "Secured", "Wmi"]);
        gpos.get_mut("{UserOff}").unwrap().flags = crate::gpo::FLAG_USER_DISABLED;
        gpos.get_mut("{Empty}").unwrap().version = 1; // machine half only
        let admins: Sid = "S-1-5-21-1-2-3-512".parse().unwrap();
        gpos.get_mut("{Secured}").unwrap().security_descriptor = Some(build_sd(&[(true, &admins, Some(APPLY_GROUP_POLICY))]));
        gpos.get_mut("{Ok}").unwrap().security_descriptor = Some(build_sd(&[(true, &au, Some(APPLY_GROUP_POLICY))]));
        let soms = vec![som(
            "dom",
            SomKind::Domain,
            ["Ok", "UserOff", "Empty", "Secured", "Wmi", "Missing"].iter().map(|n| link(n, 0)).collect(),
            false,
        )];
        let wmi = |g: &Gpo| if g.display_name == "Wmi" { Err("no".to_string()) } else { Ok(()) };
        let r = resolve(&soms, &gpos, Scope::User, &[au], &wmi);
        assert_eq!(names(&r), vec!["Ok"]);
        let reason = |n: &str| r.denied.iter().find(|d| d.name == n || d.guid == format!("{{{n}}}")).unwrap().reason.clone();
        assert_eq!(reason("UserOff"), DenyReason::ScopeDisabled);
        assert_eq!(reason("Empty"), DenyReason::Empty);
        assert_eq!(reason("Secured"), DenyReason::SecurityFiltering);
        assert_eq!(reason("Wmi"), DenyReason::WmiFilter("no".into()));
        assert_eq!(reason("Missing"), DenyReason::Inaccessible);
    }
}
