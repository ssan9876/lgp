//! Software: install / remove packages with the distribution's package manager.

use super::{valid_name, Cse, CseCtx, Outcome, SlowLink};
use anyhow::Result;
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Windows' Software Installation extension (GroupPolicy.admx `CSE_AppMgmt`).
pub const SOFTWARE_INSTALLATION_CSE: &str = "{c6dc5466-785a-11d2-84d0-00c04fb169f7}";

pub struct Packages;

#[derive(Default, Serialize, Deserialize)]
struct PkgState {
    /// Packages lgp installed (and therefore may uninstall again).
    installed_by_lgp: BTreeSet<String>,
    /// The "uninstall when removed" option as last seen, for when the GPO stops applying.
    uninstall_when_removed: bool,
}

impl Cse for Packages {
    fn id(&self) -> &'static str {
        "packages"
    }
    fn name(&self) -> &'static str {
        "Software"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn slow_link(&self) -> SlowLink {
        SlowLink::Skip(SOFTWARE_INSTALLATION_CSE)
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let valid = |list: Vec<String>, warnings: &mut Vec<String>| -> Vec<String> {
            list.into_iter()
                .filter(|p| {
                    let ok = valid_name(p, ".+-_:@") && !p.starts_with('-');
                    if !ok {
                        warnings.push(format!("ignored invalid package name {p:?}"));
                    }
                    ok
                })
                .collect()
        };
        let inst = s.policy("SoftwareInstall");
        let wanted = if inst.enabled() { valid(inst.list("Packages"), &mut ctx.warnings) } else { Vec::new() };
        let rem = s.policy("SoftwareRemove");
        let unwanted = if rem.enabled() { valid(rem.list("Packages"), &mut ctx.warnings) } else { Vec::new() };
        let mut st: PkgState = ctx.state.cse_get(self.id())?;
        let uninstall_stale = if inst.enabled() { inst.bool("UninstallWhenRemoved") } else { st.uninstall_when_removed };

        if wanted.is_empty() && unwanted.is_empty() && st.installed_by_lgp.is_empty() {
            return Ok(Outcome::Applied);
        }

        let mut missing = Vec::new();
        for p in &wanted {
            if !ctx.distro.package_installed(ctx.sys, p)? {
                missing.push(p.clone());
            }
        }
        if !missing.is_empty() {
            ctx.distro.install_packages(ctx.sys, &missing)?;
            ctx.changes.push(format!("installed {}", missing.join(" ")));
            st.installed_by_lgp.extend(missing);
        }

        let mut to_remove = Vec::new();
        for p in &unwanted {
            if wanted.contains(p) {
                ctx.warnings.push(format!("{p} is in both Install and Remove; leaving it installed"));
            } else if ctx.distro.package_installed(ctx.sys, p)? {
                to_remove.push(p.clone());
            }
        }
        let stale: Vec<String> = st.installed_by_lgp.iter().filter(|p| !wanted.contains(p)).cloned().collect();
        for p in stale {
            st.installed_by_lgp.remove(&p);
            if uninstall_stale && !to_remove.contains(&p) && ctx.distro.package_installed(ctx.sys, &p)? {
                to_remove.push(p);
            }
        }
        if !to_remove.is_empty() {
            ctx.distro.remove_packages(ctx.sys, &to_remove)?;
            ctx.changes.push(format!("removed {}", to_remove.join(" ")));
        }
        st.uninstall_when_removed = inst.enabled() && inst.bool("UninstallWhenRemoved");
        ctx.state.cse_set(self.id(), &st);
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;

    #[test]
    fn installs_removes_and_uninstalls_out_of_scope() {
        let mut h = Harness::new();
        // htop missing, curl present, telnet present.
        h.fake.respond("dpkg-query -W -f=${Status} curl", 0, "install ok installed");
        h.fake.respond("dpkg-query -W -f=${Status} telnet", 0, "install ok installed");
        h.enable("SoftwareInstall", &[("Packages", Val::List(&["htop", "curl"])), ("UninstallWhenRemoved", Val::Num(1))]);
        h.enable("SoftwareRemove", &[("Packages", Val::List(&["telnet", "; rm"]))]);
        let r = h.run(&Packages);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.fake.ran("apt-get install -y -q -o Dpkg::Options::=--force-confold htop"));
        assert!(!h.fake.commands().iter().any(|c| c.contains("install") && c.contains("curl") && c.starts_with("apt-get")));
        assert!(h.fake.ran("apt-get remove -y -q telnet"));
        assert_eq!(r.warnings.len(), 1);

        // GPO no longer applies: htop (installed by lgp) is removed, curl (pre-existing) is not.
        h.fake.respond("dpkg-query -W -f=${Status} htop", 0, "install ok installed");
        h.clear();
        h.run(&Packages);
        assert!(h.fake.ran("apt-get remove -y -q htop"));
        assert!(!h.fake.ran("apt-get remove -y -q curl"));
    }
}
