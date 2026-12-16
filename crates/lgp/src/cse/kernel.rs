//! Kernel and devices: sysctl parameters and blocked kernel modules.

use super::{header, valid_name, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::Cmd;
use anyhow::Result;
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SYSCTL_FILE: &str = "/etc/sysctl.d/90-lgp.conf";
pub const MODPROBE_FILE: &str = "/etc/modprobe.d/lgp.conf";

pub struct Sysctl;

#[derive(Default, Serialize, Deserialize)]
struct SysctlState {
    /// Value each key had before lgp first set it, restored when the key leaves the policy.
    original: BTreeMap<String, String>,
}

impl Cse for Sysctl {
    fn id(&self) -> &'static str {
        "sysctl"
    }
    fn name(&self) -> &'static str {
        "Kernel Parameters"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let p = ctx.settings.policy("SysctlSettings");
        let mut wanted = Vec::new();
        if p.enabled() {
            for (k, v) in p.pairs("Parameters") {
                if valid_name(&k, "._-/") && !v.contains('\n') {
                    wanted.push((k.replace('/', "."), v));
                } else {
                    ctx.warnings.push(format!("ignored invalid sysctl entry {k:?}"));
                }
            }
        }
        let mut st: SysctlState = ctx.state.cse_get(self.id())?;
        for (k, _) in &wanted {
            if !st.original.contains_key(k) {
                let out = ctx.sys.query(Cmd::new("sysctl").args(["-n", k]))?;
                if out.ok() {
                    st.original.insert(k.clone(), out.stdout.trim().to_owned());
                } else {
                    ctx.warnings.push(format!("kernel has no parameter {k}"));
                }
            }
        }
        let desired: Vec<DesiredFile> = if wanted.is_empty() {
            Vec::new()
        } else {
            let body: String = wanted.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
            vec![DesiredFile::new(SYSCTL_FILE, format!("{}{body}", header("#", "kernel parameters")), 0o644)]
        };
        if ctx.sync_files(&desired)? {
            for (k, v) in &wanted {
                let out = ctx.sys.exec(Cmd::new("sysctl").args(["-w", &format!("{k}={v}")]))?;
                if !out.ok() {
                    ctx.warnings.push(format!("cannot set {k}={v}: {}", out.error_text()));
                }
            }
        }
        let stale: Vec<String> = st.original.keys().filter(|k| !wanted.iter().any(|(w, _)| w == *k)).cloned().collect();
        for k in stale {
            let v = st.original.remove(&k).unwrap_or_default();
            ctx.sys.exec(Cmd::new("sysctl").args(["-w", &format!("{k}={v}")]))?;
            ctx.changes.push(format!("restored {k} = {v}"));
        }
        ctx.state.cse_set(self.id(), &st);
        Ok(Outcome::Applied)
    }
}

pub struct Modules;

impl Cse for Modules {
    fn id(&self) -> &'static str {
        "kmod"
    }
    fn name(&self) -> &'static str {
        "Kernel Modules and Devices"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut mods: Vec<String> = Vec::new();
        let p = s.policy("BlockedKernelModules");
        if p.enabled() {
            for m in p.list("Modules") {
                if valid_name(&m, "_-") {
                    mods.push(m.replace('-', "_"));
                } else {
                    ctx.warnings.push(format!("ignored invalid module name {m:?}"));
                }
            }
        }
        if s.policy("BlockUsbStorage").enabled() {
            mods.extend(["usb_storage".to_owned(), "uas".to_owned()]);
        }
        mods.sort();
        mods.dedup();
        let desired: Vec<DesiredFile> = if mods.is_empty() {
            Vec::new()
        } else {
            let body: String = mods.iter().map(|m| format!("install {m} /bin/false\nblacklist {m}\n")).collect();
            vec![DesiredFile::new(MODPROBE_FILE, format!("{}{body}", header("#", "blocked kernel modules")), 0o644)]
        };
        if ctx.sync_files(&desired)? {
            for m in &mods {
                // Unload now if possible; a module in use stays until it is released or the computer restarts.
                let _ = ctx.sys.exec(Cmd::new("modprobe").args(["-r", m]));
            }
        }
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;

    #[test]
    fn sysctl_sets_and_restores_original_values() {
        let mut h = Harness::new();
        h.fake.respond("sysctl -n net.ipv4.ip_forward", 0, "1\n");
        h.enable("SysctlSettings", &[("Parameters", Val::Pairs(&[("net.ipv4.ip_forward", "0"), ("bad key!", "1")]))]);
        let r = h.run(&Sysctl);
        assert_eq!(r.status, CseStatus::Ok);
        assert_eq!(r.warnings.len(), 1);
        assert!(h.file(SYSCTL_FILE).unwrap().ends_with("net.ipv4.ip_forward = 0\n"));
        assert!(h.fake.ran("sysctl -w net.ipv4.ip_forward=0"));
        h.clear();
        h.run(&Sysctl);
        assert!(h.file(SYSCTL_FILE).is_none());
        assert!(h.fake.ran("sysctl -w net.ipv4.ip_forward=1"));
    }

    #[test]
    fn blocks_usb_storage_and_modules() {
        let mut h = Harness::new();
        h.enable("BlockUsbStorage", &[]);
        h.enable("BlockedKernelModules", &[("Modules", Val::List(&["firewire-core", "rm -rf"]))]);
        let r = h.run(&Modules);
        assert_eq!(r.warnings.len(), 1);
        let f = h.file(MODPROBE_FILE).unwrap();
        for m in ["usb_storage", "uas", "firewire_core"] {
            assert!(f.contains(&format!("install {m} /bin/false\nblacklist {m}\n")));
        }
        assert!(h.fake.ran("modprobe -r usb_storage"));
        h.clear();
        h.run(&Modules);
        assert!(h.file(MODPROBE_FILE).is_none());
    }
}
