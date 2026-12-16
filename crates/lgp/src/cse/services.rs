//! Services: start/enable, stop/disable or mask systemd units, and return
//! each unit to its original state when it leaves the policy.

use super::{valid_name, Cse, CseCtx, Outcome};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub struct Services;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Action {
    Enable,
    Disable,
    Mask,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Original {
    enablement: String,
    active: bool,
}

#[derive(Default, Serialize, Deserialize)]
struct SvcState {
    original: BTreeMap<String, Original>,
}

fn enablement(sys: &Sys, unit: &str) -> Result<String> {
    Ok(sys.query(Cmd::new("systemctl").args(["is-enabled", unit]))?.stdout.trim().to_owned())
}

fn active(sys: &Sys, unit: &str) -> Result<bool> {
    Ok(sys.query(Cmd::new("systemctl").args(["is-active", "--quiet", unit]))?.ok())
}

fn systemctl(sys: &Sys, args: &[&str]) -> Result<()> {
    sys.exec_ok(Cmd::new("systemctl").args(args.iter().copied()))?;
    Ok(())
}

impl Cse for Services {
    fn id(&self) -> &'static str {
        "services"
    }
    fn name(&self) -> &'static str {
        "Services"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        // Most restrictive action wins when a unit is listed twice.
        let mut wanted: BTreeMap<String, Action> = BTreeMap::new();
        for (id, action) in [("ServicesEnable", Action::Enable), ("ServicesDisable", Action::Disable), ("ServicesMask", Action::Mask)] {
            let p = s.policy(id);
            if !p.enabled() {
                continue;
            }
            for unit in p.list("Units") {
                if !valid_name(&unit, "@._:-\\") || unit.starts_with('-') {
                    ctx.warnings.push(format!("ignored invalid unit name {unit:?}"));
                    continue;
                }
                let e = wanted.entry(unit).or_insert(action);
                *e = (*e).max(action);
            }
        }
        let mut st: SvcState = ctx.state.cse_get(self.id())?;
        if wanted.is_empty() && st.original.is_empty() {
            return Ok(Outcome::Applied);
        }
        if !ctx.sys.have("systemctl") {
            return Ok(Outcome::NotApplicable("systemd is not available".into()));
        }
        let sys = ctx.sys;
        let mut errors = Vec::new();

        for (unit, action) in &wanted {
            let now = enablement(sys, unit)?;
            if now.is_empty() || now == "not-found" {
                ctx.warnings.push(format!("unit {unit} does not exist"));
                continue;
            }
            let is_active = active(sys, unit)?;
            st.original.entry(unit.clone()).or_insert(Original { enablement: now.clone(), active: is_active });
            let r: Result<Vec<String>> = (|| {
                let mut done = Vec::new();
                match action {
                    Action::Enable => {
                        if now == "masked" {
                            systemctl(sys, &["unmask", unit])?;
                            done.push(format!("unmasked {unit}"));
                        }
                        if now != "enabled" && now != "static" && now != "alias" {
                            systemctl(sys, &["enable", unit])?;
                            done.push(format!("enabled {unit}"));
                        }
                        if !is_active {
                            systemctl(sys, &["start", unit])?;
                            done.push(format!("started {unit}"));
                        }
                    }
                    Action::Disable => {
                        if is_active {
                            systemctl(sys, &["stop", unit])?;
                            done.push(format!("stopped {unit}"));
                        }
                        if now == "enabled" {
                            systemctl(sys, &["disable", unit])?;
                            done.push(format!("disabled {unit}"));
                        }
                    }
                    Action::Mask => {
                        if now != "masked" {
                            systemctl(sys, &["mask", "--now", unit])?;
                            done.push(format!("masked {unit}"));
                        } else if is_active {
                            systemctl(sys, &["stop", unit])?;
                            done.push(format!("stopped {unit}"));
                        }
                    }
                }
                Ok(done)
            })();
            match r {
                Ok(done) => ctx.changes.extend(done),
                Err(e) => errors.push(format!("{e:#}")),
            }
        }

        let leaving: Vec<String> = st.original.keys().filter(|u| !wanted.contains_key(*u)).cloned().collect();
        for unit in leaving {
            let orig = st.original.remove(&unit).expect("key exists");
            let r: Result<()> = (|| {
                let now = enablement(sys, &unit)?;
                if now == "masked" && orig.enablement != "masked" {
                    systemctl(sys, &["unmask", &unit])?;
                }
                match orig.enablement.as_str() {
                    "enabled" if now != "enabled" => systemctl(sys, &["enable", &unit])?,
                    "disabled" if now == "enabled" => systemctl(sys, &["disable", &unit])?,
                    "masked" if now != "masked" => systemctl(sys, &["mask", &unit])?,
                    _ => {}
                }
                if orig.enablement != "masked" {
                    systemctl(sys, &[if orig.active { "start" } else { "stop" }, &unit])?;
                }
                Ok(())
            })();
            match r {
                Ok(()) => ctx.changes.push(format!("restored {unit} to {}{}", orig.enablement, if orig.active { ", running" } else { "" })),
                Err(e) => errors.push(format!("{e:#}")),
            }
        }
        ctx.state.cse_set(self.id(), &st);
        if !errors.is_empty() {
            bail!("{}", errors.join("; "));
        }
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;
    use crate::sys::testing::install;

    #[test]
    fn enforces_and_restores() {
        let mut h = Harness::new();
        install(&h.sys, "systemctl");
        h.fake.respond("systemctl is-enabled chrony", 1, "disabled\n");
        h.fake.respond("systemctl is-active --quiet chrony", 3, "");
        h.fake.respond("systemctl is-enabled cups", 0, "enabled\n");
        h.fake.respond("systemctl is-active --quiet cups", 0, "");
        h.fake.respond("systemctl is-enabled nope", 1, "");
        h.enable("ServicesEnable", &[("Units", Val::List(&["chrony", "nope"]))]);
        h.enable("ServicesMask", &[("Units", Val::List(&["cups"]))]);
        h.enable("ServicesDisable", &[("Units", Val::List(&["cups"]))]);
        let r = h.run(&Services);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.fake.ran("systemctl enable chrony"));
        assert!(h.fake.ran("systemctl start chrony"));
        assert!(h.fake.ran("systemctl mask --now cups"));
        assert_eq!(r.warnings, vec!["unit nope does not exist".to_string()]);

        h.fake.respond("systemctl is-enabled cups", 0, "masked\n");
        h.fake.respond("systemctl is-enabled chrony", 0, "enabled\n");
        h.clear();
        let r = h.run(&Services);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.fake.ran("systemctl unmask cups"));
        assert!(h.fake.ran("systemctl enable cups"));
        assert!(h.fake.ran("systemctl start cups"));
        assert!(h.fake.ran("systemctl disable chrony"));
        assert!(h.fake.ran("systemctl stop chrony"));
    }
}
