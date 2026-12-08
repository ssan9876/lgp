//! Desktop (GNOME) policies -> a dconf system database with locks.

use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::Cmd;
use anyhow::Result;
use lgp_core::gpo::Scope;
use std::collections::BTreeMap;

pub const DB_FILE: &str = "/etc/dconf/db/local.d/90-lgp";
pub const LOCKS_FILE: &str = "/etc/dconf/db/local.d/locks/90-lgp";
pub const PROFILE: &str = "/etc/dconf/profile/user";

pub struct Gnome;

impl Cse for Gnome {
    fn id(&self) -> &'static str {
        "gnome"
    }
    fn name(&self) -> &'static str {
        "Desktop (GNOME)"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let s = ctx.settings;
        let mut db: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        let mut locks: Vec<String> = Vec::new();
        let mut set = |section: &str, key: &str, value: String, lock: bool, locks: &mut Vec<String>| {
            db.entry(section.to_owned()).or_default().insert(key.to_owned(), value);
            if lock {
                locks.push(format!("/{section}/{key}"));
            }
        };

        let p = s.policy("GnomeScreenLock");
        if p.enabled() {
            set("org/gnome/desktop/session", "idle-delay", format!("uint32 {}", p.decimal("IdleDelaySeconds")), true, &mut locks);
            set("org/gnome/desktop/screensaver", "lock-enabled", "true".into(), true, &mut locks);
            set("org/gnome/desktop/screensaver", "lock-delay", format!("uint32 {}", p.decimal("LockDelaySeconds")), true, &mut locks);
            set("org/gnome/desktop/screensaver", "idle-activation-enabled", "true".into(), true, &mut locks);
        }
        let p = s.policy("GnomeSettings");
        if p.enabled() {
            let lock = p.bool("Lock");
            for (path, value) in p.pairs("Settings") {
                match path.trim_matches('/').rsplit_once('/') {
                    Some((section, key)) if !section.is_empty() && !key.is_empty() && !value.contains('\n') => set(section, key, value, lock, &mut locks),
                    _ => ctx.warnings.push(format!("ignored invalid dconf key {path:?} (expected path/key)")),
                }
            }
        }

        let mut desired = Vec::new();
        if !db.is_empty() {
            if !ctx.sys.have("dconf") {
                ctx.sync_files(&[])?;
                return Ok(Outcome::NotApplicable("dconf is not installed (no GNOME desktop)".into()));
            }
            let mut body = header("#", "GNOME settings");
            for (section, keys) in &db {
                body.push_str(&format!("\n[{section}]\n"));
                for (k, v) in keys {
                    body.push_str(&format!("{k}={v}\n"));
                }
            }
            desired.push(DesiredFile::new(DB_FILE, body, 0o644));
            if !locks.is_empty() {
                locks.sort();
                locks.dedup();
                desired.push(DesiredFile::new(LOCKS_FILE, format!("{}{}\n", header("#", "locked GNOME settings"), locks.join("\n")), 0o644));
            }
            let ours = ctx.state.files.get(PROFILE).is_some_and(|m| m.owner == ctx.owner);
            match ctx.sys.read_string_opt(PROFILE)? {
                Some(text) if !ours => {
                    if !text.lines().any(|l| l.trim() == "system-db:local") {
                        ctx.warnings.push(format!("{PROFILE} does not list system-db:local; GNOME settings from policy will be ignored"));
                    }
                }
                _ => desired.push(DesiredFile::new(PROFILE, "user-db:user\nsystem-db:local\n", 0o644)),
            }
        }
        if ctx.sync_files(&desired)? && ctx.sys.have("dconf") {
            ctx.sys.exec_ok(Cmd::new("dconf").arg("update"))?;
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
    fn writes_database_locks_and_profile() {
        let mut h = Harness::new();
        install(&h.sys, "dconf");
        h.enable("GnomeScreenLock", &[("IdleDelaySeconds", Val::Num(600))]);
        h.enable("GnomeSettings", &[("Settings", Val::Pairs(&[("org/gnome/desktop/interface/clock-format", "'24h'"), ("nokey", "1")])), ("Lock", Val::Num(0))]);
        let r = h.run(&Gnome);
        assert_eq!(r.status, CseStatus::Ok);
        assert_eq!(r.warnings.len(), 1);
        let db = h.file(DB_FILE).unwrap();
        assert!(db.contains("[org/gnome/desktop/session]\nidle-delay=uint32 600\n"));
        assert!(db.contains("[org/gnome/desktop/interface]\nclock-format='24h'\n"));
        let locks = h.file(LOCKS_FILE).unwrap();
        assert!(locks.contains("/org/gnome/desktop/session/idle-delay"));
        assert!(!locks.contains("clock-format"));
        assert_eq!(h.file(PROFILE).unwrap(), "user-db:user\nsystem-db:local\n");
        assert!(h.fake.ran("dconf update"));
        h.clear();
        h.run(&Gnome);
        assert!(h.file(DB_FILE).is_none() && h.file(PROFILE).is_none());
    }

    #[test]
    fn skips_without_dconf() {
        let mut h = Harness::new();
        h.enable("GnomeScreenLock", &[]);
        assert_eq!(h.run(&Gnome).status, CseStatus::NotApplicable);
    }
}
