//! The system journal: storage and limits for journald, from the Linux policy
//! "System journal (journald)", in a drop-in that holds only the settings the
//! policy gives. A restart that failed is tried again at the next refresh; a
//! masked journald counts as restarted ([`restart_unit`]).

use super::{header, restart_unit, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use anyhow::Result;
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};

pub const JOURNALD_DROPIN: &str = "/etc/systemd/journald.conf.d/60-lgp.conf";
const ID: &str = "journald";

pub struct Journald;

#[derive(Default, Serialize, Deserialize)]
struct JournaldState {
    /// Why restarting journald failed: tried again at the next refresh and by
    /// `lgp leave` (see [`crate::state::reload_pending`]). Saved as `restart_pending`
    /// (a bool) before issue #43.
    #[serde(default, alias = "restart_pending", deserialize_with = "crate::state::read_reload_pending", skip_serializing_if = "Option::is_none")]
    reload_pending: Option<String>,
}

impl Cse for Journald {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        "System Journal"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        // First: a record that does not read stops the extension before any change.
        let mut st: JournaldState = ctx.state.cse_get(ID)?;
        let p = ctx.settings.policy("JournaldLimits");
        let mut keys: Vec<(&str, String)> = Vec::new();
        if p.enabled() {
            for (id, key, values) in [
                ("Storage", "Storage", &["auto", "persistent", "volatile"][..]),
                ("ForwardToSyslog", "ForwardToSyslog", &["yes", "no"][..]),
                ("Compress", "Compress", &["yes", "no"][..]),
            ] {
                match p.choice(id) {
                    Ok(v) if values.contains(&v.as_str()) => keys.push((key, v)),
                    Ok(_) => {}
                    Err(v) => ctx.warnings.push(format!("ignored {key}={v:?}")),
                }
            }
            for (id, key, unit) in [("MaxUseMB", "SystemMaxUse", "M"), ("KeepFreeMB", "SystemKeepFree", "M"), ("MaxRetentionDays", "MaxRetentionSec", "day")] {
                let n = p.decimal(id);
                if n > 0 {
                    keys.push((key, format!("{n}{unit}")));
                }
            }
            // journald.conf's order, for whoever reads the file.
            let order = ["Storage", "Compress", "SystemMaxUse", "SystemKeepFree", "MaxRetentionSec", "ForwardToSyslog"];
            keys.sort_by_key(|(k, _)| order.iter().position(|o| o == k));
        }
        let desired = if keys.is_empty() {
            Vec::new()
        } else {
            let body: String = keys.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
            vec![DesiredFile::new(JOURNALD_DROPIN, format!("{}[Journal]\n{body}", header("#", "system journal")), 0o644)]
        };
        let changed = ctx.sync_files(&desired)?;
        if changed || st.reload_pending.is_some() {
            let restarted = restart_unit(ctx.sys, "restart", "systemd-journald");
            st.reload_pending = crate::state::reload_pending(&restarted);
            ctx.state.cse_set(ID, &st);
            restarted?;
        }
        Ok(Outcome::Applied)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cse::testing::{Harness, Val};
    use crate::cse::CseStatus;

    /// AC7: only the configured keys, a restart; revert removes the drop-in and restarts again.
    #[test]
    fn writes_only_the_configured_keys_and_reverts() {
        let mut h = Harness::new();
        h.enable(
            "JournaldLimits",
            &[("Storage", Val::Str("persistent")), ("MaxUseMB", Val::Num(500)), ("MaxRetentionDays", Val::Num(30)), ("ForwardToSyslog", Val::Str("no"))],
        );
        let r = h.run(&Journald);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let f = h.file(JOURNALD_DROPIN).unwrap();
        assert!(f.ends_with("[Journal]\nStorage=persistent\nSystemMaxUse=500M\nMaxRetentionSec=30day\nForwardToSyslog=no\n"), "{f}");
        assert!(h.fake.ran("systemctl restart systemd-journald"));

        h.run(&Journald);
        assert_eq!(h.fake.commands().len(), 1, "no restart when nothing changed");

        h.clear();
        h.run(&Journald);
        assert!(h.file(JOURNALD_DROPIN).is_none());
        assert!(!h.sys.exists("/etc/systemd/journald.conf.d"));
        assert_eq!(h.fake.commands().len(), 2);
    }

    fn restarts(h: &Harness) -> usize {
        h.fake.commands().iter().filter(|c| c.as_str() == "systemctl restart systemd-journald").count()
    }

    /// A restart that failed is tried again at the next refresh, though nothing changed.
    #[test]
    fn a_failed_restart_is_retried() {
        let mut h = Harness::new();
        h.enable("JournaldLimits", &[("Storage", Val::Str("volatile"))]);
        h.fake.respond("systemctl restart systemd-journald", 1, "");
        assert_eq!(h.run(&Journald).status, CseStatus::Error);
        h.fake.respond("systemctl restart systemd-journald", 0, "");
        let r = h.run(&Journald);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(r.changes.is_empty());
        h.run(&Journald);
        assert_eq!(restarts(&h), 2, "retried once, then done");
    }

    /// REV-leave-reload-pending-2 (issue #110): a masked journald counts as restarted, as
    /// the masked units of the time and updates extensions do ([`restart_unit`]).
    #[test]
    fn a_masked_journald_counts_as_restarted() {
        let mut h = Harness::new();
        h.enable("JournaldLimits", &[("Storage", Val::Str("volatile"))]);
        h.fake.respond("systemctl restart systemd-journald", 1, "");
        h.fake.respond("systemctl show -p LoadState --value systemd-journald", 0, "masked\n");
        let r = h.run(&Journald);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
    }

    /// Issue #43: a pending restart saved by an earlier lgp (`restart_pending: true`)
    /// is still retried, and is now a record `lgp leave` keeps until it succeeds.
    #[test]
    fn a_restart_pending_from_before_is_retried() {
        let mut h = Harness::new();
        h.state.cse_set(ID, &serde_json::json!({"restart_pending": true}));
        h.fake.respond("systemctl restart systemd-journald", 1, "busy");
        assert_eq!(h.run(&Journald).status, CseStatus::Error);
        assert!(crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
        h.fake.respond("systemctl restart systemd-journald", 0, "");
        assert_eq!(h.run(&Journald).status, CseStatus::Ok);
        assert_eq!(restarts(&h), 2);
        assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
    }

    /// Enabled with every value left at the default: nothing to write.
    #[test]
    fn defaults_only_write_nothing() {
        let mut h = Harness::new();
        h.enable("JournaldLimits", &[("KeepFreeMB", Val::Num(0)), ("Compress", Val::Str("default"))]);
        let r = h.run(&Journald);
        assert!(r.warnings.is_empty() && r.changes.is_empty());
        assert!(h.file(JOURNALD_DROPIN).is_none());
        assert!(h.fake.commands().is_empty());

        h.enable("JournaldLimits", &[("KeepFreeMB", Val::Num(2048)), ("Compress", Val::Str("yes")), ("Storage", Val::Str("bogus"))]);
        let r = h.run(&Journald);
        assert_eq!(r.warnings, ["ignored Storage=\"bogus\""]);
        assert!(h.file(JOURNALD_DROPIN).unwrap().ends_with("[Journal]\nCompress=yes\nSystemKeepFree=2048M\n"));

        // REV-result-value-names-1 AC2 (issue #172): the result shows the ignored
        // Storage as stored, not as the default item.
        let sum = lgp_core::defs::Settings::new(lgp_core::defs::Definitions::builtin(), &h.reg).policy("JournaldLimits").summary();
        assert_eq!(sum.values_by_name["JournaldLimits_Storage"], lgp_core::defs::SettingValue::Text("bogus".into()));
        assert!(sum.values.iter().any(|(_, v)| v == "bogus"), "{:?}", sum.values);
    }

    /// iface-state-version: a record that does not read stops the extension
    /// before any change: no drop-in written, no restart, the record kept.
    #[test]
    fn state_version_an_unreadable_record_changes_nothing() {
        let mut h = Harness::new();
        h.enable("JournaldLimits", &[("Storage", Val::Str("volatile"))]);
        let newer = serde_json::json!({"restart_pending": {"a newer": "shape"}});
        h.state.cse.insert(ID.into(), newer.clone());
        let r = h.run(&Journald);
        assert_eq!(r.status, CseStatus::Error, "{r:?}");
        assert!(h.file(JOURNALD_DROPIN).is_none());
        assert!(h.fake.commands().is_empty(), "{:?}", h.fake.commands());
        assert_eq!(h.state.cse[ID], newer);
    }
}
