//! SSH Server policies -> `/etc/ssh/sshd_config.d/00-lgp.conf`.
//!
//! sshd uses the first value it reads for each keyword, and distributions
//! include `sshd_config.d/*.conf` at the top of `sshd_config`, so `00-lgp.conf`
//! takes precedence over local settings, like a GPO over local policy. A
//! reload of sshd that failed is tried again at the next refresh and by `lgp leave`.

use super::groups::GroupNames;
use super::{header, Cse, CseCtx, Outcome};
use crate::state::DesiredFile;
use crate::sys::{Cmd, Sys};
use anyhow::{anyhow, bail, Context, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};

pub const DROPIN: &str = "/etc/ssh/sshd_config.d/00-lgp.conf";
pub const BANNER: &str = "/etc/ssh/lgp-banner";
const PRIVSEP_DIR: &str = "/run/sshd";
const ID: &str = "ssh";

pub struct Ssh;

#[derive(Default, Serialize, Deserialize)]
struct SshState {
    /// Why sshd still has to be reloaded: the reload's error, or what kept the last try
    /// from running it (`sshd -t` rejecting the configuration). Tried again at the next refresh, even if the
    /// drop-in does not change, and by `lgp leave` (see [`crate::state::reload_pending`]).
    #[serde(default, deserialize_with = "crate::state::read_reload_pending", skip_serializing_if = "Option::is_none")]
    reload_pending: Option<String>,
}

/// `sshd -t`: fails, naming `what` it rejected, when sshd could not load its configuration.
fn validate(sys: &Sys, what: &str) -> Result<()> {
    ensure_privsep_dir(sys)?;
    let out = sys.query(Cmd::new("sshd").arg("-t"))?;
    if !out.ok() {
        bail!("sshd rejected {what}: {}", out.error_text());
    }
    Ok(())
}

/// Makes the running sshd read its configuration: reloads the unit that is
/// active, `sshd` (RHEL, SUSE, Arch) or `ssh` (Debian family). With neither
/// active there is nothing to reload: sshd reads the files when it starts.
fn reload(ctx: &mut CseCtx) -> Result<()> {
    for unit in ["sshd", "ssh"] {
        if ctx.sys.query(crate::sys::systemctl(["is-active", "--quiet", unit]))?.ok() {
            ctx.sys.exec_ok(crate::sys::systemctl(["reload", unit]))?;
            ctx.changes.push(format!("reloaded {unit}"));
            break;
        }
    }
    Ok(())
}

fn quote(s: &str) -> String {
    if s.chars().any(|c| c.is_whitespace() || c == '"') {
        format!("\"{}\"", s.replace('"', ""))
    } else {
        s.to_owned()
    }
}

/// The sshd_config sshd reads (/etc's, else openSUSE's /usr/etc/ssh/sshd_config),
/// whether it includes `/etc/ssh/sshd_config.d/*.conf`, and whether real directives
/// come before that Include (those would win over lgp's).
fn include_status(sys: &Sys) -> Result<(String, bool, bool)> {
    let (path, text) = sys.read_etc_or_vendor("/etc/ssh/sshd_config")?.unwrap_or_else(|| ("/etc/ssh/sshd_config".into(), String::new()));
    let mut directives_before = false;
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // openSUSE's vendor file also includes /usr/etc/ssh/sshd_config.d (after /etc's).
        if line.to_ascii_lowercase().starts_with("include") && line.contains("sshd_config.d") && !line.contains("/usr/etc/") {
            return Ok((path, true, directives_before));
        }
        if line.to_ascii_lowercase().starts_with("match") {
            break;
        }
        directives_before = true;
    }
    Ok((path, false, directives_before))
}

/// `sshd -t` refuses to run without its privilege separation directory. On
/// Ubuntu 22.10+ sshd is socket-activated and /run/sshd is ssh.service's
/// RuntimeDirectory, so after a reboot it does not exist until the first
/// connection, and the policy could not be validated until then.
fn ensure_privsep_dir(sys: &Sys) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if sys.dry_run || sys.exists(PRIVSEP_DIR) {
        return Ok(());
    }
    sys.create_dir_all(PRIVSEP_DIR)?;
    let p = sys.path(PRIVSEP_DIR);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).with_context(|| format!("cannot set the mode of {}", p.display()))
}

impl Cse for Ssh {
    fn id(&self) -> &'static str {
        "ssh"
    }
    fn name(&self) -> &'static str {
        "SSH Server"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        // First: a record that does not read stops the extension before any change.
        let mut st: SshState = ctx.state.cse_get(ID)?;
        let s = ctx.settings;
        let mut lines: Vec<String> = Vec::new();
        let mut files = Vec::new();

        let p = s.policy("SshPermitRootLogin");
        if p.enabled() {
            // A value that is none of the items denies root login, as the default does.
            let mode = p.choice("Mode").unwrap_or_else(|v| {
                ctx.warnings.push(format!("unknown root login mode {v:?}: using \"no\""));
                "no".into()
            });
            lines.push(format!("PermitRootLogin {mode}"));
        } else if p.disabled() {
            lines.push("PermitRootLogin no".into());
        }
        let p = s.policy("SshPasswordAuthentication");
        if p.enabled() {
            lines.push("PasswordAuthentication yes".into());
        } else if p.disabled() {
            lines.push("PasswordAuthentication no".into());
            lines.push("KbdInteractiveAuthentication no".into());
        }
        let p = s.policy("SshAllowGroups");
        if p.enabled() {
            let groups = p.list("Groups");
            if !groups.is_empty() {
                let names = GroupNames::new(ctx.sys);
                let groups: Vec<String> = groups.iter().map(|g| quote(&names.canonical(g, &mut ctx.warnings))).collect();
                lines.push(format!("AllowGroups {}", groups.join(" ")));
            }
        }
        let p = s.policy("SshMaxAuthTries");
        if p.enabled() {
            lines.push(format!("MaxAuthTries {}", p.decimal("Tries")));
        }
        let p = s.policy("SshX11Forwarding");
        if p.enabled() {
            lines.push("X11Forwarding yes".into());
        } else if p.disabled() {
            lines.push("X11Forwarding no".into());
        }
        let p = s.policy("SshIdleTimeout");
        if p.enabled() {
            lines.push(format!("ClientAliveInterval {}", p.decimal("IntervalSeconds")));
            lines.push(format!("ClientAliveCountMax {}", p.decimal("CountMax")));
        }
        let p = s.policy("SshBanner");
        if p.enabled() {
            files.push(DesiredFile::new(BANNER, format!("{}\n", p.lines("Text").join("\n")), 0o644));
            lines.push(format!("Banner {BANNER}"));
        }
        let p = s.policy("SshCustomDirectives");
        if p.enabled() {
            lines.extend(p.list("Lines"));
        }

        if !ctx.sys.have("sshd") {
            ctx.sync_files(&[])?;
            // No sshd left to run the old settings: nothing to reload.
            if st.reload_pending.take().is_some() {
                ctx.state.cse_set(ID, &st);
            }
            return Ok(Outcome::NotApplicable("OpenSSH server is not installed".into()));
        }
        if !lines.is_empty() {
            let (config, included, shadowed) = include_status(ctx.sys)?;
            if !included {
                bail!("{config} does not include /etc/ssh/sshd_config.d/*.conf; add `Include /etc/ssh/sshd_config.d/*.conf` at its top");
            }
            if shadowed {
                ctx.warnings.push(format!("{config} sets directives before its Include line; those take precedence over GPO settings"));
            }
            files.push(DesiredFile::new(DROPIN, format!("{}{}\n", header("#", "SSH Server policies"), lines.join("\n")), 0o644));
        }

        let what = if files.is_empty() {
            "its configuration without the GPO settings, so they stay (tried again at the next refresh)"
        } else {
            "the GPO settings, previous configuration kept"
        };
        let mut synced = ctx.sync_files_validated(&files, &|sys| validate(sys, what));
        if matches!(synced, Ok(false)) && st.reload_pending.is_some() {
            // Checked when lgp wrote it, but sshd_config may have been edited
            // since, and a reload (SIGHUP) re-executes sshd into whatever it reads.
            synced = validate(ctx.sys, "its configuration, reload not run (tried again at the next refresh)").map(|()| false);
        }
        if synced.is_err() && st.reload_pending.is_some() {
            // The reload stays pending, for what stopped it now: `lgp leave` tells the
            // admin to fix this, and the reload's old error may be long gone (#155).
            st.reload_pending = crate::state::reload_pending(&synced.as_ref().map(|_| ()).map_err(|e| anyhow!("{e:#}")));
            ctx.state.cse_set(ID, &st);
        }
        // A config `sshd -t` rejected returns here: the previous one is kept, so
        // there is nothing new to load.
        if synced? || st.reload_pending.is_some() {
            let reloaded = reload(ctx);
            st.reload_pending = crate::state::reload_pending(&reloaded);
            ctx.state.cse_set(ID, &st);
            reloaded?;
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

    fn harness() -> Harness {
        let h = Harness::new();
        install(&h.sys, "sshd");
        h.put("/etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n");
        h
    }

    #[test]
    fn writes_validates_reloads_and_reverts() {
        let mut h = harness();
        h.enable("SshPermitRootLogin", &[("Mode", Val::Str("prohibit-password"))]);
        h.disable("SshPasswordAuthentication");
        h.enable("SshAllowGroups", &[("Groups", Val::List(&["linux admins", "ops"]))]);
        h.enable("SshBanner", &[("Text", Val::Lines(&["Authorized use only", "Line 2"]))]);
        h.fake.respond("systemctl is-active --quiet ssh", 0, "");
        h.fake.respond("systemctl is-active --quiet sshd", 3, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let conf = h.file(DROPIN).unwrap();
        assert!(conf.contains("PermitRootLogin prohibit-password\n"));
        assert!(conf.contains("PasswordAuthentication no\nKbdInteractiveAuthentication no\n"));
        assert!(conf.contains("AllowGroups \"linux admins\" ops\n"));
        assert!(conf.contains("Banner /etc/ssh/lgp-banner\n"));
        assert_eq!(h.file(BANNER).unwrap(), "Authorized use only\nLine 2\n");
        assert!(h.fake.ran("sshd -t"));
        assert!(h.fake.ran("systemctl reload ssh"));

        h.clear();
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok);
        assert!(h.file(DROPIN).is_none() && h.file(BANNER).is_none());
    }

    /// REV-enum-stored-1 (issue #193). AC1: a root login mode that is none of
    /// the items writes the default, "no", and warns naming it. AC5: a known
    /// mode and no mode stored are applied as before, with no warning.
    #[test]
    fn enum_reads_ac1_ac5_an_unknown_root_login_mode_is_denied_with_a_warning() {
        for (stored, applied) in [(Some("bogus"), "no"), (Some("yes"), "yes"), (Some("prohibit-password"), "prohibit-password"), (None, "no")] {
            let mut h = harness();
            match stored {
                Some(m) => h.enable("SshPermitRootLogin", &[("Mode", Val::Str(m))]),
                None => h.enable("SshPermitRootLogin", &[]),
            }
            let r = h.run(&Ssh);
            assert_eq!(r.status, CseStatus::Ok, "{stored:?}: {:?}", r.detail);
            let conf = h.file(DROPIN).unwrap();
            assert!(conf.contains(&format!("\nPermitRootLogin {applied}\n")), "{stored:?}: {conf}");
            if stored == Some("bogus") {
                assert_eq!(r.warnings, ["unknown root login mode \"bogus\": using \"no\""], "AC1");
            } else {
                assert!(r.warnings.is_empty(), "AC5 {stored:?}: {:?}", r.warnings);
            }
        }
    }

    #[test]
    fn creates_the_privilege_separation_directory_before_validating() {
        use std::os::unix::fs::PermissionsExt;
        let mut h = harness();
        assert!(!h.sys.exists(PRIVSEP_DIR), "socket-activated sshd after a reboot");
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        let mode = std::fs::metadata(h.sys.path(PRIVSEP_DIR)).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o755);
        assert!(h.fake.ran("sshd -t"));
    }

    #[test]
    fn allow_groups_use_the_names_nss_reports() {
        let mut h = harness();
        h.put("/etc/sssd/sssd.conf", "[domain/corp.example.com]\nid_provider = ad\n");
        h.fake.respond("getent group Linux Admins", 0, "linux admins:*:1668600512:jdoe\n");
        h.fake.respond("getent group wheel", 0, "wheel:x:10:\n");
        h.fake.respond("getent group Gone Group", 2, "");
        h.enable("SshAllowGroups", &[("Groups", Val::List(&["Linux Admins", "wheel", "Gone Group"]))]);
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file(DROPIN).unwrap().contains("AllowGroups \"linux admins\" wheel \"gone group\"\n"));
        assert_eq!(r.warnings.len(), 1, "{:?}", r.warnings);
        assert!(r.warnings[0].contains("Gone Group"));
    }

    #[test]
    fn rejected_config_is_rolled_back() {
        let mut h = harness();
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        h.enable("SshCustomDirectives", &[("Lines", Val::List(&["NotARealKeyword yes"]))]);
        h.fake.respond("sshd -t", 255, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error);
        assert!(!h.file(DROPIN).unwrap().contains("NotARealKeyword"));
    }

    /// Answers `systemctl is-active` for both units: `unit` active, the other not.
    fn active(h: &Harness, unit: Option<&str>) {
        for u in ["ssh", "sshd"] {
            h.fake.respond(&format!("systemctl is-active --quiet {u}"), if Some(u) == unit { 0 } else { 3 }, "");
        }
    }

    fn reloads(h: &Harness) -> usize {
        h.fake.commands().iter().filter(|c| c.starts_with("systemctl reload")).count()
    }

    fn pending(h: &Harness) -> Option<String> {
        h.state.cse_get::<SshState>(ID).unwrap().reload_pending
    }

    /// A reload that failed fails the refresh and is recorded; the next refresh,
    /// with the drop-in unchanged, reloads again, then nothing is owed.
    #[test]
    fn a_failed_reload_is_retried_at_the_next_refresh() {
        let mut h = harness();
        active(&h, Some("ssh"));
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        h.fake.respond("systemctl reload ssh", 1, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error, "{r:?}");
        assert!(h.file(DROPIN).unwrap().contains("MaxAuthTries 3\n"));
        assert!(pending(&h).is_some_and(|w| w.contains("systemctl reload ssh")), "{:?}", h.state.cse);
        assert!(crate::state::holds_records(&h.state.cse[ID]));

        h.fake.respond("systemctl reload ssh", 0, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{r:?}");
        assert_eq!(r.changes, ["reloaded ssh"]);
        assert_eq!((reloads(&h), pending(&h)), (2, None));

        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        assert_eq!(reloads(&h), 2, "retried once, then done");
    }

    /// `lgp leave` (the engine's revert_all) retries a reload that failed when the
    /// policy was removed, though leave itself changes no file.
    #[test]
    fn leave_retries_a_pending_reload() {
        assert!(crate::cse::all().iter().any(|c| c.id() == ID), "Ssh is not among the CSEs leave runs");
        let mut h = harness();
        active(&h, Some("sshd"));
        h.enable("SshX11Forwarding", &[]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        h.clear();
        h.fake.respond("systemctl reload sshd", 1, "");
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
        assert!(h.file(DROPIN).is_none());
        assert!(pending(&h).is_some());
        h.state.save(&h.sys).unwrap();

        h.fake.respond("systemctl reload sshd", 0, "");
        let results = crate::engine::Engine::new(&h.sys, Some(&h.cfg)).revert_all(Scope::Machine, None).unwrap();
        let ours = results.iter().find(|r| r.id == ID).unwrap();
        assert_eq!(ours.status, CseStatus::Ok, "{ours:?}");
        assert_eq!(reloads(&h), 3);
        let st = crate::state::State::load(&h.sys).unwrap();
        assert!(!st.cse.get(ID).is_some_and(crate::state::holds_records), "{:?}", st.cse.get(ID));
    }

    /// Neither unit active (a stopped or socket-activated sshd reads the files
    /// when it starts): the pending reload is dropped without a reload.
    #[test]
    fn neither_unit_active_clears_pending_without_reloading() {
        let mut h = harness();
        active(&h, None);
        h.state.cse_set(ID, &serde_json::json!({"reload_pending": "`systemctl reload ssh` failed: x"}));
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{r:?}");
        assert_eq!(reloads(&h), 0);
        assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
    }

    /// A config `sshd -t` rejects is not loaded: no reload, and one owed stays owed, now
    /// for what blocks it (REV-sshd-reload-1, issue #155), not the reload's old error.
    #[test]
    fn a_rejected_config_keeps_a_pending_reload() {
        let mut h = harness();
        active(&h, Some("ssh"));
        h.state.cse_set(ID, &serde_json::json!({"reload_pending": "earlier"}));
        h.enable("SshCustomDirectives", &[("Lines", Val::List(&["NotARealKeyword yes"]))]);
        h.fake.respond("sshd -t", 255, "");
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
        assert_eq!(reloads(&h), 0);
        assert!(pending(&h).is_some_and(|w| w.starts_with("sshd rejected the GPO settings") && !w.contains("earlier")), "{:?}", h.state.cse);
    }

    /// A pending reload with the drop-in unchanged checks the config first: after
    /// sshd_config was broken by hand, neither a refresh nor `lgp leave` reloads
    /// (a SIGHUP would re-execute sshd into a config it cannot read); the reload stays
    /// owed, and names the configuration to fix rather than the reload's old error (#155).
    #[test]
    fn a_pending_reload_is_not_run_into_a_config_sshd_rejects() {
        let mut h = harness();
        active(&h, Some("sshd"));
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        h.fake.respond("systemctl reload sshd", 1, "");
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
        assert!(pending(&h).is_some_and(|w| w.contains("systemctl reload sshd")), "{:?}", h.state.cse);
        h.fake.respond("systemctl reload sshd", 0, "");
        h.fake.respond("sshd -t", 255, "");
        let tests = |h: &Harness| h.fake.commands().iter().filter(|c| c.starts_with("sshd -t")).count();
        let before = tests(&h);

        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error, "{r:?}");
        assert!(r.detail.as_deref().is_some_and(|d| d.contains("sshd rejected its configuration")), "{r:?}");
        assert_eq!((tests(&h), reloads(&h)), (before + 1, 1));
        let why = pending(&h).unwrap();
        assert!(why.starts_with("sshd rejected its configuration") && !why.contains("systemctl reload"), "{why}");
    }

    /// The same at `lgp leave`, with the drop-in already removed (the reload
    /// after its removal failed): leave changes no file, checks, and does not reload.
    #[test]
    fn leave_does_not_run_a_pending_reload_into_a_config_sshd_rejects() {
        let mut h = harness();
        active(&h, Some("ssh"));
        h.enable("SshX11Forwarding", &[]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        h.clear();
        h.fake.respond("systemctl reload ssh", 1, "");
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
        assert!(h.file(DROPIN).is_none() && pending(&h).is_some());
        h.state.save(&h.sys).unwrap();

        h.fake.respond("systemctl reload ssh", 0, "");
        h.fake.respond("sshd -t", 255, "");
        let tests = |h: &Harness| h.fake.commands().iter().filter(|c| c.starts_with("sshd -t")).count();
        let before = tests(&h);
        let results = crate::engine::Engine::new(&h.sys, Some(&h.cfg)).revert_all(Scope::Machine, None).unwrap();
        let ours = results.iter().find(|r| r.id == ID).unwrap();
        assert_eq!(ours.status, CseStatus::Error, "{ours:?}");
        assert!(ours.detail.as_deref().is_some_and(|d| d.contains("sshd rejected its configuration")), "{ours:?}");
        assert_eq!(tests(&h), before + 1);
        assert_eq!(reloads(&h), 2, "the first reload and the failed one; none at leave");
        let st = crate::state::State::load(&h.sys).unwrap();
        let why = st.cse_get::<SshState>(ID).unwrap().reload_pending.unwrap();
        assert!(why.starts_with("sshd rejected its configuration") && !why.contains("systemctl reload"), "{why}");
    }

    /// REV-sshd-reload-1 (issue #155): sshd_config broken by hand while lgp's drop-in is
    /// there. Removing the drop-in is checked and undone; the error blames sshd's own
    /// configuration, not GPO settings that are no longer there.
    #[test]
    fn a_removal_sshd_rejects_blames_its_own_configuration() {
        let mut h = harness();
        active(&h, Some("ssh"));
        h.enable("SshX11Forwarding", &[]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        h.clear();
        h.fake.respond("sshd -t", 255, "");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error, "{r:?}");
        assert!(r.detail.as_deref().is_some_and(|d| d.contains("sshd rejected its configuration without the GPO settings")), "{r:?}");
        assert!(h.file(DROPIN).is_some(), "put back");
        assert_eq!((reloads(&h), pending(&h)), (1, None));
    }

    /// OpenSSH server removed while a reload was owed: no sshd to reload, the record goes.
    #[test]
    fn no_sshd_installed_clears_pending() {
        let mut h = Harness::new();
        h.state.cse_set(ID, &serde_json::json!({"reload_pending": "`systemctl reload ssh` failed: x"}));
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::NotApplicable, "{r:?}");
        assert_eq!(reloads(&h), 0);
        assert!(!crate::state::holds_records(&h.state.cse[ID]), "{:?}", h.state.cse);
    }

    /// The record both ways: a state from before ssh had one (no record) reads
    /// and needs no reload; with nothing pending none of the field is written; a
    /// reason written reads back, and so does the bool other CSEs saved before #43.
    #[test]
    fn state_compat_both_ways() {
        let mut h = harness();
        active(&h, Some("ssh"));
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        assert_eq!(h.state.cse[ID], serde_json::json!({}), "nothing pending, no field");
        // As an earlier lgp left it: the drop-in managed, no ssh record.
        h.state.cse.remove(ID);
        assert_eq!(h.run(&Ssh).status, CseStatus::Ok);
        assert_eq!(reloads(&h), 1);

        assert_eq!(serde_json::to_value(SshState::default()).unwrap(), serde_json::json!({}));
        let why = SshState { reload_pending: Some("`systemctl reload ssh` failed: x".into()) };
        let saved = serde_json::to_value(&why).unwrap();
        assert_eq!(saved, serde_json::json!({"reload_pending": "`systemctl reload ssh` failed: x"}));
        for (record, owed) in [(saved, true), (serde_json::json!({}), false), (serde_json::json!({"reload_pending": true}), true)] {
            let st: SshState = serde_json::from_value(record.clone()).unwrap();
            assert_eq!(st.reload_pending.is_some(), owed, "{record}");
        }
    }

    #[test]
    fn missing_include_is_an_error() {
        let mut h = harness();
        h.put("/etc/ssh/sshd_config", "Port 22\n");
        h.enable("SshX11Forwarding", &[]);
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
    }

    /// The lab on openSUSE Leap 16 and Tumbleweed: there is no /etc/ssh/sshd_config,
    /// sshd reads the vendor file, which includes /etc's drop-in directory first. lgp
    /// reported an error and wrote nothing.
    #[test]
    fn opensuse_vendor_sshd_config_is_the_one_read() {
        let mut h = Harness::new();
        install(&h.sys, "sshd");
        let vendor = "# comment\nInclude /etc/ssh/sshd_config.d/*.conf\n\n# defaults\nInclude /usr/etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n";
        h.put("/usr/etc/ssh/sshd_config", vendor);
        h.enable("SshMaxAuthTries", &[("Tries", Val::Num(3))]);
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Ok, "{:?}", r.detail);
        assert!(h.file(DROPIN).unwrap().contains("MaxAuthTries 3\n"));
        assert!(r.warnings.is_empty(), "{:?}", r.warnings);
        assert_eq!(h.file("/usr/etc/ssh/sshd_config").unwrap(), vendor, "the vendor file is not written");

        // Its own drop-in directory is not lgp's: without /etc's Include it is an error naming the file read.
        h.put("/usr/etc/ssh/sshd_config", "Include /usr/etc/ssh/sshd_config.d/*.conf\nUsePAM yes\n");
        let r = h.run(&Ssh);
        assert_eq!(r.status, CseStatus::Error);
        assert!(format!("{:?}", r.detail).contains("/usr/etc/ssh/sshd_config does not include"), "{:?}", r.detail);

        // An /etc file, when there is one, is the one sshd reads.
        h.put("/usr/etc/ssh/sshd_config", vendor);
        h.put("/etc/ssh/sshd_config", "Port 22\n");
        assert_eq!(h.run(&Ssh).status, CseStatus::Error);
    }
}
