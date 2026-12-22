//! Automatic updates: unattended-upgrades (Debian, Ubuntu) or dnf-automatic
//! (RHEL family), from the Linux policy "Automatic updates".
//!
//! | Policy | Debian, Ubuntu | RHEL, Rocky, Alma |
//! |---|---|---|
//! | Off | `APT::Periodic::*` "0" in `52lgp-unattended-upgrades` | `download_updates`/`apply_updates = no`, the timer disabled |
//! | Download only | `Download-Upgradeable-Packages` "1", `Unattended-Upgrade` "0" | `download_updates = yes`, `apply_updates = no` |
//! | Install security / all updates | `Unattended-Upgrade` "1", the origins (`#clear`ed first) | `apply_updates = yes`, `upgrade_type = security` / `default` |
//! | Restart when needed at HH:MM | `Automatic-Reboot`, `Automatic-Reboot-Time` | `reboot = when-needed`, `reboot_command = "shutdown -r HH:MM ..."` |
//! | Run at HH:MM | `OnCalendar=` drop-in for apt-daily-upgrade.timer (apt-daily.timer for Download only) | `OnCalendar=` drop-in for dnf-automatic.timer, which lgp enables |
//!
//! `/etc/dnf/automatic.conf` is a managed copy built from the original, so
//! releasing it restores the original byte for byte. lgp records the timer's
//! enablement before it changed it, and puts that back.
//!
//! dnf5 (Fedora 41 and later) has no dnf-automatic package: dnf5-plugin-automatic
//! reads its defaults from `/usr/share/dnf5/dnf5-plugins/automatic.conf` and
//! overrides from `/etc/dnf/automatic.conf.d/*.conf`, and runs from
//! dnf5-automatic.timer (dnf-automatic.timer is only an alias, which `systemctl
//! enable` refuses). There lgp writes the same `[commands]` keys to its own
//! drop-in `60-lgp.conf` and drives dnf5-automatic.timer.

#[cfg(test)]
mod tests;

use super::{header, Cse, CseCtx, Outcome};
use crate::distro::{Distro, Family};
use crate::state::DesiredFile;
use crate::sys::Sys;
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;
use serde::{Deserialize, Serialize};

pub const APT_CONF: &str = "/etc/apt/apt.conf.d/52lgp-unattended-upgrades";
pub const APT_UPGRADE_TIMER_DROPIN: &str = "/etc/systemd/system/apt-daily-upgrade.timer.d/60-lgp.conf";
pub const APT_DOWNLOAD_TIMER_DROPIN: &str = "/etc/systemd/system/apt-daily.timer.d/60-lgp.conf";
pub const DNF_AUTOMATIC_CONF: &str = "/etc/dnf/automatic.conf";
pub const DNF_TIMER_DROPIN: &str = "/etc/systemd/system/dnf-automatic.timer.d/60-lgp.conf";
const DNF_TIMER: &str = "dnf-automatic.timer";
/// dnf5's automatic updates (Fedora 41 and later).
const DNF5_PKG: &str = "dnf5-plugin-automatic";
pub const DNF5_AUTOMATIC_DROPIN: &str = "/etc/dnf/automatic.conf.d/60-lgp.conf";
pub const DNF5_TIMER_DROPIN: &str = "/etc/systemd/system/dnf5-automatic.timer.d/60-lgp.conf";
const DNF5_TIMER: &str = "dnf5-automatic.timer";
const ID: &str = "updates";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Off,
    Download,
    Security,
    All,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Wanted {
    mode: Mode,
    /// "HH:MM" of the daily run; `None`: the distribution's schedule.
    time: Option<String>,
    /// "HH:MM" of the restart after an update that needs one; `None`: never.
    reboot: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
struct UpdatesState {
    /// dnf-automatic.timer's enablement before lgp changed it ("enabled",
    /// "disabled"...); empty while lgp has not changed it.
    #[serde(default)]
    timer_was: String,
    /// Why a daemon-reload or timer restart failed: tried again at each refresh
    /// and by `lgp leave` until it succeeds, though no drop-in changes then (see
    /// [`reload_timers`] and [`crate::state::reload_pending`]).
    #[serde(default, deserialize_with = "crate::state::read_reload_pending", skip_serializing_if = "Option::is_none")]
    reload_pending: Option<String>,
    /// lgp set up dnf5's automatic updates: the timer is dnf5-automatic.timer.
    #[serde(default)]
    dnf5: bool,
}

pub struct AutomaticUpdates;

impl Cse for AutomaticUpdates {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        "Automatic Updates"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let wanted = wanted(ctx);
        match ctx.distro.family {
            Family::Debian => apt(ctx, wanted.as_ref()),
            Family::RedHat => dnf(ctx, wanted.as_ref()),
            _ if wanted.is_some() => Ok(Outcome::NotApplicable("automatic updates are supported on Debian, Ubuntu and the RHEL family".into())),
            _ => Ok(Outcome::Applied),
        }
    }
}

/// What the policy asks for; `None` when lgp leaves updates to the distribution.
fn wanted(ctx: &mut CseCtx) -> Option<Wanted> {
    let p = ctx.settings.policy("AutomaticUpdates");
    if p.disabled() {
        return Some(Wanted { mode: Mode::Off, time: None, reboot: None });
    }
    if !p.enabled() {
        return None;
    }
    let choice = p.choice("Mode").unwrap_or_else(|other| format!("{other} (not a mode)"));
    let mode = match choice.as_str() {
        "off" => Mode::Off,
        "download" => Mode::Download,
        "security" => Mode::Security,
        "all" => Mode::All,
        other => {
            ctx.warnings.push(format!("unknown update mode {other:?}: automatic updates left to the distribution"));
            return None;
        }
    };
    let installs = matches!(mode, Mode::Security | Mode::All);
    // Only a mode that installs updates restarts; a value that is none of the
    // items never restarts, as the default does.
    let restarts = installs
        && match p.choice("Reboot") {
            Ok(v) => v == "when-needed",
            Err(v) => {
                ctx.warnings.push(format!("unknown reboot setting {v:?}: using \"never\""));
                false
            }
        };
    let mut time_of = |id: &str, what: &str| {
        let t = p.text(id);
        let r = hhmm(&t);
        if r.is_none() {
            ctx.warnings.push(format!("ignored the {what} {t:?}: give it as HH:MM"));
        }
        r
    };
    let time = if mode == Mode::Off { None } else { time_of("Time", "run time") };
    let reboot = if restarts { time_of("RebootTime", "restart time") } else { None };
    Some(Wanted { mode, time, reboot })
}

/// "3:05" -> "03:05"; `None` unless it is a time of day.
fn hhmm(s: &str) -> Option<String> {
    let (h, m) = s.trim().split_once(':')?;
    let digits = |x: &str, max: usize| !x.is_empty() && x.len() <= max && x.bytes().all(|b| b.is_ascii_digit());
    if !digits(h, 2) || !digits(m, 2) || m.len() != 2 {
        return None;
    }
    let (h, m): (u8, u8) = (h.parse().ok()?, m.parse().ok()?);
    (h < 24 && m < 60).then(|| format!("{h:02}:{m:02}"))
}

fn missing(pkg: &str) -> String {
    format!("{pkg} is not installed: automatic updates not changed (install it with the policy Software > Install packages)")
}

fn timer_dropin(path: &str, time: &str) -> DesiredFile {
    let body = format!("[Timer]\nOnCalendar=\nOnCalendar=*-*-* {time}:00\nRandomizedDelaySec=0\n");
    DesiredFile::new(path, format!("{}{body}", header("#", "automatic updates time")), 0o644)
}

fn systemctl(sys: &Sys, args: &[&str]) -> Result<()> {
    sys.exec_ok(crate::sys::systemctl(args.iter().copied()))?;
    Ok(())
}

/// systemd reads a changed drop-in only at `daemon-reload`, and a running timer
/// keeps the time it computed until it restarts (`try-restart`: only if it runs).
/// `dropin_changed`: lgp wrote or removed a timer drop-in; `timers`: those to
/// re-arm then. Both package families go through here, the revert included.
///
/// Only the refresh that changes a drop-in sees the change, so a failure is
/// kept in `st` and retried at every refresh until it succeeds: without that,
/// the timer keeps lgp's old time while the extension reports OK. `retry`: all
/// the timers that may hold lgp's time, since the state does not say which
/// drop-in the failed refresh changed; one that is not there or masked counts
/// as re-armed, or the retry would never end.
fn reload_timers(ctx: &mut CseCtx, st: &mut UpdatesState, dropin_changed: bool, timers: &[&str], retry: &[&str]) -> Result<()> {
    let timers = match (st.reload_pending.is_some(), dropin_changed) {
        (true, _) => retry,
        (false, true) => timers,
        (false, false) => return Ok(()),
    };
    let try_restart = |t: &&str| match systemctl(ctx.sys, &["try-restart", t]) {
        Err(e) if !super::time::nothing_to_restart(ctx.sys, t)? => Err(e),
        _ => Ok(()),
    };
    let result = systemctl(ctx.sys, &["daemon-reload"]).and_then(|()| timers.iter().try_for_each(try_restart));
    let was = std::mem::replace(&mut st.reload_pending, crate::state::reload_pending(&result));
    // Saved here for apt, which returns on the error and keeps no other state:
    // only when it moves, so apt adds none. dnf saves `st` again after the timer.
    if st.reload_pending != was {
        ctx.state.cse_set(ID, &*st);
    }
    result
}

// ------------------------------------------------------------------ Debian, Ubuntu

fn apt(ctx: &mut CseCtx, w: Option<&Wanted>) -> Result<Outcome> {
    let mut desired = Vec::new();
    // Why lgp cannot apply the mode asked for, if it cannot.
    let mut unset = None;
    if let Some(w) = w {
        if ctx.distro.package_installed(ctx.sys, "unattended-upgrades")? {
            match apt_conf(ctx.distro, w) {
                Ok(conf) => {
                    desired.push(DesiredFile::new(APT_CONF, conf, 0o644));
                    if let Some(t) = &w.time {
                        desired.push(timer_dropin(if w.mode == Mode::Download { APT_DOWNLOAD_TIMER_DROPIN } else { APT_UPGRADE_TIMER_DROPIN }, t));
                    }
                }
                Err(NoCodename { archive, field }) => {
                    ctx.warnings.push(format!(
                        "{:?} is like {archive} but its os-release has no {field}: lgp cannot name {archive}'s update origins, so automatic updates are left to the distribution",
                        ctx.distro.id
                    ));
                    unset = Some(format!("cannot set the update origins: no {field} in os-release"));
                }
            }
        } else if w.mode != Mode::Off {
            ctx.warnings.push(missing("unattended-upgrades"));
        }
    }
    // Before the files change: a record that does not read stops the extension here.
    let mut st: UpdatesState = ctx.state.cse_get(ID)?;
    let changed = ctx.sync_files_changed(&desired)?;
    let all = [(APT_DOWNLOAD_TIMER_DROPIN, "apt-daily.timer"), (APT_UPGRADE_TIMER_DROPIN, "apt-daily-upgrade.timer")];
    let timers: Vec<&str> = all.iter().filter(|(p, _)| changed.iter().any(|c| c == p)).map(|(_, t)| *t).collect();
    reload_timers(ctx, &mut st, !timers.is_empty(), &timers, &all.map(|(_, t)| t))?;
    Ok(unset.map_or(Outcome::Applied, Outcome::NotApplicable))
}

/// Ubuntu's origins in its own format (Allowed-Origins, as its
/// 50unattended-upgrades): security, then the release and its updates.
const UBUNTU_SECURITY: [&str; 3] =
    ["${distro_id}:${distro_codename}-security", "${distro_id}ESMApps:${distro_codename}-apps-security", "${distro_id}ESM:${distro_codename}-infra-security"];
const UBUNTU_ALL: [&str; 2] = ["${distro_id}:${distro_codename}", "${distro_id}:${distro_codename}-updates"];
/// Debian's (Origins-Pattern, as its 50unattended-upgrades).
const DEBIAN_SECURITY: [&str; 2] =
    ["origin=Debian,codename=${distro_codename},label=Debian-Security", "origin=Debian,codename=${distro_codename}-security,label=Debian-Security"];
const DEBIAN_ALL: [&str; 2] = ["origin=Debian,codename=${distro_codename},label=Debian", "origin=Debian,codename=${distro_codename}-updates"];

/// A derivative whose os-release does not name the release it is built on.
#[derive(Debug, PartialEq, Eq)]
struct NoCodename {
    /// "Ubuntu" or "Debian".
    archive: &'static str,
    /// The os-release field that was missing.
    field: &'static str,
}

/// The origin list unattended-upgrades reads on `distro` and its entries:
/// security, then with `all` the release and its updates. unattended-upgrade
/// fills `${distro_id}` and `${distro_codename}` from lsb_release, which on a
/// derivative names the derivative (Linuxmint, wilma; LMDE: faye) and matches
/// no archive. So Ubuntu and Debian keep the variables, and a derivative gets
/// the origins of the archive it is built on (ID_LIKE=ubuntu: Ubuntu's, else
/// Debian's) literally, with os-release's UBUNTU_CODENAME or DEBIAN_CODENAME;
/// its own repositories are not added.
fn origins(distro: &Distro, all: bool) -> Result<(&'static str, Vec<String>), NoCodename> {
    let like = |name: &str| distro.id == name || distro.id_like.iter().any(|l| l == name);
    let (archive, field, codename, list, security, rest): (_, _, _, _, &[&str], &[&str]) = if like("ubuntu") {
        ("Ubuntu", "UBUNTU_CODENAME", &distro.ubuntu_codename, "Allowed-Origins", &UBUNTU_SECURITY, &UBUNTU_ALL)
    } else {
        ("Debian", "DEBIAN_CODENAME", &distro.debian_codename, "Origins-Pattern", &DEBIAN_SECURITY, &DEBIAN_ALL)
    };
    let entries = security.iter().chain(rest.iter().filter(|_| all)).map(|o| o.to_string());
    if distro.id == archive.to_ascii_lowercase() {
        Ok((list, entries.collect()))
    } else if codename.is_empty() {
        Err(NoCodename { archive, field })
    } else {
        Ok((list, entries.map(|o| o.replace("${distro_id}", archive).replace("${distro_codename}", codename)).collect()))
    }
}

/// The apt.conf.d file for `w`; an error when lgp cannot name the origins it
/// installs from (see [`origins`]).
fn apt_conf(distro: &Distro, w: &Wanted) -> Result<String, NoCodename> {
    let (lists, download, install) = match w.mode {
        Mode::Off => (false, false, false),
        Mode::Download => (true, true, false),
        Mode::Security | Mode::All => (true, true, true),
    };
    let flag = |b: bool| if b { "1" } else { "0" };
    let mut s = header("//", "automatic updates");
    s.push_str(&format!("APT::Periodic::Update-Package-Lists \"{}\";\n", flag(lists)));
    s.push_str(&format!("APT::Periodic::Download-Upgradeable-Packages \"{}\";\n", flag(download)));
    s.push_str(&format!("APT::Periodic::Unattended-Upgrade \"{}\";\n", flag(install)));
    if !install {
        return Ok(s);
    }
    let (list, origins) = origins(distro, w.mode == Mode::All)?;
    s.push_str(&format!("Unattended-Upgrade::Automatic-Reboot \"{}\";\n", w.reboot.is_some()));
    if let Some(t) = &w.reboot {
        s.push_str(&format!("Unattended-Upgrade::Automatic-Reboot-Time \"{t}\";\n"));
    }
    // Lists add up over the files: lgp's replaces those of 50unattended-upgrades.
    s.push_str("#clear Unattended-Upgrade::Allowed-Origins;\n#clear Unattended-Upgrade::Origins-Pattern;\n");
    s.push_str(&format!("Unattended-Upgrade::{list} {{\n"));
    for o in origins {
        s.push_str(&format!("\t\"{o}\";\n"));
    }
    s.push_str("};\n");
    Ok(s)
}

// ------------------------------------------------------------------ RHEL family

fn dnf(ctx: &mut CseCtx, w: Option<&Wanted>) -> Result<Outcome> {
    let mut desired = Vec::new();
    // Whether the timer must be enabled; `None`: as it was before lgp.
    let mut timer = None;
    // Before the files change: a record that does not read stops the extension here.
    let mut st: UpdatesState = ctx.state.cse_get(ID)?;
    if let Some(w) = w {
        let dnf4 = ctx.distro.package_installed(ctx.sys, "dnf-automatic")?;
        if !dnf4 && ctx.distro.package_installed(ctx.sys, DNF5_PKG)? {
            st.dnf5 = true;
            desired.push(DesiredFile::new(DNF5_AUTOMATIC_DROPIN, dnf5_conf(w), 0o644));
            if let (Some(t), false) = (&w.time, w.mode == Mode::Off) {
                desired.push(timer_dropin(DNF5_TIMER_DROPIN, t));
            }
            timer = Some(w.mode != Mode::Off);
        } else if !dnf4 {
            if w.mode != Mode::Off {
                ctx.warnings.push(missing("dnf-automatic"));
            }
        } else if let Some(original) = ctx.original(DNF_AUTOMATIC_CONF)? {
            st.dnf5 = false;
            let conf = dnf_conf(&String::from_utf8_lossy(&original), w);
            desired.push(DesiredFile::new(DNF_AUTOMATIC_CONF, conf, super::time::mode_of(ctx.sys, DNF_AUTOMATIC_CONF)));
            if let (Some(t), false) = (&w.time, w.mode == Mode::Off) {
                desired.push(timer_dropin(DNF_TIMER_DROPIN, t));
            }
            timer = Some(w.mode != Mode::Off);
        } else {
            ctx.warnings.push(format!("{DNF_AUTOMATIC_CONF} does not exist: automatic updates not changed"));
        }
    }
    let changed = ctx.sync_files_changed(&desired)?;
    let dropin_changed = changed.iter().any(|p| p == DNF_TIMER_DROPIN || p == DNF5_TIMER_DROPIN);
    if timer.is_none() && st.timer_was.is_empty() && !dropin_changed && st.reload_pending.is_none() {
        return Ok(Outcome::Applied);
    }
    // dnf5's timer by its own name: `systemctl enable` refuses the alias dnf-automatic.timer.
    let unit = if st.dnf5 { DNF5_TIMER } else { DNF_TIMER };
    let now = ctx.sys.query(crate::sys::systemctl(["is-enabled", unit]))?.stdout.trim().to_owned();
    let on = now == "enabled";
    // lgp sets the timer's enablement, or puts it back, on a unit that exists.
    let managed = timer.is_some() || !st.timer_was.is_empty();
    let manage = managed && !(now.is_empty() || now == "not-found");
    let want = if manage { wanted_enablement(&st, timer, on) } else { on };
    // Re-armed only when enabled and staying so: try-restart refuses a masked
    // or missing unit, `enable --now` below starts a disabled one with the new
    // drop-in, and `disable --now` stops it, leaving nothing to re-arm.
    let timers: &[&str] = if on && want { &[unit] } else { &[] };
    // Issue #42: a failed reload, retried at every refresh, must not keep the
    // policy from enabling or disabling the timer: kept, and reported after.
    let reloaded = reload_timers(ctx, &mut st, dropin_changed, timers, timers);
    let result = if manage { set_timer(ctx, &mut st, unit, timer, &now) } else { Ok(()) };
    if managed {
        // Forgotten only once put back: a failed revert tries again next time.
        if timer.is_none() && result.is_ok() {
            st.timer_was.clear();
        }
        ctx.state.cse_set(ID, &st);
    }
    match (reloaded, result) {
        (Err(reload), Err(set)) => bail!("{set:#}; {reload:#}"),
        (reloaded, result) => reloaded.and(result)?,
    }
    Ok(Outcome::Applied)
}

/// Whether the dnf timer must be enabled: as `timer` asks; with `timer` `None`,
/// as recorded before lgp changed it, or as it is (`on`).
fn wanted_enablement(st: &UpdatesState, timer: Option<bool>, on: bool) -> bool {
    match timer {
        Some(w) => w,
        None if !st.timer_was.is_empty() => st.timer_was == "enabled",
        None => on,
    }
}

/// Enables or disables `unit` (dnf-automatic.timer or dnf5-automatic.timer) as
/// `timer` asks, recording the enablement lgp changed; with `timer` `None`, puts
/// the recorded one back.
fn set_timer(ctx: &mut CseCtx, st: &mut UpdatesState, unit: &str, timer: Option<bool>, now: &str) -> Result<()> {
    let on = now == "enabled";
    let want = wanted_enablement(st, timer, on);
    if want == on {
        return Ok(());
    }
    if timer.is_some() && st.timer_was.is_empty() {
        st.timer_was = now.to_owned();
    }
    if want {
        systemctl(ctx.sys, &["enable", "--now", unit])?;
        ctx.changes.push(format!("enabled {unit}"));
    } else {
        systemctl(ctx.sys, &["disable", "--now", unit])?;
        ctx.changes.push(format!("disabled {unit}"));
    }
    Ok(())
}

fn dnf_conf(original: &str, w: &Wanted) -> String {
    let keys = commands_keys(w);
    let head = header("#", "automatic updates");
    // Without lgp's header, should the original be the managed copy (a lost backup).
    format!("{head}{}", set_ini_keys(original.strip_prefix(head.as_str()).unwrap_or(original), "commands", &keys))
}

/// lgp's drop-in for dnf5's automatic updates: only the keys it sets.
fn dnf5_conf(w: &Wanted) -> String {
    let mut s = header("#", "automatic updates");
    s.push_str("[commands]\n");
    for (k, v) in commands_keys(w) {
        s.push_str(&format!("{k} = {v}\n"));
    }
    s
}

/// The `[commands]` keys of automatic.conf for `w` (dnf-automatic and dnf5 alike).
fn commands_keys(w: &Wanted) -> Vec<(&'static str, String)> {
    let (upgrade_type, download, apply) = match w.mode {
        Mode::Off => ("default", "no", "no"),
        Mode::Download => ("default", "yes", "no"),
        Mode::Security => ("security", "yes", "yes"),
        Mode::All => ("default", "yes", "yes"),
    };
    let mut keys = vec![
        ("upgrade_type", upgrade_type.to_owned()),
        ("download_updates", download.to_owned()),
        ("apply_updates", apply.to_owned()),
        ("reboot", if w.reboot.is_some() { "when-needed" } else { "never" }.to_owned()),
    ];
    if let Some(t) = &w.reboot {
        keys.push(("reboot_command", format!("\"shutdown -r {t} 'Rebooting after applying package updates'\"")));
    }
    keys
}

/// `text` with `keys` set in `[section]`: a line that sets one is replaced where
/// it is (later ones dropped), a missing one is added at the end of the
/// section, and a missing section at the end of the file.
fn set_ini_keys(text: &str, section: &str, keys: &[(&str, String)]) -> String {
    fn add_missing(out: &mut String, keys: &[(&str, String)], done: &mut [bool]) {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        for ((k, v), d) in keys.iter().zip(done.iter_mut()) {
            if !*d {
                out.push_str(&format!("{k} = {v}\n"));
                *d = true;
            }
        }
    }
    let mut out = String::new();
    let mut done = vec![false; keys.len()];
    let (mut current, mut seen) = (String::new(), false);
    for line in text.split_inclusive('\n') {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if current == section {
                add_missing(&mut out, keys, &mut done);
            }
            current = t[1..t.len() - 1].trim().to_owned();
            seen |= current == section;
        } else if current == section && !t.starts_with(['#', ';']) {
            if let Some(i) = t.split_once('=').and_then(|(k, _)| keys.iter().position(|(key, _)| *key == k.trim())) {
                if !done[i] {
                    out.push_str(&format!("{} = {}\n", keys[i].0, keys[i].1));
                    done[i] = true;
                }
                continue;
            }
        }
        out.push_str(line);
    }
    if !seen {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("\n[{section}]\n"));
    }
    if done.iter().any(|d| !d) {
        add_missing(&mut out, keys, &mut done);
    }
    out
}
