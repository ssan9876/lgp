//! Time servers: what chrony or systemd-timesyncd synchronizes the clock with,
//! from the Linux policy "Time servers" or, when it is not configured, the
//! Windows policy "Configure Windows NTP Client" (W32Time.admx), so a GPO made
//! for Windows computers sets the time of Linux computers too.
//!
//! | Policy | chrony | systemd-timesyncd |
//! |---|---|---|
//! | the servers | `server <host> iburst` in `<sourcedir>/lgp.sources`, else `<confdir>/lgp.conf`, else appended to chrony.conf | `NTP=` in `/etc/systemd/timesyncd.conf.d/60-lgp.conf` |
//! | distribution's servers off | their `pool`/`server` lines commented out with [`OFF_MARK`] (managed copies, restored byte for byte) | `FallbackNTP=` (empty) |
//! | domain controllers | `maxdistance 16` in `<confdir>/lgp.conf`, else in chrony.conf (never in a sources file) | `RootDistanceMaxSec=16` |
//!
//! The domain controllers are those `adcli info` finds (the DNS SRV records and
//! CLDAP pings Windows uses). A DC whose clock is the domain's root, running on
//! its local clock, reports a root dispersion near 10 s, more than chrony (3 s)
//! and timesyncd (5 s) accept by default: Windows members take time from it
//! anyway, so lgp allows 16 s for DCs. Listed servers keep the defaults.
//!
//! On openSUSE (Leap 16, Tumbleweed) chronyd reads `/usr/etc/chrony.conf`, a vendor
//! file lgp never writes: lgp's files go to `/etc/chrony.d`, and a vendor confdir
//! file is turned off by a copy of the same name there (see [`chrony_files`]).
//!
//! A sources file alone is reloaded (`chronyc reload sources`); any other change
//! restarts the service, if it runs (`systemctl try-restart`). A reload that
//! failed is tried again at the next refresh.

#[cfg(test)]
mod tests;

use super::{header, valid_name, Cse, CseCtx, Outcome};
use crate::ad::discover;
use crate::state::DesiredFile;
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Result};
use lgp_core::gpo::Scope;
use lgp_core::registry::PolicyRegistry;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;

/// Where "Configure Windows NTP Client" keeps `Type` and `NtpServer`.
pub const W32TIME_PARAMETERS: &str = r"Software\Policies\Microsoft\W32time\Parameters";
pub const TIMESYNCD_DROPIN: &str = "/etc/systemd/timesyncd.conf.d/60-lgp.conf";
const TIMESYNCD: [&str; 2] = ["/usr/lib/systemd/systemd-timesyncd", "/lib/systemd/systemd-timesyncd"];
const TIMESYNCD_UNIT: &str = "systemd-timesyncd";
/// chrony's configuration file and service: Debian's layout, RHEL's, then
/// openSUSE's vendor file (Leap 16, Tumbleweed: chronyd reads it while there is no
/// `/etc/chrony.conf`), which lgp reads but never writes.
const CHRONY: [(&str, &str); 3] = [("/etc/chrony/chrony.conf", "chrony"), ("/etc/chrony.conf", "chronyd"), ("/usr/etc/chrony.conf", "chronyd")];
/// Put in front of a distribution's `pool` or `server` line that lgp turns off.
pub const OFF_MARK: &str = "#lgp-off: ";
/// Starts what lgp appends to a chrony.conf without a directory for it.
const SERVERS_BLOCK: &str = "\n# Time servers set by Linux Group Policy (lgp):\n";
/// The root distance (seconds) allowed for domain controllers.
const DC_MAX_DISTANCE: u32 = 16;
/// At most this many domain controllers are used.
const MAX_DCS: usize = 4;
const SOURCES_NAME: &str = "lgp.sources";
const CONFDIR_NAME: &str = "lgp.conf";
const ID: &str = "time";

/// What the policies ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Servers {
    /// lgp leaves the time servers alone, and undoes what it set before.
    Leave,
    /// Up to four domain controllers of the domain, whatever their site; the
    /// one adcli picked goes first when it is in the computer's site.
    DomainControllers,
    Hosts(Vec<String>),
}

/// The servers the Windows policy "Configure Windows NTP Client" sets; `None`
/// when no GPO sets it. `NT5DS` (the domain hierarchy) and `AllSync` mean the
/// domain controllers, `NTP` the hosts of `NtpServer` without their `,0x9`
/// flags, and `NoSync` (or a type lgp does not know) leaves the time alone.
pub fn servers_from_w32time(reg: &PolicyRegistry) -> Option<Servers> {
    let kind = reg.get(W32TIME_PARAMETERS, "Type")?.value.as_string()?;
    Some(match kind.trim().to_ascii_lowercase().as_str() {
        "nt5ds" | "allsync" => Servers::DomainControllers,
        "ntp" => {
            let list = reg.get(W32TIME_PARAMETERS, "NtpServer").and_then(|s| s.value.as_string()).unwrap_or_default();
            Servers::Hosts(list.split_whitespace().filter_map(|h| h.split(',').next()).filter(|h| !h.is_empty()).map(str::to_owned).collect())
        }
        _ => Servers::Leave,
    })
}

/// The domain controllers `adcli info` finds, at most [`MAX_DCS`]. adcli names
/// the site of only the DC it picked: that one comes first when it is in the
/// computer's site, otherwise adcli's order stays.
pub fn domain_controllers(sys: &Sys, domain: &str, network_timeout_secs: u64) -> Result<Vec<String>> {
    let info = discover::adcli_info(sys, domain, None, network_timeout_secs)?;
    let picked = info.domain_controller.to_ascii_lowercase();
    let mut dcs: Vec<String> = Vec::new();
    let in_site = info.computer_site.is_some() && info.domain_controller_site == info.computer_site;
    let listed = info.domain_controllers.iter().map(|d| d.to_ascii_lowercase());
    for dc in std::iter::once(picked.clone()).filter(|_| in_site).chain(listed).chain(std::iter::once(picked)) {
        if valid_name(&dc, ".-") && !dcs.contains(&dc) {
            dcs.push(dc);
        }
    }
    dcs.truncate(MAX_DCS);
    Ok(dcs)
}

pub struct TimeSync;

#[derive(Default, Serialize, Deserialize)]
struct TimeState {
    /// The domain controllers adcli gave last: used while it finds none.
    #[serde(default)]
    dcs: Vec<String>,
    /// Why restarting or reloading the time service failed: tried again at the
    /// next refresh, even if no file changes, and by `lgp leave` (see
    /// [`crate::state::reload_pending`]).
    #[serde(default, deserialize_with = "crate::state::read_reload_pending", skip_serializing_if = "Option::is_none")]
    reload_pending: Option<String>,
}

impl Cse for TimeSync {
    fn id(&self) -> &'static str {
        ID
    }
    fn name(&self) -> &'static str {
        "Time Servers"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }

    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let (servers, keep) = wanted(ctx);
        let dcs = servers == Servers::DomainControllers;
        let mut st: TimeState = ctx.state.cse_get(ID)?;
        let hosts = match servers {
            Servers::Leave => {
                st.dcs.clear();
                Vec::new()
            }
            Servers::Hosts(list) => {
                st.dcs.clear();
                let hosts = checked(ctx, list);
                if hosts.is_empty() {
                    ctx.warnings.push("no time servers given: time servers left to the distribution".into());
                }
                hosts
            }
            Servers::DomainControllers => {
                let found = match ctx.cfg {
                    Some(cfg) => domain_controllers(ctx.sys, &cfg.domain, cfg.network_timeout_secs),
                    None => Err(anyhow::anyhow!("the computer is not joined to a domain")),
                };
                match found {
                    Ok(dcs) if !dcs.is_empty() => {
                        st.dcs = dcs.clone();
                        dcs
                    }
                    other => {
                        let why = other.err().map_or_else(|| "adcli info listed none".to_owned(), |e| format!("{e:#}"));
                        if st.dcs.is_empty() {
                            ctx.warnings.push(format!("cannot find the domain controllers ({why}): time servers left as they are"));
                            return Ok(Outcome::Applied);
                        }
                        ctx.warnings.push(format!("cannot find the domain controllers ({why}): using those found before, {}", st.dcs.join(", ")));
                        st.dcs.clone()
                    }
                }
            }
        };

        let desired = if hosts.is_empty() {
            Vec::new()
        } else {
            match detect(ctx.sys)? {
                None => {
                    ctx.warnings.push("neither chrony nor systemd-timesyncd is installed: time servers not set".into());
                    Vec::new()
                }
                Some(Daemon::Timesyncd) => vec![timesyncd_file(&hosts, keep, dcs)],
                Some(Daemon::Chrony { conf, .. }) => chrony_files(ctx, conf, &hosts, keep, dcs)?,
            }
        };
        let changed = ctx.sync_files_changed(&desired)?;
        let reloaded = reload(ctx, &changed, st.reload_pending.is_some());
        st.reload_pending = crate::state::reload_pending(&reloaded);
        ctx.state.cse_set(ID, &st);
        reloaded?;
        Ok(Outcome::Applied)
    }
}

/// The servers asked for, and whether the distribution's servers stay.
fn wanted(ctx: &mut CseCtx) -> (Servers, bool) {
    let p = ctx.settings.policy("TimeServers");
    if p.disabled() {
        return (Servers::Leave, false);
    }
    if !p.enabled() {
        return (servers_from_w32time(ctx.settings.reg).unwrap_or(Servers::Leave), false);
    }
    let keep = p.bool("KeepDistributionServers");
    match p.choice("Source") {
        Ok(s) if s == "list" => (Servers::Hosts(p.list("Servers")), keep),
        Ok(_) => (Servers::DomainControllers, keep),
        Err(v) => {
            ctx.warnings.push(format!("unknown source {v:?}: using the domain controllers"));
            (Servers::DomainControllers, keep)
        }
    }
}

/// Host names and addresses, each once; others are ignored with a warning.
fn checked(ctx: &mut CseCtx, list: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for h in list {
        let h = h.trim();
        if !valid_name(h, ".-:") || h.starts_with(['-', '.']) {
            ctx.warnings.push(format!("ignored invalid time server {h:?}"));
        } else if !out.iter().any(|o| o.eq_ignore_ascii_case(h)) {
            out.push(h.to_owned());
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Daemon {
    Chrony { conf: &'static str, unit: &'static str },
    Timesyncd,
}

/// chrony's configuration file and service, if chrony is installed.
fn chrony_installed(sys: &Sys) -> Option<(&'static str, &'static str)> {
    if !sys.have("chronyd") {
        return None;
    }
    CHRONY.iter().copied().find(|(conf, _)| sys.exists(conf))
}

fn active(sys: &Sys, unit: &str) -> Result<bool> {
    Ok(sys.query(Cmd::new("systemctl").args(["is-active", "--quiet", unit]))?.ok())
}

/// Asked after a `try-restart` of `unit` failed: whether the unit is not there or
/// masked, so nothing runs with lgp's old settings and the restart counts as done.
/// Without it the failure is retried at every refresh and `lgp leave` never
/// finishes (issue #43). systemd 259 answers `try-restart` of a missing unit with
/// exit 5, "Unit ... not found.", and of a masked one with success; older ones may refuse it.
pub(super) fn nothing_to_restart(sys: &Sys, unit: &str) -> Result<bool> {
    let load = sys.query(Cmd::new("systemctl").args(["show", "-p", "LoadState", "--value", unit]))?;
    Ok(matches!(load.stdout.trim(), "not-found" | "masked"))
}

/// The time service in use: chrony or systemd-timesyncd; when both are
/// installed, timesyncd only if it runs and chrony does not.
fn detect(sys: &Sys) -> Result<Option<Daemon>> {
    let chrony = chrony_installed(sys).map(|(conf, unit)| Daemon::Chrony { conf, unit });
    let timesyncd = TIMESYNCD.iter().any(|p| sys.exists(p));
    Ok(match (chrony, timesyncd) {
        (Some(Daemon::Chrony { unit, .. }), true) if !active(sys, unit)? && active(sys, TIMESYNCD_UNIT)? => Some(Daemon::Timesyncd),
        (Some(c), _) => Some(c),
        (None, true) => Some(Daemon::Timesyncd),
        (None, false) => None,
    })
}

/// The drop-in for `hosts`; `dcs`: they are domain controllers.
fn timesyncd_file(hosts: &[String], keep: bool, dcs: bool) -> DesiredFile {
    let mut s = format!("{}[Time]\nNTP={}\n", header("#", "time servers"), hosts.join(" "));
    if !keep {
        s.push_str("FallbackNTP=\n");
    }
    if dcs {
        s.push_str(&format!("RootDistanceMaxSec={DC_MAX_DISTANCE}\n"));
    }
    DesiredFile::new(TIMESYNCD_DROPIN, s, 0o644)
}

/// chrony's files for `hosts`: the servers in the sourcedir, else the confdir,
/// else the configuration file; for domain controllers (`dcs`), `maxdistance`
/// in the confdir, else the configuration file (a sources file takes only
/// sources); unless `keep`, the distribution's sources in all of them commented
/// out. Edited files are built from their originals.
///
/// A vendor file or directory (below `/usr`, openSUSE's `/usr/etc`) is never
/// written: lgp's files go to the first confdir below `/etc`, and a vendor confdir
/// file with the distribution's servers is turned off by a copy of the same name
/// there, which chrony reads instead (it takes each name once, from the first
/// confdir that has it).
fn chrony_files(ctx: &mut CseCtx, conf: &str, hosts: &[String], keep: bool, dcs: bool) -> Result<Vec<DesiredFile>> {
    // Without lgp's edits, should the original be the managed copy (a lost backup).
    let original = uncomment(text(ctx.original(conf)?).split(SERVERS_BLOCK).next().unwrap_or_default());
    let (sourcedir, confdirs) = chrony_dirs(&original);
    let sourcedir = sourcedir.filter(|d| !vendor(d));
    let confdir = confdirs.iter().find(|d| !vendor(d)).cloned();
    let servers: String = hosts.iter().map(|h| format!("server {h} iburst\n")).collect();
    let distance = if dcs { format!("maxdistance {DC_MAX_DISTANCE}\n") } else { String::new() };
    let head = header("#", "time servers");
    let mut files = Vec::new();
    // What goes into chrony.conf itself.
    let mut block = String::new();
    match (&sourcedir, &confdir) {
        (Some(sdir), Some(cdir)) => {
            files.push(DesiredFile::new(format!("{sdir}/{SOURCES_NAME}"), format!("{head}{servers}"), 0o644));
            if dcs {
                files.push(DesiredFile::new(format!("{cdir}/{CONFDIR_NAME}"), format!("{head}{distance}"), 0o644));
            }
        }
        (Some(sdir), None) => {
            files.push(DesiredFile::new(format!("{sdir}/{SOURCES_NAME}"), format!("{head}{servers}"), 0o644));
            block = distance;
        }
        (None, Some(cdir)) => files.push(DesiredFile::new(format!("{cdir}/{CONFDIR_NAME}"), format!("{head}{servers}{distance}"), 0o644)),
        (None, None) => block = format!("{servers}{distance}"),
    }
    let mut main = if keep { original.clone() } else { comment_sources(&original) };
    if !keep {
        if let Some(dir) = &sourcedir {
            for path in files_in(ctx.sys, dir, ".sources", SOURCES_NAME) {
                let before = uncomment(&text(ctx.original(&path)?));
                let off = comment_sources(&before);
                if off != before {
                    files.push(DesiredFile::new(&path, off, mode_of(ctx.sys, &path)));
                }
            }
        }
        // Each name once, from the first confdir that has it, as chrony reads them.
        let mut seen = BTreeSet::new();
        for (i, dir) in confdirs.iter().enumerate() {
            for path in files_in(ctx.sys, dir, ".conf", CONFDIR_NAME) {
                let name = path.rsplit('/').next().unwrap_or_default().to_owned();
                if !vendor(dir) && ctx.state.files.get(&path).is_some_and(|m| m.backup.is_none()) {
                    continue; // lgp's copy of a vendor file: made again below
                }
                if !seen.insert(name.clone()) {
                    continue;
                }
                let before = uncomment(&text(if vendor(dir) { ctx.sys.read_opt(&path)? } else { ctx.original(&path)? }));
                let off = comment_sources(&before);
                if off == before {
                    continue;
                }
                if !vendor(dir) {
                    files.push(DesiredFile::new(&path, off, mode_of(ctx.sys, &path)));
                } else if let Some(etc) = confdir.as_ref().filter(|e| confdirs.iter().position(|d| d == *e) < Some(i)) {
                    files.push(DesiredFile::new(format!("{etc}/{name}"), off, mode_of(ctx.sys, &path)));
                } else {
                    ctx.warnings.push(format!("the distribution's time servers in {path} stay: lgp does not write below /usr"));
                }
            }
        }
    }
    if !block.is_empty() {
        if vendor(conf) {
            bail!("chrony reads {conf}, which names no confdir below /etc for lgp's servers: time servers not set");
        }
        if !main.is_empty() && !main.ends_with('\n') {
            main.push('\n');
        }
        main.push_str(SERVERS_BLOCK);
        main.push_str(&block);
    }
    if main != original {
        if vendor(conf) {
            ctx.warnings.push(format!("the distribution's time servers in {conf} stay: lgp does not write below /usr"));
        } else {
            files.push(DesiredFile::new(conf, main, mode_of(ctx.sys, conf)));
        }
    }
    Ok(files)
}

/// A vendor file or directory, which lgp never writes (openSUSE's `/usr/etc`).
fn vendor(path: &str) -> bool {
    path.starts_with("/usr/")
}

/// The first `sourcedir` of a chrony configuration and the directories of its
/// first `confdir` (in order: openSUSE's `confdir /etc/chrony.d /usr/etc/chrony.d`),
/// other than run-time directories such as DHCP's `/run/chrony-dhcp`.
fn chrony_dirs(conf: &str) -> (Option<String>, Vec<String>) {
    let (mut sourcedir, mut confdirs) = (None, Vec::new());
    for line in conf.lines() {
        let mut words = line.split_whitespace();
        let key = words.next();
        let dirs: Vec<String> =
            words.filter(|d| d.starts_with('/') && !d.starts_with("/run") && !d.starts_with("/var/run")).map(|d| d.trim_end_matches('/').to_owned()).collect();
        match key {
            Some("sourcedir") if sourcedir.is_none() => sourcedir = dirs.into_iter().next(),
            Some("confdir") if confdirs.is_empty() => confdirs = dirs,
            _ => {}
        }
    }
    (sourcedir, confdirs)
}

/// `text` with its `pool` and `server` lines commented out with [`OFF_MARK`].
fn comment_sources(text: &str) -> String {
    text.split_inclusive('\n')
        .map(|line| match line.split_whitespace().next() {
            Some("pool" | "server") => format!("{OFF_MARK}{line}"),
            _ => line.to_owned(),
        })
        .collect()
}

/// The reverse of [`comment_sources`].
fn uncomment(text: &str) -> String {
    text.split_inclusive('\n').map(|line| line.strip_prefix(OFF_MARK).unwrap_or(line)).collect()
}

/// The files of `dir` ending in `ext`, but not lgp's own `ours`, sorted.
fn files_in(sys: &Sys, dir: &str, ext: &str, ours: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(sys.path(dir)) else { return Vec::new() };
    let mut out: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(ext) && !n.starts_with('.') && n != ours)
        .map(|n| format!("{dir}/{n}"))
        .collect();
    out.sort();
    out
}

pub(super) fn mode_of(sys: &Sys, path: &str) -> u32 {
    std::fs::metadata(sys.path(path)).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644)
}

fn text(bytes: Option<Vec<u8>>) -> String {
    String::from_utf8_lossy(&bytes.unwrap_or_default()).into_owned()
}

/// Makes the time service read the changed files; with `pending` (the last
/// attempt failed), restarts the time services whatever changed. A unit that is
/// not there or masked counts as restarted ([`nothing_to_restart`]).
fn reload(ctx: &mut CseCtx, changed: &[String], pending: bool) -> Result<()> {
    let chrony = chrony_installed(ctx.sys);
    let mut restart = BTreeSet::new();
    if pending {
        restart.extend(chrony.map(|(_, unit)| unit));
        if TIMESYNCD.iter().any(|p| ctx.sys.exists(p)) {
            restart.insert(TIMESYNCD_UNIT);
        }
    }
    let mut sources = false;
    for p in changed {
        if p == TIMESYNCD_DROPIN {
            restart.insert(TIMESYNCD_UNIT);
        } else if let Some((_, unit)) = chrony {
            if p.ends_with(".sources") {
                sources = true;
            } else {
                restart.insert(unit);
            }
        }
    }
    if let (true, Some((_, unit))) = (sources, chrony) {
        if !restart.contains(unit) {
            let out = ctx.sys.exec(Cmd::new("chronyc").args(["reload", "sources"]))?;
            if !out.ok() {
                ctx.warnings.push(format!("`chronyc reload sources` failed ({}): restarting {unit}", out.error_text()));
                restart.insert(unit);
            }
        }
    }
    for unit in restart {
        let out = ctx.sys.exec(Cmd::new("systemctl").args(["try-restart", unit]))?;
        if !out.ok() && !nothing_to_restart(ctx.sys, unit)? {
            bail!("cannot restart {unit}: {}", out.error_text());
        }
    }
    Ok(())
}
