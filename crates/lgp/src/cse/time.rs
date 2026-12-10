//! Time servers: what chrony or systemd-timesyncd synchronizes the clock with,
//! from the Linux policy "Time servers" or, when it is not configured, the
//! Windows policy "Configure Windows NTP Client" (W32Time.admx), so a GPO made
//! for Windows computers sets the time of Linux computers too.
//!
//! | Policy | chrony | systemd-timesyncd |
//! |---|---|---|
//! | the servers | `server <host> iburst` in `<sourcedir>/lgp.sources`, else `<confdir>/lgp.conf`, else appended to chrony.conf | `NTP=` in `/etc/systemd/timesyncd.conf.d/60-lgp.conf` |
//! | distribution's servers off | their `pool`/`server` lines commented out with [`OFF_MARK`] (managed copies, restored byte for byte) | `FallbackNTP=` (empty) |
//!
//! A sources file alone is reloaded (`chronyc reload sources`); any other change
//! restarts the service, if it runs (`systemctl try-restart`).

mod dns;
#[cfg(test)]
mod tests;

use super::{header, valid_name, Cse, CseCtx, Outcome};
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
/// chrony's configuration file and service: Debian's layout, then RHEL's.
const CHRONY: [(&str, &str); 2] = [("/etc/chrony/chrony.conf", "chrony"), ("/etc/chrony.conf", "chronyd")];
/// Put in front of a distribution's `pool` or `server` line that lgp turns off.
pub const OFF_MARK: &str = "#lgp-off: ";
/// Starts the servers lgp appends to a chrony.conf that includes no directory.
const SERVERS_BLOCK: &str = "\n# Time servers set by Linux Group Policy (lgp):\n";
const SOURCES_NAME: &str = "lgp.sources";
const CONFDIR_NAME: &str = "lgp.conf";
const ID: &str = "time";

/// What the policies ask for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Servers {
    /// lgp leaves the time servers alone, and undoes what it set before.
    Leave,
    /// The domain controllers of the computer's site, else of the domain.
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

/// Looks up a DNS SRV name: the target hosts, best first.
pub type SrvLookup<'a> = &'a dyn Fn(&str) -> Result<Vec<String>>;

/// The domain controllers of `site`, else of the domain, from their SRV records.
pub fn domain_controllers(lookup: SrvLookup, domain: &str, site: Option<&str>) -> Result<Vec<String>> {
    if let Some(site) = site.filter(|s| valid_name(s, "-_")) {
        if let Ok(dcs) = lookup(&format!("_ldap._tcp.{site}._sites.dc._msdcs.{domain}")) {
            if !dcs.is_empty() {
                return Ok(dcs);
            }
        }
    }
    lookup(&format!("_ldap._tcp.dc._msdcs.{domain}"))
}

pub struct TimeSync;

#[derive(Default, Serialize, Deserialize)]
struct TimeState {
    /// The domain controllers DNS gave last: used while DNS cannot be reached.
    #[serde(default)]
    dcs: Vec<String>,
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
        let sys = ctx.sys;
        apply(ctx, &|name| dns::lookup_srv(sys, name))
    }
}

/// [`TimeSync`] with the DNS lookup given (tests use a fake one).
fn apply(ctx: &mut CseCtx, lookup: SrvLookup) -> Result<Outcome> {
    let (servers, keep) = wanted(ctx);
    let mut st: TimeState = ctx.state.cse_get(ID);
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
                Some(cfg) => domain_controllers(lookup, &cfg.domain, ctx.target.site.as_deref()),
                None => Err(anyhow::anyhow!("the computer is not joined to a domain")),
            };
            match found.map(|dcs| dcs.into_iter().filter(|h| valid_name(h, ".-")).collect::<Vec<_>>()) {
                Ok(dcs) if !dcs.is_empty() => {
                    st.dcs = dcs.clone();
                    dcs
                }
                other => {
                    let why = other.err().map_or_else(|| "no SRV records".to_owned(), |e| format!("{e:#}"));
                    if st.dcs.is_empty() {
                        ctx.warnings.push(format!("cannot find the domain controllers in DNS ({why}): time servers left as they are"));
                        return Ok(Outcome::Applied);
                    }
                    ctx.warnings.push(format!("cannot find the domain controllers in DNS ({why}): using those found before, {}", st.dcs.join(", ")));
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
            Some(Daemon::Timesyncd) => vec![timesyncd_file(&hosts, keep)],
            Some(Daemon::Chrony { conf, .. }) => chrony_files(ctx, conf, &hosts, keep)?,
        }
    };
    let changed = ctx.sync_files_changed(&desired)?;
    ctx.state.cse_set(ID, &st);
    reload(ctx, &changed)?;
    Ok(Outcome::Applied)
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

fn timesyncd_file(hosts: &[String], keep: bool) -> DesiredFile {
    let mut s = format!("{}[Time]\nNTP={}\n", header("#", "time servers"), hosts.join(" "));
    if !keep {
        s.push_str("FallbackNTP=\n");
    }
    DesiredFile::new(TIMESYNCD_DROPIN, s, 0o644)
}

/// chrony's files for `hosts`: the servers in the sourcedir, else the confdir,
/// else the configuration file; unless `keep`, the distribution's sources in
/// all of them commented out. Edited files are built from their originals.
fn chrony_files(ctx: &CseCtx, conf: &str, hosts: &[String], keep: bool) -> Result<Vec<DesiredFile>> {
    // Without lgp's edits, should the original be the managed copy (a lost backup).
    let original = uncomment(text(ctx.original(conf)?).split(SERVERS_BLOCK).next().unwrap_or_default());
    let (sourcedir, confdir) = chrony_dirs(&original);
    let servers: String = hosts.iter().map(|h| format!("server {h} iburst\n")).collect();
    let mut files = Vec::new();
    match (&sourcedir, &confdir) {
        (Some(dir), _) => files.push(DesiredFile::new(format!("{dir}/{SOURCES_NAME}"), format!("{}{servers}", header("#", "time servers")), 0o644)),
        (None, Some(dir)) => files.push(DesiredFile::new(format!("{dir}/{CONFDIR_NAME}"), format!("{}{servers}", header("#", "time servers")), 0o644)),
        (None, None) => {}
    }
    let mut main = if keep { original.clone() } else { comment_sources(&original) };
    if !keep {
        for (dir, ext, ours) in [(&sourcedir, ".sources", SOURCES_NAME), (&confdir, ".conf", CONFDIR_NAME)] {
            let Some(dir) = dir else { continue };
            for path in files_in(ctx.sys, dir, ext, ours) {
                let before = uncomment(&text(ctx.original(&path)?));
                let off = comment_sources(&before);
                if off != before {
                    files.push(DesiredFile::new(&path, off, mode_of(ctx.sys, &path)));
                }
            }
        }
    }
    if sourcedir.is_none() && confdir.is_none() {
        if !main.is_empty() && !main.ends_with('\n') {
            main.push('\n');
        }
        main.push_str(SERVERS_BLOCK);
        main.push_str(&servers);
    }
    if main != original {
        files.push(DesiredFile::new(conf, main, mode_of(ctx.sys, conf)));
    }
    Ok(files)
}

/// The first `sourcedir` and `confdir` of a chrony configuration, other than
/// run-time directories such as DHCP's `/run/chrony-dhcp`.
fn chrony_dirs(conf: &str) -> (Option<String>, Option<String>) {
    let (mut sourcedir, mut confdir) = (None, None);
    for line in conf.lines() {
        let mut words = line.split_whitespace();
        let (Some(key), Some(dir)) = (words.next(), words.next()) else { continue };
        if !dir.starts_with('/') || dir.starts_with("/run") || dir.starts_with("/var/run") {
            continue;
        }
        let dir = dir.trim_end_matches('/').to_owned();
        match key {
            "sourcedir" if sourcedir.is_none() => sourcedir = Some(dir),
            "confdir" if confdir.is_none() => confdir = Some(dir),
            _ => {}
        }
    }
    (sourcedir, confdir)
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

/// Makes the time service read the changed files.
fn reload(ctx: &mut CseCtx, changed: &[String]) -> Result<()> {
    let chrony = chrony_installed(ctx.sys);
    let mut restart = BTreeSet::new();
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
        if !out.ok() {
            bail!("cannot restart {unit}: {}", out.error_text());
        }
    }
    Ok(())
}
