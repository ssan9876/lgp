//! Scheduled Tasks preferences (Computer Configuration > Preferences > Control
//! Panel Settings > Scheduled Tasks): `Machine/Preferences/ScheduledTasks/ScheduledTasks.xml`.
//! Each item becomes systemd units in `/etc/systemd/system`, named
//! `lgp-task-<name>-<short uid>`: a `.service` that runs the task's programs,
//! a `.timer` for its schedule and a `-boot.timer` for "At startup".
//!
//! | Task Scheduler | systemd |
//! |---|---|
//! | TimeTrigger (one time) | `OnCalendar=2026-12-24 18:00:00` (`UTC` when synchronized across time zones) |
//! | CalendarTrigger daily / weekly / monthly / monthly day-of-week | `OnCalendar=*-*-* 02:00:00`, `Mon,Fri *-*-* ...`, `*-01,07-01,15 ...` (`~01` for the last day), `Mon *-*-01..07 ...` (`~07/1` for the last week) |
//! | RandomDelay | `RandomizedDelaySec=` |
//! | BootTrigger (Delay) | `-boot.timer` with `OnBootSec=`, enabled for the next boot |
//! | RegistrationTrigger (Delay) | the service is started when the units are written or changed (`systemd-run --on-active=` for a delay) |
//! | Exec: Command, Arguments, WorkingDirectory | `ExecStart=` (argv split as Windows does, quoted for systemd), `WorkingDirectory=` |
//! | SYSTEM / LOCAL SERVICE, NETWORK SERVICE / a user | root / `DynamicUser=yes` / `User=` |
//! | Enabled false | the timers are disabled and stopped |
//! | ExecutionTimeLimit | `RuntimeMaxSec=` (`TimeoutStartSec=` with several actions) |
//! | StartWhenAvailable | `Persistent=true` |
//! | AllowStartOnDemand false | `RefuseManualStart=yes` |
//! | DeleteExpiredTaskAfter | an expired task's units are removed |
//! | MultipleInstancesPolicy IgnoreNew | systemd never starts a running service twice |
//!
//! Immediate tasks run once when they apply (`systemctl start --no-block` of a
//! service with no timer), and again only when the item changes in GPMC (its
//! `changed` time): lgp records the run per item.
//!
//! A command must be an absolute Linux path, or a Windows path to a `.sh` file
//! or one without an extension that maps to Linux through the preference
//! variables (`%SystemDrive%\opt\backup.sh` is `/opt/backup.sh`); anything else,
//! and every action that is not "Start a program", is skipped with a warning.
//! Unsupported triggers (at log on, on an event, on idle, session changes,
//! every N days or weeks) are skipped with a warning naming them; a task with
//! no trigger lgp supports is not applied. Settings with no Linux meaning are
//! ignored with a debug message. A task for a domain or local user runs as that
//! user without their password: it has no Kerberos ticket. User Configuration
//! tasks are listed as not supported yet.
//!
//! The units are checked with `systemd-analyze verify` when it is installed;
//! only a missing program is let through (with a warning). Delete removes the
//! lgp units whose task has that name.

mod model;
mod unit;

use super::{process, variables, Handler, ItemOutcome, ItemResult, PrefItem};
use crate::cse::groups::nss_name;
use crate::cse::{Cse, CseCtx, Outcome};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use chrono::NaiveDateTime;
use lgp_core::gpo::Scope;
use lgp_core::gpp::vars::{linux_path, Vars};
use lgp_core::gpp::{Action, Item};
use model::{RunAs, TaskDef, When};
use serde::{Deserialize, Serialize};
use unit::{Account, ServiceSpec, TimerSpec};

pub use model::split_windows_args;
pub use unit::unit_base;

pub const UNIT_DIR: &str = "/etc/systemd/system";
const VERIFY_DIR: &str = "/run/lgp/verify";
const FILE: &str = "ScheduledTasks/ScheduledTasks.xml";

/// What a task item installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// `lgp-task-<name>-<short uid>`.
    #[serde(default)]
    pub base: String,
    /// The unit files lgp wrote.
    #[serde(default)]
    pub files: Vec<String>,
    /// Immediate task: the `changed` time of the version that ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ran: Option<String>,
}

pub struct ScheduledTasks;

impl Cse for ScheduledTasks {
    fn id(&self) -> &'static str {
        "gpp-tasks"
    }
    fn name(&self) -> &'static str {
        "Scheduled Tasks"
    }
    fn scope(&self) -> Scope {
        Scope::Machine
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        apply_at(ctx, chrono::Local::now().naive_local())
    }
}

/// Runs the CSE as if it were `now` (local time).
pub fn apply_at(ctx: &mut CseCtx, now: NaiveDateTime) -> Result<Outcome> {
    process(ctx, Scope::Machine, FILE, &mut Tasks { now })
}

/// User Configuration > Preferences > Scheduled Tasks: read and reported, not
/// applied yet.
pub struct ScheduledTasksUser;

impl Cse for ScheduledTasksUser {
    fn id(&self) -> &'static str {
        "gpp-tasks-user"
    }
    fn name(&self) -> &'static str {
        "Scheduled Tasks (user)"
    }
    fn scope(&self) -> Scope {
        Scope::User
    }
    fn apply(&self, ctx: &mut CseCtx) -> Result<Outcome> {
        let (items, _) = super::load(ctx, Scope::User, FILE);
        if items.is_empty() {
            return Ok(Outcome::NotApplicable("no preference items".into()));
        }
        ctx.warnings.push(format!("{} user-scope Scheduled Tasks item(s) not applied: not supported yet", items.len()));
        for pi in items {
            ctx.items.push(ItemResult {
                gpo: pi.gpo_name,
                kind: kind(&pi.item),
                name: pi.item.name,
                outcome: ItemOutcome::Skipped,
                detail: Some("user-scope Scheduled Tasks are not supported yet".into()),
            });
        }
        Ok(Outcome::NotApplicable("user-scope items are not supported yet".into()))
    }
}

fn kind(item: &Item) -> String {
    match item.tag.as_str() {
        "TaskV2" => "Scheduled task",
        "ImmediateTaskV2" => "Immediate task",
        "Task" => "Scheduled task (Windows XP)",
        "ImmediateTask" => "Immediate task (Windows XP)",
        other => other,
    }
    .into()
}

fn task_name(item: &Item) -> &str {
    if item.prop("name").trim().is_empty() {
        item.name.trim()
    } else {
        item.prop("name").trim()
    }
}

fn base_of(pi: &PrefItem) -> String {
    unit_base(task_name(&pi.item), &pi.item.uid, &pi.key)
}

struct Tasks {
    now: NaiveDateTime,
}

/// The units of one task: (file name, content).
struct Plan {
    files: Vec<(String, String)>,
    timer: bool,
    boot_timer: bool,
    /// RegistrationTrigger: start the service this many seconds after the units change.
    on_register: Option<u64>,
}

impl Handler for Tasks {
    type Record = Record;

    fn kind(&self, item: &Item) -> String {
        kind(item)
    }

    fn same_target(&self, _ctx: &CseCtx, pi: &PrefItem, record: &Record) -> bool {
        record.base.is_empty() || record.base == base_of(pi)
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut Record) -> Result<Option<String>> {
        let item = &pi.item;
        let def = match model::parse(item) {
            Ok(d) => d,
            Err(why) => return Ok(Some(why)),
        };
        let label = format!("{} {:?} (GPO {})", kind(item), item.name, pi.gpo_name);
        for w in &def.warnings {
            ctx.warnings.push(format!("{label}: {w}"));
        }
        for i in &def.ignored {
            log::debug!("{label}: {i}: no Linux equivalent, ignored");
        }
        if !ctx.sys.have("systemctl") {
            bail!("systemctl is not installed: scheduled tasks need systemd");
        }
        if item.action == Action::Delete {
            delete_named(ctx, &def.name)?;
            *record = Record::default();
            return Ok(None);
        }
        let base = base_of(pi);
        if !def.immediate && def.expired(self.now) {
            if !record.files.is_empty() {
                remove_units(ctx, &record.files)?;
                ctx.changes.push(format!("deleted the expired task {:?} ({base})", def.name));
            }
            *record = Record { base, ..Default::default() };
            return Ok(None);
        }
        let plan = match self.plan(ctx, &def, &base, &pi.gpo_name, &label)? {
            Ok(p) => p,
            Err(why) => return Ok(Some(why)),
        };
        let sys = ctx.sys;
        let service = format!("{UNIT_DIR}/{base}.service");
        if item.action == Action::Create && !def.immediate && sys.exists(&service) {
            // Create leaves an existing task alone (an immediate task is gone once it ran, on Windows).
            record.base = base;
            return Ok(None);
        }
        if let Some(w) = verify(sys, &base, &plan.files)? {
            ctx.warnings.push(format!("{label}: {w}"));
        }

        // Write the units, and remove the ones the task no longer needs.
        let paths: Vec<String> = plan.files.iter().map(|(n, _)| format!("{UNIT_DIR}/{n}")).collect();
        let mut changed = false;
        for (path, (_, content)) in paths.iter().zip(&plan.files) {
            if sys.read_opt(path)?.as_deref() != Some(content.as_bytes()) {
                sys.write_file(path, content.as_bytes(), 0o644)?;
                changed = true;
            }
        }
        let stale: Vec<String> = record.files.iter().filter(|f| !paths.contains(f)).cloned().collect();
        record.base = base.clone();
        record.files = paths;
        if !stale.is_empty() {
            remove_units(ctx, &stale)?;
        }
        if changed {
            systemctl(sys, &["daemon-reload"])?;
            ctx.changes.push(format!("wrote the units of task {:?} ({base})", def.name));
        }

        let timer = format!("{base}.timer");
        let boot = format!("{base}-boot.timer");
        if plan.timer {
            if def.enabled {
                if !is_enabled(sys, &timer) {
                    systemctl(sys, &["enable", &timer])?;
                }
                if changed {
                    systemctl(sys, &["restart", &timer])?;
                } else if !is_active(sys, &timer) {
                    systemctl(sys, &["start", &timer])?;
                }
            } else {
                stop_timer(sys, &timer)?;
            }
        }
        if plan.boot_timer {
            // Enabled for the next boot, never started now.
            if def.enabled && !is_enabled(sys, &boot) {
                systemctl(sys, &["enable", &boot])?;
            } else if !def.enabled {
                stop_timer(sys, &boot)?;
            }
        }
        if let (Some(delay), true, true) = (plan.on_register, changed, def.enabled) {
            start_service(sys, &base, delay)?;
            ctx.changes.push(format!("started task {:?} (registration trigger)", def.name));
        }
        if def.immediate && def.enabled {
            let stamp = if item.changed.trim().is_empty() { "-".to_owned() } else { item.changed.trim().to_owned() };
            if record.ran.as_deref() != Some(stamp.as_str()) {
                start_service(sys, &base, 0)?;
                record.ran = Some(stamp);
                ctx.changes.push(format!("started immediate task {:?}", def.name));
            }
        }
        Ok(None)
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &Record) -> Result<Option<String>> {
        if !record.files.is_empty() {
            if !ctx.sys.have("systemctl") {
                bail!("systemctl is not installed");
            }
            remove_units(ctx, &record.files)?;
        }
        Ok(None)
    }
}

impl Tasks {
    /// The units for a task. `Ok(Err(why))`: the task is not applied.
    fn plan(&self, ctx: &mut CseCtx, def: &TaskDef, base: &str, gpo: &str, label: &str) -> Result<std::result::Result<Plan, String>> {
        let vars = variables(ctx);
        let account = match &def.run_as {
            RunAs::System => Account::Root,
            RunAs::Service => Account::Dynamic,
            RunAs::User(u) => {
                let name = match vars.expand(u) {
                    Ok(n) => n,
                    Err(v) => return Ok(Err(format!("the task runs as {u:?}, and lgp does not know %{v}% in a computer task"))),
                };
                let found = resolve_user(ctx, &name)?;
                match def.logon_type.to_ascii_lowercase().as_str() {
                    "interactivetoken" => ctx.warnings.push(format!("{label}: runs as {found} also when {name} is not logged on")),
                    _ => ctx.warnings.push(format!(
                        "{label}: runs as {found} without {name}'s password: the task has no Kerberos ticket, so shares that need the user's credentials are not available"
                    )),
                }
                Account::Named(found)
            }
        };

        let mut commands = Vec::new();
        let mut working_dir = None;
        let mut skipped = Vec::new();
        for exec in &def.actions {
            match command(&vars, exec) {
                Ok(argv) => {
                    if working_dir.is_none() && !exec.working_dir.trim().is_empty() {
                        let wd = vars.expand_known(exec.working_dir.trim());
                        match linux_path(wd.trim_matches('"')) {
                            Some(p) => working_dir = Some(p),
                            None => ctx.warnings.push(format!("{label}: the start folder {:?} has no Linux counterpart; ignored", exec.working_dir)),
                        }
                    }
                    commands.push(argv);
                }
                Err(why) => {
                    ctx.warnings.push(format!("{label}: {why}; the action is skipped"));
                    skipped.push(why);
                }
            }
        }
        if commands.is_empty() {
            return Ok(Err(if skipped.is_empty() {
                "the task has no action lgp can run".into()
            } else {
                format!("no action lgp can run: {}", skipped.join("; "))
            }));
        }

        let mut on_calendar = Vec::new();
        let (mut random_delay, mut boot, mut on_register) = (0, None::<u64>, None::<u64>);
        for t in &def.triggers {
            if !t.once && t.end.is_some_and(|e| e <= self.now) {
                log::debug!("{label}: {} ended at {:?}", t.label, t.end);
                continue;
            }
            if !t.once && t.end.is_some() {
                ctx.warnings.push(format!("{label}: the end date of {} is not supported: it keeps firing after it", t.label));
            }
            match &t.when {
                When::Calendar(specs) => {
                    on_calendar.extend(specs.iter().cloned());
                    random_delay = random_delay.max(t.random_delay);
                }
                When::Boot => boot = Some(boot.map_or(t.delay, |d| d.min(t.delay))),
                When::Registration => on_register = Some(on_register.map_or(t.delay, |d| d.min(t.delay))),
            }
        }
        if !def.immediate && on_calendar.is_empty() && boot.is_none() && on_register.is_none() {
            return Ok(Err("no trigger lgp supports; the task is not applied".into()));
        }

        let spec = ServiceSpec {
            task: def.name.clone(),
            gpo: gpo.to_owned(),
            commands,
            working_dir,
            account,
            time_limit: def.time_limit,
            // lgp starts the service itself for registration triggers and immediate tasks.
            refuse_manual_start: !def.allow_start_on_demand && on_register.is_none() && !def.immediate,
        };
        // A value that cannot be written safely (a control character in an argument) refuses the task.
        let mut files = Vec::new();
        let timer = (!on_calendar.is_empty()).then_some(TimerSpec { on_calendar, random_delay, persistent: def.start_when_available });
        let units = [
            Some((format!("{base}.service"), unit::service(&spec))),
            timer.map(|t| (format!("{base}.timer"), unit::timer(&def.name, gpo, &t))),
            boot.map(|delay| (format!("{base}-boot.timer"), unit::boot_timer(&def.name, gpo, base, delay))),
        ];
        for (name, text) in units.into_iter().flatten() {
            match text {
                Ok(t) => files.push((name, t)),
                Err(why) => return Ok(Err(why)),
            }
        }
        Ok(Ok(Plan { timer: files.iter().any(|(n, _)| n.ends_with(".timer") && !n.ends_with("-boot.timer")), boot_timer: boot.is_some(), files, on_register }))
    }
}

/// The argv of an Exec action: its command as a Linux path, then its arguments
/// split the way Windows splits them. Variables lgp knows are replaced.
fn command(vars: &Vars, exec: &model::Exec) -> std::result::Result<Vec<String>, String> {
    let raw = exec.command.trim();
    let raw = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(raw);
    if raw.is_empty() {
        return Err("the action has no program".into());
    }
    let cmd = vars.expand(raw).map_err(|v| format!("the program {raw:?} uses %{v}%, which lgp does not know"))?;
    let linux = if cmd.starts_with('/') {
        linux_path(&cmd)
    } else {
        let file = cmd.rsplit(['\\', '/']).next().unwrap_or(&cmd);
        match file.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()) {
            None => linux_path(&cmd),
            Some(e) if e == "sh" => linux_path(&cmd),
            Some(_) => None,
        }
    };
    let path = linux.ok_or_else(|| {
        format!("the program {raw:?} is not a Linux program (an absolute Linux path, or a Windows path without a drive letter to a .sh file or a file without an extension)")
    })?;
    let mut argv = vec![path];
    argv.extend(split_windows_args(&vars.expand_known(&exec.arguments)));
    Ok(argv)
}

/// The NSS name of the account a task runs as. A domain account (`CORP\name`)
/// is never matched to a local account of the same name.
fn resolve_user(ctx: &CseCtx, name: &str) -> Result<String> {
    let computer = variables(ctx).get("ComputerName").unwrap_or("").to_owned();
    let (domain, sam) = match name.rsplit_once('\\') {
        Some((d, s)) => (Some(d), s),
        None => (None, name),
    };
    let local = domain.is_none_or(|d| d == "." || d.eq_ignore_ascii_case(&computer));
    let mut candidates = vec![if local { sam.to_owned() } else { name.to_owned() }];
    if let (false, Some(cfg)) = (local, ctx.cfg) {
        candidates.push(format!("{sam}@{}", cfg.domain));
    }
    for c in candidates {
        let Some(found) = nss_name(ctx.sys, "passwd", &c) else { continue };
        let in_passwd = ctx.sys.read_string_opt("/etc/passwd")?.unwrap_or_default().lines().any(|l| l.split(':').next() == Some(found.as_str()));
        if !local && in_passwd {
            bail!("cannot run as {name}: NSS returns the local account {found:?} for it, not the domain one");
        }
        if found == "root" && !local {
            bail!("cannot run as {name}: NSS returns root");
        }
        if !found.chars().all(|c| c.is_ascii_alphanumeric() || "._@-$".contains(c)) {
            bail!("cannot run as {name}: the account name {found:?} cannot be written to a unit");
        }
        return Ok(found);
    }
    bail!("cannot run as {name}: not found by NSS (getent passwd)")
}

fn systemctl(sys: &Sys, args: &[&str]) -> Result<()> {
    sys.exec_ok(Cmd::new("systemctl").args(args.iter().copied()).timeout_secs(120))?;
    Ok(())
}

fn is_enabled(sys: &Sys, unit: &str) -> bool {
    sys.query(Cmd::new("systemctl").args(["is-enabled", unit])).is_ok_and(|o| o.stdout.trim() == "enabled")
}

fn is_active(sys: &Sys, unit: &str) -> bool {
    sys.query(Cmd::new("systemctl").args(["is-active", "--quiet", unit])).is_ok_and(|o| o.ok())
}

fn stop_timer(sys: &Sys, unit: &str) -> Result<()> {
    if is_enabled(sys, unit) || is_active(sys, unit) {
        systemctl(sys, &["disable", "--now", unit])?;
    }
    Ok(())
}

/// Starts the task's service now, or `delay` seconds from now.
fn start_service(sys: &Sys, base: &str, delay: u64) -> Result<()> {
    let service = format!("{base}.service");
    if delay == 0 {
        return systemctl(sys, &["start", "--no-block", &service]);
    }
    sys.exec_ok(
        Cmd::new("systemd-run")
            .args([format!("--on-active={delay}"), format!("--unit={base}-registered"), "--collect".into(), "--".into()])
            .args(["systemctl", "start", "--no-block", &service])
            .timeout_secs(60),
    )?;
    Ok(())
}

/// Disables and stops the timers among `files`, removes the files, reloads
/// systemd. A running service finishes its run.
fn remove_units(ctx: &mut CseCtx, files: &[String]) -> Result<()> {
    let sys = ctx.sys;
    let mut removed = false;
    for f in files {
        let name = f.rsplit('/').next().unwrap_or(f);
        if name.ends_with(".timer") && sys.exists(f) {
            stop_timer(sys, name)?;
        }
        if sys.exists(f) {
            sys.remove_file(f)?;
            ctx.changes.push(format!("removed {f}"));
            removed = true;
        }
    }
    if removed {
        systemctl(sys, &["daemon-reload"])?;
    }
    Ok(())
}

/// Delete: removes the lgp units of every task called `name` (case-insensitive,
/// as Task Scheduler names are).
fn delete_named(ctx: &mut CseCtx, name: &str) -> Result<()> {
    let dir = ctx.sys.path(UNIT_DIR);
    let Ok(entries) = std::fs::read_dir(&dir) else { return Ok(()) };
    let mut bases = Vec::new();
    for e in entries.flatten() {
        let file = e.file_name().to_string_lossy().into_owned();
        let Some(base) = file.strip_prefix("lgp-task-").and_then(|b| b.strip_suffix(".service")) else { continue };
        let text = std::fs::read_to_string(e.path()).unwrap_or_default();
        if text.lines().any(|l| l.strip_prefix("# Task: ").is_some_and(|n| n.eq_ignore_ascii_case(name))) {
            bases.push(format!("lgp-task-{base}"));
        }
    }
    bases.sort();
    for base in bases {
        let files: Vec<String> = [".service", ".timer", "-boot.timer"].iter().map(|s| format!("{UNIT_DIR}/{base}{s}")).collect();
        remove_units(ctx, &files)?;
    }
    Ok(())
}

/// Checks the units with `systemd-analyze verify` (in a scratch folder) when it
/// is installed. `Err`: systemd rejects them; `Ok(Some(warning))`: only the
/// program is missing (it may be installed later).
fn verify(sys: &Sys, base: &str, files: &[(String, String)]) -> Result<Option<String>> {
    if sys.dry_run || !sys.have("systemd-analyze") {
        return Ok(None);
    }
    let dir = format!("{VERIFY_DIR}/{base}");
    let real = sys.path(&dir);
    let _ = std::fs::remove_dir_all(&real);
    std::fs::create_dir_all(&real).with_context(|| format!("cannot create {}", real.display()))?;
    let mut paths = Vec::new();
    for (name, content) in files {
        let p = real.join(name);
        std::fs::write(&p, content).with_context(|| format!("cannot write {}", p.display()))?;
        paths.push(p.display().to_string());
    }
    let out = sys.query(Cmd::new("systemd-analyze").arg("verify").args(paths).timeout_secs(60));
    let _ = std::fs::remove_dir_all(&real);
    let out = out?;
    if out.ok() {
        return Ok(None);
    }
    let lines: Vec<String> = out.stderr.lines().chain(out.stdout.lines()).map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect();
    let (missing, other): (Vec<String>, Vec<String>) =
        lines.into_iter().partition(|l| l.contains("is not executable") || l.contains("No such file or directory"));
    if other.is_empty() && !missing.is_empty() {
        return Ok(Some(format!("the program does not exist (yet): {}", missing.join("; "))));
    }
    bail!("systemd-analyze verify rejects the units: {}", if other.is_empty() { out.error_text() } else { other.join("; ") })
}

#[cfg(test)]
mod tests;
