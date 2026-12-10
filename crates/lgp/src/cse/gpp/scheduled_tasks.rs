//! Scheduled Tasks preferences (Computer Configuration > Preferences > Control
//! Panel Settings > Scheduled Tasks): `Machine/Preferences/ScheduledTasks/ScheduledTasks.xml`.
//! Each task becomes systemd units in `/etc/systemd/system`, named
//! `lgp-task-<name>-<hash of the name>`: a `.service` that runs the task's
//! programs, a `.timer` for its schedule and a `-boot.timer` for "At startup".
//! Task Scheduler keys tasks by name (case-insensitive): when several GPOs (or
//! items) define a task of the same name, the one with precedence is the task
//! and the others are reported as overridden; the unit names stay the same
//! whichever wins.
//!
//! | Task Scheduler | systemd |
//! |---|---|
//! | TimeTrigger (one time) | `OnCalendar=2026-12-24 18:00:00` (`UTC` when synchronized across time zones) |
//! | CalendarTrigger daily / weekly / monthly / monthly day-of-week | `OnCalendar=*-*-* 02:00:00`, `Mon,Fri *-*-* ...`, `*-01,07-01,15 ...` (`~01` for the last day), `Mon *-*-01..07 ...` (`~07/1` for the last week); synchronized across time zones: the zone of StartBoundary (`02:00:00 Etc/GMT+5` for `-05:00`) |
//! | StartBoundary, EndBoundary (legacy begin and end dates) | `ExecCondition=` on the dates, when every trigger has one |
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
//! variables (`\opt\backup.sh` is `/opt/backup.sh`; `%SystemDrive%` is not mapped); anything else,
//! and every action that is not "Start a program", is skipped with a warning.
//! Unsupported triggers (at log on, on an event, on idle, session changes,
//! every N days or weeks) are skipped with a warning naming them; a task with
//! no trigger lgp supports is not applied. A task that runs as root may only
//! run a program (and start in a folder) that root alone can change: the file
//! and every folder above it belong to root and nobody else can write to them.
//! A task lgp does not apply (refused, or not understood) does not keep running
//! in an earlier version: its timers are stopped until lgp can apply it. Settings with no Linux meaning are
//! ignored with a debug message. A task for a domain user runs as that
//! user (a local one, `.\name` or `<computer>\name`, comes from `/etc/passwd`
//! only) without their password: it has no Kerberos ticket. User Configuration
//! tasks are listed as not supported yet.
//!
//! The units are checked with `systemd-analyze verify` when it is installed;
//! only a missing program is let through (with a warning). Delete removes the
//! lgp units whose task has that name. `lgp leave` removes every lgp task unit,
//! also those of items without removePolicy.

mod model;
mod unit;

use super::vars::variables;
use super::{process, Handler, ItemOutcome, ItemResult, PrefItem};
use crate::cse::groups::nss_name;
use crate::cse::{Cse, CseCtx, Outcome};
use crate::sys::{Cmd, Sys};
use anyhow::{bail, Context, Result};
use chrono::{NaiveDateTime, TimeZone};
use lgp_core::gpo::Scope;
use lgp_core::gpp::vars::{linux_path, Vars};
use lgp_core::gpp::{Action, Item};
use model::{RunAs, TaskDef, When};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use unit::{Account, ServiceSpec, TimerSpec};

pub use model::split_windows_args;
pub use unit::unit_base;

pub const UNIT_DIR: &str = "/etc/systemd/system";
const VERIFY_DIR: &str = "/run/lgp/verify";
const FILE: &str = "ScheduledTasks/ScheduledTasks.xml";

/// What a task item installed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// `lgp-task-<name>-<hash>`.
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
    process(ctx, Scope::Machine, FILE, &mut Tasks { now, winners: BTreeMap::new() })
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
    unit_base(task_name(&pi.item))
}

fn immediate(item: &Item) -> bool {
    matches!(item.tag.as_str(), "ImmediateTaskV2" | "ImmediateTask")
}

struct Tasks {
    now: NaiveDateTime,
    /// Task name (lower case) -> (key, GPO) of the item that has precedence.
    winners: BTreeMap<String, (String, String)>,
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

    fn prepare(&mut self, _ctx: &CseCtx, items: &[&PrefItem]) {
        // Task Scheduler keys tasks by name: of the items for one name, the one
        // applied last (highest precedence) is the task. Immediate tasks run and go.
        for pi in items.iter().filter(|pi| !immediate(&pi.item)) {
            self.winners.insert(task_name(&pi.item).to_lowercase(), (pi.key.clone(), pi.gpo_name.clone()));
        }
    }

    fn apply(&mut self, ctx: &mut CseCtx, pi: &PrefItem, record: &mut Record) -> Result<Option<String>> {
        let item = &pi.item;
        if !ctx.sys.have("systemctl") {
            bail!("systemctl is not installed: scheduled tasks need systemd");
        }
        let name = task_name(item).to_owned();
        if let Some((key, gpo)) = self.winners.get(&name.to_lowercase()).filter(|(k, _)| !immediate(item) && *k != pi.key) {
            // This item's units (the same names as the winner's, or older ones) go;
            // the winner writes its own.
            let files = record.files.clone();
            remove_units(ctx, &mut record.files, &files)?;
            let by = if *gpo == pi.gpo_name { format!("a later item in GPO {gpo}") } else { format!("the item in GPO {gpo}, which has precedence") };
            log::debug!("{name}: overridden by {key}");
            return Ok(Some(format!("overridden: the task \"{name}\" is also defined by {by}")));
        }
        if item.action == Action::Delete && !name.is_empty() {
            let files = record.files.clone();
            remove_units(ctx, &mut record.files, &files)?;
            delete_named(ctx, &name)?;
            *record = Record::default();
            return Ok(None);
        }
        let def = match model::parse(item) {
            Ok(d) => d,
            Err(why) => return refuse(ctx, record, why),
        };
        let label = format!("{} \"{}\" (GPO {})", kind(item), item.name, pi.gpo_name);
        for w in &def.warnings {
            ctx.warnings.push(format!("{label}: {w}"));
        }
        for i in &def.ignored {
            log::debug!("{label}: {i}: no Linux equivalent, ignored");
        }
        let base = base_of(pi);
        if !def.immediate && def.expired(self.now) {
            if !record.files.is_empty() {
                let files = record.files.clone();
                remove_units(ctx, &mut record.files, &files)?;
                ctx.changes.push(format!("deleted the expired task \"{}\" ({base})", def.name));
            }
            record.base = base;
            return Ok(None);
        }
        let plan = match self.plan(ctx, &def, &base, &pi.gpo_name, &label)? {
            Ok(p) => p,
            Err(why) => return refuse(ctx, record, why),
        };
        let sys = ctx.sys;
        let service = format!("{UNIT_DIR}/{base}.service");
        if item.action == Action::Create && !def.immediate && sys.exists(&service) {
            // Create leaves an existing task alone (an immediate task is gone once it ran, on Windows).
            record.base = base;
            return Ok(None);
        }
        match verify(sys, &base, &plan.files)? {
            Ok(None) => {}
            Ok(Some(w)) => ctx.warnings.push(format!("{label}: {w}")),
            Err(why) => return refuse(ctx, record, why),
        }

        // Write the units, and remove the ones the task no longer needs. A unit is
        // recorded before it is written, and leaves the record only once it is gone.
        let paths: Vec<String> = plan.files.iter().map(|(n, _)| format!("{UNIT_DIR}/{n}")).collect();
        record.base = base.clone();
        let mut changed = false;
        for (path, (_, content)) in paths.iter().zip(&plan.files) {
            if !record.files.contains(path) {
                record.files.push(path.clone());
            }
            if sys.read_opt(path)?.as_deref() != Some(content.as_bytes()) {
                sys.write_file(path, content.as_bytes(), 0o644)?;
                changed = true;
            }
        }
        let stale: Vec<String> = record.files.iter().filter(|f| !paths.contains(f)).cloned().collect();
        if !stale.is_empty() {
            remove_units(ctx, &mut record.files, &stale)?;
        }
        if changed {
            systemctl(sys, &["daemon-reload"])?;
            ctx.changes.push(format!("wrote the units of task \"{}\" ({base})", def.name));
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
            ctx.changes.push(format!("started task \"{}\" (registration trigger)", def.name));
        }
        if def.immediate && def.enabled {
            let stamp = if item.changed.trim().is_empty() { "-".to_owned() } else { item.changed.trim().to_owned() };
            if record.ran.as_deref() != Some(stamp.as_str()) {
                start_service(sys, &base, 0)?;
                record.ran = Some(stamp);
                ctx.changes.push(format!("started immediate task \"{}\"", def.name));
            }
        }
        Ok(None)
    }

    fn revert(&mut self, ctx: &mut CseCtx, _key: &str, record: &Record) -> Result<Option<String>> {
        if !record.files.is_empty() {
            if !ctx.sys.have("systemctl") {
                bail!("systemctl is not installed");
            }
            let mut files = record.files.clone();
            remove_units(ctx, &mut files, &record.files)?;
        }
        Ok(None)
    }
}

/// An item lgp does not apply (`why`). Its earlier version must not keep running:
/// the timers of its recorded units are stopped and disabled (they are written
/// and enabled again once lgp can apply the item, and removed with it).
fn refuse(ctx: &mut CseCtx, record: &Record, why: String) -> Result<Option<String>> {
    let sys = ctx.sys;
    let mut stopped = false;
    for f in &record.files {
        let unit = f.rsplit('/').next().unwrap_or(f);
        if unit.ends_with(".timer") && sys.exists(f) && (is_enabled(sys, unit) || is_active(sys, unit)) {
            systemctl(sys, &["disable", "--now", unit])?;
            ctx.changes.push(format!("stopped {unit}"));
            stopped = true;
        }
    }
    Ok(Some(if stopped { format!("{why}; the task's earlier schedule is stopped") } else { why }))
}

impl Tasks {
    /// The units for a task. `Ok(Err(why))`: the task is not applied.
    fn plan(&self, ctx: &mut CseCtx, def: &TaskDef, base: &str, gpo: &str, label: &str) -> Result<std::result::Result<Plan, String>> {
        let vars = variables(ctx, Scope::Machine);
        let account = match &def.run_as {
            RunAs::System => Account::Root,
            RunAs::Service => Account::Dynamic,
            RunAs::User(u) => {
                let name = match vars.expand_strict(u) {
                    Ok(n) => n,
                    Err(v) => return Ok(Err(format!("the task runs as \"{u}\", and lgp does not know %{v}% in a computer task"))),
                };
                let found = match resolve_user(ctx, &name)? {
                    Ok(f) => f,
                    Err(why) => return Ok(Err(why)),
                };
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
        let mut skipped = def.unsupported_actions.clone();
        for exec in &def.actions {
            match command(&vars, exec) {
                Ok(argv) => {
                    if working_dir.is_none() && !exec.working_dir.trim().is_empty() {
                        let wd = vars.expand_known(exec.working_dir.trim());
                        match linux_path(wd.trim_matches('"')) {
                            Some(p) => working_dir = Some(p),
                            None => ctx.warnings.push(format!("{label}: the start folder \"{}\" has no Linux counterpart; ignored", exec.working_dir)),
                        }
                    }
                    commands.push(argv);
                }
                Err(why) => skipped.push(why),
            }
        }
        if commands.is_empty() {
            return Ok(Err(if skipped.is_empty() {
                "the task has no action lgp can run".into()
            } else {
                format!("no action lgp can run: {}", skipped.join("; "))
            }));
        }
        for why in &skipped {
            ctx.warnings.push(format!("{label}: {why}; the action is skipped"));
        }
        if account == Account::Root {
            for path in commands.iter().filter_map(|c| c.first()).chain(working_dir.as_ref()) {
                if let Err(why) = root_only(ctx.sys, path) {
                    return Ok(Err(format!("the task runs as root, and {why}: anyone who can change it could run code as root")));
                }
            }
        }

        let now = epoch(self.now);
        let mut on_calendar = Vec::new();
        let (mut random_delay, mut boot, mut on_register) = (0, None::<u64>, None::<u64>);
        let mut kept = Vec::new();
        for t in &def.triggers {
            if !t.once && t.end.is_some_and(|e| e <= self.now) {
                log::debug!("{label}: {} ended at {:?}", t.label, t.end);
                continue;
            }
            match &t.when {
                When::Calendar(specs) => {
                    on_calendar.extend(specs.iter().cloned());
                    random_delay = random_delay.max(t.random_delay);
                }
                When::Boot => boot = Some(boot.map_or(t.delay, |d| d.min(t.delay))),
                When::Registration => on_register = Some(on_register.map_or(t.delay, |d| d.min(t.delay))),
            }
            kept.push(t);
        }
        if !def.immediate && on_calendar.is_empty() && boot.is_none() && on_register.is_none() {
            return Ok(Err(if def.triggers.is_empty() {
                "no trigger lgp supports; the task is not applied".into()
            } else {
                "every trigger of the task has ended".into()
            }));
        }
        // Start and end dates: systemd timers have none, so the service checks them
        // (ExecCondition) when every trigger has one.
        let not_before = kept.iter().map(|t| t.start).collect::<Option<Vec<i64>>>().and_then(|s| s.into_iter().min()).filter(|s| *s > now);
        if not_before.is_none() {
            for t in kept.iter().filter(|t| !t.once && t.start.is_some_and(|s| s > now)) {
                ctx.warnings.push(format!(
                    "{label}: the start date of {} ({}) is not kept: another trigger of the task has none or has started, so it may fire before",
                    t.label,
                    date_text(t.start.unwrap_or_default())
                ));
            }
        }
        let not_after = kept.iter().map(|t| t.end_at).collect::<Option<Vec<i64>>>().and_then(|e| e.into_iter().max());
        if not_after.is_none() {
            for t in kept.iter().filter(|t| !t.once && t.end_at.is_some()) {
                ctx.warnings
                    .push(format!("{label}: the end date of {} is not kept: another trigger of the task has none, so it keeps firing after it", t.label));
            }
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
            not_before: if def.immediate { None } else { not_before },
            not_after: if def.immediate { None } else { not_after },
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

/// A local time as Unix seconds.
fn epoch(t: NaiveDateTime) -> i64 {
    chrono::Local.from_local_datetime(&t).earliest().map_or_else(|| t.and_utc().timestamp(), |d| d.timestamp())
}

fn date_text(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0).map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string()).unwrap_or_default()
}

/// The argv of an Exec action: its command as a Linux path, then its arguments
/// split the way Windows splits them. Variables lgp knows are replaced.
fn command(vars: &Vars, exec: &model::Exec) -> std::result::Result<Vec<String>, String> {
    let raw = exec.command.trim();
    let raw = raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(raw);
    if raw.is_empty() {
        return Err("the action has no program".into());
    }
    let cmd = vars.expand_strict(raw).map_err(|v| format!("the program \"{raw}\" uses %{v}%, which lgp does not know in a computer task"))?;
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
        format!("the program \"{raw}\" is not a Linux program (an absolute Linux path, or a Windows path without a drive letter to a .sh file or a file without an extension)")
    })?;
    let mut argv = vec![path];
    argv.extend(split_windows_args(&vars.expand_known(&exec.arguments)));
    Ok(argv)
}

/// For a task that runs as root: `path`, every folder above it, and where its
/// symbolic links lead, must belong to root and be writable by no one else
/// (group write only for group root). A part that does not exist yet is fine
/// below such a folder: only root can create it.
fn root_only(sys: &Sys, path: &str) -> std::result::Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path, PathBuf};
    let (uid, gid) = if sys.is_real_root() {
        (0, 0)
    } else {
        // SAFETY: geteuid/getegid cannot fail. A test root belongs to the test's user.
        unsafe { (libc::geteuid(), libc::getegid()) }
    };
    // Every folder above `p` and `p` itself, without following links.
    let check = |p: &Path| -> std::result::Result<(), String> {
        for a in p.ancestors() {
            let shown = a.display();
            match std::fs::symlink_metadata(sys.path(a)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{shown} cannot be checked ({e})")),
                Ok(m) if m.uid() != uid => return Err(format!("{shown} belongs to uid {}, not root", m.uid())),
                Ok(m) if !m.file_type().is_symlink() && (m.mode() & 0o002 != 0 || (m.mode() & 0o020 != 0 && m.gid() != gid)) => {
                    return Err(format!("{shown} is writable by users other than root"));
                }
                Ok(_) => {}
            }
        }
        Ok(())
    };
    // Follow the links (inside the system root), checking each link's place and
    // where the last one leads.
    let mut out = PathBuf::from("/");
    let mut todo: Vec<std::ffi::OsString> =
        Path::new(path).components().filter(|c| matches!(c, Component::Normal(_))).map(|c| c.as_os_str().to_owned()).rev().collect();
    let mut hops = 0;
    while let Some(part) = todo.pop() {
        if part == ".." {
            out.pop();
            continue;
        }
        if part == "." {
            continue;
        }
        let next = out.join(&part);
        match std::fs::symlink_metadata(sys.path(&next)) {
            Ok(m) if m.file_type().is_symlink() => {
                check(&next)?;
                hops += 1;
                if hops > 40 {
                    return Err(format!("{path} has too many symbolic links"));
                }
                let target = std::fs::read_link(sys.path(&next)).map_err(|e| format!("{} cannot be checked ({e})", next.display()))?;
                if target.is_absolute() {
                    out = PathBuf::from("/");
                }
                for c in target.components().rev() {
                    match c {
                        Component::Normal(n) => todo.push(n.to_owned()),
                        Component::ParentDir => todo.push("..".into()),
                        _ => {}
                    }
                }
            }
            _ => out = next,
        }
    }
    check(&out)
}

/// The NSS name of the account a task runs as. A local account (`.\name`,
/// `<computer>\name`) comes from `/etc/passwd` only; a domain account
/// (`CORP\name`) is never matched to a local account of the same name.
/// `Ok(Err(why))`: not found or refused.
fn resolve_user(ctx: &CseCtx, name: &str) -> Result<std::result::Result<String, String>> {
    let computer = variables(ctx, Scope::Machine).get("ComputerName").unwrap_or_default();
    let (domain, sam) = match name.rsplit_once('\\') {
        Some((d, s)) => (Some(d), s),
        None => (None, name),
    };
    let passwd = ctx.sys.read_string_opt("/etc/passwd")?.unwrap_or_default();
    let local_names: Vec<&str> = passwd.lines().filter_map(|l| l.split(':').next()).filter(|n| !n.is_empty()).collect();
    let writable = |found: &str| found.chars().all(|c| c.is_ascii_alphanumeric() || "._@-$".contains(c));
    if domain.is_some_and(|d| d == "." || d.eq_ignore_ascii_case(&computer)) {
        // Exactly, else the one name that matches without case (Windows names have none).
        let found = local_names.iter().find(|n| **n == sam).or_else(|| {
            let v: Vec<&&str> = local_names.iter().filter(|n| n.eq_ignore_ascii_case(sam)).collect();
            (v.len() == 1).then(|| v[0])
        });
        return Ok(match found {
            Some(f) if writable(f) => Ok((*f).to_owned()),
            Some(f) => Err(format!("cannot run as {name}: the account name \"{f}\" cannot be written to a unit")),
            None => Err(format!("cannot run as {name}: this computer has no local account \"{sam}\" (/etc/passwd)")),
        });
    }
    let mut candidates = vec![if domain.is_none() { sam.to_owned() } else { name.to_owned() }];
    if let (Some(_), Some(cfg)) = (domain, ctx.cfg) {
        candidates.push(format!("{sam}@{}", cfg.domain));
    }
    for c in candidates {
        let Some(found) = nss_name(ctx.sys, "passwd", &c) else { continue };
        if domain.is_some() && local_names.contains(&found.as_str()) {
            return Ok(Err(format!("cannot run as {name}: NSS returns the local account \"{found}\" for it, not the domain one")));
        }
        if found == "root" && domain.is_some() {
            return Ok(Err(format!("cannot run as {name}: NSS returns root")));
        }
        if !writable(&found) {
            return Ok(Err(format!("cannot run as {name}: the account name \"{found}\" cannot be written to a unit")));
        }
        return Ok(Ok(found));
    }
    Ok(Err(format!("cannot run as {name}: not found by NSS (getent passwd)")))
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

/// Removes the units `which` (timers disabled and stopped first; a running
/// service finishes its run), then reloads systemd. Each leaves `recorded` only
/// once it is gone; the first failure stops there.
fn remove_units(ctx: &mut CseCtx, recorded: &mut Vec<String>, which: &[String]) -> Result<()> {
    remove_files(ctx.sys, recorded, which, &mut ctx.changes)
}

fn remove_files(sys: &Sys, recorded: &mut Vec<String>, which: &[String], changes: &mut Vec<String>) -> Result<()> {
    let mut removed = false;
    let mut result = Ok(());
    for f in which {
        let step = || -> Result<bool> {
            let unit = f.rsplit('/').next().unwrap_or(f);
            if unit.ends_with(".timer") && sys.exists(f) {
                stop_timer(sys, unit)?;
            }
            if sys.exists(f) {
                sys.remove_file(f)?;
                return Ok(true);
            }
            Ok(false)
        };
        match step() {
            Ok(gone) => {
                if gone {
                    changes.push(format!("removed {f}"));
                    removed = true;
                }
                recorded.retain(|r| r != f);
            }
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    if removed {
        let reload = systemctl(sys, &["daemon-reload"]);
        if result.is_ok() {
            result = reload;
        }
    }
    result
}

/// Delete: removes the lgp units of every task called `name` (case-insensitive,
/// as Task Scheduler names are).
fn delete_named(ctx: &mut CseCtx, name: &str) -> Result<()> {
    for base in lgp_units(ctx.sys).into_iter().filter(|(_, task)| task.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(name))).map(|(b, _)| b) {
        let files: Vec<String> = [".service", ".timer", "-boot.timer"].iter().map(|s| format!("{UNIT_DIR}/{base}{s}")).collect();
        let mut scratch = files.clone();
        remove_units(ctx, &mut scratch, &files)?;
    }
    Ok(())
}

/// The lgp task units in [`UNIT_DIR`]: (base, task name from the header).
fn lgp_units(sys: &Sys) -> Vec<(String, Option<String>)> {
    let Ok(entries) = std::fs::read_dir(sys.path(UNIT_DIR)) else { return Vec::new() };
    let mut v: Vec<(String, Option<String>)> = entries
        .flatten()
        .filter_map(|e| {
            let file = e.file_name().to_string_lossy().into_owned();
            let base = file.strip_prefix("lgp-task-").and_then(|b| b.strip_suffix(".service"))?;
            let text = std::fs::read_to_string(e.path()).unwrap_or_default();
            Some((format!("lgp-task-{base}"), text.lines().find_map(|l| l.strip_prefix("# Task: ")).map(str::to_owned)))
        })
        .collect();
    v.sort();
    v
}

/// `lgp leave`: removes every lgp task unit, whatever item made it (tattooed
/// ones included), and stops pending registration starts. Returns what it did.
pub fn remove_all(sys: &Sys) -> Result<Vec<String>> {
    let Ok(entries) = std::fs::read_dir(sys.path(UNIT_DIR)) else { return Ok(Vec::new()) };
    let mut files: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|f| f.starts_with("lgp-task-") && (f.ends_with(".service") || f.ends_with(".timer")))
        .map(|f| format!("{UNIT_DIR}/{f}"))
        .collect();
    // Timers first, so nothing starts a service that is going.
    files.sort_by_key(|f| (!f.ends_with(".timer"), f.clone()));
    let mut changes = Vec::new();
    if files.is_empty() {
        return Ok(changes);
    }
    if sys.have("systemctl") {
        let _ = sys.exec(Cmd::new("systemctl").args(["stop", "lgp-task-*-registered.timer"]).timeout_secs(60));
        let mut scratch = files.clone();
        remove_files(sys, &mut scratch, &files, &mut changes)?;
    } else {
        for f in &files {
            sys.remove_file(f)?;
            changes.push(format!("removed {f}"));
        }
    }
    Ok(changes)
}

/// Checks the units with `systemd-analyze verify` (in a scratch folder) when it
/// is installed. `Ok(Err(why))`: systemd rejects them; `Ok(Ok(Some(warning)))`:
/// only the program is missing (it may be installed later).
fn verify(sys: &Sys, base: &str, files: &[(String, String)]) -> Result<std::result::Result<Option<String>, String>> {
    if sys.dry_run || !sys.have("systemd-analyze") {
        return Ok(Ok(None));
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
        return Ok(Ok(None));
    }
    let lines: Vec<String> = out.stderr.lines().chain(out.stdout.lines()).map(str::trim).filter(|l| !l.is_empty()).map(str::to_owned).collect();
    let (missing, other): (Vec<String>, Vec<String>) =
        lines.into_iter().partition(|l| l.contains("is not executable") || l.contains("No such file or directory"));
    if other.is_empty() && !missing.is_empty() {
        return Ok(Ok(Some(format!("the program does not exist (yet): {}", missing.join("; ")))));
    }
    Ok(Err(format!("systemd-analyze verify rejects the units: {}", if other.is_empty() { out.error_text() } else { other.join("; ") })))
}

#[cfg(test)]
mod tests;
