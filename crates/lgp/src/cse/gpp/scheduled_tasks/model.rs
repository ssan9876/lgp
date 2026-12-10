//! Scheduled task items as lgp reads them: Task Scheduler 2.0 XML embedded in
//! `<TaskV2>` and `<ImmediateTaskV2>` (`Properties/Task`), and the legacy
//! Windows XP format of `<Task>` and `<ImmediateTask>` (attributes of
//! `Properties`, triggers in `Properties/Triggers/Trigger`). Nothing here does
//! I/O: [`parse`] turns an item into a [`TaskDef`], with a warning for each part
//! lgp does not support.

use chrono::{DateTime, Local, NaiveDate, NaiveDateTime, TimeZone};
use lgp_core::gpp::{is_true, Element, Item};

/// Who the task runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunAs {
    /// SYSTEM (S-1-5-18): root.
    System,
    /// LOCAL SERVICE or NETWORK SERVICE: a systemd DynamicUser.
    Service,
    /// A domain or local user, as the item names it.
    User(String),
}

/// An Exec action, as written in the item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exec {
    pub command: String,
    pub arguments: String,
    pub working_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum When {
    /// systemd calendar events (`OnCalendar=`), one trigger.
    Calendar(Vec<String>),
    /// At boot (`OnBootSec=`).
    Boot,
    /// When the task is created or changed.
    Registration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger {
    pub when: When,
    /// Seconds after boot or registration.
    pub delay: u64,
    /// RandomDelay, seconds.
    pub random_delay: u64,
    /// The last moment the trigger fires (EndBoundary, or a one-time trigger's
    /// start), local time.
    pub end: Option<NaiveDateTime>,
    /// The trigger fires once (TimeTrigger, legacy ONCE).
    pub once: bool,
    /// What the trigger is, for messages.
    pub label: String,
    /// StartBoundary (legacy: the begin date and start time), Unix seconds: the
    /// trigger does not fire before it.
    pub start: Option<i64>,
    /// EndBoundary (legacy: the end date), Unix seconds; a one-time trigger's moment.
    pub end_at: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDef {
    /// The task's name (Task Scheduler's, not necessarily the item's).
    pub name: String,
    pub immediate: bool,
    pub enabled: bool,
    pub run_as: RunAs,
    /// Principal LogonType (Password, S4U, InteractiveToken, ...).
    pub logon_type: String,
    pub triggers: Vec<Trigger>,
    pub actions: Vec<Exec>,
    /// ExecutionTimeLimit in seconds; `None`: no limit.
    pub time_limit: Option<u64>,
    /// DeleteExpiredTaskAfter in seconds.
    pub delete_expired_after: Option<u64>,
    pub start_when_available: bool,
    pub allow_start_on_demand: bool,
    /// Unsupported triggers and settings: one warning each.
    pub warnings: Vec<String>,
    /// Actions that are not "Start a program", one line each.
    pub unsupported_actions: Vec<String>,
    /// Settings with no Linux meaning, ignored (debug log).
    pub ignored: Vec<String>,
}

impl TaskDef {
    /// Whether the task has expired and Task Scheduler would delete it: it has
    /// DeleteExpiredTaskAfter and every trigger has ended that long ago.
    pub fn expired(&self, now: NaiveDateTime) -> bool {
        let Some(after) = self.delete_expired_after else { return false };
        !self.triggers.is_empty()
            && self.triggers.iter().all(|t| {
                t.end.is_some_and(|end| {
                    chrono::TimeDelta::try_seconds(i64::try_from(after).unwrap_or(i64::MAX)).and_then(|d| end.checked_add_signed(d)).is_some_and(|e| e <= now)
                })
            })
    }
}

const TIME_LIMIT_DEFAULT: u64 = 72 * 3600;

/// Reads a scheduled task item. `Err`: the item cannot be a task at all.
pub fn parse(item: &Item) -> Result<TaskDef, String> {
    let name = if item.prop("name").trim().is_empty() { item.name.trim() } else { item.prop("name").trim() }.to_owned();
    if name.is_empty() {
        return Err("the task has no name".into());
    }
    if name.chars().any(char::is_control) {
        return Err("the task name contains a line break or another control character".into());
    }
    let mut def = match item.tag.as_str() {
        "TaskV2" | "ImmediateTaskV2" => {
            let task = item.properties.child("Task").ok_or("the item has no Task Scheduler XML (Properties/Task)")?;
            v2(item, task, item.tag == "ImmediateTaskV2")?
        }
        "Task" | "ImmediateTask" => legacy(item, item.tag == "ImmediateTask")?,
        other => return Err(format!("{other} is not a scheduled task type lgp knows")),
    };
    def.name = name;
    if !item.prop("cpassword").is_empty() {
        def.warnings.push("the password in the GPO is ignored (MS14-025: anyone can read it)".into());
    }
    Ok(def)
}

fn text<'a>(el: &'a Element, name: &str) -> Option<&'a str> {
    el.child(name).map(|c| c.text.trim())
}

fn bool_text(el: &Element, name: &str, default: bool) -> bool {
    text(el, name).map_or(default, is_true)
}

/// `SYSTEM`, `NT AUTHORITY\System`, `S-1-5-18`, ... -> [`RunAs`].
pub fn run_as(user: &str) -> RunAs {
    let u = user.trim().to_ascii_uppercase();
    let bare = u.strip_prefix("NT AUTHORITY\\").unwrap_or(&u);
    match bare {
        "" | "S-1-5-18" | "SYSTEM" | "LOCALSYSTEM" | "LOCAL SYSTEM" => RunAs::System,
        "S-1-5-19" | "S-1-5-20" | "LOCAL SERVICE" | "LOCALSERVICE" | "NETWORK SERVICE" | "NETWORKSERVICE" => RunAs::Service,
        _ => RunAs::User(user.trim().to_owned()),
    }
}

fn v2(item: &Item, task: &Element, immediate: bool) -> Result<TaskDef, String> {
    let mut warnings = Vec::new();
    let mut ignored = Vec::new();

    // The principal the actions run as (Actions Context="Author"), else the first one.
    let context = task.child("Actions").and_then(|a| a.attr("Context"));
    let principals: Vec<&Element> = task.child("Principals").map(|p| p.children_named("Principal").collect()).unwrap_or_default();
    let principal = principals.iter().find(|p| context.is_some_and(|c| p.attr("id") == Some(c))).or(principals.first()).copied();
    let user = principal.and_then(|p| text(p, "UserId")).filter(|u| !u.is_empty()).unwrap_or(item.prop("runAs").trim());
    if let Some(group) = principal.and_then(|p| text(p, "GroupId")).filter(|g| !g.is_empty()) {
        if user.is_empty() {
            return Err(format!("the task runs for the members of group \"{group}\", which lgp does not support"));
        }
    }
    let logon_type = principal.and_then(|p| text(p, "LogonType")).filter(|l| !l.is_empty()).unwrap_or(item.prop("logonType").trim()).to_owned();
    if let Some(level) = principal.and_then(|p| text(p, "RunLevel")) {
        ignored.push(format!("RunLevel {level}"));
    }

    let empty = Element::default();
    let settings = task.child("Settings").unwrap_or(&empty);
    let duration = |name: &str| text(settings, name).map(|d| parse_duration(d).ok_or_else(|| format!("{name} {d:?} is not an ISO 8601 duration")));
    let time_limit = match duration("ExecutionTimeLimit") {
        None => Some(TIME_LIMIT_DEFAULT),
        Some(Ok(0)) => None,
        Some(Ok(s)) => Some(s),
        Some(Err(e)) => return Err(e),
    };
    let delete_expired_after = duration("DeleteExpiredTaskAfter").transpose()?;
    match text(settings, "MultipleInstancesPolicy").unwrap_or("IgnoreNew") {
        "IgnoreNew" | "" => {}
        other => warnings.push(format!("MultipleInstancesPolicy {other} is not supported: a new run is skipped while one is running (IgnoreNew)")),
    }
    const HANDLED: &[&str] =
        &["Enabled", "ExecutionTimeLimit", "DeleteExpiredTaskAfter", "StartWhenAvailable", "MultipleInstancesPolicy", "AllowStartOnDemand"];
    ignored.extend(settings.children.iter().filter(|c| !HANDLED.contains(&c.name.as_str())).map(|c| format!("setting {}", c.name)));

    let mut triggers = Vec::new();
    if !immediate {
        for t in task.child("Triggers").map(|t| t.children.as_slice()).unwrap_or_default() {
            if !bool_text(t, "Enabled", true) {
                ignored.push(format!("disabled {}", t.name));
                continue;
            }
            match v2_trigger(t) {
                Ok(Some((tr, note))) => {
                    if t.child("Repetition").is_some_and(|r| text(r, "Interval").is_some_and(|i| !i.is_empty())) {
                        warnings.push(format!("the repetition of {} is not supported: it runs once each time it fires", tr.label));
                    }
                    warnings.extend(note);
                    triggers.push(tr);
                }
                Ok(None) => {}
                Err(w) => warnings.push(w),
            }
        }
    }

    let mut actions = Vec::new();
    let mut unsupported_actions = Vec::new();
    for a in task.child("Actions").map(|a| a.children.as_slice()).unwrap_or_default() {
        match a.name.as_str() {
            "Exec" => actions.push(Exec {
                command: text(a, "Command").unwrap_or("").to_owned(),
                arguments: text(a, "Arguments").unwrap_or("").to_owned(),
                working_dir: text(a, "WorkingDirectory").unwrap_or("").to_owned(),
            }),
            other => unsupported_actions.push(format!("the {other} action is not supported (only Start a program)")),
        }
    }

    Ok(TaskDef {
        name: String::new(),
        immediate,
        enabled: bool_text(settings, "Enabled", true),
        run_as: run_as(user),
        logon_type,
        triggers,
        actions,
        time_limit,
        delete_expired_after,
        start_when_available: bool_text(settings, "StartWhenAvailable", false),
        allow_start_on_demand: bool_text(settings, "AllowStartOnDemand", true),
        warnings,
        unsupported_actions,
        ignored,
    })
}

/// `Ok(None)`: nothing to do (a disabled trigger); `Err`: a warning. The
/// trigger comes with a warning of its own, if any.
fn v2_trigger(t: &Element) -> Result<Option<(Trigger, Option<String>)>, String> {
    let delay = |name: &str| text(t, name).and_then(parse_duration).unwrap_or(0);
    let end_b = text(t, "EndBoundary").and_then(Boundary::parse);
    let end = end_b.map(|b| b.local_end());
    let end_at = end_b.and_then(|b| b.epoch());
    let start_b = text(t, "StartBoundary").and_then(Boundary::parse);
    let random_delay = delay("RandomDelay");
    let start = || start_b.ok_or_else(|| format!("{} has no valid StartBoundary", t.name));
    let trigger = |when, label: &str, end| Trigger {
        when,
        delay: 0,
        random_delay,
        end,
        once: false,
        label: label.into(),
        start: start_b.and_then(|b| b.epoch()),
        end_at,
    };
    let mut note = None;
    let tr = match t.name.as_str() {
        "TimeTrigger" => {
            let s = start()?;
            Trigger { once: true, end: Some(s.local_end()), end_at: s.epoch(), ..trigger(When::Calendar(vec![s.once()]), "TimeTrigger (one time)", None) }
        }
        "CalendarTrigger" => {
            let s = start()?;
            let (time, warning) = s.recurring_time(t.child("ScheduleByDay").is_some());
            note = warning.map(|w| format!("CalendarTrigger: {w}"));
            let specs = if let Some(d) = t.child("ScheduleByDay") {
                let n = text(d, "DaysInterval").unwrap_or("1");
                if n != "1" {
                    return Err(format!("CalendarTrigger every {n} days is not supported (only every day)"));
                }
                vec![format!("*-*-* {time}")]
            } else if let Some(w) = t.child("ScheduleByWeek") {
                let n = text(w, "WeeksInterval").unwrap_or("1");
                if n != "1" {
                    return Err(format!("CalendarTrigger every {n} weeks is not supported (only every week)"));
                }
                let days = days_of_week(w.child("DaysOfWeek")).ok_or("weekly CalendarTrigger without days")?;
                vec![format!("{days} *-*-* {time}")]
            } else if let Some(m) = t.child("ScheduleByMonth") {
                let months = months(m.child("Months"));
                let (mut numbers, mut last) = (Vec::new(), false);
                for d in m.child("DaysOfMonth").map(|d| d.children_named("Day").collect::<Vec<_>>()).unwrap_or_default() {
                    match d.text.trim() {
                        l if l.eq_ignore_ascii_case("Last") => last = true,
                        n => match n.parse::<u8>() {
                            Ok(n @ 1..=31) => numbers.push(format!("{n:02}")),
                            _ => return Err(format!("monthly CalendarTrigger day {n:?} is not a day of the month")),
                        },
                    }
                }
                let mut specs = Vec::new();
                if !numbers.is_empty() {
                    specs.push(format!("*-{months}-{} {time}", numbers.join(",")));
                }
                if last {
                    specs.push(format!("*-{months}~01 {time}"));
                }
                if specs.is_empty() {
                    return Err("monthly CalendarTrigger without days".into());
                }
                specs
            } else if let Some(m) = t.child("ScheduleByMonthDayOfWeek") {
                let days = days_of_week(m.child("DaysOfWeek")).ok_or("monthly CalendarTrigger without days of the week")?;
                let months = months(m.child("Months"));
                let weeks: Vec<String> = m.child("Weeks").map(|w| w.children_named("Week").map(|x| x.text.trim().to_owned()).collect()).unwrap_or_default();
                week_specs(&days, &months, &weeks, &time)?
            } else {
                return Err("CalendarTrigger without a schedule".into());
            };
            trigger(When::Calendar(specs), "CalendarTrigger", end)
        }
        "BootTrigger" => Trigger { delay: delay("Delay"), random_delay: 0, ..trigger(When::Boot, "BootTrigger (at startup)", None) },
        "RegistrationTrigger" => Trigger { delay: delay("Delay"), random_delay: 0, ..trigger(When::Registration, "RegistrationTrigger", None) },
        "LogonTrigger" => return Err("LogonTrigger (at log on) is not supported for computer tasks; use a logon script".into()),
        other => return Err(format!("{other} is not supported")),
    };
    Ok(Some((tr, note)))
}

/// Day-of-week-in-month events: weeks `1`..`4` are days 1-7, 8-14, ...; `Last`
/// is the last seven days of the month.
fn week_specs(days: &str, months: &str, weeks: &[String], time: &str) -> Result<Vec<String>, String> {
    let mut ranges = Vec::new();
    let mut last = false;
    for w in weeks {
        match w.as_str() {
            l if l.eq_ignore_ascii_case("Last") => last = true,
            n => match n.parse::<u8>() {
                Ok(n @ 1..=4) => ranges.push(format!("{:02}..{:02}", (n - 1) * 7 + 1, n * 7)),
                _ => return Err(format!("monthly CalendarTrigger week {n:?} is not 1-4 or Last")),
            },
        }
    }
    let mut specs = Vec::new();
    if !ranges.is_empty() {
        specs.push(format!("{days} *-{months}-{} {time}", ranges.join(",")));
    }
    if last {
        specs.push(format!("{days} *-{months}~07/1 {time}"));
    }
    if specs.is_empty() {
        return Err("monthly CalendarTrigger without weeks".into());
    }
    Ok(specs)
}

const DAYS: [(&str, &str); 7] =
    [("Monday", "Mon"), ("Tuesday", "Tue"), ("Wednesday", "Wed"), ("Thursday", "Thu"), ("Friday", "Fri"), ("Saturday", "Sat"), ("Sunday", "Sun")];
const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/// `<DaysOfWeek><Monday/><Friday/></DaysOfWeek>` -> `Mon,Fri`.
fn days_of_week(el: Option<&Element>) -> Option<String> {
    let el = el?;
    let v: Vec<&str> = DAYS.iter().filter(|(long, _)| el.child(long).is_some()).map(|(_, short)| *short).collect();
    (!v.is_empty()).then(|| v.join(","))
}

/// `<Months><January/><July/></Months>` -> `01,07`; none or all -> `*`.
fn months(el: Option<&Element>) -> String {
    let picked: Vec<usize> = MONTHS.iter().enumerate().filter(|(_, m)| el.is_some_and(|e| e.child(m).is_some())).map(|(i, _)| i + 1).collect();
    month_list(&picked)
}

fn month_list(picked: &[usize]) -> String {
    if picked.is_empty() || picked.len() == 12 {
        "*".into()
    } else {
        picked.iter().map(|m| format!("{m:02}")).collect::<Vec<_>>().join(",")
    }
}

/// Time zones with a fixed offset that is not whole hours (no daylight saving
/// time), for "synchronized across time zones" triggers.
const FIXED_ZONES: &[(i64, &str)] = &[
    (12600, "Asia/Tehran"),
    (16200, "Asia/Kabul"),
    (19800, "Asia/Kolkata"),
    (20700, "Asia/Kathmandu"),
    (23400, "Asia/Yangon"),
    (31500, "Australia/Eucla"),
    (34200, "Australia/Darwin"),
    (-34200, "Pacific/Marquesas"),
];

/// A StartBoundary or EndBoundary: local time, or with a time zone when the
/// task is "synchronized across time zones".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boundary {
    /// The wall-clock time as written.
    pub local: NaiveDateTime,
    /// The same moment in UTC, when the boundary has a time zone.
    pub utc: Option<NaiveDateTime>,
}

impl Boundary {
    pub fn parse(s: &str) -> Option<Boundary> {
        let s = s.trim();
        if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
            return Some(Boundary { local: dt.naive_local(), utc: Some(dt.naive_utc()) });
        }
        NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|local| Boundary { local, utc: None })
    }

    /// `OnCalendar=` for exactly this moment.
    pub fn once(&self) -> String {
        match self.utc {
            Some(u) => format!("{} UTC", u.format("%Y-%m-%d %H:%M:%S")),
            None => self.local.format("%Y-%m-%d %H:%M:%S").to_string(),
        }
    }

    /// The time of day of a recurring trigger, as the end of an `OnCalendar=`
    /// event: the wall clock as written, with the time zone it was written in
    /// when the task is "synchronized across time zones" (`UTC`, `Etc/GMT+5`
    /// for UTC-05:00: a fixed offset, as Task Scheduler keeps it). `daily`: the
    /// schedule names no day, so a conversion to UTC may cross midnight. With a
    /// warning when the zone cannot be kept.
    pub fn recurring_time(&self, daily: bool) -> (String, Option<String>) {
        let t = self.local.format("%H:%M:%S").to_string();
        let (Some(u), Some(off)) = (self.utc, self.offset()) else { return (t, None) };
        if off == 0 {
            return (format!("{t} UTC"), None);
        }
        if off % 3600 == 0 && off.abs() <= 14 * 3600 {
            // POSIX zone names count the other way: UTC-05:00 is Etc/GMT+5.
            let h = off / 3600;
            return (format!("{t} Etc/GMT{}{}", if h > 0 { '-' } else { '+' }, h.abs()), None);
        }
        if let Some((_, zone)) = FIXED_ZONES.iter().find(|(o, _)| *o == off) {
            return (format!("{t} {zone}"), None);
        }
        if daily || u.date() == self.local.date() {
            return (format!("{} UTC", u.format("%H:%M:%S")), None);
        }
        (
            t.clone(),
            Some(format!("the time zone of its start ({}) cannot be kept for this schedule; it runs at {t} in this computer's time zone", self.offset_text())),
        )
    }

    /// The offset from UTC in seconds, when the boundary has one.
    fn offset(&self) -> Option<i64> {
        self.utc.map(|u| (self.local - u).num_seconds())
    }

    fn offset_text(&self) -> String {
        let off = self.offset().unwrap_or(0);
        format!("UTC{}{:02}:{:02}", if off < 0 { '-' } else { '+' }, off.abs() / 3600, off.abs() % 3600 / 60)
    }

    /// The moment, in Unix seconds (a local time in this computer's time zone).
    pub fn epoch(&self) -> Option<i64> {
        match self.utc {
            Some(u) => Some(u.and_utc().timestamp()),
            None => Local.from_local_datetime(&self.local).earliest().map(|d| d.timestamp()),
        }
    }

    /// The moment in this computer's local time.
    fn local_end(&self) -> NaiveDateTime {
        match self.utc {
            Some(u) => Local.from_utc_datetime(&u).naive_local(),
            None => self.local,
        }
    }
}

/// An ISO 8601 duration as Task Scheduler writes it (`PT72H`, `P1DT2H30M`,
/// `PT0S`), in seconds. Years and months count 365 and 30 days.
pub fn parse_duration(s: &str) -> Option<u64> {
    let s = s.trim();
    let body = s.strip_prefix('P')?;
    if body.is_empty() {
        return None;
    }
    let (date, time) = match body.split_once('T') {
        Some((d, t)) if !t.is_empty() => (d, t),
        Some(_) => return None,
        None => (body, ""),
    };
    let mut total = 0u64;
    for (part, units) in [(date, &[('Y', 365 * 86400), ('M', 30 * 86400), ('W', 7 * 86400), ('D', 86400)][..]), (time, &[('H', 3600), ('M', 60), ('S', 1)][..])]
    {
        let mut rest = part;
        let mut next = 0;
        while !rest.is_empty() {
            let n = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
            let (num, unit) = (&rest[..n], rest[n..].chars().next()?);
            let i = units.iter().skip(next).position(|(u, _)| *u == unit)? + next;
            let value: f64 = num.parse().ok()?;
            total = total.checked_add((value * units[i].1 as f64) as u64)?;
            next = i + 1;
            rest = &rest[n + 1..];
        }
    }
    Some(total)
}

fn legacy(item: &Item, immediate: bool) -> Result<TaskDef, String> {
    let p = &item.properties;
    let mut warnings = Vec::new();
    let mut ignored = Vec::new();
    let user = item.prop("runAs").trim().to_owned();
    let run_as = run_as(&user);
    let ms = |name: &str| item.prop(name).trim().parse::<u64>().ok();
    let time_limit = match ms("maxRunTime") {
        Some(0) => None,
        Some(ms) => Some(ms.div_ceil(1000)),
        None => Some(TIME_LIMIT_DEFAULT),
    };
    for (attr, what) in [
        ("startOnlyIfIdle", "start only if idle"),
        ("noStartIfOnBatteries", "battery settings"),
        ("stopIfGoingOnBatteries", "battery settings"),
        ("systemRequired", "wake the computer"),
    ] {
        if item.prop_bool(attr) {
            ignored.push(what.to_owned());
        }
    }
    let mut triggers = Vec::new();
    if !immediate {
        for t in p.child("Triggers").map(|t| t.children_named("Trigger").collect::<Vec<_>>()).unwrap_or_default() {
            match legacy_trigger(t) {
                Ok(tr) => {
                    if is_true(t.attr("repeatTask").unwrap_or("")) {
                        warnings.push(format!("the repetition of {} is not supported: it runs once each time it fires", tr.label));
                    }
                    triggers.push(tr);
                }
                Err(w) => warnings.push(w),
            }
        }
    }
    let logon_type = if matches!(run_as, RunAs::User(_)) { "Password" } else { "" }.to_owned();
    Ok(TaskDef {
        name: String::new(),
        immediate,
        enabled: item.prop("enabled").trim() != "0",
        run_as,
        logon_type,
        triggers,
        actions: vec![Exec {
            command: item.prop("appName").trim().to_owned(),
            arguments: item.prop("args").trim().to_owned(),
            working_dir: item.prop("startIn").trim().to_owned(),
        }],
        time_limit,
        delete_expired_after: item.prop_bool("deleteWhenDone").then_some(0),
        start_when_available: false,
        allow_start_on_demand: true,
        warnings,
        unsupported_actions: Vec::new(),
        ignored,
    })
}

/// A legacy `<Trigger type="DAILY" startHour="2" startMinutes="0" beginYear=...>`.
fn legacy_trigger(t: &Element) -> Result<Trigger, String> {
    let a = |name: &str| t.attr(name).unwrap_or("").trim();
    let num = |name: &str| a(name).parse::<u32>().ok();
    let kind = a("type").to_ascii_uppercase();
    let date = |y: &str, m: &str, d: &str| -> Option<NaiveDate> { NaiveDate::from_ymd_opt(num(y)? as i32, num(m)?, num(d)?) };
    let (hour, minute) = (num("startHour").unwrap_or(0), num("startMinutes").unwrap_or(0));
    if hour > 23 || minute > 59 {
        return Err(format!("legacy {kind} trigger at {hour}:{minute:02} is not a time of day"));
    }
    let time = format!("{hour:02}:{minute:02}:00");
    let end = if is_true(a("hasEndDate")) { date("endYear", "endMonth", "endDay").and_then(|d| d.and_hms_opt(23, 59, 59)) } else { None };
    let epoch = |t: NaiveDateTime| Local.from_local_datetime(&t).earliest().map(|d| d.timestamp());
    // The begin date (at the start time): the trigger does not fire before it.
    let start = date("beginYear", "beginMonth", "beginDay").and_then(|d| d.and_hms_opt(hour, minute, 0)).and_then(epoch);
    let end_at = end.and_then(epoch);
    let calendar = |specs: Vec<String>, label: &str| Trigger {
        when: When::Calendar(specs),
        delay: 0,
        random_delay: 0,
        end,
        once: false,
        label: label.into(),
        start,
        end_at,
    };
    let interval = a("interval");
    match kind.as_str() {
        "ONCE" => {
            let d = date("beginYear", "beginMonth", "beginDay").ok_or("legacy ONCE trigger without a valid start date")?;
            let at = d.and_hms_opt(hour, minute, 0).ok_or("legacy ONCE trigger without a valid time")?;
            Ok(Trigger { once: true, end: Some(at), end_at: epoch(at), ..calendar(vec![at.format("%Y-%m-%d %H:%M:%S").to_string()], "ONCE trigger") })
        }
        "DAILY" if interval.is_empty() || interval == "1" => Ok(calendar(vec![format!("*-*-* {time}")], "DAILY trigger")),
        "DAILY" => Err(format!("legacy DAILY trigger every {interval} days is not supported (only every day)")),
        "WEEKLY" if interval.is_empty() || interval == "1" => {
            let days = legacy_days_of_week(num("days").unwrap_or(0)).ok_or("legacy WEEKLY trigger without days")?;
            Ok(calendar(vec![format!("{days} *-*-* {time}")], "WEEKLY trigger"))
        }
        "WEEKLY" => Err(format!("legacy WEEKLY trigger every {interval} weeks is not supported (only every week)")),
        "MONTHLY" => {
            let mask = num("months").unwrap_or(0);
            let months = month_list(&(0..12usize).filter(|i| mask & (1 << i) != 0).map(|i| i + 1).collect::<Vec<_>>());
            let days = num("days").unwrap_or(0);
            if !a("week").is_empty() {
                // Day of the week in the month: week 1-4, or 5 / LAST.
                let dow = legacy_days_of_week(days).ok_or("legacy MONTHLY trigger without days of the week")?;
                let week = match a("week").to_ascii_uppercase().as_str() {
                    "FIRST" => "1".to_owned(),
                    "SECOND" => "2".to_owned(),
                    "THIRD" => "3".to_owned(),
                    "FOURTH" => "4".to_owned(),
                    "LAST" | "5" => "Last".to_owned(),
                    other => other.to_owned(),
                };
                return Ok(calendar(week_specs(&dow, &months, &[week], &time)?, "MONTHLY trigger"));
            }
            let numbers: Vec<String> = (0..31).filter(|i| days & (1 << i) != 0).map(|i| format!("{:02}", i + 1)).collect();
            if numbers.is_empty() {
                return Err("legacy MONTHLY trigger without days".into());
            }
            Ok(calendar(vec![format!("*-{months}-{} {time}", numbers.join(","))], "MONTHLY trigger"))
        }
        "STARTUP" => Ok(Trigger { when: When::Boot, delay: 0, random_delay: 0, once: false, label: "STARTUP trigger".into(), ..calendar(Vec::new(), "") }),
        "LOGON" => Err("legacy LOGON trigger (at log on) is not supported for computer tasks; use a logon script".into()),
        "IDLE" => Err("legacy IDLE trigger is not supported".into()),
        other => Err(format!("legacy trigger type {other:?} is not supported")),
    }
}

/// Task Scheduler 1.0 days of the week: Sunday = 1, Monday = 2, ... Saturday = 64.
fn legacy_days_of_week(mask: u32) -> Option<String> {
    let order = [(2, "Mon"), (4, "Tue"), (8, "Wed"), (16, "Thu"), (32, "Fri"), (64, "Sat"), (1, "Sun")];
    let v: Vec<&str> = order.iter().filter(|(b, _)| mask & b != 0).map(|(_, d)| *d).collect();
    (!v.is_empty()).then(|| v.join(","))
}

/// Splits a command line's arguments the way Windows programs do
/// (CommandLineToArgvW / the Microsoft C runtime): spaces and tabs separate
/// arguments outside double quotes; `2n` backslashes before a quote are `n`
/// backslashes and the quote toggles quoting, `2n+1` are `n` and a literal
/// quote; other backslashes are literal; `""` inside quotes is a literal quote.
pub fn split_windows_args(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut args = Vec::new();
    let mut cur = String::new();
    let (mut in_arg, mut quoted) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            ' ' | '\t' if !quoted => {
                if in_arg {
                    args.push(std::mem::take(&mut cur));
                    in_arg = false;
                }
                i += 1;
            }
            '\\' => {
                let start = i;
                while i < chars.len() && chars[i] == '\\' {
                    i += 1;
                }
                let n = i - start;
                if i < chars.len() && chars[i] == '"' {
                    cur.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        cur.push('"');
                        i += 1;
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', n));
                }
                in_arg = true;
            }
            '"' => {
                in_arg = true;
                if quoted && chars.get(i + 1) == Some(&'"') {
                    cur.push('"');
                    i += 2;
                } else {
                    quoted = !quoted;
                    i += 1;
                }
            }
            c => {
                cur.push(c);
                in_arg = true;
                i += 1;
            }
        }
    }
    if in_arg {
        args.push(cur);
    }
    args
}
