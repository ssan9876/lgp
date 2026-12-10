//! systemd units for a scheduled task, written so that nothing from the GPO can
//! change their meaning: every value has `%` specifiers escaped (`%%`), line
//! breaks and other control characters are refused, and each ExecStart
//! argument is double-quoted with `\`, `"`, `$` and `%` escaped as systemd's
//! command line syntax requires. Arguments are an argv, never a shell line.

use crate::cse::header;

/// The account the service runs as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Account {
    Root,
    /// `DynamicUser=yes` (LOCAL SERVICE, NETWORK SERVICE).
    Dynamic,
    /// `User=` (the NSS name).
    Named(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub task: String,
    pub gpo: String,
    /// One argv per Exec action.
    pub commands: Vec<Vec<String>>,
    pub working_dir: Option<String>,
    pub account: Account,
    pub time_limit: Option<u64>,
    /// AllowStartOnDemand false: `RefuseManualStart=yes`.
    pub refuse_manual_start: bool,
    /// Runs only from then on (StartBoundary), Unix seconds.
    pub not_before: Option<i64>,
    /// Runs only until then (EndBoundary), Unix seconds.
    pub not_after: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimerSpec {
    pub on_calendar: Vec<String>,
    pub random_delay: u64,
    /// StartWhenAvailable: run a missed event at the next boot.
    pub persistent: bool,
}

/// `lgp-task-<name>-<hash>`: the task name in lower case with every run of
/// other characters a `-` (at most 40), and 8 hex digits of a hash of the name
/// in lower case. Task Scheduler keys tasks by name (case-insensitive), so the
/// units of a task stay the same whichever GPO's item wins.
pub fn unit_base(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            s.push(c.to_ascii_lowercase());
        } else if !s.is_empty() && !s.ends_with('-') {
            s.push('-');
        }
    }
    let mut s: String = s.chars().take(40).collect();
    while s.ends_with('-') {
        s.pop();
    }
    if s.is_empty() {
        s = "task".into();
    }
    // FNV-1a: stable across versions, unlike std's hasher.
    let h = name.trim().to_lowercase().bytes().fold(0x811c_9dc5u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
    format!("lgp-task-{s}-{h:08x}")
}

fn check(s: &str, what: &str) -> Result<(), String> {
    if s.chars().any(char::is_control) {
        return Err(format!("{what} {s:?} contains a line break or another control character"));
    }
    Ok(())
}

/// A plain setting value: specifiers escaped, no control characters, no trailing
/// backslash (it would continue the line).
pub fn value(s: &str, what: &str) -> Result<String, String> {
    check(s, what)?;
    if s.ends_with('\\') {
        return Err(format!("{what} \"{s}\" ends with a backslash"));
    }
    Ok(s.replace('%', "%%"))
}

/// One ExecStart argument, double-quoted.
pub fn quote_arg(s: &str) -> Result<String, String> {
    check(s, "the argument")?;
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '%' => out.push_str("%%"),
            '$' => out.push_str("$$"),
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

/// The program: an absolute path, written as it is when it needs no quoting.
/// systemd does not expand `$` in the program path, so a `$` is refused.
fn program(path: &str) -> Result<String, String> {
    check(path, "the command")?;
    if !path.starts_with('/') {
        return Err(format!("the command \"{path}\" is not an absolute path"));
    }
    if path.contains('$') {
        return Err(format!("the command \"{path}\" contains a $, which systemd cannot run"));
    }
    if path.chars().all(|c| c.is_ascii_alphanumeric() || "/._+-@,=:".contains(c)) {
        Ok(path.to_owned())
    } else {
        quote_arg(path)
    }
}

fn exec_line(argv: &[String]) -> Result<String, String> {
    let (cmd, args) = argv.split_first().ok_or("an action without a command")?;
    let mut line = format!("ExecStart={}", program(cmd)?);
    for a in args {
        line.push(' ');
        line.push_str(&quote_arg(a)?);
    }
    Ok(line)
}

fn head(task: &str, gpo: &str) -> String {
    let gpo: String = gpo.chars().filter(|c| !c.is_control()).collect();
    format!("{}# Task: {task}\n", header("#", &format!("scheduled task from GPO \"{gpo}\"")))
}

/// The `.service`. One action: `Type=exec` with `RuntimeMaxSec=`; several:
/// `Type=oneshot` (one ExecStart each, run in order) with `TimeoutStartSec=`.
pub fn service(spec: &ServiceSpec) -> Result<String, String> {
    let mut s = head(&spec.task, &spec.gpo);
    s.push_str("\n[Unit]\n");
    s.push_str(&format!("Description={}\n", value(&spec.task, "the task name")?));
    s.push_str("\n[Service]\n");
    let oneshot = spec.commands.len() > 1;
    s.push_str(if oneshot { "Type=oneshot\n" } else { "Type=exec\n" });
    for argv in &spec.commands {
        s.push_str(&exec_line(argv)?);
        s.push('\n');
    }
    if let Some(wd) = &spec.working_dir {
        if !wd.starts_with('/') {
            return Err(format!("the start folder \"{wd}\" is not an absolute path"));
        }
        s.push_str(&format!("WorkingDirectory={}\n", value(wd, "the start folder")?));
    }
    match &spec.account {
        Account::Root => {}
        Account::Dynamic => s.push_str("DynamicUser=yes\n"),
        Account::Named(u) => s.push_str(&format!("User={}\n", value(u, "the user")?)),
    }
    if let Some(limit) = spec.time_limit {
        s.push_str(&format!("{}={limit}\n", if oneshot { "TimeoutStartSec" } else { "RuntimeMaxSec" }));
    }
    if spec.refuse_manual_start {
        s.push_str("RefuseManualStart=yes\n");
    }
    if let Some(line) = condition(spec.not_before, spec.not_after) {
        s.push_str(&line);
    }
    Ok(s)
}

/// `ExecCondition=` for the task's start and end dates: systemd timers have no
/// such bounds, so the service skips a run outside them (numbers only).
fn condition(not_before: Option<i64>, not_after: Option<i64>) -> Option<String> {
    let mut tests = Vec::new();
    if let Some(t) = not_before {
        tests.push(format!("[ \"$$now\" -ge {t} ]"));
    }
    if let Some(t) = not_after {
        tests.push(format!("[ \"$$now\" -le {t} ]"));
    }
    (!tests.is_empty()).then(|| format!("ExecCondition=/bin/sh -c 'now=$$(date +%%s); {}'\n", tests.join(" && ")))
}

/// The `.timer` for calendar and one-time triggers.
pub fn timer(task: &str, gpo: &str, spec: &TimerSpec) -> Result<String, String> {
    let mut s = head(task, gpo);
    s.push_str("\n[Unit]\n");
    s.push_str(&format!("Description={} (schedule)\n", value(task, "the task name")?));
    s.push_str("\n[Timer]\n");
    for c in &spec.on_calendar {
        s.push_str(&format!("OnCalendar={}\n", value(c, "the schedule")?));
    }
    if spec.random_delay > 0 {
        s.push_str(&format!("RandomizedDelaySec={}\n", spec.random_delay));
    }
    if spec.persistent {
        s.push_str("Persistent=true\n");
    }
    s.push_str("\n[Install]\nWantedBy=timers.target\n");
    Ok(s)
}

/// The `-boot.timer` for a boot trigger: enabled, never started by lgp (a
/// started timer whose OnBootSec has passed fires at once).
pub fn boot_timer(task: &str, gpo: &str, base: &str, delay: u64) -> Result<String, String> {
    let mut s = head(task, gpo);
    s.push_str("\n[Unit]\n");
    s.push_str(&format!("Description={} (at startup)\n", value(task, "the task name")?));
    s.push_str(&format!("\n[Timer]\nOnBootSec={delay}\nUnit={base}.service\n"));
    s.push_str("\n[Install]\nWantedBy=timers.target\n");
    Ok(s)
}
