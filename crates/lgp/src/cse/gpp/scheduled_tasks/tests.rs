use super::model::{parse, parse_duration, When};
use super::unit::quote_arg;
use super::*;
use crate::cse::gpp::{ItemOutcome, Records};
use crate::cse::testing::Harness;
use crate::cse::{CseResult, GpoDir, UserInfo};
use crate::sys::testing::install;
use chrono::NaiveDate;
use lgp_core::resolve::AppliedGpo;

/// Hand-written in the format GPMC writes (Computer Configuration > Preferences >
/// Control Panel Settings > Scheduled Tasks), one item per line for reading:
/// a Task Scheduler 2.0 task as SYSTEM with a daily trigger (and an unsupported
/// logon trigger), one as a domain user with a weekly trigger and a "Display a
/// message" action, an immediate task, a task that runs a Windows program and a
/// Windows XP task.
const FIXTURE: &str = include_str!("fixtures/ScheduledTasks.xml");

const HEADER: &str = "# Managed by Linux Group Policy (lgp): scheduled task from GPO \"Servers\".\n# Changes made here are overwritten at the next policy refresh; change the GPO instead.\n";

struct At(NaiveDateTime);

impl Cse for At {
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
        apply_at(ctx, self.0)
    }
}

fn now() -> NaiveDateTime {
    NaiveDate::from_ymd_opt(2026, 12, 9).unwrap().and_hms_opt(12, 0, 0).unwrap()
}

fn gpo(h: &mut Harness, xml: &str) {
    let dir = h.dir.path().join("gpo-servers");
    std::fs::create_dir_all(dir.join("Machine/Preferences/ScheduledTasks")).unwrap();
    std::fs::write(dir.join("Machine/Preferences/ScheduledTasks/ScheduledTasks.xml"), xml).unwrap();
    h.gpo_dirs = vec![GpoDir { applied: AppliedGpo { guid: "{S1}".into(), name: "Servers".into(), som: "dom".into(), enforced: false, version: 1 }, dir }];
}

fn harness() -> Harness {
    let h = Harness::new();
    install(&h.sys, "systemctl");
    h.fake.respond("getent passwd CORP\\jdoe", 0, "jdoe:*:1500:1500:John Doe:/home/jdoe:/bin/bash\n");
    h
}

fn run(h: &mut Harness) -> CseResult {
    h.run(&At(now()))
}

fn unit(h: &Harness, name: &str) -> Option<String> {
    h.file(&format!("{UNIT_DIR}/{name}"))
}

fn count(h: &Harness, cmd: &str) -> usize {
    h.fake.commands().iter().filter(|c| *c == cmd).count()
}

/// A Task Scheduler 2.0 item with the given parts.
fn v2(tag: &str, principal: &str, settings: &str, triggers: &str, actions: &str) -> Item {
    let xml = format!(
        "<ScheduledTasks clsid=\"{{CC63F200-7309-4ba0-B154-A71CD118DBCC}}\"><{tag} clsid=\"{{D8896631-B747-47a7-84A6-C155337F3BC8}}\" name=\"T\" uid=\"{{AB12CD34-0000-0000-0000-000000000000}}\"><Properties action=\"U\" name=\"T\"><Task version=\"1.2\"><Principals><Principal id=\"Author\">{principal}</Principal></Principals><Settings>{settings}</Settings><Triggers>{triggers}</Triggers><Actions Context=\"Author\">{actions}</Actions></Task></Properties></{tag}></ScheduledTasks>"
    );
    lgp_core::gpp::parse_str(&xml).unwrap().items.remove(0)
}

const SYSTEM: &str = "<UserId>NT AUTHORITY\\System</UserId><LogonType>S4U</LogonType>";
const EXEC: &str = "<Exec><Command>/usr/bin/true</Command></Exec>";

fn triggers_of(triggers: &str) -> (Vec<When>, Vec<String>) {
    let d = parse(&v2("TaskV2", SYSTEM, "", triggers, EXEC)).unwrap();
    (d.triggers.into_iter().map(|t| t.when).collect(), d.warnings)
}

fn cal(specs: &[&str]) -> When {
    When::Calendar(specs.iter().map(|s| s.to_string()).collect())
}

#[test]
fn golden_units_from_task_scheduler_xml() {
    let mut h = harness();
    gpo(&mut h, FIXTURE);
    let r = run(&mut h);
    let outcomes: Vec<_> = r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect();
    assert_eq!(
        outcomes,
        vec![
            ("Nightly backup", ItemOutcome::Applied),
            ("Weekly report", ItemOutcome::Applied),
            ("Refresh certificates", ItemOutcome::Applied),
            ("Disk cleanup", ItemOutcome::Skipped),
            ("Legacy cleanup", ItemOutcome::Applied),
        ],
        "{:?}",
        r.items
    );

    assert_eq!(
        unit(&h, "lgp-task-nightly-backup-3f2b8a1c.service").unwrap(),
        format!(
            "{HEADER}# Task: Nightly backup\n\n[Unit]\nDescription=Nightly backup\n\n[Service]\nType=exec\nExecStart=/usr/local/bin/backup.sh \"--full\" \"/srv/data dir\" \"100%%\" \"$$HOME\"\nWorkingDirectory=/srv\nRuntimeMaxSec=7200\n"
        )
    );
    assert_eq!(
        unit(&h, "lgp-task-nightly-backup-3f2b8a1c.timer").unwrap(),
        format!(
            "{HEADER}# Task: Nightly backup\n\n[Unit]\nDescription=Nightly backup (schedule)\n\n[Timer]\nOnCalendar=*-*-* 02:00:00\nRandomizedDelaySec=1800\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
        )
    );
    assert_eq!(
        unit(&h, "lgp-task-weekly-report-7a6b5c4d.service").unwrap(),
        format!(
            "{HEADER}# Task: Weekly report\n\n[Unit]\nDescription=Weekly report\n\n[Service]\nType=exec\nExecStart=/opt/reports/run.sh \"--to\" \"sales team\"\nUser=jdoe\nRuntimeMaxSec=259200\n"
        )
    );
    assert!(unit(&h, "lgp-task-weekly-report-7a6b5c4d.timer").unwrap().contains("\nOnCalendar=Mon,Fri *-*-* 07:30:00\n\n[Install]"));
    assert_eq!(
        unit(&h, "lgp-task-refresh-certificates-1c2d3e4f.service").unwrap(),
        format!(
            "{HEADER}# Task: Refresh certificates\n\n[Unit]\nDescription=Refresh certificates\n\n[Service]\nType=exec\nExecStart=/usr/sbin/update-ca-certificates\nRuntimeMaxSec=3600\n"
        )
    );
    assert!(unit(&h, "lgp-task-refresh-certificates-1c2d3e4f.timer").is_none(), "an immediate task has no timer");
    assert!(unit(&h, "lgp-task-legacy-cleanup-0a1b2c3d.service").unwrap().contains("\nExecStart=/usr/bin/find \"/tmp\" \"-mtime\" \"+7\" \"-delete\"\n"));
    assert!(unit(&h, "lgp-task-legacy-cleanup-0a1b2c3d.timer").unwrap().contains("\nOnCalendar=Mon *-*-* 03:15:00\n"));
    assert!(std::fs::read_dir(h.sys.path(UNIT_DIR)).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains("disk-cleanup")));

    for w in [
        "LogonTrigger (at log on) is not supported",
        "the ShowMessage action is not supported",
        "without CORP\\jdoe's password",
        "C:\\\\Windows\\\\System32\\\\cleanmgr.exe",
    ] {
        assert!(r.warnings.iter().any(|x| x.contains(w)), "{w}: {:?}", r.warnings);
    }
    assert!(r.items[3].detail.as_deref().unwrap().contains("not a Linux program"));

    assert_eq!(count(&h, "systemctl enable lgp-task-nightly-backup-3f2b8a1c.timer"), 1);
    assert_eq!(count(&h, "systemctl restart lgp-task-nightly-backup-3f2b8a1c.timer"), 1);
    assert_eq!(count(&h, "systemctl start --no-block lgp-task-refresh-certificates-1c2d3e4f.service"), 1);
    assert_eq!(count(&h, "systemctl daemon-reload"), 4);

    // Nothing changed: no rewrite, reload, restart or second immediate run.
    h.fake.respond("systemctl is-enabled", 0, "enabled\n");
    let before = h.fake.commands().len();
    let r = run(&mut h);
    assert!(r.changes.is_empty(), "{:?}", r.changes);
    let again: Vec<String> = h.fake.commands()[before..].iter().filter(|c| !c.starts_with("systemctl is-") && !c.starts_with("getent")).cloned().collect();
    assert!(again.is_empty(), "{again:?}");

    // The immediate task edited in GPMC runs again.
    gpo(&mut h, &FIXTURE.replace("changed=\"2026-12-02 14:20:05\"", "changed=\"2026-12-09 08:00:00\""));
    run(&mut h);
    assert_eq!(count(&h, "systemctl start --no-block lgp-task-refresh-certificates-1c2d3e4f.service"), 2);
}

#[test]
fn every_trigger_mapping() {
    let (w, _) = triggers_of("<TimeTrigger><StartBoundary>2026-12-24T18:00:00</StartBoundary></TimeTrigger><TimeTrigger><StartBoundary>2026-12-24T18:00:00+01:00</StartBoundary></TimeTrigger><TimeTrigger><StartBoundary>2026-12-24T18:00:00Z</StartBoundary></TimeTrigger>");
    assert_eq!(w, vec![cal(&["2026-12-24 18:00:00"]), cal(&["2026-12-24 17:00:00 UTC"]), cal(&["2026-12-24 18:00:00 UTC"])]);

    let start = "<StartBoundary>2026-12-01T06:45:00</StartBoundary>";
    let (w, _) = triggers_of(&format!("<CalendarTrigger>{start}<ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>"));
    assert_eq!(w, vec![cal(&["*-*-* 06:45:00"])]);
    let (w, _) = triggers_of(&format!(
        "<CalendarTrigger>{start}<ScheduleByWeek><WeeksInterval>1</WeeksInterval><DaysOfWeek><Sunday/><Wednesday/></DaysOfWeek></ScheduleByWeek></CalendarTrigger>"
    ));
    assert_eq!(w, vec![cal(&["Wed,Sun *-*-* 06:45:00"])]);
    let (w, _) = triggers_of(&format!(
        "<CalendarTrigger>{start}<ScheduleByMonth><DaysOfMonth><Day>1</Day><Day>15</Day><Day>Last</Day></DaysOfMonth><Months><January/><July/></Months></ScheduleByMonth></CalendarTrigger>"
    ));
    assert_eq!(w, vec![cal(&["*-01,07-01,15 06:45:00", "*-01,07~01 06:45:00"])]);
    let all_months = "<Months><January/><February/><March/><April/><May/><June/><July/><August/><September/><October/><November/><December/></Months>";
    let (w, _) = triggers_of(&format!(
        "<CalendarTrigger>{start}<ScheduleByMonthDayOfWeek><Weeks><Week>1</Week><Week>3</Week><Week>Last</Week></Weeks><DaysOfWeek><Friday/></DaysOfWeek>{all_months}</ScheduleByMonthDayOfWeek></CalendarTrigger>"
    ));
    assert_eq!(w, vec![cal(&["Fri *-*-01..07,15..21 06:45:00", "Fri *-*~07/1 06:45:00"])]);

    let d = parse(&v2(
        "TaskV2",
        SYSTEM,
        "",
        "<BootTrigger><Delay>PT5M</Delay></BootTrigger><RegistrationTrigger><Delay>PT30S</Delay></RegistrationTrigger><CalendarTrigger><StartBoundary>2026-12-01T06:45:00</StartBoundary><RandomDelay>PT1H</RandomDelay><EndBoundary>2027-01-01T00:00:00</EndBoundary><ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay></CalendarTrigger>",
        EXEC,
    ))
    .unwrap();
    let t: Vec<_> = d.triggers.iter().map(|t| (t.when.clone(), t.delay, t.random_delay)).collect();
    assert_eq!(t, vec![(When::Boot, 300, 0), (When::Registration, 30, 0), (cal(&["*-*-* 06:45:00"]), 0, 3600)]);
    assert_eq!(d.triggers[2].end, Some(NaiveDate::from_ymd_opt(2027, 1, 1).unwrap().and_hms_opt(0, 0, 0).unwrap()));

    // Unsupported triggers are skipped with a warning naming them; a disabled one silently.
    let (w, warnings) = triggers_of(&format!(
        "<LogonTrigger/><EventTrigger><Subscription>x</Subscription></EventTrigger><IdleTrigger/><SessionStateChangeTrigger><StateChange>SessionLock</StateChange></SessionStateChangeTrigger><CalendarTrigger>{start}<ScheduleByDay><DaysInterval>2</DaysInterval></ScheduleByDay></CalendarTrigger><CalendarTrigger>{start}<ScheduleByWeek><WeeksInterval>2</WeeksInterval><DaysOfWeek><Monday/></DaysOfWeek></ScheduleByWeek></CalendarTrigger><TimeTrigger><Enabled>false</Enabled><StartBoundary>2026-12-24T18:00:00</StartBoundary></TimeTrigger><TimeTrigger><StartBoundary>2026-12-24T18:00:00</StartBoundary><Repetition><Interval>PT15M</Interval></Repetition></TimeTrigger>"
    ));
    assert_eq!(w, vec![cal(&["2026-12-24 18:00:00"])]);
    for name in ["LogonTrigger", "EventTrigger", "IdleTrigger", "SessionStateChangeTrigger", "every 2 days", "every 2 weeks", "repetition of TimeTrigger"] {
        assert!(warnings.iter().any(|x| x.contains(name)), "{name}: {warnings:?}");
    }
}

#[test]
fn legacy_trigger_mappings() {
    let task = |triggers: &str| {
        let xml = format!(
            "<ScheduledTasks><Task clsid=\"{{2DEECB1C-261F-4e13-9B21-16FB83BC03BD}}\" name=\"L\" uid=\"{{1}}\"><Properties action=\"U\" name=\"L\" appName=\"/bin/true\" runAs=\"NT AUTHORITY\\System\" maxRunTime=\"3600000\" deleteWhenDone=\"1\"><Triggers>{triggers}</Triggers></Properties></Task></ScheduledTasks>"
        );
        parse(&lgp_core::gpp::parse_str(&xml).unwrap().items[0]).unwrap()
    };
    let at = "startHour=\"21\" startMinutes=\"5\" beginYear=\"2026\" beginMonth=\"12\" beginDay=\"24\"";
    let d = task(&format!(
        "<Trigger type=\"ONCE\" {at}/><Trigger type=\"DAILY\" {at} interval=\"1\"/><Trigger type=\"WEEKLY\" {at} interval=\"1\" days=\"65\"/><Trigger type=\"MONTHLY\" {at} days=\"16385\" months=\"4095\"/><Trigger type=\"MONTHLY\" {at} week=\"LAST\" days=\"2\" months=\"1\"/><Trigger type=\"STARTUP\"/><Trigger type=\"IDLE\"/><Trigger type=\"LOGON\"/><Trigger type=\"DAILY\" {at} interval=\"3\"/>"
    ));
    let w: Vec<_> = d.triggers.iter().map(|t| t.when.clone()).collect();
    assert_eq!(
        w,
        vec![
            cal(&["2026-12-24 21:05:00"]),
            cal(&["*-*-* 21:05:00"]),
            cal(&["Sat,Sun *-*-* 21:05:00"]),
            cal(&["*-*-01,15 21:05:00"]),
            cal(&["Mon *-01~07/1 21:05:00"]),
            When::Boot,
        ]
    );
    assert_eq!(d.warnings.len(), 3, "{:?}", d.warnings);
    assert_eq!((d.time_limit, d.delete_expired_after), (Some(3600), Some(0)));
    assert!(!d.expired(now()), "recurring triggers never end");
}

#[test]
fn durations_and_windows_argument_splitting() {
    for (s, v) in [("PT72H", Some(259200)), ("P1DT2H30M", Some(95400)), ("PT0S", Some(0)), ("PT1.5S", Some(1)), ("P1W", Some(604800)), ("P1M", Some(2592000))] {
        assert_eq!(parse_duration(s), v, "{s}");
    }
    for bad in ["", "P", "PT", "72H", "PT5X", "PT5M3H"] {
        assert_eq!(parse_duration(bad), None, "{bad}");
    }
    let s = |x: &str| split_windows_args(x);
    assert_eq!(s(r#"--full "/srv/data dir"  last"#), vec!["--full", "/srv/data dir", "last"]);
    assert_eq!(s(r#"a\\\"b "c\\" d"#), vec![r#"a\"b"#, r"c\", "d"]);
    assert_eq!(s(r#""" "a""b" x\y"#), vec!["", r#"a"b"#, r"x\y"]);
    assert_eq!(s("\t one\ttwo "), vec!["one", "two"]);
    assert_eq!(s(r#"say "hi there"again"#), vec!["say", "hi thereagain"]);
    assert!(s("").is_empty());
}

#[test]
fn unit_values_are_escaped_and_injection_is_refused() {
    assert_eq!(quote_arg(r#"a"b\c %n $HOME ${X}"#).unwrap(), r#""a\"b\\c %%n $$HOME $${X}""#);
    assert!(quote_arg("a\nExecStartPre=/bin/evil").is_err());
    assert_eq!(unit::value("100% done", "x").unwrap(), "100%% done");
    assert!(unit::value("trailing\\", "x").is_err());
    let spec = |cmd: &str, task: &str| ServiceSpec {
        task: task.into(),
        gpo: "G\nX".into(),
        commands: vec![vec![cmd.into(), "%h".into()]],
        working_dir: Some("/srv/%i".into()),
        account: Account::Named("jdoe".into()),
        time_limit: None,
        refuse_manual_start: true,
    };
    let s = unit::service(&spec("/opt/my tools/run.sh", "100% done")).unwrap();
    assert!(s.contains("\nDescription=100%% done\n"), "{s}");
    assert!(s.contains("\nExecStart=\"/opt/my tools/run.sh\" \"%%h\"\n"), "{s}");
    assert!(s.contains("\nWorkingDirectory=/srv/%%i\n"), "{s}");
    assert!(s.contains("GPO \"GX\""), "control characters are dropped from the header: {s}");
    assert!(s.contains("\nRefuseManualStart=yes\n") && !s.contains("RuntimeMaxSec"));
    assert!(unit::service(&spec("/opt/$x/run", "t")).is_err());
    assert!(unit::service(&spec("relative/run", "t")).is_err());

    // Through the CSE: arguments with a line break refuse the task; nothing is written.
    let mut h = harness();
    let item = |args: &str| {
        format!(
            "<ScheduledTasks clsid=\"{{CC63F200-7309-4ba0-B154-A71CD118DBCC}}\"><TaskV2 clsid=\"{{D8896631-B747-47a7-84A6-C155337F3BC8}}\" name=\"Evil\" uid=\"{{EE000000-0000-0000-0000-000000000000}}\"><Properties action=\"U\" name=\"Evil\"><Task version=\"1.2\"><Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId></Principal></Principals><Triggers><BootTrigger/></Triggers><Actions Context=\"Author\"><Exec><Command>/bin/echo</Command><Arguments>{args}</Arguments></Exec></Actions></Task></Properties></TaskV2></ScheduledTasks>"
        )
    };
    gpo(&mut h, &item("x&#10;ExecStartPre=/bin/evil"));
    let r = run(&mut h);
    assert_eq!(r.items[0].outcome, ItemOutcome::Skipped, "{:?}", r.items);
    assert!(!h.sys.path(UNIT_DIR).exists());
    // A semicolon or quotes stay one argument each.
    gpo(&mut h, &item("a ; \"b c\" ;"));
    run(&mut h);
    assert!(unit(&h, "lgp-task-evil-ee000000.service").unwrap().contains("\nExecStart=/bin/echo \"a\" \";\" \"b c\" \";\"\n"));
}

#[test]
fn remove_policy_reverts_and_tattoo_stays() {
    let mut h = harness();
    gpo(&mut h, FIXTURE);
    run(&mut h);
    let st: Records<Record> = h.state.cse_get("gpp-tasks");
    assert_eq!(st.items.values().filter(|r| !r.tattoo).count(), 1);
    h.fake.respond("systemctl is-enabled lgp-task-nightly-backup-3f2b8a1c.timer", 0, "enabled\n");

    h.gpo_dirs.clear();
    let r = run(&mut h);
    assert_eq!(r.items.iter().map(|i| (i.name.as_str(), i.outcome)).collect::<Vec<_>>(), vec![("Nightly backup", ItemOutcome::Removed)]);
    assert!(unit(&h, "lgp-task-nightly-backup-3f2b8a1c.service").is_none());
    assert!(unit(&h, "lgp-task-nightly-backup-3f2b8a1c.timer").is_none());
    assert_eq!(count(&h, "systemctl disable --now lgp-task-nightly-backup-3f2b8a1c.timer"), 1);
    assert!(unit(&h, "lgp-task-weekly-report-7a6b5c4d.service").is_some(), "no removePolicy: tattooed, as on Windows");
    assert!(!h.state.cse.contains_key("gpp-tasks"));
}

#[test]
fn delete_by_name_disable_boot_and_registration() {
    let mut h = harness();
    gpo(&mut h, FIXTURE);
    run(&mut h);
    // Delete "weekly REPORT" (names are case-insensitive), from another item.
    let delete = "<ScheduledTasks clsid=\"{CC63F200-7309-4ba0-B154-A71CD118DBCC}\"><TaskV2 clsid=\"{D8896631-B747-47a7-84A6-C155337F3BC8}\" name=\"weekly REPORT\" image=\"3\" uid=\"{DD000000-0000-0000-0000-000000000000}\"><Properties action=\"D\" name=\"weekly REPORT\"><Task version=\"1.2\"><Actions/></Task></Properties></TaskV2></ScheduledTasks>";
    gpo(&mut h, delete);
    let r = run(&mut h);
    assert!(unit(&h, "lgp-task-weekly-report-7a6b5c4d.service").is_none() && unit(&h, "lgp-task-weekly-report-7a6b5c4d.timer").is_none(), "{:?}", r.changes);
    assert!(unit(&h, "lgp-task-legacy-cleanup-0a1b2c3d.service").is_some(), "other tasks stay");

    // Disabled task with a boot and a registration trigger.
    let task = |enabled: &str, triggers: &str| {
        format!(
            "<ScheduledTasks clsid=\"{{CC63F200-7309-4ba0-B154-A71CD118DBCC}}\"><TaskV2 clsid=\"{{D8896631-B747-47a7-84A6-C155337F3BC8}}\" name=\"Boot job\" uid=\"{{B0000000-0000-0000-0000-000000000000}}\"><Properties action=\"U\" name=\"Boot job\"><Task version=\"1.2\"><Principals><Principal id=\"Author\"><UserId>NT AUTHORITY\\LocalService</UserId></Principal></Principals><Settings><Enabled>{enabled}</Enabled><AllowStartOnDemand>false</AllowStartOnDemand><ExecutionTimeLimit>PT0S</ExecutionTimeLimit></Settings><Triggers>{triggers}</Triggers><Actions Context=\"Author\"><Exec><Command>/usr/local/bin/a</Command></Exec><Exec><Command>/usr/local/bin/b</Command></Exec></Actions></Task></Properties></TaskV2></ScheduledTasks>"
        )
    };
    let mut h = harness();
    gpo(&mut h, &task("true", "<BootTrigger><Delay>PT2M</Delay></BootTrigger><RegistrationTrigger/>"));
    run(&mut h);
    let base = "lgp-task-boot-job-b0000000";
    let svc = unit(&h, &format!("{base}.service")).unwrap();
    assert!(svc.contains("\nType=oneshot\nExecStart=/usr/local/bin/a\nExecStart=/usr/local/bin/b\nDynamicUser=yes\n"), "{svc}");
    assert!(!svc.contains("RefuseManualStart") && !svc.contains("Timeout"), "lgp starts it itself (registration); no time limit: {svc}");
    assert!(unit(&h, &format!("{base}-boot.timer")).unwrap().contains(&format!("\n[Timer]\nOnBootSec=120\nUnit={base}.service\n")));
    assert_eq!(count(&h, &format!("systemctl enable {base}-boot.timer")), 1);
    assert!(!h.fake.ran(&format!("systemctl start {base}-boot.timer")) && !h.fake.ran(&format!("systemctl restart {base}-boot.timer")), "never started now");
    assert_eq!(count(&h, &format!("systemctl start --no-block {base}.service")), 1, "registration trigger");
    run(&mut h);
    assert_eq!(count(&h, &format!("systemctl start --no-block {base}.service")), 1, "only when registered or changed");

    // Disabled: the timer goes off.
    h.fake.respond(&format!("systemctl is-enabled {base}-boot.timer"), 0, "enabled\n");
    gpo(&mut h, &task("false", "<BootTrigger><Delay>PT2M</Delay></BootTrigger><RegistrationTrigger/>"));
    run(&mut h);
    assert_eq!(count(&h, &format!("systemctl disable --now {base}-boot.timer")), 1);
    assert_eq!(count(&h, &format!("systemctl start --no-block {base}.service")), 1, "a disabled task is not started");

    // Registration with a delay goes through a transient timer.
    let mut h = harness();
    gpo(&mut h, &task("true", "<RegistrationTrigger><Delay>PT1M</Delay></RegistrationTrigger>"));
    run(&mut h);
    assert!(
        h.fake.ran(&format!("systemd-run --on-active=60 --unit={base}-registered --collect -- systemctl start --no-block {base}.service")),
        "{:?}",
        h.fake.commands()
    );
    let svc = unit(&h, &format!("{base}.service")).unwrap();
    assert!(!svc.contains("RefuseManualStart"));

    // No trigger lgp supports: not applied.
    let mut h = harness();
    gpo(&mut h, &task("true", "<LogonTrigger/>"));
    let r = run(&mut h);
    assert_eq!(r.items[0].outcome, ItemOutcome::Skipped);
    assert!(r.items[0].detail.as_deref().unwrap().contains("no trigger lgp supports"));
}

#[test]
fn expired_tasks_are_deleted() {
    let task = |end: &str| {
        format!(
            "<ScheduledTasks clsid=\"{{CC63F200-7309-4ba0-B154-A71CD118DBCC}}\"><TaskV2 clsid=\"{{D8896631-B747-47a7-84A6-C155337F3BC8}}\" name=\"Once\" uid=\"{{0E000000-0000-0000-0000-000000000000}}\"><Properties action=\"U\" name=\"Once\"><Task version=\"1.2\"><Settings><DeleteExpiredTaskAfter>P1D</DeleteExpiredTaskAfter></Settings><Triggers><TimeTrigger><StartBoundary>{end}</StartBoundary></TimeTrigger></Triggers><Actions Context=\"Author\"><Exec><Command>/bin/true</Command></Exec></Actions></Task></Properties></TaskV2></ScheduledTasks>"
        )
    };
    let mut h = harness();
    gpo(&mut h, &task("2026-12-08T18:00:00"));
    run(&mut h);
    assert!(unit(&h, "lgp-task-once-0e000000.timer").unwrap().contains("OnCalendar=2026-12-08 18:00:00"), "ended less than a day ago");
    h.run(&At(now() + chrono::TimeDelta::try_days(1).unwrap()));
    assert!(unit(&h, "lgp-task-once-0e000000.service").is_none() && unit(&h, "lgp-task-once-0e000000.timer").is_none());
}

#[test]
fn systemd_analyze_verify() {
    let mut h = harness();
    install(&h.sys, "systemd-analyze");
    h.fake.respond("systemd-analyze verify", 1, "");
    h.fake.rules.lock().unwrap().last_mut().unwrap().1.stderr = "lgp-task-x.service:9: Unknown key name 'Bogus' in section 'Service'".into();
    gpo(&mut h, FIXTURE);
    let r = run(&mut h);
    assert!(r.items.iter().filter(|i| i.outcome == ItemOutcome::Failed).count() >= 3, "{:?}", r.items);
    assert!(r.items[0].detail.as_deref().unwrap().contains("Unknown key name"));
    assert!(!h.sys.path(UNIT_DIR).exists(), "nothing is written");
    assert!(!h.sys.path("/run/lgp/verify").read_dir().is_ok_and(|mut d| d.next().is_some()), "the scratch folder is cleaned up");

    let mut h = harness();
    install(&h.sys, "systemd-analyze");
    h.fake.respond("systemd-analyze verify", 1, "");
    h.fake.rules.lock().unwrap().last_mut().unwrap().1.stderr =
        "lgp-task-x.service: Command /usr/local/bin/backup.sh is not executable: No such file or directory".into();
    gpo(&mut h, FIXTURE);
    let r = run(&mut h);
    assert_eq!(r.items[0].outcome, ItemOutcome::Applied);
    assert!(r.warnings.iter().any(|w| w.contains("does not exist (yet)")), "{:?}", r.warnings);
}

#[test]
fn accounts() {
    // A domain account NSS resolves to a local account is refused.
    let mut h = harness();
    h.put("/etc/passwd", "root:x:0:0::/root:/bin/bash\njdoe:x:1000:1000::/home/jdoe:/bin/bash\n");
    gpo(&mut h, FIXTURE);
    let r = run(&mut h);
    assert_eq!(r.items[1].outcome, ItemOutcome::Failed);
    assert!(r.items[1].detail.as_deref().unwrap().contains("local account"), "{:?}", r.items[1]);

    // An unknown user fails; a local one (COMPUTER\name) resolves by its name.
    let mut h = harness();
    h.fake.respond("getent passwd CORP\\jdoe", 2, "");
    gpo(&mut h, FIXTURE);
    let r = run(&mut h);
    assert!(r.items[1].detail.as_deref().unwrap().contains("not found by NSS"));
    gpo(&mut h, &FIXTURE.replace("<UserId>CORP\\jdoe</UserId>", "<UserId>LINUX01\\svc</UserId>"));
    h.fake.respond("getent passwd svc", 0, "svc:x:990:990::/var/lib/svc:/sbin/nologin\n");
    run(&mut h);
    assert!(unit(&h, "lgp-task-weekly-report-7a6b5c4d.service").unwrap().contains("\nUser=svc\n"));

    for (who, want) in [
        ("S-1-5-18", RunAs::System),
        ("NT AUTHORITY\\NETWORK SERVICE", RunAs::Service),
        ("S-1-5-19", RunAs::Service),
        ("CORP\\x", RunAs::User("CORP\\x".into())),
    ] {
        assert_eq!(model::run_as(who), want, "{who}");
    }
    assert!(parse(&v2("TaskV2", "<GroupId>BUILTIN\\Users</GroupId>", "", "<BootTrigger/>", EXEC)).is_err());
}

#[test]
fn user_scope_is_reported_not_applied() {
    let mut h = harness();
    let dir = h.dir.path().join("gpo-user");
    std::fs::create_dir_all(dir.join("User/Preferences/ScheduledTasks")).unwrap();
    std::fs::write(dir.join("User/Preferences/ScheduledTasks/ScheduledTasks.xml"), FIXTURE).unwrap();
    h.gpo_dirs = vec![GpoDir { applied: AppliedGpo { guid: "{U1}".into(), name: "Users".into(), som: "dom".into(), enforced: false, version: 1 }, dir }];
    let u = UserInfo { name: "jdoe".into(), uid: 1500, gid: 1500, home: "/home/jdoe".into() };
    let r = h.run_with(&ScheduledTasksUser, None, Some(&u));
    assert_eq!(r.items.len(), 5);
    assert!(r.items.iter().all(|i| i.outcome == ItemOutcome::Skipped));
    assert!(r.warnings[0].contains("not supported yet"));
    assert!(!h.sys.path(UNIT_DIR).exists());
}

#[test]
fn unit_names() {
    assert_eq!(unit_base("Nightly backup!", "{3F2B8A1C-5D4E-4F6A-8B9C-0D1E2F3A4B5C}", "k"), "lgp-task-nightly-backup-3f2b8a1c");
    assert_eq!(unit_base("../../etc/passwd", "{1}", "{G}/Task:x"), unit_base("../../etc/passwd", "{1}", "{G}/Task:x"));
    assert!(unit_base("../../etc/passwd", "{1}", "{G}/Task:x").starts_with("lgp-task-etc-passwd-"));
    assert_eq!(unit_base("日本語", "", "k").len(), "lgp-task-task-".len() + 8);
    assert_eq!(unit_base(&"x".repeat(100), "{ABCDEF01-0000}", "k"), format!("lgp-task-{}-abcdef01", "x".repeat(40)));
}
